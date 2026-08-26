// Package server implements the S3-compatible HTTP API over a store.Store.
package server

import (
	"crypto/md5"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/jclement/picos3/internal/store"
)

const maxXMLBody = 1 << 20 // request bodies for ?delete / CompleteMultipartUpload

// Config holds the server's identity and credentials.
type Config struct {
	AccessKey   string
	SecretKey   string
	ROAccessKey string // optional second credential limited to GET/HEAD
	ROSecretKey string
	Bucket      string
	Region      string // reported by GetBucketLocation; any region is accepted for signing
	Stats       bool   // serve the public /stats page
	Metrics     bool   // serve the public /metrics endpoint (Prometheus text format)
	Version     string
}

// Server is the S3 API front end.
type Server struct {
	cfg        Config
	store      *store.Store
	log        *slog.Logger
	start      time.Time
	metrics    metrics
	statsCache statsCache
}

// New creates a Server.
func New(cfg Config, st *store.Store, log *slog.Logger) *Server {
	if log == nil {
		log = slog.Default()
	}
	if cfg.Version == "" {
		cfg.Version = "dev"
	}
	return &Server{cfg: cfg, store: st, log: log, start: time.Now()}
}

type statusRecorder struct {
	http.ResponseWriter
	status      int
	bytes       int64
	wroteHeader bool
}

func (sr *statusRecorder) WriteHeader(code int) {
	if sr.wroteHeader {
		return
	}
	sr.wroteHeader = true
	sr.status = code
	sr.ResponseWriter.WriteHeader(code)
}

func (sr *statusRecorder) Write(p []byte) (int, error) {
	if !sr.wroteHeader {
		sr.WriteHeader(http.StatusOK)
	}
	n, err := sr.ResponseWriter.Write(p)
	sr.bytes += int64(n)
	return n, err
}

// ReadFrom keeps net/http's sendfile path reachable. http.ServeContent copies
// the object's *os.File into the ResponseWriter, and net/http's writer
// implements io.ReaderFrom to do that copy in the kernel. A wrapper that does
// not forward ReadFrom silently downgrades every object download to a 32 KB
// userspace loop, so this is a throughput fix, not tidiness.
func (sr *statusRecorder) ReadFrom(r io.Reader) (int64, error) {
	if !sr.wroteHeader {
		sr.WriteHeader(http.StatusOK)
	}
	rf, ok := sr.ResponseWriter.(io.ReaderFrom)
	if !ok {
		n, err := io.Copy(sr.ResponseWriter, r)
		sr.bytes += n
		return n, err
	}
	n, err := rf.ReadFrom(r)
	sr.bytes += n
	return n, err
}

// Flush forwards to the underlying ResponseWriter, so wrapping does not hide
// the Flusher a streaming response needs.
func (sr *statusRecorder) Flush() {
	if !sr.wroteHeader {
		sr.WriteHeader(http.StatusOK)
	}
	if f, ok := sr.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	reqID := newRequestID()
	w.Header().Set("x-amz-request-id", reqID)
	w.Header().Set("Server", "picos3")

	sr := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
	startedAt := time.Now()
	s.route(sr, r)
	s.metrics.record(r.Method, sr.status, r.ContentLength, sr.bytes)
	s.log.Info("request",
		"method", r.Method, "path", r.URL.Path, "query", r.URL.RawQuery,
		"status", sr.status, "dur", time.Since(startedAt).Round(time.Microsecond).String(),
		"remote", r.RemoteAddr)
}

func (s *Server) route(w http.ResponseWriter, r *http.Request) {
	bucket, key := s.splitPath(r)

	// Unauthenticated pages, path-style addressing only (a virtual-host
	// request means the path is an object key, which must win).
	if !s.isVirtualHost(r) {
		switch {
		case r.URL.Path == "/healthz" && s.cfg.Bucket != "healthz" &&
			(r.Method == http.MethodGet || r.Method == http.MethodHead):
			w.Header().Set("Content-Type", "text/plain")
			io.WriteString(w, "ok\n")
			return
		case r.URL.Path == "/stats" && s.cfg.Stats && s.cfg.Bucket != "stats" && r.Method == http.MethodGet:
			s.handleStats(w, r)
			return
		case r.URL.Path == "/metrics" && s.cfg.Metrics && s.cfg.Bucket != "metrics" && r.Method == http.MethodGet:
			s.handleMetrics(w)
			return
		}
	}

	auth, apiErr := s.verifyRequest(r)
	if apiErr != nil {
		s.metrics.authFail.Add(1)
		s.writeError(w, r, apiErr)
		return
	}
	if auth.readOnly && r.Method != http.MethodGet && r.Method != http.MethodHead {
		s.writeError(w, r, errAccessDenied("this credential is read-only"))
		return
	}

	switch {
	case bucket == "":
		if r.Method == http.MethodGet {
			s.listBuckets(w)
			return
		}
		s.writeError(w, r, &apiError{Code: "MethodNotAllowed", Status: http.StatusMethodNotAllowed, Message: "method not allowed"})
	case bucket != s.cfg.Bucket:
		s.writeError(w, r, &apiError{Code: "NoSuchBucket", Status: http.StatusNotFound, Message: "The specified bucket does not exist."})
	case key == "":
		s.bucketOp(w, r, auth)
	default:
		s.objectOp(w, r, auth, key)
	}
}

// isVirtualHost reports whether the request uses "<bucket>.host" addressing.
func (s *Server) isVirtualHost(r *http.Request) bool {
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.HasPrefix(host, s.cfg.Bucket+".")
}

// splitPath resolves bucket and key for both path-style and
// virtual-host-style ("<bucket>.host") addressing.
func (s *Server) splitPath(r *http.Request) (bucket, key string) {
	if s.isVirtualHost(r) {
		return s.cfg.Bucket, strings.TrimPrefix(r.URL.Path, "/")
	}
	p := strings.TrimPrefix(r.URL.Path, "/")
	bucket, key, _ = strings.Cut(p, "/")
	return bucket, key
}

func newRequestID() string {
	b := make([]byte, 8)
	rand.Read(b)
	return strings.ToUpper(hex.EncodeToString(b))
}

// ---- responses ----

func (s *Server) writeXML(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	io.WriteString(w, xml.Header)
	if err := xml.NewEncoder(w).Encode(v); err != nil {
		s.log.Error("xml encode", "err", err)
	}
}

func (s *Server) writeError(w http.ResponseWriter, r *http.Request, e *apiError) {
	if e.Cause != nil {
		s.log.Error("request failed", "method", r.Method, "path", r.URL.Path,
			"code", e.Code, "err", e.Cause)
	}
	switch e.Code {
	case "ObjectImmutable":
		s.metrics.immutableDenied.Add(1)
	case "QuotaExceeded":
		s.metrics.quotaDenied.Add(1)
	}
	s.writeXML(w, e.Status, errorResponse{
		Code: e.Code, Message: e.Message,
		Resource:  r.URL.Path,
		RequestID: w.Header().Get("x-amz-request-id"),
	})
}

func mapErr(err error) *apiError {
	var bce badChecksumError
	var sce store.ChecksumError
	switch {
	case errors.Is(err, store.ErrNotFound):
		return errNoSuchKey()
	case errors.Is(err, store.ErrAppendOnly):
		// Deliberately NOT AccessDenied: that code reads as a credential
		// problem in clients and dashboards. This is the store working as
		// configured.
		return &apiError{Code: "ObjectImmutable", Status: http.StatusForbidden,
			Message: "this store is append-only; existing objects cannot be overwritten or deleted"}
	case errors.Is(err, store.ErrQuota):
		return &apiError{Code: "QuotaExceeded", Status: http.StatusForbidden, Message: "The store's configured maximum size would be exceeded."}
	case errors.Is(err, store.ErrInvalidKey):
		return &apiError{Code: "InvalidArgument", Status: http.StatusBadRequest, Message: "invalid object key (empty segments, '.', '..', and keys ending in '/' are not supported)"}
	case errors.Is(err, store.ErrBadDigest):
		return &apiError{Code: "BadDigest", Status: http.StatusBadRequest, Message: "The Content-MD5 you specified did not match what we received."}
	case errors.Is(err, store.ErrConflict):
		return &apiError{Code: "PathConflict", Status: http.StatusConflict, Message: "the key conflicts with an existing object path (this store maps keys to files, so 'a' and 'a/b' cannot both exist)"}
	case errors.Is(err, store.ErrNoSuchUpload):
		return &apiError{Code: "NoSuchUpload", Status: http.StatusNotFound, Message: "The specified multipart upload does not exist."}
	case errors.Is(err, store.ErrInvalidPart):
		return &apiError{Code: "InvalidPart", Status: http.StatusBadRequest, Message: "One or more of the specified parts could not be found or did not match."}
	case errors.Is(err, store.ErrInvalidPartOrder):
		return &apiError{Code: "InvalidPartOrder", Status: http.StatusBadRequest, Message: "The list of parts was not in ascending order."}
	case errors.Is(err, store.ErrEntityTooSmall):
		return &apiError{Code: "EntityTooSmall", Status: http.StatusBadRequest, Message: "Your proposed upload is smaller than the minimum allowed object size."}
	case errors.Is(err, store.ErrPrecondition):
		return &apiError{Code: "PreconditionFailed", Status: http.StatusPreconditionFailed, Message: "At least one of the pre-conditions you specified did not hold"}
	case errors.Is(err, errSHA256Mismatch):
		return &apiError{Code: "XAmzContentSHA256Mismatch", Status: http.StatusBadRequest, Message: err.Error()}
	case errors.Is(err, errChunkSignature):
		return errSignatureMismatch()
	case errors.Is(err, errMalformedChunked):
		return &apiError{Code: "InvalidRequest", Status: http.StatusBadRequest, Message: err.Error()}
	case errors.As(err, &bce):
		return &apiError{Code: "BadDigest", Status: http.StatusBadRequest, Message: err.Error()}
	case errors.As(err, &sce):
		return &apiError{Code: "BadDigest", Status: http.StatusBadRequest, Message: err.Error()}
	case errors.Is(err, syscall.ENOSPC), errors.Is(err, syscall.EDQUOT):
		// A full disk is not retryable the way a 500 is.
		return &apiError{Code: "InsufficientStorage", Status: http.StatusInsufficientStorage,
			Message: "The storage volume is full."}
	default:
		// Do not expose host paths or other implementation details in an S3
		// response.
		return &apiError{Code: "InternalError", Status: http.StatusInternalServerError,
			Message: "We encountered an internal error. Please try again.", Cause: err}
	}
}

// ---- service / bucket level ----

func (s *Server) listBuckets(w http.ResponseWriter) {
	var res listAllMyBucketsResult
	res.Xmlns = s3NS
	res.Owner = owner{ID: "picos3", DisplayName: "picos3"}
	res.Buckets.Bucket = []bucketEntry{{Name: s.cfg.Bucket, CreationDate: iso8601(s.start)}}
	s.writeXML(w, http.StatusOK, res)
}

func (s *Server) bucketOp(w http.ResponseWriter, r *http.Request, auth *authInfo) {
	q := r.URL.Query()
	switch r.Method {
	case http.MethodHead:
		w.Header().Set("x-amz-bucket-region", s.cfg.Region)
		w.WriteHeader(http.StatusOK)
	case http.MethodGet:
		s.bucketGet(w, r, q)
	case http.MethodPut:
		if apiErr := unsupportedWriteHeaders(r.Header); apiErr != nil {
			io.Copy(io.Discard, requestBody(r, auth))
			s.writeError(w, r, apiErr)
			return
		}
		switch {
		case q.Has("versioning"):
			io.Copy(io.Discard, requestBody(r, auth))
			s.writeError(w, r, &apiError{Code: "NotImplemented", Status: http.StatusNotImplemented, Message: "picos3 does not support bucket versioning"})
		case q.Has("acl"), q.Has("tagging"), q.Has("lifecycle"), q.Has("cors"):
			io.Copy(io.Discard, requestBody(r, auth))
			s.writeError(w, r, &apiError{Code: "NotImplemented", Status: http.StatusNotImplemented, Message: "this bucket configuration is not supported"})
		case unsupportedCreateBucketQuery(q):
			io.Copy(io.Discard, requestBody(r, auth))
			s.writeError(w, r, &apiError{Code: "NotImplemented", Status: http.StatusNotImplemented, Message: "this bucket operation is not supported"})
		default: // CreateBucket for our bucket: idempotent success
			w.Header().Set("Location", "/"+s.cfg.Bucket)
			w.WriteHeader(http.StatusOK)
		}
	case http.MethodDelete:
		if q.Has("tagging") || q.Has("cors") || q.Has("lifecycle") {
			s.writeError(w, r, &apiError{Code: "NotImplemented", Status: http.StatusNotImplemented, Message: "this bucket configuration is not supported"})
			return
		}
		s.writeError(w, r, errAccessDenied("picos3 serves exactly one bucket; it cannot be deleted"))
	case http.MethodPost:
		if q.Has("delete") {
			s.batchDelete(w, r, auth)
			return
		}
		s.writeError(w, r, &apiError{Code: "MethodNotAllowed", Status: http.StatusMethodNotAllowed, Message: "method not allowed"})
	default:
		s.writeError(w, r, &apiError{Code: "MethodNotAllowed", Status: http.StatusMethodNotAllowed, Message: "method not allowed"})
	}
}

func unsupportedCreateBucketQuery(q url.Values) bool {
	for key := range q {
		if key == "x-id" || isPresignQuery(key) {
			continue
		}
		return true
	}
	xID := q.Get("x-id")
	return xID != "" && xID != "CreateBucket"
}

func isPresignQuery(key string) bool {
	switch key {
	case "X-Amz-Algorithm", "X-Amz-Credential", "X-Amz-Date", "X-Amz-Expires",
		"X-Amz-SignedHeaders", "X-Amz-Signature", "X-Amz-Security-Token",
		"X-Amz-Content-Sha256":
		return true
	}
	return false
}

func (s *Server) bucketGet(w http.ResponseWriter, r *http.Request, q url.Values) {
	notFound := func(code, msg string) {
		s.writeError(w, r, &apiError{Code: code, Status: http.StatusNotFound, Message: msg})
	}
	switch {
	case q.Has("location"):
		v := s.cfg.Region
		if v == "us-east-1" {
			v = "" // S3 reports us-east-1 as an empty LocationConstraint
		}
		s.writeXML(w, http.StatusOK, locationConstraint{Xmlns: s3NS, Value: v})
	case q.Has("versioning"):
		s.writeXML(w, http.StatusOK, versioningConfiguration{Xmlns: s3NS})
	case q.Has("versions"):
		s.listVersions(w, r, q)
	case q.Has("uploads"):
		s.listUploads(w, r)
	case q.Has("acl"):
		s.writeACL(w)
	case q.Has("lifecycle"):
		notFound("NoSuchLifecycleConfiguration", "The lifecycle configuration does not exist")
	case q.Has("cors"):
		notFound("NoSuchCORSConfiguration", "The CORS configuration does not exist")
	case q.Has("tagging"):
		notFound("NoSuchTagSet", "The TagSet does not exist")
	case q.Has("policy"):
		notFound("NoSuchBucketPolicy", "The bucket policy does not exist")
	case q.Has("encryption"):
		notFound("ServerSideEncryptionConfigurationNotFoundError", "The server side encryption configuration was not found")
	case q.Has("object-lock"):
		notFound("ObjectLockConfigurationNotFoundError", "Object Lock configuration does not exist for this bucket")
	case q.Has("replication"):
		notFound("ReplicationConfigurationNotFoundError", "The replication configuration was not found")
	case q.Has("website"):
		notFound("NoSuchWebsiteConfiguration", "The specified bucket does not have a website configuration")
	case q.Has("publicAccessBlock"):
		notFound("NoSuchPublicAccessBlockConfiguration", "The public access block configuration was not found")
	case q.Get("list-type") == "2":
		s.listObjectsV2(w, r, q)
	default:
		if unknownBucketQuery(q) {
			s.writeError(w, r, &apiError{Code: "NotImplemented", Status: http.StatusNotImplemented, Message: "this bucket operation is not supported"})
		} else {
			s.listObjectsV1(w, r, q)
		}
	}
}

func unknownBucketQuery(q url.Values) bool {
	allowed := map[string]bool{
		"prefix": true, "delimiter": true, "marker": true, "max-keys": true,
		"encoding-type": true, "fetch-owner": true, "x-id": true,
		"X-Amz-Algorithm": true, "X-Amz-Credential": true,
		"X-Amz-Date": true, "X-Amz-Expires": true,
		"X-Amz-SignedHeaders": true, "X-Amz-Signature": true,
		"X-Amz-Security-Token": true, "X-Amz-Content-Sha256": true,
	}
	for key := range q {
		if !allowed[key] {
			return true
		}
	}
	if xID := q.Get("x-id"); xID != "" && xID != "ListObjects" && xID != "ListObjectsV2" {
		return true
	}
	return false
}

func (s *Server) writeACL(w http.ResponseWriter) {
	var acl accessControlPolicy
	acl.Xmlns = s3NS
	acl.Owner = owner{ID: "picos3", DisplayName: "picos3"}
	acl.Grants.Grant = make([]struct {
		Grantee struct {
			XmlnsXsi    string `xml:"xmlns:xsi,attr"`
			XsiType     string `xml:"xsi:type,attr"`
			ID          string `xml:"ID"`
			DisplayName string `xml:"DisplayName"`
		} `xml:"Grantee"`
		Permission string `xml:"Permission"`
	}, 1)
	g := &acl.Grants.Grant[0]
	g.Grantee.XmlnsXsi = "http://www.w3.org/2001/XMLSchema-instance"
	g.Grantee.XsiType = "CanonicalUser"
	g.Grantee.ID = "picos3"
	g.Grantee.DisplayName = "picos3"
	g.Permission = "FULL_CONTROL"
	s.writeXML(w, http.StatusOK, acl)
}

// ---- listings ----

type listEntry struct {
	isPrefix bool
	key      string // object key, or the common prefix
	meta     *store.Meta
}

// listCommon walks objects after `after` under `prefix`, groups by delimiter,
// and truncates to maxKeys entries. nextAfter is the raw key to resume from.
func (s *Server) listCommon(prefix, delimiter, after string, maxKeys int) (entries []listEntry, truncated bool, nextAfter string, err error) {
	if maxKeys == 0 {
		return nil, false, "", nil
	}
	metas, err := s.store.List(prefix, after)
	if err != nil {
		return nil, false, "", err
	}
	var lastConsumed, lastPrefix string
	for i := range metas {
		m := &metas[i]
		var entry listEntry
		if delimiter != "" {
			rest := m.Key[len(prefix):]
			if idx := strings.Index(rest, delimiter); idx >= 0 {
				cp := m.Key[:len(prefix)+idx+len(delimiter)]
				if cp == lastPrefix { // same group as previous key — consume silently
					lastConsumed = m.Key
					continue
				}
				entry = listEntry{isPrefix: true, key: cp}
			} else {
				entry = listEntry{key: m.Key, meta: m}
			}
		} else {
			entry = listEntry{key: m.Key, meta: m}
		}
		if len(entries) >= maxKeys {
			return entries, true, lastConsumed, nil
		}
		if entry.isPrefix {
			lastPrefix = entry.key
		}
		entries = append(entries, entry)
		lastConsumed = m.Key
	}
	return entries, false, "", nil
}

func parseMaxKeys(q url.Values) (int, *apiError) {
	if v := q.Get("max-keys"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			return min(n, 1000), nil
		}
		return 0, &apiError{Code: "InvalidArgument", Status: http.StatusBadRequest, Message: "max-keys must be a non-negative integer"}
	}
	return 1000, nil
}

func encodeToken(key string) string {
	return base64.URLEncoding.EncodeToString([]byte(key))
}

func decodeToken(tok string) string {
	b, err := base64.URLEncoding.DecodeString(tok)
	if err != nil {
		return ""
	}
	return string(b)
}

func (s *Server) listObjectsV2(w http.ResponseWriter, r *http.Request, q url.Values) {
	prefix, delimiter := q.Get("prefix"), q.Get("delimiter")
	maxKeys, apiErr := parseMaxKeys(q)
	if apiErr != nil {
		s.writeError(w, r, apiErr)
		return
	}
	after := q.Get("start-after")
	if tok := q.Get("continuation-token"); tok != "" {
		after = decodeToken(tok)
		if after == "" && tok != encodeToken("") {
			s.writeError(w, r, &apiError{Code: "InvalidArgument", Status: http.StatusBadRequest, Message: "invalid continuation-token"})
			return
		}
	}
	entries, truncated, nextAfter, err := s.listCommon(prefix, delimiter, after, maxKeys)
	if err != nil {
		s.writeError(w, r, mapErr(err))
		return
	}
	urlEnc := q.Get("encoding-type") == "url"
	enc := func(v string) string {
		if urlEnc {
			return uriEncode(v, false)
		}
		return v
	}
	res := listBucketResultV2{
		Xmlns: s3NS, Name: s.cfg.Bucket,
		Prefix: enc(prefix), Delimiter: enc(delimiter),
		MaxKeys: maxKeys, IsTruncated: truncated,
		ContinuationToken: q.Get("continuation-token"),
		StartAfter:        enc(q.Get("start-after")),
	}
	if urlEnc {
		res.EncodingType = "url"
	}
	for _, e := range entries {
		if e.isPrefix {
			res.CommonPrefixes = append(res.CommonPrefixes, commonPrefix{Prefix: enc(e.key)})
		} else {
			res.Contents = append(res.Contents, contentsEntry{
				Key: enc(e.key), LastModified: iso8601(e.meta.ModTime),
				ETag: store.FormatETag(e.meta.ETag), Size: e.meta.Size, StorageClass: "STANDARD",
			})
		}
	}
	res.KeyCount = len(entries)
	if truncated {
		res.NextContinuationToken = encodeToken(nextAfter)
	}
	s.writeXML(w, http.StatusOK, res)
}

func (s *Server) listObjectsV1(w http.ResponseWriter, r *http.Request, q url.Values) {
	prefix, delimiter, marker := q.Get("prefix"), q.Get("delimiter"), q.Get("marker")
	maxKeys, apiErr := parseMaxKeys(q)
	if apiErr != nil {
		s.writeError(w, r, apiErr)
		return
	}
	entries, truncated, nextAfter, err := s.listCommon(prefix, delimiter, marker, maxKeys)
	if err != nil {
		s.writeError(w, r, mapErr(err))
		return
	}
	urlEnc := q.Get("encoding-type") == "url"
	enc := func(v string) string {
		if urlEnc {
			return uriEncode(v, false)
		}
		return v
	}
	res := listBucketResultV1{
		Xmlns: s3NS, Name: s.cfg.Bucket,
		Prefix: enc(prefix), Delimiter: enc(delimiter), Marker: enc(marker),
		MaxKeys: maxKeys, IsTruncated: truncated,
	}
	if urlEnc {
		res.EncodingType = "url"
	}
	for _, e := range entries {
		if e.isPrefix {
			res.CommonPrefixes = append(res.CommonPrefixes, commonPrefix{Prefix: enc(e.key)})
		} else {
			res.Contents = append(res.Contents, contentsEntry{
				Key: enc(e.key), LastModified: iso8601(e.meta.ModTime),
				ETag: store.FormatETag(e.meta.ETag), Size: e.meta.Size, StorageClass: "STANDARD",
			})
		}
	}
	if truncated {
		res.NextMarker = enc(nextAfter)
	}
	s.writeXML(w, http.StatusOK, res)
}

func (s *Server) listVersions(w http.ResponseWriter, r *http.Request, q url.Values) {
	prefix, delimiter := q.Get("prefix"), q.Get("delimiter")
	maxKeys, apiErr := parseMaxKeys(q)
	if apiErr != nil {
		s.writeError(w, r, apiErr)
		return
	}
	if q.Get("version-id-marker") != "" && q.Get("key-marker") == "" {
		s.writeError(w, r, &apiError{Code: "InvalidArgument", Status: http.StatusBadRequest, Message: "version-id-marker cannot be specified without key-marker"})
		return
	}
	entries, truncated, nextAfter, err := s.listCommon(prefix, delimiter, q.Get("key-marker"), maxKeys)
	if err != nil {
		s.writeError(w, r, mapErr(err))
		return
	}
	urlEnc := q.Get("encoding-type") == "url"
	enc := func(v string) string {
		if urlEnc {
			return uriEncode(v, false)
		}
		return v
	}
	res := listVersionsResult{
		Xmlns: s3NS, Name: s.cfg.Bucket, Prefix: enc(prefix),
		KeyMarker: enc(q.Get("key-marker")), VersionIDMarker: q.Get("version-id-marker"),
		Delimiter: enc(delimiter), MaxKeys: maxKeys, IsTruncated: truncated,
	}
	if urlEnc {
		res.EncodingType = "url"
	}
	for _, e := range entries {
		if e.isPrefix {
			res.CommonPrefixes = append(res.CommonPrefixes, commonPrefix{Prefix: enc(e.key)})
			continue
		}
		res.Versions = append(res.Versions, versionEntry{
			Key: enc(e.key), VersionID: "null", IsLatest: true,
			LastModified: iso8601(e.meta.ModTime), ETag: store.FormatETag(e.meta.ETag),
			Size: e.meta.Size, StorageClass: "STANDARD",
			Owner: owner{ID: "picos3", DisplayName: "picos3"},
		})
	}
	if truncated {
		res.NextKeyMarker = enc(nextAfter)
		res.NextVersionIDMarker = "null"
	}
	s.writeXML(w, http.StatusOK, res)
}

// ---- object level ----

func (s *Server) objectOp(w http.ResponseWriter, r *http.Request, auth *authInfo, key string) {
	q := r.URL.Query()
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		switch {
		case q.Has("uploadId"):
			s.listParts(w, r, q, key)
		case q.Has("acl"):
			if _, err := s.store.Stat(key); err != nil {
				s.writeError(w, r, mapErr(err))
				return
			}
			s.writeACL(w)
		case q.Has("tagging"):
			if _, err := s.store.Stat(key); err != nil {
				s.writeError(w, r, mapErr(err))
				return
			}
			s.writeXML(w, http.StatusOK, struct {
				XMLName xml.Name `xml:"Tagging"`
				Xmlns   string   `xml:"xmlns,attr"`
				TagSet  struct{} `xml:"TagSet"`
			}{Xmlns: s3NS})
		case q.Has("partNumber"):
			s.writeError(w, r, &apiError{Code: "NotImplemented", Status: http.StatusNotImplemented, Message: "GetObject partNumber is not supported"})
		case unknownObjectQuery(q, "GetObject", "HeadObject", "versionId", "response-content-type", "response-content-disposition", "response-cache-control", "response-content-language", "response-content-encoding", "response-expires"):
			s.writeError(w, r, &apiError{Code: "NotImplemented", Status: http.StatusNotImplemented, Message: "this object operation is not supported"})
		default:
			s.getObject(w, r, q, key)
		}
	case http.MethodPut:
		if apiErr := unsupportedWriteHeaders(r.Header); apiErr != nil {
			io.Copy(io.Discard, requestBody(r, auth))
			s.writeError(w, r, apiErr)
			return
		}
		switch {
		case q.Has("uploadId") && q.Has("partNumber"):
			s.putPart(w, r, auth, q, key)
		case q.Has("acl"), q.Has("tagging"):
			io.Copy(io.Discard, requestBody(r, auth))
			s.writeError(w, r, &apiError{Code: "NotImplemented", Status: http.StatusNotImplemented, Message: "object ACLs and tags are not supported"})
		case r.Header.Get("x-amz-copy-source") != "":
			s.copyObject(w, r, key)
		case unknownObjectQuery(q, "PutObject"):
			io.Copy(io.Discard, requestBody(r, auth))
			s.writeError(w, r, &apiError{Code: "NotImplemented", Status: http.StatusNotImplemented, Message: "this object operation is not supported"})
		default:
			s.putObject(w, r, auth, key)
		}
	case http.MethodPost:
		switch {
		case q.Has("uploads"):
			s.initiateMultipart(w, r, key)
		case q.Has("uploadId"):
			s.completeMultipart(w, r, auth, q, key)
		default:
			s.writeError(w, r, &apiError{Code: "MethodNotAllowed", Status: http.StatusMethodNotAllowed, Message: "method not allowed"})
		}
	case http.MethodDelete:
		switch {
		case q.Has("uploadId"):
			if err := s.store.AbortMultipartForKey(q.Get("uploadId"), key); err != nil {
				s.writeError(w, r, mapErr(err))
				return
			}
			w.WriteHeader(http.StatusNoContent)
		case q.Has("tagging"):
			s.writeError(w, r, &apiError{Code: "NotImplemented", Status: http.StatusNotImplemented, Message: "object tags are not supported"})
		case unknownObjectQuery(q, "DeleteObject", "versionId"):
			s.writeError(w, r, &apiError{Code: "NotImplemented", Status: http.StatusNotImplemented, Message: "this object operation is not supported"})
		default:
			s.deleteObject(w, r, q, key)
		}
	default:
		s.writeError(w, r, &apiError{Code: "MethodNotAllowed", Status: http.StatusMethodNotAllowed, Message: "method not allowed"})
	}
}

func unknownObjectQuery(q url.Values, xIDs ...string) bool {
	allowed := map[string]bool{
		"x-id":            true,
		"X-Amz-Algorithm": true, "X-Amz-Credential": true,
		"X-Amz-Date": true, "X-Amz-Expires": true,
		"X-Amz-SignedHeaders": true, "X-Amz-Signature": true,
		"X-Amz-Security-Token": true, "X-Amz-Content-Sha256": true,
	}
	allowedXID := map[string]bool{"": true}
	for _, value := range xIDs {
		if strings.HasPrefix(value, "response-") || value == "versionId" {
			allowed[value] = true
		} else {
			allowedXID[value] = true
		}
	}
	for key := range q {
		if !allowed[key] {
			return true
		}
	}
	return !allowedXID[q.Get("x-id")]
}

func unsupportedWriteHeaders(h http.Header) *apiError {
	if acl := h.Get("x-amz-acl"); acl != "" && acl != "private" && acl != "bucket-owner-full-control" {
		return &apiError{Code: "NotImplemented", Status: http.StatusNotImplemented, Message: "the requested ACL is not supported"}
	}
	if class := h.Get("x-amz-storage-class"); class != "" && class != "STANDARD" {
		return &apiError{Code: "NotImplemented", Status: http.StatusNotImplemented, Message: "only STANDARD storage class is supported"}
	}
	for name := range h {
		lower := strings.ToLower(name)
		switch {
		case lower == "x-amz-tagging",
			lower == "x-amz-tagging-directive",
			lower == "x-amz-website-redirect-location",
			strings.HasPrefix(lower, "x-amz-grant-"),
			strings.HasPrefix(lower, "x-amz-object-lock-"),
			strings.HasPrefix(lower, "x-amz-server-side-encryption"):
			return &apiError{Code: "NotImplemented", Status: http.StatusNotImplemented, Message: "the requested S3 object feature is not supported"}
		}
	}
	return nil
}

func (s *Server) getObject(w http.ResponseWriter, r *http.Request, q url.Values, key string) {
	if v := q.Get("versionId"); v != "" && v != "null" {
		s.writeError(w, r, &apiError{Code: "NoSuchVersion", Status: http.StatusNotFound, Message: "The specified version does not exist."})
		return
	}
	meta, f, err := s.store.Open(key)
	if err != nil {
		s.writeError(w, r, mapErr(err))
		return
	}
	defer f.Close()

	contentType := meta.ContentType
	if v := q.Get("response-content-type"); v != "" {
		contentType = v
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("ETag", store.FormatETag(meta.ETag))
	w.Header().Set("Accept-Ranges", "bytes")
	for name, value := range meta.Headers {
		w.Header().Set(name, value)
	}
	if strings.EqualFold(r.Header.Get("x-amz-checksum-mode"), "ENABLED") {
		for algo, value := range meta.Checksums {
			w.Header().Set("x-amz-checksum-"+algo, value)
		}
		if meta.ChecksumType != "" {
			w.Header().Set("x-amz-checksum-type", meta.ChecksumType)
		}
	}
	for param, header := range map[string]string{
		"response-content-disposition": "Content-Disposition",
		"response-cache-control":       "Cache-Control",
		"response-content-language":    "Content-Language",
		"response-content-encoding":    "Content-Encoding",
		"response-expires":             "Expires",
	} {
		if v := q.Get(param); v != "" {
			w.Header().Set(header, v)
		}
	}
	// ServeContent handles Range, If-Match/If-None-Match/If-(Un)Modified-Since,
	// HEAD, Content-Length, and Last-Modified.
	http.ServeContent(w, r, "", meta.ModTime, f)
}

func (s *Server) putObject(w http.ResponseWriter, r *http.Request, auth *authInfo, key string) {
	existing, _ := s.store.Stat(key)
	cond := store.PutCondition{}
	if inm := r.Header.Get("If-None-Match"); inm != "" {
		if inm != "*" {
			s.writeError(w, r, &apiError{Code: "InvalidArgument", Status: http.StatusBadRequest, Message: "If-None-Match for PutObject must be *"})
			return
		}
		cond.IfNoneMatch = true
	}
	if im := r.Header.Get("If-Match"); im != "" {
		cond.IfMatch = im
	}

	contentType := r.Header.Get("Content-Type")
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	var expectedMD5 []byte
	if v := r.Header.Get("Content-MD5"); v != "" {
		b, err := base64.StdEncoding.DecodeString(v)
		if err != nil || len(b) != 16 {
			s.writeError(w, r, &apiError{Code: "InvalidDigest", Status: http.StatusBadRequest, Message: "The Content-MD5 you specified is not valid."})
			return
		}
		expectedMD5 = b
	}
	// Cheap early rejection when the declared size alone busts the quota.
	if max := s.store.MaxSize(); max > 0 {
		var oldSize int64
		if existing != nil {
			oldSize = existing.Size
		}
		if dl := declaredLength(r, auth); dl > 0 && s.store.TotalUsed()-oldSize+dl > max {
			s.writeError(w, r, mapErr(store.ErrQuota))
			return
		}
	}

	body := requestBody(r, auth)
	meta, err := s.store.PutConditional(key, contentType, body, expectedMD5, body.Checksums(), objectHeaders(r.Header), cond)
	if err != nil {
		s.writeError(w, r, mapErr(err))
		return
	}
	w.Header().Set("ETag", store.FormatETag(meta.ETag))
	writeChecksumHeaders(w.Header(), meta.Checksums)
	w.WriteHeader(http.StatusOK)
}

// parseCopySource resolves an x-amz-copy-source header to (bucket, key).
func parseCopySource(v string) (string, string, string, error) {
	v, rawQuery, _ := strings.Cut(v, "?")
	versionID := ""
	if rawQuery != "" {
		if q, err := url.ParseQuery(rawQuery); err == nil {
			versionID = q.Get("versionId")
		}
	}
	if dec, err := url.PathUnescape(v); err == nil {
		v = dec
	}
	v = strings.TrimPrefix(v, "/")
	bucket, key, ok := strings.Cut(v, "/")
	if !ok || key == "" {
		return "", "", "", errors.New("invalid x-amz-copy-source")
	}
	return bucket, key, versionID, nil
}

func (s *Server) copyObject(w http.ResponseWriter, r *http.Request, dstKey string) {
	if r.Header.Get("x-amz-checksum-algorithm") != "" {
		s.writeError(w, r, &apiError{Code: "NotImplemented", Status: http.StatusNotImplemented, Message: "selecting a new checksum during CopyObject is not supported"})
		return
	}
	srcBucket, srcKey, versionID, err := parseCopySource(r.Header.Get("x-amz-copy-source"))
	if err != nil {
		s.writeError(w, r, &apiError{Code: "InvalidArgument", Status: http.StatusBadRequest, Message: err.Error()})
		return
	}
	if srcBucket != s.cfg.Bucket {
		s.writeError(w, r, &apiError{Code: "NoSuchBucket", Status: http.StatusNotFound, Message: "The specified bucket does not exist."})
		return
	}
	if versionID != "" && versionID != "null" {
		s.writeError(w, r, &apiError{Code: "NoSuchVersion", Status: http.StatusNotFound, Message: "The specified version does not exist."})
		return
	}
	srcMeta, f, err := s.store.Open(srcKey)
	if err != nil {
		s.writeError(w, r, mapErr(err))
		return
	}
	defer f.Close()
	if match := r.Header.Get("x-amz-copy-source-if-match"); match != "" && strings.Trim(match, "\"") != srcMeta.ETag {
		s.writeError(w, r, mapErr(store.ErrPrecondition))
		return
	}
	if none := r.Header.Get("x-amz-copy-source-if-none-match"); none == "*" || (none != "" && strings.Trim(none, "\"") == srcMeta.ETag) {
		s.writeError(w, r, mapErr(store.ErrPrecondition))
		return
	}
	contentType := srcMeta.ContentType
	headers := cloneHeaderMap(srcMeta.Headers)
	directive := strings.ToUpper(r.Header.Get("x-amz-metadata-directive"))
	if directive != "" && directive != "COPY" && directive != "REPLACE" {
		s.writeError(w, r, &apiError{Code: "InvalidArgument", Status: http.StatusBadRequest, Message: "invalid x-amz-metadata-directive"})
		return
	}
	if directive == "REPLACE" {
		contentType = r.Header.Get("Content-Type")
		if contentType == "" {
			contentType = "application/octet-stream"
		}
		headers = objectHeaders(r.Header)
	}
	meta, err := s.store.PutConditionalWithChecksumType(dstKey, contentType, f, nil, srcMeta.Checksums, srcMeta.ChecksumType, headers, store.PutCondition{})
	if err != nil {
		s.writeError(w, r, mapErr(err))
		return
	}
	res := copyObjectResult{
		Xmlns: s3NS, ETag: store.FormatETag(meta.ETag), LastModified: iso8601(meta.ModTime),
	}
	setCopyChecksumFields(&res, meta.Checksums)
	s.writeXML(w, http.StatusOK, res)
}

func (s *Server) deleteObject(w http.ResponseWriter, r *http.Request, q url.Values, key string) {
	if v := q.Get("versionId"); v != "" && v != "null" {
		s.writeError(w, r, &apiError{Code: "NoSuchVersion", Status: http.StatusNotFound, Message: "The specified version does not exist."})
		return
	}
	if err := s.store.Delete(key); err != nil {
		s.writeError(w, r, mapErr(err))
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) batchDelete(w http.ResponseWriter, r *http.Request, auth *authInfo) {
	body, err := io.ReadAll(io.LimitReader(requestBody(r, auth), maxXMLBody))
	if err != nil {
		s.writeError(w, r, mapErr(err))
		return
	}
	if apiErr := validateContentMD5(body, r.Header.Get("Content-MD5"), true); apiErr != nil {
		s.writeError(w, r, apiErr)
		return
	}
	var req deleteRequest
	if err := xml.Unmarshal(body, &req); err != nil || req.XMLName.Local != "Delete" || len(req.Objects) == 0 {
		s.writeError(w, r, &apiError{Code: "MalformedXML", Status: http.StatusBadRequest, Message: "The XML you provided was not well-formed"})
		return
	}
	res := deleteResult{Xmlns: s3NS}
	if len(req.Objects) > 1000 {
		s.writeError(w, r, &apiError{Code: "InvalidRequest", Status: http.StatusBadRequest, Message: "DeleteObjects supports at most 1000 objects per request"})
		return
	}
	for _, obj := range req.Objects {
		if obj.VersionID != "" && obj.VersionID != "null" {
			res.Errors = append(res.Errors, deleteErrEntry{Key: obj.Key, VersionID: obj.VersionID, Code: "NoSuchVersion", Message: "The specified version does not exist."})
			continue
		}
		if err := s.store.Delete(obj.Key); err != nil {
			ae := mapErr(err)
			res.Errors = append(res.Errors, deleteErrEntry{Key: obj.Key, VersionID: obj.VersionID, Code: ae.Code, Message: ae.Message})
		} else if !req.Quiet {
			res.Deleted = append(res.Deleted, deletedEntry{Key: obj.Key, VersionID: obj.VersionID})
		}
	}
	s.writeXML(w, http.StatusOK, res)
}

// ---- multipart ----

func (s *Server) initiateMultipart(w http.ResponseWriter, r *http.Request, key string) {
	if apiErr := unsupportedWriteHeaders(r.Header); apiErr != nil {
		s.writeError(w, r, apiErr)
		return
	}
	contentType := r.Header.Get("Content-Type")
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	algorithm := strings.ToLower(r.Header.Get("x-amz-checksum-algorithm"))
	switch algorithm {
	case "", "crc32", "crc32c", "crc64nvme", "sha1", "sha256":
	default:
		s.writeError(w, r, &apiError{Code: "InvalidRequest", Status: http.StatusBadRequest, Message: "unsupported multipart checksum algorithm"})
		return
	}
	checksumType := strings.ToUpper(r.Header.Get("x-amz-checksum-type"))
	if algorithm != "" && checksumType == "" {
		if algorithm == "crc64nvme" {
			checksumType = "FULL_OBJECT"
		} else {
			checksumType = "COMPOSITE"
		}
	}
	if checksumType != "" && checksumType != "FULL_OBJECT" && checksumType != "COMPOSITE" {
		s.writeError(w, r, &apiError{Code: "InvalidRequest", Status: http.StatusBadRequest, Message: "invalid multipart checksum type"})
		return
	}
	id, err := s.store.CreateMultipartWithOptions(key, contentType, algorithm, checksumType, objectHeaders(r.Header))
	if err != nil {
		s.writeError(w, r, mapErr(err))
		return
	}
	s.writeXML(w, http.StatusOK, initiateMultipartUploadResult{
		Xmlns: s3NS, Bucket: s.cfg.Bucket, Key: key, UploadID: id,
	})
}

type copyPartResult struct {
	XMLName           xml.Name `xml:"CopyPartResult"`
	Xmlns             string   `xml:"xmlns,attr"`
	ETag              string   `xml:"ETag"`
	LastModified      string   `xml:"LastModified"`
	ChecksumCRC32     string   `xml:"ChecksumCRC32,omitempty"`
	ChecksumCRC32C    string   `xml:"ChecksumCRC32C,omitempty"`
	ChecksumCRC64NVME string   `xml:"ChecksumCRC64NVME,omitempty"`
	ChecksumSHA1      string   `xml:"ChecksumSHA1,omitempty"`
	ChecksumSHA256    string   `xml:"ChecksumSHA256,omitempty"`
}

func (s *Server) putPart(w http.ResponseWriter, r *http.Request, auth *authInfo, q url.Values, key string) {
	partNum, err := strconv.Atoi(q.Get("partNumber"))
	if err != nil {
		s.writeError(w, r, &apiError{Code: "InvalidArgument", Status: http.StatusBadRequest, Message: "invalid partNumber"})
		return
	}
	if src := r.Header.Get("x-amz-copy-source"); src != "" { // UploadPartCopy
		srcBucket, srcKey, versionID, err := parseCopySource(src)
		if err != nil || srcBucket != s.cfg.Bucket {
			s.writeError(w, r, &apiError{Code: "InvalidArgument", Status: http.StatusBadRequest, Message: "invalid x-amz-copy-source"})
			return
		}
		if versionID != "" && versionID != "null" {
			s.writeError(w, r, &apiError{Code: "NoSuchVersion", Status: http.StatusNotFound, Message: "The specified version does not exist."})
			return
		}
		meta, f, err := s.store.Open(srcKey)
		if err != nil {
			s.writeError(w, r, mapErr(err))
			return
		}
		defer f.Close()
		var reader io.Reader = f
		if rng := r.Header.Get("x-amz-copy-source-range"); rng != "" {
			var start, end int64
			if _, err := fmtSscanfRange(rng, &start, &end); err != nil || start > end || end >= meta.Size {
				s.writeError(w, r, &apiError{Code: "InvalidRange", Status: http.StatusRequestedRangeNotSatisfiable, Message: "invalid x-amz-copy-source-range"})
				return
			}
			reader = io.NewSectionReader(f.(io.ReaderAt), start, end-start+1)
		}
		etag, sums, err := s.store.PutPartForKeyWithChecksums(q.Get("uploadId"), key, partNum, reader, nil, nil)
		if err != nil {
			s.writeError(w, r, mapErr(err))
			return
		}
		res := copyPartResult{Xmlns: s3NS, ETag: store.FormatETag(etag), LastModified: iso8601(time.Now())}
		res.ChecksumCRC32 = sums["crc32"]
		res.ChecksumCRC32C = sums["crc32c"]
		res.ChecksumCRC64NVME = sums["crc64nvme"]
		res.ChecksumSHA1 = sums["sha1"]
		res.ChecksumSHA256 = sums["sha256"]
		s.writeXML(w, http.StatusOK, res)
		return
	}
	body := requestBody(r, auth)
	expectedMD5, apiErr := decodeContentMD5(r.Header.Get("Content-MD5"))
	if apiErr != nil {
		s.writeError(w, r, apiErr)
		return
	}
	etag, sums, err := s.store.PutPartForKeyWithChecksums(q.Get("uploadId"), key, partNum, body, expectedMD5, body.Checksums())
	if err != nil {
		s.writeError(w, r, mapErr(err))
		return
	}
	w.Header().Set("ETag", store.FormatETag(etag))
	writeChecksumHeaders(w.Header(), sums)
	w.WriteHeader(http.StatusOK)
}

func fmtSscanfRange(rng string, start, end *int64) (int, error) {
	rng = strings.TrimPrefix(rng, "bytes=")
	a, b, ok := strings.Cut(rng, "-")
	if !ok {
		return 0, errors.New("bad range")
	}
	var err error
	if *start, err = strconv.ParseInt(a, 10, 64); err != nil {
		return 0, err
	}
	if *end, err = strconv.ParseInt(b, 10, 64); err != nil {
		return 0, err
	}
	return 2, nil
}

func (s *Server) completeMultipart(w http.ResponseWriter, r *http.Request, auth *authInfo, q url.Values, key string) {
	body, err := io.ReadAll(io.LimitReader(requestBodyMode(r, auth, false), maxXMLBody))
	if err != nil {
		s.writeError(w, r, mapErr(err))
		return
	}
	if apiErr := validateContentMD5(body, r.Header.Get("Content-MD5"), false); apiErr != nil {
		s.writeError(w, r, apiErr)
		return
	}
	var req completeMultipartUpload
	if err := xml.Unmarshal(body, &req); err != nil || req.XMLName.Local != "CompleteMultipartUpload" {
		s.writeError(w, r, &apiError{Code: "MalformedXML", Status: http.StatusBadRequest, Message: "The XML you provided was not well-formed"})
		return
	}
	parts := make([]store.CompletePart, len(req.Parts))
	for i, p := range req.Parts {
		parts[i] = store.CompletePart{
			Number: p.PartNumber, ETag: p.ETag,
			Checksums: map[string]string{
				"crc32": p.ChecksumCRC32, "crc32c": p.ChecksumCRC32C,
				"crc64nvme": p.ChecksumCRC64NVME, "sha1": p.ChecksumSHA1,
				"sha256": p.ChecksumSHA256,
			},
		}
	}
	meta, err := s.store.CompleteMultipartForKey(q.Get("uploadId"), key, parts, checksumHeaderValues(r.Header))
	if err != nil {
		s.writeError(w, r, mapErr(err))
		return
	}
	res := completeMultipartUploadResult{
		Xmlns:    s3NS,
		Location: "/" + s.cfg.Bucket + "/" + key,
		Bucket:   s.cfg.Bucket, Key: key, ETag: store.FormatETag(meta.ETag),
	}
	setCompleteChecksumFields(&res, meta.Checksums)
	res.ChecksumType = meta.ChecksumType
	s.writeXML(w, http.StatusOK, res)
}

func validateContentMD5(body []byte, encoded string, required bool) *apiError {
	if encoded == "" {
		if required {
			return &apiError{Code: "InvalidRequest", Status: http.StatusBadRequest, Message: "Content-MD5 is required for this request"}
		}
		return nil
	}
	want, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(want) != md5.Size {
		return &apiError{Code: "InvalidDigest", Status: http.StatusBadRequest, Message: "The Content-MD5 you specified is not valid."}
	}
	got := md5.Sum(body)
	if subtle.ConstantTimeCompare(want, got[:]) != 1 {
		return &apiError{Code: "BadDigest", Status: http.StatusBadRequest, Message: "The Content-MD5 you specified did not match what we received."}
	}
	return nil
}

func decodeContentMD5(encoded string) ([]byte, *apiError) {
	if encoded == "" {
		return nil, nil
	}
	want, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(want) != md5.Size {
		return nil, &apiError{Code: "InvalidDigest", Status: http.StatusBadRequest, Message: "The Content-MD5 you specified is not valid."}
	}
	return want, nil
}

func (s *Server) listParts(w http.ResponseWriter, r *http.Request, q url.Values, key string) {
	storedKey, parts, err := s.store.ListPartsForKey(q.Get("uploadId"), key)
	if err != nil {
		s.writeError(w, r, mapErr(err))
		return
	}
	marker, apiErr := parseBoundedInt(q.Get("part-number-marker"), 0, 10000, 0, "part-number-marker")
	if apiErr != nil {
		s.writeError(w, r, apiErr)
		return
	}
	maxParts, apiErr := parseBoundedInt(q.Get("max-parts"), 0, 1000, 1000, "max-parts")
	if apiErr != nil {
		s.writeError(w, r, apiErr)
		return
	}
	filtered := parts[:0]
	for _, part := range parts {
		if part.Number > marker {
			filtered = append(filtered, part)
		}
	}
	truncated := len(filtered) > maxParts
	if truncated {
		filtered = filtered[:maxParts]
	}
	res := listPartsResult{
		Xmlns: s3NS, Bucket: s.cfg.Bucket, Key: storedKey,
		UploadID: q.Get("uploadId"), PartNumberMarker: marker,
		MaxParts: maxParts, Truncated: truncated,
	}
	for _, p := range filtered {
		entry := partEntry{
			PartNumber: p.Number, LastModified: iso8601(p.ModTime),
			ETag: store.FormatETag(p.ETag), Size: p.Size,
		}
		setPartChecksumFields(&entry, p.Checksums)
		res.Parts = append(res.Parts, entry)
	}
	if truncated && len(filtered) > 0 {
		res.NextPartNumberMarker = filtered[len(filtered)-1].Number
	}
	s.writeXML(w, http.StatusOK, res)
}

func (s *Server) listUploads(w http.ResponseWriter, r *http.Request) {
	uploads, err := s.store.ListUploads()
	if err != nil {
		s.writeError(w, r, mapErr(err))
		return
	}
	q := r.URL.Query()
	maxUploads, apiErr := parseBoundedInt(q.Get("max-uploads"), 1, 1000, 1000, "max-uploads")
	if apiErr != nil {
		s.writeError(w, r, apiErr)
		return
	}
	prefix, delimiter := q.Get("prefix"), q.Get("delimiter")
	keyMarker, uploadMarker := q.Get("key-marker"), q.Get("upload-id-marker")
	if uploadMarker != "" && keyMarker == "" {
		s.writeError(w, r, &apiError{Code: "InvalidArgument", Status: http.StatusBadRequest, Message: "upload-id-marker requires key-marker"})
		return
	}
	urlEnc := q.Get("encoding-type") == "url"
	enc := func(v string) string {
		if urlEnc {
			return uriEncode(v, false)
		}
		return v
	}
	res := listMultipartUploadsResult{
		Xmlns: s3NS, Bucket: s.cfg.Bucket, Prefix: enc(prefix), Delimiter: enc(delimiter),
		KeyMarker: enc(keyMarker), UploadIDMarker: uploadMarker, MaxUploads: maxUploads,
	}
	if urlEnc {
		res.EncodingType = "url"
	}
	seenPrefix := map[string]bool{}
	count := 0
	var lastKey, lastID string
	pastMarker := keyMarker == ""
	for _, u := range uploads {
		if !pastMarker {
			switch {
			case u.Key < keyMarker:
				continue
			case u.Key > keyMarker:
				pastMarker = true
			case uploadMarker == "":
				continue
			case u.ID == uploadMarker:
				pastMarker = true
				continue
			default:
				// Uploads for a key are ordered by initiation time, not by
				// their opaque upload IDs. Continue until the exact marker
				// returned by the previous page is seen.
				continue
			}
		}
		if !strings.HasPrefix(u.Key, prefix) {
			continue
		}
		if delimiter != "" {
			rest := strings.TrimPrefix(u.Key, prefix)
			if idx := strings.Index(rest, delimiter); idx >= 0 {
				cp := u.Key[:len(prefix)+idx+len(delimiter)]
				if seenPrefix[cp] {
					lastKey, lastID = u.Key, u.ID
					continue
				}
				if count >= maxUploads {
					res.IsTruncated = true
					break
				}
				seenPrefix[cp] = true
				res.CommonPrefixes = append(res.CommonPrefixes, commonPrefix{Prefix: enc(cp)})
				count++
				lastKey, lastID = u.Key, u.ID
				continue
			}
		}
		if count >= maxUploads {
			res.IsTruncated = true
			break
		}
		who := owner{ID: "picos3", DisplayName: "picos3"}
		res.Uploads = append(res.Uploads, uploadEntry{
			Key: enc(u.Key), UploadID: u.ID, Initiated: iso8601(u.Initiated),
			Initiator: who, Owner: who, StorageClass: "STANDARD",
		})
		count++
		lastKey, lastID = u.Key, u.ID
	}
	if res.IsTruncated {
		res.NextKeyMarker = enc(lastKey)
		res.NextUploadIDMarker = lastID
	}
	s.writeXML(w, http.StatusOK, res)
}

func parseBoundedInt(value string, min, max, def int, name string) (int, *apiError) {
	if value == "" {
		return def, nil
	}
	n, err := strconv.Atoi(value)
	if err != nil || n < min || n > max {
		return 0, &apiError{Code: "InvalidArgument", Status: http.StatusBadRequest, Message: name + " is out of range"}
	}
	return n, nil
}

func checksumHeaderValues(h http.Header) map[string]string {
	out := map[string]string{}
	for algo := range checksumAlgos {
		if value := h.Get("x-amz-checksum-" + algo); value != "" {
			out[algo] = value
		}
	}
	return out
}

func writeChecksumHeaders(h http.Header, sums map[string]string) {
	for algo, value := range sums {
		if value != "" {
			h.Set("x-amz-checksum-"+algo, value)
		}
	}
}

func setCompleteChecksumFields(res *completeMultipartUploadResult, sums map[string]string) {
	res.ChecksumCRC32 = sums["crc32"]
	res.ChecksumCRC32C = sums["crc32c"]
	res.ChecksumCRC64NVME = sums["crc64nvme"]
	res.ChecksumSHA1 = sums["sha1"]
	res.ChecksumSHA256 = sums["sha256"]
}

func setCopyChecksumFields(res *copyObjectResult, sums map[string]string) {
	res.ChecksumCRC32 = sums["crc32"]
	res.ChecksumCRC32C = sums["crc32c"]
	res.ChecksumCRC64NVME = sums["crc64nvme"]
	res.ChecksumSHA1 = sums["sha1"]
	res.ChecksumSHA256 = sums["sha256"]
}

func setPartChecksumFields(entry *partEntry, sums map[string]string) {
	entry.ChecksumCRC32 = sums["crc32"]
	entry.ChecksumCRC32C = sums["crc32c"]
	entry.ChecksumCRC64NVME = sums["crc64nvme"]
	entry.ChecksumSHA1 = sums["sha1"]
	entry.ChecksumSHA256 = sums["sha256"]
}

func objectHeaders(h http.Header) map[string]string {
	out := map[string]string{}
	for _, name := range []string{
		"Cache-Control", "Content-Disposition", "Content-Language", "Expires",
	} {
		if value := h.Get(name); value != "" {
			out[name] = value
		}
	}
	if value := h.Get("Content-Encoding"); value != "" {
		var encodings []string
		for _, encoding := range strings.Split(value, ",") {
			encoding = strings.TrimSpace(encoding)
			if encoding != "" && !strings.EqualFold(encoding, "aws-chunked") {
				encodings = append(encodings, encoding)
			}
		}
		if len(encodings) > 0 {
			out["Content-Encoding"] = strings.Join(encodings, ", ")
		}
	}
	for name, values := range h {
		if strings.HasPrefix(strings.ToLower(name), "x-amz-meta-") && len(values) > 0 {
			out[http.CanonicalHeaderKey(name)] = strings.Join(values, ",")
		}
	}
	return out
}

func cloneHeaderMap(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for key, value := range in {
		out[key] = value
	}
	return out
}
