// Package server implements the S3-compatible HTTP API over a store.Store.
package server

import (
	"crypto/rand"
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
	status int
	bytes  int64
}

func (sr *statusRecorder) WriteHeader(code int) {
	sr.status = code
	sr.ResponseWriter.WriteHeader(code)
}

func (sr *statusRecorder) Write(p []byte) (int, error) {
	n, err := sr.ResponseWriter.Write(p)
	sr.bytes += int64(n)
	return n, err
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
		case r.URL.Path == "/healthz" && s.cfg.Bucket != "healthz":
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
	case errors.Is(err, errSHA256Mismatch):
		return &apiError{Code: "XAmzContentSHA256Mismatch", Status: http.StatusBadRequest, Message: err.Error()}
	case errors.Is(err, errChunkSignature):
		return errSignatureMismatch()
	case errors.As(err, &bce):
		return &apiError{Code: "BadDigest", Status: http.StatusBadRequest, Message: err.Error()}
	case errors.Is(err, syscall.ENOSPC), errors.Is(err, syscall.EDQUOT):
		// A full disk is not retryable the way a 500 is.
		return &apiError{Code: "InsufficientStorage", Status: http.StatusInsufficientStorage,
			Message: "The storage volume is full."}
	default:
		return &apiError{Code: "InternalError", Status: http.StatusInternalServerError, Message: err.Error()}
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
		switch {
		case q.Has("versioning"):
			body, _ := io.ReadAll(io.LimitReader(requestBody(r, auth), maxXMLBody))
			if strings.Contains(string(body), "Enabled") {
				s.writeError(w, r, &apiError{Code: "NotImplemented", Status: http.StatusNotImplemented, Message: "picos3 does not support versioning"})
				return
			}
			w.WriteHeader(http.StatusOK)
		case q.Has("acl"), q.Has("tagging"), q.Has("lifecycle"), q.Has("cors"):
			io.Copy(io.Discard, requestBody(r, auth)) // accepted and ignored
			w.WriteHeader(http.StatusOK)
		default: // CreateBucket for our bucket: idempotent success
			w.Header().Set("Location", "/"+s.cfg.Bucket)
			w.WriteHeader(http.StatusOK)
		}
	case http.MethodDelete:
		if q.Has("tagging") || q.Has("cors") || q.Has("lifecycle") {
			w.WriteHeader(http.StatusNoContent)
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
		s.listObjectsV1(w, r, q)
	}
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

func parseMaxKeys(q url.Values) int {
	if v := q.Get("max-keys"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 && n <= 1000 {
			return n
		}
	}
	return 1000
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
	maxKeys := parseMaxKeys(q)
	after := q.Get("start-after")
	if tok := q.Get("continuation-token"); tok != "" {
		after = decodeToken(tok)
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
	maxKeys := parseMaxKeys(q)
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
	prefix := q.Get("prefix")
	maxKeys := parseMaxKeys(q)
	entries, truncated, _, err := s.listCommon(prefix, "", q.Get("key-marker"), maxKeys)
	if err != nil {
		s.writeError(w, r, mapErr(err))
		return
	}
	res := listVersionsResult{
		Xmlns: s3NS, Name: s.cfg.Bucket, Prefix: prefix,
		KeyMarker: q.Get("key-marker"), MaxKeys: maxKeys, IsTruncated: truncated,
	}
	for _, e := range entries {
		res.Versions = append(res.Versions, versionEntry{
			Key: e.key, VersionID: "null", IsLatest: true,
			LastModified: iso8601(e.meta.ModTime), ETag: store.FormatETag(e.meta.ETag),
			Size: e.meta.Size, StorageClass: "STANDARD",
			Owner: owner{ID: "picos3", DisplayName: "picos3"},
		})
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
			s.listParts(w, r, q)
		case q.Has("acl"):
			s.writeACL(w)
		case q.Has("tagging"):
			s.writeXML(w, http.StatusOK, struct {
				XMLName xml.Name `xml:"Tagging"`
				Xmlns   string   `xml:"xmlns,attr"`
				TagSet  struct{} `xml:"TagSet"`
			}{Xmlns: s3NS})
		default:
			s.getObject(w, r, q, key)
		}
	case http.MethodPut:
		switch {
		case q.Has("uploadId") && q.Has("partNumber"):
			s.putPart(w, r, auth, q, key)
		case q.Has("acl"), q.Has("tagging"):
			io.Copy(io.Discard, requestBody(r, auth))
			w.WriteHeader(http.StatusOK)
		case r.Header.Get("x-amz-copy-source") != "":
			s.copyObject(w, r, key)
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
			if err := s.store.AbortMultipart(q.Get("uploadId")); err != nil {
				s.writeError(w, r, mapErr(err))
				return
			}
			w.WriteHeader(http.StatusNoContent)
		case q.Has("tagging"):
			w.WriteHeader(http.StatusNoContent)
		default:
			s.deleteObject(w, r, q, key)
		}
	default:
		s.writeError(w, r, &apiError{Code: "MethodNotAllowed", Status: http.StatusMethodNotAllowed, Message: "method not allowed"})
	}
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
	if r.Header.Get("If-None-Match") == "*" && existing != nil {
		s.writeError(w, r, &apiError{Code: "PreconditionFailed", Status: http.StatusPreconditionFailed, Message: "At least one of the pre-conditions you specified did not hold"})
		return
	}
	if im := r.Header.Get("If-Match"); im != "" {
		if existing == nil || strings.Trim(im, "\"") != existing.ETag {
			s.writeError(w, r, &apiError{Code: "PreconditionFailed", Status: http.StatusPreconditionFailed, Message: "At least one of the pre-conditions you specified did not hold"})
			return
		}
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
		if dl := declaredLength(r, auth); dl > 0 && s.store.Used()-oldSize+dl > max {
			s.writeError(w, r, mapErr(store.ErrQuota))
			return
		}
	}

	meta, err := s.store.Put(key, contentType, requestBody(r, auth), expectedMD5)
	if err != nil {
		s.writeError(w, r, mapErr(err))
		return
	}
	w.Header().Set("ETag", store.FormatETag(meta.ETag))
	w.WriteHeader(http.StatusOK)
}

// parseCopySource resolves an x-amz-copy-source header to (bucket, key).
func parseCopySource(v string) (string, string, error) {
	v, _, _ = strings.Cut(v, "?") // drop ?versionId=...
	if dec, err := url.PathUnescape(v); err == nil {
		v = dec
	}
	v = strings.TrimPrefix(v, "/")
	bucket, key, ok := strings.Cut(v, "/")
	if !ok || key == "" {
		return "", "", errors.New("invalid x-amz-copy-source")
	}
	return bucket, key, nil
}

func (s *Server) copyObject(w http.ResponseWriter, r *http.Request, dstKey string) {
	srcBucket, srcKey, err := parseCopySource(r.Header.Get("x-amz-copy-source"))
	if err != nil {
		s.writeError(w, r, &apiError{Code: "InvalidArgument", Status: http.StatusBadRequest, Message: err.Error()})
		return
	}
	if srcBucket != s.cfg.Bucket {
		s.writeError(w, r, &apiError{Code: "NoSuchBucket", Status: http.StatusNotFound, Message: "The specified bucket does not exist."})
		return
	}
	srcMeta, f, err := s.store.Open(srcKey)
	if err != nil {
		s.writeError(w, r, mapErr(err))
		return
	}
	defer f.Close()
	contentType := srcMeta.ContentType
	if strings.EqualFold(r.Header.Get("x-amz-metadata-directive"), "REPLACE") && r.Header.Get("Content-Type") != "" {
		contentType = r.Header.Get("Content-Type")
	}
	meta, err := s.store.Put(dstKey, contentType, f, nil)
	if err != nil {
		s.writeError(w, r, mapErr(err))
		return
	}
	s.writeXML(w, http.StatusOK, copyObjectResult{
		Xmlns: s3NS, ETag: store.FormatETag(meta.ETag), LastModified: iso8601(meta.ModTime),
	})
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
	var req deleteRequest
	if err := xml.Unmarshal(body, &req); err != nil {
		s.writeError(w, r, &apiError{Code: "MalformedXML", Status: http.StatusBadRequest, Message: "The XML you provided was not well-formed"})
		return
	}
	res := deleteResult{Xmlns: s3NS}
	for _, obj := range req.Objects {
		if err := s.store.Delete(obj.Key); err != nil {
			ae := mapErr(err)
			res.Errors = append(res.Errors, deleteErrEntry{Key: obj.Key, Code: ae.Code, Message: ae.Message})
		} else if !req.Quiet {
			res.Deleted = append(res.Deleted, deletedEntry{Key: obj.Key})
		}
	}
	s.writeXML(w, http.StatusOK, res)
}

// ---- multipart ----

func (s *Server) initiateMultipart(w http.ResponseWriter, r *http.Request, key string) {
	contentType := r.Header.Get("Content-Type")
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	id, err := s.store.CreateMultipart(key, contentType)
	if err != nil {
		s.writeError(w, r, mapErr(err))
		return
	}
	s.writeXML(w, http.StatusOK, initiateMultipartUploadResult{
		Xmlns: s3NS, Bucket: s.cfg.Bucket, Key: key, UploadID: id,
	})
}

type copyPartResult struct {
	XMLName      xml.Name `xml:"CopyPartResult"`
	Xmlns        string   `xml:"xmlns,attr"`
	ETag         string   `xml:"ETag"`
	LastModified string   `xml:"LastModified"`
}

func (s *Server) putPart(w http.ResponseWriter, r *http.Request, auth *authInfo, q url.Values, key string) {
	partNum, err := strconv.Atoi(q.Get("partNumber"))
	if err != nil {
		s.writeError(w, r, &apiError{Code: "InvalidArgument", Status: http.StatusBadRequest, Message: "invalid partNumber"})
		return
	}
	if src := r.Header.Get("x-amz-copy-source"); src != "" { // UploadPartCopy
		srcBucket, srcKey, err := parseCopySource(src)
		if err != nil || srcBucket != s.cfg.Bucket {
			s.writeError(w, r, &apiError{Code: "InvalidArgument", Status: http.StatusBadRequest, Message: "invalid x-amz-copy-source"})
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
		etag, err := s.store.PutPart(q.Get("uploadId"), partNum, reader)
		if err != nil {
			s.writeError(w, r, mapErr(err))
			return
		}
		s.writeXML(w, http.StatusOK, copyPartResult{Xmlns: s3NS, ETag: store.FormatETag(etag), LastModified: iso8601(time.Now())})
		return
	}
	etag, err := s.store.PutPart(q.Get("uploadId"), partNum, requestBody(r, auth))
	if err != nil {
		s.writeError(w, r, mapErr(err))
		return
	}
	w.Header().Set("ETag", store.FormatETag(etag))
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
	body, err := io.ReadAll(io.LimitReader(requestBody(r, auth), maxXMLBody))
	if err != nil {
		s.writeError(w, r, mapErr(err))
		return
	}
	var req completeMultipartUpload
	if err := xml.Unmarshal(body, &req); err != nil {
		s.writeError(w, r, &apiError{Code: "MalformedXML", Status: http.StatusBadRequest, Message: "The XML you provided was not well-formed"})
		return
	}
	parts := make([]store.CompletePart, len(req.Parts))
	for i, p := range req.Parts {
		parts[i] = store.CompletePart{Number: p.PartNumber, ETag: p.ETag}
	}
	meta, err := s.store.CompleteMultipart(q.Get("uploadId"), parts)
	if err != nil {
		s.writeError(w, r, mapErr(err))
		return
	}
	s.writeXML(w, http.StatusOK, completeMultipartUploadResult{
		Xmlns:    s3NS,
		Location: "/" + s.cfg.Bucket + "/" + key,
		Bucket:   s.cfg.Bucket, Key: key, ETag: store.FormatETag(meta.ETag),
	})
}

func (s *Server) listParts(w http.ResponseWriter, r *http.Request, q url.Values) {
	key, parts, err := s.store.ListParts(q.Get("uploadId"))
	if err != nil {
		s.writeError(w, r, mapErr(err))
		return
	}
	res := listPartsResult{
		Xmlns: s3NS, Bucket: s.cfg.Bucket, Key: key,
		UploadID: q.Get("uploadId"), MaxParts: 1000,
	}
	for _, p := range parts {
		res.Parts = append(res.Parts, partEntry{
			PartNumber: p.Number, LastModified: iso8601(p.ModTime),
			ETag: store.FormatETag(p.ETag), Size: p.Size,
		})
	}
	s.writeXML(w, http.StatusOK, res)
}

func (s *Server) listUploads(w http.ResponseWriter, r *http.Request) {
	uploads, err := s.store.ListUploads()
	if err != nil {
		s.writeError(w, r, mapErr(err))
		return
	}
	res := listMultipartUploadsResult{Xmlns: s3NS, Bucket: s.cfg.Bucket}
	for _, u := range uploads {
		res.Uploads = append(res.Uploads, uploadEntry{Key: u.Key, UploadID: u.ID, Initiated: iso8601(u.Initiated)})
	}
	s.writeXML(w, http.StatusOK, res)
}
