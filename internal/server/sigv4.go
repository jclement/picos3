package server

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// AWS Signature Version 4 verification: header auth, presigned query auth,
// and the aws-chunked streaming payload variants.

const (
	algorithm       = "AWS4-HMAC-SHA256"
	unsignedPayload = "UNSIGNED-PAYLOAD"

	streamingSigned          = "STREAMING-AWS4-HMAC-SHA256-PAYLOAD"
	streamingSignedTrailer   = "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER"
	streamingUnsignedTrailer = "STREAMING-UNSIGNED-PAYLOAD-TRAILER"

	maxClockSkew = 15 * time.Minute
	amzDateFmt   = "20060102T150405Z"
)

var emptySHA256 = hexSHA256(nil)

// authInfo carries what the request handlers need after signature checks.
type authInfo struct {
	payloadHash string // value of x-amz-content-sha256 (or UNSIGNED-PAYLOAD)
	readOnly    bool   // authenticated with the read-only credential
	// Populated for the streaming (aws-chunked) payload variants:
	signingKey []byte
	amzDate    string
	scope      string
	seedSig    string
}

func (a *authInfo) isStreaming() bool {
	return strings.HasPrefix(a.payloadHash, "STREAMING-")
}

// verifyRequest authenticates r via SigV4 headers or presigned query params.
func (s *Server) verifyRequest(r *http.Request) (*authInfo, *apiError) {
	if r.Header.Get("Authorization") != "" {
		return s.verifyHeaderAuth(r)
	}
	if r.URL.Query().Get("X-Amz-Algorithm") != "" {
		return s.verifyPresigned(r)
	}
	return nil, errAccessDenied("missing authentication")
}

type credential struct {
	accessKey string
	date      string
	region    string
	service   string
}

func parseCredential(v string) (*credential, error) {
	parts := strings.Split(v, "/")
	if len(parts) != 5 || parts[4] != "aws4_request" {
		return nil, fmt.Errorf("malformed credential scope")
	}
	return &credential{accessKey: parts[0], date: parts[1], region: parts[2], service: parts[3]}, nil
}

func (c *credential) scope() string {
	return strings.Join([]string{c.date, c.region, c.service, "aws4_request"}, "/")
}

func (s *Server) verifyHeaderAuth(r *http.Request) (*authInfo, *apiError) {
	authz := r.Header.Get("Authorization")
	rest, ok := strings.CutPrefix(authz, algorithm+" ")
	if !ok {
		return nil, errAccessDenied("unsupported authorization scheme")
	}
	fields := map[string]string{}
	for _, part := range strings.Split(rest, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			return nil, errAuthMalformed("malformed Authorization header")
		}
		fields[k] = v
	}
	cred, err := parseCredential(fields["Credential"])
	if err != nil {
		return nil, errAuthMalformed(err.Error())
	}
	secret, readOnly, apiErr := s.resolveCredential(cred)
	if apiErr != nil {
		return nil, apiErr
	}
	gotSig := fields["Signature"]
	signedHeaders := strings.Split(strings.ToLower(fields["SignedHeaders"]), ";")
	if gotSig == "" || !validSignedHeaders(signedHeaders) {
		return nil, errAuthMalformed("missing Signature or SignedHeaders")
	}

	amzDate := r.Header.Get("x-amz-date")
	if amzDate == "" {
		if d, err := http.ParseTime(r.Header.Get("Date")); err == nil {
			amzDate = d.UTC().Format(amzDateFmt)
		}
	}
	if apiErr := checkDate(amzDate, cred.date, time.Now()); apiErr != nil {
		return nil, apiErr
	}

	payloadHash := r.Header.Get("x-amz-content-sha256")
	if payloadHash == "" {
		return nil, &apiError{Code: "InvalidRequest", Status: http.StatusBadRequest,
			Message: "Missing required header for this request: x-amz-content-sha256"}
	}
	if !validPayloadHash(payloadHash) {
		return nil, &apiError{Code: "InvalidRequest", Status: http.StatusBadRequest, Message: "invalid x-amz-content-sha256"}
	}

	canonicalRequest := strings.Join([]string{
		r.Method,
		encodePath(r.URL.Path),
		canonicalQuery(r.URL.Query(), ""),
		canonicalHeaders(r, signedHeaders),
		strings.Join(signedHeaders, ";"),
		payloadHash,
	}, "\n")

	key := signingKey(secret, cred.date, cred.region, cred.service)
	want := signature(key, amzDate, cred.scope(), canonicalRequest)
	if !hmac.Equal([]byte(want), []byte(strings.ToLower(gotSig))) {
		s.log.Debug("signature mismatch", "canonicalRequest", canonicalRequest)
		return nil, errSignatureMismatch()
	}
	return &authInfo{
		payloadHash: payloadHash,
		readOnly:    readOnly,
		signingKey:  key,
		amzDate:     amzDate,
		scope:       cred.scope(),
		seedSig:     want,
	}, nil
}

func (s *Server) verifyPresigned(r *http.Request) (*authInfo, *apiError) {
	q := r.URL.Query()
	if q.Get("X-Amz-Algorithm") != algorithm {
		return nil, errAccessDenied("unsupported signing algorithm")
	}
	cred, err := parseCredential(q.Get("X-Amz-Credential"))
	if err != nil {
		return nil, errAuthMalformed(err.Error())
	}
	secret, readOnly, apiErr := s.resolveCredential(cred)
	if apiErr != nil {
		return nil, apiErr
	}
	amzDate := q.Get("X-Amz-Date")
	t, err := time.Parse(amzDateFmt, amzDate)
	if err != nil || !strings.HasPrefix(amzDate, cred.date) {
		return nil, errAuthMalformed("invalid X-Amz-Date")
	}
	expires, err := strconv.ParseInt(q.Get("X-Amz-Expires"), 10, 64)
	if err != nil || expires < 1 || expires > 604800 {
		return nil, errAuthMalformed("invalid X-Amz-Expires")
	}
	now := time.Now()
	if now.Before(t.Add(-maxClockSkew)) {
		return nil, &apiError{Code: "RequestTimeTooSkewed", Status: http.StatusForbidden, Message: "Request is not yet valid."}
	}
	if now.After(t.Add(time.Duration(expires) * time.Second)) {
		return nil, &apiError{Code: "AccessDenied", Status: http.StatusForbidden, Message: "Request has expired"}
	}

	signedHeaders := strings.Split(strings.ToLower(q.Get("X-Amz-SignedHeaders")), ";")
	if !validSignedHeaders(signedHeaders) {
		return nil, errAuthMalformed("missing or invalid X-Amz-SignedHeaders")
	}
	payloadHash := q.Get("X-Amz-Content-Sha256")
	if payloadHash == "" {
		payloadHash = unsignedPayload
	}
	if !validPayloadHash(payloadHash) {
		return nil, errAuthMalformed("invalid X-Amz-Content-Sha256")
	}
	canonicalRequest := strings.Join([]string{
		r.Method,
		encodePath(r.URL.Path),
		canonicalQuery(q, "X-Amz-Signature"),
		canonicalHeaders(r, signedHeaders),
		strings.Join(signedHeaders, ";"),
		payloadHash,
	}, "\n")

	key := signingKey(secret, cred.date, cred.region, cred.service)
	want := signature(key, amzDate, cred.scope(), canonicalRequest)
	if !hmac.Equal([]byte(want), []byte(strings.ToLower(q.Get("X-Amz-Signature")))) {
		s.log.Debug("presigned signature mismatch", "canonicalRequest", canonicalRequest)
		return nil, errSignatureMismatch()
	}
	return &authInfo{payloadHash: payloadHash, readOnly: readOnly}, nil
}

func validSignedHeaders(names []string) bool {
	if len(names) == 0 {
		return false
	}
	foundHost := false
	last := ""
	for _, name := range names {
		if name == "" || (last != "" && name <= last) {
			return false
		}
		if name == "host" {
			foundHost = true
		}
		last = name
	}
	return foundHost
}

func validPayloadHash(value string) bool {
	switch value {
	case unsignedPayload, streamingSigned, streamingSignedTrailer, streamingUnsignedTrailer:
		return true
	}
	if len(value) != 64 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

// resolveCredential maps an access key ID to its secret, distinguishing the
// primary (read-write) credential from the optional read-only one.
func (s *Server) resolveCredential(cred *credential) (secret string, readOnly bool, apiErr *apiError) {
	invalid := &apiError{Code: "InvalidAccessKeyId", Status: http.StatusForbidden,
		Message: "The AWS access key ID you provided does not exist in our records."}
	switch {
	case cred.accessKey == "":
		return "", false, invalid
	case cred.accessKey == s.cfg.AccessKey:
		secret = s.cfg.SecretKey
	case s.cfg.ROAccessKey != "" && cred.accessKey == s.cfg.ROAccessKey:
		secret, readOnly = s.cfg.ROSecretKey, true
	default:
		return "", false, invalid
	}
	// Any region is accepted (the region still participates in the signature);
	// the service must be s3.
	if cred.service != "s3" {
		return "", false, errAuthMalformed("credential scope service must be s3")
	}
	return secret, readOnly, nil
}

func checkDate(amzDate, scopeDate string, now time.Time) *apiError {
	t, err := time.Parse(amzDateFmt, amzDate)
	if err != nil {
		return errAuthMalformed("missing or invalid x-amz-date")
	}
	if !strings.HasPrefix(amzDate, scopeDate) {
		return errSignatureMismatch()
	}
	if d := now.Sub(t); d > maxClockSkew || d < -maxClockSkew {
		return &apiError{Code: "RequestTimeTooSkewed", Status: http.StatusForbidden,
			Message: "The difference between the request time and the current time is too large."}
	}
	return nil
}

// canonicalHeaders builds the canonical header block for the signed header
// names, in the order the client listed them.
func canonicalHeaders(r *http.Request, names []string) string {
	var b strings.Builder
	for _, name := range names {
		var val string
		switch name {
		case "host":
			val = r.Host
		case "content-length":
			if r.ContentLength >= 0 {
				val = strconv.FormatInt(r.ContentLength, 10)
			}
		default:
			val = strings.Join(r.Header.Values(name), ",")
		}
		b.WriteString(name)
		b.WriteString(":")
		b.WriteString(collapseSpaces(strings.TrimSpace(val)))
		b.WriteString("\n")
	}
	return b.String()
}

func collapseSpaces(s string) string {
	var b strings.Builder
	prevSpace := false
	for _, r := range s {
		if r == ' ' || r == '\t' {
			if !prevSpace {
				b.WriteRune(' ')
			}
			prevSpace = true
		} else {
			b.WriteRune(r)
			prevSpace = false
		}
	}
	return b.String()
}

// canonicalQuery re-encodes query params per SigV4 rules, sorted by name then
// value, skipping the named parameter (used to exclude X-Amz-Signature).
func canonicalQuery(q url.Values, skip string) string {
	type kv struct{ k, v string }
	var pairs []kv
	for name, vals := range q {
		if name == skip {
			continue
		}
		for _, v := range vals {
			pairs = append(pairs, kv{uriEncode(name, true), uriEncode(v, true)})
		}
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].k != pairs[j].k {
			return pairs[i].k < pairs[j].k
		}
		return pairs[i].v < pairs[j].v
	})
	parts := make([]string, len(pairs))
	for i, p := range pairs {
		parts[i] = p.k + "=" + p.v
	}
	return strings.Join(parts, "&")
}

// encodePath canonicalizes a decoded URL path: each segment RFC-3986 encoded,
// slashes preserved (S3 does not double-encode).
func encodePath(path string) string {
	if path == "" {
		return "/"
	}
	segs := strings.Split(path, "/")
	for i, seg := range segs {
		segs[i] = uriEncode(seg, true)
	}
	return strings.Join(segs, "/")
}

// uriEncode percent-encodes everything outside the RFC 3986 unreserved set.
func uriEncode(s string, encodeSlash bool) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9',
			c == '-', c == '.', c == '_', c == '~':
			b.WriteByte(c)
		case c == '/' && !encodeSlash:
			b.WriteByte(c)
		default:
			b.WriteString(fmt.Sprintf("%%%02X", c))
		}
	}
	return b.String()
}

// Crypto primitives.

func hexSHA256(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func hmacSHA256(key, data []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(data)
	return m.Sum(nil)
}

func signingKey(secret, date, region, service string) []byte {
	k := hmacSHA256([]byte("AWS4"+secret), []byte(date))
	k = hmacSHA256(k, []byte(region))
	k = hmacSHA256(k, []byte(service))
	return hmacSHA256(k, []byte("aws4_request"))
}

func signature(key []byte, amzDate, scope, canonicalRequest string) string {
	stringToSign := strings.Join([]string{
		algorithm,
		amzDate,
		scope,
		hexSHA256([]byte(canonicalRequest)),
	}, "\n")
	return hex.EncodeToString(hmacSHA256(key, []byte(stringToSign)))
}
