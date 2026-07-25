package server

// A small SigV4 signing client used by the tests. It mirrors what real
// clients (including SnapSiphon's SigV4.swift) produce, so these tests are a
// round-trip check of the server's verification.

import (
	"crypto/hmac"
	"encoding/hex"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

type testSigner struct {
	accessKey string
	secretKey string
	region    string
}

// sign adds SigV4 auth headers to req. payloadHash defaults to UNSIGNED-PAYLOAD.
func (ts *testSigner) sign(req *http.Request, payloadHash string, now time.Time) {
	if payloadHash == "" {
		payloadHash = unsignedPayload
	}
	amzDate := now.UTC().Format(amzDateFmt)
	dateStamp := amzDate[:8]

	req.Header.Set("x-amz-date", amzDate)
	req.Header.Set("x-amz-content-sha256", payloadHash)

	headers := map[string]string{
		"host":                 req.Host,
		"x-amz-date":           amzDate,
		"x-amz-content-sha256": payloadHash,
	}
	for name := range req.Header {
		ln := strings.ToLower(name)
		if ln == "authorization" || ln == "host" {
			continue
		}
		headers[ln] = req.Header.Get(name)
	}
	if req.ContentLength > 0 {
		headers["content-length"] = itoa64(req.ContentLength)
	}

	names := make([]string, 0, len(headers))
	for n := range headers {
		names = append(names, n)
	}
	sort.Strings(names)

	var canonHeaders strings.Builder
	for _, n := range names {
		canonHeaders.WriteString(n + ":" + strings.TrimSpace(headers[n]) + "\n")
	}
	signedHeaders := strings.Join(names, ";")

	canonicalRequest := strings.Join([]string{
		req.Method,
		encodePath(req.URL.Path),
		canonicalQuery(req.URL.Query(), ""),
		canonHeaders.String(),
		signedHeaders,
		payloadHash,
	}, "\n")

	scope := dateStamp + "/" + ts.region + "/s3/aws4_request"
	key := signingKey(ts.secretKey, dateStamp, ts.region, "s3")
	sig := signature(key, amzDate, scope, canonicalRequest)

	req.Header.Set("Authorization", algorithm+" "+
		"Credential="+ts.accessKey+"/"+scope+", "+
		"SignedHeaders="+signedHeaders+", "+
		"Signature="+sig)
}

// presign returns a presigned URL for the request.
func (ts *testSigner) presign(method, rawURL string, expires int, now time.Time) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		panic(err)
	}
	amzDate := now.UTC().Format(amzDateFmt)
	dateStamp := amzDate[:8]
	scope := dateStamp + "/" + ts.region + "/s3/aws4_request"

	q := u.Query()
	q.Set("X-Amz-Algorithm", algorithm)
	q.Set("X-Amz-Credential", ts.accessKey+"/"+scope)
	q.Set("X-Amz-Date", amzDate)
	q.Set("X-Amz-Expires", itoa64(int64(expires)))
	q.Set("X-Amz-SignedHeaders", "host")
	u.RawQuery = q.Encode()

	canonicalRequest := strings.Join([]string{
		method,
		encodePath(u.Path),
		canonicalQuery(q, "X-Amz-Signature"),
		"host:" + u.Host + "\n",
		"host",
		unsignedPayload,
	}, "\n")
	key := signingKey(ts.secretKey, dateStamp, ts.region, "s3")
	sig := signature(key, amzDate, scope, canonicalRequest)
	q.Set("X-Amz-Signature", sig)
	u.RawQuery = q.Encode()
	return u.String()
}

// chunkedBody builds an aws-chunked body with valid chunk signatures for the
// given payload, returning the wire bytes and the seed signature inputs.
func buildChunkedBody(payload []byte, chunkSize int, key []byte, amzDate, scope, seedSig string) []byte {
	var b strings.Builder
	prev := seedSig
	writeChunk := func(data []byte) {
		stringToSign := strings.Join([]string{
			"AWS4-HMAC-SHA256-PAYLOAD",
			amzDate,
			scope,
			prev,
			emptySHA256,
			hexSHA256(data),
		}, "\n")
		sig := hex.EncodeToString(hmacSHA256(key, []byte(stringToSign)))
		b.WriteString(strings.ToLower(itoaHex(len(data))) + ";chunk-signature=" + sig + "\r\n")
		b.Write(data)
		if len(data) > 0 {
			b.WriteString("\r\n")
		}
		prev = sig
	}
	for off := 0; off < len(payload); off += chunkSize {
		end := off + chunkSize
		if end > len(payload) {
			end = len(payload)
		}
		writeChunk(payload[off:end])
	}
	writeChunk(nil)
	b.WriteString("\r\n")
	return []byte(b.String())
}

func buildSignedTrailerBody(payload []byte, key []byte, amzDate, scope, seedSig, trailerName, trailerValue string) []byte {
	var b strings.Builder
	prev := seedSig
	writeChunk := func(data []byte) {
		stringToSign := strings.Join([]string{
			"AWS4-HMAC-SHA256-PAYLOAD", amzDate, scope, prev,
			emptySHA256, hexSHA256(data),
		}, "\n")
		sig := hex.EncodeToString(hmacSHA256(key, []byte(stringToSign)))
		b.WriteString(itoaHex(len(data)) + ";chunk-signature=" + sig + "\r\n")
		b.Write(data)
		if len(data) > 0 {
			b.WriteString("\r\n")
		}
		prev = sig
	}
	writeChunk(payload)
	writeChunk(nil)
	canonicalTrailer := strings.ToLower(trailerName) + ":" + trailerValue + "\n"
	trailerStringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256-TRAILER", amzDate, scope, prev,
		hexSHA256([]byte(canonicalTrailer)),
	}, "\n")
	trailerSig := hex.EncodeToString(hmacSHA256(key, []byte(trailerStringToSign)))
	b.WriteString(trailerName + ":" + trailerValue + "\r\n")
	b.WriteString("x-amz-trailer-signature:" + trailerSig + "\r\n\r\n")
	return []byte(b.String())
}

func itoa64(n int64) string { return strconv.FormatInt(n, 10) }

func itoaHex(n int) string { return strconv.FormatInt(int64(n), 16) }

// doSigned builds, signs, and executes a request against the test server.
func doSigned(t interface{ Fatalf(string, ...any) }, client *http.Client, ts *testSigner,
	method, rawURL string, body []byte, headers map[string]string, payloadHash string) *http.Response {
	var rdr io.Reader
	if body != nil {
		rdr = strings.NewReader(string(body))
	}
	req, err := http.NewRequest(method, rawURL, rdr)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	ts.sign(req, payloadHash, time.Now())
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, rawURL, err)
	}
	return resp
}

var _ = hmac.Equal // keep the import when helpers change
