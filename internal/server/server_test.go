package server

import (
	"bytes"
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/xml"
	"hash/crc32"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jclement/picos3/internal/store"
)

const (
	testAccess = "AKIDEXAMPLE"
	testSecret = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"
	testBucket = "picos3"
)

type env struct {
	srv    *httptest.Server
	signer *testSigner
	store  *store.Store
}

func newEnv(t *testing.T, appendOnly bool, maxSize int64) *env {
	t.Helper()
	st, err := store.Open(t.TempDir(), store.Options{AppendOnly: appendOnly, MaxSize: maxSize})
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	s := New(Config{AccessKey: testAccess, SecretKey: testSecret, Bucket: testBucket, Region: "us-east-1"}, st, log)
	ts := httptest.NewServer(s)
	t.Cleanup(ts.Close)
	return &env{srv: ts, signer: &testSigner{accessKey: testAccess, secretKey: testSecret, region: "us-east-1"}, store: st}
}

func (e *env) url(path string) string { return e.srv.URL + path }

func (e *env) put(t *testing.T, key string, body []byte, headers map[string]string) *http.Response {
	t.Helper()
	return doSigned(t, e.srv.Client(), e.signer, "PUT", e.url("/"+testBucket+"/"+key), body, headers, "")
}

func readBody(t *testing.T, r *http.Response) string {
	t.Helper()
	b, _ := io.ReadAll(r.Body)
	r.Body.Close()
	return string(b)
}

func wantStatus(t *testing.T, resp *http.Response, want int) string {
	t.Helper()
	body := readBody(t, resp)
	if resp.StatusCode != want {
		t.Fatalf("status = %d, want %d; body: %s", resp.StatusCode, want, body)
	}
	return body
}

func TestPutGetHeadDelete(t *testing.T) {
	e := newEnv(t, false, 0)
	content := []byte("hello picos3")
	sum := md5.Sum(content)
	etag := hex.EncodeToString(sum[:])

	resp := e.put(t, "SnapSiphon/media/photo1.enc", content, map[string]string{
		"Content-Type": "application/octet-stream",
		"Content-MD5":  base64.StdEncoding.EncodeToString(sum[:]),
	})
	wantStatus(t, resp, 200)
	if got := resp.Header.Get("ETag"); got != `"`+etag+`"` {
		t.Errorf("ETag = %s, want %q", got, etag)
	}

	// GET returns content and metadata.
	resp = doSigned(t, e.srv.Client(), e.signer, "GET", e.url("/"+testBucket+"/SnapSiphon/media/photo1.enc"), nil, nil, "")
	if ct := resp.Header.Get("Content-Type"); ct != "application/octet-stream" {
		t.Errorf("Content-Type = %s", ct)
	}
	if body := wantStatus(t, resp, 200); body != string(content) {
		t.Errorf("body = %q", body)
	}

	// HEAD works, 404 for missing.
	resp = doSigned(t, e.srv.Client(), e.signer, "HEAD", e.url("/"+testBucket+"/SnapSiphon/media/photo1.enc"), nil, nil, "")
	wantStatus(t, resp, 200)
	resp = doSigned(t, e.srv.Client(), e.signer, "HEAD", e.url("/"+testBucket+"/nope"), nil, nil, "")
	wantStatus(t, resp, 404)

	// Range request.
	resp = doSigned(t, e.srv.Client(), e.signer, "GET", e.url("/"+testBucket+"/SnapSiphon/media/photo1.enc"), nil, map[string]string{"Range": "bytes=0-4"}, "")
	if body := wantStatus(t, resp, 206); body != "hello" {
		t.Errorf("range body = %q", body)
	}

	// DELETE (with and without versionId=null), then 404 on GET.
	resp = doSigned(t, e.srv.Client(), e.signer, "DELETE", e.url("/"+testBucket+"/SnapSiphon/media/photo1.enc?versionId=null"), nil, nil, "")
	wantStatus(t, resp, 204)
	resp = doSigned(t, e.srv.Client(), e.signer, "GET", e.url("/"+testBucket+"/SnapSiphon/media/photo1.enc"), nil, nil, "")
	wantStatus(t, resp, 404)
}

func TestAuthFailures(t *testing.T) {
	e := newEnv(t, false, 0)

	// No auth at all.
	req, _ := http.NewRequest("GET", e.url("/"+testBucket+"?list-type=2"), nil)
	resp, err := e.srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	wantStatus(t, resp, 403)

	// Wrong secret.
	bad := &testSigner{accessKey: testAccess, secretKey: "wrong", region: "us-east-1"}
	resp = doSigned(t, e.srv.Client(), bad, "GET", e.url("/"+testBucket+"?list-type=2"), nil, nil, "")
	body := wantStatus(t, resp, 403)
	if !strings.Contains(body, "SignatureDoesNotMatch") {
		t.Errorf("body = %s", body)
	}

	// Wrong access key.
	bad = &testSigner{accessKey: "NOPE", secretKey: testSecret, region: "us-east-1"}
	resp = doSigned(t, e.srv.Client(), bad, "GET", e.url("/"+testBucket+"?list-type=2"), nil, nil, "")
	body = wantStatus(t, resp, 403)
	if !strings.Contains(body, "InvalidAccessKeyId") {
		t.Errorf("body = %s", body)
	}

	// Different region still verifies (region comes from credential scope).
	other := &testSigner{accessKey: testAccess, secretKey: testSecret, region: "eu-central-1"}
	resp = doSigned(t, e.srv.Client(), other, "GET", e.url("/"+testBucket+"?list-type=2"), nil, nil, "")
	wantStatus(t, resp, 200)

	// Skewed clock.
	req, _ = http.NewRequest("GET", e.url("/"+testBucket+"?list-type=2"), nil)
	e.signer.sign(req, "", time.Now().Add(-time.Hour))
	resp, err = e.srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body = wantStatus(t, resp, 403)
	if !strings.Contains(body, "RequestTimeTooSkewed") {
		t.Errorf("body = %s", body)
	}
}

func TestSignedPayloadHash(t *testing.T) {
	e := newEnv(t, false, 0)
	content := []byte("payload to hash")
	sum := sha256.Sum256(content)

	resp := doSigned(t, e.srv.Client(), e.signer, "PUT", e.url("/"+testBucket+"/hashed"), content, nil, hex.EncodeToString(sum[:]))
	wantStatus(t, resp, 200)

	// Declared hash that doesn't match the body is rejected.
	wrong := sha256.Sum256([]byte("other"))
	resp = doSigned(t, e.srv.Client(), e.signer, "PUT", e.url("/"+testBucket+"/hashed2"), content, nil, hex.EncodeToString(wrong[:]))
	body := wantStatus(t, resp, 400)
	if !strings.Contains(body, "XAmzContentSHA256Mismatch") {
		t.Errorf("body = %s", body)
	}
	if _, err := e.store.Stat("hashed2"); err == nil {
		t.Error("hashed2 should not have been committed")
	}
}

func TestBadContentMD5(t *testing.T) {
	e := newEnv(t, false, 0)
	wrong := md5.Sum([]byte("different"))
	resp := e.put(t, "bad-md5", []byte("content"), map[string]string{
		"Content-MD5": base64.StdEncoding.EncodeToString(wrong[:]),
	})
	body := wantStatus(t, resp, 400)
	if !strings.Contains(body, "BadDigest") {
		t.Errorf("body = %s", body)
	}
}

func TestChecksumCRC32(t *testing.T) {
	e := newEnv(t, false, 0)
	content := []byte("checksum me")
	crc := crc32.ChecksumIEEE(content)
	var raw [4]byte
	binary.BigEndian.PutUint32(raw[:], crc)

	resp := e.put(t, "crc-ok", content, map[string]string{
		"x-amz-checksum-crc32": base64.StdEncoding.EncodeToString(raw[:]),
	})
	wantStatus(t, resp, 200)

	binary.BigEndian.PutUint32(raw[:], crc+1)
	resp = e.put(t, "crc-bad", content, map[string]string{
		"x-amz-checksum-crc32": base64.StdEncoding.EncodeToString(raw[:]),
	})
	body := wantStatus(t, resp, 400)
	if !strings.Contains(body, "BadDigest") {
		t.Errorf("body = %s", body)
	}
}

func TestListObjectsV2(t *testing.T) {
	e := newEnv(t, false, 0)
	for _, k := range []string{"SnapSiphon/a.enc", "SnapSiphon/b.enc", "SnapSiphon/sub/c.enc", "other/d.enc"} {
		wantStatus(t, e.put(t, k, []byte(k), nil), 200)
	}

	resp := doSigned(t, e.srv.Client(), e.signer, "GET", e.url("/"+testBucket+"?list-type=2&prefix=SnapSiphon"), nil, nil, "")
	body := wantStatus(t, resp, 200)
	var res listBucketResultV2
	if err := xml.Unmarshal([]byte(body), &res); err != nil {
		t.Fatal(err)
	}
	if len(res.Contents) != 3 || res.KeyCount != 3 {
		t.Fatalf("got %d keys: %+v", len(res.Contents), res.Contents)
	}
	if res.Contents[0].Key != "SnapSiphon/a.enc" {
		t.Errorf("first key = %s", res.Contents[0].Key)
	}
	wantETag := md5.Sum([]byte("SnapSiphon/a.enc"))
	if res.Contents[0].ETag != `"`+hex.EncodeToString(wantETag[:])+`"` {
		t.Errorf("etag = %s", res.Contents[0].ETag)
	}

	// Pagination: 2 keys per page.
	resp = doSigned(t, e.srv.Client(), e.signer, "GET", e.url("/"+testBucket+"?list-type=2&max-keys=2"), nil, nil, "")
	var page1 listBucketResultV2
	xml.Unmarshal([]byte(wantStatus(t, resp, 200)), &page1)
	if len(page1.Contents) != 2 || !page1.IsTruncated || page1.NextContinuationToken == "" {
		t.Fatalf("page1: %+v", page1)
	}
	resp = doSigned(t, e.srv.Client(), e.signer, "GET", e.url("/"+testBucket+"?list-type=2&max-keys=2&continuation-token="+page1.NextContinuationToken), nil, nil, "")
	var page2 listBucketResultV2
	xml.Unmarshal([]byte(wantStatus(t, resp, 200)), &page2)
	if len(page2.Contents) != 2 || page2.IsTruncated {
		t.Fatalf("page2: %+v", page2)
	}
	if page1.Contents[1].Key >= page2.Contents[0].Key {
		t.Error("pages out of order")
	}

	// Delimiter grouping.
	resp = doSigned(t, e.srv.Client(), e.signer, "GET", e.url("/"+testBucket+"?list-type=2&prefix=SnapSiphon%2F&delimiter=%2F"), nil, nil, "")
	var grouped listBucketResultV2
	xml.Unmarshal([]byte(wantStatus(t, resp, 200)), &grouped)
	if len(grouped.Contents) != 2 || len(grouped.CommonPrefixes) != 1 || grouped.CommonPrefixes[0].Prefix != "SnapSiphon/sub/" {
		t.Fatalf("grouped: %+v", grouped)
	}
}

func TestListVersionsAndVersionedDelete(t *testing.T) {
	e := newEnv(t, false, 0)
	wantStatus(t, e.put(t, "SnapSiphon/x.enc", []byte("x"), nil), 200)

	resp := doSigned(t, e.srv.Client(), e.signer, "GET", e.url("/"+testBucket+"?versions=&prefix=SnapSiphon%2Fx.enc"), nil, nil, "")
	body := wantStatus(t, resp, 200)
	var res listVersionsResult
	if err := xml.Unmarshal([]byte(body), &res); err != nil {
		t.Fatal(err)
	}
	if len(res.Versions) != 1 || res.Versions[0].VersionID != "null" || !res.Versions[0].IsLatest {
		t.Fatalf("versions: %+v", res.Versions)
	}

	// Delete by the "null" version id, as SnapSiphon does.
	resp = doSigned(t, e.srv.Client(), e.signer, "DELETE", e.url("/"+testBucket+"/SnapSiphon/x.enc?versionId=null"), nil, nil, "")
	wantStatus(t, resp, 204)
	if _, err := e.store.Stat("SnapSiphon/x.enc"); err == nil {
		t.Error("object should be deleted")
	}
}

func TestAppendOnly(t *testing.T) {
	e := newEnv(t, true, 0)
	wantStatus(t, e.put(t, "immutable", []byte("v1"), nil), 200)

	// Overwrite refused — with a code distinct from credential failures.
	body := wantStatus(t, e.put(t, "immutable", []byte("v2"), nil), 403)
	if !strings.Contains(body, "ObjectImmutable") {
		t.Errorf("body = %s", body)
	}
	if strings.Contains(body, "AccessDenied") {
		t.Errorf("append-only denial must not read as an auth error: %s", body)
	}
	// Delete refused.
	resp := doSigned(t, e.srv.Client(), e.signer, "DELETE", e.url("/"+testBucket+"/immutable"), nil, nil, "")
	wantStatus(t, resp, 403)
	// New keys still fine.
	wantStatus(t, e.put(t, "new-key", []byte("v1"), nil), 200)
	// Content unchanged.
	resp = doSigned(t, e.srv.Client(), e.signer, "GET", e.url("/"+testBucket+"/immutable"), nil, nil, "")
	if got := wantStatus(t, resp, 200); got != "v1" {
		t.Errorf("content = %q", got)
	}
}

func TestMaxSize(t *testing.T) {
	e := newEnv(t, false, 10)
	wantStatus(t, e.put(t, "a", []byte("12345"), nil), 200)
	wantStatus(t, e.put(t, "b", []byte("12345"), nil), 200)
	body := wantStatus(t, e.put(t, "c", []byte("x"), nil), 403)
	if !strings.Contains(body, "QuotaExceeded") {
		t.Errorf("body = %s", body)
	}
	// Deleting frees space.
	resp := doSigned(t, e.srv.Client(), e.signer, "DELETE", e.url("/"+testBucket+"/a"), nil, nil, "")
	wantStatus(t, resp, 204)
	wantStatus(t, e.put(t, "c", []byte("x"), nil), 200)
	// Overwriting counts the delta, not the sum.
	wantStatus(t, e.put(t, "b", []byte("54321"), nil), 200)
}

func TestPresignedGet(t *testing.T) {
	e := newEnv(t, false, 0)
	wantStatus(t, e.put(t, "shared.txt", []byte("presigned!"), nil), 200)

	u := e.signer.presign("GET", e.url("/"+testBucket+"/shared.txt"), 300, time.Now())
	resp, err := e.srv.Client().Get(u)
	if err != nil {
		t.Fatal(err)
	}
	if body := wantStatus(t, resp, 200); body != "presigned!" {
		t.Errorf("body = %q", body)
	}

	// Expired presign fails.
	u = e.signer.presign("GET", e.url("/"+testBucket+"/shared.txt"), 1, time.Now().Add(-time.Minute))
	resp, err = e.srv.Client().Get(u)
	if err != nil {
		t.Fatal(err)
	}
	wantStatus(t, resp, 403)

	// Tampered signature fails.
	u = e.signer.presign("GET", e.url("/"+testBucket+"/shared.txt"), 300, time.Now())
	u = strings.Replace(u, "X-Amz-Signature=", "X-Amz-Signature=0", 1)
	resp, err = e.srv.Client().Get(u)
	if err != nil {
		t.Fatal(err)
	}
	wantStatus(t, resp, 403)
}

func TestStreamingChunkedUpload(t *testing.T) {
	e := newEnv(t, false, 0)
	payload := bytes.Repeat([]byte("streaming-data-"), 1000)

	req, _ := http.NewRequest("PUT", e.url("/"+testBucket+"/chunked"), nil)
	req.Header.Set("Content-Encoding", "aws-chunked")
	req.Header.Set("x-amz-decoded-content-length", itoa64(int64(len(payload))))
	e.signer.sign(req, streamingSigned, time.Now())

	// Reconstruct the signing context the server derives, to build valid chunks.
	amzDate := req.Header.Get("x-amz-date")
	scope := amzDate[:8] + "/us-east-1/s3/aws4_request"
	key := signingKey(testSecret, amzDate[:8], "us-east-1", "s3")
	authz := req.Header.Get("Authorization")
	seed := authz[strings.Index(authz, "Signature=")+len("Signature="):]

	wire := buildChunkedBody(payload, 4096, key, amzDate, scope, seed)
	req.Body = io.NopCloser(bytes.NewReader(wire))
	req.ContentLength = int64(len(wire))

	resp, err := e.srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	wantStatus(t, resp, 200)

	meta, err := e.store.Stat("chunked")
	if err != nil {
		t.Fatal(err)
	}
	if meta.Size != int64(len(payload)) {
		t.Errorf("size = %d, want %d", meta.Size, len(payload))
	}
	sum := md5.Sum(payload)
	if meta.ETag != hex.EncodeToString(sum[:]) {
		t.Errorf("etag mismatch")
	}

	// Corrupted chunk data must be rejected.
	req2, _ := http.NewRequest("PUT", e.url("/"+testBucket+"/chunked-bad"), nil)
	req2.Header.Set("Content-Encoding", "aws-chunked")
	req2.Header.Set("x-amz-decoded-content-length", itoa64(int64(len(payload))))
	e.signer.sign(req2, streamingSigned, time.Now())
	amzDate2 := req2.Header.Get("x-amz-date")
	key2 := signingKey(testSecret, amzDate2[:8], "us-east-1", "s3")
	authz2 := req2.Header.Get("Authorization")
	seed2 := authz2[strings.Index(authz2, "Signature=")+len("Signature="):]
	wire2 := buildChunkedBody(payload, 4096, key2, amzDate2, amzDate2[:8]+"/us-east-1/s3/aws4_request", seed2)
	wire2[len(wire2)/2] ^= 0xff // flip a bit mid-stream
	req2.Body = io.NopCloser(bytes.NewReader(wire2))
	req2.ContentLength = int64(len(wire2))
	resp, err = e.srv.Client().Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode == 200 {
		t.Fatal("corrupted chunked upload accepted")
	}
	readBody(t, resp)
}

func TestStreamingUploadRequiresAnnouncedTrailer(t *testing.T) {
	e := newEnv(t, false, 0)
	req, _ := http.NewRequest("PUT", e.url("/"+testBucket+"/missing-trailer"), nil)
	req.Header.Set("Content-Encoding", "aws-chunked")
	req.Header.Set("x-amz-decoded-content-length", "4")
	req.Header.Set("x-amz-trailer", "x-amz-checksum-crc32")
	e.signer.sign(req, streamingUnsignedTrailer, time.Now())
	wire := []byte("4\r\ndata\r\n0\r\n\r\n")
	req.Body = io.NopCloser(bytes.NewReader(wire))
	req.ContentLength = int64(len(wire))
	resp, err := e.srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body := wantStatus(t, resp, 400)
	if !strings.Contains(body, "BadDigest") {
		t.Fatalf("response: %s", body)
	}
}

func TestStreamingSignedTrailer(t *testing.T) {
	e := newEnv(t, false, 0)
	payload := []byte("signed trailer payload")
	crc := crc32.ChecksumIEEE(payload)
	var raw [4]byte
	binary.BigEndian.PutUint32(raw[:], crc)
	checksum := base64.StdEncoding.EncodeToString(raw[:])

	req, _ := http.NewRequest("PUT", e.url("/"+testBucket+"/signed-trailer"), nil)
	req.Header.Set("Content-Encoding", "aws-chunked")
	req.Header.Set("x-amz-decoded-content-length", strconv.Itoa(len(payload)))
	req.Header.Set("x-amz-trailer", "x-amz-checksum-crc32")
	e.signer.sign(req, streamingSignedTrailer, time.Now())
	amzDate := req.Header.Get("x-amz-date")
	scope := amzDate[:8] + "/us-east-1/s3/aws4_request"
	key := signingKey(testSecret, amzDate[:8], "us-east-1", "s3")
	authz := req.Header.Get("Authorization")
	seed := authz[strings.Index(authz, "Signature=")+len("Signature="):]
	wire := buildSignedTrailerBody(payload, key, amzDate, scope, seed, "x-amz-checksum-crc32", checksum)
	req.Body = io.NopCloser(bytes.NewReader(wire))
	req.ContentLength = int64(len(wire))
	resp, err := e.srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	wantStatus(t, resp, 200)
	if got := resp.Header.Get("x-amz-checksum-crc32"); got != checksum {
		t.Fatalf("PUT checksum response = %q", got)
	}
	resp = doSigned(t, e.srv.Client(), e.signer, "GET", e.url("/"+testBucket+"/signed-trailer"), nil, nil, "")
	if body := wantStatus(t, resp, 200); body != string(payload) {
		t.Fatalf("stored body = %q", body)
	}
	if got := resp.Header.Get("Content-Encoding"); got != "" {
		t.Fatalf("stored Content-Encoding = %q", got)
	}

	req, _ = http.NewRequest("PUT", e.url("/"+testBucket+"/bad-signed-trailer"), nil)
	req.Header.Set("Content-Encoding", "aws-chunked")
	req.Header.Set("x-amz-decoded-content-length", strconv.Itoa(len(payload)))
	req.Header.Set("x-amz-trailer", "x-amz-checksum-crc32")
	e.signer.sign(req, streamingSignedTrailer, time.Now())
	amzDate = req.Header.Get("x-amz-date")
	scope = amzDate[:8] + "/us-east-1/s3/aws4_request"
	key = signingKey(testSecret, amzDate[:8], "us-east-1", "s3")
	authz = req.Header.Get("Authorization")
	seed = authz[strings.Index(authz, "Signature=")+len("Signature="):]
	wire = buildSignedTrailerBody(payload, key, amzDate, scope, seed, "x-amz-checksum-crc32", checksum)
	wire[len(wire)-6] ^= 1
	req.Body = io.NopCloser(bytes.NewReader(wire))
	req.ContentLength = int64(len(wire))
	resp, err = e.srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	wantStatus(t, resp, 403)
}

func TestMultipart(t *testing.T) {
	e := newEnv(t, false, 0)
	part1 := bytes.Repeat([]byte("A"), 5<<20)
	part2 := []byte("tail")

	resp := doSigned(t, e.srv.Client(), e.signer, "POST", e.url("/"+testBucket+"/big.bin?uploads"), nil, map[string]string{"Content-Type": "video/mp4"}, "")
	var init initiateMultipartUploadResult
	xml.Unmarshal([]byte(wantStatus(t, resp, 200)), &init)
	if init.UploadID == "" {
		t.Fatal("no upload id")
	}

	resp = doSigned(t, e.srv.Client(), e.signer, "PUT", e.url("/"+testBucket+"/big.bin?partNumber=1&uploadId="+init.UploadID), part1, nil, "")
	wantStatus(t, resp, 200)
	etag1 := resp.Header.Get("ETag")
	resp = doSigned(t, e.srv.Client(), e.signer, "PUT", e.url("/"+testBucket+"/big.bin?partNumber=2&uploadId="+init.UploadID), part2, nil, "")
	wantStatus(t, resp, 200)
	etag2 := resp.Header.Get("ETag")

	completeXML := `<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>` + etag1 +
		`</ETag></Part><Part><PartNumber>2</PartNumber><ETag>` + etag2 + `</ETag></Part></CompleteMultipartUpload>`
	resp = doSigned(t, e.srv.Client(), e.signer, "POST", e.url("/"+testBucket+"/big.bin?uploadId="+init.UploadID), []byte(completeXML), nil, "")
	body := wantStatus(t, resp, 200)
	var completed completeMultipartUploadResult
	if err := xml.Unmarshal([]byte(body), &completed); err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(completed.ETag, `-2"`) {
		t.Errorf("expected multipart etag, got %s", completed.ETag)
	}

	meta, err := e.store.Stat("big.bin")
	if err != nil {
		t.Fatal(err)
	}
	if meta.Size != int64(len(part1)+len(part2)) {
		t.Errorf("size = %d", meta.Size)
	}
	if meta.ContentType != "video/mp4" {
		t.Errorf("content-type = %s", meta.ContentType)
	}

	// Verify assembled bytes round-trip.
	resp = doSigned(t, e.srv.Client(), e.signer, "GET", e.url("/"+testBucket+"/big.bin"), nil, map[string]string{"Range": "bytes=5242875-"}, "")
	if got := wantStatus(t, resp, 206); got != "AAAAAtail" {
		t.Errorf("tail = %q", got)
	}
}

func TestCopyObject(t *testing.T) {
	e := newEnv(t, false, 0)
	wantStatus(t, e.put(t, "src.txt", []byte("copy me"), map[string]string{"Content-Type": "text/plain"}), 200)

	resp := doSigned(t, e.srv.Client(), e.signer, "PUT", e.url("/"+testBucket+"/dst.txt"), nil,
		map[string]string{"x-amz-copy-source": "/" + testBucket + "/src.txt"}, "")
	body := wantStatus(t, resp, 200)
	if !strings.Contains(body, "CopyObjectResult") {
		t.Errorf("body = %s", body)
	}
	meta, err := e.store.Stat("dst.txt")
	if err != nil {
		t.Fatal(err)
	}
	if meta.ContentType != "text/plain" || meta.Size != 7 {
		t.Errorf("meta = %+v", meta)
	}
}

func TestBatchDelete(t *testing.T) {
	e := newEnv(t, false, 0)
	wantStatus(t, e.put(t, "d1", []byte("1"), nil), 200)
	wantStatus(t, e.put(t, "d2", []byte("2"), nil), 200)

	delXML := `<Delete><Object><Key>d1</Key></Object><Object><Key>d2</Key></Object></Delete>`
	sum := md5.Sum([]byte(delXML))
	resp := doSigned(t, e.srv.Client(), e.signer, "POST", e.url("/"+testBucket+"?delete="), []byte(delXML),
		map[string]string{"Content-MD5": base64.StdEncoding.EncodeToString(sum[:])}, "")
	body := wantStatus(t, resp, 200)
	if strings.Count(body, "<Deleted>") != 2 {
		t.Errorf("body = %s", body)
	}
}

func TestBucketMisc(t *testing.T) {
	e := newEnv(t, false, 0)

	// ListBuckets at the service root.
	resp := doSigned(t, e.srv.Client(), e.signer, "GET", e.url("/"), nil, nil, "")
	if body := wantStatus(t, resp, 200); !strings.Contains(body, "<Name>"+testBucket+"</Name>") {
		t.Errorf("body = %s", body)
	}
	// HeadBucket, GetBucketLocation, GetBucketVersioning.
	resp = doSigned(t, e.srv.Client(), e.signer, "HEAD", e.url("/"+testBucket), nil, nil, "")
	wantStatus(t, resp, 200)
	resp = doSigned(t, e.srv.Client(), e.signer, "GET", e.url("/"+testBucket+"?location="), nil, nil, "")
	wantStatus(t, resp, 200)
	resp = doSigned(t, e.srv.Client(), e.signer, "GET", e.url("/"+testBucket+"?versioning="), nil, nil, "")
	wantStatus(t, resp, 200)
	// Wrong bucket name → NoSuchBucket.
	resp = doSigned(t, e.srv.Client(), e.signer, "GET", e.url("/otherbucket?list-type=2"), nil, nil, "")
	body := wantStatus(t, resp, 404)
	if !strings.Contains(body, "NoSuchBucket") {
		t.Errorf("body = %s", body)
	}
	// Health endpoint requires no auth.
	r2, err := e.srv.Client().Get(e.url("/healthz"))
	if err != nil {
		t.Fatal(err)
	}
	wantStatus(t, r2, 200)
}

func TestConditionalPut(t *testing.T) {
	e := newEnv(t, false, 0)
	wantStatus(t, e.put(t, "cond", []byte("v1"), nil), 200)

	// If-None-Match: * on an existing key → 412.
	resp := e.put(t, "cond", []byte("v2"), map[string]string{"If-None-Match": "*"})
	wantStatus(t, resp, 412)
	// And succeeds for a fresh key.
	resp = e.put(t, "cond2", []byte("v1"), map[string]string{"If-None-Match": "*"})
	wantStatus(t, resp, 200)
}

func TestKeyValidation(t *testing.T) {
	e := newEnv(t, false, 0)
	for _, k := range []string{"a/../b", "./x", "trailing/"} {
		resp := e.put(t, k, []byte("x"), nil)
		body := readBody(t, resp)
		if resp.StatusCode == 200 {
			t.Errorf("key %q accepted; body %s", k, body)
		}
	}
}

func TestMultipartUploadIDIsBoundToKey(t *testing.T) {
	e := newEnv(t, false, 0)
	resp := doSigned(t, e.srv.Client(), e.signer, "POST", e.url("/"+testBucket+"/right?uploads"), nil, nil, "")
	var init initiateMultipartUploadResult
	if err := xml.Unmarshal([]byte(wantStatus(t, resp, 200)), &init); err != nil {
		t.Fatal(err)
	}
	resp = doSigned(t, e.srv.Client(), e.signer, "PUT",
		e.url("/"+testBucket+"/wrong?partNumber=1&uploadId="+init.UploadID), []byte("part"), nil, "")
	wantStatus(t, resp, 404)
	resp = doSigned(t, e.srv.Client(), e.signer, "GET",
		e.url("/"+testBucket+"/wrong?uploadId="+init.UploadID), nil, nil, "")
	wantStatus(t, resp, 404)
	resp = doSigned(t, e.srv.Client(), e.signer, "DELETE",
		e.url("/"+testBucket+"/wrong?uploadId="+init.UploadID), nil, nil, "")
	wantStatus(t, resp, 404)
	resp = doSigned(t, e.srv.Client(), e.signer, "DELETE",
		e.url("/"+testBucket+"/right?uploadId="+init.UploadID), nil, nil, "")
	wantStatus(t, resp, 204)
}

func TestMultipartFullObjectChecksum(t *testing.T) {
	e := newEnv(t, false, 0)
	payload := []byte("multipart checksum")
	crc := crc32.ChecksumIEEE(payload)
	var raw [4]byte
	binary.BigEndian.PutUint32(raw[:], crc)
	checksum := base64.StdEncoding.EncodeToString(raw[:])

	resp := doSigned(t, e.srv.Client(), e.signer, "POST", e.url("/"+testBucket+"/checked?uploads"), nil,
		map[string]string{"x-amz-checksum-algorithm": "CRC32", "x-amz-checksum-type": "FULL_OBJECT"}, "")
	var init initiateMultipartUploadResult
	if err := xml.Unmarshal([]byte(wantStatus(t, resp, 200)), &init); err != nil {
		t.Fatal(err)
	}
	resp = doSigned(t, e.srv.Client(), e.signer, "PUT",
		e.url("/"+testBucket+"/checked?partNumber=1&uploadId="+init.UploadID), payload,
		map[string]string{"x-amz-checksum-crc32": checksum}, "")
	wantStatus(t, resp, 200)
	etag := resp.Header.Get("ETag")
	if got := resp.Header.Get("x-amz-checksum-crc32"); got != checksum {
		t.Fatalf("part checksum response = %q", got)
	}
	completeXML := `<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>` + etag +
		`</ETag><ChecksumCRC32>` + checksum + `</ChecksumCRC32></Part></CompleteMultipartUpload>`
	resp = doSigned(t, e.srv.Client(), e.signer, "POST",
		e.url("/"+testBucket+"/checked?uploadId="+init.UploadID), []byte(completeXML),
		map[string]string{"x-amz-checksum-crc32": checksum}, "")
	body := wantStatus(t, resp, 200)
	if !strings.Contains(body, "<ChecksumCRC32>"+checksum+"</ChecksumCRC32>") ||
		!strings.Contains(body, "<ChecksumType>FULL_OBJECT</ChecksumType>") {
		t.Fatalf("complete response: %s", body)
	}

	resp = doSigned(t, e.srv.Client(), e.signer, "GET", e.url("/"+testBucket+"/checked"), nil,
		map[string]string{"x-amz-checksum-mode": "ENABLED"}, "")
	wantStatus(t, resp, 200)
	if got := resp.Header.Get("x-amz-checksum-crc32"); got != checksum {
		t.Fatalf("GET checksum = %q", got)
	}
}

func TestMultipartCompositeChecksum(t *testing.T) {
	e := newEnv(t, false, 0)
	payload := []byte("composite checksum")
	partCRC := crc32.ChecksumIEEE(payload)
	var partRaw [4]byte
	binary.BigEndian.PutUint32(partRaw[:], partCRC)
	partChecksum := base64.StdEncoding.EncodeToString(partRaw[:])

	compositeHash := crc32.NewIEEE()
	_, _ = compositeHash.Write(partRaw[:])
	compositeChecksum := base64.StdEncoding.EncodeToString(compositeHash.Sum(nil)) + "-1"

	resp := doSigned(t, e.srv.Client(), e.signer, "POST", e.url("/"+testBucket+"/composite?uploads"), nil,
		map[string]string{"x-amz-checksum-algorithm": "CRC32"}, "")
	var init initiateMultipartUploadResult
	if err := xml.Unmarshal([]byte(wantStatus(t, resp, 200)), &init); err != nil {
		t.Fatal(err)
	}
	resp = doSigned(t, e.srv.Client(), e.signer, "PUT",
		e.url("/"+testBucket+"/composite?partNumber=1&uploadId="+init.UploadID), payload, nil, "")
	wantStatus(t, resp, 200)
	etag := resp.Header.Get("ETag")
	if got := resp.Header.Get("x-amz-checksum-crc32"); got != partChecksum {
		t.Fatalf("automatically computed part checksum = %q, want %q", got, partChecksum)
	}

	completeXML := `<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>` + etag +
		`</ETag><ChecksumCRC32>` + partChecksum + `</ChecksumCRC32></Part></CompleteMultipartUpload>`
	resp = doSigned(t, e.srv.Client(), e.signer, "POST",
		e.url("/"+testBucket+"/composite?uploadId="+init.UploadID), []byte(completeXML), nil, "")
	body := wantStatus(t, resp, 200)
	if !strings.Contains(body, "<ChecksumCRC32>"+compositeChecksum+"</ChecksumCRC32>") ||
		!strings.Contains(body, "<ChecksumType>COMPOSITE</ChecksumType>") {
		t.Fatalf("complete response: %s", body)
	}
}

func TestMultipartAndVersionPagination(t *testing.T) {
	e := newEnv(t, false, 0)
	for _, key := range []string{"v/a", "v/b", "v/c"} {
		wantStatus(t, e.put(t, key, []byte(key), nil), 200)
	}
	resp := doSigned(t, e.srv.Client(), e.signer, "GET",
		e.url("/"+testBucket+"?versions&prefix=v%2F&max-keys=2"), nil, nil, "")
	var versions listVersionsResult
	if err := xml.Unmarshal([]byte(wantStatus(t, resp, 200)), &versions); err != nil {
		t.Fatal(err)
	}
	if !versions.IsTruncated || versions.NextKeyMarker == "" || versions.NextVersionIDMarker != "null" {
		t.Fatalf("versions page: %+v", versions)
	}
	resp = doSigned(t, e.srv.Client(), e.signer, "GET",
		e.url("/"+testBucket+"?versions&prefix=v%2F&max-keys=2&key-marker="+url.QueryEscape(versions.NextKeyMarker)+"&version-id-marker=null"), nil, nil, "")
	var versions2 listVersionsResult
	if err := xml.Unmarshal([]byte(wantStatus(t, resp, 200)), &versions2); err != nil {
		t.Fatal(err)
	}
	if versions2.IsTruncated || len(versions2.Versions) != 1 {
		t.Fatalf("versions page 2: %+v", versions2)
	}

	resp = doSigned(t, e.srv.Client(), e.signer, "POST", e.url("/"+testBucket+"/parts?uploads"), nil, nil, "")
	var init initiateMultipartUploadResult
	xml.Unmarshal([]byte(wantStatus(t, resp, 200)), &init)
	for n := 1; n <= 3; n++ {
		resp = doSigned(t, e.srv.Client(), e.signer, "PUT",
			e.url("/"+testBucket+"/parts?partNumber="+strconv.Itoa(n)+"&uploadId="+init.UploadID),
			[]byte{byte(n)}, nil, "")
		wantStatus(t, resp, 200)
	}
	resp = doSigned(t, e.srv.Client(), e.signer, "GET",
		e.url("/"+testBucket+"/parts?uploadId="+init.UploadID+"&max-parts=2"), nil, nil, "")
	var parts listPartsResult
	xml.Unmarshal([]byte(wantStatus(t, resp, 200)), &parts)
	if !parts.Truncated || parts.NextPartNumberMarker != 2 || len(parts.Parts) != 2 {
		t.Fatalf("parts page: %+v", parts)
	}
	resp = doSigned(t, e.srv.Client(), e.signer, "GET",
		e.url("/"+testBucket+"/parts?uploadId="+init.UploadID+"&max-parts=2&part-number-marker=2"), nil, nil, "")
	parts = listPartsResult{}
	xml.Unmarshal([]byte(wantStatus(t, resp, 200)), &parts)
	if parts.Truncated || len(parts.Parts) != 1 || parts.Parts[0].PartNumber != 3 {
		t.Fatalf("parts page 2: %+v", parts)
	}
}

func TestListMultipartUploadsPagination(t *testing.T) {
	e := newEnv(t, false, 0)
	for _, key := range []string{"uploads/a", "uploads/a", "uploads/b", "uploads/c"} {
		resp := doSigned(t, e.srv.Client(), e.signer, "POST",
			e.url("/"+testBucket+"/"+key+"?uploads"), nil, nil, "")
		wantStatus(t, resp, 200)
	}
	resp := doSigned(t, e.srv.Client(), e.signer, "GET",
		e.url("/"+testBucket+"?uploads&prefix=uploads%2F&max-uploads=2"), nil, nil, "")
	var page1 listMultipartUploadsResult
	if err := xml.Unmarshal([]byte(wantStatus(t, resp, 200)), &page1); err != nil {
		t.Fatal(err)
	}
	if !page1.IsTruncated || len(page1.Uploads) != 2 || page1.NextKeyMarker == "" || page1.NextUploadIDMarker == "" {
		t.Fatalf("upload page 1: %+v", page1)
	}
	next := "?uploads&prefix=uploads%2F&max-uploads=2&key-marker=" +
		url.QueryEscape(page1.NextKeyMarker) + "&upload-id-marker=" + url.QueryEscape(page1.NextUploadIDMarker)
	resp = doSigned(t, e.srv.Client(), e.signer, "GET", e.url("/"+testBucket+next), nil, nil, "")
	var page2 listMultipartUploadsResult
	if err := xml.Unmarshal([]byte(wantStatus(t, resp, 200)), &page2); err != nil {
		t.Fatal(err)
	}
	if page2.IsTruncated || len(page2.Uploads) != 2 ||
		page2.Uploads[0].Key != "uploads/b" || page2.Uploads[1].Key != "uploads/c" {
		t.Fatalf("upload page 2: %+v", page2)
	}
}

func TestListEdgeCases(t *testing.T) {
	e := newEnv(t, false, 0)
	wantStatus(t, e.put(t, "one", []byte("1"), nil), 200)
	resp := doSigned(t, e.srv.Client(), e.signer, "GET",
		e.url("/"+testBucket+"?list-type=2&max-keys=0"), nil, nil, "")
	var zero listBucketResultV2
	xml.Unmarshal([]byte(wantStatus(t, resp, 200)), &zero)
	if zero.IsTruncated || zero.NextContinuationToken != "" || zero.KeyCount != 0 {
		t.Fatalf("max-keys=0 response: %+v", zero)
	}
	resp = doSigned(t, e.srv.Client(), e.signer, "GET",
		e.url("/"+testBucket+"?list-type=2&continuation-token=not-base64!"), nil, nil, "")
	wantStatus(t, resp, 400)
}

func TestUnsupportedWritesDoNotPretendToPersist(t *testing.T) {
	e := newEnv(t, false, 0)
	wantStatus(t, e.put(t, "tagged", []byte("original"), nil), 200)
	resp := doSigned(t, e.srv.Client(), e.signer, "PUT",
		e.url("/"+testBucket+"/tagged?tagging"), []byte(`<Tagging/>`), nil, "")
	wantStatus(t, resp, 501)
	resp = doSigned(t, e.srv.Client(), e.signer, "GET", e.url("/"+testBucket+"/tagged"), nil, nil, "")
	if body := wantStatus(t, resp, 200); body != "original" {
		t.Fatalf("object changed by unsupported tagging request: %q", body)
	}
	resp = doSigned(t, e.srv.Client(), e.signer, "PUT",
		e.url("/"+testBucket+"?lifecycle"), []byte(`<LifecycleConfiguration/>`), nil, "")
	wantStatus(t, resp, 501)
	resp = doSigned(t, e.srv.Client(), e.signer, "DELETE",
		e.url("/"+testBucket+"?lifecycle"), nil, nil, "")
	wantStatus(t, resp, 501)
	resp = doSigned(t, e.srv.Client(), e.signer, "DELETE",
		e.url("/"+testBucket+"/tagged?tagging"), nil, nil, "")
	wantStatus(t, resp, 501)
	resp = doSigned(t, e.srv.Client(), e.signer, "GET",
		e.url("/"+testBucket+"?notification"), nil, nil, "")
	wantStatus(t, resp, 501)
}

func TestBatchDeleteDoesNotDeleteUnknownVersion(t *testing.T) {
	e := newEnv(t, false, 0)
	wantStatus(t, e.put(t, "versioned", []byte("keep"), nil), 200)
	delXML := `<Delete><Object><Key>versioned</Key><VersionId>bogus</VersionId></Object></Delete>`
	sum := md5.Sum([]byte(delXML))
	resp := doSigned(t, e.srv.Client(), e.signer, "POST", e.url("/"+testBucket+"?delete"), []byte(delXML),
		map[string]string{"Content-MD5": base64.StdEncoding.EncodeToString(sum[:])}, "")
	body := wantStatus(t, resp, 200)
	if !strings.Contains(body, "<Code>NoSuchVersion</Code>") {
		t.Fatalf("delete response: %s", body)
	}
	resp = doSigned(t, e.srv.Client(), e.signer, "GET", e.url("/"+testBucket+"/versioned"), nil, nil, "")
	if body := wantStatus(t, resp, 200); body != "keep" {
		t.Fatalf("current object was deleted: %q", body)
	}
}

func TestObjectMetadataRoundTripAndCopy(t *testing.T) {
	e := newEnv(t, false, 0)
	headers := map[string]string{
		"Content-Type": "text/plain", "Cache-Control": "max-age=60",
		"Content-Disposition": "attachment", "x-amz-meta-color": "blue",
	}
	wantStatus(t, e.put(t, "meta-src", []byte("metadata"), headers), 200)
	resp := doSigned(t, e.srv.Client(), e.signer, "PUT", e.url("/"+testBucket+"/meta-dst"), nil,
		map[string]string{"x-amz-copy-source": "/" + testBucket + "/meta-src"}, "")
	wantStatus(t, resp, 200)
	resp = doSigned(t, e.srv.Client(), e.signer, "HEAD", e.url("/"+testBucket+"/meta-dst"), nil, nil, "")
	wantStatus(t, resp, 200)
	for name, want := range map[string]string{
		"Content-Type": "text/plain", "Cache-Control": "max-age=60",
		"Content-Disposition": "attachment", "x-amz-meta-color": "blue",
	} {
		if got := resp.Header.Get(name); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
}
