package server

import (
	"bytes"
	"crypto/rand"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/jclement/picos3/internal/store"
)

// statusRecorder wraps the ResponseWriter to record status and bytes. A
// wrapper that does not forward the optional interfaces net/http provides
// silently costs real throughput: ServeContent copies the object's *os.File
// into the writer, and net/http's own writer implements io.ReaderFrom to do
// that copy with sendfile(2). Hiding it downgrades every object download to a
// 32 KB userspace loop.
func TestResponseWriterKeepsOptimizingInterfaces(t *testing.T) {
	if _, ok := any(&statusRecorder{}).(io.ReaderFrom); !ok {
		t.Error("statusRecorder must implement io.ReaderFrom, or object GETs lose the sendfile path")
	}
	if _, ok := any(&statusRecorder{}).(http.Flusher); !ok {
		t.Error("statusRecorder must implement http.Flusher, or a streaming response cannot reach the client")
	}
}

// The byte counter feeds /stats and /metrics, so the fast path has to keep
// counting. This is the failure the ReadFrom forward could plausibly cause.
func TestReadFromStillCountsBytesOut(t *testing.T) {
	e := newEnv(t, false, 0)
	blob := make([]byte, 3<<20) // comfortably past any internal buffer
	rand.Read(blob)
	if _, err := e.store.Put("big.bin", "application/octet-stream", bytes.NewReader(blob), nil); err != nil {
		t.Fatal(err)
	}
	before := srvOf(t, e).metrics.bytesOut.Load()

	resp := doSigned(t, e.srv.Client(), e.signer, "GET", e.url("/"+testBucket+"/big.bin"), nil, nil, "")
	n, err := io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if n != int64(len(blob)) {
		t.Fatalf("read %d bytes, want %d", n, len(blob))
	}
	if got := srvOf(t, e).metrics.bytesOut.Load() - before; got != int64(len(blob)) {
		t.Errorf("bytesOut rose by %d, want %d — the ReadFrom fast path must still count", got, len(blob))
	}
}

func srvOf(t *testing.T, e *env) *Server {
	t.Helper()
	s, ok := e.srv.Config.Handler.(*Server)
	if !ok {
		t.Fatal("test server is not serving a *Server")
	}
	return s
}

// BenchmarkGetLargeObject measures the object download path end to end. Run it
// with -bench when touching statusRecorder or getObject:
//
//	go test ./internal/server -run xxx -bench GetLargeObject -benchtime 12x
func BenchmarkGetLargeObject(b *testing.B) {
	st, err := store.Open(b.TempDir(), store.Options{})
	if err != nil {
		b.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv := New(Config{AccessKey: testAccess, SecretKey: testSecret, Bucket: testBucket, Region: "us-east-1"}, st, log)
	ts := httptest.NewServer(srv)
	b.Cleanup(ts.Close)
	signer := &testSigner{accessKey: testAccess, secretKey: testSecret, region: "us-east-1"}

	blob := make([]byte, 64<<20)
	rand.Read(blob)
	if _, err := st.Put("big.bin", "application/octet-stream", bytes.NewReader(blob), nil); err != nil {
		b.Fatal(err)
	}
	client := ts.Client()
	url := ts.URL + "/" + testBucket + "/big.bin"

	b.SetBytes(int64(len(blob)))
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		resp := doSigned(b, client, signer, "GET", url, nil, nil, "")
		n, err := io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if err != nil || n != int64(len(blob)) {
			b.Fatalf("read %d bytes: %v", n, err)
		}
	}
}
