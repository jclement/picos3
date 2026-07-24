package server

import (
	"io"
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jclement/picos3/internal/store"
)

func TestStatsDisabledByDefault(t *testing.T) {
	e := newEnv(t, false, 0)
	resp, err := e.srv.Client().Get(e.url("/stats"))
	if err != nil {
		t.Fatal(err)
	}
	// Without the flag, /stats is just an unauthenticated request for bucket
	// "stats" and must be denied.
	wantStatus(t, resp, 403)
}

func TestStatsPage(t *testing.T) {
	st, err := store.Open(t.TempDir(), store.Options{MaxSize: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	s := New(Config{AccessKey: testAccess, SecretKey: testSecret, Bucket: testBucket, Region: "us-east-1", Stats: true}, st, log)
	ts := httptest.NewServer(s)
	t.Cleanup(ts.Close)
	e := &env{srv: ts, signer: &testSigner{accessKey: testAccess, secretKey: testSecret, region: "us-east-1"}, store: st}

	wantStatus(t, e.put(t, "a.bin", []byte(strings.Repeat("x", 5000)), nil), 200)
	wantStatus(t, e.put(t, "b.bin", []byte("tiny"), nil), 200)

	resp, err := ts.Client().Get(ts.URL + "/stats")
	if err != nil {
		t.Fatal(err)
	}
	body := wantStatus(t, resp, 200)
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Errorf("Content-Type = %s", ct)
	}
	for _, want := range []string{"picos3", "5 KB", "2 objects", "Capacity", "Objects by size", "last 24 hours"} {
		if !strings.Contains(body, want) {
			t.Errorf("page missing %q", want)
		}
	}
	// Self-contained: no external URLs, no scripts.
	for _, banned := range []string{"http://", "https://", "<script"} {
		if strings.Contains(body, banned) {
			t.Errorf("page contains %q — must be self-contained", banned)
		}
	}

	// Snapshot caching: a PUT right after a render must not appear until the
	// TTL passes (we only check the cache serves identical bytes, cheaply).
	wantStatus(t, e.put(t, "c.bin", []byte("later"), nil), 200)
	resp, err = ts.Client().Get(ts.URL + "/stats")
	if err != nil {
		t.Fatal(err)
	}
	body2 := wantStatus(t, resp, 200)
	if body2 != body {
		t.Error("stats page not served from cache within TTL")
	}
}

func TestReadOnlyCredential(t *testing.T) {
	st, err := store.Open(t.TempDir(), store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	s := New(Config{
		AccessKey: testAccess, SecretKey: testSecret,
		ROAccessKey: "ROKEY", ROSecretKey: "rosecret",
		Bucket: testBucket, Region: "us-east-1",
	}, st, log)
	ts := httptest.NewServer(s)
	t.Cleanup(ts.Close)
	rw := &env{srv: ts, signer: &testSigner{accessKey: testAccess, secretKey: testSecret, region: "us-east-1"}, store: st}
	ro := &testSigner{accessKey: "ROKEY", secretKey: "rosecret", region: "us-east-1"}

	wantStatus(t, rw.put(t, "doc.txt", []byte("hello"), nil), 200)

	// Read-only key can GET, HEAD, and list.
	resp := doSigned(t, ts.Client(), ro, "GET", ts.URL+"/"+testBucket+"/doc.txt", nil, nil, "")
	if body := wantStatus(t, resp, 200); body != "hello" {
		t.Errorf("body = %q", body)
	}
	resp = doSigned(t, ts.Client(), ro, "GET", ts.URL+"/"+testBucket+"?list-type=2", nil, nil, "")
	wantStatus(t, resp, 200)

	// ...but not PUT, DELETE, or POST.
	resp = doSigned(t, ts.Client(), ro, "PUT", ts.URL+"/"+testBucket+"/new.txt", []byte("x"), nil, "")
	body := wantStatus(t, resp, 403)
	if !strings.Contains(body, "read-only") {
		t.Errorf("body = %s", body)
	}
	resp = doSigned(t, ts.Client(), ro, "DELETE", ts.URL+"/"+testBucket+"/doc.txt", nil, nil, "")
	wantStatus(t, resp, 403)
	if _, err := st.Stat("doc.txt"); err != nil {
		t.Error("object deleted by read-only credential")
	}

	// Wrong secret on the RO key still fails signature verification.
	bad := &testSigner{accessKey: "ROKEY", secretKey: "wrong", region: "us-east-1"}
	resp = doSigned(t, ts.Client(), bad, "GET", ts.URL+"/"+testBucket+"/doc.txt", nil, nil, "")
	wantStatus(t, resp, 403)
}

func TestMetricsEndpoint(t *testing.T) {
	st, err := store.Open(t.TempDir(), store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	s := New(Config{AccessKey: testAccess, SecretKey: testSecret, Bucket: testBucket, Region: "us-east-1", Metrics: true}, st, log)
	ts := httptest.NewServer(s)
	t.Cleanup(ts.Close)
	e := &env{srv: ts, signer: &testSigner{accessKey: testAccess, secretKey: testSecret, region: "us-east-1"}, store: st}

	wantStatus(t, e.put(t, "m.bin", []byte("metrics!"), nil), 200)

	resp, err := ts.Client().Get(ts.URL + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	body := wantStatus(t, resp, 200)
	for _, want := range []string{
		`picos3_requests_total{method="PUT"} 1`,
		`picos3_store_bytes{state="live"} 8`,
		"picos3_store_objects 1",
		"# TYPE picos3_responses_total counter",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics missing %q", want)
		}
	}
}

func TestBlockedWritesCountedSeparately(t *testing.T) {
	st, err := store.Open(t.TempDir(), store.Options{AppendOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	s := New(Config{AccessKey: testAccess, SecretKey: testSecret, Bucket: testBucket, Region: "us-east-1", Metrics: true}, st, log)
	ts := httptest.NewServer(s)
	t.Cleanup(ts.Close)
	e := &env{srv: ts, signer: &testSigner{accessKey: testAccess, secretKey: testSecret, region: "us-east-1"}, store: st}

	wantStatus(t, e.put(t, "locked", []byte("v1"), nil), 200)
	wantStatus(t, e.put(t, "locked", []byte("v2"), nil), 403)
	wantStatus(t, e.put(t, "locked", []byte("v3"), nil), 403)

	if got := s.metrics.immutableDenied.Load(); got != 2 {
		t.Errorf("immutableDenied = %d, want 2", got)
	}
	if got := s.metrics.authFail.Load(); got != 0 {
		t.Errorf("authFail = %d — append-only denials must not count as auth failures", got)
	}

	resp, err := ts.Client().Get(ts.URL + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	body := wantStatus(t, resp, 200)
	if !strings.Contains(body, `picos3_blocked_writes_total{reason="immutable"} 2`) {
		t.Errorf("metrics missing blocked writes: %s", body)
	}
}

func TestStatsCountsAuthFailures(t *testing.T) {
	st, err := store.Open(t.TempDir(), store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	s := New(Config{AccessKey: testAccess, SecretKey: testSecret, Bucket: testBucket, Region: "us-east-1", Stats: true}, st, log)
	ts := httptest.NewServer(s)
	t.Cleanup(ts.Close)

	// Three unauthenticated requests.
	for range 3 {
		resp, err := ts.Client().Get(ts.URL + "/" + testBucket + "?list-type=2")
		if err != nil {
			t.Fatal(err)
		}
		readBody(t, resp)
	}
	if got := s.metrics.authFail.Load(); got != 3 {
		t.Errorf("authFail = %d, want 3", got)
	}
}
