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
