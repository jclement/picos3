package store

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func mustPut(t *testing.T, s *Store, key, content string) *Meta {
	t.Helper()
	m, err := s.Put(key, "text/plain", strings.NewReader(content), nil)
	if err != nil {
		t.Fatalf("put %s: %v", key, err)
	}
	return m
}

func TestSoftDeleteAndPurge(t *testing.T) {
	root := t.TempDir()
	s, err := Open(root, Options{Retain: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	mustPut(t, s, "docs/a.txt", "version one")

	if err := s.Delete("docs/a.txt"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Stat("docs/a.txt"); err == nil {
		t.Fatal("object still visible after delete")
	}
	if s.TrashUsed() != int64(len("version one")) {
		t.Fatalf("trashSize = %d", s.TrashUsed())
	}
	// The trashed copy is on disk, browsable, with its content intact.
	matches, _ := filepath.Glob(filepath.Join(root, "trash", "docs", "a.txt", "*.data"))
	if len(matches) != 1 {
		t.Fatalf("trash entries = %v", matches)
	}
	b, _ := os.ReadFile(matches[0])
	if string(b) != "version one" {
		t.Fatalf("trash content = %q", b)
	}

	// Within the window nothing is purged; after it, the version goes away.
	if n, _ := s.PurgeExpiredTrash(); n != 0 {
		t.Fatalf("purged %d too early", n)
	}
	// Backdate the trashed version (both .data and .meta share the timestamp).
	old := strconv.FormatInt(time.Now().Add(-2*time.Hour).UnixNano(), 10)
	dir := filepath.Dir(matches[0])
	base := strings.TrimSuffix(filepath.Base(matches[0]), ".data")
	if err := os.Rename(matches[0], filepath.Join(dir, old+".data")); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(dir, base+".meta"), filepath.Join(dir, old+".meta")); err != nil {
		t.Fatal(err)
	}
	n, err := s.PurgeExpiredTrash()
	if err != nil || n != 1 {
		t.Fatalf("purge = %d, %v", n, err)
	}
	if s.TrashUsed() != 0 {
		t.Fatalf("trashSize after purge = %d", s.TrashUsed())
	}
	if _, err := os.Stat(filepath.Join(root, "trash", "docs")); !os.IsNotExist(err) {
		t.Error("empty trash dirs not pruned")
	}
}

func TestOverwriteKeepsHistory(t *testing.T) {
	s, err := Open(t.TempDir(), Options{Retain: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	mustPut(t, s, "k", "v1")
	mustPut(t, s, "k", "v2-longer")

	m, err := s.Stat("k")
	if err != nil || m.Size != int64(len("v2-longer")) {
		t.Fatalf("stat after overwrite: %+v, %v", m, err)
	}
	if s.TrashUsed() != 2 { // "v1"
		t.Fatalf("trashSize = %d", s.TrashUsed())
	}
	if s.Used() != int64(len("v2-longer")) {
		t.Fatalf("used = %d", s.Used())
	}
}

func TestHardDeleteWithoutRetention(t *testing.T) {
	root := t.TempDir()
	s, err := Open(root, Options{})
	if err != nil {
		t.Fatal(err)
	}
	mustPut(t, s, "k", "data")
	if err := s.Delete("k"); err != nil {
		t.Fatal(err)
	}
	if s.TrashUsed() != 0 || s.Used() != 0 {
		t.Fatalf("used=%d trash=%d", s.Used(), s.TrashUsed())
	}
}

func TestQuotaCountsTrash(t *testing.T) {
	s, err := Open(t.TempDir(), Options{MaxSize: 10, Retain: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	mustPut(t, s, "a", "12345678") // 8 bytes live
	if err := s.Delete("a"); err != nil {
		t.Fatal(err)
	}
	// 8 bytes now in trash; a 5-byte put must exceed the 10-byte cap.
	if _, err := s.Put("b", "", strings.NewReader("12345"), nil); err != ErrQuota {
		t.Fatalf("err = %v, want ErrQuota", err)
	}
	// 2 bytes still fit.
	mustPut(t, s, "c", "12")
}

func TestScrubDetectsCorruption(t *testing.T) {
	root := t.TempDir()
	s, err := Open(root, Options{})
	if err != nil {
		t.Fatal(err)
	}
	mustPut(t, s, "good", "intact content")
	mustPut(t, s, "bad", "will be tampered")

	// Flip bytes behind the store's back.
	if err := os.WriteFile(filepath.Join(root, "data", "bad"), []byte("TAMPERED CONTENT"), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := s.Scrub()
	if err != nil {
		t.Fatal(err)
	}
	if res.Objects != 2 || len(res.Corrupt) != 1 || res.Corrupt[0] != "bad" {
		t.Fatalf("scrub = %+v", res)
	}
}

func TestScrubVerifiesMultipart(t *testing.T) {
	s, err := Open(t.TempDir(), Options{})
	if err != nil {
		t.Fatal(err)
	}
	id, err := s.CreateMultipart("mp", "application/octet-stream")
	if err != nil {
		t.Fatal(err)
	}
	e1, err := s.PutPart(id, 1, strings.NewReader(strings.Repeat("x", 1000)))
	if err != nil {
		t.Fatal(err)
	}
	e2, err := s.PutPart(id, 2, strings.NewReader("tail"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CompleteMultipart(id, []CompletePart{{1, e1}, {2, e2}}); err != nil {
		t.Fatal(err)
	}
	res, err := s.Scrub()
	if err != nil {
		t.Fatal(err)
	}
	if res.Objects != 1 || res.Skipped != 0 || len(res.Corrupt) != 0 {
		t.Fatalf("scrub = %+v", res)
	}
}

func TestCleanupUploads(t *testing.T) {
	s, err := Open(t.TempDir(), Options{})
	if err != nil {
		t.Fatal(err)
	}
	id, err := s.CreateMultipart("stale", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.PutPart(id, 1, strings.NewReader("part data")); err != nil {
		t.Fatal(err)
	}
	// Fresh upload survives a 1h TTL sweep.
	if n, _ := s.CleanupUploads(time.Hour); n != 0 {
		t.Fatalf("aborted %d fresh uploads", n)
	}
	// Backdate everything in the upload dir, then it should be reaped.
	stale := time.Now().Add(-2 * time.Hour)
	entries, _ := os.ReadDir(s.uploadDir(id))
	for _, e := range entries {
		os.Chtimes(filepath.Join(s.uploadDir(id), e.Name()), stale, stale)
	}
	n, err := s.CleanupUploads(time.Hour)
	if err != nil || n != 1 {
		t.Fatalf("cleanup = %d, %v", n, err)
	}
	if _, _, err := s.ListParts(id); err == nil {
		t.Error("upload still exists after cleanup")
	}
}
