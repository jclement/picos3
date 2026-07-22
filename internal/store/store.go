// Package store implements a tiny filesystem-backed object store.
//
// Objects live at their key paths under <root>/data so the store is directly
// browsable; per-object metadata (content type, ETag) lives in a parallel tree
// under <root>/meta. Writes stream to <root>/tmp and are renamed into place,
// so committed objects are always complete.
package store

import (
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

var (
	ErrNotFound   = errors.New("object not found")
	ErrAppendOnly = errors.New("store is append-only")
	ErrQuota      = errors.New("store size limit exceeded")
	ErrInvalidKey = errors.New("invalid object key")
	ErrBadDigest  = errors.New("content does not match provided digest")
	ErrConflict   = errors.New("key conflicts with an existing object")
)

// Meta describes a stored object.
type Meta struct {
	Key         string
	Size        int64
	ETag        string // MD5 hex for single PUTs, "<md5>-<n>" for multipart
	ContentType string
	ModTime     time.Time
}

type sidecar struct {
	ContentType string `json:"contentType"`
	ETag        string `json:"etag"`
}

// Store is a single-bucket object store rooted at a directory.
type Store struct {
	root       string
	appendOnly bool
	maxSize    int64 // 0 = unlimited

	mu   sync.Mutex
	size int64 // committed object bytes
}

// Open initializes the directory layout and computes current usage.
func Open(root string, appendOnly bool, maxSize int64) (*Store, error) {
	s := &Store{root: root, appendOnly: appendOnly, maxSize: maxSize}
	for _, d := range []string{s.dataRoot(), s.metaRoot(), s.tmpRoot()} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return nil, err
		}
	}
	err := filepath.WalkDir(s.dataRoot(), func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		s.size += info.Size()
		return nil
	})
	if err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) dataRoot() string { return filepath.Join(s.root, "data") }
func (s *Store) metaRoot() string { return filepath.Join(s.root, "meta") }
func (s *Store) tmpRoot() string  { return filepath.Join(s.root, "tmp") }

// Used returns committed bytes.
func (s *Store) Used() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.size
}

// MaxSize returns the configured limit (0 = unlimited).
func (s *Store) MaxSize() int64 { return s.maxSize }

// AppendOnly reports whether overwrites/deletes are disabled.
func (s *Store) AppendOnly() bool { return s.appendOnly }

// ValidateKey rejects keys that cannot be mapped safely onto the filesystem.
func ValidateKey(key string) error {
	if key == "" || len(key) > 1024 || strings.ContainsAny(key, "\x00") {
		return ErrInvalidKey
	}
	for _, seg := range strings.Split(key, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return ErrInvalidKey
		}
	}
	return nil
}

func (s *Store) objPath(key string) string {
	return filepath.Join(s.dataRoot(), filepath.FromSlash(key))
}

func (s *Store) metaPath(key string) string {
	return filepath.Join(s.metaRoot(), filepath.FromSlash(key)+".json")
}

func (s *Store) exists(key string) bool {
	info, err := os.Stat(s.objPath(key))
	return err == nil && !info.IsDir()
}

// quotaWriter aborts a streaming write once the store limit would be passed.
// base is the committed usage that will remain after this write commits
// (i.e. excluding any object being overwritten).
type quotaWriter struct {
	s       *Store
	base    int64
	written int64
}

func (q *quotaWriter) Write(p []byte) (int, error) {
	if q.s.maxSize > 0 {
		q.written += int64(len(p))
		if q.base+q.written > q.s.maxSize {
			return 0, ErrQuota
		}
	}
	return len(p), nil
}

func (s *Store) tempFile() (*os.File, error) {
	return os.CreateTemp(s.tmpRoot(), "put-*")
}

// Put streams r into key. If expectedMD5 is non-nil (from Content-MD5) the
// write fails with ErrBadDigest on mismatch. Returns the committed Meta.
func (s *Store) Put(key, contentType string, r io.Reader, expectedMD5 []byte) (*Meta, error) {
	if err := ValidateKey(key); err != nil {
		return nil, err
	}
	if s.appendOnly && s.exists(key) {
		return nil, ErrAppendOnly
	}
	var oldSize int64
	if info, err := os.Stat(s.objPath(key)); err == nil && !info.IsDir() {
		oldSize = info.Size()
	}

	tmp, err := s.tempFile()
	if err != nil {
		return nil, err
	}
	defer func() {
		tmp.Close()
		os.Remove(tmp.Name())
	}()

	h := md5.New()
	qw := &quotaWriter{s: s, base: s.Used() - oldSize}
	n, err := io.Copy(io.MultiWriter(tmp, h, qw), r)
	if err != nil {
		return nil, err
	}
	sum := h.Sum(nil)
	if expectedMD5 != nil && !equalBytes(sum, expectedMD5) {
		return nil, ErrBadDigest
	}
	if err := tmp.Sync(); err != nil {
		return nil, err
	}
	return s.commit(key, contentType, hex.EncodeToString(sum), tmp.Name(), n)
}

// commit atomically moves a fully-written temp file into place, enforcing
// append-only and quota under the store lock.
func (s *Store) commit(key, contentType, etag, tmpPath string, n int64) (*Meta, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	var oldSize int64
	if info, err := os.Stat(s.objPath(key)); err == nil {
		if info.IsDir() {
			return nil, ErrConflict
		}
		if s.appendOnly {
			return nil, ErrAppendOnly
		}
		oldSize = info.Size()
	}
	if s.maxSize > 0 && s.size-oldSize+n > s.maxSize {
		return nil, ErrQuota
	}

	dst := s.objPath(key)
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return nil, mapPathErr(err)
	}
	mp := s.metaPath(key)
	if err := os.MkdirAll(filepath.Dir(mp), 0o755); err != nil {
		return nil, mapPathErr(err)
	}
	mb, _ := json.Marshal(sidecar{ContentType: contentType, ETag: etag})
	if err := os.WriteFile(mp, mb, 0o644); err != nil {
		return nil, err
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		os.Remove(mp)
		return nil, mapPathErr(err)
	}
	s.size += n - oldSize

	info, err := os.Stat(dst)
	if err != nil {
		return nil, err
	}
	return &Meta{Key: key, Size: n, ETag: etag, ContentType: contentType, ModTime: info.ModTime()}, nil
}

// mapPathErr converts "a component of the path is a file" errors into
// ErrConflict (S3 allows keys "a" and "a/b" to coexist; this store cannot).
func mapPathErr(err error) error {
	if errors.Is(err, os.ErrExist) || strings.Contains(err.Error(), "not a directory") {
		return ErrConflict
	}
	return err
}

func (s *Store) loadSidecar(key string) sidecar {
	var sc sidecar
	if b, err := os.ReadFile(s.metaPath(key)); err == nil {
		_ = json.Unmarshal(b, &sc)
	}
	if sc.ContentType == "" {
		sc.ContentType = "application/octet-stream"
	}
	return sc
}

// Stat returns metadata for key.
func (s *Store) Stat(key string) (*Meta, error) {
	if err := ValidateKey(key); err != nil {
		return nil, err
	}
	info, err := os.Stat(s.objPath(key))
	if err != nil || info.IsDir() {
		return nil, ErrNotFound
	}
	sc := s.loadSidecar(key)
	return &Meta{Key: key, Size: info.Size(), ETag: sc.ETag, ContentType: sc.ContentType, ModTime: info.ModTime()}, nil
}

// Open returns metadata plus a seekable reader for key.
func (s *Store) Open(key string) (*Meta, io.ReadSeekCloser, error) {
	meta, err := s.Stat(key)
	if err != nil {
		return nil, nil, err
	}
	f, err := os.Open(s.objPath(key))
	if err != nil {
		return nil, nil, ErrNotFound
	}
	return meta, f, nil
}

// Delete removes key. Deleting a missing key is not an error (matches S3).
func (s *Store) Delete(key string) error {
	if err := ValidateKey(key); err != nil {
		return err
	}
	if s.appendOnly {
		return ErrAppendOnly
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	info, err := os.Stat(s.objPath(key))
	if err != nil || info.IsDir() {
		return nil
	}
	if err := os.Remove(s.objPath(key)); err != nil {
		return err
	}
	s.size -= info.Size()
	os.Remove(s.metaPath(key))
	s.pruneEmptyDirs(filepath.Dir(s.objPath(key)), s.dataRoot())
	s.pruneEmptyDirs(filepath.Dir(s.metaPath(key)), s.metaRoot())
	return nil
}

// pruneEmptyDirs removes now-empty parent directories up to (excluding) stop.
func (s *Store) pruneEmptyDirs(dir, stop string) {
	for dir != stop && strings.HasPrefix(dir, stop) {
		if err := os.Remove(dir); err != nil {
			return // not empty (or gone) — done
		}
		dir = filepath.Dir(dir)
	}
}

// List returns all objects whose key starts with prefix and is > startAfter,
// in S3 (UTF-8 byte) order.
func (s *Store) List(prefix, startAfter string) ([]Meta, error) {
	var keys []string
	err := filepath.WalkDir(s.dataRoot(), func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(s.dataRoot(), path)
		if err != nil {
			return err
		}
		key := filepath.ToSlash(rel)
		if strings.HasPrefix(key, prefix) && key > startAfter {
			keys = append(keys, key)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(keys)
	metas := make([]Meta, 0, len(keys))
	for _, k := range keys {
		if m, err := s.Stat(k); err == nil {
			metas = append(metas, *m)
		}
	}
	return metas, nil
}

func equalBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// FormatETag renders a stored ETag as the quoted wire form.
func FormatETag(etag string) string { return fmt.Sprintf("%q", etag) }
