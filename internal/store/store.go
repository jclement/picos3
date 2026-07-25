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
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	ErrNotFound     = errors.New("object not found")
	ErrAppendOnly   = errors.New("store is append-only")
	ErrQuota        = errors.New("store size limit exceeded")
	ErrInvalidKey   = errors.New("invalid object key")
	ErrBadDigest    = errors.New("content does not match provided digest")
	ErrConflict     = errors.New("key conflicts with an existing object")
	ErrPrecondition = errors.New("object precondition failed")
)

// ChecksumError reports an S3 additional-checksum mismatch.
type ChecksumError struct {
	Algorithm string
}

func (e ChecksumError) Error() string {
	return "x-amz-checksum-" + e.Algorithm + " does not match the object"
}

// Meta describes a stored object.
type Meta struct {
	Key          string
	Size         int64
	ETag         string // MD5 hex for single PUTs, "<md5>-<n>" for multipart
	MD5          string
	ContentType  string
	ModTime      time.Time
	Checksums    map[string]string
	ChecksumType string
	Headers      map[string]string
}

type sidecar struct {
	ContentType string `json:"contentType"`
	ETag        string `json:"etag"`
	// MD5 of the full object; equals ETag for single PUTs but is also kept
	// for multipart objects (whose ETag is md5-of-md5s) so scrub can verify.
	MD5 string `json:"md5,omitempty"`
	// Additional S3 checksums, keyed by lower-case algorithm name.
	Checksums    map[string]string `json:"checksums,omitempty"`
	ChecksumType string            `json:"checksumType,omitempty"`
	Headers      map[string]string `json:"headers,omitempty"`
}

// PutCondition is evaluated while the commit lock is held.
type PutCondition struct {
	IfNoneMatch bool
	IfMatch     string // HTTP If-Match value; empty means no condition
}

// Options configures a Store.
type Options struct {
	AppendOnly bool
	MaxSize    int64         // total bytes including trash; 0 = unlimited
	Retain     time.Duration // soft-delete window; 0 = hard deletes
}

// Store is a single-bucket object store rooted at a directory.
type Store struct {
	root       string
	appendOnly bool
	maxSize    int64
	retain     time.Duration

	mu            sync.Mutex
	mpMu          sync.Mutex
	size          int64 // committed object bytes
	trashSize     int64 // soft-deleted bytes awaiting purge
	multipartSize int64 // durable in-progress multipart part bytes
	objectCount   int64
	trashCount    int64 // soft-deleted versions awaiting purge

	lastScrub     *ScrubResult
	lastScrubTime time.Time

	histMu sync.Mutex
	hist   *SizeHistogram
}

// Open initializes the directory layout and computes current usage.
func Open(root string, opts Options) (*Store, error) {
	s := &Store{root: root, appendOnly: opts.AppendOnly, maxSize: opts.MaxSize, retain: opts.Retain}
	for _, d := range []string{s.dataRoot(), s.metaRoot(), s.tmpRoot(), s.trashRoot()} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return nil, err
		}
	}
	if err := s.recoverCommits(); err != nil {
		return nil, fmt.Errorf("recovering interrupted commit: %w", err)
	}
	s.cleanupOrphanTemps()
	sum := func(dir string, total, count *int64, countExt string) error {
		return filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			info, err := d.Info()
			if err != nil {
				return err
			}
			*total += info.Size()
			if countExt == "" || strings.HasSuffix(d.Name(), countExt) {
				*count++
			}
			return nil
		})
	}
	if err := sum(s.dataRoot(), &s.size, &s.objectCount, ""); err != nil {
		return nil, err
	}
	var trashDataBytes int64
	if err := sum(s.trashRoot(), &trashDataBytes, &s.trashCount, ".data"); err != nil {
		return nil, err
	}
	s.trashSize = trashDataBytes
	s.multipartSize = s.scanMultipartBytes()
	return s, nil
}

func (s *Store) dataRoot() string  { return filepath.Join(s.root, "data") }
func (s *Store) metaRoot() string  { return filepath.Join(s.root, "meta") }
func (s *Store) tmpRoot() string   { return filepath.Join(s.root, "tmp") }
func (s *Store) trashRoot() string { return filepath.Join(s.root, "trash") }

// Used returns committed bytes (excluding trash).
func (s *Store) Used() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.size
}

// TrashUsed returns bytes held by soft-deleted objects.
func (s *Store) TrashUsed() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.trashSize
}

// MultipartUsed returns durable bytes held by in-progress multipart uploads.
func (s *Store) MultipartUsed() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.multipartSize
}

// TotalUsed returns quota-relevant committed, trash, and multipart bytes.
func (s *Store) TotalUsed() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.totalUsedLocked()
}

// totalUsedLocked is the quota-relevant footprint. Callers hold s.mu.
func (s *Store) totalUsedLocked() int64 { return s.size + s.trashSize + s.multipartSize }

// MaxSize returns the configured limit (0 = unlimited).
func (s *Store) MaxSize() int64 { return s.maxSize }

// AppendOnly reports whether overwrites/deletes are disabled.
func (s *Store) AppendOnly() bool { return s.appendOnly }

// ValidateKey rejects keys that cannot be mapped safely onto the filesystem.
func ValidateKey(key string) error {
	// Backslash is a path separator on Windows. Reject it on every platform so
	// the same key cannot be safe on Unix but escape the store root on Windows.
	if key == "" || len(key) > 1024 || strings.ContainsAny(key, "\x00\\") {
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
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.existsLocked(key)
}

func (s *Store) existsLocked(key string) bool {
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
	return s.PutConditional(key, contentType, r, expectedMD5, nil, nil, PutCondition{})
}

// PutConditional streams and atomically commits an object. Additional
// checksums are persisted after the caller has verified them while reading r.
func (s *Store) PutConditional(key, contentType string, r io.Reader, expectedMD5 []byte, checksums, headers map[string]string, cond PutCondition) (*Meta, error) {
	checksumType := ""
	if len(checksums) > 0 {
		checksumType = "FULL_OBJECT"
	}
	return s.PutConditionalWithChecksumType(key, contentType, r, expectedMD5, checksums, checksumType, headers, cond)
}

// PutConditionalWithChecksumType is used by server-side copy to preserve the
// checksum type of a multipart source object.
func (s *Store) PutConditionalWithChecksumType(key, contentType string, r io.Reader, expectedMD5 []byte, checksums map[string]string, checksumType string, headers map[string]string, cond PutCondition) (*Meta, error) {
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
	qw := &quotaWriter{s: s, base: s.TotalUsed() - oldSize}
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
	etag := hex.EncodeToString(sum)
	return s.commit(key, contentType, etag, etag, checksums, checksumType, headers, tmp.Name(), n, cond, 0)
}

// commit atomically moves a fully-written temp file into place, enforcing
// append-only and quota under the store lock. When a retention window is
// configured, the previous version of an overwritten object moves to trash.
func (s *Store) commit(key, contentType, etag, md5hex string, checksums map[string]string, checksumType string, headers map[string]string, tmpPath string, n int64, cond PutCondition, quotaCredit int64) (*Meta, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	var oldSize int64
	exists := false
	if info, err := os.Stat(s.objPath(key)); err == nil {
		if info.IsDir() {
			return nil, ErrConflict
		}
		if s.appendOnly {
			return nil, ErrAppendOnly
		}
		exists = true
		oldSize = info.Size()
	}
	current := s.loadSidecar(key)
	if cond.IfNoneMatch && exists {
		return nil, ErrPrecondition
	}
	if cond.IfMatch != "" && !matchesIfMatch(cond.IfMatch, current.ETag, exists) {
		return nil, ErrPrecondition
	}
	preserve := exists && s.retain > 0
	if s.maxSize > 0 {
		after := s.totalUsedLocked() + n - quotaCredit
		if !preserve {
			after -= oldSize
		}
		if after > s.maxSize {
			return nil, ErrQuota
		}
	}

	dst := s.objPath(key)
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return nil, mapPathErr(err)
	}
	mp := s.metaPath(key)
	if err := os.MkdirAll(filepath.Dir(mp), 0o755); err != nil {
		return nil, mapPathErr(err)
	}
	newSidecar := sidecar{
		ContentType: contentType, ETag: etag, MD5: md5hex,
		Checksums: cloneStrings(checksums), ChecksumType: checksumType, Headers: cloneStrings(headers),
	}
	mb, _ := json.Marshal(newSidecar)
	metaTmp, err := os.CreateTemp(s.tmpRoot(), "meta-*")
	if err != nil {
		return nil, err
	}
	metaTmpPath := metaTmp.Name()
	defer os.Remove(metaTmpPath)
	if _, err := metaTmp.Write(mb); err != nil {
		metaTmp.Close()
		return nil, err
	}
	if err := metaTmp.Sync(); err != nil {
		metaTmp.Close()
		return nil, err
	}
	if err := metaTmp.Close(); err != nil {
		return nil, err
	}

	journalPath, err := s.writeCommitJournal(commitJournal{
		Key: key, DataTemp: tmpPath, MetaTemp: metaTmpPath, Sidecar: newSidecar,
	})
	if err != nil {
		return nil, err
	}
	if preserve {
		preservedSize := oldSize
		trashData, trashMeta, err := s.moveToTrashLocked(key, oldSize)
		if err != nil {
			os.Remove(journalPath)
			return nil, err
		}
		oldSize = 0
		if err := os.Rename(tmpPath, dst); err != nil {
			// Roll back the retained object so a failed PUT cannot make the
			// previous live value disappear.
			_ = os.Rename(trashData, dst)
			if trashMeta != "" {
				_ = os.Rename(trashMeta, mp)
			}
			s.size += preservedSize
			s.objectCount++
			s.trashSize -= preservedSize
			s.trashCount--
			os.Remove(journalPath)
			return nil, mapPathErr(err)
		}
	} else if err := os.Rename(tmpPath, dst); err != nil {
		os.Remove(journalPath)
		return nil, mapPathErr(err)
	}
	if err := os.Rename(metaTmpPath, mp); err != nil {
		// A rename can fail on filesystems with unusual replacement rules.
		// Fall back to the journal's bytes before exposing the object.
		if writeErr := os.WriteFile(mp, mb, 0o644); writeErr != nil {
			// Keep the journal: startup recovery can finish the metadata commit.
			return nil, errors.Join(err, writeErr)
		}
	}
	// fsync the parent directory so the rename itself survives power loss,
	// not just the file contents (best effort — not supported everywhere).
	syncDir(filepath.Dir(dst))
	syncDir(filepath.Dir(mp))
	os.Remove(journalPath)
	syncDir(s.tmpRoot())
	s.size += n - oldSize
	s.multipartSize -= quotaCredit
	if !exists || preserve {
		// brand-new key, or the old version moved to trash (which already
		// decremented the live count)
		s.objectCount++
	}

	info, err := os.Stat(dst)
	if err != nil {
		return nil, err
	}
	return &Meta{
		Key: key, Size: n, ETag: etag, ContentType: contentType, ModTime: info.ModTime(),
		MD5: md5hex, Checksums: cloneStrings(checksums), ChecksumType: checksumType, Headers: cloneStrings(headers),
	}, nil
}

func matchesIfMatch(value, etag string, exists bool) bool {
	for _, candidate := range strings.Split(value, ",") {
		candidate = strings.TrimSpace(candidate)
		if candidate == "*" {
			return exists
		}
		if strings.HasPrefix(candidate, "W/") {
			continue
		}
		if exists && strings.Trim(candidate, "\"") == etag {
			return true
		}
	}
	return false
}

// syncDir fsyncs a directory so a just-completed rename in it is durable.
func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		d.Sync() // ignore errors: unsupported on some platforms/filesystems
		d.Close()
	}
}

type commitJournal struct {
	Key      string  `json:"key"`
	DataTemp string  `json:"dataTemp"`
	MetaTemp string  `json:"metaTemp"`
	Sidecar  sidecar `json:"sidecar"`
}

func (s *Store) writeCommitJournal(j commitJournal) (string, error) {
	f, err := os.CreateTemp(s.tmpRoot(), "commit-*.journal.tmp")
	if err != nil {
		return "", err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err := json.NewEncoder(f).Encode(j); err != nil {
		f.Close()
		return "", err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return "", err
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	dst := strings.TrimSuffix(tmp, ".tmp")
	if err := os.Rename(tmp, dst); err != nil {
		return "", err
	}
	syncDir(s.tmpRoot())
	return dst, nil
}

// recoverCommits finishes an interrupted two-file object commit before the
// server starts accepting requests. The journal embeds the sidecar so metadata
// remains recoverable even if its staged file was lost.
func (s *Store) recoverCommits() error {
	journals, err := filepath.Glob(filepath.Join(s.tmpRoot(), "commit-*.journal"))
	if err != nil {
		return err
	}
	for _, path := range journals {
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		var j commitJournal
		if err := json.Unmarshal(b, &j); err != nil || ValidateKey(j.Key) != nil ||
			!withinDir(s.tmpRoot(), j.DataTemp) || !withinDir(s.tmpRoot(), j.MetaTemp) {
			return fmt.Errorf("invalid commit journal %s", filepath.Base(path))
		}
		dst, mp := s.objPath(j.Key), s.metaPath(j.Key)
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(mp), 0o755); err != nil {
			return err
		}
		if _, err := os.Stat(j.DataTemp); err == nil {
			if s.retain > 0 {
				if info, statErr := os.Stat(dst); statErr == nil && !info.IsDir() {
					if err := s.moveToTrashRecovery(j.Key); err != nil {
						return err
					}
				}
			}
			if err := os.Rename(j.DataTemp, dst); err != nil {
				return err
			}
		}
		if _, err := os.Stat(j.MetaTemp); err == nil {
			if err := os.Rename(j.MetaTemp, mp); err != nil {
				return err
			}
		} else {
			mb, _ := json.Marshal(j.Sidecar)
			if err := os.WriteFile(mp, mb, 0o644); err != nil {
				return err
			}
		}
		syncDir(filepath.Dir(dst))
		syncDir(filepath.Dir(mp))
		if err := os.Remove(path); err != nil {
			return err
		}
	}
	syncDir(s.tmpRoot())
	return nil
}

func withinDir(root, path string) bool {
	rel, err := filepath.Rel(root, path)
	return err == nil && rel != "." && rel != ".." &&
		!strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}

func (s *Store) cleanupOrphanTemps() {
	for _, pattern := range []string{"put-*", "meta-*", "commit-*.journal.tmp"} {
		paths, _ := filepath.Glob(filepath.Join(s.tmpRoot(), pattern))
		for _, path := range paths {
			if info, err := os.Stat(path); err == nil && !info.IsDir() {
				_ = os.Remove(path)
			}
		}
	}
}

func (s *Store) moveToTrashRecovery(key string) error {
	dir := filepath.Join(s.trashRoot(), filepath.FromSlash(key))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	base := strconv.FormatInt(time.Now().UnixNano(), 10)
	if err := os.Rename(s.objPath(key), filepath.Join(dir, base+".data")); err != nil {
		return err
	}
	_ = os.Rename(s.metaPath(key), filepath.Join(dir, base+".meta"))
	return nil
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
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.statLocked(key)
}

func (s *Store) statLocked(key string) (*Meta, error) {
	info, err := os.Stat(s.objPath(key))
	if err != nil || info.IsDir() {
		return nil, ErrNotFound
	}
	sc := s.loadSidecar(key)
	return &Meta{
		Key: key, Size: info.Size(), ETag: sc.ETag, ContentType: sc.ContentType,
		MD5: sc.MD5, ModTime: info.ModTime(), Checksums: cloneStrings(sc.Checksums),
		ChecksumType: sc.ChecksumType, Headers: cloneStrings(sc.Headers),
	}, nil
}

// Open returns metadata plus a seekable reader for key.
func (s *Store) Open(key string) (*Meta, io.ReadSeekCloser, error) {
	if err := ValidateKey(key); err != nil {
		return nil, nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	meta, err := s.statLocked(key)
	if err != nil {
		return nil, nil, err
	}
	f, err := os.Open(s.objPath(key))
	if err != nil {
		return nil, nil, ErrNotFound
	}
	return meta, f, nil
}

func cloneStrings(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

// Delete removes key. Deleting a missing key is not an error (matches S3).
// With a retention window configured this is a soft delete: the object moves
// to the trash tree and is purged after the window expires.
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
	if s.retain > 0 {
		if _, _, err := s.moveToTrashLocked(key, info.Size()); err != nil {
			return err
		}
	} else {
		if err := os.Remove(s.objPath(key)); err != nil {
			return err
		}
		s.size -= info.Size()
		s.objectCount--
		os.Remove(s.metaPath(key))
	}
	s.pruneEmptyDirs(filepath.Dir(s.objPath(key)), s.dataRoot())
	s.pruneEmptyDirs(filepath.Dir(s.metaPath(key)), s.metaRoot())
	return nil
}

// moveToTrashLocked relocates key's current data and sidecar into the trash
// tree as trash/<key>/<unixnano>.data|.meta. The timestamp in the filename
// (not the file's mtime, which rename preserves) drives purge age. Callers
// hold s.mu.
func (s *Store) moveToTrashLocked(key string, size int64) (dataPath, metaPath string, err error) {
	dir := filepath.Join(s.trashRoot(), filepath.FromSlash(key))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", "", mapPathErr(err)
	}
	base := strconv.FormatInt(time.Now().UnixNano(), 10)
	dataPath = filepath.Join(dir, base+".data")
	metaPath = filepath.Join(dir, base+".meta")
	if err := os.Rename(s.objPath(key), dataPath); err != nil {
		return "", "", err
	}
	// Best-effort for the sidecar; the data file is what matters.
	if err := os.Rename(s.metaPath(key), metaPath); err != nil {
		metaPath = ""
	}
	s.size -= size
	s.objectCount--
	s.trashSize += size
	s.trashCount++
	return dataPath, metaPath, nil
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
	s.mu.Lock()
	defer s.mu.Unlock()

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
		if m, err := s.statLocked(k); err == nil {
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
