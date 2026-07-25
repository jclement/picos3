package store

import (
	"crypto/md5"
	"encoding/hex"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Background maintenance: purging expired trash, aborting stale multipart
// uploads, and scrubbing stored objects against their recorded digests.

// PurgeExpiredTrash removes soft-deleted versions older than the retention
// window and returns the number of versions purged. A no-op when retention
// is disabled.
func (s *Store) PurgeExpiredTrash() (int, error) {
	if s.retain <= 0 {
		return 0, nil
	}
	cutoff := time.Now().Add(-s.retain).UnixNano()
	purged := 0
	err := filepath.WalkDir(s.trashRoot(), func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		name := d.Name()
		ext := filepath.Ext(name) // ".data" or ".meta"
		if ext != ".data" && ext != ".meta" {
			return nil
		}
		ts, perr := strconv.ParseInt(strings.TrimSuffix(name, ext), 10, 64)
		if perr != nil || ts >= cutoff {
			return nil
		}
		info, serr := d.Info()
		if rerr := os.Remove(path); rerr != nil {
			return nil // best effort; retry next sweep
		}
		if ext == ".data" {
			purged++
			s.mu.Lock()
			if serr == nil {
				s.trashSize -= info.Size()
			}
			s.trashCount--
			s.mu.Unlock()
		}
		s.pruneEmptyDirs(filepath.Dir(path), s.trashRoot())
		return nil
	})
	return purged, err
}

// CleanupUploads aborts multipart uploads with no activity (newest file in
// the upload directory) for longer than ttl. Returns the number aborted.
func (s *Store) CleanupUploads(ttl time.Duration) (int, error) {
	if ttl <= 0 {
		return 0, nil
	}
	uploads, err := s.ListUploads()
	if err != nil {
		return 0, err
	}
	cutoff := time.Now().Add(-ttl)
	aborted := 0
	for _, u := range uploads {
		// Activity = newest file mtime in the upload dir (upload.json at
		// creation, part files as they land).
		var newest time.Time
		entries, _ := os.ReadDir(s.uploadDir(u.ID))
		for _, e := range entries {
			if info, err := e.Info(); err == nil && info.ModTime().After(newest) {
				newest = info.ModTime()
			}
		}
		if !newest.IsZero() && newest.Before(cutoff) {
			if s.AbortMultipartForKey(u.ID, u.Key) == nil {
				aborted++
			}
		}
	}
	return aborted, nil
}

// ScrubResult summarizes one scrub pass.
type ScrubResult struct {
	Objects int      // objects checked
	Skipped int      // objects with no verifiable digest on record
	Corrupt []string // keys whose content no longer matches its digest
}

// Scrub re-reads every object and verifies its MD5 against the recorded
// digest, detecting bit-rot or out-of-band tampering. Reads happen without
// the store lock, so it can run alongside live traffic.
func (s *Store) Scrub() (*ScrubResult, error) {
	metas, err := s.List("", "")
	if err != nil {
		return nil, err
	}
	res := &ScrubResult{}
	for _, m := range metas {
		current, f, err := s.Open(m.Key)
		if err != nil {
			res.Corrupt = append(res.Corrupt, m.Key)
			continue
		}
		want := current.MD5
		if want == "" && !strings.Contains(current.ETag, "-") {
			want = current.ETag // pre-MD5-sidecar objects: single-PUT ETag is the MD5
		}
		if want == "" {
			f.Close()
			res.Skipped++
			continue
		}
		h := md5.New()
		_, cerr := io.Copy(h, f)
		f.Close()
		res.Objects++
		if cerr != nil || hex.EncodeToString(h.Sum(nil)) != want {
			res.Corrupt = append(res.Corrupt, m.Key)
		}
	}
	s.mu.Lock()
	s.lastScrub = res
	s.lastScrubTime = time.Now()
	s.mu.Unlock()
	return res, nil
}
