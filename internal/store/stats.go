package store

import (
	"time"
)

// Pre-computed, cheap-to-serve statistics for the optional /stats page.
// Counts are maintained incrementally; the size histogram is the only
// walk-the-tree computation and is cached with a TTL so the page can never
// trigger repeated expensive work.

// Stats is a point-in-time snapshot of store state. Everything here comes
// from in-memory counters — no I/O.
type Stats struct {
	LiveBytes      int64
	LiveObjects    int64
	TrashBytes     int64
	MultipartBytes int64
	TrashVersions  int64
	MaxSize        int64
	AppendOnly     bool
	Retain         time.Duration
	LastScrub      *ScrubResult
	LastScrubTime  time.Time
}

// Stats returns the current snapshot.
func (s *Store) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	return Stats{
		LiveBytes:      s.size,
		LiveObjects:    s.objectCount,
		TrashBytes:     s.trashSize,
		MultipartBytes: s.multipartSize,
		TrashVersions:  s.trashCount,
		MaxSize:        s.maxSize,
		AppendOnly:     s.appendOnly,
		Retain:         s.retain,
		LastScrub:      s.lastScrub,
		LastScrubTime:  s.lastScrubTime,
	}
}

// HistogramBuckets are decade size classes: <1KB, <10KB, … <1GB, ≥1GB.
var HistogramBuckets = []string{"<1KB", "<10KB", "<100KB", "<1MB", "<10MB", "<100MB", "<1GB", "≥1GB"}

// SizeHistogram is an object-count-by-size-class distribution.
type SizeHistogram struct {
	Counts     [8]int64
	ComputedAt time.Time
}

func bucketFor(size int64) int {
	limit := int64(1000)
	for i := 0; i < 7; i++ {
		if size < limit {
			return i
		}
		limit *= 10
	}
	return 7
}

// Histogram returns the object size distribution, recomputing (one tree
// walk) at most once per maxAge. Concurrent callers share one computation.
func (s *Store) Histogram(maxAge time.Duration) (*SizeHistogram, error) {
	s.histMu.Lock()
	defer s.histMu.Unlock()
	if s.hist != nil && time.Since(s.hist.ComputedAt) < maxAge {
		return s.hist, nil
	}
	metas, err := s.List("", "")
	if err != nil {
		return nil, err
	}
	h := &SizeHistogram{ComputedAt: time.Now()}
	for _, m := range metas {
		h.Counts[bucketFor(m.Size)]++
	}
	s.hist = h
	return h, nil
}

// UploadsInProgress counts current multipart uploads.
func (s *Store) UploadsInProgress() int {
	uploads, err := s.ListUploads()
	if err != nil {
		return 0
	}
	return len(uploads)
}
