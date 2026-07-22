package store

import (
	"crypto/md5"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

var (
	ErrNoSuchUpload = errors.New("no such multipart upload")
	ErrInvalidPart  = errors.New("invalid part")
)

const maxPartNumber = 10000

type uploadInfo struct {
	Key         string    `json:"key"`
	ContentType string    `json:"contentType"`
	Initiated   time.Time `json:"initiated"`
}

// Part describes one uploaded part of a multipart upload.
type Part struct {
	Number  int
	Size    int64
	ETag    string
	ModTime time.Time
}

// Upload describes an in-progress multipart upload.
type Upload struct {
	ID        string
	Key       string
	Initiated time.Time
}

func (s *Store) uploadDir(id string) string {
	return filepath.Join(s.tmpRoot(), "mp-"+id)
}

func (s *Store) loadUpload(id string) (*uploadInfo, error) {
	if strings.ContainsAny(id, "/\\.") || id == "" {
		return nil, ErrNoSuchUpload
	}
	b, err := os.ReadFile(filepath.Join(s.uploadDir(id), "upload.json"))
	if err != nil {
		return nil, ErrNoSuchUpload
	}
	var info uploadInfo
	if err := json.Unmarshal(b, &info); err != nil {
		return nil, ErrNoSuchUpload
	}
	return &info, nil
}

// CreateMultipart starts a multipart upload for key and returns its upload ID.
func (s *Store) CreateMultipart(key, contentType string) (string, error) {
	if err := ValidateKey(key); err != nil {
		return "", err
	}
	if s.appendOnly && s.exists(key) {
		return "", ErrAppendOnly
	}
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	id := hex.EncodeToString(buf)
	dir := s.uploadDir(id)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	b, _ := json.Marshal(uploadInfo{Key: key, ContentType: contentType, Initiated: time.Now().UTC()})
	if err := os.WriteFile(filepath.Join(dir, "upload.json"), b, 0o644); err != nil {
		return "", err
	}
	return id, nil
}

// PutPart stores one part and returns its ETag (MD5 hex).
func (s *Store) PutPart(id string, number int, r io.Reader) (string, error) {
	if _, err := s.loadUpload(id); err != nil {
		return "", err
	}
	if number < 1 || number > maxPartNumber {
		return "", ErrInvalidPart
	}
	tmp, err := s.tempFile()
	if err != nil {
		return "", err
	}
	defer func() {
		tmp.Close()
		os.Remove(tmp.Name())
	}()
	h := md5.New()
	qw := &quotaWriter{s: s, base: s.Used() + s.TrashUsed()} // rough guard so parts can't blow the disk
	if _, err := io.Copy(io.MultiWriter(tmp, h, qw), r); err != nil {
		return "", err
	}
	if err := tmp.Sync(); err != nil {
		return "", err
	}
	etag := hex.EncodeToString(h.Sum(nil))
	dst := filepath.Join(s.uploadDir(id), fmt.Sprintf("part-%05d-%s", number, etag))
	// Replacing a part: drop any previous upload for the same number.
	old, _ := filepath.Glob(filepath.Join(s.uploadDir(id), fmt.Sprintf("part-%05d-*", number)))
	if err := os.Rename(tmp.Name(), dst); err != nil {
		return "", err
	}
	for _, o := range old {
		if o != dst {
			os.Remove(o)
		}
	}
	return etag, nil
}

// ListParts returns the upload's key and its parts sorted by part number.
func (s *Store) ListParts(id string) (string, []Part, error) {
	info, err := s.loadUpload(id)
	if err != nil {
		return "", nil, err
	}
	entries, err := filepath.Glob(filepath.Join(s.uploadDir(id), "part-*"))
	if err != nil {
		return "", nil, err
	}
	var parts []Part
	for _, e := range entries {
		name := filepath.Base(e)
		var num int
		var etag string
		if _, err := fmt.Sscanf(name, "part-%05d-%s", &num, &etag); err != nil {
			continue
		}
		fi, err := os.Stat(e)
		if err != nil {
			continue
		}
		parts = append(parts, Part{Number: num, Size: fi.Size(), ETag: etag, ModTime: fi.ModTime()})
	}
	sort.Slice(parts, func(i, j int) bool { return parts[i].Number < parts[j].Number })
	return info.Key, parts, nil
}

// ListUploads returns all in-progress multipart uploads.
func (s *Store) ListUploads() ([]Upload, error) {
	dirs, err := filepath.Glob(filepath.Join(s.tmpRoot(), "mp-*"))
	if err != nil {
		return nil, err
	}
	var uploads []Upload
	for _, d := range dirs {
		id := strings.TrimPrefix(filepath.Base(d), "mp-")
		if info, err := s.loadUpload(id); err == nil {
			uploads = append(uploads, Upload{ID: id, Key: info.Key, Initiated: info.Initiated})
		}
	}
	sort.Slice(uploads, func(i, j int) bool { return uploads[i].Key < uploads[j].Key })
	return uploads, nil
}

// AbortMultipart discards an in-progress upload and its parts.
func (s *Store) AbortMultipart(id string) error {
	if _, err := s.loadUpload(id); err != nil {
		return err
	}
	return os.RemoveAll(s.uploadDir(id))
}

// CompletePart identifies one part in a CompleteMultipartUpload request.
type CompletePart struct {
	Number int
	ETag   string // quotes optional
}

// CompleteMultipart assembles the listed parts (in the given order, which must
// be ascending) into the final object. The ETag is S3's multipart form:
// md5-of-concatenated-part-md5s, suffixed with the part count.
func (s *Store) CompleteMultipart(id string, req []CompletePart) (*Meta, error) {
	info, err := s.loadUpload(id)
	if err != nil {
		return nil, err
	}
	if len(req) == 0 {
		return nil, ErrInvalidPart
	}
	_, have, err := s.ListParts(id)
	if err != nil {
		return nil, err
	}
	byNum := make(map[int]Part, len(have))
	for _, p := range have {
		byNum[p.Number] = p
	}

	tmp, err := s.tempFile()
	if err != nil {
		return nil, err
	}
	defer func() {
		tmp.Close()
		os.Remove(tmp.Name())
	}()

	etagHash := md5.New() // md5-of-part-md5s: the S3 multipart ETag
	fullHash := md5.New() // md5 of the whole object, kept for scrub
	qw := &quotaWriter{s: s, base: s.Used() + s.TrashUsed()}
	var total int64
	prev := 0
	for _, cp := range req {
		if cp.Number <= prev {
			return nil, ErrInvalidPart // parts must be in ascending order
		}
		prev = cp.Number
		part, ok := byNum[cp.Number]
		if !ok {
			return nil, ErrInvalidPart
		}
		want := strings.ToLower(strings.Trim(cp.ETag, "\""))
		if want != "" && want != part.ETag {
			return nil, ErrInvalidPart
		}
		raw, err := hex.DecodeString(part.ETag)
		if err != nil {
			return nil, ErrInvalidPart
		}
		etagHash.Write(raw)
		f, err := os.Open(filepath.Join(s.uploadDir(id), fmt.Sprintf("part-%05d-%s", part.Number, part.ETag)))
		if err != nil {
			return nil, ErrInvalidPart
		}
		n, err := io.Copy(io.MultiWriter(tmp, fullHash, qw), f)
		f.Close()
		if err != nil {
			return nil, err
		}
		total += n
	}
	if err := tmp.Sync(); err != nil {
		return nil, err
	}
	etag := hex.EncodeToString(etagHash.Sum(nil)) + "-" + strconv.Itoa(len(req))
	meta, err := s.commit(info.Key, info.ContentType, etag, hex.EncodeToString(fullHash.Sum(nil)), tmp.Name(), total)
	if err != nil {
		return nil, err
	}
	os.RemoveAll(s.uploadDir(id))
	return meta, nil
}
