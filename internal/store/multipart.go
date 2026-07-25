package store

import (
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"hash/crc32"
	"hash/crc64"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

var (
	ErrNoSuchUpload     = errors.New("no such multipart upload")
	ErrInvalidPart      = errors.New("invalid part")
	ErrInvalidPartOrder = errors.New("invalid part order")
	ErrEntityTooSmall   = errors.New("multipart part is too small")
)

const (
	maxPartNumber = 10000
	minPartSize   = 5 << 20
	crc64NVMEPoly = 0x9a6c9329ac4bc9b5
)

type uploadInfo struct {
	Key               string            `json:"key"`
	ContentType       string            `json:"contentType"`
	Initiated         time.Time         `json:"initiated"`
	ChecksumAlgorithm string            `json:"checksumAlgorithm,omitempty"`
	ChecksumType      string            `json:"checksumType,omitempty"`
	Headers           map[string]string `json:"headers,omitempty"`
}

// Part describes one uploaded part of a multipart upload.
type Part struct {
	Number    int
	Size      int64
	ETag      string
	ModTime   time.Time
	Checksums map[string]string
	path      string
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
	return s.CreateMultipartWithOptions(key, contentType, "", "", nil)
}

// CreateMultipartWithOptions starts an upload and records the negotiated
// checksum algorithm/type for later part and completion validation.
func (s *Store) CreateMultipartWithOptions(key, contentType, checksumAlgorithm, checksumType string, headers map[string]string) (string, error) {
	s.mpMu.Lock()
	defer s.mpMu.Unlock()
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
	b, _ := json.Marshal(uploadInfo{
		Key: key, ContentType: contentType, Initiated: time.Now().UTC(),
		ChecksumAlgorithm: strings.ToLower(checksumAlgorithm), ChecksumType: strings.ToUpper(checksumType),
		Headers: cloneStrings(headers),
	})
	if err := os.WriteFile(filepath.Join(dir, "upload.json"), b, 0o644); err != nil {
		return "", err
	}
	return id, nil
}

// PutPart stores one part and returns its ETag (MD5 hex).
func (s *Store) PutPart(id string, number int, r io.Reader) (string, error) {
	info, err := s.loadUpload(id)
	if err != nil {
		return "", err
	}
	return s.PutPartForKey(id, info.Key, number, r, nil, nil)
}

// PutPartForKey stores a part only when id belongs to key.
func (s *Store) PutPartForKey(id, key string, number int, r io.Reader, expectedMD5 []byte, checksums map[string]string) (string, error) {
	etag, _, err := s.PutPartForKeyWithChecksums(id, key, number, r, expectedMD5, checksums)
	return etag, err
}

// PutPartForKeyWithChecksums stores a part and returns every checksum computed
// for it. The upload's negotiated checksum is calculated even when the caller
// did not supply a checksum header, as required for UploadPartCopy.
func (s *Store) PutPartForKeyWithChecksums(id, key string, number int, r io.Reader, expectedMD5 []byte, checksums map[string]string) (string, map[string]string, error) {
	s.mpMu.Lock()
	defer s.mpMu.Unlock()
	info, err := s.loadUpload(id)
	if err != nil || info.Key != key {
		if err == nil {
			err = ErrNoSuchUpload
		}
		return "", nil, err
	}
	if number < 1 || number > maxPartNumber {
		return "", nil, ErrInvalidPart
	}
	tmp, err := s.tempFile()
	if err != nil {
		return "", nil, err
	}
	defer func() {
		tmp.Close()
		os.Remove(tmp.Name())
	}()
	h := md5.New()
	checksumNames := make(map[string]string, len(checksums)+1)
	for algo, value := range checksums {
		checksumNames[strings.ToLower(algo)] = value
	}
	if info.ChecksumAlgorithm != "" {
		if _, exists := checksumNames[info.ChecksumAlgorithm]; !exists {
			checksumNames[info.ChecksumAlgorithm] = ""
		}
	}
	extra := checksumHashes(checksumNames)
	old, _ := s.partFiles(id, number)
	var oldSize int64
	for _, path := range old {
		if fi, statErr := os.Stat(path); statErr == nil {
			oldSize += fi.Size()
		}
	}
	qw := &quotaWriter{s: s, base: s.TotalUsed() - oldSize}
	writers := []io.Writer{tmp, h, qw}
	for _, sum := range extra {
		writers = append(writers, sum)
	}
	if _, err := io.Copy(io.MultiWriter(writers...), r); err != nil {
		return "", nil, err
	}
	sum := h.Sum(nil)
	if expectedMD5 != nil && !equalBytes(sum, expectedMD5) {
		return "", nil, ErrBadDigest
	}
	// Trailer values are populated into checksums while r is consumed, so
	// resolve expected values only after the copy has reached EOF.
	for algo := range checksumNames {
		for suppliedAlgo, value := range checksums {
			if strings.EqualFold(suppliedAlgo, algo) {
				checksumNames[algo] = value
				break
			}
		}
	}
	computedChecksums, err := verifyChecksumHashes(extra, checksumNames)
	if err != nil {
		return "", nil, err
	}
	if err := tmp.Sync(); err != nil {
		return "", nil, err
	}
	etag := hex.EncodeToString(sum)
	dst := filepath.Join(s.uploadDir(id), fmt.Sprintf("part-%05d-%s.part", number, etag))
	// Replacing a part: drop any previous upload for the same number.
	s.mu.Lock()
	defer s.mu.Unlock()
	old, _ = s.partFiles(id, number)
	oldSize = 0
	for _, path := range old {
		if fi, statErr := os.Stat(path); statErr == nil {
			oldSize += fi.Size()
		}
	}
	if s.maxSize > 0 && s.totalUsedLocked()+fileSize(tmp.Name())-oldSize > s.maxSize {
		return "", nil, ErrQuota
	}
	if err := os.Rename(tmp.Name(), dst); err != nil {
		return "", nil, err
	}
	for _, o := range old {
		if o != dst {
			os.Remove(o)
		}
	}
	if err := s.writePartChecksums(id, number, computedChecksums); err != nil {
		os.Remove(dst)
		return "", nil, err
	}
	s.multipartSize += fileSize(dst) - oldSize
	return etag, computedChecksums, nil
}

// ListParts returns the upload's key and its parts sorted by part number.
func (s *Store) ListParts(id string) (string, []Part, error) {
	info, err := s.loadUpload(id)
	if err != nil {
		return "", nil, err
	}
	return s.ListPartsForKey(id, info.Key)
}

// ListPartsForKey lists parts only when id belongs to key.
func (s *Store) ListPartsForKey(id, key string) (string, []Part, error) {
	s.mpMu.Lock()
	defer s.mpMu.Unlock()
	info, err := s.loadUpload(id)
	if err != nil || info.Key != key {
		if err == nil {
			err = ErrNoSuchUpload
		}
		return "", nil, err
	}
	parts, err := s.listPartsUnlocked(id)
	if err != nil {
		return "", nil, err
	}
	return info.Key, parts, nil
}

func (s *Store) listPartsUnlocked(id string) ([]Part, error) {
	entries, err := filepath.Glob(filepath.Join(s.uploadDir(id), "part-*"))
	if err != nil {
		return nil, err
	}
	var parts []Part
	for _, e := range entries {
		name := filepath.Base(e)
		if strings.HasSuffix(name, ".checksums.json") {
			continue
		}
		name = strings.TrimSuffix(name, ".part")
		var num int
		var etag string
		if _, err := fmt.Sscanf(name, "part-%05d-%s", &num, &etag); err != nil {
			continue
		}
		fi, err := os.Stat(e)
		if err != nil {
			continue
		}
		parts = append(parts, Part{
			Number: num, Size: fi.Size(), ETag: etag, ModTime: fi.ModTime(),
			Checksums: s.readPartChecksums(id, num), path: e,
		})
	}
	sort.Slice(parts, func(i, j int) bool { return parts[i].Number < parts[j].Number })
	return parts, nil
}

// ListUploads returns all in-progress multipart uploads.
func (s *Store) ListUploads() ([]Upload, error) {
	s.mpMu.Lock()
	defer s.mpMu.Unlock()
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
	sort.Slice(uploads, func(i, j int) bool {
		if uploads[i].Key != uploads[j].Key {
			return uploads[i].Key < uploads[j].Key
		}
		if !uploads[i].Initiated.Equal(uploads[j].Initiated) {
			return uploads[i].Initiated.Before(uploads[j].Initiated)
		}
		return uploads[i].ID < uploads[j].ID
	})
	return uploads, nil
}

// AbortMultipart discards an in-progress upload and its parts.
func (s *Store) AbortMultipart(id string) error {
	info, err := s.loadUpload(id)
	if err != nil {
		return err
	}
	return s.AbortMultipartForKey(id, info.Key)
}

// AbortMultipartForKey aborts only when id belongs to key.
func (s *Store) AbortMultipartForKey(id, key string) error {
	s.mpMu.Lock()
	defer s.mpMu.Unlock()
	info, err := s.loadUpload(id)
	if err != nil || info.Key != key {
		if err == nil {
			err = ErrNoSuchUpload
		}
		return err
	}
	bytes := s.uploadPartBytes(id)
	if err := os.RemoveAll(s.uploadDir(id)); err != nil {
		return err
	}
	s.mu.Lock()
	s.multipartSize -= bytes
	s.mu.Unlock()
	return nil
}

// CompletePart identifies one part in a CompleteMultipartUpload request.
type CompletePart struct {
	Number    int
	ETag      string // quotes optional
	Checksums map[string]string
}

// CompleteMultipart assembles the listed parts (in the given order, which must
// be ascending) into the final object. The ETag is S3's multipart form:
// md5-of-concatenated-part-md5s, suffixed with the part count.
func (s *Store) CompleteMultipart(id string, req []CompletePart) (*Meta, error) {
	info, err := s.loadUpload(id)
	if err != nil {
		return nil, err
	}
	return s.CompleteMultipartForKey(id, info.Key, req, nil)
}

// CompleteMultipartForKey assembles an upload after validating key binding,
// part sizing/order, negotiated checksums, and any full-object checksums.
func (s *Store) CompleteMultipartForKey(id, key string, req []CompletePart, expectedChecksums map[string]string) (*Meta, error) {
	s.mpMu.Lock()
	defer s.mpMu.Unlock()
	info, err := s.loadUpload(id)
	if err != nil || info.Key != key {
		if err == nil {
			err = ErrNoSuchUpload
		}
		return nil, err
	}
	if len(req) == 0 {
		return nil, ErrInvalidPart
	}
	have, err := s.listPartsUnlocked(id)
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
	var total int64
	prev := 0
	fullExpected := map[string]string{}
	for algo, want := range expectedChecksums {
		if info.ChecksumType == "FULL_OBJECT" || strings.EqualFold(algo, "crc64nvme") {
			fullExpected[strings.ToLower(algo)] = want
		}
	}
	if info.ChecksumType == "FULL_OBJECT" && info.ChecksumAlgorithm != "" {
		if _, ok := fullExpected[info.ChecksumAlgorithm]; !ok {
			fullExpected[info.ChecksumAlgorithm] = ""
		}
	}
	extra := checksumHashes(fullExpected)
	var composite hash.Hash
	if info.ChecksumAlgorithm != "" && info.ChecksumType != "FULL_OBJECT" && info.ChecksumAlgorithm != "crc64nvme" {
		composite = checksumHashes(map[string]string{info.ChecksumAlgorithm: ""})[info.ChecksumAlgorithm]
		if composite == nil {
			return nil, ErrBadDigest
		}
	}
	for i, cp := range req {
		if cp.Number <= prev {
			return nil, ErrInvalidPartOrder
		}
		if info.ChecksumAlgorithm != "" && cp.Number != i+1 {
			return nil, ErrInvalidPartOrder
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
		for algo, wantSum := range cp.Checksums {
			if wantSum != "" && part.Checksums[strings.ToLower(algo)] != wantSum {
				return nil, ErrInvalidPart
			}
		}
		if composite != nil {
			partSum := part.Checksums[info.ChecksumAlgorithm]
			rawSum, decodeErr := base64.StdEncoding.DecodeString(partSum)
			if decodeErr != nil || len(rawSum) == 0 {
				return nil, ErrInvalidPart
			}
			if supplied := cp.Checksums[info.ChecksumAlgorithm]; supplied == "" || supplied != partSum {
				return nil, ErrInvalidPart
			}
			_, _ = composite.Write(rawSum)
		}
		if i < len(req)-1 && part.Size < minPartSize {
			return nil, ErrEntityTooSmall
		}
		raw, err := hex.DecodeString(part.ETag)
		if err != nil {
			return nil, ErrInvalidPart
		}
		etagHash.Write(raw)
		f, err := os.Open(part.path)
		if err != nil {
			return nil, ErrInvalidPart
		}
		writers := []io.Writer{tmp, fullHash}
		for _, h := range extra {
			writers = append(writers, h)
		}
		n, err := io.Copy(io.MultiWriter(writers...), f)
		f.Close()
		if err != nil {
			return nil, err
		}
		total += n
	}
	computedChecksums, err := verifyChecksumHashes(extra, fullExpected)
	if err != nil {
		return nil, err
	}
	for algo, value := range expectedChecksums {
		if _, ok := computedChecksums[strings.ToLower(algo)]; !ok {
			computedChecksums[strings.ToLower(algo)] = value
		}
	}
	if composite != nil {
		value := base64.StdEncoding.EncodeToString(composite.Sum(nil)) + "-" + strconv.Itoa(len(req))
		if expected := expectedChecksums[info.ChecksumAlgorithm]; expected != "" && expected != value {
			return nil, ChecksumError{Algorithm: info.ChecksumAlgorithm}
		}
		computedChecksums[info.ChecksumAlgorithm] = value
	}
	if err := tmp.Sync(); err != nil {
		return nil, err
	}
	etag := hex.EncodeToString(etagHash.Sum(nil)) + "-" + strconv.Itoa(len(req))
	uploadBytes := s.uploadPartBytes(id)
	meta, err := s.commit(info.Key, info.ContentType, etag, hex.EncodeToString(fullHash.Sum(nil)), computedChecksums, info.ChecksumType, info.Headers, tmp.Name(), total, PutCondition{}, uploadBytes)
	if err != nil {
		return nil, err
	}
	if err := os.RemoveAll(s.uploadDir(id)); err != nil {
		s.mu.Lock()
		s.multipartSize += uploadBytes
		s.mu.Unlock()
		return nil, err
	}
	return meta, nil
}

func (s *Store) partFiles(id string, number int) ([]string, error) {
	paths, err := filepath.Glob(filepath.Join(s.uploadDir(id), fmt.Sprintf("part-%05d-*", number)))
	if err != nil {
		return nil, err
	}
	out := paths[:0]
	for _, path := range paths {
		if !strings.HasSuffix(path, ".checksums.json") {
			out = append(out, path)
		}
	}
	return out, nil
}

func (s *Store) writePartChecksums(id string, number int, checksums map[string]string) error {
	path := filepath.Join(s.uploadDir(id), fmt.Sprintf("part-%05d.checksums.json", number))
	if len(checksums) == 0 {
		_ = os.Remove(path)
		return nil
	}
	b, _ := json.Marshal(cloneStrings(checksums))
	tmp, err := os.CreateTemp(s.uploadDir(id), "checksums-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

func (s *Store) readPartChecksums(id string, number int) map[string]string {
	path := filepath.Join(s.uploadDir(id), fmt.Sprintf("part-%05d.checksums.json", number))
	var sums map[string]string
	if b, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(b, &sums)
	}
	return sums
}

func fileSize(path string) int64 {
	if info, err := os.Stat(path); err == nil {
		return info.Size()
	}
	return 0
}

func (s *Store) uploadPartBytes(id string) int64 {
	parts, _ := s.listPartsUnlocked(id)
	var total int64
	for _, part := range parts {
		total += part.Size
	}
	return total
}

func (s *Store) scanMultipartBytes() int64 {
	dirs, _ := filepath.Glob(filepath.Join(s.tmpRoot(), "mp-*"))
	var total int64
	for _, dir := range dirs {
		id := strings.TrimPrefix(filepath.Base(dir), "mp-")
		total += s.uploadPartBytes(id)
	}
	return total
}

func checksumHashes(want map[string]string) map[string]hash.Hash {
	out := map[string]hash.Hash{}
	for algo := range want {
		switch strings.ToLower(algo) {
		case "crc32":
			out["crc32"] = crc32.NewIEEE()
		case "crc32c":
			out["crc32c"] = crc32.New(crc32.MakeTable(crc32.Castagnoli))
		case "crc64nvme":
			out["crc64nvme"] = crc64.New(crc64.MakeTable(crc64NVMEPoly))
		case "sha1":
			out["sha1"] = sha1.New()
		case "sha256":
			out["sha256"] = sha256.New()
		}
	}
	return out
}

func verifyChecksumHashes(hashes map[string]hash.Hash, want map[string]string) (map[string]string, error) {
	got := make(map[string]string, len(hashes))
	for algo, h := range hashes {
		value := base64.StdEncoding.EncodeToString(h.Sum(nil))
		if expected := want[algo]; expected != "" && expected != value {
			return nil, ChecksumError{Algorithm: algo}
		}
		got[algo] = value
	}
	return got, nil
}
