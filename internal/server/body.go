package server

import (
	"bufio"
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"hash"
	"hash/crc32"
	"hash/crc64"
	"io"
	"net/http"
	"strconv"
	"strings"
)

// Request-body handling: aws-chunked (streaming SigV4) decoding with chunk
// signature verification, x-amz-content-sha256 verification, and
// x-amz-checksum-* verification (header or trailer form).

var errChunkSignature = errors.New("chunk signature mismatch")

const (
	maxChunkSize   = 64 << 20 // sanity bound on a single aws-chunked chunk
	maxHeaderLine  = 8 << 10
	crc64NVMEPoly  = 0x9a6c9329ac4bc9b5 // reversed NVMe polynomial, hash/crc64 form
	trailerSigLine = "x-amz-trailer-signature"
)

var crc64NVMETable = crc64.MakeTable(crc64NVMEPoly)

// chunkedReader decodes the aws-chunked framing:
//
//	<hex-size>[;chunk-signature=<sig>]\r\n<bytes>\r\n ... 0[;...]\r\n[trailers]\r\n
//
// When verify is set, each chunk's signature is checked against the rolling
// AWS4-HMAC-SHA256-PAYLOAD chain seeded by the request signature.
type chunkedReader struct {
	br      *bufio.Reader
	buf     []byte
	off     int
	done    bool
	verify  bool
	key     []byte
	amzDate string
	scope   string
	prevSig string
	// Trailer headers seen after the final chunk (lower-cased name -> value).
	trailers map[string]string
}

func newChunkedReader(r io.Reader, auth *authInfo, verify bool) *chunkedReader {
	return &chunkedReader{
		br:       bufio.NewReaderSize(r, 64<<10),
		verify:   verify,
		key:      auth.signingKey,
		amzDate:  auth.amzDate,
		scope:    auth.scope,
		prevSig:  auth.seedSig,
		trailers: map[string]string{},
	}
}

func (c *chunkedReader) Read(p []byte) (int, error) {
	for c.off == len(c.buf) {
		if c.done {
			return 0, io.EOF
		}
		if err := c.nextChunk(); err != nil {
			return 0, err
		}
	}
	n := copy(p, c.buf[c.off:])
	c.off += n
	return n, nil
}

func (c *chunkedReader) readLine() (string, error) {
	line, err := c.br.ReadString('\n')
	if err != nil && !(err == io.EOF && line != "") {
		return "", err
	}
	if len(line) > maxHeaderLine {
		return "", errors.New("aws-chunked header line too long")
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func (c *chunkedReader) nextChunk() error {
	header, err := c.readLine()
	if err != nil {
		return err
	}
	sizeStr, ext, _ := strings.Cut(header, ";")
	size, err := strconv.ParseInt(strings.TrimSpace(sizeStr), 16, 64)
	if err != nil || size < 0 || size > maxChunkSize {
		return fmt.Errorf("invalid aws-chunked size %q", sizeStr)
	}
	c.buf = make([]byte, size)
	c.off = 0
	if size > 0 {
		if _, err := io.ReadFull(c.br, c.buf); err != nil {
			return err
		}
	}
	if c.verify {
		var sig string
		if v, ok := strings.CutPrefix(strings.TrimSpace(ext), "chunk-signature="); ok {
			sig = v
		}
		stringToSign := strings.Join([]string{
			"AWS4-HMAC-SHA256-PAYLOAD",
			c.amzDate,
			c.scope,
			c.prevSig,
			emptySHA256,
			hexSHA256(c.buf),
		}, "\n")
		want := strings.ToLower(strings.TrimSpace(string(hexEncode(hmacSHA256(c.key, []byte(stringToSign))))))
		if !constantTimeEq(want, strings.ToLower(sig)) {
			return errChunkSignature
		}
		c.prevSig = want
	}
	if size > 0 {
		// consume trailing \r\n
		if _, err := io.ReadFull(c.br, make([]byte, 2)); err != nil {
			return err
		}
		return nil
	}
	// Final chunk: read trailer lines until a blank line or EOF.
	for {
		line, err := c.readLine()
		if err == io.EOF || line == "" {
			break
		}
		if err != nil {
			return err
		}
		if name, val, ok := strings.Cut(line, ":"); ok {
			c.trailers[strings.ToLower(strings.TrimSpace(name))] = strings.TrimSpace(val)
		}
	}
	c.done = true
	return nil
}

func hexEncode(b []byte) []byte {
	const digits = "0123456789abcdef"
	out := make([]byte, len(b)*2)
	for i, v := range b {
		out[i*2] = digits[v>>4]
		out[i*2+1] = digits[v&0xf]
	}
	return out
}

func constantTimeEq(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	var v byte
	for i := 0; i < len(a); i++ {
		v |= a[i] ^ b[i]
	}
	return v == 0
}

// checksumAlgos maps the x-amz-checksum-* suffix to a hash constructor.
var checksumAlgos = map[string]func() hash.Hash{
	"crc32":     func() hash.Hash { return crc32Hash{crc32.NewIEEE()} },
	"crc32c":    func() hash.Hash { return crc32Hash{crc32.New(crc32.MakeTable(crc32.Castagnoli))} },
	"crc64nvme": func() hash.Hash { return crc64Hash{crc64.New(crc64NVMETable)} },
	"sha1":      sha1.New,
	"sha256":    sha256.New,
}

// crc32Hash / crc64Hash adapt hash/crc* so Sum(nil) returns the big-endian
// checksum bytes S3 base64-encodes.
type crc32Hash struct{ hash.Hash32 }

func (h crc32Hash) Sum(b []byte) []byte {
	v := h.Sum32()
	return append(b, byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
}

type crc64Hash struct{ hash.Hash64 }

func (h crc64Hash) Sum(b []byte) []byte {
	v := h.Sum64()
	return append(b, byte(v>>56), byte(v>>48), byte(v>>40), byte(v>>32),
		byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
}

// verifyingReader passes bytes through while computing digests, then checks
// them when the stream ends. Trailer-supplied checksums are resolved through
// the chunked reader after EOF.
type verifyingReader struct {
	r       io.Reader
	sha     hash.Hash // non-nil when x-amz-content-sha256 is a literal hash
	wantSHA string
	sums    map[string]hash.Hash // algo -> running hash
	want    map[string]string    // algo -> expected base64 (from headers)
	chunked *chunkedReader       // for trailer checksums, may be nil
	checked bool
}

func (v *verifyingReader) Read(p []byte) (int, error) {
	n, err := v.r.Read(p)
	if n > 0 {
		if v.sha != nil {
			v.sha.Write(p[:n])
		}
		for _, h := range v.sums {
			h.Write(p[:n])
		}
	}
	if err == io.EOF && !v.checked {
		v.checked = true
		if verr := v.verify(); verr != nil {
			return n, verr
		}
	}
	return n, err
}

type badChecksumError struct{ algo string }

func (e badChecksumError) Error() string {
	return fmt.Sprintf("the provided x-amz-checksum-%s does not match the data", e.algo)
}

var errSHA256Mismatch = errors.New("x-amz-content-sha256 does not match the request payload")

func (v *verifyingReader) verify() error {
	if v.sha != nil {
		if !constantTimeEq(strings.ToLower(v.wantSHA), string(hexEncode(v.sha.Sum(nil)))) {
			return errSHA256Mismatch
		}
	}
	for algo, h := range v.sums {
		want := v.want[algo]
		if want == "" && v.chunked != nil {
			want = v.chunked.trailers["x-amz-checksum-"+algo]
		}
		if want == "" {
			continue // algorithm declared but no value supplied — nothing to check
		}
		wantRaw, err := base64.StdEncoding.DecodeString(want)
		if err != nil || !bytes.Equal(wantRaw, h.Sum(nil)) {
			return badChecksumError{algo}
		}
	}
	return nil
}

// requestBody wraps r.Body according to the authenticated payload mode:
// decoding aws-chunked framing and layering on digest verification.
func requestBody(r *http.Request, auth *authInfo) io.Reader {
	var body io.Reader = r.Body
	var cr *chunkedReader
	if auth.isStreaming() {
		verify := auth.payloadHash == streamingSigned || auth.payloadHash == streamingSignedTrailer
		cr = newChunkedReader(r.Body, auth, verify)
		body = cr
	}

	vr := &verifyingReader{r: body, sums: map[string]hash.Hash{}, want: map[string]string{}, chunked: cr}
	if len(auth.payloadHash) == 64 && !auth.isStreaming() && auth.payloadHash != unsignedPayload {
		vr.sha = sha256.New()
		vr.wantSHA = auth.payloadHash
	}
	for algo, mk := range checksumAlgos {
		if v := r.Header.Get("x-amz-checksum-" + algo); v != "" {
			vr.sums[algo] = mk()
			vr.want[algo] = v
		}
	}
	// Trailer checksums are announced via x-amz-trailer (and/or
	// x-amz-sdk-checksum-algorithm) before the body arrives.
	for _, t := range strings.Split(r.Header.Get("x-amz-trailer"), ",") {
		if algo, ok := strings.CutPrefix(strings.ToLower(strings.TrimSpace(t)), "x-amz-checksum-"); ok {
			if mk, known := checksumAlgos[algo]; known && vr.sums[algo] == nil {
				vr.sums[algo] = mk()
			}
		}
	}
	if algo := strings.ToLower(r.Header.Get("x-amz-sdk-checksum-algorithm")); algo != "" {
		if mk, known := checksumAlgos[algo]; known && vr.sums[algo] == nil {
			vr.sums[algo] = mk()
		}
	}
	return vr
}

// declaredLength returns the payload size the client claims it will send
// (post-decoding for aws-chunked), or -1 when unknown.
func declaredLength(r *http.Request, auth *authInfo) int64 {
	if auth.isStreaming() {
		if v := r.Header.Get("x-amz-decoded-content-length"); v != "" {
			if n, err := strconv.ParseInt(v, 10, 64); err == nil {
				return n
			}
		}
		return -1
	}
	return r.ContentLength
}
