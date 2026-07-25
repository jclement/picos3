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
	"sort"
	"strconv"
	"strings"
)

// Request-body handling: aws-chunked (streaming SigV4) decoding with chunk
// signature verification, x-amz-content-sha256 verification, and
// x-amz-checksum-* verification (header or trailer form).

var errChunkSignature = errors.New("chunk signature mismatch")
var errMalformedChunked = errors.New("malformed aws-chunked body")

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
	trailers      map[string]string
	trailerNames  []string
	signedTrailer bool
}

func newChunkedReader(r io.Reader, auth *authInfo, verify bool, trailerNames []string) *chunkedReader {
	return &chunkedReader{
		br:            bufio.NewReaderSize(r, 64<<10),
		verify:        verify,
		key:           auth.signingKey,
		amzDate:       auth.amzDate,
		scope:         auth.scope,
		prevSig:       auth.seedSig,
		trailers:      map[string]string{},
		trailerNames:  trailerNames,
		signedTrailer: auth.payloadHash == streamingSignedTrailer,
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
		return "", fmt.Errorf("%w: header line too long", errMalformedChunked)
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func (c *chunkedReader) nextChunk() error {
	header, err := c.readLine()
	if err != nil {
		return fmt.Errorf("%w: %v", errMalformedChunked, err)
	}
	sizeStr, ext, _ := strings.Cut(header, ";")
	size, err := strconv.ParseInt(strings.TrimSpace(sizeStr), 16, 64)
	if err != nil || size < 0 || size > maxChunkSize {
		return fmt.Errorf("%w: invalid size %q", errMalformedChunked, sizeStr)
	}
	c.buf = make([]byte, size)
	c.off = 0
	if size > 0 {
		if _, err := io.ReadFull(c.br, c.buf); err != nil {
			return fmt.Errorf("%w: truncated chunk: %v", errMalformedChunked, err)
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
		var crlf [2]byte
		if _, err := io.ReadFull(c.br, crlf[:]); err != nil {
			return fmt.Errorf("%w: truncated chunk terminator: %v", errMalformedChunked, err)
		}
		if crlf != [2]byte{'\r', '\n'} {
			return fmt.Errorf("%w: invalid chunk terminator", errMalformedChunked)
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
			return fmt.Errorf("%w: invalid trailer: %v", errMalformedChunked, err)
		}
		if name, val, ok := strings.Cut(line, ":"); ok {
			name = strings.ToLower(strings.TrimSpace(name))
			if _, exists := c.trailers[name]; exists {
				return fmt.Errorf("%w: duplicate trailer", errMalformedChunked)
			}
			c.trailers[name] = strings.TrimSpace(val)
		}
	}
	allowed := map[string]bool{trailerSigLine: c.signedTrailer}
	for _, name := range c.trailerNames {
		name = strings.ToLower(strings.TrimSpace(name))
		allowed[name] = true
		if _, ok := c.trailers[name]; !ok {
			if algo, isChecksum := strings.CutPrefix(name, "x-amz-checksum-"); isChecksum {
				return badChecksumError{algo: algo}
			}
			return fmt.Errorf("%w: announced trailer is missing", errMalformedChunked)
		}
	}
	for name := range c.trailers {
		if !allowed[name] {
			return fmt.Errorf("%w: unannounced trailer", errMalformedChunked)
		}
	}
	if c.signedTrailer {
		got := strings.ToLower(c.trailers[trailerSigLine])
		if got == "" {
			return errChunkSignature
		}
		var names []string
		for _, name := range c.trailerNames {
			name = strings.ToLower(strings.TrimSpace(name))
			if name != "" && name != trailerSigLine {
				names = append(names, name)
			}
		}
		sort.Strings(names)
		var canonical strings.Builder
		for _, name := range names {
			value := c.trailers[name]
			canonical.WriteString(name)
			canonical.WriteByte(':')
			canonical.WriteString(collapseSpaces(strings.TrimSpace(value)))
			canonical.WriteByte('\n')
		}
		stringToSign := strings.Join([]string{
			"AWS4-HMAC-SHA256-TRAILER",
			c.amzDate,
			c.scope,
			c.prevSig,
			hexSHA256([]byte(canonical.String())),
		}, "\n")
		want := strings.ToLower(string(hexEncode(hmacSHA256(c.key, []byte(stringToSign)))))
		if !constantTimeEq(want, got) {
			return errChunkSignature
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
	r             io.Reader
	sha           hash.Hash // non-nil when x-amz-content-sha256 is a literal hash
	wantSHA       string
	sums          map[string]hash.Hash // algo -> running hash
	want          map[string]string    // algo -> expected base64 (from headers)
	chunked       *chunkedReader       // for trailer checksums, may be nil
	checked       bool
	required      map[string]bool
	readBytes     int64
	expectedBytes int64
	lengthInvalid bool
}

func (v *verifyingReader) Read(p []byte) (int, error) {
	n, err := v.r.Read(p)
	if n > 0 {
		v.readBytes += int64(n)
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
	if v.lengthInvalid || (v.expectedBytes >= 0 && v.readBytes != v.expectedBytes) {
		return fmt.Errorf("%w: decoded content length does not match", errMalformedChunked)
	}
	if v.sha != nil {
		if !constantTimeEq(strings.ToLower(v.wantSHA), string(hexEncode(v.sha.Sum(nil)))) {
			return errSHA256Mismatch
		}
	}
	for algo, h := range v.sums {
		want := v.want[algo]
		if want == "" && v.chunked != nil {
			want = v.chunked.trailers["x-amz-checksum-"+algo]
			if want != "" {
				v.want[algo] = want
			}
		}
		if want == "" {
			if v.required[algo] {
				return badChecksumError{algo}
			}
			continue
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
type requestBodyReader struct {
	*verifyingReader
}

func (b *requestBodyReader) Checksums() map[string]string {
	return b.want
}

func requestBody(r *http.Request, auth *authInfo) *requestBodyReader {
	return requestBodyMode(r, auth, true)
}

// requestBodyMode can disable S3 object-checksum headers for APIs such as
// CompleteMultipartUpload, where those headers describe the completed object
// rather than the XML request body. SigV4 payload verification still applies.
func requestBodyMode(r *http.Request, auth *authInfo, verifyObjectChecksums bool) *requestBodyReader {
	var body io.Reader = r.Body
	var cr *chunkedReader
	var trailerNames []string
	for _, name := range strings.Split(r.Header.Get("x-amz-trailer"), ",") {
		if name = strings.TrimSpace(name); name != "" {
			trailerNames = append(trailerNames, name)
		}
	}
	if auth.isStreaming() {
		verify := auth.payloadHash == streamingSigned || auth.payloadHash == streamingSignedTrailer
		cr = newChunkedReader(r.Body, auth, verify, trailerNames)
		body = cr
	}

	vr := &verifyingReader{
		r: body, sums: map[string]hash.Hash{}, want: map[string]string{},
		required: map[string]bool{}, chunked: cr, expectedBytes: -1,
	}
	if auth.isStreaming() {
		n, err := strconv.ParseInt(r.Header.Get("x-amz-decoded-content-length"), 10, 64)
		if err != nil || n < 0 {
			vr.lengthInvalid = true
		} else {
			vr.expectedBytes = n
		}
	}
	if len(auth.payloadHash) == 64 && !auth.isStreaming() && auth.payloadHash != unsignedPayload {
		vr.sha = sha256.New()
		vr.wantSHA = auth.payloadHash
	}
	if verifyObjectChecksums {
		for algo, mk := range checksumAlgos {
			if v := r.Header.Get("x-amz-checksum-" + algo); v != "" {
				vr.sums[algo] = mk()
				vr.want[algo] = v
				vr.required[algo] = true
			}
		}
		// Trailer checksums are announced before the body arrives.
		for _, t := range trailerNames {
			if algo, ok := strings.CutPrefix(strings.ToLower(strings.TrimSpace(t)), "x-amz-checksum-"); ok {
				if mk, known := checksumAlgos[algo]; known && vr.sums[algo] == nil {
					vr.sums[algo] = mk()
					vr.want[algo] = ""
					vr.required[algo] = true
				}
			}
		}
		if algo := strings.ToLower(r.Header.Get("x-amz-sdk-checksum-algorithm")); algo != "" {
			if mk, known := checksumAlgos[algo]; known && vr.sums[algo] == nil {
				vr.sums[algo] = mk()
				vr.want[algo] = ""
				vr.required[algo] = true
			}
		}
	}
	return &requestBodyReader{verifyingReader: vr}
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
