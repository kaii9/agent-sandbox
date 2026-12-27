package stream

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"sync"
	"unicode/utf8"
)

const (
	// DefaultChunkSize is the reusable buffer size pooled for streaming I/O.
	DefaultChunkSize = 32 * 1024

	// DefaultMaxOutputBytes caps combined stdout+stderr bytes per execution (1 MiB).
	DefaultMaxOutputBytes int64 = 1 << 20

	// HardMaxOutputBytes bounds caller-requested max_output_bytes (16 MiB).
	HardMaxOutputBytes int64 = 16 << 20
)

// ChunkPool pools fixed-capacity byte slices via sync.Pool (stored as *[]byte
// pointers to avoid per-Put interface header allocations on the hot path).
type ChunkPool struct {
	chunkSize int
	pool      sync.Pool
}

// NewChunkPool creates a ChunkPool whose buffers have length and capacity chunkSize.
func NewChunkPool(chunkSize int) *ChunkPool {
	if chunkSize <= 0 {
		chunkSize = DefaultChunkSize
	}
	p := &ChunkPool{chunkSize: chunkSize}
	p.pool.New = func() any {
		b := make([]byte, chunkSize)
		return &b
	}
	return p
}

// Get retrieves a pooled buffer pointer with len == cap == ChunkSize.
func (p *ChunkPool) Get() *[]byte {
	bp := p.pool.Get().(*[]byte)
	*bp = (*bp)[:cap(*bp)]
	return bp
}

// Put returns a buffer pointer to the pool if its capacity matches.
func (p *ChunkPool) Put(bp *[]byte) {
	if bp == nil || cap(*bp) != p.chunkSize {
		return
	}
	*bp = (*bp)[:cap(*bp)]
	p.pool.Put(bp)
}

// DefaultPool is the process-wide shared 32 KiB streaming chunk pool.
var DefaultPool = NewChunkPool(DefaultChunkSize)

// sseBufPool reuses byte slices for zero-allocation SSE frame formatting.
var sseBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 0, 8192)
		return &b
	},
}

const maxPooledSSEBufCap = 256 * 1024

// NormalizeMaxOutputBytes clamps a requested byte cap into [1, HardMaxOutputBytes].
func NormalizeMaxOutputBytes(requested int64) int64 {
	if requested <= 0 {
		return DefaultMaxOutputBytes
	}
	if requested > HardMaxOutputBytes {
		return HardMaxOutputBytes
	}
	return requested
}

// OutputLimiter enforces a strict total byte ceiling across stdout and stderr,
// guaranteeing bounded memory and signaling truncation at most once.
type OutputLimiter struct {
	mu          sync.Mutex
	maxBytes    int64
	stdoutBytes int64
	stderrBytes int64
	truncated   bool
}

// NewOutputLimiter builds a thread-safe OutputLimiter capped at maxBytes.
func NewOutputLimiter(maxBytes int64) *OutputLimiter {
	return &OutputLimiter{maxBytes: NormalizeMaxOutputBytes(maxBytes)}
}

// Admit trims chunk to fit within the remaining budget and updates stream counters.
// justTruncated is true on the exact call that first crosses maxBytes.
func (l *OutputLimiter) Admit(isStderr bool, chunk []byte) (admitted []byte, justTruncated bool) {
	if len(chunk) == 0 {
		return nil, false
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	used := l.stdoutBytes + l.stderrBytes
	remaining := l.maxBytes - used
	if remaining <= 0 {
		if !l.truncated {
			l.truncated = true
			return nil, true
		}
		return nil, false
	}

	admitted = chunk
	if int64(len(admitted)) > remaining {
		admitted = admitted[:remaining]
		if !l.truncated {
			l.truncated = true
			justTruncated = true
		}
	}
	if isStderr {
		l.stderrBytes += int64(len(admitted))
	} else {
		l.stdoutBytes += int64(len(admitted))
	}
	return admitted, justTruncated
}

// Stats returns (stdoutBytes, stderrBytes, truncated, maxBytes).
func (l *OutputLimiter) Stats() (stdoutBytes, stderrBytes int64, truncated bool, maxBytes int64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.stdoutBytes, l.stderrBytes, l.truncated, l.maxBytes
}

// BoundedBuffer is an in-memory bounded ring/cap accumulator used when collecting
// bounded output (e.g. JSON exec mode or buffered streaming).
type BoundedBuffer struct {
	mu        sync.Mutex
	limit     int64
	buf       []byte
	truncated bool
}

// NewBoundedBuffer creates a BoundedBuffer that stores at most limit bytes.
func NewBoundedBuffer(limit int64) *BoundedBuffer {
	if limit <= 0 {
		limit = DefaultMaxOutputBytes
	}
	return &BoundedBuffer{limit: limit}
}

func (b *BoundedBuffer) Write(p []byte) (int, error) {
	origLen := len(p)
	if origLen == 0 {
		return 0, nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()

	remaining := b.limit - int64(len(b.buf))
	if remaining <= 0 {
		b.truncated = true
		return origLen, nil
	}
	if int64(len(p)) > remaining {
		p = p[:remaining]
		b.truncated = true
	}
	b.buf = append(b.buf, p...)
	return origLen, nil
}

func (b *BoundedBuffer) Bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]byte, len(b.buf))
	copy(out, b.buf)
	return out
}

func (b *BoundedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return string(b.buf)
}

func (b *BoundedBuffer) Truncated() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.truncated
}

// SSEWriter writes Server-Sent Event frames and flushes after every event.
type SSEWriter struct {
	w       io.Writer
	flusher http.Flusher
}

// NewSSEWriter sets required SSE response headers and returns an SSEWriter.
func NewSSEWriter(w http.ResponseWriter) *SSEWriter {
	h := w.Header()
	h.Set("Content-Type", "text/event-stream; charset=utf-8")
	h.Set("Cache-Control", "no-cache, no-transform")
	h.Set("Connection", "keep-alive")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	flusher, _ := w.(http.Flusher)
	if flusher != nil {
		flusher.Flush()
	}
	return &SSEWriter{w: w, flusher: flusher}
}

// WriteEvent serializes payload as JSON into a pooled SSE frame buffer and flushes.
func (s *SSEWriter) WriteEvent(event string, seq int64, payload any) error {
	bp := sseBufPool.Get().(*[]byte)
	buf := (*bp)[:0]

	buf = append(buf, "event: "...)
	buf = append(buf, event...)
	buf = append(buf, "\nid: "...)
	buf = strconv.AppendInt(buf, seq, 10)
	buf = append(buf, "\ndata: "...)

	jb := bytes.NewBuffer(buf)
	enc := json.NewEncoder(jb)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(payload); err != nil {
		if cap(buf) <= maxPooledSSEBufCap {
			*bp = buf[:0]
			sseBufPool.Put(bp)
		}
		return fmt.Errorf("marshal SSE event %q: %w", event, err)
	}
	out := append(jb.Bytes(), '\n')
	_, err := s.w.Write(out)
	if cap(out) <= maxPooledSSEBufCap {
		*bp = out[:0]
		sseBufPool.Put(bp)
	}
	if err != nil {
		return err
	}
	if s.flusher != nil {
		s.flusher.Flush()
	}
	return nil
}

// WriteDataChunk encodes a hot-path stdout/stderr byte chunk directly into a
// pooled SSE JSON frame (`{"data":"..."}`) without string(raw) copying, map
// allocation, or reflection-based json.Marshal.
func (s *SSEWriter) WriteDataChunk(event string, seq int64, raw []byte) error {
	bp := sseBufPool.Get().(*[]byte)
	buf := (*bp)[:0]

	needed := len(raw) + 64
	if cap(buf) < needed {
		buf = make([]byte, 0, needed)
	}

	buf = append(buf, "event: "...)
	buf = append(buf, event...)
	buf = append(buf, "\nid: "...)
	buf = strconv.AppendInt(buf, seq, 10)
	buf = append(buf, "\ndata: {\"data\":\""...)
	buf = appendJSONEscapedBytes(buf, raw)
	buf = append(buf, "\"}\n\n"...)

	_, err := s.w.Write(buf)
	if cap(buf) <= maxPooledSSEBufCap {
		*bp = buf[:0]
		sseBufPool.Put(bp)
	}
	if err != nil {
		return err
	}
	if s.flusher != nil {
		s.flusher.Flush()
	}
	return nil
}

const hexDigits = "0123456789abcdef"

// appendJSONEscapedBytes appends RFC-8259 JSON-escaped UTF-8 bytes to dst with
// bulk slice copies for unescaped ASCII/UTF-8 runs.
func appendJSONEscapedBytes(dst, src []byte) []byte {
	start := 0
	for i := 0; i < len(src); {
		b := src[i]
		if b < utf8.RuneSelf {
			if b >= 0x20 && b != '"' && b != '\\' {
				i++
				continue
			}
			if start < i {
				dst = append(dst, src[start:i]...)
			}
			switch b {
			case '"':
				dst = append(dst, '\\', '"')
			case '\\':
				dst = append(dst, '\\', '\\')
			case '\b':
				dst = append(dst, '\\', 'b')
			case '\f':
				dst = append(dst, '\\', 'f')
			case '\n':
				dst = append(dst, '\\', 'n')
			case '\r':
				dst = append(dst, '\\', 'r')
			case '\t':
				dst = append(dst, '\\', 't')
			default:
				dst = append(dst, '\\', 'u', '0', '0', hexDigits[b>>4], hexDigits[b&0x0f])
			}
			i++
			start = i
			continue
		}
		r, size := utf8.DecodeRune(src[i:])
		if r == utf8.RuneError && size == 1 {
			if start < i {
				dst = append(dst, src[start:i]...)
			}
			dst = append(dst, `\ufffd`...)
			i++
			start = i
			continue
		}
		if r == '\u2028' || r == '\u2029' {
			if start < i {
				dst = append(dst, src[start:i]...)
			}
			dst = append(dst, '\\', 'u', '2', '0', '2', hexDigits[r&0xf])
			i += size
			start = i
			continue
		}
		i += size
	}
	if start < len(src) {
		dst = append(dst, src[start:]...)
	}
	return dst
}
