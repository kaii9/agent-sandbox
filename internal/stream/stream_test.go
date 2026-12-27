package stream_test

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/kaii9/agent-sandbox/internal/stream"
)

func TestChunkPoolReuseAndCapacityGuard(t *testing.T) {
	t.Parallel()
	pool := stream.NewChunkPool(4096)
	bp := pool.Get()
	if len(*bp) != 4096 || cap(*bp) != 4096 {
		t.Fatalf("unexpected chunk len=%d cap=%d", len(*bp), cap(*bp))
	}
	pool.Put(bp)

	// Mismatched capacity is safely ignored.
	wrong := make([]byte, 128)
	pool.Put(&wrong)

	bp2 := pool.Get()
	if len(*bp2) != 4096 {
		t.Fatalf("expected 4096 chunk after mismatched Put, got %d", len(*bp2))
	}
	pool.Put(bp2)
}

func TestOutputLimiterEnforcesStrictCapAndSingleTruncatedSignal(t *testing.T) {
	t.Parallel()

	lim := stream.NewOutputLimiter(10)
	admitted, justTrunc := lim.Admit(false, []byte("hello"))
	if string(admitted) != "hello" || justTrunc {
		t.Fatalf("first admit = %q, trunc=%v", admitted, justTrunc)
	}
	admitted, justTrunc = lim.Admit(true, []byte("world-overflow"))
	if string(admitted) != "world" || !justTrunc {
		t.Fatalf("second admit = %q, trunc=%v; want world, true", admitted, justTrunc)
	}
	// Subsequent writes must be dropped and must NOT fire justTruncated again.
	admitted, justTrunc = lim.Admit(false, []byte("more"))
	if len(admitted) != 0 || justTrunc {
		t.Fatalf("third admit = %q, trunc=%v; want empty, false", admitted, justTrunc)
	}
	outN, errN, trunc, maxB := lim.Stats()
	if outN != 5 || errN != 5 || !trunc || maxB != 10 {
		t.Fatalf("Stats = (%d, %d, %v, %d)", outN, errN, trunc, maxB)
	}
}

func TestOutputLimiterConcurrentFloodBounded(t *testing.T) {
	t.Parallel()
	const capBytes int64 = 64 * 1024
	lim := stream.NewOutputLimiter(capBytes)
	chunk := make([]byte, 4096)

	var wg sync.WaitGroup
	var truncSignals int
	var sigMu sync.Mutex
	for g := range 8 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for range 100 {
				_, jt := lim.Admit(id%2 == 1, chunk)
				if jt {
					sigMu.Lock()
					truncSignals++
					sigMu.Unlock()
				}
			}
		}(g)
	}
	wg.Wait()

	outN, errN, trunc, _ := lim.Stats()
	if outN+errN != capBytes || !trunc || truncSignals != 1 {
		t.Fatalf("out+err=%d (want %d) trunc=%v signals=%d (want 1)", outN+errN, capBytes, trunc, truncSignals)
	}
}

func TestBoundedBufferAndSSEWriter(t *testing.T) {
	t.Parallel()

	buf := stream.NewBoundedBuffer(8)
	n, err := buf.Write([]byte("0123456789abcdef"))
	if err != nil || n != 16 || !buf.Truncated() || buf.String() != "01234567" {
		t.Fatalf("BoundedBuffer = n=%d err=%v trunc=%v str=%q", n, err, buf.Truncated(), buf.String())
	}

	rec := httptest.NewRecorder()
	sse := stream.NewSSEWriter(rec)
	if err := sse.WriteEvent("stdout", 1, map[string]string{"data": "hi"}); err != nil {
		t.Fatalf("WriteEvent: %v", err)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "text/event-stream") {
		t.Fatalf("Content-Type = %q", ct)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "event: stdout\nid: 1\ndata: {\"data\":\"hi\"}\n\n") {
		t.Fatalf("unexpected SSE body: %q", body)
	}

	// Verify WriteDataChunk escapes quotes, backslashes, control chars, UTF-8, and invalid bytes identically to JSON.
	rec2 := httptest.NewRecorder()
	sse2 := stream.NewSSEWriter(rec2)
	tricky := []byte("hello \"world\" \\ \n\t\x00 中文 \xff")
	if err := sse2.WriteDataChunk("stdout", 7, tricky); err != nil {
		t.Fatalf("WriteDataChunk: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(rec2.Body.String()), "\n")
	if len(lines) != 3 || lines[0] != "event: stdout" || lines[1] != "id: 7" || !strings.HasPrefix(lines[2], "data: ") {
		t.Fatalf("unexpected WriteDataChunk SSE lines: %q", rec2.Body.String())
	}
	var parsed map[string]string
	if err := json.Unmarshal([]byte(strings.TrimPrefix(lines[2], "data: ")), &parsed); err != nil {
		t.Fatalf("WriteDataChunk produced invalid JSON (%s): %v", lines[2], err)
	}
	wantDecoded := "hello \"world\" \\ \n\t\x00 中文 \ufffd"
	if parsed["data"] != wantDecoded {
		t.Fatalf("decoded data = %q, want %q", parsed["data"], wantDecoded)
	}
}
