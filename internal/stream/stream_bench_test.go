package stream_test

import (
	"bytes"
	"io"
	"net/http"
	"testing"

	"github.com/kaii9/agent-sandbox/internal/stream"
)

type discardResponseWriter struct {
	hdr http.Header
}

func (d *discardResponseWriter) Header() http.Header         { return d.hdr }
func (d *discardResponseWriter) Write(p []byte) (int, error) { return io.Discard.Write(p) }
func (d *discardResponseWriter) WriteHeader(int)             {}
func (d *discardResponseWriter) Flush()                      {}

// BenchmarkSSEStdoutChunkWrite measures allocations and throughput on the Control Plane
// SSE stdout streaming hot path (200+ concurrent sessions emitting 4 KiB chunks).
func BenchmarkSSEStdoutChunkWrite(b *testing.B) {
	chunk := bytes.Repeat([]byte("line: agent sandbox streaming log output 0123456789\n"), 80) // ~4.2 KiB
	b.ReportAllocs()
	b.SetBytes(int64(len(chunk)))

	b.RunParallel(func(pb *testing.PB) {
		rw := &discardResponseWriter{hdr: make(http.Header)}
		sse := stream.NewSSEWriter(rw)
		var seq int64
		for pb.Next() {
			seq++
			if err := sse.WriteDataChunk("stdout", seq, chunk); err != nil {
				b.Fatal(err)
			}
		}
	})
}
