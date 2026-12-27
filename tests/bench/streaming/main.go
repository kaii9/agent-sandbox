package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	goruntime "runtime"
	"runtime/pprof"
	"runtime/trace"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	sandboxv1 "github.com/kaii9/agent-sandbox/api/gen/sandbox/v1"
	"github.com/kaii9/agent-sandbox/internal/controlapi"
	"github.com/kaii9/agent-sandbox/internal/domain"
	"github.com/kaii9/agent-sandbox/internal/nodeagent"
	"github.com/kaii9/agent-sandbox/internal/ratelimit"
	"github.com/kaii9/agent-sandbox/internal/runtime"
	"github.com/kaii9/agent-sandbox/internal/runtime/warmpool"
	"github.com/kaii9/agent-sandbox/internal/scheduler"
	"github.com/kaii9/agent-sandbox/internal/store"
	"github.com/kaii9/agent-sandbox/internal/telemetry"
	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

// High-concurrency streaming load benchmark (Scenario B: 200+ concurrent active
// sessions emitting continuous SSE stdout chunks). Supports both targeting a live
// remote Control Plane (--endpoint) and running an in-process FakeRuntime harness
// for deterministic Go Runtime pprof/trace profiling.
func main() {
	endpoint := flag.String("endpoint", "", "live Control Plane URL (empty = spin up in-process FakeRuntime stack)")
	apiKey := flag.String("api-key", "bench-key", "Bearer API key")
	sessions := flag.Int("sessions", 220, "number of concurrent active sessions")
	execsPerSession := flag.Int("execs", 5, "streaming exec rounds per session")
	chunksPerExec := flag.Int("chunks", 16, "stdout chunks emitted per exec (FakeRuntime mode)")
	chunkBytes := flag.Int("chunk-bytes", 4096, "bytes per stdout chunk (FakeRuntime mode)")
	cpuProf := flag.String("cpuprofile", "", "write CPU pprof profile to path")
	memProf := flag.String("memprofile", "", "write heap/allocs pprof profile to path")
	mutexProf := flag.String("mutexprofile", "", "write mutex contention pprof profile to path")
	traceFile := flag.String("trace", "", "write go tool trace file to path")
	jsonOut := flag.Bool("json", false, "emit summary as JSON")
	flag.Parse()

	if *mutexProf != "" {
		goruntime.SetMutexProfileFraction(1)
	}
	if *cpuProf != "" {
		f, err := os.Create(*cpuProf)
		if err != nil {
			fatal(err)
		}
		if err := pprof.StartCPUProfile(f); err != nil {
			fatal(err)
		}
		defer func() {
			pprof.StopCPUProfile()
			_ = f.Close()
		}()
	}
	if *traceFile != "" {
		f, err := os.Create(*traceFile)
		if err != nil {
			fatal(err)
		}
		if err := trace.Start(f); err != nil {
			fatal(err)
		}
		defer func() {
			trace.Stop()
			_ = f.Close()
		}()
	}

	targetURL := strings.TrimRight(*endpoint, "/")
	var cleanup func()
	mode := "external_endpoint"
	if targetURL == "" {
		mode = "in_process_fake_runtime"
		targetURL, cleanup = startInProcessStack(*sessions, *chunksPerExec, *chunkBytes, *apiKey)
		defer cleanup()
	}

	transport := &http.Transport{
		MaxIdleConns:        *sessions * 2,
		MaxIdleConnsPerHost: *sessions * 2,
		IdleConnTimeout:     60 * time.Second,
	}
	client := &http.Client{Transport: transport}

	// Phase 1: Create N concurrent active sessions.
	goruntime.GC()
	var memBefore goruntime.MemStats
	goruntime.ReadMemStats(&memBefore)
	started := time.Now()

	sessionIDs := make([]string, *sessions)
	var createErrs atomic.Int64
	var createWG sync.WaitGroup
	for i := range *sessions {
		createWG.Add(1)
		go func(idx int) {
			defer createWG.Done()
			req, _ := http.NewRequest(http.MethodPost, targetURL+"/v1/sessions", strings.NewReader(`{"template":"bash-alpine"}`))
			req.Header.Set("Authorization", "Bearer "+*apiKey)
			req.Header.Set("Content-Type", "application/json")
			resp, err := client.Do(req)
			if err != nil || resp.StatusCode >= 300 {
				if resp != nil {
					resp.Body.Close()
				}
				createErrs.Add(1)
				return
			}
			var out map[string]any
			_ = json.NewDecoder(resp.Body).Decode(&out)
			resp.Body.Close()
			if id, ok := out["session_id"].(string); ok {
				sessionIDs[idx] = id
			}
		}(i)
	}
	createWG.Wait()

	// Phase 2: All active sessions execute concurrent SSE streaming workloads.
	var execErrs atomic.Int64
	var totalBytes atomic.Int64
	var totalExecs atomic.Int64
	var latMu sync.Mutex
	latencies := make([]float64, 0, (*sessions)*(*execsPerSession))

	var execWG sync.WaitGroup
	for _, sid := range sessionIDs {
		if sid == "" {
			continue
		}
		execWG.Add(1)
		go func(sessionID string) {
			defer execWG.Done()
			body := `{"cmd":["stream-load"],"max_output_bytes":1048576}`
			if mode == "external_endpoint" {
				body = `{"cmd":["sh","-c","seq 1 200"],"max_output_bytes":1048576}`
			}
			for range *execsPerSession {
				t0 := time.Now()
				req, _ := http.NewRequest(http.MethodPost, targetURL+"/v1/sessions/"+sessionID+"/exec", strings.NewReader(body))
				req.Header.Set("Authorization", "Bearer "+*apiKey)
				req.Header.Set("Accept", "text/event-stream")
				req.Header.Set("Content-Type", "application/json")
				resp, err := client.Do(req)
				if err != nil || resp.StatusCode != http.StatusOK {
					if resp != nil {
						resp.Body.Close()
					}
					execErrs.Add(1)
					continue
				}
				sc := bufio.NewScanner(resp.Body)
				sc.Buffer(make([]byte, 32*1024), 1024*1024)
				var evBytes int64
				for sc.Scan() {
					line := sc.Bytes()
					if bytes.HasPrefix(line, []byte("data: ")) {
						evBytes += int64(len(line))
					}
				}
				resp.Body.Close()
				totalBytes.Add(evBytes)
				totalExecs.Add(1)
				ms := float64(time.Since(t0)) / float64(time.Millisecond)
				latMu.Lock()
				latencies = append(latencies, ms)
				latMu.Unlock()
			}
		}(sid)
	}
	execWG.Wait()

	// Phase 3: Destroy all active sessions.
	var delWG sync.WaitGroup
	for _, sid := range sessionIDs {
		if sid == "" {
			continue
		}
		delWG.Add(1)
		go func(sessionID string) {
			defer delWG.Done()
			req, _ := http.NewRequest(http.MethodDelete, targetURL+"/v1/sessions/"+sessionID, nil)
			req.Header.Set("Authorization", "Bearer "+*apiKey)
			resp, err := client.Do(req)
			if err == nil {
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
			}
		}(sid)
	}
	delWG.Wait()
	elapsed := time.Since(started)

	goruntime.GC()
	var memAfter goruntime.MemStats
	goruntime.ReadMemStats(&memAfter)

	if *memProf != "" {
		f, err := os.Create(*memProf)
		if err != nil {
			fatal(err)
		}
		_ = pprof.WriteHeapProfile(f)
		_ = f.Close()
	}
	if *mutexProf != "" {
		f, err := os.Create(*mutexProf)
		if err != nil {
			fatal(err)
		}
		_ = pprof.Lookup("mutex").WriteTo(f, 0)
		_ = f.Close()
	}

	sort.Float64s(latencies)
	statusLabel := "PENDING_LINUX_HOST (in-process macOS/FakeRuntime Go Runtime profiling; not Linux runsc production load)"
	if mode == "external_endpoint" && goruntime.GOOS == "linux" {
		statusLabel = "VERIFIED_LINUX_HOST"
	}

	summary := map[string]any{
		"status":              statusLabel,
		"mode":                mode,
		"host":                fmt.Sprintf("%s/%s (%d CPUs)", goruntime.GOOS, goruntime.GOARCH, goruntime.NumCPU()),
		"kernel":              cmdOut("uname", "-sr"),
		"git_commit":          cmdOut("git", "rev-parse", "--short", "HEAD"),
		"concurrent_sessions": *sessions,
		"total_execs":         totalExecs.Load(),
		"create_errors":       createErrs.Load(),
		"exec_errors":         execErrs.Load(),
		"elapsed_ms":          elapsed.Milliseconds(),
		"sse_bytes_received":  totalBytes.Load(),
		"exec_p50_ms":         round2(pct(latencies, 0.50)),
		"exec_p95_ms":         round2(pct(latencies, 0.95)),
		"exec_p99_ms":         round2(pct(latencies, 0.99)),
		"total_alloc_mb":      round2(float64(memAfter.TotalAlloc-memBefore.TotalAlloc) / (1024 * 1024)),
		"mallocs":             memAfter.Mallocs - memBefore.Mallocs,
		"gc_cycles":           memAfter.NumGC - memBefore.NumGC,
		"goroutines_end":      goruntime.NumGoroutine(),
	}

	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(summary)
		return
	}
	fmt.Printf("=== Agent Sandbox High-Concurrency Streaming Load Benchmark ===\n")
	for _, k := range []string{
		"status", "mode", "host", "kernel", "git_commit",
		"concurrent_sessions", "total_execs", "create_errors", "exec_errors",
		"elapsed_ms", "sse_bytes_received",
		"exec_p50_ms", "exec_p95_ms", "exec_p99_ms",
		"total_alloc_mb", "mallocs", "gc_cycles", "goroutines_end",
	} {
		fmt.Printf("%-20s %v\n", k+":", summary[k])
	}
}

func startInProcessStack(maxSessions, chunksPerExec, chunkBytes int, apiKey string) (string, func()) {
	payload := bytes.Repeat([]byte("log=agent-sandbox-stream-frame "), max(1, chunkBytes/31))
	payload = append(payload, '\n')

	rt := runtime.NewFakeRuntime(runtime.FakeOptions{
		ExecHandler: func(ctx context.Context, _ string, _ runtime.ExecSpec, _ map[string][]byte, sink runtime.OutputSink) (runtime.ExecResult, error) {
			for range chunksPerExec {
				if ctx.Err() != nil {
					return runtime.ExecResult{Status: domain.ExecStatusCanceled, ExitCode: -1}, nil
				}
				if sink.OnStdout != nil {
					if err := sink.OnStdout(payload); err != nil {
						return runtime.ExecResult{}, err
					}
				}
			}
			return runtime.ExecResult{Status: domain.ExecStatusExited, ExitCode: 0}, nil
		},
	})

	st := store.NewMemoryStore()
	lim := ratelimit.NewMemoryLimiter(100000, 10000, maxSessions+50)
	reg := prometheus.NewRegistry()
	metrics := telemetry.NewMetrics(reg)

	pool, _ := warmpool.New(rt, warmpool.Config{
		NodeID: "bench-node-1",
		Templates: []warmpool.TemplateConfig{
			{Template: domain.TemplateBashAlpine, MinWarm: maxSessions, MaxWarm: maxSessions + 16, SlotTTL: 10 * time.Minute},
		},
		MaxConcurrentRefills:    8,
		MaxConcurrentColdStarts: 32,
		Metrics:                 metrics,
	})
	bgCtx, bgCancel := context.WithCancel(context.Background())
	pool.Start(bgCtx)
	_ = pool.Prewarm(bgCtx)

	nodeLn, _ := net.Listen("tcp", "127.0.0.1:0")
	adm := nodeagent.NewAdmission(maxSessions+32, maxSessions+32, 10*time.Second)
	nodeSrv, _ := nodeagent.NewServer(nodeagent.ServerConfig{
		NodeID:      "bench-node-1",
		GRPCAddr:    nodeLn.Addr().String(),
		MaxSessions: maxSessions + 64,
		Metrics:     metrics,
	}, rt, pool, adm)
	nodeGRPC := nodeSrv.NewGRPCServer()
	go func() { _ = nodeGRPC.Serve(nodeLn) }()

	sched := scheduler.New(st, scheduler.Config{HeartbeatTimeout: 30 * time.Second})
	_ = sched.RecordHeartbeat(bgCtx, nodeSrv.BuildHeartbeat())

	clients := scheduler.NewNodeClientPool("")
	apiSrv, _ := controlapi.NewServer(st, sched, clients, controlapi.NewStaticKeyAuthenticator(map[string]string{
		apiKey: "bench-tenant",
	}), lim, lim, controlapi.Config{Metrics: metrics})
	httpSrv := httptest.NewServer(apiSrv.Router())

	cleanup := func() {
		httpSrv.Close()
		bgCancel()
		_ = clients.Close()
		nodeGRPC.Stop()
		_ = nodeLn.Close()
		_ = pool.Close(context.Background())
	}
	return httpSrv.URL, cleanup
}

func pct(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	idx := int(math.Ceil(p*float64(len(sorted)))) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return sorted[idx]
}

func round2(v float64) float64 { return math.Round(v*100) / 100 }

func cmdOut(name string, args ...string) string {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return "unavailable"
	}
	line, _, _ := strings.Cut(strings.TrimSpace(string(out)), "\n")
	return line
}

func fatal(err error) {
	fmt.Fprintf(os.Stderr, "bench fatal: %v\n", err)
	os.Exit(1)
}

var _ = grpc.NewServer
var _ = insecure.NewCredentials
var _ = sandboxv1.NodeStatus_NODE_STATUS_READY
