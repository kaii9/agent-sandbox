package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"math"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/kaii9/agent-sandbox/internal/domain"
	sbRuntime "github.com/kaii9/agent-sandbox/internal/runtime"
	"github.com/kaii9/agent-sandbox/internal/runtime/docker"
	"github.com/kaii9/agent-sandbox/internal/runtime/warmpool"
)

type latencySummary struct {
	Samples int     `json:"samples"`
	MinMS   float64 `json:"min_ms"`
	P50MS   float64 `json:"p50_ms"`
	P95MS   float64 `json:"p95_ms"`
	P99MS   float64 `json:"p99_ms"`
	MaxMS   float64 `json:"max_ms"`
	MeanMS  float64 `json:"mean_ms"`
}

type benchReport struct {
	TimestampUTC    string         `json:"timestamp_utc"`
	Status          string         `json:"status"`
	HostOS          string         `json:"host_os"`
	HostArch        string         `json:"host_arch"`
	NumCPU          int            `json:"num_cpu"`
	KernelVersion   string         `json:"kernel_version"`
	RunscVersion    string         `json:"runsc_version"`
	GitCommit       string         `json:"git_commit"`
	RuntimeName     string         `json:"runtime_name"`
	Template        string         `json:"template"`
	Iterations      int            `json:"iterations"`
	ColdAcquire     latencySummary `json:"cold_acquire"`
	WarmPoolAcquire latencySummary `json:"warm_pool_acquire"`
	SpeedupP50      float64        `json:"speedup_p50"`
	SpeedupP99      float64        `json:"speedup_p99"`
}

func main() {
	runtimeName := flag.String("runtime", "runsc", "OCI runtime: runsc, runc, or fake")
	templateName := flag.String("template", "bash-alpine", "sandbox template: python3, node22, go1.25, bash-alpine")
	iterations := flag.Int("iterations", 10, "measured iterations per mode (cold vs warm_pool)")
	warmMin := flag.Int("warm-min", 4, "minimum warm pool slots during warm-pool measurement")
	verifyExec := flag.Bool("verify-exec", true, "run a minimal 'echo ok' after acquire to measure end-to-end ready latency")
	jsonOut := flag.Bool("json", false, "emit report as JSON")
	flag.Parse()

	tmpl := domain.Template(*templateName)
	if !domain.IsValidTemplate(tmpl) {
		fmt.Fprintf(os.Stderr, "invalid template %q\n", *templateName)
		os.Exit(2)
	}
	if *iterations < 1 {
		fmt.Fprintln(os.Stderr, "iterations must be >= 1")
		os.Exit(2)
	}

	rt, err := initRuntime(*runtimeName)
	if err != nil {
		fmt.Fprintf(os.Stderr, "init runtime failed: %v\n", err)
		os.Exit(1)
	}

	ctx := context.Background()
	nodeID := fmt.Sprintf("bench-coldstart-%d", time.Now().UnixNano())
	defer func() {
		cleanCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_, _ = warmpool.SweepOrphans(cleanCtx, rt, nodeID)
	}()

	// Phase 1: Pure cold start Create + Start (+ optional ready Exec).
	coldLatencies := make([]time.Duration, 0, *iterations)
	spec := sbRuntime.DefaultSandboxSpec(tmpl, nodeID)
	for i := range *iterations {
		started := time.Now()
		h, err := rt.Create(ctx, spec)
		if err != nil {
			fmt.Fprintf(os.Stderr, "cold create [%d] failed: %v\n", i, err)
			os.Exit(1)
		}
		if err := rt.Start(ctx, h.Ref); err != nil {
			_ = rt.Destroy(ctx, h.Ref)
			fmt.Fprintf(os.Stderr, "cold start [%d] failed: %v\n", i, err)
			os.Exit(1)
		}
		if *verifyExec {
			if err := smokeExec(ctx, rt, h.Ref); err != nil {
				_ = rt.Destroy(ctx, h.Ref)
				fmt.Fprintf(os.Stderr, "cold exec [%d] failed: %v\n", i, err)
				os.Exit(1)
			}
		}
		coldLatencies = append(coldLatencies, time.Since(started))
		_ = rt.Destroy(ctx, h.Ref)
	}

	// Phase 2: Warm Pool Acquire (+ optional ready Exec) with pool sized >= iterations or async refill.
	poolTarget := *warmMin
	if poolTarget < *iterations {
		poolTarget = *iterations
	}
	mgr, err := warmpool.New(rt, warmpool.Config{
		NodeID: nodeID,
		Templates: []warmpool.TemplateConfig{
			{Template: tmpl, MinWarm: poolTarget, MaxWarm: poolTarget, SlotTTL: 10 * time.Minute},
		},
		MaxConcurrentRefills: 4,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "warmpool.New failed: %v\n", err)
		os.Exit(1)
	}
	bgCtx, bgCancel := context.WithCancel(ctx)
	mgr.Start(bgCtx)
	if err := mgr.Prewarm(bgCtx); err != nil {
		bgCancel()
		_ = mgr.Close(ctx)
		fmt.Fprintf(os.Stderr, "warmpool.Prewarm failed: %v\n", err)
		os.Exit(1)
	}

	warmLatencies := make([]time.Duration, 0, *iterations)
	acquiredRefs := make([]string, 0, *iterations)
	for i := range *iterations {
		started := time.Now()
		res, err := mgr.Acquire(ctx, tmpl, warmpool.AcquireOptions{})
		if err != nil {
			fmt.Fprintf(os.Stderr, "warm acquire [%d] failed: %v\n", i, err)
			os.Exit(1)
		}
		if res.Source != domain.SessionSourceWarmPool {
			fmt.Fprintf(os.Stderr, "warning: iteration %d fell back to %s\n", i, res.Source)
		}
		if *verifyExec {
			if err := smokeExec(ctx, rt, res.Handle.Ref); err != nil {
				fmt.Fprintf(os.Stderr, "warm exec [%d] failed: %v\n", i, err)
				os.Exit(1)
			}
		}
		warmLatencies = append(warmLatencies, time.Since(started))
		acquiredRefs = append(acquiredRefs, res.Handle.Ref)
	}
	bgCancel()
	_ = mgr.Close(ctx)
	for _, ref := range acquiredRefs {
		_ = rt.Destroy(ctx, ref)
	}

	coldSummary := summarize(coldLatencies)
	warmSummary := summarize(warmLatencies)

	status := "VERIFIED_LINUX_RUNSC"
	if runtime.GOOS != "linux" || *runtimeName != "runsc" {
		status = "PENDING_LINUX_HOST (local non-runsc measurement; not valid as Linux gVisor baseline)"
	}

	report := benchReport{
		TimestampUTC:    time.Now().UTC().Format(time.RFC3339),
		Status:          status,
		HostOS:          runtime.GOOS,
		HostArch:        runtime.GOARCH,
		NumCPU:          runtime.NumCPU(),
		KernelVersion:   cmdOutput("uname", "-sr"),
		RunscVersion:    cmdOutput("runsc", "--version"),
		GitCommit:       cmdOutput("git", "rev-parse", "--short", "HEAD"),
		RuntimeName:     *runtimeName,
		Template:        string(tmpl),
		Iterations:      *iterations,
		ColdAcquire:     coldSummary,
		WarmPoolAcquire: warmSummary,
		SpeedupP50:      safeRatio(coldSummary.P50MS, warmSummary.P50MS),
		SpeedupP99:      safeRatio(coldSummary.P99MS, warmSummary.P99MS),
	}

	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(report)
		return
	}

	fmt.Printf("=== Agent Sandbox Cold-Start vs Warm Pool Benchmark ===\n")
	fmt.Printf("Status:         %s\n", report.Status)
	fmt.Printf("Host:           %s/%s (%d CPUs) kernel=%q runsc=%q\n", report.HostOS, report.HostArch, report.NumCPU, report.KernelVersion, report.RunscVersion)
	fmt.Printf("Git Commit:     %s\n", report.GitCommit)
	fmt.Printf("Runtime/Tmpl:   runtime=%s template=%s iterations=%d verify_exec=%v\n", report.RuntimeName, report.Template, report.Iterations, *verifyExec)
	fmt.Printf("Cold Start:     P50=%.2fms  P95=%.2fms  P99=%.2fms  Min=%.2fms  Max=%.2fms\n",
		coldSummary.P50MS, coldSummary.P95MS, coldSummary.P99MS, coldSummary.MinMS, coldSummary.MaxMS)
	fmt.Printf("Warm Pool:      P50=%.2fms  P95=%.2fms  P99=%.2fms  Min=%.2fms  Max=%.2fms\n",
		warmSummary.P50MS, warmSummary.P95MS, warmSummary.P99MS, warmSummary.MinMS, warmSummary.MaxMS)
	fmt.Printf("Speedup:        P50=%.2fx  P99=%.2fx\n", report.SpeedupP50, report.SpeedupP99)
}

func initRuntime(name string) (sbRuntime.SandboxRuntime, error) {
	if name == "fake" {
		return sbRuntime.NewFakeRuntime(sbRuntime.FakeOptions{
			CreateDelay: 20 * time.Millisecond,
			StartDelay:  10 * time.Millisecond,
		}), nil
	}
	rt, err := docker.New(docker.Config{RuntimeName: name})
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := rt.Ping(ctx); err != nil {
		return nil, err
	}
	return rt, nil
}

func smokeExec(ctx context.Context, rt sbRuntime.SandboxRuntime, ref string) error {
	var out bytes.Buffer
	res, err := rt.Exec(ctx, ref, sbRuntime.ExecSpec{
		ExecID:  "bench-smoke",
		Command: []string{"echo", "ok"},
		Timeout: 10 * time.Second,
	}, sbRuntime.OutputSink{
		OnStdout: func(b []byte) error { out.Write(b); return nil },
	})
	if err != nil {
		return err
	}
	if res.ExitCode != 0 || strings.TrimSpace(out.String()) != "ok" {
		return fmt.Errorf("smoke exec failed: exit=%d out=%q", res.ExitCode, out.String())
	}
	return nil
}

func summarize(samples []time.Duration) latencySummary {
	if len(samples) == 0 {
		return latencySummary{}
	}
	ms := make([]float64, len(samples))
	var sum float64
	for i, d := range samples {
		v := float64(d) / float64(time.Millisecond)
		ms[i] = v
		sum += v
	}
	sort.Float64s(ms)
	return latencySummary{
		Samples: len(ms),
		MinMS:   round2(ms[0]),
		P50MS:   round2(percentile(ms, 0.50)),
		P95MS:   round2(percentile(ms, 0.95)),
		P99MS:   round2(percentile(ms, 0.99)),
		MaxMS:   round2(ms[len(ms)-1]),
		MeanMS:  round2(sum / float64(len(ms))),
	}
}

func percentile(sorted []float64, p float64) float64 {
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

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}

func safeRatio(num, den float64) float64 {
	if den <= 0 {
		return 0
	}
	return round2(num / den)
}

func cmdOutput(name string, args ...string) string {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return "unavailable"
	}
	line, _, _ := strings.Cut(strings.TrimSpace(string(out)), "\n")
	return line
}
