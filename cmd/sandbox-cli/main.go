package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const cliVersion = "0.1.0"

type cliApp struct {
	endpoint string
	apiKey   string
	client   *http.Client
	stdout   io.Writer
	stderr   io.Writer
}

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	app := &cliApp{
		endpoint: envOrDefault("SANDBOX_ENDPOINT", "http://127.0.0.1:8080"),
		apiKey:   os.Getenv("SANDBOX_API_KEY"),
		client:   &http.Client{},
		stdout:   os.Stdout,
		stderr:   os.Stderr,
	}
	os.Exit(app.run(ctx, os.Args[1:]))
}

func (a *cliApp) run(ctx context.Context, args []string) int {
	if len(args) == 0 {
		a.printUsage()
		return 2
	}

	// Parse optional global flags before subcommand (--endpoint, --api-key).
	globalFS := flag.NewFlagSet("sandbox-cli", flag.ContinueOnError)
	globalFS.SetOutput(a.stderr)
	globalFS.StringVar(&a.endpoint, "endpoint", a.endpoint, "Control Plane base URL (env SANDBOX_ENDPOINT)")
	globalFS.StringVar(&a.apiKey, "api-key", a.apiKey, "Tenant Bearer API key (env SANDBOX_API_KEY)")
	if err := globalFS.Parse(args); err != nil {
		return 2
	}
	rest := globalFS.Args()
	if len(rest) == 0 {
		a.printUsage()
		return 2
	}
	a.endpoint = strings.TrimRight(a.endpoint, "/")

	sub := rest[0]
	subArgs := rest[1:]

	switch sub {
	case "version", "--version", "-v":
		fmt.Fprintf(a.stdout, "sandbox-cli %s\n", cliVersion)
		return 0
	case "help", "-h", "--help":
		a.printUsage()
		return 0
	case "create":
		return a.cmdCreate(ctx, subArgs)
	case "exec":
		return a.cmdExec(ctx, subArgs)
	case "cp":
		return a.cmdCP(ctx, subArgs)
	case "pause":
		return a.cmdPause(ctx, subArgs)
	case "resume":
		return a.cmdResume(ctx, subArgs)
	case "destroy":
		return a.cmdDestroy(ctx, subArgs)
	case "bench":
		return a.cmdBench(ctx, subArgs)
	default:
		fmt.Fprintf(a.stderr, "unknown subcommand %q\n", sub)
		a.printUsage()
		return 2
	}
}

func (a *cliApp) printUsage() {
	fmt.Fprintf(a.stderr, `sandbox-cli %s — zero-dependency CLI for Agent Sandbox

Usage:
  sandbox-cli [--endpoint URL] [--api-key KEY] <command> [flags]

Commands:
  create   [--template python3] [--ttl 3600] [--allow-domains d1,d2] [--idempotency-key KEY]
  exec     [--timeout 60] [--max-output 1048576] [--cwd /workspace] <session_id> -- <cmd...>
  cp       <local_path> <session_id>:<remote_path>  |  <session_id>:<remote_path> <local_path>
  pause    <session_id>
  resume   <session_id>
  destroy  <session_id>
  bench    [--template bash-alpine] [--requests 20] [--concurrency 4] [--cmd "echo ok"]
  version
`, cliVersion)
}

func (a *cliApp) cmdCreate(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("create", flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	tmpl := fs.String("template", "python3", "sandbox template (python3|node22|go1.25|bash-alpine)")
	ttl := fs.Int("ttl", 3600, "session TTL in seconds")
	idle := fs.Int("idle-timeout", 900, "session idle timeout in seconds")
	allowDomains := fs.String("allow-domains", "", "comma-separated outbound domain allowlist")
	idemKey := fs.String("idempotency-key", "", "optional Idempotency-Key header")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	payload := map[string]any{
		"template":         *tmpl,
		"ttl_sec":          *ttl,
		"idle_timeout_sec": *idle,
	}
	if strings.TrimSpace(*allowDomains) != "" {
		domains := splitCSV(*allowDomains)
		payload["egress_policy"] = map[string]any{
			"mode":            "allowlist",
			"allowed_domains": domains,
		}
	}
	headers := map[string]string{"Content-Type": "application/json"}
	if *idemKey != "" {
		headers["Idempotency-Key"] = *idemKey
	}
	resp, err := a.doJSON(ctx, http.MethodPost, "/v1/sessions", headers, payload)
	if err != nil {
		fmt.Fprintf(a.stderr, "create failed: %v\n", err)
		return 1
	}
	defer resp.Body.Close()
	return a.forwardJSONResponse(resp)
}

func (a *cliApp) cmdExec(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("exec", flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	timeoutSec := fs.Int("timeout", 60, "command timeout in seconds")
	maxOut := fs.Int64("max-output", 1<<20, "max combined stdout+stderr bytes")
	cwd := fs.String("cwd", "/workspace", "working directory inside sandbox")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	pos := fs.Args()
	if len(pos) < 2 {
		fmt.Fprintln(a.stderr, "usage: sandbox-cli exec [flags] <session_id> [--] <cmd...>")
		return 2
	}
	sessionID := pos[0]
	cmdArgs := pos[1:]
	if len(cmdArgs) > 0 && cmdArgs[0] == "--" {
		cmdArgs = cmdArgs[1:]
	}
	if len(cmdArgs) == 0 {
		fmt.Fprintln(a.stderr, "command must not be empty")
		return 2
	}

	body := map[string]any{
		"cmd":              cmdArgs,
		"cwd":              *cwd,
		"timeout_sec":      *timeoutSec,
		"max_output_bytes": *maxOut,
	}
	resp, err := a.doJSON(ctx, http.MethodPost, "/v1/sessions/"+url.PathEscape(sessionID)+"/exec", map[string]string{
		"Content-Type": "application/json",
		"Accept":       "text/event-stream",
	}, body)
	if err != nil {
		fmt.Fprintf(a.stderr, "exec request failed: %v\n", err)
		return 1
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return a.forwardJSONResponse(resp)
	}

	// Stream SSE events in real time to stdout/stderr.
	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	var eventName string
	exitCode := 0

	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "event: ") {
			eventName = strings.TrimPrefix(line, "event: ")
			continue
		}
		if !strings.HasPrefix(line, "data: ") {
			continue
		}
		rawData := strings.TrimPrefix(line, "data: ")
		var frame map[string]any
		if err := json.Unmarshal([]byte(rawData), &frame); err != nil {
			continue
		}
		switch eventName {
		case "stdout":
			if s, ok := frame["data"].(string); ok {
				_, _ = io.WriteString(a.stdout, s)
			}
		case "stderr":
			if s, ok := frame["data"].(string); ok {
				_, _ = io.WriteString(a.stderr, s)
			}
		case "truncated":
			fmt.Fprintf(a.stderr, "\n[sandbox-cli] output truncated (max_output_bytes=%v)\n", frame["max_output_bytes"])
		case "error":
			fmt.Fprintf(a.stderr, "\n[sandbox-cli] error (%v): %v\n", frame["error_code"], frame["message"])
			exitCode = 1
		case "exit":
			if ec, ok := frame["exit_code"].(float64); ok {
				exitCode = int(ec)
			}
		}
	}
	if err := scanner.Err(); err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintf(a.stderr, "read exec stream: %v\n", err)
		return 1
	}
	return exitCode
}

func (a *cliApp) cmdCP(ctx context.Context, args []string) int {
	if len(args) != 2 {
		fmt.Fprintln(a.stderr, "usage: sandbox-cli cp <local_path> <session_id>:<remote_path> | <session_id>:<remote_path> <local_path>")
		return 2
	}
	src, dst := args[0], args[1]
	srcSess, srcRemote, srcIsRemote := parseRemoteRef(src)
	dstSess, dstRemote, dstIsRemote := parseRemoteRef(dst)
	if srcIsRemote == dstIsRemote {
		fmt.Fprintln(a.stderr, "exactly one of source or destination must be <session_id>:<remote_path>")
		return 2
	}

	if dstIsRemote {
		f, err := os.Open(src)
		if err != nil {
			fmt.Fprintf(a.stderr, "open local file %q: %v\n", src, err)
			return 1
		}
		defer f.Close()
		info, _ := f.Stat()

		endpoint := fmt.Sprintf("%s/v1/sessions/%s/files?path=%s", a.endpoint, url.PathEscape(dstSess), url.QueryEscape(dstRemote))
		req, err := http.NewRequestWithContext(ctx, http.MethodPut, endpoint, f)
		if err != nil {
			fmt.Fprintf(a.stderr, "build upload request: %v\n", err)
			return 1
		}
		if info != nil {
			req.ContentLength = info.Size()
		}
		a.applyAuth(req)
		resp, err := a.client.Do(req)
		if err != nil {
			fmt.Fprintf(a.stderr, "upload failed: %v\n", err)
			return 1
		}
		defer resp.Body.Close()
		return a.forwardJSONResponse(resp)
	}

	endpoint := fmt.Sprintf("%s/v1/sessions/%s/files?path=%s", a.endpoint, url.PathEscape(srcSess), url.QueryEscape(srcRemote))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		fmt.Fprintf(a.stderr, "build download request: %v\n", err)
		return 1
	}
	a.applyAuth(req)
	resp, err := a.client.Do(req)
	if err != nil {
		fmt.Fprintf(a.stderr, "download failed: %v\n", err)
		return 1
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return a.forwardJSONResponse(resp)
	}

	outFile, err := os.Create(dst)
	if err != nil {
		fmt.Fprintf(a.stderr, "create local file %q: %v\n", dst, err)
		return 1
	}
	n, copyErr := io.Copy(outFile, resp.Body)
	closeErr := outFile.Close()
	if copyErr != nil || closeErr != nil {
		fmt.Fprintf(a.stderr, "write local file %q: %v %v\n", dst, copyErr, closeErr)
		return 1
	}
	fmt.Fprintf(a.stdout, "downloaded %d bytes to %s\n", n, dst)
	return 0
}

func (a *cliApp) cmdPause(ctx context.Context, args []string) int {
	if len(args) != 1 {
		fmt.Fprintln(a.stderr, "usage: sandbox-cli pause <session_id>")
		return 2
	}
	resp, err := a.doJSON(ctx, http.MethodPost, "/v1/sessions/"+url.PathEscape(args[0])+"/pause", nil, nil)
	if err != nil {
		fmt.Fprintf(a.stderr, "pause failed: %v\n", err)
		return 1
	}
	defer resp.Body.Close()
	return a.forwardJSONResponse(resp)
}

func (a *cliApp) cmdResume(ctx context.Context, args []string) int {
	if len(args) != 1 {
		fmt.Fprintln(a.stderr, "usage: sandbox-cli resume <session_id>")
		return 2
	}
	resp, err := a.doJSON(ctx, http.MethodPost, "/v1/sessions/"+url.PathEscape(args[0])+"/resume", nil, nil)
	if err != nil {
		fmt.Fprintf(a.stderr, "resume failed: %v\n", err)
		return 1
	}
	defer resp.Body.Close()
	return a.forwardJSONResponse(resp)
}

func (a *cliApp) cmdDestroy(ctx context.Context, args []string) int {
	if len(args) != 1 {
		fmt.Fprintln(a.stderr, "usage: sandbox-cli destroy <session_id>")
		return 2
	}
	resp, err := a.doJSON(ctx, http.MethodDelete, "/v1/sessions/"+url.PathEscape(args[0]), nil, nil)
	if err != nil {
		fmt.Fprintf(a.stderr, "destroy failed: %v\n", err)
		return 1
	}
	defer resp.Body.Close()
	return a.forwardJSONResponse(resp)
}

func (a *cliApp) cmdBench(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("bench", flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	tmpl := fs.String("template", "bash-alpine", "sandbox template")
	requests := fs.Int("requests", 10, "total create+exec+destroy iterations")
	concurrency := fs.Int("concurrency", 2, "concurrent workers")
	cmdStr := fs.String("cmd", "echo bench-ok", "shell command to run in each iteration")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *requests < 1 || *concurrency < 1 {
		fmt.Fprintln(a.stderr, "requests and concurrency must be >= 1")
		return 2
	}

	jobs := make(chan int, *requests)
	for i := range *requests {
		jobs <- i
	}
	close(jobs)

	var mu sync.Mutex
	createLat := make([]float64, 0, *requests)
	e2eLat := make([]float64, 0, *requests)
	var warmHits, failures atomic.Int64

	var wg sync.WaitGroup
	for range *concurrency {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range jobs {
				t0 := time.Now()
				resp, err := a.doJSON(ctx, http.MethodPost, "/v1/sessions", map[string]string{"Content-Type": "application/json"}, map[string]any{
					"template": *tmpl,
				})
				if err != nil || resp.StatusCode >= 300 {
					if resp != nil {
						resp.Body.Close()
					}
					failures.Add(1)
					continue
				}
				var sess map[string]any
				_ = json.NewDecoder(resp.Body).Decode(&sess)
				resp.Body.Close()
				createMS := float64(time.Since(t0)) / float64(time.Millisecond)
				if sess["source"] == "warm_pool" {
					warmHits.Add(1)
				}
				sessID, _ := sess["session_id"].(string)

				execResp, execErr := a.doJSON(ctx, http.MethodPost, "/v1/sessions/"+url.PathEscape(sessID)+"/exec", map[string]string{
					"Content-Type": "application/json",
					"Accept":       "application/json",
				}, map[string]any{
					"cmd": []string{"sh", "-c", *cmdStr},
				})
				if execErr != nil || execResp.StatusCode != http.StatusOK {
					failures.Add(1)
				}
				if execResp != nil {
					_, _ = io.Copy(io.Discard, execResp.Body)
					execResp.Body.Close()
				}

				delResp, _ := a.doJSON(ctx, http.MethodDelete, "/v1/sessions/"+url.PathEscape(sessID), nil, nil)
				if delResp != nil {
					_, _ = io.Copy(io.Discard, delResp.Body)
					delResp.Body.Close()
				}

				totalMS := float64(time.Since(t0)) / float64(time.Millisecond)
				mu.Lock()
				createLat = append(createLat, createMS)
				e2eLat = append(e2eLat, totalMS)
				mu.Unlock()
			}
		}()
	}
	wg.Wait()

	sort.Float64s(createLat)
	sort.Float64s(e2eLat)
	succeeded := len(createLat)
	fmt.Fprintf(a.stdout, "sandbox-cli bench summary: requests=%d concurrency=%d succeeded=%d failed=%d warm_hits=%d\n",
		*requests, *concurrency, succeeded, failures.Load(), warmHits.Load())
	if succeeded > 0 {
		fmt.Fprintf(a.stdout, "  create_ms: P50=%.2f  P95=%.2f  P99=%.2f\n",
			pct(createLat, 0.50), pct(createLat, 0.95), pct(createLat, 0.99))
		fmt.Fprintf(a.stdout, "  e2e_ms:    P50=%.2f  P95=%.2f  P99=%.2f\n",
			pct(e2eLat, 0.50), pct(e2eLat, 0.95), pct(e2eLat, 0.99))
	}
	if failures.Load() > 0 {
		return 1
	}
	return 0
}

func (a *cliApp) doJSON(ctx context.Context, method, path string, headers map[string]string, payload any) (*http.Response, error) {
	var body io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			return nil, err
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, a.endpoint+path, body)
	if err != nil {
		return nil, err
	}
	a.applyAuth(req)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	return a.client.Do(req)
}

func (a *cliApp) applyAuth(req *http.Request) {
	if a.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+a.apiKey)
	}
}

func (a *cliApp) forwardJSONResponse(resp *http.Response) int {
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		_, _ = a.stdout.Write(raw)
		if len(raw) > 0 && raw[len(raw)-1] != '\n' {
			_, _ = io.WriteString(a.stdout, "\n")
		}
		return 0
	}
	_, _ = a.stderr.Write(raw)
	if len(raw) > 0 && raw[len(raw)-1] != '\n' {
		_, _ = io.WriteString(a.stderr, "\n")
	}
	return 1
}

func parseRemoteRef(arg string) (sessionID, remotePath string, isRemote bool) {
	sess, rem, ok := strings.Cut(arg, ":")
	if !ok || sess == "" || rem == "" || strings.Contains(sess, "/") || strings.Contains(sess, "\\") {
		return "", "", false
	}
	return sess, rem, true
}

func splitCSV(raw string) []string {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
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
