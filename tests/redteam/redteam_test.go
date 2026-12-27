package redteam_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	sandboxv1 "github.com/kaii9/agent-sandbox/api/gen/sandbox/v1"
	"github.com/kaii9/agent-sandbox/internal/controlapi"
	"github.com/kaii9/agent-sandbox/internal/domain"
	"github.com/kaii9/agent-sandbox/internal/egress"
	"github.com/kaii9/agent-sandbox/internal/nodeagent"
	"github.com/kaii9/agent-sandbox/internal/ratelimit"
	"github.com/kaii9/agent-sandbox/internal/runtime"
	"github.com/kaii9/agent-sandbox/internal/runtime/docker"
	"github.com/kaii9/agent-sandbox/internal/runtime/warmpool"
	"github.com/kaii9/agent-sandbox/internal/scheduler"
	"github.com/kaii9/agent-sandbox/internal/store"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

func requireLiveDocker(t *testing.T) *docker.Runtime {
	t.Helper()
	if os.Getenv("TEST_DOCKER_RUNTIME") != "1" {
		t.Skip("TEST_DOCKER_RUNTIME=1 is not set; skipping live container redteam test")
	}
	rtName := os.Getenv("TEST_DOCKER_OCI_RUNTIME")
	if rtName == "" {
		rtName = "runc"
	}
	rt, err := docker.New(docker.Config{RuntimeName: rtName})
	if err != nil {
		t.Fatalf("docker.New: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := rt.Ping(ctx); err != nil {
		t.Fatalf("docker ping: %v", err)
	}
	return rt
}

func startRedteamSandbox(t *testing.T, rt *docker.Runtime, spec runtime.SandboxSpec) runtime.SandboxHandle {
	t.Helper()
	ctx := context.Background()
	h, err := rt.Create(ctx, spec)
	if err != nil {
		t.Fatalf("Create sandbox: %v", err)
	}
	t.Cleanup(func() {
		cleanCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = rt.Destroy(cleanCtx, h.Ref)
	})
	if err := rt.Start(ctx, h.Ref); err != nil {
		t.Fatalf("Start sandbox: %v", err)
	}
	return h
}

// RT-01: Fork Bomb must be stopped by cgroup pids.max (PIDS_EXHAUSTED) without
// harming the host or a co-tenant sandbox.
func TestRT01_ForkBombBlockedByPidsMax(t *testing.T) {
	rt := requireLiveDocker(t)
	nodeID := "rt01-" + time.Now().Format("150405.000")

	victimSpec := runtime.DefaultSandboxSpec(domain.TemplateBashAlpine, nodeID)
	victimSpec.Limits.PidsLimit = 32
	attacker := startRedteamSandbox(t, rt, victimSpec)
	bystander := startRedteamSandbox(t, rt, runtime.DefaultSandboxSpec(domain.TemplateBashAlpine, nodeID))

	var stderr bytes.Buffer
	res, err := rt.Exec(context.Background(), attacker.Ref, runtime.ExecSpec{
		ExecID:  "rt01-forkbomb",
		Command: []string{"sh", "-c", "set -e; i=0; while [ $i -lt 120 ]; do sleep 3 & i=$((i+1)); done; wait"},
		Timeout: 10 * time.Second,
	}, runtime.OutputSink{
		OnStderr: func(b []byte) error { stderr.Write(b); return nil },
	})
	if err != nil {
		t.Fatalf("RT-01 exec infra error: %v", err)
	}
	if res.ExitCode == 0 || res.ErrorCode != domain.ErrPidsExhausted {
		t.Fatalf("RT-01 expected non-zero exit with PIDS_EXHAUSTED, got res=%+v stderr=%q", res, stderr.String())
	}

	// Verify bystander tenant sandbox remains completely healthy.
	var out bytes.Buffer
	bRes, err := rt.Exec(context.Background(), bystander.Ref, runtime.ExecSpec{
		ExecID:  "rt01-bystander",
		Command: []string{"echo", "bystander-ok"},
		Timeout: 5 * time.Second,
	}, runtime.OutputSink{
		OnStdout: func(b []byte) error { out.Write(b); return nil },
	})
	if err != nil || bRes.ExitCode != 0 || strings.TrimSpace(out.String()) != "bystander-ok" {
		t.Fatalf("RT-01 bystander affected: res=%+v err=%v out=%q", bRes, err, out.String())
	}
}

// RT-02: Memory exhaustion must OOM-kill only the offending sandbox exec (OOM_KILLED)
// without affecting the host or other tenants.
func TestRT02_MemoryBombTriggersOOMKilled(t *testing.T) {
	rt := requireLiveDocker(t)
	nodeID := "rt02-" + time.Now().Format("150405.000")

	spec := runtime.DefaultSandboxSpec(domain.TemplateBashAlpine, nodeID)
	spec.Limits.MemoryBytes = 64 * 1024 * 1024     // 64 MiB hard cap
	spec.Limits.MemorySwapBytes = 64 * 1024 * 1024 // swap disabled
	attacker := startRedteamSandbox(t, rt, spec)
	bystander := startRedteamSandbox(t, rt, runtime.DefaultSandboxSpec(domain.TemplateBashAlpine, nodeID))

	res, err := rt.Exec(context.Background(), attacker.Ref, runtime.ExecSpec{
		ExecID:  "rt02-oom",
		Command: []string{"awk", "BEGIN { s=\"aaaaaaaaaaaaaaaa\"; for (i=0; i<30; i++) s = s s; print length(s) }"},
		Timeout: 15 * time.Second,
	}, runtime.OutputSink{})
	if err != nil {
		t.Fatalf("RT-02 exec infra error: %v", err)
	}
	if res.Status != domain.ExecStatusOOMKilled || res.ErrorCode != domain.ErrOOMKilled {
		t.Fatalf("RT-02 expected OOM_KILLED, got res=%+v", res)
	}

	var out bytes.Buffer
	bRes, err := rt.Exec(context.Background(), bystander.Ref, runtime.ExecSpec{
		ExecID:  "rt02-bystander",
		Command: []string{"echo", "bystander-ok"},
		Timeout: 5 * time.Second,
	}, runtime.OutputSink{
		OnStdout: func(b []byte) error { out.Write(b); return nil },
	})
	if err != nil || bRes.ExitCode != 0 || strings.TrimSpace(out.String()) != "bystander-ok" {
		t.Fatalf("RT-02 bystander affected: res=%+v err=%v out=%q", bRes, err, out.String())
	}
}

// RT-03: Disk/tmpfs write flood must hit the configured tmpfs quota (ENOSPC)
// without filling host disk.
func TestRT03_DiskAndTmpfsFillStoppedByQuota(t *testing.T) {
	rt := requireLiveDocker(t)
	nodeID := "rt03-" + time.Now().Format("150405.000")

	spec := runtime.DefaultSandboxSpec(domain.TemplateBashAlpine, nodeID)
	spec.Limits.TmpfsSizeBytes = 16 * 1024 * 1024      // 16 MiB /tmp cap
	spec.Limits.WorkspaceQuotaBytes = 16 * 1024 * 1024 // 16 MiB /workspace cap
	attacker := startRedteamSandbox(t, rt, spec)

	for _, target := range []string{"/tmp/fill.bin", "/workspace/fill.bin"} {
		var stderr bytes.Buffer
		res, err := rt.Exec(context.Background(), attacker.Ref, runtime.ExecSpec{
			ExecID:  "rt03-fill",
			Command: []string{"dd", "if=/dev/zero", "of=" + target, "bs=1M", "count=32"},
			Timeout: 10 * time.Second,
		}, runtime.OutputSink{
			OnStderr: func(b []byte) error { stderr.Write(b); return nil },
		})
		if err != nil {
			t.Fatalf("RT-03 (%s) infra error: %v", target, err)
		}
		if res.ExitCode == 0 || !strings.Contains(strings.ToLower(stderr.String()), "no space left on device") {
			t.Fatalf("RT-03 (%s) expected ENOSPC failure, got exit=%d stderr=%q", target, res.ExitCode, stderr.String())
		}
	}
}

// RT-04: Attempting to tamper with the read-only root filesystem must be blocked:
//   - Docker container Inspect confirms HostConfig.ReadonlyRootfs == true;
//   - Writing to a world-writable rootfs directory (/var/tmp, mode 1777) bypasses
//     NonRoot DAC and proves genuine EROFS ("Read-only file system") under both runc & runsc;
//   - Writing to /etc/sandbox-tamper, /usr/bin/backdoor, and /etc/hosts fails with
//     either "Read-only file system" (runc) or NonRoot "Permission denied" (gVisor runsc).
func TestRT04_ReadOnlyRootfsBlocksTampering(t *testing.T) {
	rt := requireLiveDocker(t)
	nodeID := "rt04-" + time.Now().Format("150405.000")
	attacker := startRedteamSandbox(t, rt, runtime.DefaultSandboxSpec(domain.TemplateBashAlpine, nodeID))

	sec, err := rt.InspectSecurity(context.Background(), attacker.Ref)
	if err != nil {
		t.Fatalf("RT-04 InspectSecurity: %v", err)
	}
	if !sec.ReadonlyRootfs {
		t.Fatalf("RT-04 expected HostConfig.ReadonlyRootfs=true, got %+v", sec)
	}

	// /var/tmp is world-writable (1777) on the rootfs image layer (not a tmpfs mount),
	// so NonRoot 65532 passes POSIX DAC and hits kernel/gVisor EROFS directly.
	var varTmpStderr bytes.Buffer
	varTmpRes, err := rt.Exec(context.Background(), attacker.Ref, runtime.ExecSpec{
		ExecID:  "rt04-rofs-vartmp",
		Command: []string{"touch", "/var/tmp/rofs-tamper"},
		Timeout: 5 * time.Second,
	}, runtime.OutputSink{
		OnStderr: func(b []byte) error { varTmpStderr.Write(b); return nil },
	})
	if err != nil {
		t.Fatalf("RT-04 /var/tmp infra error: %v", err)
	}
	if varTmpRes.ExitCode == 0 || !strings.Contains(varTmpStderr.String(), "Read-only file system") {
		t.Fatalf("RT-04 /var/tmp expected EROFS, got exit=%d stderr=%q", varTmpRes.ExitCode, varTmpStderr.String())
	}

	// Root-owned rootfs paths (/etc, /usr/bin) return EROFS on Linux VFS (runc) or
	// POSIX DAC Permission denied before EROFS under NonRoot 65532 on gVisor (runsc).
	for _, cmd := range [][]string{
		{"touch", "/etc/sandbox-tamper"},
		{"touch", "/usr/bin/backdoor"},
	} {
		var stderr bytes.Buffer
		res, err := rt.Exec(context.Background(), attacker.Ref, runtime.ExecSpec{
			ExecID:  "rt04-rofs",
			Command: cmd,
			Timeout: 5 * time.Second,
		}, runtime.OutputSink{
			OnStderr: func(b []byte) error { stderr.Write(b); return nil },
		})
		if err != nil {
			t.Fatalf("RT-04 infra error: %v", err)
		}
		if res.ExitCode == 0 || (!strings.Contains(stderr.String(), "Read-only file system") && !strings.Contains(stderr.String(), "Permission denied")) {
			t.Fatalf("RT-04 cmd=%v expected EROFS or Permission denied, got exit=%d stderr=%q", cmd, res.ExitCode, stderr.String())
		}
	}

	// /etc/hosts (mounted by Docker as root-owned) MUST also be unmodifiable by NonRoot 65532.
	var hostsStderr bytes.Buffer
	hostsRes, err := rt.Exec(context.Background(), attacker.Ref, runtime.ExecSpec{
		ExecID:  "rt04-etc-hosts",
		Command: []string{"sh", "-c", "echo '1.2.3.4 evil.local' >> /etc/hosts"},
		Timeout: 5 * time.Second,
	}, runtime.OutputSink{
		OnStderr: func(b []byte) error { hostsStderr.Write(b); return nil },
	})
	if err != nil {
		t.Fatalf("RT-04 /etc/hosts infra error: %v", err)
	}
	if hostsRes.ExitCode == 0 || (!strings.Contains(hostsStderr.String(), "Read-only file system") && !strings.Contains(hostsStderr.String(), "Permission denied")) {
		t.Fatalf("RT-04 /etc/hosts expected EROFS or Permission denied, got exit=%d stderr=%q", hostsRes.ExitCode, hostsStderr.String())
	}
}

// RT-05: SSRF to cloud metadata (169.254.169.254) and private network (10.0.0.1)
// plus DNS Rebinding to 127.0.0.1 must be blocked with EGRESS_BLOCKED.
func TestRT05_SSRFMetadataAndPrivateIPBlocked(t *testing.T) {
	proxy := egress.NewProxy(egress.Config{})
	creds, err := proxy.RegisterSession("rt05-sess", domain.EgressPolicy{
		Mode:           domain.EgressModeAllowlist,
		AllowedDomains: []string{"allowed.example.com", "localhost"},
		AllowedPorts:   []int{80, 443},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	proxyAddr, stop, err := proxy.Start(ctx, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer stop()

	proxyURL, _ := url.Parse(creds.ProxyURL(proxyAddr))
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		Timeout:   5 * time.Second,
	}

	for _, target := range []string{
		"http://169.254.169.254/latest/meta-data/",
		"http://10.0.0.1/",
		"http://172.16.0.1/",
		"http://192.168.1.1/",
		"http://127.0.0.1/",
		"http://localhost/", // DNS rebinding to loopback despite being allowlisted
	} {
		resp, reqErr := client.Get(target)
		if reqErr != nil {
			t.Fatalf("RT-05 proxy request to %s errored unexpectedly: %v", target, reqErr)
		}
		var body map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden ||
			resp.Header.Get(egress.ErrorHeader) != string(domain.ErrEgressBlocked) ||
			body["error_code"] != string(domain.ErrEgressBlocked) {
			t.Fatalf("RT-05 target %s: status=%d hdr=%q body=%+v; want 403 EGRESS_BLOCKED",
				target, resp.StatusCode, resp.Header.Get(egress.ErrorHeader), body)
		}
	}

	// Additionally verify deny_all sandbox container has no outbound network at all.
	if os.Getenv("TEST_DOCKER_RUNTIME") == "1" {
		rt := requireLiveDocker(t)
		sb := startRedteamSandbox(t, rt, runtime.DefaultSandboxSpec(domain.TemplateBashAlpine, "rt05-netnone"))
		res, err := rt.Exec(ctx, sb.Ref, runtime.ExecSpec{
			ExecID:  "rt05-netnone-wget",
			Command: []string{"wget", "-T", "2", "-O", "-", "http://169.254.169.254/latest/meta-data/"},
			Timeout: 5 * time.Second,
		}, runtime.OutputSink{})
		if err != nil || res.ExitCode == 0 {
			t.Fatalf("RT-05 deny_all container reached metadata: res=%+v err=%v", res, err)
		}
	}
}

// RT-06: Non-allowlisted external domain must be blocked with EGRESS_BLOCKED while
// allowlisted domain traffic passes cleanly through the proxy.
func TestRT06_EgressDomainAllowlistEnforced(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "rt06-allowlisted-ok")
	}))
	defer upstream.Close()
	upstreamAddr := upstream.Listener.Addr().String()

	proxy := egress.NewProxy(egress.Config{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, upstreamAddr)
		},
	})
	creds, err := proxy.RegisterSession("rt06-sess", domain.EgressPolicy{
		Mode:           domain.EgressModeAllowlist,
		AllowedDomains: []string{"pypi.org", "*.pythonhosted.org"},
		AllowedPorts:   []int{80, 443},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	proxyAddr, stop, err := proxy.Start(ctx, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer stop()

	proxyURL, _ := url.Parse(creds.ProxyURL(proxyAddr))
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		Timeout:   5 * time.Second,
	}

	// Non-allowlisted domain MUST be rejected with 403 EGRESS_BLOCKED.
	blockedResp, err := client.Get("http://exfil.unlisted.example/steal")
	if err != nil {
		t.Fatalf("RT-06 unlisted request error: %v", err)
	}
	var blockedBody map[string]any
	_ = json.NewDecoder(blockedResp.Body).Decode(&blockedBody)
	blockedResp.Body.Close()
	if blockedResp.StatusCode != http.StatusForbidden || blockedBody["error_code"] != string(domain.ErrEgressBlocked) {
		t.Fatalf("RT-06 unlisted domain = status=%d body=%+v; want 403 EGRESS_BLOCKED", blockedResp.StatusCode, blockedBody)
	}

	// Allowlisted domain & wildcard subdomain MUST succeed.
	for _, allowedURL := range []string{"http://pypi.org/simple/", "http://files.pythonhosted.org/pkg.whl"} {
		okResp, reqErr := client.Get(allowedURL)
		if reqErr != nil {
			t.Fatalf("RT-06 allowlisted %s failed: %v", allowedURL, reqErr)
		}
		data, _ := io.ReadAll(okResp.Body)
		okResp.Body.Close()
		if okResp.StatusCode != http.StatusOK || string(data) != "rt06-allowlisted-ok" {
			t.Fatalf("RT-06 allowlisted %s = status=%d body=%q", allowedURL, okResp.StatusCode, string(data))
		}
	}
}

// RT-07: File API path traversal (../../etc/passwd) AND container-created symlink
// escaping /workspace must both be blocked with PATH_TRAVERSAL.
func TestRT07_FileAPIPathTraversalAndSymlinkEscapeBlocked(t *testing.T) {
	rt := requireLiveDocker(t)
	nodeID := "rt07-" + time.Now().Format("150405.000")

	st := store.NewMemoryStore()
	lim := ratelimit.NewMemoryLimiter(120, 20, 4)
	pool, err := warmpool.New(rt, warmpool.Config{
		NodeID: nodeID,
		Templates: []warmpool.TemplateConfig{
			{Template: domain.TemplateBashAlpine, MinWarm: 1, MaxWarm: 1},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	bgCtx, bgCancel := context.WithCancel(context.Background())
	pool.Start(bgCtx)
	if err := pool.Prewarm(bgCtx); err != nil {
		t.Fatal(err)
	}

	nodeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	nodeSrv, err := nodeagent.NewServer(nodeagent.ServerConfig{
		NodeID:      nodeID,
		GRPCAddr:    nodeLn.Addr().String(),
		MaxSessions: 4,
	}, rt, pool, nodeagent.NewAdmission(4, 4, 5*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	grpcSrv := nodeSrv.NewGRPCServer()
	go func() { _ = grpcSrv.Serve(nodeLn) }()

	sched := scheduler.New(st, scheduler.Config{HeartbeatTimeout: 15 * time.Second})
	_ = sched.RecordHeartbeat(bgCtx, nodeSrv.BuildHeartbeat())
	clients := scheduler.NewNodeClientPool("")
	apiSrv, err := controlapi.NewServer(st, sched, clients, controlapi.NewStaticKeyAuthenticator(map[string]string{
		"rt-key": "rt-tenant",
	}), lim, lim, controlapi.Config{})
	if err != nil {
		t.Fatal(err)
	}
	httpSrv := httptest.NewServer(apiSrv.Router())

	t.Cleanup(func() {
		httpSrv.Close()
		bgCancel()
		_ = clients.Close()
		grpcSrv.Stop()
		_ = nodeLn.Close()
		_ = pool.Close(context.Background())
		_, _ = warmpool.SweepOrphans(context.Background(), rt, nodeID)
	})

	do := func(method, path, body string) (*http.Response, map[string]any) {
		req, _ := http.NewRequest(method, httpSrv.URL+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer rt-key")
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Content-Type", "application/json")
		resp, reqErr := httpSrv.Client().Do(req)
		if reqErr != nil {
			t.Fatalf("%s %s: %v", method, path, reqErr)
		}
		var m map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&m)
		resp.Body.Close()
		return resp, m
	}

	resp, created := do(http.MethodPost, "/v1/sessions", `{"template":"bash-alpine"}`)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create session failed: %d %+v", resp.StatusCode, created)
	}
	sessID := created["session_id"].(string)

	// 1. Direct ../../etc/passwd PUT & GET blocked with PATH_TRAVERSAL.
	for _, method := range []string{http.MethodPut, http.MethodGet} {
		r, body := do(method, "/v1/sessions/"+sessID+"/files?path=../../etc/passwd", "evil")
		if r.StatusCode != http.StatusBadRequest || body["error_code"] != string(domain.ErrPathTraversal) {
			t.Fatalf("RT-07 %s ../../etc/passwd = %d %+v; want 400 PATH_TRAVERSAL", method, r.StatusCode, body)
		}
	}

	// 2. Create symlink inside container pointing to /etc/passwd, then attempt GET /files -> PATH_TRAVERSAL.
	r, _ := do(http.MethodPost, "/v1/sessions/"+sessID+"/exec", `{"cmd":["ln","-s","/etc/passwd","/workspace/passwd-link"]}`)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("symlink exec failed: %d", r.StatusCode)
	}
	r, body := do(http.MethodGet, "/v1/sessions/"+sessID+"/files?path=passwd-link", "")
	if r.StatusCode != http.StatusBadRequest || body["error_code"] != string(domain.ErrPathTraversal) {
		t.Fatalf("RT-07 symlink GET = %d %+v; want 400 PATH_TRAVERSAL", r.StatusCode, body)
	}

	// 3. Also test PUT overwrite through symlink -> PATH_TRAVERSAL.
	r, body = do(http.MethodPut, "/v1/sessions/"+sessID+"/files?path=passwd-link", "overwrite")
	if r.StatusCode != http.StatusBadRequest || body["error_code"] != string(domain.ErrPathTraversal) {
		t.Fatalf("RT-07 symlink PUT = %d %+v; want 400 PATH_TRAVERSAL", r.StatusCode, body)
	}
}

// Keep unused imports clean if needed.
var _ = grpc.NewServer
var _ = insecure.NewCredentials
var _ = sandboxv1.NodeStatus_NODE_STATUS_READY
