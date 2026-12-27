package nodeagent_test

import (
	"bytes"
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	sandboxv1 "github.com/kaii9/agent-sandbox/api/gen/sandbox/v1"
	"github.com/kaii9/agent-sandbox/internal/domain"
	"github.com/kaii9/agent-sandbox/internal/egress"
	"github.com/kaii9/agent-sandbox/internal/nodeagent"
	"github.com/kaii9/agent-sandbox/internal/runtime"
	"github.com/kaii9/agent-sandbox/internal/runtime/warmpool"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

func startTestNodeServer(t *testing.T, token string) (sandboxv1.SandboxNodeServiceClient, *runtime.FakeRuntime) {
	t.Helper()
	rt := runtime.NewFakeRuntime(runtime.FakeOptions{})
	pool, err := warmpool.New(rt, warmpool.Config{
		NodeID: "node-grpc-test",
		Templates: []warmpool.TemplateConfig{
			{Template: domain.TemplatePython3, MinWarm: 1, MaxWarm: 2},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	pool.Start(ctx)
	if err := pool.Prewarm(ctx); err != nil {
		t.Fatal(err)
	}

	adm := nodeagent.NewAdmission(4, 4, time.Second)
	srv, err := nodeagent.NewServer(nodeagent.ServerConfig{
		NodeID:       "node-grpc-test",
		ServiceToken: token,
		MaxSessions:  8,
	}, rt, pool, adm)
	if err != nil {
		t.Fatal(err)
	}

	grpcSrv := srv.NewGRPCServer()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = grpcSrv.Serve(ln) }()

	conn, err := grpc.NewClient(ln.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = conn.Close()
		grpcSrv.Stop()
		_ = ln.Close()
		cancel()
		_ = pool.Close(context.Background())
	})
	return sandboxv1.NewSandboxNodeServiceClient(conn), rt
}

func TestNodeAgentFencingAuthExecStreamAndFiles(t *testing.T) {
	t.Parallel()
	const svcToken = "node-shared-secret"
	client, _ := startTestNodeServer(t, svcToken)

	// Missing service token rejected with Unauthenticated.
	tok, err := domain.NewLeaseToken()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.AllocateSandbox(context.Background(), &sandboxv1.AllocateRequest{
		SessionId: "s-1", TenantId: "t-1", LeaseToken: tok, Template: "python3",
	}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("missing token err = %v, want Unauthenticated", err)
	}

	authCtx := metadata.AppendToOutgoingContext(context.Background(), nodeagent.ServiceTokenHeader, svcToken)
	alloc, err := client.AllocateSandbox(authCtx, &sandboxv1.AllocateRequest{
		SessionId: "s-1", TenantId: "t-1", LeaseToken: tok, Template: "python3",
	})
	if err != nil || alloc.GetSandboxRef() == "" || alloc.GetSource() != "warm_pool" {
		t.Fatalf("AllocateSandbox = %+v, %v", alloc, err)
	}

	// Stale/wrong lease_token must be rejected with FailedPrecondition (LEASE_FENCED).
	staleTok, _ := domain.NewLeaseToken()
	execStreamBad, err := client.ExecStream(authCtx, &sandboxv1.ExecRequest{
		ExecId: "e-bad", SessionId: "s-1", LeaseToken: staleTok, SandboxRef: alloc.GetSandboxRef(),
		Cmd: []string{"echo", "nope"},
	})
	if err == nil {
		_, err = execStreamBad.Recv()
	}
	if status.Code(err) != codes.FailedPrecondition || !strings.Contains(err.Error(), string(domain.ErrLeaseFenced)) {
		t.Fatalf("stale exec err = %v, want FailedPrecondition/LEASE_FENCED", err)
	}

	// PutFile streaming upload + GetFile streaming download.
	putStream, err := client.PutFile(authCtx)
	if err != nil {
		t.Fatal(err)
	}
	if err := putStream.Send(&sandboxv1.PutFileChunk{
		Payload: &sandboxv1.PutFileChunk_Meta{Meta: &sandboxv1.PutFileMeta{
			SessionId: "s-1", LeaseToken: tok, SandboxRef: alloc.GetSandboxRef(), Path: "app/hello.txt", Mode: 0o644,
		}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := putStream.Send(&sandboxv1.PutFileChunk{
		Payload: &sandboxv1.PutFileChunk_Data{Data: []byte("hello streaming workspace\n")},
	}); err != nil {
		t.Fatal(err)
	}
	putResp, err := putStream.CloseAndRecv()
	if err != nil || putResp.GetSizeBytes() != 26 || len(putResp.GetSha256()) != 64 {
		t.Fatalf("PutFile = %+v, %v", putResp, err)
	}

	getStream, err := client.GetFile(authCtx, &sandboxv1.GetFileRequest{
		SessionId: "s-1", LeaseToken: tok, SandboxRef: alloc.GetSandboxRef(), Path: "app/hello.txt",
	})
	if err != nil {
		t.Fatal(err)
	}
	var got bytes.Buffer
	var gotSHA string
	for {
		chunk, recvErr := getStream.Recv()
		if recvErr == io.EOF {
			break
		}
		if recvErr != nil {
			t.Fatal(recvErr)
		}
		if d := chunk.GetData(); len(d) > 0 {
			got.Write(d)
		}
		if m := chunk.GetMeta(); m != nil {
			gotSHA = m.GetSha256()
		}
	}
	if got.String() != "hello streaming workspace\n" || gotSHA != putResp.GetSha256() {
		t.Fatalf("GetFile = %q sha=%q, want sha=%q", got.String(), gotSHA, putResp.GetSha256())
	}

	// ExecStream reads workspace file & streams Started -> Stdout -> Exited.
	es, err := client.ExecStream(authCtx, &sandboxv1.ExecRequest{
		ExecId: "e-ok", SessionId: "s-1", LeaseToken: tok, SandboxRef: alloc.GetSandboxRef(),
		Cmd: []string{"cat", "app/hello.txt"}, MaxOutputBytes: 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	var sawStart, sawTrunc, sawExit bool
	for {
		ev, recvErr := es.Recv()
		if recvErr == io.EOF {
			break
		}
		if recvErr != nil {
			t.Fatal(recvErr)
		}
		switch p := ev.Payload.(type) {
		case *sandboxv1.ExecEvent_Started:
			sawStart = true
		case *sandboxv1.ExecEvent_StdoutChunk:
			out.Write(p.StdoutChunk)
		case *sandboxv1.ExecEvent_Truncated:
			sawTrunc = true
		case *sandboxv1.ExecEvent_Exited:
			sawExit = p.Exited.GetTruncated() && p.Exited.GetExitCode() == 0
		}
	}
	if !sawStart || !sawTrunc || !sawExit || out.Len() != 10 {
		t.Fatalf("ExecStream start=%v trunc=%v exit=%v outLen=%d", sawStart, sawTrunc, sawExit, out.Len())
	}

	// Destroy with wrong token fails; valid token succeeds.
	if _, err := client.DestroySandbox(authCtx, &sandboxv1.DestroyRequest{
		SessionId: "s-1", LeaseToken: staleTok, SandboxRef: alloc.GetSandboxRef(),
	}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("stale destroy err = %v, want FailedPrecondition", err)
	}
	if resp, err := client.DestroySandbox(authCtx, &sandboxv1.DestroyRequest{
		SessionId: "s-1", LeaseToken: tok, SandboxRef: alloc.GetSandboxRef(),
	}); err != nil || !resp.GetDestroyed() {
		t.Fatalf("valid destroy = %+v, %v", resp, err)
	}
}

func TestNodeAgentAllowlistEgressFailClosedWithoutIsolatedNetwork(t *testing.T) {
	t.Parallel()

	newNode := func(t *testing.T, netMode string, allowInsecure bool) *nodeagent.Server {
		t.Helper()
		rt := runtime.NewFakeRuntime(runtime.FakeOptions{})
		pool, err := warmpool.New(rt, warmpool.Config{NodeID: "egress-test-node"})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = pool.Close(context.Background()) })
		proxy := egress.NewProxy(egress.Config{})
		srv, err := nodeagent.NewServer(nodeagent.ServerConfig{
			NodeID:                    "egress-test-node",
			MaxSessions:               4,
			EgressProxy:               proxy,
			EgressProxyAddr:           "172.25.0.1:18081",
			EgressNetworkMode:         netMode,
			EgressAllowInsecureBridge: allowInsecure,
		}, rt, pool, nodeagent.NewAdmission(4, 4, time.Second))
		if err != nil {
			t.Fatal(err)
		}
		return srv
	}

	makeReq := func(t *testing.T) *sandboxv1.AllocateRequest {
		t.Helper()
		tok, err := domain.NewLeaseToken()
		if err != nil {
			t.Fatal(err)
		}
		return &sandboxv1.AllocateRequest{
			SessionId:  "sess-eg-" + tok[:8],
			TenantId:   "tenant-1",
			LeaseToken: tok,
			Template:   "bash-alpine",
			EgressPolicy: &sandboxv1.EgressPolicy{
				Mode:           sandboxv1.EgressMode_EGRESS_MODE_ALLOWLIST,
				AllowedDomains: []string{"pypi.org"},
				AllowedPorts:   []int32{443},
			},
		}
	}

	// Empty, bridge, default, host MUST fail-closed with EGRESS_BLOCKED when allowInsecure=false.
	for _, netMode := range []string{"", "bridge", "default", "host", "none"} {
		srv := newNode(t, netMode, false)
		_, err := srv.AllocateSandbox(context.Background(), makeReq(t))
		if err == nil || !strings.Contains(err.Error(), string(domain.ErrEgressBlocked)) {
			t.Fatalf("netMode=%q (allowInsecure=false): got err=%v, want EGRESS_BLOCKED", netMode, err)
		}
	}

	// host MUST remain blocked even if allowInsecure=true.
	if _, err := newNode(t, "host", true).AllocateSandbox(context.Background(), makeReq(t)); err == nil || !strings.Contains(err.Error(), string(domain.ErrEgressBlocked)) {
		t.Fatalf("netMode=host (allowInsecure=true): got err=%v, want EGRESS_BLOCKED", err)
	}

	// Explicit isolated internal Docker network succeeds with allowInsecure=false.
	if resp, err := newNode(t, "agent-sandbox-egress", false).AllocateSandbox(context.Background(), makeReq(t)); err != nil || resp.GetSandboxRef() == "" {
		t.Fatalf("isolated network allocate = %+v, err=%v; want success", resp, err)
	}

	// Explicit dev-only override allows bridge fallback.
	if resp, err := newNode(t, "", true).AllocateSandbox(context.Background(), makeReq(t)); err != nil || resp.GetSandboxRef() == "" {
		t.Fatalf("explicit insecure bridge override = %+v, err=%v; want success", resp, err)
	}
}
