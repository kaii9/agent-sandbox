package rpcsecurity_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"testing"
	"time"

	sandboxv1 "github.com/kaii9/agent-sandbox/api/gen/sandbox/v1"
	"github.com/kaii9/agent-sandbox/internal/rpcsecurity"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

type testNodeServer struct {
	sandboxv1.UnimplementedSandboxNodeServiceServer
}

func (s *testNodeServer) AllocateSandbox(_ context.Context, req *sandboxv1.AllocateRequest) (*sandboxv1.AllocateResponse, error) {
	return &sandboxv1.AllocateResponse{
		SandboxRef:  "sb-" + req.GetSessionId(),
		Source:      "warm_pool",
		ColdStartMs: 12,
		RuntimeName: "fake",
	}, nil
}

func (s *testNodeServer) Heartbeat(stream grpc.BidiStreamingServer[sandboxv1.NodeHeartbeat, sandboxv1.NodeDirective]) error {
	hb, err := stream.Recv()
	if err != nil {
		return err
	}
	return stream.Send(&sandboxv1.NodeDirective{
		DirectiveId: "ack-" + hb.GetNodeId(),
	})
}

func serveNodeFixture(t *testing.T, server *grpc.Server) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() {
		server.Stop()
		_ = listener.Close()
	})
	return listener.Addr().String()
}

func clientTLS(t *testing.T, identity testIdentity, ca, serverName string) []grpc.DialOption {
	t.Helper()
	opts, err := rpcsecurity.ClientOptions(identity.env(ca, serverName))
	if err != nil || len(opts) == 0 {
		t.Fatalf("TLS client options: %v", err)
	}
	return opts
}

func serverTLS(t *testing.T, identity testIdentity, ca string) []grpc.ServerOption {
	t.Helper()
	opts, err := rpcsecurity.ServerOptions(identity.env(ca, ""))
	if err != nil || len(opts) == 0 {
		t.Fatalf("TLS server options: %v", err)
	}
	return opts
}

func extractPeerTLS(ctx context.Context) tls.ConnectionState {
	if p, ok := peer.FromContext(ctx); ok {
		if info, ok := p.AuthInfo.(credentials.TLSInfo); ok {
			return info.State
		}
	}
	return tls.ConnectionState{}
}

func unaryTLSObserver(seen chan<- tls.ConnectionState) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		select {
		case seen <- extractPeerTLS(ctx):
		default:
			return nil, status.Error(codes.Internal, "unexpected extra unary TLS request")
		}
		return handler(ctx, req)
	}
}

func streamTLSObserver(seen chan<- tls.ConnectionState) grpc.StreamServerInterceptor {
	return func(srv any, ss grpc.ServerStream, _ *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		select {
		case seen <- extractPeerTLS(ss.Context()):
		default:
			return status.Error(codes.Internal, "unexpected extra stream TLS request")
		}
		return handler(srv, ss)
	}
}

func assertVerifiedPeer(t *testing.T, seen <-chan tls.ConnectionState, commonName string) {
	t.Helper()
	select {
	case state := <-seen:
		if state.Version != tls.VersionTLS13 ||
			len(state.VerifiedChains) == 0 ||
			len(state.PeerCertificates) == 0 ||
			state.PeerCertificates[0].Subject.CommonName != commonName {
			t.Fatalf("unverified TLS peer: version=%x verifiedChains=%d certs=%d",
				state.Version, len(state.VerifiedChains), len(state.PeerCertificates))
		}
	default:
		t.Fatal("no TLS request observed by server interceptor")
	}
}

func allocateCall(t *testing.T, addr string, opts []grpc.DialOption) error {
	t.Helper()
	dialOpts := append(append([]grpc.DialOption(nil), opts...), grpc.WithDisableRetry())
	conn, err := grpc.NewClient(addr, dialOpts...)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	resp, err := sandboxv1.NewSandboxNodeServiceClient(conn).AllocateSandbox(ctx, &sandboxv1.AllocateRequest{
		SessionId:  "sess-mtls-1",
		TenantId:   "tenant-a",
		LeaseToken: "0123456789abcdef0123456789abcdef",
		Template:   "python3",
	})
	if err == nil && resp.GetSandboxRef() != "sb-sess-mtls-1" {
		t.Fatalf("unexpected AllocateSandbox response: %+v", resp)
	}
	return err
}

func heartbeatCall(t *testing.T, addr string, opts []grpc.DialOption) error {
	t.Helper()
	dialOpts := append(append([]grpc.DialOption(nil), opts...), grpc.WithDisableRetry())
	conn, err := grpc.NewClient(addr, dialOpts...)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	stream, err := sandboxv1.NewSandboxNodeServiceClient(conn).Heartbeat(ctx)
	if err != nil {
		return err
	}
	if err := stream.Send(&sandboxv1.NodeHeartbeat{NodeId: "node-1", Status: sandboxv1.NodeStatus_NODE_STATUS_READY}); err != nil {
		return err
	}
	directive, err := stream.Recv()
	if err != nil {
		return err
	}
	if directive.GetDirectiveId() != "ack-node-1" {
		t.Fatalf("unexpected directive: %+v", directive)
	}
	_ = stream.CloseSend()
	if _, err := stream.Recv(); err != nil && err != io.EOF {
		return err
	}
	return nil
}

func TestMTLSControlPlaneNodeHandshakeAndRejectsInvalidPeers(t *testing.T) {
	t.Parallel()

	ca, foreign := newTestAuthority(t), newTestAuthority(t)
	nodeServerID := ca.issue(t, "sandbox-node.internal", x509.ExtKeyUsageServerAuth, false)
	controlPlaneID := ca.issue(t, "control-plane.internal", x509.ExtKeyUsageClientAuth, false)
	foreignID := foreign.issue(t, "untrusted-cp.internal", x509.ExtKeyUsageClientAuth, false)
	expiredID := ca.issue(t, "expired-cp.internal", x509.ExtKeyUsageClientAuth, true)
	wrongUsage := ca.issue(t, "server-only.internal", x509.ExtKeyUsageServerAuth, false)

	seen := make(chan tls.ConnectionState, 16)
	opts := append(
		serverTLS(t, nodeServerID, ca.file),
		grpc.ChainUnaryInterceptor(unaryTLSObserver(seen)),
		grpc.ChainStreamInterceptor(streamTLSObserver(seen)),
	)
	server := grpc.NewServer(opts...)
	sandboxv1.RegisterSandboxNodeServiceServer(server, &testNodeServer{})
	addr := serveNodeFixture(t, server)

	validOptions := clientTLS(t, controlPlaneID, ca.file, "sandbox-node.internal")

	// Positive control: Unary RPC over mTLS 1.3.
	if err := allocateCall(t, addr, validOptions); err != nil {
		t.Fatalf("valid unary mTLS handshake failed: %v", err)
	}
	assertVerifiedPeer(t, seen, "control-plane.internal")

	// Positive control: Bidirectional Stream RPC over mTLS 1.3.
	if err := heartbeatCall(t, addr, validOptions); err != nil {
		t.Fatalf("valid stream mTLS handshake failed: %v", err)
	}
	assertVerifiedPeer(t, seen, "control-plane.internal")

	// Negative cases must all fail during handshake before entering handlers.
	for _, fixture := range []struct {
		name string
		opts []grpc.DialOption
	}{
		{
			name: "no-client-certificate",
			opts: []grpc.DialOption{grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
				RootCAs:    ca.roots,
				ServerName: "sandbox-node.internal",
				MinVersion: tls.VersionTLS13,
			}))},
		},
		{"untrusted-client-CA", clientTLS(t, foreignID, ca.file, "sandbox-node.internal")},
		{"expired-client-cert", clientTLS(t, expiredID, ca.file, "sandbox-node.internal")},
		{"wrong-client-EKU", clientTLS(t, wrongUsage, ca.file, "sandbox-node.internal")},
		{"untrusted-server-CA", clientTLS(t, controlPlaneID, foreign.file, "sandbox-node.internal")},
		{"server-name-mismatch", clientTLS(t, controlPlaneID, ca.file, "other-node.internal")},
		{
			name: "TLS-1.2-downgrade",
			opts: []grpc.DialOption{grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
				RootCAs:      ca.roots,
				ServerName:   "sandbox-node.internal",
				Certificates: []tls.Certificate{controlPlaneID.certificate(t)},
				MinVersion:   tls.VersionTLS12,
				MaxVersion:   tls.VersionTLS12,
			}))},
		},
		{"plaintext", []grpc.DialOption{grpc.WithTransportCredentials(insecure.NewCredentials())}},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			if err := allocateCall(t, addr, fixture.opts); err == nil {
				t.Fatal("invalid peer accepted on unary RPC")
			}
			if len(seen) != 0 {
				t.Fatal("invalid peer reached unary application handler")
			}
			if err := heartbeatCall(t, addr, fixture.opts); err == nil {
				t.Fatal("invalid peer accepted on stream RPC")
			}
			if len(seen) != 0 {
				t.Fatal("invalid peer reached stream application handler")
			}
		})
	}

	// Re-verify positive control after negative rejections.
	if err := allocateCall(t, addr, validOptions); err != nil {
		t.Fatalf("positive control after rejection cases failed: %v", err)
	}
	assertVerifiedPeer(t, seen, "control-plane.internal")
}

func TestMTLSRejectsExpiredNodeServerCertificate(t *testing.T) {
	t.Parallel()

	ca := newTestAuthority(t)
	expiredNodeID := ca.issue(t, "expired-node.internal", x509.ExtKeyUsageServerAuth, true)
	controlPlaneID := ca.issue(t, "control-plane.internal", x509.ExtKeyUsageClientAuth, false)

	seen := make(chan tls.ConnectionState, 2)
	opts := append(serverTLS(t, expiredNodeID, ca.file), grpc.ChainUnaryInterceptor(unaryTLSObserver(seen)))
	server := grpc.NewServer(opts...)
	sandboxv1.RegisterSandboxNodeServiceServer(server, &testNodeServer{})
	if err := allocateCall(t, serveNodeFixture(t, server), clientTLS(t, controlPlaneID, ca.file, "expired-node.internal")); err == nil || len(seen) != 0 {
		t.Fatalf("expired server certificate accepted or reached handler: err=%v seen=%d", err, len(seen))
	}
}
