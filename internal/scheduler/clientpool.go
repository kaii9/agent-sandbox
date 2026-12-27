package scheduler

import (
	"context"
	"fmt"
	"sync"

	sandboxv1 "github.com/kaii9/agent-sandbox/api/gen/sandbox/v1"
	"github.com/kaii9/agent-sandbox/internal/nodeagent"
	"github.com/kaii9/agent-sandbox/internal/telemetry"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
)

// NodeClientPool caches multiplexed gRPC client connections to Sandbox Nodes.
type NodeClientPool struct {
	serviceToken string
	dialOpts     []grpc.DialOption

	mu    sync.RWMutex
	conns map[string]*grpc.ClientConn
}

// NewNodeClientPool initializes a gRPC connection pool for Control Plane -> Node RPCs.
// When tlsDialOpts is empty, insecure credentials are used (local dev only).
func NewNodeClientPool(serviceToken string, tlsDialOpts ...grpc.DialOption) *NodeClientPool {
	opts := make([]grpc.DialOption, 0, len(tlsDialOpts)+3)
	if len(tlsDialOpts) > 0 {
		opts = append(opts, tlsDialOpts...)
	} else {
		opts = append(opts, grpc.WithTransportCredentials(insecure.NewCredentials()))
	}
	opts = append(opts,
		grpc.WithChainUnaryInterceptor(telemetry.ClientUnary),
		grpc.WithChainStreamInterceptor(telemetry.ClientStream),
	)
	return &NodeClientPool{
		serviceToken: serviceToken,
		dialOpts:     opts,
		conns:        make(map[string]*grpc.ClientConn),
	}
}

// Client returns a SandboxNodeServiceClient for grpcAddr, reusing cached connections.
func (p *NodeClientPool) Client(grpcAddr string) (sandboxv1.SandboxNodeServiceClient, error) {
	if grpcAddr == "" {
		return nil, fmt.Errorf("empty node grpc address")
	}
	p.mu.RLock()
	conn, ok := p.conns[grpcAddr]
	p.mu.RUnlock()
	if ok {
		return sandboxv1.NewSandboxNodeServiceClient(conn), nil
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	if conn, ok = p.conns[grpcAddr]; ok {
		return sandboxv1.NewSandboxNodeServiceClient(conn), nil
	}
	newConn, err := grpc.NewClient(grpcAddr, p.dialOpts...)
	if err != nil {
		return nil, fmt.Errorf("dial sandbox node %s: %w", grpcAddr, err)
	}
	p.conns[grpcAddr] = newConn
	return sandboxv1.NewSandboxNodeServiceClient(newConn), nil
}

// OutgoingContext attaches the configured node service token metadata onto ctx.
func (p *NodeClientPool) OutgoingContext(ctx context.Context) context.Context {
	if p.serviceToken == "" {
		return ctx
	}
	return metadata.AppendToOutgoingContext(ctx, nodeagent.ServiceTokenHeader, p.serviceToken)
}

// Close closes all cached node gRPC connections.
func (p *NodeClientPool) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	var firstErr error
	for addr, conn := range p.conns {
		if err := conn.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		delete(p.conns, addr)
	}
	return firstErr
}
