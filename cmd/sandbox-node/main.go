package main

import (
	"context"
	"flag"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	sandboxv1 "github.com/kaii9/agent-sandbox/api/gen/sandbox/v1"
	"github.com/kaii9/agent-sandbox/internal/config"
	"github.com/kaii9/agent-sandbox/internal/debugserver"
	"github.com/kaii9/agent-sandbox/internal/domain"
	"github.com/kaii9/agent-sandbox/internal/egress"
	"github.com/kaii9/agent-sandbox/internal/nodeagent"
	"github.com/kaii9/agent-sandbox/internal/objectstore"
	"github.com/kaii9/agent-sandbox/internal/rpcsecurity"
	"github.com/kaii9/agent-sandbox/internal/runtime"
	"github.com/kaii9/agent-sandbox/internal/runtime/docker"
	"github.com/kaii9/agent-sandbox/internal/runtime/warmpool"
	"github.com/kaii9/agent-sandbox/internal/telemetry"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

func main() {
	checkConfig := flag.Bool("check-config", false, "validate configuration and exit")
	flag.Parse()

	if err := config.ConfigureLogger(os.Getenv); err != nil {
		slog.Error("configure logger failed", "error", err)
		os.Exit(2)
	}
	cfg, err := config.LoadNode(os.Getenv)
	if err != nil {
		slog.Error("invalid sandbox-node config", "error", err)
		os.Exit(2)
	}
	if cfg.RuntimeName != "runsc" {
		slog.Warn("non-gVisor sandbox runtime selected; intended for local development/testing only",
			"runtime", cfg.RuntimeName, "status", "PENDING_LINUX_HOST")
	}
	pprofCfg, err := debugserver.Load(os.Getenv)
	if err != nil {
		slog.Error("invalid pprof config", "error", err)
		os.Exit(2)
	}
	grpcServerTLS, err := rpcsecurity.ServerOptions(os.Getenv)
	if err != nil {
		slog.Error("invalid RPC server TLS config", "error", err)
		os.Exit(2)
	}
	grpcClientTLS, err := rpcsecurity.ClientOptions(os.Getenv)
	if err != nil {
		slog.Error("invalid RPC client TLS config", "error", err)
		os.Exit(2)
	}

	slog.Info("sandbox-node config validated", "config", cfg.Redacted())
	if *checkConfig {
		return
	}

	shutdownTrace, err := telemetry.Init("agent-sandbox-node")
	if err != nil {
		slog.Error("init telemetry failed", "error", err)
		os.Exit(1)
	}
	defer shutdownTrace()

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	stopPprof, err := debugserver.Start(ctx, pprofCfg)
	if err != nil {
		slog.Error("start pprof failed", "error", err)
		os.Exit(1)
	}
	defer stopPprof()

	reg := prometheus.NewRegistry()
	metrics := telemetry.NewMetrics(reg)

	rt, probeChecks, err := buildRuntime(cfg)
	if err != nil {
		slog.Error("initialize sandbox runtime failed", "error", err)
		os.Exit(1)
	}

	// Sweep any leftover orphan containers owned by this node_id from a prior crash.
	sweepCtx, sweepCancel := context.WithTimeout(ctx, 30*time.Second)
	swept, sweepErr := warmpool.SweepOrphans(sweepCtx, rt, cfg.NodeID)
	sweepCancel()
	if sweepErr != nil {
		slog.Error("startup orphan sweep encountered errors", "node_id", cfg.NodeID, "swept", swept, "error", sweepErr)
	} else {
		slog.Info("startup orphan sweep completed", "node_id", cfg.NodeID, "swept", swept)
	}

	wpTemplates := make([]warmpool.TemplateConfig, 0, len(cfg.WarmPoolTemplates))
	for _, spec := range cfg.WarmPoolTemplates {
		wpTemplates = append(wpTemplates, warmpool.TemplateConfig{
			Template: domain.Template(spec.Template),
			MinWarm:  spec.MinWarm,
			MaxWarm:  spec.MaxWarm,
			SlotTTL:  cfg.WarmPoolSlotTTL,
		})
	}
	poolMgr, err := warmpool.New(rt, warmpool.Config{
		NodeID:                  cfg.NodeID,
		Templates:               wpTemplates,
		MaxConcurrentColdStarts: cfg.MaxConcurrentColdStarts,
		MaxColdStartWaiters:     cfg.MaxColdStartWaiters,
		Metrics:                 metrics,
	})
	if err != nil {
		slog.Error("initialize warmpool failed", "error", err)
		os.Exit(1)
	}
	poolMgr.Start(ctx)

	admission := nodeagent.NewAdmission(cfg.MaxExecConcurrency, cfg.MaxExecConcurrency*2, 5*time.Second)

	var objStore objectstore.Store
	if cfg.MinIOEndpoint != "" {
		ms, msErr := objectstore.NewMinIO(objectstore.MinIOConfig{
			Endpoint:  cfg.MinIOEndpoint,
			AccessKey: cfg.MinIOAccessKey,
			SecretKey: cfg.MinIOSecretKey,
			Bucket:    cfg.MinIOBucket,
			UseSSL:    cfg.MinIOUseSSL,
		})
		if msErr != nil {
			slog.Error("init minio objectstore failed", "error", msErr)
			os.Exit(1)
		}
		if err := ms.EnsureBucket(ctx); err != nil {
			slog.Error("ensure minio bucket failed", "bucket", cfg.MinIOBucket, "error", err)
			os.Exit(1)
		}
		probeChecks = append(probeChecks, telemetry.ProbeCheck{Name: "minio", Check: ms.Ping})
		objStore = ms
	}

	egressProxy := egress.NewProxy(egress.Config{Metrics: metrics})
	egressListen := os.Getenv("SANDBOX_EGRESS_LISTEN_ADDR")
	egressAdvAddr := os.Getenv("SANDBOX_EGRESS_ADVERTISE_ADDR")
	if egressListen != "" {
		boundAddr, stopEgress, eErr := egressProxy.Start(ctx, egressListen)
		if eErr != nil {
			slog.Error("start egress proxy failed", "addr", egressListen, "error", eErr)
			os.Exit(1)
		}
		defer stopEgress()
		if egressAdvAddr == "" {
			egressAdvAddr = boundAddr
		}
	}

	grpcLn, err := net.Listen("tcp", cfg.GRPCAddr)
	if err != nil {
		slog.Error("listen sandbox-node gRPC failed", "addr", cfg.GRPCAddr, "error", err)
		os.Exit(1)
	}
	nodeSrv, err := nodeagent.NewServer(nodeagent.ServerConfig{
		NodeID:            cfg.NodeID,
		GRPCAddr:          grpcLn.Addr().String(),
		ServiceToken:      cfg.ServiceToken,
		MaxSessions:       cfg.MaxSessions,
		ObjectStore:       objStore,
		EgressProxy:       egressProxy,
		EgressProxyAddr:   egressAdvAddr,
		EgressNetworkMode: os.Getenv("SANDBOX_EGRESS_NETWORK"),
		Metrics:           metrics,
	}, rt, poolMgr, admission)
	if err != nil {
		slog.Error("init nodeagent server failed", "error", err)
		os.Exit(1)
	}
	grpcSrv := nodeSrv.NewGRPCServer(grpcServerTLS...)
	go func() {
		slog.Info("sandbox-node gRPC server listening", "node_id", cfg.NodeID, "addr", grpcLn.Addr().String())
		if serveErr := grpcSrv.Serve(grpcLn); serveErr != nil {
			slog.Error("sandbox-node gRPC serve exited", "error", serveErr)
			cancel()
		}
	}()

	if cfg.ControlPlaneAddr != "" {
		dialOpts := grpcClientTLS
		if len(dialOpts) == 0 {
			dialOpts = []grpc.DialOption{grpc.WithTransportCredentials(insecure.NewCredentials())}
		}
		cpConn, dialErr := grpc.NewClient(cfg.ControlPlaneAddr, dialOpts...)
		if dialErr != nil {
			slog.Error("dial control-plane heartbeat failed", "addr", cfg.ControlPlaneAddr, "error", dialErr)
			os.Exit(1)
		}
		defer cpConn.Close()
		go nodeSrv.RunHeartbeatLoop(ctx, sandboxv1.NewSandboxNodeServiceClient(cpConn), cfg.HeartbeatInterval)
	}

	if cfg.MetricsAddr != "" {
		mux := telemetry.NewProbeMux(promhttp.HandlerFor(reg, promhttp.HandlerOpts{}), probeChecks...)
		if _, err := telemetry.Bind(ctx, cfg.MetricsAddr, mux, cancel); err != nil {
			slog.Error("bind metrics server failed", "error", err)
			os.Exit(1)
		}
	}

	slog.Info("agent-sandbox node ready",
		"node_id", cfg.NodeID, "runtime", cfg.RuntimeName, "warm_templates", len(wpTemplates))
	<-ctx.Done()

	slog.Info("agent-sandbox node draining", "node_id", cfg.NodeID, "grace", cfg.ShutdownGrace)
	nodeSrv.BeginDrain()
	drainCtx, drainCancel := context.WithTimeout(context.Background(), cfg.ShutdownGrace)
	defer drainCancel()
	if err := admission.Drain(drainCtx); err != nil {
		slog.Warn("node admission drain timed out", "error", err)
	}
	grpcDone := make(chan struct{})
	go func() { grpcSrv.GracefulStop(); close(grpcDone) }()
	select {
	case <-grpcDone:
	case <-drainCtx.Done():
		grpcSrv.Stop()
		<-grpcDone
	}
	if err := poolMgr.Close(drainCtx); err != nil {
		slog.Warn("warmpool close returned error", "error", err)
	}
	if swept, err := warmpool.SweepOrphans(drainCtx, rt, cfg.NodeID); err != nil {
		slog.Warn("shutdown orphan sweep returned error", "node_id", cfg.NodeID, "swept", swept, "error", err)
	} else if swept > 0 {
		slog.Info("shutdown orphan sweep cleaned in-flight containers", "node_id", cfg.NodeID, "swept", swept)
	}
	slog.Info("agent-sandbox node shutdown complete", "node_id", cfg.NodeID)
}

func buildRuntime(cfg config.NodeConfig) (runtime.SandboxRuntime, []telemetry.ProbeCheck, error) {
	if cfg.RuntimeName == "fake" {
		return runtime.NewFakeRuntime(runtime.FakeOptions{}), nil, nil
	}
	dockerRT, err := docker.New(docker.Config{
		Host:           cfg.DockerHost,
		RuntimeName:    cfg.RuntimeName,
		SeccompProfile: cfg.SeccompProfile,
	})
	if err != nil {
		return nil, nil, err
	}
	checks := []telemetry.ProbeCheck{
		{Name: "docker", Check: dockerRT.Ping},
	}
	return dockerRT, checks, nil
}
