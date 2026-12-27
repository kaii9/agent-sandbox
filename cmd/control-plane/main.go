package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync/atomic"
	"syscall"
	"time"

	sandboxv1 "github.com/kaii9/agent-sandbox/api/gen/sandbox/v1"
	"github.com/kaii9/agent-sandbox/internal/config"
	"github.com/kaii9/agent-sandbox/internal/controlapi"
	"github.com/kaii9/agent-sandbox/internal/debugserver"
	"github.com/kaii9/agent-sandbox/internal/ratelimit"
	"github.com/kaii9/agent-sandbox/internal/rpcsecurity"
	"github.com/kaii9/agent-sandbox/internal/scheduler"
	"github.com/kaii9/agent-sandbox/internal/store"
	"github.com/kaii9/agent-sandbox/internal/telemetry"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/redis/go-redis/v9"
	"google.golang.org/grpc"
)

func main() {
	checkConfig := flag.Bool("check-config", false, "validate configuration and exit")
	flag.Parse()

	if err := config.ConfigureLogger(os.Getenv); err != nil {
		slog.Error("configure logger failed", "error", err)
		os.Exit(2)
	}
	cfg, err := config.LoadControlPlane(os.Getenv)
	if err != nil {
		slog.Error("invalid control-plane config", "error", err)
		os.Exit(2)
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

	slog.Info("control-plane config validated", "config", cfg.Redacted())
	if *checkConfig {
		return
	}

	shutdownTrace, err := telemetry.Init("agent-sandbox-control-plane")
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
	var probeChecks []telemetry.ProbeCheck

	// Initialize Store (PostgreSQL when DATABASE_URL set, MemoryStore otherwise).
	var st store.Store
	if cfg.DatabaseURL != "" {
		pgStore, pgErr := store.NewPostgresStore(ctx, cfg.DatabaseURL, store.WithPoolLimits(
			cfg.DBPool.MaxConns, cfg.DBPool.MinConns, cfg.DBPool.MaxConnLifetime, cfg.DBPool.MaxConnIdleTime,
		))
		if pgErr != nil {
			slog.Error("connect postgres failed", "error", pgErr)
			os.Exit(1)
		}
		defer pgStore.Close()
		if _, mErr := pgStore.ApplyMigrations(ctx); mErr != nil {
			slog.Error("apply migrations failed", "error", mErr)
			os.Exit(1)
		}
		reg.MustRegister(telemetry.NewDBPoolCollector(pgStore.PoolStat))
		probeChecks = append(probeChecks, telemetry.ProbeCheck{Name: "postgres", Check: pgStore.Ping})
		st = pgStore
	} else {
		slog.Warn("DATABASE_URL unset; using in-memory store (development/test only)")
		st = store.NewMemoryStore()
	}

	// Initialize RateLimiter & Active Session Quota (Redis when REDIS_ADDR set, memory otherwise).
	var rateLimiter ratelimit.RateLimiter
	var sessionQuota ratelimit.SessionQuota
	if cfg.RedisAddr != "" {
		redisClient := redis.NewClient(&redis.Options{Addr: cfg.RedisAddr})
		defer redisClient.Close()
		rl, rlErr := ratelimit.NewRedisTokenBucket(redisClient, cfg.RateLimitRPM, cfg.RateLimitBurst)
		if rlErr != nil {
			slog.Error("init redis rate limiter failed", "error", rlErr)
			os.Exit(1)
		}
		sq, sqErr := ratelimit.NewRedisSessionQuota(redisClient, cfg.MaxActiveSessionsPerTenant)
		if sqErr != nil {
			slog.Error("init redis session quota failed", "error", sqErr)
			os.Exit(1)
		}
		probeChecks = append(probeChecks, telemetry.ProbeCheck{
			Name:  "redis",
			Check: func(c context.Context) error { return redisClient.Ping(c).Err() },
		})
		rateLimiter = rl
		sessionQuota = sq
	} else {
		memLim := ratelimit.NewMemoryLimiter(cfg.RateLimitRPM, cfg.RateLimitBurst, cfg.MaxActiveSessionsPerTenant)
		rateLimiter = memLim
		sessionQuota = memLim
	}

	sched := scheduler.New(st, scheduler.Config{
		HeartbeatTimeout: cfg.HeartbeatTimeout,
		ServiceToken:     cfg.NodeServiceToken,
	})
	initSyncCtx, initSyncCancel := context.WithTimeout(ctx, 5*time.Second)
	if syncErr := sched.SyncFromStore(initSyncCtx); syncErr != nil {
		slog.Warn("initial scheduler node sync from store failed", "error", syncErr)
	}
	initSyncCancel()
	go sched.RunNodeSyncLoop(ctx, 2*time.Second)
	clientPool := scheduler.NewNodeClientPool(cfg.NodeServiceToken, grpcClientTLS...)
	defer clientPool.Close()

	// Start Control Plane gRPC Heartbeat server.
	grpcLn, err := net.Listen("tcp", cfg.GRPCAddr)
	if err != nil {
		slog.Error("listen control-plane gRPC failed", "addr", cfg.GRPCAddr, "error", err)
		os.Exit(1)
	}
	grpcOpts := append(grpcServerTLS, grpc.ChainStreamInterceptor(telemetry.ServerStream))
	grpcSrv := grpc.NewServer(grpcOpts...)
	sandboxv1.RegisterSandboxNodeServiceServer(grpcSrv, scheduler.NewHeartbeatService(sched))
	go func() {
		slog.Info("control-plane gRPC heartbeat server listening", "addr", grpcLn.Addr().String())
		if serveErr := grpcSrv.Serve(grpcLn); serveErr != nil {
			slog.Error("control-plane gRPC serve exited", "error", serveErr)
			cancel()
		}
	}()

	// Start background Lease Scavenger.
	scav := scheduler.NewScavenger(st, sched, clientPool, sessionQuota, metrics)
	go scav.Run(ctx, cfg.ScavengerInterval)

	// Start Metrics & Probe server with a leading draining check so /readyz
	// flips to 503 BEFORE ShutdownDrainDelay while the probe server stays up.
	var draining atomic.Bool
	stopProbe := func() {}
	if cfg.MetricsAddr != "" {
		checks := append([]telemetry.ProbeCheck{{
			Name: "draining",
			Check: func(context.Context) error {
				if draining.Load() {
					return errors.New("control-plane shutting down")
				}
				return nil
			},
		}}, probeChecks...)
		mux := telemetry.NewProbeMux(promhttp.HandlerFor(reg, promhttp.HandlerOpts{}), checks...)
		var bindErr error
		_, stopProbe, bindErr = telemetry.Bind(cfg.MetricsAddr, mux, cancel)
		if bindErr != nil {
			slog.Error("bind metrics server failed", "error", bindErr)
			os.Exit(1)
		}
	}

	// Start external HTTP + SSE API server.
	apiServer, err := controlapi.NewServer(
		st, sched, clientPool,
		controlapi.NewStaticKeyAuthenticator(cfg.TenantAPIKeys),
		rateLimiter, sessionQuota,
		controlapi.Config{
			DefaultLeaseDuration: cfg.DefaultLeaseDuration,
			Metrics:              metrics,
		},
	)
	if err != nil {
		slog.Error("init controlapi failed", "error", err)
		os.Exit(1)
	}
	httpLn, err := net.Listen("tcp", cfg.HTTPAddr)
	if err != nil {
		slog.Error("listen HTTP failed", "addr", cfg.HTTPAddr, "error", err)
		os.Exit(1)
	}
	httpSrv := &http.Server{
		Handler:           apiServer.Router(),
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       120 * time.Second,
		// WriteTimeout is intentionally 0 so long-lived SSE Exec streams are bounded
		// by per-request timeout_sec and client disconnect context cancellation.
	}
	go func() {
		slog.Info("control-plane HTTP/SSE server listening", "addr", httpLn.Addr().String())
		if serveErr := httpSrv.Serve(httpLn); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			slog.Error("control-plane HTTP serve failed", "error", serveErr)
			cancel()
		}
	}()

	<-ctx.Done()
	slog.Info("control-plane draining", "drain_delay", cfg.ShutdownDrainDelay, "grace", cfg.ShutdownGrace)
	// Step 1: Flip /readyz -> 503 so load balancers stop routing new traffic.
	draining.Store(true)
	// Step 2: Wait for LB / kube-proxy endpoint removal before closing listeners.
	if cfg.ShutdownDrainDelay > 0 {
		time.Sleep(cfg.ShutdownDrainDelay)
	}
	// Step 3: Gracefully close HTTP/SSE and gRPC servers.
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), cfg.ShutdownGrace)
	defer shutdownCancel()
	_ = httpSrv.Shutdown(shutdownCtx)
	grpcDone := make(chan struct{})
	go func() { grpcSrv.GracefulStop(); close(grpcDone) }()
	select {
	case <-grpcDone:
	case <-shutdownCtx.Done():
		grpcSrv.Stop()
		<-grpcDone
	}
	// Step 4: Shut down metrics/probe server last.
	stopProbe()
	slog.Info("control-plane shutdown complete")
}
