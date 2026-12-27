package debugserver

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/pprof"
	"strconv"
	"strings"
	"time"
)

// Config controls the optional, isolated pprof HTTP listener.
// Addr must be explicitly configured; when empty, the server stays disabled.
type Config struct {
	Addr             string
	AllowNonLoopback bool
}

// Load parses PPROF_ADDR and PPROF_ALLOW_NON_LOOPBACK from getenv.
func Load(getenv func(string) string) (Config, error) {
	cfg := Config{
		Addr: strings.TrimSpace(getenv("PPROF_ADDR")),
	}
	if raw := strings.TrimSpace(getenv("PPROF_ALLOW_NON_LOOPBACK")); raw != "" {
		parsed, err := strconv.ParseBool(raw)
		if err != nil {
			return Config{}, fmt.Errorf("PPROF_ALLOW_NON_LOOPBACK must be a boolean")
		}
		cfg.AllowNonLoopback = parsed
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// Validate enforces loopback-only binding unless explicitly overridden.
func (c Config) Validate() error {
	if c.Addr == "" {
		return nil
	}
	host, port, err := net.SplitHostPort(c.Addr)
	if err != nil || port == "" {
		return fmt.Errorf("PPROF_ADDR %q must be host:port", c.Addr)
	}
	if c.AllowNonLoopback {
		return nil
	}
	if !isLoopbackHost(host) {
		return fmt.Errorf("PPROF_ADDR %q must bind a loopback address (127.0.0.1, localhost, or ::1) unless PPROF_ALLOW_NON_LOOPBACK=true", c.Addr)
	}
	return nil
}

func isLoopbackHost(host string) bool {
	if host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// NewMux builds an isolated ServeMux exposing standard net/http/pprof handlers
// without mutating http.DefaultServeMux.
func NewMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/debug/pprof/", pprof.Index)
	mux.HandleFunc("/debug/pprof/cmdline", pprof.Cmdline)
	mux.HandleFunc("/debug/pprof/profile", pprof.Profile)
	mux.HandleFunc("/debug/pprof/symbol", pprof.Symbol)
	mux.HandleFunc("/debug/pprof/trace", pprof.Trace)
	return mux
}

// Start binds and serves the isolated pprof HTTP listener until ctx is canceled.
// When cfg.Addr is empty, Start is a no-op and returns a no-op stop function.
func Start(ctx context.Context, cfg Config) (func(), error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if cfg.Addr == "" {
		return func() {}, nil
	}
	listener, err := net.Listen("tcp", cfg.Addr)
	if err != nil {
		return nil, fmt.Errorf("pprof listen %s: %w", cfg.Addr, err)
	}
	server := &http.Server{
		Handler:           NewMux(),
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	done := make(chan struct{})
	stopCtx, cancelStop := context.WithCancel(ctx)
	go func() {
		<-stopCtx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			_ = server.Close()
		}
	}()
	go func() {
		defer close(done)
		slog.Info("pprof server listening", "addr", listener.Addr().String())
		if err := server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Warn("pprof server stopped", "error", err)
		}
	}()
	return func() {
		cancelStop()
		<-done
	}, nil
}
