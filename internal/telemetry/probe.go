package telemetry

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	probeTimeout    = 2 * time.Second
	shutdownTimeout = 5 * time.Second
)

// ProbeCheck represents a named dependency readiness check executed by /readyz.
type ProbeCheck struct {
	Name  string
	Check func(context.Context) error
}

// NewProbeMux returns an HTTP handler exposing /metrics, /healthz, and /readyz.
func NewProbeMux(metricsHandler http.Handler, checks ...ProbeCheck) http.Handler {
	mux := http.NewServeMux()
	if metricsHandler != nil {
		mux.Handle("GET /metrics", metricsHandler)
	}
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeProbeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), probeTimeout)
		defer cancel()
		for _, item := range checks {
			if strings.TrimSpace(item.Name) == "" || item.Check == nil {
				continue
			}
			if err := item.Check(ctx); err != nil {
				writeProbeJSON(w, http.StatusServiceUnavailable, map[string]string{
					"status":    "not_ready",
					"component": item.Name,
				})
				return
			}
		}
		writeProbeJSON(w, http.StatusOK, map[string]string{"status": "ready"})
	})
	return mux
}

func writeProbeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func newProbeServer(handler http.Handler) *http.Server {
	return &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
}

func shutdownProbeServer(server *http.Server) {
	ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	if err := server.Shutdown(ctx); err != nil {
		_ = server.Close()
	}
}

// Bind listens synchronously on addr and serves probes/metrics in the background.
// Its lifecycle is intentionally decoupled from the main service context so
// callers can flip /readyz to 503 during ShutdownDrainDelay and invoke the
// returned stop function as the final step of graceful shutdown.
// If Serve exits unexpectedly, onServeError is invoked to trigger shutdown.
func Bind(addr string, handler http.Handler, onServeError func()) (string, func(), error) {
	if handler == nil {
		return "", nil, fmt.Errorf("probe handler is nil")
	}
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return "", nil, fmt.Errorf("probe listen %s: %w", addr, err)
	}
	server := newProbeServer(handler)
	var stopOnce sync.Once
	stop := func() {
		stopOnce.Do(func() {
			shutdownProbeServer(server)
		})
	}
	go func() {
		slog.Info("metrics/probe server listening", "addr", listener.Addr().String())
		if err := server.Serve(listener); err != nil && err != http.ErrServerClosed {
			slog.Error("metrics/probe serve failed", "error", err)
			if onServeError != nil {
				onServeError()
			}
		}
	}()
	return listener.Addr().String(), stop, nil
}
