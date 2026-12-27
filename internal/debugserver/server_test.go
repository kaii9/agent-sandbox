package debugserver_test

import (
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"

	"github.com/kaii9/agent-sandbox/internal/debugserver"
)

func TestLoadDisabledByDefault(t *testing.T) {
	t.Parallel()
	cfg, err := debugserver.Load(func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Addr != "" {
		t.Fatalf("Addr = %q, want empty", cfg.Addr)
	}
}

func TestLoadRejectsNonLoopbackUnlessExplicitlyAllowed(t *testing.T) {
	t.Parallel()
	for _, addr := range []string{":6060", "0.0.0.0:6060", "192.168.1.10:6060"} {
		values := map[string]string{"PPROF_ADDR": addr}
		if _, err := debugserver.Load(func(k string) string { return values[k] }); err == nil {
			t.Fatalf("expected non-loopback PPROF_ADDR %q to be rejected", addr)
		}
		values["PPROF_ALLOW_NON_LOOPBACK"] = "true"
		if _, err := debugserver.Load(func(k string) string { return values[k] }); err != nil {
			t.Fatalf("expected explicit allow for %q, got %v", addr, err)
		}
	}
}

func TestStartServesPprofEndpointsAndShutsDown(t *testing.T) {
	t.Parallel()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	stop, err := debugserver.Start(ctx, debugserver.Config{Addr: addr})
	if err != nil {
		t.Fatalf("start pprof: %v", err)
	}
	defer stop()

	resp, err := http.Get("http://" + addr + "/debug/pprof/goroutine?debug=1")
	if err != nil {
		t.Fatalf("get goroutine pprof: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "goroutine profile") {
		t.Fatalf("unexpected pprof response: status=%d body=%q", resp.StatusCode, string(body[:min(len(body), 120)]))
	}

	stop()
	if resp, err := http.Get("http://" + addr + "/debug/pprof/"); err == nil {
		resp.Body.Close()
		t.Fatal("expected pprof server to stop listening after shutdown")
	}
}
