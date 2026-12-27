package config_test

import (
	"strings"
	"testing"
	"time"

	"github.com/kaii9/agent-sandbox/internal/config"
)

func envLookup(values map[string]string) func(string) string {
	return func(k string) string { return values[k] }
}

func TestLoadControlPlaneDefaultsAndRedaction(t *testing.T) {
	t.Parallel()
	cfg, err := config.LoadControlPlane(envLookup(map[string]string{
		"DATABASE_URL":       "postgres://sandbox:super-secret@127.0.0.1:5432/agent_sandbox?sslmode=disable",
		"NODE_SERVICE_TOKEN": "node-secret-token",
		"LOG_FORMAT":         "json",
	}))
	if err != nil {
		t.Fatalf("LoadControlPlane: %v", err)
	}
	if cfg.HTTPAddr != ":8080" || cfg.GRPCAddr != ":8090" || cfg.MetricsAddr != ":9090" {
		t.Fatalf("unexpected default addrs: %+v", cfg)
	}
	redacted := cfg.Redacted()
	if strings.Contains(redacted.DatabaseURL, "super-secret") {
		t.Fatalf("database password leaked in Redacted(): %s", redacted.DatabaseURL)
	}
	if redacted.NodeServiceToken != "[REDACTED]" {
		t.Fatalf("token not redacted: %q", redacted.NodeServiceToken)
	}
	// Original struct remains intact.
	if !strings.Contains(cfg.DatabaseURL, "super-secret") {
		t.Fatal("Redacted() mutated original config")
	}
}

func TestLoadControlPlaneValidationErrors(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		env  map[string]string
	}{
		{"bad-http-addr", map[string]string{"CONTROL_PLANE_HTTP_ADDR": "not-an-addr"}},
		{"bad-lease-duration", map[string]string{"SESSION_LEASE_DURATION": "-5s"}},
		{"min-exceeds-max-conns", map[string]string{"DB_MAX_CONNS": "4", "DB_MIN_CONNS": "8"}},
		{"bad-log-format", map[string]string{"LOG_FORMAT": "xml"}},
		{"negative-drain-delay", map[string]string{"SHUTDOWN_DRAIN_DELAY": "-1s"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := config.LoadControlPlane(envLookup(tc.env)); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}

func TestLoadNodeValidationAndRedaction(t *testing.T) {
	t.Parallel()
	cfg, err := config.LoadNode(envLookup(map[string]string{
		"SANDBOX_NODE_ID":         "node-01",
		"SANDBOX_RUNTIME":         "fake",
		"NODE_SERVICE_TOKEN":      "secret-svc",
		"MINIO_ENDPOINT":          "127.0.0.1:19001",
		"MINIO_ACCESS_KEY":        "ak-secret",
		"MINIO_SECRET_KEY":        "sk-secret",
		"NODE_HEARTBEAT_INTERVAL": "2s",
		"SANDBOX_WARMPOOL_SPEC":   "python3=2:4,bash-alpine=1",
	}))
	if err != nil {
		t.Fatalf("LoadNode: %v", err)
	}
	if cfg.NodeID != "node-01" || cfg.RuntimeName != "fake" || cfg.HeartbeatInterval != 2*time.Second {
		t.Fatalf("unexpected node cfg: %+v", cfg)
	}
	if len(cfg.WarmPoolTemplates) != 2 || cfg.WarmPoolTemplates[0].MinWarm != 2 || cfg.WarmPoolTemplates[0].MaxWarm != 4 || cfg.WarmPoolTemplates[1].MaxWarm != 1 {
		t.Fatalf("unexpected warmpool specs: %+v", cfg.WarmPoolTemplates)
	}
	redacted := cfg.Redacted()
	if redacted.ServiceToken != "[REDACTED]" || redacted.MinIOAccessKey != "[REDACTED]" || redacted.MinIOSecretKey != "[REDACTED]" {
		t.Fatalf("secrets not redacted: %+v", redacted)
	}

	if _, err := config.LoadNode(envLookup(map[string]string{"SANDBOX_RUNTIME": "firecracker"})); err == nil {
		t.Fatal("unsupported runtime should fail")
	}
	if _, err := config.LoadNode(envLookup(map[string]string{"MINIO_ENDPOINT": "127.0.0.1:9000"})); err == nil {
		t.Fatal("partial MinIO configuration should fail")
	}
}

func TestLoadNodeAdvertiseAddrAndEgressValidation(t *testing.T) {
	t.Parallel()

	// Wildcard listen + CONTROL_PLANE_GRPC_ADDR without explicit advertise addr MUST fail.
	for _, listen := range []string{":8091", "0.0.0.0:8091", "[::]:8091"} {
		if _, err := config.LoadNode(envLookup(map[string]string{
			"SANDBOX_RUNTIME":         "fake",
			"SANDBOX_NODE_GRPC_ADDR":  listen,
			"CONTROL_PLANE_GRPC_ADDR": "10.0.0.2:8090",
		})); err == nil {
			t.Fatalf("expected error for wildcard GRPCAddr %q without SANDBOX_NODE_ADVERTISE_ADDR", listen)
		}
	}

	// Wildcard listen WITH valid non-wildcard advertise addr succeeds.
	cfg, err := config.LoadNode(envLookup(map[string]string{
		"SANDBOX_RUNTIME":             "fake",
		"SANDBOX_NODE_GRPC_ADDR":      ":8091",
		"SANDBOX_NODE_ADVERTISE_ADDR": "10.140.0.3:8091",
		"CONTROL_PLANE_GRPC_ADDR":     "10.140.0.2:8090",
	}))
	if err != nil || cfg.AdvertiseGRPCAddr != "10.140.0.3:8091" {
		t.Fatalf("explicit advertise addr failed: cfg=%+v err=%v", cfg, err)
	}

	// Concrete loopback listen auto-defaults AdvertiseGRPCAddr to GRPCAddr.
	cfgLocal, err := config.LoadNode(envLookup(map[string]string{
		"SANDBOX_RUNTIME":         "fake",
		"SANDBOX_NODE_GRPC_ADDR":  "127.0.0.1:18091",
		"CONTROL_PLANE_GRPC_ADDR": "127.0.0.1:18090",
	}))
	if err != nil || cfgLocal.AdvertiseGRPCAddr != "127.0.0.1:18091" {
		t.Fatalf("loopback auto-advertise failed: cfg=%+v err=%v", cfgLocal, err)
	}

	// Wildcard advertise addr is rejected.
	if _, err := config.LoadNode(envLookup(map[string]string{
		"SANDBOX_RUNTIME":             "fake",
		"SANDBOX_NODE_ADVERTISE_ADDR": "0.0.0.0:8091",
	})); err == nil {
		t.Fatal("wildcard SANDBOX_NODE_ADVERTISE_ADDR must fail")
	}

	// Egress fail-closed validation.
	egressErrCases := []struct {
		name string
		env  map[string]string
	}{
		{"bridge-without-override", map[string]string{"SANDBOX_RUNTIME": "fake", "SANDBOX_EGRESS_NETWORK": "bridge"}},
		{"default-without-override", map[string]string{"SANDBOX_RUNTIME": "fake", "SANDBOX_EGRESS_NETWORK": "default"}},
		{"host-always-forbidden", map[string]string{"SANDBOX_RUNTIME": "fake", "SANDBOX_EGRESS_NETWORK": "host", "SANDBOX_EGRESS_ALLOW_INSECURE_BRIDGE": "true"}},
		{"listen-without-network", map[string]string{"SANDBOX_RUNTIME": "fake", "SANDBOX_EGRESS_LISTEN_ADDR": "172.25.0.1:18081"}},
		{"wildcard-listen-without-advertise", map[string]string{"SANDBOX_RUNTIME": "fake", "SANDBOX_EGRESS_LISTEN_ADDR": ":18081", "SANDBOX_EGRESS_NETWORK": "agent-sandbox-egress"}},
	}
	for _, tc := range egressErrCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := config.LoadNode(envLookup(tc.env)); err == nil {
				t.Fatalf("expected egress validation error for %s", tc.name)
			}
		})
	}

	// Valid isolated internal network + explicit gateway bind succeeds.
	egCfg, err := config.LoadNode(envLookup(map[string]string{
		"SANDBOX_RUNTIME":               "fake",
		"SANDBOX_EGRESS_NETWORK":        "agent-sandbox-egress",
		"SANDBOX_EGRESS_LISTEN_ADDR":    "172.25.0.1:18081",
		"SANDBOX_EGRESS_ADVERTISE_ADDR": "172.25.0.1:18081",
	}))
	if err != nil || egCfg.EgressNetworkMode != "agent-sandbox-egress" || egCfg.EgressAllowInsecureBridge {
		t.Fatalf("valid egress config failed: %+v, err=%v", egCfg, err)
	}
}
