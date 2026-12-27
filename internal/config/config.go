package config

import (
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

const redactedMask = "[REDACTED]"

// DBPoolConfig bounds PostgreSQL pgxpool capacity across Control Plane replicas.
type DBPoolConfig struct {
	MaxConns        int32
	MinConns        int32
	MaxConnLifetime time.Duration
	MaxConnIdleTime time.Duration
}

// DefaultDBPoolConfig returns conservative per-process pool limits.
func DefaultDBPoolConfig() DBPoolConfig {
	return DBPoolConfig{
		MaxConns:        20,
		MinConns:        2,
		MaxConnLifetime: 30 * time.Minute,
		MaxConnIdleTime: 5 * time.Minute,
	}
}

// LoadDBPool parses optional DB_* connection pool settings.
func LoadDBPool(getenv func(string) string) (DBPoolConfig, error) {
	cfg := DefaultDBPoolConfig()
	if raw := strings.TrimSpace(getenv("DB_MAX_CONNS")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 1 || v > 1000 {
			return DBPoolConfig{}, fmt.Errorf("DB_MAX_CONNS must be an integer between 1 and 1000")
		}
		cfg.MaxConns = int32(v)
	}
	if raw := strings.TrimSpace(getenv("DB_MIN_CONNS")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 0 || v > 1000 {
			return DBPoolConfig{}, fmt.Errorf("DB_MIN_CONNS must be an integer between 0 and 1000")
		}
		cfg.MinConns = int32(v)
	}
	if cfg.MinConns > cfg.MaxConns {
		return DBPoolConfig{}, fmt.Errorf("DB_MIN_CONNS (%d) must not exceed DB_MAX_CONNS (%d)", cfg.MinConns, cfg.MaxConns)
	}
	var err error
	if cfg.MaxConnLifetime, err = parsePositiveDuration(strings.TrimSpace(getenv("DB_MAX_CONN_LIFETIME")), cfg.MaxConnLifetime); err != nil {
		return DBPoolConfig{}, fmt.Errorf("DB_MAX_CONN_LIFETIME: %w", err)
	}
	if cfg.MaxConnIdleTime, err = parsePositiveDuration(strings.TrimSpace(getenv("DB_MAX_CONN_IDLE_TIME")), cfg.MaxConnIdleTime); err != nil {
		return DBPoolConfig{}, fmt.Errorf("DB_MAX_CONN_IDLE_TIME: %w", err)
	}
	return cfg, nil
}

// ControlPlaneConfig holds validated runtime configuration for cmd/control-plane.
type ControlPlaneConfig struct {
	HTTPAddr                   string
	GRPCAddr                   string
	MetricsAddr                string
	DatabaseURL                string
	RedisAddr                  string
	NodeServiceToken           string
	TenantAPIKeys              map[string]string
	RateLimitRPM               int
	RateLimitBurst             int
	MaxActiveSessionsPerTenant int
	DefaultLeaseDuration       time.Duration
	HeartbeatTimeout           time.Duration
	ScavengerInterval          time.Duration
	ShutdownGrace              time.Duration
	ShutdownDrainDelay         time.Duration
	DBPool                     DBPoolConfig
	LogFormat                  string
}

// LoadControlPlane parses and validates Control Plane environment settings.
func LoadControlPlane(getenv func(string) string) (ControlPlaneConfig, error) {
	cfg := ControlPlaneConfig{
		HTTPAddr:                   defaultString(getenv("CONTROL_PLANE_HTTP_ADDR"), ":8080"),
		GRPCAddr:                   defaultString(getenv("CONTROL_PLANE_GRPC_ADDR"), ":8090"),
		MetricsAddr:                defaultString(getenv("CONTROL_PLANE_METRICS_ADDR"), ":9090"),
		DatabaseURL:                strings.TrimSpace(getenv("DATABASE_URL")),
		RedisAddr:                  strings.TrimSpace(getenv("REDIS_ADDR")),
		NodeServiceToken:           strings.TrimSpace(getenv("NODE_SERVICE_TOKEN")),
		RateLimitRPM:               60,
		RateLimitBurst:             15,
		MaxActiveSessionsPerTenant: 10,
		DefaultLeaseDuration:       60 * time.Second,
		HeartbeatTimeout:           15 * time.Second,
		ScavengerInterval:          10 * time.Second,
		ShutdownGrace:              30 * time.Second,
		LogFormat:                  strings.ToLower(strings.TrimSpace(getenv("LOG_FORMAT"))),
	}
	if cfg.MetricsAddr == "off" {
		cfg.MetricsAddr = ""
	}
	if !isValidAddr(cfg.HTTPAddr) {
		return ControlPlaneConfig{}, fmt.Errorf("CONTROL_PLANE_HTTP_ADDR %q is not a valid listen address", cfg.HTTPAddr)
	}
	if !isValidAddr(cfg.GRPCAddr) {
		return ControlPlaneConfig{}, fmt.Errorf("CONTROL_PLANE_GRPC_ADDR %q is not a valid listen address", cfg.GRPCAddr)
	}
	if cfg.MetricsAddr != "" && !isValidAddr(cfg.MetricsAddr) {
		return ControlPlaneConfig{}, fmt.Errorf("CONTROL_PLANE_METRICS_ADDR %q is not a valid listen address", cfg.MetricsAddr)
	}
	var err error
	if cfg.TenantAPIKeys, err = parseTenantAPIKeys(strings.TrimSpace(getenv("TENANT_API_KEYS"))); err != nil {
		return ControlPlaneConfig{}, fmt.Errorf("TENANT_API_KEYS: %w", err)
	}
	if cfg.RateLimitRPM, err = parsePositiveInt(strings.TrimSpace(getenv("TENANT_RATE_LIMIT_RPM")), cfg.RateLimitRPM); err != nil {
		return ControlPlaneConfig{}, fmt.Errorf("TENANT_RATE_LIMIT_RPM: %w", err)
	}
	if cfg.RateLimitBurst, err = parsePositiveInt(strings.TrimSpace(getenv("TENANT_RATE_LIMIT_BURST")), cfg.RateLimitBurst); err != nil {
		return ControlPlaneConfig{}, fmt.Errorf("TENANT_RATE_LIMIT_BURST: %w", err)
	}
	if cfg.MaxActiveSessionsPerTenant, err = parsePositiveInt(strings.TrimSpace(getenv("TENANT_MAX_ACTIVE_SESSIONS")), cfg.MaxActiveSessionsPerTenant); err != nil {
		return ControlPlaneConfig{}, fmt.Errorf("TENANT_MAX_ACTIVE_SESSIONS: %w", err)
	}
	if cfg.DefaultLeaseDuration, err = parsePositiveDuration(strings.TrimSpace(getenv("SESSION_LEASE_DURATION")), cfg.DefaultLeaseDuration); err != nil {
		return ControlPlaneConfig{}, fmt.Errorf("SESSION_LEASE_DURATION: %w", err)
	}
	if cfg.HeartbeatTimeout, err = parsePositiveDuration(strings.TrimSpace(getenv("NODE_HEARTBEAT_TIMEOUT")), cfg.HeartbeatTimeout); err != nil {
		return ControlPlaneConfig{}, fmt.Errorf("NODE_HEARTBEAT_TIMEOUT: %w", err)
	}
	if cfg.ScavengerInterval, err = parsePositiveDuration(strings.TrimSpace(getenv("LEASE_SCAVENGER_INTERVAL")), cfg.ScavengerInterval); err != nil {
		return ControlPlaneConfig{}, fmt.Errorf("LEASE_SCAVENGER_INTERVAL: %w", err)
	}
	if cfg.ShutdownGrace, err = parsePositiveDuration(strings.TrimSpace(getenv("SHUTDOWN_GRACE")), cfg.ShutdownGrace); err != nil {
		return ControlPlaneConfig{}, fmt.Errorf("SHUTDOWN_GRACE: %w", err)
	}
	if cfg.ShutdownDrainDelay, err = LoadShutdownDrainDelay(getenv); err != nil {
		return ControlPlaneConfig{}, err
	}
	if cfg.DBPool, err = LoadDBPool(getenv); err != nil {
		return ControlPlaneConfig{}, err
	}
	if err := validateLogFormat(cfg.LogFormat); err != nil {
		return ControlPlaneConfig{}, err
	}
	return cfg, nil
}

// Redacted returns a log-safe copy of ControlPlaneConfig with credentials masked.
func (c ControlPlaneConfig) Redacted() ControlPlaneConfig {
	out := c
	if out.DatabaseURL != "" {
		out.DatabaseURL = RedactURL(out.DatabaseURL)
	}
	if out.NodeServiceToken != "" {
		out.NodeServiceToken = redactedMask
	}
	if len(out.TenantAPIKeys) > 0 {
		masked := make(map[string]string, len(out.TenantAPIKeys))
		for _, tenantID := range out.TenantAPIKeys {
			masked[redactedMask+"-"+tenantID] = tenantID
		}
		out.TenantAPIKeys = masked
	}
	return out
}

// WarmTemplateSpec configures min/max warm slots for a template via env.
type WarmTemplateSpec struct {
	Template string
	MinWarm  int
	MaxWarm  int
}

// NodeConfig holds validated runtime configuration for cmd/sandbox-node.
type NodeConfig struct {
	NodeID                    string
	GRPCAddr                  string
	AdvertiseGRPCAddr         string
	MetricsAddr               string
	ControlPlaneAddr          string
	ServiceToken              string
	RuntimeName               string
	DockerHost                string
	SeccompProfile            string
	MaxSessions               int
	MaxExecConcurrency        int
	MaxConcurrentColdStarts   int
	MaxColdStartWaiters       int
	HeartbeatInterval         time.Duration
	WarmPoolTemplates         []WarmTemplateSpec
	WarmPoolSlotTTL           time.Duration
	ShutdownGrace             time.Duration
	ShutdownDrainDelay        time.Duration
	MinIOEndpoint             string
	MinIOAccessKey            string
	MinIOSecretKey            string
	MinIOBucket               string
	MinIOUseSSL               bool
	EgressListenAddr          string
	EgressAdvertiseAddr       string
	EgressNetworkMode         string
	EgressAllowInsecureBridge bool
	LogFormat                 string
}

// LoadNode parses and validates Sandbox Node environment settings.
func LoadNode(getenv func(string) string) (NodeConfig, error) {
	cfg := NodeConfig{
		NodeID:              strings.TrimSpace(getenv("SANDBOX_NODE_ID")),
		GRPCAddr:            defaultString(getenv("SANDBOX_NODE_GRPC_ADDR"), ":8091"),
		AdvertiseGRPCAddr:   strings.TrimSpace(getenv("SANDBOX_NODE_ADVERTISE_ADDR")),
		MetricsAddr:         defaultString(getenv("SANDBOX_NODE_METRICS_ADDR"), ":9091"),
		ControlPlaneAddr:    strings.TrimSpace(getenv("CONTROL_PLANE_GRPC_ADDR")),
		ServiceToken:        strings.TrimSpace(getenv("NODE_SERVICE_TOKEN")),
		RuntimeName:         defaultString(getenv("SANDBOX_RUNTIME"), "runsc"),
		DockerHost:          strings.TrimSpace(getenv("DOCKER_HOST")),
		SeccompProfile:      strings.TrimSpace(getenv("SANDBOX_SECCOMP_PROFILE")),
		MaxSessions:         32,
		MaxExecConcurrency:  16,
		HeartbeatInterval:   5 * time.Second,
		WarmPoolSlotTTL:     15 * time.Minute,
		ShutdownGrace:       30 * time.Second,
		MinIOEndpoint:       strings.TrimSpace(getenv("MINIO_ENDPOINT")),
		MinIOAccessKey:      strings.TrimSpace(getenv("MINIO_ACCESS_KEY")),
		MinIOSecretKey:      strings.TrimSpace(getenv("MINIO_SECRET_KEY")),
		MinIOBucket:         defaultString(getenv("MINIO_BUCKET"), "agent-sandbox-snapshots"),
		EgressListenAddr:    strings.TrimSpace(getenv("SANDBOX_EGRESS_LISTEN_ADDR")),
		EgressAdvertiseAddr: strings.TrimSpace(getenv("SANDBOX_EGRESS_ADVERTISE_ADDR")),
		EgressNetworkMode:   strings.TrimSpace(getenv("SANDBOX_EGRESS_NETWORK")),
		LogFormat:           strings.ToLower(strings.TrimSpace(getenv("LOG_FORMAT"))),
	}
	if cfg.NodeID == "" {
		host := strings.TrimSpace(getenv("HOSTNAME"))
		if host == "" {
			host, _ = os.Hostname()
		}
		if host == "" {
			host = "node"
		}
		cfg.NodeID = fmt.Sprintf("%s-%d", host, os.Getpid())
	}
	if cfg.MetricsAddr == "off" {
		cfg.MetricsAddr = ""
	}
	if !isValidAddr(cfg.GRPCAddr) {
		return NodeConfig{}, fmt.Errorf("SANDBOX_NODE_GRPC_ADDR %q is not a valid listen address", cfg.GRPCAddr)
	}
	if cfg.AdvertiseGRPCAddr != "" {
		if !isValidAddr(cfg.AdvertiseGRPCAddr) || isWildcardListenAddr(cfg.AdvertiseGRPCAddr) {
			return NodeConfig{}, fmt.Errorf("SANDBOX_NODE_ADVERTISE_ADDR %q must be a non-wildcard host:port address", cfg.AdvertiseGRPCAddr)
		}
	} else if cfg.ControlPlaneAddr != "" && isWildcardListenAddr(cfg.GRPCAddr) {
		return NodeConfig{}, fmt.Errorf("SANDBOX_NODE_ADVERTISE_ADDR is required when CONTROL_PLANE_GRPC_ADDR is set and SANDBOX_NODE_GRPC_ADDR (%q) binds a wildcard address", cfg.GRPCAddr)
	} else if !isWildcardListenAddr(cfg.GRPCAddr) {
		cfg.AdvertiseGRPCAddr = cfg.GRPCAddr
	}
	if cfg.MetricsAddr != "" && !isValidAddr(cfg.MetricsAddr) {
		return NodeConfig{}, fmt.Errorf("SANDBOX_NODE_METRICS_ADDR %q is not a valid listen address", cfg.MetricsAddr)
	}
	switch cfg.RuntimeName {
	case "runsc", "runc", "fake":
	default:
		return NodeConfig{}, fmt.Errorf("SANDBOX_RUNTIME must be one of runsc, runc, fake; got %q", cfg.RuntimeName)
	}
	var err error
	if cfg.MaxSessions, err = parsePositiveInt(strings.TrimSpace(getenv("SANDBOX_MAX_SESSIONS")), cfg.MaxSessions); err != nil {
		return NodeConfig{}, fmt.Errorf("SANDBOX_MAX_SESSIONS: %w", err)
	}
	if cfg.MaxExecConcurrency, err = parsePositiveInt(strings.TrimSpace(getenv("SANDBOX_MAX_EXEC_CONCURRENCY")), cfg.MaxExecConcurrency); err != nil {
		return NodeConfig{}, fmt.Errorf("SANDBOX_MAX_EXEC_CONCURRENCY: %w", err)
	}
	if raw := strings.TrimSpace(getenv("SANDBOX_MAX_CONCURRENT_COLD_STARTS")); raw != "" {
		if cfg.MaxConcurrentColdStarts, err = parsePositiveInt(raw, 0); err != nil {
			return NodeConfig{}, fmt.Errorf("SANDBOX_MAX_CONCURRENT_COLD_STARTS: %w", err)
		}
	}
	if raw := strings.TrimSpace(getenv("SANDBOX_MAX_COLD_START_WAITERS")); raw != "" {
		if cfg.MaxColdStartWaiters, err = parsePositiveInt(raw, 0); err != nil {
			return NodeConfig{}, fmt.Errorf("SANDBOX_MAX_COLD_START_WAITERS: %w", err)
		}
	}
	if cfg.HeartbeatInterval, err = parsePositiveDuration(strings.TrimSpace(getenv("NODE_HEARTBEAT_INTERVAL")), cfg.HeartbeatInterval); err != nil {
		return NodeConfig{}, fmt.Errorf("NODE_HEARTBEAT_INTERVAL: %w", err)
	}
	if cfg.WarmPoolSlotTTL, err = parsePositiveDuration(strings.TrimSpace(getenv("SANDBOX_WARMPOOL_TTL")), cfg.WarmPoolSlotTTL); err != nil {
		return NodeConfig{}, fmt.Errorf("SANDBOX_WARMPOOL_TTL: %w", err)
	}
	if cfg.WarmPoolTemplates, err = parseWarmPoolSpec(strings.TrimSpace(getenv("SANDBOX_WARMPOOL_SPEC"))); err != nil {
		return NodeConfig{}, fmt.Errorf("SANDBOX_WARMPOOL_SPEC: %w", err)
	}
	if cfg.ShutdownGrace, err = parsePositiveDuration(strings.TrimSpace(getenv("SHUTDOWN_GRACE")), cfg.ShutdownGrace); err != nil {
		return NodeConfig{}, fmt.Errorf("SHUTDOWN_GRACE: %w", err)
	}
	if cfg.ShutdownDrainDelay, err = LoadShutdownDrainDelay(getenv); err != nil {
		return NodeConfig{}, err
	}
	if raw := strings.TrimSpace(getenv("MINIO_USE_SSL")); raw != "" {
		parsed, parseErr := strconv.ParseBool(raw)
		if parseErr != nil {
			return NodeConfig{}, fmt.Errorf("MINIO_USE_SSL must be a boolean")
		}
		cfg.MinIOUseSSL = parsed
	}
	if err := validateMinIOValues(cfg.MinIOEndpoint, cfg.MinIOAccessKey, cfg.MinIOSecretKey); err != nil {
		return NodeConfig{}, err
	}
	if raw := strings.TrimSpace(getenv("SANDBOX_EGRESS_ALLOW_INSECURE_BRIDGE")); raw != "" {
		parsed, parseErr := strconv.ParseBool(raw)
		if parseErr != nil {
			return NodeConfig{}, fmt.Errorf("SANDBOX_EGRESS_ALLOW_INSECURE_BRIDGE must be a boolean")
		}
		cfg.EgressAllowInsecureBridge = parsed
	}
	if cfg.EgressListenAddr != "" && !isValidAddr(cfg.EgressListenAddr) {
		return NodeConfig{}, fmt.Errorf("SANDBOX_EGRESS_LISTEN_ADDR %q is not a valid host:port address", cfg.EgressListenAddr)
	}
	if cfg.EgressAdvertiseAddr != "" {
		if !isValidAddr(cfg.EgressAdvertiseAddr) || isWildcardListenAddr(cfg.EgressAdvertiseAddr) {
			return NodeConfig{}, fmt.Errorf("SANDBOX_EGRESS_ADVERTISE_ADDR %q must be a non-wildcard host:port address", cfg.EgressAdvertiseAddr)
		}
	} else if cfg.EgressListenAddr != "" && isWildcardListenAddr(cfg.EgressListenAddr) {
		return NodeConfig{}, fmt.Errorf("SANDBOX_EGRESS_ADVERTISE_ADDR is required when SANDBOX_EGRESS_LISTEN_ADDR (%q) binds a wildcard address", cfg.EgressListenAddr)
	}
	if cfg.EgressNetworkMode != "" {
		switch strings.ToLower(cfg.EgressNetworkMode) {
		case "host", "none":
			return NodeConfig{}, fmt.Errorf("SANDBOX_EGRESS_NETWORK %q is forbidden for allowlist egress", cfg.EgressNetworkMode)
		case "bridge", "default":
			if !cfg.EgressAllowInsecureBridge {
				return NodeConfig{}, fmt.Errorf("SANDBOX_EGRESS_NETWORK %q allows proxy bypass; configure an isolated --internal Docker network or set SANDBOX_EGRESS_ALLOW_INSECURE_BRIDGE=true for local dev only", cfg.EgressNetworkMode)
			}
		}
	}
	if cfg.EgressListenAddr != "" && cfg.EgressNetworkMode == "" && !cfg.EgressAllowInsecureBridge {
		return NodeConfig{}, fmt.Errorf("SANDBOX_EGRESS_NETWORK is required when SANDBOX_EGRESS_LISTEN_ADDR is configured (unless SANDBOX_EGRESS_ALLOW_INSECURE_BRIDGE=true for local dev)")
	}
	if err := validateLogFormat(cfg.LogFormat); err != nil {
		return NodeConfig{}, err
	}
	return cfg, nil
}

// Redacted returns a log-safe copy of NodeConfig with credentials masked.
func (c NodeConfig) Redacted() NodeConfig {
	out := c
	if out.ServiceToken != "" {
		out.ServiceToken = redactedMask
	}
	if out.MinIOAccessKey != "" {
		out.MinIOAccessKey = redactedMask
	}
	if out.MinIOSecretKey != "" {
		out.MinIOSecretKey = redactedMask
	}
	return out
}

// LoadShutdownDrainDelay parses SHUTDOWN_DRAIN_DELAY (default 0s).
func LoadShutdownDrainDelay(getenv func(string) string) (time.Duration, error) {
	raw := strings.TrimSpace(getenv("SHUTDOWN_DRAIN_DELAY"))
	if raw == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d < 0 {
		return 0, fmt.Errorf("SHUTDOWN_DRAIN_DELAY must be a non-negative duration")
	}
	return d, nil
}

// ConfigureLogger configures slog's default logger according to LOG_FORMAT.
func ConfigureLogger(getenv func(string) string) error {
	format := strings.ToLower(strings.TrimSpace(getenv("LOG_FORMAT")))
	if err := validateLogFormat(format); err != nil {
		return err
	}
	if format == "json" {
		slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, nil)))
	} else {
		slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, nil)))
	}
	return nil
}

// RedactURL strips password credentials from URLs (such as PostgreSQL DSNs).
func RedactURL(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.User == nil {
		return raw
	}
	if _, hasPassword := parsed.User.Password(); hasPassword {
		parsed.User = url.UserPassword(parsed.User.Username(), "REDACTED")
	}
	return parsed.String()
}

func validateLogFormat(format string) error {
	switch format {
	case "", "text", "json":
		return nil
	default:
		return fmt.Errorf("LOG_FORMAT must be text or json, got %q", format)
	}
}

func validateMinIOValues(endpoint, accessKey, secretKey string) error {
	configured := 0
	for _, value := range []string{endpoint, accessKey, secretKey} {
		if value != "" {
			configured++
		}
	}
	if configured != 0 && configured != 3 {
		return fmt.Errorf("MINIO_ENDPOINT, MINIO_ACCESS_KEY and MINIO_SECRET_KEY must be configured together")
	}
	return nil
}

func defaultString(value, fallback string) string {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return fallback
	}
	return trimmed
}

func parsePositiveInt(value string, fallback int) (int, error) {
	if value == "" {
		return fallback, nil
	}
	parsed, err := strconv.Atoi(value)
	if err != nil || parsed < 1 {
		return 0, fmt.Errorf("must be a positive integer")
	}
	return parsed, nil
}

func parsePositiveDuration(value string, fallback time.Duration) (time.Duration, error) {
	if value == "" {
		return fallback, nil
	}
	parsed, err := time.ParseDuration(value)
	if err != nil || parsed <= 0 {
		return 0, fmt.Errorf("must be a positive duration")
	}
	return parsed, nil
}

func isValidAddr(addr string) bool {
	_, _, err := net.SplitHostPort(addr)
	return err == nil
}

func isWildcardListenAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	host = strings.TrimSpace(host)
	return host == "" || host == "0.0.0.0" || host == "::"
}

// parseTenantAPIKeys parses "key1=tenant-a,key2=tenant-b".
func parseTenantAPIKeys(raw string) (map[string]string, error) {
	if raw == "" {
		return nil, nil
	}
	out := make(map[string]string)
	for _, entry := range strings.Split(raw, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		key, tenant, ok := strings.Cut(entry, "=")
		key = strings.TrimSpace(key)
		tenant = strings.TrimSpace(tenant)
		if !ok || key == "" || tenant == "" {
			return nil, fmt.Errorf("invalid entry %q (expected api_key=tenant_id)", entry)
		}
		out[key] = tenant
	}
	return out, nil
}

// parseWarmPoolSpec parses "python3=2:4,bash-alpine=1:2" (or "python3=2" where max=min).
func parseWarmPoolSpec(raw string) ([]WarmTemplateSpec, error) {
	if raw == "" {
		return nil, nil
	}
	entries := strings.Split(raw, ",")
	specs := make([]WarmTemplateSpec, 0, len(entries))
	for _, entry := range entries {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		tmpl, counts, ok := strings.Cut(entry, "=")
		if !ok || strings.TrimSpace(tmpl) == "" || strings.TrimSpace(counts) == "" {
			return nil, fmt.Errorf("invalid entry %q (expected template=min[:max])", entry)
		}
		minRaw, maxRaw, hasMax := strings.Cut(strings.TrimSpace(counts), ":")
		minVal, err := strconv.Atoi(strings.TrimSpace(minRaw))
		if err != nil || minVal < 0 {
			return nil, fmt.Errorf("invalid min_warm in %q", entry)
		}
		maxVal := minVal
		if hasMax {
			maxVal, err = strconv.Atoi(strings.TrimSpace(maxRaw))
			if err != nil || maxVal < minVal {
				return nil, fmt.Errorf("invalid max_warm in %q", entry)
			}
		}
		specs = append(specs, WarmTemplateSpec{
			Template: strings.TrimSpace(tmpl),
			MinWarm:  minVal,
			MaxWarm:  maxVal,
		})
	}
	return specs, nil
}
