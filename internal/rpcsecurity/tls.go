package rpcsecurity

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"strings"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

// Config holds file paths for mutual TLS 1.3 authentication between
// Control Plane and Sandbox Node gRPC peers.
type Config struct {
	CertFile   string
	KeyFile    string
	CAFile     string
	ServerName string
}

// Enabled reports whether TLS configuration is present.
func (c Config) Enabled() bool {
	return c.CertFile != "" || c.KeyFile != "" || c.CAFile != ""
}

// LoadConfig reads RPC_TLS_* environment variables and fails closed on partial configs.
func LoadConfig(getenv func(string) string) (Config, error) {
	cfg := Config{
		CertFile:   strings.TrimSpace(getenv("RPC_TLS_CERT_FILE")),
		KeyFile:    strings.TrimSpace(getenv("RPC_TLS_KEY_FILE")),
		CAFile:     strings.TrimSpace(getenv("RPC_TLS_CA_FILE")),
		ServerName: strings.TrimSpace(getenv("RPC_TLS_SERVER_NAME")),
	}
	if !cfg.Enabled() {
		return Config{}, nil
	}
	if cfg.CertFile == "" || cfg.KeyFile == "" || cfg.CAFile == "" {
		return Config{}, fmt.Errorf("RPC TLS requires RPC_TLS_CERT_FILE, RPC_TLS_KEY_FILE, and RPC_TLS_CA_FILE together")
	}
	return cfg, nil
}

func buildTLSConfig(cfg Config) (*tls.Config, error) {
	if !cfg.Enabled() {
		return nil, nil
	}
	if cfg.CertFile == "" || cfg.KeyFile == "" || cfg.CAFile == "" {
		return nil, fmt.Errorf("RPC TLS requires certificate, key and CA together")
	}
	identity, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("load RPC TLS key pair: %w", err)
	}
	caPEM, err := os.ReadFile(cfg.CAFile)
	if err != nil {
		return nil, fmt.Errorf("read RPC TLS CA: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("invalid RPC TLS CA PEM")
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{identity},
		RootCAs:      roots,
		ClientCAs:    roots,
		ServerName:   cfg.ServerName,
	}, nil
}

// ClientOptionsFromConfig constructs gRPC dial options enforcing TLS 1.3 mTLS.
func ClientOptionsFromConfig(cfg Config) ([]grpc.DialOption, error) {
	tlsCfg, err := buildTLSConfig(cfg)
	if err != nil {
		return nil, err
	}
	if tlsCfg == nil {
		return nil, nil
	}
	return []grpc.DialOption{grpc.WithTransportCredentials(credentials.NewTLS(tlsCfg))}, nil
}

// ServerOptionsFromConfig constructs gRPC server options enforcing TLS 1.3 mTLS
// with mandatory verified client certificates.
func ServerOptionsFromConfig(cfg Config) ([]grpc.ServerOption, error) {
	tlsCfg, err := buildTLSConfig(cfg)
	if err != nil {
		return nil, err
	}
	if tlsCfg == nil {
		return nil, nil
	}
	tlsCfg.ClientAuth = tls.RequireAndVerifyClientCert
	return []grpc.ServerOption{grpc.Creds(credentials.NewTLS(tlsCfg))}, nil
}

// ClientOptions loads RPC_TLS_* variables from getenv and returns gRPC dial options.
func ClientOptions(getenv func(string) string) ([]grpc.DialOption, error) {
	cfg, err := LoadConfig(getenv)
	if err != nil {
		return nil, err
	}
	return ClientOptionsFromConfig(cfg)
}

// ServerOptions loads RPC_TLS_* variables from getenv and returns gRPC server options.
func ServerOptions(getenv func(string) string) ([]grpc.ServerOption, error) {
	cfg, err := LoadConfig(getenv)
	if err != nil {
		return nil, err
	}
	return ServerOptionsFromConfig(cfg)
}
