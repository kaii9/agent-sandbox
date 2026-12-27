package rpcsecurity

import "testing"

func TestPartialTLSConfigurationFailsClosed(t *testing.T) {
	t.Parallel()
	values := map[string]string{"RPC_TLS_CERT_FILE": "/missing/cert.pem"}
	if _, err := ServerOptions(func(k string) string { return values[k] }); err == nil {
		t.Fatal("partial server TLS config allowed plaintext fallback")
	}
	if _, err := ClientOptions(func(k string) string { return values[k] }); err == nil {
		t.Fatal("partial client TLS config allowed plaintext fallback")
	}
}

func TestLocalExplicitNoTLSConfiguration(t *testing.T) {
	t.Parallel()
	serverOpts, err := ServerOptions(func(string) string { return "" })
	if err != nil || len(serverOpts) != 0 {
		t.Fatalf("local server options=%v err=%v", serverOpts, err)
	}
	clientOpts, err := ClientOptions(func(string) string { return "" })
	if err != nil || len(clientOpts) != 0 {
		t.Fatalf("local client options=%v err=%v", clientOpts, err)
	}
}
