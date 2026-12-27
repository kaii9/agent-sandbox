package egress_test

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"testing"
	"time"

	"github.com/kaii9/agent-sandbox/internal/domain"
	"github.com/kaii9/agent-sandbox/internal/egress"
)

func TestIsBlockedIPAndSafeDialControl(t *testing.T) {
	t.Parallel()

	blocked := []string{
		"127.0.0.1",
		"127.255.255.254",
		"10.0.0.1",
		"172.16.0.1",
		"192.168.1.100",
		"169.254.169.254",
		"100.64.0.1",
		"0.0.0.0",
		"::1",
		"fe80::1",
		"fc00::1",
		"fd12:3456::1",
		"::ffff:169.254.169.254", // IPv4-mapped IPv6 metadata bypass attempt
		"::ffff:10.0.0.1",        // IPv4-mapped IPv6 private bypass attempt
		"::ffff:127.0.0.1",       // IPv4-mapped IPv6 loopback bypass attempt
	}
	for _, raw := range blocked {
		addr := netip.MustParseAddr(raw)
		if !egress.IsBlockedIP(addr) {
			t.Errorf("IsBlockedIP(%s) = false, want true", raw)
		}
		if err := egress.SafeDialControl("tcp", net.JoinHostPort(raw, "80"), nil); err == nil {
			t.Errorf("SafeDialControl(%s) allowed, want EGRESS_BLOCKED", raw)
		} else if code, _ := domain.CodeOf(err); code != domain.ErrEgressBlocked {
			t.Errorf("SafeDialControl(%s) code = %q, want EGRESS_BLOCKED", raw, code)
		}
	}

	public := []string{"1.1.1.1", "8.8.8.8", "93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"}
	for _, raw := range public {
		addr := netip.MustParseAddr(raw)
		if egress.IsBlockedIP(addr) {
			t.Errorf("IsBlockedIP(%s) = true, want false (public IP)", raw)
		}
		if err := egress.SafeDialControl("tcp", net.JoinHostPort(raw, "443"), nil); err != nil {
			t.Errorf("SafeDialControl(%s) blocked public IP: %v", raw, err)
		}
	}
}

func TestEgressProxySSRFAllowlistDNSRebindingAndCONNECT(t *testing.T) {
	t.Parallel()

	// Spin up an upstream HTTP test server (listening on 127.0.0.1) to simulate an
	// allowlisted external host AND a DNS-rebinding attack against 127.0.0.1.
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Upstream", "ok")
		_, _ = io.WriteString(w, "allowed-upstream-body")
	}))
	defer upstream.Close()
	upstreamAddr := upstream.Listener.Addr().String()

	// Production proxy (uses real SafeDialControl): verifies SSRF, DNS Rebinding,
	// non-allowlisted domains, and port restrictions are strictly blocked.
	strictProxy := egress.NewProxy(egress.Config{})
	creds, err := strictProxy.RegisterSession("sess-1", domain.EgressPolicy{
		Mode:           domain.EgressModeAllowlist,
		AllowedDomains: []string{"allowed.example.com", "*.pypi.org", "localhost"},
		AllowedPorts:   []int{80, 443},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	strictAddr, stopStrict, err := strictProxy.Start(ctx, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer stopStrict()

	proxyURL, err := url.Parse(creds.ProxyURL(strictAddr))
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		Timeout:   5 * time.Second,
	}

	assertBlocked := func(name, targetURL string) {
		t.Helper()
		resp, reqErr := client.Get(targetURL)
		if reqErr != nil {
			// CONNECT tunnel denials return an error containing 403/Forbidden.
			return
		}
		defer resp.Body.Close()
		var body map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&body)
		if resp.StatusCode != http.StatusForbidden ||
			resp.Header.Get(egress.ErrorHeader) != string(domain.ErrEgressBlocked) ||
			body["error_code"] != string(domain.ErrEgressBlocked) {
			t.Fatalf("%s: status=%d hdr=%q body=%+v; want 403 EGRESS_BLOCKED",
				name, resp.StatusCode, resp.Header.Get(egress.ErrorHeader), body)
		}
	}

	// SSRF metadata & RFC1918 targets blocked.
	assertBlocked("metadata-IP", "http://169.254.169.254/latest/meta-data/")
	assertBlocked("private-10", "http://10.0.0.1/admin")
	assertBlocked("loopback-IP", "http://127.0.0.1/secret")
	// DNS Rebinding: "localhost" IS in AllowedDomains, yet resolves to 127.0.0.1/::1 -> SafeDialControl MUST block it!
	assertBlocked("dns-rebinding-localhost", "http://localhost/")
	// Unlisted external domain blocked.
	assertBlocked("unlisted-domain", "http://evil.attacker.invalid/")
	// Non-80/443 port blocked even for allowlisted domain.
	assertBlocked("disallowed-port", "http://allowed.example.com:8080/")

	// Missing credentials rejected with 407.
	unauthURL, _ := url.Parse("http://" + strictAddr)
	unauthClient := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(unauthURL)}}
	unauthResp, err := unauthClient.Get("http://allowed.example.com/")
	if err != nil {
		t.Fatal(err)
	}
	unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("unauthenticated proxy status = %d, want 407", unauthResp.StatusCode)
	}

	// Verify allowlisted domain passes cleanly for HTTP forwarding AND HTTPS CONNECT
	// using a deterministic test dialer mapping allowed.example.com & files.pypi.org -> upstream.
	mockProxy := egress.NewProxy(egress.Config{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, upstreamAddr)
		},
	})
	mockCreds, err := mockProxy.RegisterSession("sess-2", domain.EgressPolicy{
		Mode:           domain.EgressModeAllowlist,
		AllowedDomains: []string{"allowed.example.com", "*.pypi.org"},
		AllowedPorts:   []int{80, 443},
	})
	if err != nil {
		t.Fatal(err)
	}
	mockAddr, stopMock, err := mockProxy.Start(ctx, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer stopMock()

	mockProxyURL, _ := url.Parse(mockCreds.ProxyURL(mockAddr))
	mockClient := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(mockProxyURL)},
		Timeout:   5 * time.Second,
	}

	// Exact domain match passes.
	resp, err := mockClient.Get("http://allowed.example.com/pkg")
	if err != nil {
		t.Fatalf("allowlisted HTTP get failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "allowed-upstream-body" {
		t.Fatalf("allowlisted HTTP response = %d %q", resp.StatusCode, string(body))
	}

	// Wildcard subdomain match passes.
	resp, err = mockClient.Get("http://files.pypi.org/simple/")
	if err != nil {
		t.Fatalf("wildcard subdomain get failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("wildcard subdomain status = %d, want 200", resp.StatusCode)
	}

	// Suffix trick (evilpypi.org) must NOT match *.pypi.org!
	resp, err = mockClient.Get("http://evilpypi.org/")
	if err != nil {
		t.Fatalf("evilpypi request err: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("evilpypi.org status = %d, want 403", resp.StatusCode)
	}

	// HTTPS CONNECT tunnel established cleanly for allowlisted domain on port 443.
	rawConn, err := net.DialTimeout("tcp", mockAddr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer rawConn.Close()
	authHeader := "Basic " + base64Encode(mockCreds.SessionID+":"+mockCreds.Secret)
	_, _ = io.WriteString(rawConn, "CONNECT allowed.example.com:443 HTTP/1.1\r\nHost: allowed.example.com:443\r\nProxy-Authorization: "+authHeader+"\r\n\r\n")
	buf := make([]byte, 256)
	n, err := rawConn.Read(buf)
	if err != nil || string(buf[:12]) != "HTTP/1.1 200" {
		t.Fatalf("CONNECT response = %q, err=%v", string(buf[:n]), err)
	}

	// UnregisterSession immediately revokes access.
	mockProxy.UnregisterSession("sess-2")
	revokedResp, err := mockClient.Get("http://allowed.example.com/pkg")
	if err != nil {
		t.Fatal(err)
	}
	revokedResp.Body.Close()
	if revokedResp.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("revoked session status = %d, want 407", revokedResp.StatusCode)
	}
}

func base64Encode(s string) string {
	return (&url.URL{User: url.UserPassword("", "")}).String()[:0] + encodeB64(s)
}

func encodeB64(s string) string {
	const table = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	b := []byte(s)
	var out []byte
	for i := 0; i < len(b); i += 3 {
		var val uint32
		rem := len(b) - i
		val |= uint32(b[i]) << 16
		if rem > 1 {
			val |= uint32(b[i+1]) << 8
		}
		if rem > 2 {
			val |= uint32(b[i+2])
		}
		out = append(out, table[(val>>18)&0x3f], table[(val>>12)&0x3f])
		if rem > 1 {
			out = append(out, table[(val>>6)&0x3f])
		} else {
			out = append(out, '=')
		}
		if rem > 2 {
			out = append(out, table[val&0x3f])
		} else {
			out = append(out, '=')
		}
	}
	return string(out)
}
