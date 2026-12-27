package egress

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/kaii9/agent-sandbox/internal/domain"
	"github.com/kaii9/agent-sandbox/internal/stream"
	"github.com/kaii9/agent-sandbox/internal/telemetry"
)

const (
	// ErrorHeader exposes the structured error_code on proxy denial responses.
	ErrorHeader = "X-Sandbox-Error-Code"
)

// Config configures the controlled Sandbox Egress HTTP/HTTPS proxy.
type Config struct {
	DialTimeout time.Duration
	Metrics     *telemetry.Metrics
	// DialContext optionally overrides the upstream dialer (intended for deterministic
	// tests; when nil, NewSafeDialer with SafeDialControl is always used).
	DialContext DialFunc
}

type sessionRule struct {
	secret         string
	allowedDomains []string
	allowedPorts   map[int]struct{}
}

// SessionCredentials holds the one-time proxy credentials generated for a sandbox session.
type SessionCredentials struct {
	SessionID string
	Secret    string
}

// ProxyURL formats an authenticated HTTP proxy URL (http://session:secret@host:port).
func (c SessionCredentials) ProxyURL(proxyAddr string) string {
	return fmt.Sprintf("http://%s:%s@%s", c.SessionID, c.Secret, proxyAddr)
}

// Proxy is a session-aware HTTP forwarding and HTTPS CONNECT proxy enforcing
// per-session domain allowlists, port restrictions (80/443), and SafeDialControl
// IP blocking to defeat SSRF and DNS Rebinding.
type Proxy struct {
	cfg       Config
	dialFn    DialFunc
	transport *http.Transport

	mu    sync.RWMutex
	rules map[string]sessionRule // sessionID -> sessionRule
}

// NewProxy constructs a hardened Egress Proxy.
func NewProxy(cfg Config) *Proxy {
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = 10 * time.Second
	}
	dialFn := cfg.DialContext
	if dialFn == nil {
		dialer := NewSafeDialer(cfg.DialTimeout)
		dialFn = dialer.DialContext
	}
	transport := &http.Transport{
		Proxy:                 nil, // Never chain to host proxy env vars.
		DialContext:           dialFn,
		MaxIdleConns:          128,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		DisableKeepAlives:     false,
	}
	return &Proxy{
		cfg:       cfg,
		dialFn:    dialFn,
		transport: transport,
		rules:     make(map[string]sessionRule),
	}
}

// RegisterSession installs an allowlist egress policy for sessionID and returns
// per-session random proxy credentials.
func (p *Proxy) RegisterSession(sessionID string, policy domain.EgressPolicy) (SessionCredentials, error) {
	if strings.TrimSpace(sessionID) == "" {
		return SessionCredentials{}, domain.NewError(domain.ErrInvalidArgument, "session_id is required")
	}
	normalized, err := policy.NormalizeAndValidate()
	if err != nil {
		return SessionCredentials{}, err
	}
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return SessionCredentials{}, fmt.Errorf("generate proxy secret: %w", err)
	}
	secret := hex.EncodeToString(raw[:])

	ports := make(map[int]struct{}, len(normalized.AllowedPorts))
	for _, port := range normalized.AllowedPorts {
		ports[port] = struct{}{}
	}

	p.mu.Lock()
	p.rules[sessionID] = sessionRule{
		secret:         secret,
		allowedDomains: normalized.AllowedDomains,
		allowedPorts:   ports,
	}
	p.mu.Unlock()
	return SessionCredentials{SessionID: sessionID, Secret: secret}, nil
}

// UnregisterSession removes sessionID's egress authorization immediately.
func (p *Proxy) UnregisterSession(sessionID string) {
	p.mu.Lock()
	delete(p.rules, sessionID)
	p.mu.Unlock()
}

// Start binds and serves the Egress proxy on addr until ctx is canceled.
func (p *Proxy) Start(ctx context.Context, addr string) (string, func(), error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return "", nil, fmt.Errorf("egress proxy listen %s: %w", addr, err)
	}
	srv := &http.Server{
		Handler:           p,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	done := make(chan struct{})
	stopCtx, cancelStop := context.WithCancel(ctx)
	go func() {
		<-stopCtx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
		p.transport.CloseIdleConnections()
	}()
	go func() {
		defer close(done)
		slog.Info("egress proxy listening", "addr", ln.Addr().String())
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Warn("egress proxy stopped", "error", err)
		}
	}()
	stop := func() {
		cancelStop()
		<-done
	}
	return ln.Addr().String(), stop, nil
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rule, ok := p.authenticate(r)
	if !ok {
		p.recordDecision("unauthorized")
		w.Header().Set("Proxy-Authenticate", `Basic realm="agent-sandbox-egress"`)
		w.Header().Set(ErrorHeader, string(domain.ErrUnauthorized))
		writeProxyError(w, http.StatusProxyAuthRequired, domain.ErrUnauthorized, "missing or invalid proxy credentials")
		return
	}

	if r.Method == http.MethodConnect {
		p.handleConnect(w, r, rule)
		return
	}
	p.handleHTTP(w, r, rule)
}

func (p *Proxy) handleConnect(w http.ResponseWriter, r *http.Request, rule sessionRule) {
	host, port, err := parseTargetHostPort(r.Host, 443)
	if err != nil {
		p.recordDecision("blocked_domain")
		writeBlocked(w, "invalid CONNECT target host:port")
		return
	}
	if reason, err := authorizeTarget(rule, host, port); err != nil {
		p.recordDecision(reason)
		writeBlocked(w, err.Error())
		return
	}

	targetAddr := net.JoinHostPort(host, strconv.Itoa(port))
	upstreamConn, err := p.dialFn(r.Context(), "tcp", targetAddr)
	if err != nil {
		if code, ok := domain.CodeOf(err); ok && code == domain.ErrEgressBlocked {
			p.recordDecision("blocked_ip")
			writeBlocked(w, err.Error())
			return
		}
		writeProxyError(w, http.StatusBadGateway, domain.ErrEgressBlocked, fmt.Sprintf("upstream dial failed: %v", err))
		return
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		_ = upstreamConn.Close()
		writeProxyError(w, http.StatusInternalServerError, domain.ErrNodeUnavailable, "proxy response writer does not support hijacking")
		return
	}
	clientConn, clientBuf, err := hj.Hijack()
	if err != nil {
		_ = upstreamConn.Close()
		return
	}
	defer clientConn.Close()
	defer upstreamConn.Close()

	p.recordDecision("allowed")
	if _, err := io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}

	// Bidirectional copy using pooled 32 KiB buffers.
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		bp := stream.DefaultPool.Get()
		defer stream.DefaultPool.Put(bp)
		_, _ = io.CopyBuffer(upstreamConn, clientBuf, *bp)
		if cw, ok := upstreamConn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		bp := stream.DefaultPool.Get()
		defer stream.DefaultPool.Put(bp)
		_, _ = io.CopyBuffer(clientConn, upstreamConn, *bp)
		if cw, ok := clientConn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	wg.Wait()
}

func (p *Proxy) handleHTTP(w http.ResponseWriter, r *http.Request, rule sessionRule) {
	if r.URL == nil || (r.URL.Scheme != "http" && r.URL.Scheme != "https") {
		p.recordDecision("blocked_domain")
		writeBlocked(w, "only absolute http/https proxy requests are permitted")
		return
	}
	defaultPort := 80
	if r.URL.Scheme == "https" {
		defaultPort = 443
	}
	targetHost := r.URL.Host
	if targetHost == "" {
		targetHost = r.Host
	}
	host, port, err := parseTargetHostPort(targetHost, defaultPort)
	if err != nil {
		p.recordDecision("blocked_domain")
		writeBlocked(w, "invalid target host")
		return
	}
	if reason, err := authorizeTarget(rule, host, port); err != nil {
		p.recordDecision(reason)
		writeBlocked(w, err.Error())
		return
	}

	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	stripHopByHopHeaders(outReq.Header)
	outReq.Header.Del("Proxy-Authorization")

	resp, err := p.transport.RoundTrip(outReq)
	if err != nil {
		if code, ok := domain.CodeOf(err); ok && code == domain.ErrEgressBlocked {
			p.recordDecision("blocked_ip")
			writeBlocked(w, err.Error())
			return
		}
		writeProxyError(w, http.StatusBadGateway, domain.ErrEgressBlocked, fmt.Sprintf("upstream request failed: %v", err))
		return
	}
	defer resp.Body.Close()

	p.recordDecision("allowed")
	stripHopByHopHeaders(resp.Header)
	for k, vals := range resp.Header {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	bp := stream.DefaultPool.Get()
	defer stream.DefaultPool.Put(bp)
	_, _ = io.CopyBuffer(w, resp.Body, *bp)
}

func (p *Proxy) authenticate(r *http.Request) (sessionRule, bool) {
	hdr := strings.TrimSpace(r.Header.Get("Proxy-Authorization"))
	if len(hdr) < 7 || !strings.EqualFold(hdr[:6], "Basic ") {
		return sessionRule{}, false
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(hdr[6:]))
	if err != nil {
		return sessionRule{}, false
	}
	sessionID, secret, ok := strings.Cut(string(decoded), ":")
	if !ok || sessionID == "" || secret == "" {
		return sessionRule{}, false
	}
	p.mu.RLock()
	rule, exists := p.rules[sessionID]
	p.mu.RUnlock()
	if !exists {
		return sessionRule{}, false
	}
	if subtle.ConstantTimeCompare([]byte(secret), []byte(rule.secret)) != 1 {
		return sessionRule{}, false
	}
	return rule, true
}

func authorizeTarget(rule sessionRule, host string, port int) (string, error) {
	// Reject direct IP literals targeting restricted ranges immediately (and reject all
	// raw IP literals unless explicitly matched, preventing raw-IP SSRF bypasses).
	if addr, err := netip.ParseAddr(host); err == nil {
		if IsBlockedIP(addr) {
			return "blocked_ip", domain.NewError(domain.ErrEgressBlocked, fmt.Sprintf("SSRF target IP %s blocked", addr.Unmap()))
		}
		return "blocked_domain", domain.NewError(domain.ErrEgressBlocked, fmt.Sprintf("raw IP egress target %s is not permitted", host))
	}

	if _, portOK := rule.allowedPorts[port]; !portOK {
		return "blocked_port", domain.NewError(domain.ErrEgressBlocked, fmt.Sprintf("egress port %d is not permitted", port))
	}

	if !matchAllowedDomain(host, rule.allowedDomains) {
		return "blocked_domain", domain.NewError(domain.ErrEgressBlocked, fmt.Sprintf("domain %q is not in session egress allowlist", host))
	}
	return "", nil
}

func matchAllowedDomain(host string, allowed []string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" {
		return false
	}
	for _, pattern := range allowed {
		p := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(pattern), "."))
		if p == "" {
			continue
		}
		if h == p {
			return true
		}
		if strings.HasPrefix(p, "*.") {
			suffix := p[1:] // ".example.com"
			if strings.HasSuffix(h, suffix) && len(h) > len(suffix) {
				return true
			}
		}
	}
	return false
}

func parseTargetHostPort(raw string, defaultPort int) (string, int, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", 0, fmt.Errorf("empty host")
	}
	if strings.Contains(raw, ":") {
		// Distinguish bare IPv6 literal without port from host:port.
		if host, portStr, err := net.SplitHostPort(raw); err == nil {
			port, pErr := strconv.Atoi(portStr)
			if pErr != nil || port < 1 || port > 65535 {
				return "", 0, fmt.Errorf("invalid port %q", portStr)
			}
			return strings.ToLower(strings.TrimSuffix(host, ".")), port, nil
		}
	}
	host := strings.Trim(raw, "[]")
	return strings.ToLower(strings.TrimSuffix(host, ".")), defaultPort, nil
}

func stripHopByHopHeaders(h http.Header) {
	for _, hdr := range []string{
		"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate",
		"Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade",
	} {
		h.Del(hdr)
	}
}

func writeBlocked(w http.ResponseWriter, msg string) {
	w.Header().Set(ErrorHeader, string(domain.ErrEgressBlocked))
	writeProxyError(w, http.StatusForbidden, domain.ErrEgressBlocked, msg)
}

func writeProxyError(w http.ResponseWriter, statusCode int, code domain.ErrorCode, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(statusCode)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error_code": code,
		"message":    msg,
	})
}

func (p *Proxy) recordDecision(decision string) {
	if p.cfg.Metrics != nil {
		p.cfg.Metrics.ObserveEgress(decision)
	}
}
