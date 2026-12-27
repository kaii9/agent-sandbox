package egress

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"syscall"
	"time"

	"github.com/kaii9/agent-sandbox/internal/domain"
)

var extraBlockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),       // "This host" RFC 1122
	netip.MustParsePrefix("100.64.0.0/10"),   // Carrier-Grade NAT / Shared Address Space RFC 6598
	netip.MustParsePrefix("169.254.0.0/16"),  // IPv4 Link-Local & Cloud Metadata (169.254.169.254)
	netip.MustParsePrefix("192.0.0.0/24"),    // IETF Protocol Assignments
	netip.MustParsePrefix("192.0.2.0/24"),    // TEST-NET-1
	netip.MustParsePrefix("198.18.0.0/15"),   // Benchmarking
	netip.MustParsePrefix("198.51.100.0/24"), // TEST-NET-2
	netip.MustParsePrefix("203.0.113.0/24"),  // TEST-NET-3
	netip.MustParsePrefix("224.0.0.0/4"),     // Multicast
	netip.MustParsePrefix("240.0.0.0/4"),     // Reserved / Broadcast
	netip.MustParsePrefix("fe80::/10"),       // IPv6 Link-Local
	netip.MustParsePrefix("fc00::/7"),        // IPv6 Unique Local (ULA)
	netip.MustParsePrefix("ff00::/8"),        // IPv6 Multicast
}

// IsBlockedIP returns true if addr targets loopback, private RFC1918, link-local,
// cloud metadata (169.254.169.254), IPv6 ULA, CGNAT, multicast, or unspecified space.
// IPv4-mapped IPv6 addresses (e.g. ::ffff:169.254.169.254) are unmapped before checking.
func IsBlockedIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	addr = addr.Unmap()
	if addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsInterfaceLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() {
		return true
	}
	for _, prefix := range extraBlockedPrefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// SafeDialControl is a net.Dialer.Control hook invoked right before the kernel
// connect(2) syscall on the resolved IP address, defeating both direct SSRF and
// DNS Rebinding attacks.
func SafeDialControl(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return domain.NewError(domain.ErrEgressBlocked, "invalid dial target address")
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return domain.NewError(domain.ErrEgressBlocked, fmt.Sprintf("non-IP dial target %q blocked", host))
	}
	if IsBlockedIP(addr) {
		return domain.NewError(domain.ErrEgressBlocked, fmt.Sprintf("egress to restricted IP %s blocked", addr.Unmap()))
	}
	return nil
}

// NewSafeDialer returns a net.Dialer hardened with SafeDialControl.
func NewSafeDialer(timeout time.Duration) *net.Dialer {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 30 * time.Second,
		Control:   SafeDialControl,
	}
}

// DialFunc dials an upstream network address with context.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)
