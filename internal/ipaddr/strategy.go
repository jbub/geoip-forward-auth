package ipaddr

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

func NewRemoteAddrStrategy() *RemoteAddrStrategy {
	return &RemoteAddrStrategy{}
}

type RemoteAddrStrategy struct {
}

func (s *RemoteAddrStrategy) GetClientIP(req *http.Request) string {
	ip, _, err := net.SplitHostPort(req.RemoteAddr)
	if err != nil {
		ip = req.RemoteAddr
	}
	return ip
}

func NewDepthStrategy(depth int, trustedProxies []string) (*DepthStrategy, error) {
	if depth <= 0 {
		return nil, fmt.Errorf("client-ip-strategy-depth must be greater than 0")
	}
	prefixes, err := parseTrustedProxies(trustedProxies)
	if err != nil {
		return nil, err
	}
	return &DepthStrategy{depth: depth, trustedProxies: prefixes}, nil
}

type DepthStrategy struct {
	depth          int
	trustedProxies []netip.Prefix
}

func (s *DepthStrategy) GetClientIP(req *http.Request) string {
	if !trustedPeer(req, s.trustedProxies) {
		return ""
	}
	header := req.Header.Get("X-Forwarded-For")
	if header == "" {
		return ""
	}

	ips := strings.Split(header, ",")
	if len(ips) < s.depth {
		return ""
	}

	ip := strings.TrimSpace(ips[len(ips)-s.depth])
	return ip
}

func NewPoolStrategy(pool, trustedProxies []string) (*PoolStrategy, error) {
	prefixes, err := parseTrustedProxies(trustedProxies)
	if err != nil {
		return nil, err
	}
	excluded := make([]netip.Prefix, 0, len(pool))
	for _, value := range pool {
		value = strings.TrimSpace(value)
		prefix, err := parsePoolEntry(value)
		if err != nil {
			return nil, err
		}
		excluded = append(excluded, prefix)
	}
	return &PoolStrategy{
		excluded:       excluded,
		trustedProxies: prefixes,
	}, nil
}

type PoolStrategy struct {
	excluded       []netip.Prefix
	trustedProxies []netip.Prefix
}

func (s *PoolStrategy) GetClientIP(req *http.Request) string {
	if !trustedPeer(req, s.trustedProxies) {
		return ""
	}
	header := req.Header.Get("X-Forwarded-For")
	if header == "" {
		return ""
	}

	ips := strings.Split(header, ",")
	for i := len(ips) - 1; i >= 0; i-- {
		ip := strings.TrimSpace(ips[i])
		if len(ip) == 0 {
			continue
		}
		addr, err := netip.ParseAddr(ip)
		if err != nil {
			return ""
		}
		if !containsAddr(s.excluded, addr) {
			return ip
		}
	}
	return ""
}

func parsePoolEntry(value string) (netip.Prefix, error) {
	if strings.Contains(value, "/") {
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("invalid client-ip-strategy-pool CIDR %q: %w", value, err)
		}
		return prefix, nil
	}
	addr, err := netip.ParseAddr(value)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("invalid client-ip-strategy-pool IP %q: %w", value, err)
	}
	if addr.Zone() != "" {
		return netip.Prefix{}, fmt.Errorf("client-ip-strategy-pool IP %q must have no zone", value)
	}
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

func parseTrustedProxies(values []string) ([]netip.Prefix, error) {
	var prefixes []netip.Prefix
	for _, value := range values {
		value = strings.TrimSpace(value)
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			return nil, fmt.Errorf("invalid trusted-proxies CIDR %q: %w", value, err)
		}
		prefixes = append(prefixes, prefix)
	}
	if len(prefixes) == 0 {
		return nil, fmt.Errorf("trusted-proxies must contain at least one CIDR for header-based client IP strategies")
	}
	return prefixes, nil
}

func trustedPeer(req *http.Request, prefixes []netip.Prefix) bool {
	peer, err := netip.ParseAddrPort(req.RemoteAddr)
	if err != nil {
		return false
	}
	addr := peer.Addr().Unmap()
	if addr.Zone() != "" {
		return false
	}
	return containsAddr(prefixes, addr)
}

func containsAddr(prefixes []netip.Prefix, addr netip.Addr) bool {
	for _, prefix := range prefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}
