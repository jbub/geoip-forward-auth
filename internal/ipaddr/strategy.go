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
	ipPool := make(map[string]struct{}, len(pool))
	for _, ip := range pool {
		ipPool[ip] = struct{}{}
	}
	return &PoolStrategy{
		ipPool:         ipPool,
		trustedProxies: prefixes,
	}, nil
}

type PoolStrategy struct {
	ipPool         map[string]struct{}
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
		if _, exists := s.ipPool[ip]; !exists {
			return ip
		}
	}
	return ""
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
	for _, prefix := range prefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}
