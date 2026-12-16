package geoip

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"

	"github.com/hashicorp/golang-lru/v2/expirable"
	"github.com/jbub/geoip-forward-auth/internal/config"
	"github.com/jbub/geoip-forward-auth/internal/geoip/ip2location"
	"github.com/jbub/geoip-forward-auth/internal/geoip/maxmind"
	"github.com/jbub/geoip-forward-auth/internal/ipaddr"
	"github.com/prometheus/client_golang/prometheus"
)

type CountryResolver interface {
	// ResolveCountryCode looks up the country code for an IP address in the
	// GeoIP database. It returns an empty string and a nil error if the database
	// has no country code for that address.
	ResolveCountryCode(addr netip.Addr) (string, error)
}

type ClientIPStrategy interface {
	// GetClientIP selects the client IP from the request's peer address or
	// forwarding headers.
	GetClientIP(req *http.Request) string
}

func NewService(log *slog.Logger, cfg config.Config) (*Service, error) {
	ipWhitelist, err := parseIPWhitelist(cfg.CIDRWhitelist)
	if err != nil {
		return nil, err
	}

	clientIPStrat, err := newClientIPStrategy(cfg)
	if err != nil {
		return nil, fmt.Errorf("unable to create client IP strategy: %w", err)
	}
	resolver, err := newResolver(cfg)
	if err != nil {
		return nil, fmt.Errorf("unable to create resolver: %w", err)
	}

	return &Service{
		log:              log,
		allowPrivate:     cfg.AllowPrivate,
		ipWhitelist:      ipWhitelist,
		resolver:         resolver,
		allowCache:       expirable.NewLRU[netip.Addr, allowEntry](cfg.CacheSize, nil, cfg.CacheTTL),
		countryWhitelist: countrySet(cfg.CountryWhitelist),
		countryBlacklist: countrySet(cfg.CountryBlacklist),
		clientIPStrat:    clientIPStrat,
		metrics:          newMetrics(),
	}, nil
}

func parseIPWhitelist(cidrs []string) ([]netip.Prefix, error) {
	var prefixes []netip.Prefix
	for _, cidr := range cidrs {
		cidr = strings.TrimSpace(cidr)
		if cidr == "" {
			continue
		}
		prefix, err := netip.ParsePrefix(cidr)
		if err != nil {
			return nil, err
		}
		prefixes = append(prefixes, prefix)
	}
	return prefixes, nil
}

func newClientIPStrategy(cfg config.Config) (ClientIPStrategy, error) {
	switch cfg.ClientIPStrategy {
	case "remote-addr":
		return ipaddr.NewRemoteAddrStrategy(), nil
	case "depth":
		return ipaddr.NewDepthStrategy(cfg.ClientIPStrategyDepth, cfg.TrustedProxies)
	case "pool":
		return ipaddr.NewPoolStrategy(cfg.ClientIPStrategyPool, cfg.TrustedProxies)
	default:
		return nil, fmt.Errorf("unknown client IP strategy: %s", cfg.ClientIPStrategy)
	}
}

func newResolver(cfg config.Config) (CountryResolver, error) {
	switch cfg.CountryResolver {
	case "ip2location":
		return ip2location.NewResolver(cfg.IP2LocationDatabase)
	case "maxmind":
		return maxmind.NewResolver(cfg.MaxmindDatabase)
	default:
		return nil, fmt.Errorf("unknown country resolver: %s", cfg.CountryResolver)
	}
}

func countrySet(codes []string) map[string]struct{} {
	set := make(map[string]struct{}, len(codes))
	for _, code := range codes {
		code = strings.ToLower(strings.TrimSpace(code))
		if code == "" {
			continue
		}
		set[code] = struct{}{}
	}
	return set
}

type Service struct {
	log              *slog.Logger
	allowPrivate     bool
	ipWhitelist      []netip.Prefix
	countryWhitelist map[string]struct{}
	countryBlacklist map[string]struct{}
	resolver         CountryResolver
	clientIPStrat    ClientIPStrategy
	allowCache       *expirable.LRU[netip.Addr, allowEntry]
	metrics          *metrics
}

type clientAddress struct {
	addr netip.Addr
	log  *slog.Logger
}

type allowEntry struct {
	allowed     bool
	countryCode string
	decision    string
}

func (s *Service) Allow(req *http.Request) bool {
	host := req.Header.Get("X-Forwarded-Host")
	if host == "" {
		s.log.LogAttrs(req.Context(), slog.LevelDebug, "no hostname found in request")
		return false
	}

	log := s.log.With(slog.String("host", host))
	addr, ok := s.getClientAddr(req)
	if !ok {
		log.LogAttrs(req.Context(), slog.LevelDebug, "no client address found in request")
		return false
	}

	log = log.With(slog.String("addr", addr.String()))
	if entry, cached := s.getCachedEntry(addr); cached {
		log.LogAttrs(req.Context(), slog.LevelDebug, "cache hit", slog.Bool("allowed", entry.allowed))
		return entry.allowed
	}

	entry := s.allow(req.Context(), clientAddress{
		addr: addr,
		log:  log,
	})
	s.allowCache.Add(addr, entry)
	return entry.allowed
}

func (s *Service) Describe(descs chan<- *prometheus.Desc) {
	s.metrics.Describe(descs)
}

func (s *Service) Collect(metrics chan<- prometheus.Metric) {
	s.metrics.Collect(metrics)
}

func (s *Service) getClientAddr(req *http.Request) (netip.Addr, bool) {
	ip := s.clientIPStrat.GetClientIP(req)
	if ip == "" {
		return netip.Addr{}, false
	}
	addr, err := netip.ParseAddr(ip)
	return addr, err == nil
}

func (s *Service) getCachedEntry(addr netip.Addr) (allowEntry, bool) {
	if entry, cached := s.allowCache.Get(addr); cached {
		s.metrics.recordCacheHit()
		return entry, true
	}
	s.metrics.recordCacheMiss()
	return allowEntry{}, false
}

func (s *Service) allow(ctx context.Context, client clientAddress) allowEntry {
	if s.addrWhitelisted(ctx, client) {
		return allowEntry{
			allowed:  true,
			decision: "whitelisted",
		}
	}
	if s.allowPrivateAddr(ctx, client) {
		return allowEntry{
			allowed:  true,
			decision: "private_whitelisted",
		}
	}

	entry := s.allowCountry(ctx, client)
	if entry.countryCode != "" {
		s.metrics.recordCountryDecision(entry.countryCode, entry.decision)
		client.log.LogAttrs(ctx, slog.LevelInfo, "country decision",
			slog.String("country", entry.countryCode),
			slog.String("decision", entry.decision),
		)
	}
	return entry
}

func (s *Service) addrWhitelisted(ctx context.Context, client clientAddress) bool {
	for _, prefix := range s.ipWhitelist {
		if prefix.Contains(client.addr) {
			client.log.LogAttrs(ctx, slog.LevelDebug, "address whitelisted by prefix", slog.String("prefix", prefix.String()))
			return true
		}
	}
	return false
}

func (s *Service) allowPrivateAddr(ctx context.Context, client clientAddress) bool {
	if s.allowPrivate && client.addr.IsPrivate() {
		client.log.LogAttrs(ctx, slog.LevelDebug, "private address allowed")
		return true
	}
	return false
}

func (s *Service) allowCountry(ctx context.Context, client clientAddress) allowEntry {
	code, err := s.resolver.ResolveCountryCode(client.addr)
	if err != nil {
		client.log.LogAttrs(ctx, slog.LevelError, "unable to resolve country code", slog.String("error", err.Error()))
		return allowEntry{}
	}
	if code == "" {
		client.log.LogAttrs(ctx, slog.LevelDebug, "country code not found")
		return allowEntry{}
	}

	code = strings.ToLower(code)
	if _, ok := s.countryWhitelist[code]; ok {
		return allowEntry{
			allowed:     true,
			countryCode: code,
			decision:    "whitelisted",
		}
	}
	if _, ok := s.countryBlacklist[code]; ok {
		return allowEntry{
			countryCode: code,
			decision:    "blacklisted",
		}
	}
	return allowEntry{
		countryCode: code,
		decision:    "disallowed",
	}
}

func newMetrics() *metrics {
	return &metrics{
		countryDecisionCounter: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Namespace: "geoip",
				Name:      "country_decisions_total",
				Help:      "Total number of country decisions made, labeled by country code and decision.",
			},
			[]string{
				"country_code",
				"decision",
			},
		),
		cacheHitCounter: prometheus.NewCounter(
			prometheus.CounterOpts{
				Namespace: "geoip",
				Name:      "cache_hits_total",
				Help:      "Total number of cache hits.",
			},
		),
		cacheMissCounter: prometheus.NewCounter(
			prometheus.CounterOpts{
				Namespace: "geoip",
				Name:      "cache_misses_total",
				Help:      "Total number of cache misses.",
			},
		),
	}
}

type metrics struct {
	countryDecisionCounter *prometheus.CounterVec
	cacheHitCounter        prometheus.Counter
	cacheMissCounter       prometheus.Counter
}

func (m *metrics) recordCountryDecision(countryCode, decision string) {
	m.countryDecisionCounter.With(prometheus.Labels{
		"country_code": countryCode,
		"decision":     decision,
	}).Inc()
}

func (m *metrics) recordCacheHit() {
	m.cacheHitCounter.Inc()
}

func (m *metrics) recordCacheMiss() {
	m.cacheMissCounter.Inc()
}

func (m *metrics) Describe(descs chan<- *prometheus.Desc) {
	m.countryDecisionCounter.Describe(descs)
	m.cacheHitCounter.Describe(descs)
	m.cacheMissCounter.Describe(descs)
}

func (m *metrics) Collect(metrics chan<- prometheus.Metric) {
	m.countryDecisionCounter.Collect(metrics)
	m.cacheHitCounter.Collect(metrics)
	m.cacheMissCounter.Collect(metrics)
}
