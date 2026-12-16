package geoip

import (
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/hashicorp/golang-lru/v2/expirable"
	"github.com/jbub/geoip-forward-auth/internal/config"
	"github.com/jbub/geoip-forward-auth/internal/ipaddr"
)

func TestAllowCachesDenialWithoutCountryCode(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{
		{
			name: "no country code",
		},
		{
			name: "resolver error",
			err:  errors.New("database read error"),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resolver := &stubCountryResolver{
				err: tc.err,
			}
			svc := &Service{
				log:           slog.New(slog.NewJSONHandler(io.Discard, nil)),
				resolver:      resolver,
				clientIPStrat: ipaddr.NewRemoteAddrStrategy(),
				allowCache:    expirable.NewLRU[netip.Addr, allowEntry](10, nil, time.Hour),
				metrics:       newMetrics(),
			}

			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://auth/auth", nil)
			req.RemoteAddr = "203.0.113.7:1234"
			req.Header.Set("X-Forwarded-Host", "protected.example")

			if svc.Allow(req) {
				t.Fatal("Allow() allowed a request without a country code")
			}
			if svc.Allow(req) {
				t.Fatal("Allow() allowed a request with a cached denial")
			}
			if resolver.calls != 1 {
				t.Fatalf("resolver calls = %d, want 1", resolver.calls)
			}
		})
	}
}

type stubCountryResolver struct {
	err   error
	calls int
}

func (r *stubCountryResolver) ResolveCountryCode(_ netip.Addr) (string, error) {
	r.calls++
	return "", r.err
}

func TestForwardedIPRequiresTrustedPeer(t *testing.T) {
	for _, strategy := range []string{
		"depth",
		"pool",
	} {
		t.Run(strategy, func(t *testing.T) {
			strat, err := newClientIPStrategy(config.Config{
				ClientIPStrategy:      strategy,
				ClientIPStrategyDepth: 1,
				ClientIPStrategyPool: []string{
					"172.30.0.2",
				},
				TrustedProxies: []string{
					"172.30.0.2/32",
					"2001:db8::2/128",
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			svc := &Service{
				log: slog.New(slog.NewJSONHandler(io.Discard, nil)),
				ipWhitelist: []netip.Prefix{
					netip.MustParsePrefix("203.0.113.7/32"),
				},
				clientIPStrat: strat,
				allowCache:    expirable.NewLRU[netip.Addr, allowEntry](10, nil, time.Hour),
				metrics:       newMetrics(),
			}
			// Warm the cache before checking untrusted peers.
			for _, tc := range []struct {
				peer string
				want bool
			}{
				{
					peer: "172.30.0.2:1234",
					want: true,
				},
				{
					peer: "[2001:db8::2]:1234",
					want: true,
				},
				{
					peer: "[::ffff:172.30.0.2]:1234",
					want: true,
				},
				{
					peer: "198.51.100.10:1234",
					want: false,
				},
				{
					peer: "172.30.0.3:1234",
					want: false,
				},
				{
					peer: "[2001:db8::3]:1234",
					want: false,
				},
				{
					peer: "172.30.0.2",
					want: false,
				},
				{
					peer: "proxy.example:1234",
					want: false,
				},
				{
					peer: "[2001:db8::2%eth0]:1234",
					want: false,
				},
			} {
				t.Run(tc.peer, func(t *testing.T) {
					req := httptest.NewRequest(http.MethodGet, "http://auth/auth", nil)
					req.RemoteAddr = tc.peer
					req.Header.Set("X-Forwarded-Host", "protected.example")
					req.Header.Set("X-Forwarded-For", "203.0.113.7")
					if got := svc.Allow(req); got != tc.want {
						t.Fatalf("Allow() = %v, want %v", got, tc.want)
					}
				})
			}
		})
	}
}

func TestHeaderStrategiesRejectInvalidProxyConfiguration(t *testing.T) {
	for _, strategy := range []string{
		"depth",
		"pool",
	} {
		for _, proxies := range [][]string{
			nil,
			{
				"",
			},
			{
				"172.30.0.2",
			},
			{
				"bad/32",
			},
			{
				"172.30.0.2/32",
				"bad",
			},
		} {
			_, err := newClientIPStrategy(config.Config{
				ClientIPStrategy:      strategy,
				ClientIPStrategyDepth: 1,
				ClientIPStrategyPool: []string{
					"172.30.0.2",
				},
				TrustedProxies: proxies,
			})
			if err == nil {
				t.Errorf("%s accepted trusted proxies %q", strategy, proxies)
			}
		}
	}
}

func TestRemoteAddrDoesNotRequireProxyTrust(t *testing.T) {
	strat, err := newClientIPStrategy(config.Config{
		ClientIPStrategy: "remote-addr",
	})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "http://auth/auth", nil)
	req.RemoteAddr = "198.51.100.10:1234"
	req.Header.Set("X-Forwarded-For", "203.0.113.7")
	if got := strat.GetClientIP(req); got != "198.51.100.10" {
		t.Fatalf("GetClientIP() = %q", got)
	}
}
