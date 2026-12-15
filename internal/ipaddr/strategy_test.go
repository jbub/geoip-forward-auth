package ipaddr

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestTrustedProxyHeaderSelection(t *testing.T) {
	depth, err := NewDepthStrategy(2, []string{" 172.30.0.0/29 "})
	if err != nil {
		t.Fatal(err)
	}
	pool, err := NewPoolStrategy([]string{
		"172.30.0.2",
		" 192.0.2.0/24 ",
		"2001:db8:1::/48",
		"2001:db8:2::1",
	}, []string{
		"172.30.0.0/29",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		getIP  func(*http.Request) string
		header string
		want   string
	}{
		{"depth", depth.GetClientIP, "198.51.100.1, 203.0.113.7, 172.30.0.2", "203.0.113.7"},
		{"depth missing", depth.GetClientIP, "", ""},
		{"depth short", depth.GetClientIP, "203.0.113.7", ""},
		{"pool", pool.GetClientIP, "198.51.100.1, 203.0.113.7, 172.30.0.2", "203.0.113.7"},
		{"pool CIDRs", pool.GetClientIP, "198.51.100.1, 2001:db8:3::7, 192.0.2.99, 2001:db8:1::7, 172.30.0.2", "2001:db8:3::7"},
		{"pool IPv6 address", pool.GetClientIP, "203.0.113.7, 2001:db8:2:0:0:0:0:1", "203.0.113.7"},
		{"pool missing", pool.GetClientIP, "", ""},
		{"pool exhausted", pool.GetClientIP, "192.0.2.99, 172.30.0.2", ""},
		{"pool invalid header entry", pool.GetClientIP, "203.0.113.7, invalid, 172.30.0.2", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", "http://auth/auth", nil)
			req.RemoteAddr = "172.30.0.2:1234"
			req.Header.Set("X-Forwarded-For", tc.header)
			if got := tc.getIP(req); got != tc.want {
				t.Fatalf("GetClientIP() = %q, want %q", got, tc.want)
			}
		})
	}
	if _, err := NewDepthStrategy(0, []string{"172.30.0.2/32"}); err == nil {
		t.Fatal("zero depth accepted")
	}
}

func TestPoolRejectsInvalidEntries(t *testing.T) {
	for _, entry := range []string{
		"invalid",
		"192.0.2.0/33",
		"2001:db8::1%eth0",
	} {
		_, err := NewPoolStrategy([]string{
			entry,
		}, []string{
			"172.30.0.0/29",
		})
		if err == nil {
			t.Errorf("pool accepted invalid entry %q", entry)
		}
	}
}
