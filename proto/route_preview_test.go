package proto

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/keminar/anyproxy/config"
	"github.com/keminar/anyproxy/utils/cache"
	"github.com/keminar/anyproxy/utils/conf"
)

func TestPreviewHTTPSUsesLiveConnectRules(t *testing.T) {
	original := conf.RouterConfig()
	oldProxy := config.ProxyCmdline
	t.Cleanup(func() {
		conf.SetRouterConfig(original)
		config.ProxyCmdline = oldProxy
	})
	config.ProxyCmdline = ""
	cfg := &conf.Router{
		Default: conf.Default{Target: "remote", DNS: "remote", Proxy: "socks5://upstream.test:1080", TCPTarget: "deny"},
		Hosts: []conf.Host{
			{Name: "direct.test", Target: "local", IP: "203.0.113.10", Port: []conf.PortMap{{From: 8443, To: 444}}},
			{Name: "deny.test", Target: "deny"},
			{Name: "Case.test", Target: "deny"},
			{Name: "auto.test", Target: "auto", IP: "203.0.113.10"},
			{Name: "hidden.test", IP: "203.0.113.9"},
			{Name: "203.0.113.9", Target: "deny"},
			{Name: "multi.test", Proxy: "socks5://a.test:1080, http://secret@b.test:80 deny"},
		},
		ProxyLabels: map[string]string{"socks5://upstream.test:1080": "办公出口"},
	}
	conf.SetRouterConfig(cfg)
	for _, want := range []struct {
		target  string
		kind    string
		proxies []string
	}{
		{"via.test", "proxy", []string{"办公出口 (socks5://upstream.test:1080)"}},
		{"direct.test:8443", "direct", nil},
		{"deny.test", "deny", nil},
		{"Case.test", "deny", nil},
		{"hidden.test", "deny", nil},
		{"multi.test", "candidates", []string{"socks5://a.test:1080"}},
		{"auto.test", "auto", []string{"办公出口 (socks5://upstream.test:1080)"}},
		{"https://via.test", "invalid", nil},
	} {
		result := PreviewHTTPS(context.Background(), want.target)
		if result.Kind != want.kind || !reflect.DeepEqual(result.Proxies, want.proxies) {
			t.Errorf("PreviewHTTPS(%q) = %+v", want.target, result)
		}
		if want.target == "direct.test:8443" && result.Port != 444 {
			t.Errorf("custom port lost: %+v", result)
		}
	}
	// auto respects a cached direct failure without issuing a new connection.
	cache.ResolveLookup.Store("recent-failure.invalid", "203.0.113.10", cache.StateFail, time.Minute)
	next := *cfg
	next.Default = conf.Default{Target: "auto", Proxy: "socks5://upstream.test:1080"}
	conf.SetRouterConfig(&next)
	if got := PreviewHTTPS(context.Background(), "recent-failure.invalid"); got.Kind != "proxy" {
		t.Fatalf("cached auto fallback: %+v", got)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got := PreviewHTTPS(ctx, "unknown-route-test.invalid"); got.Kind != "timeout" {
		t.Fatalf("cancelled lookup: %+v", got)
	}
}

func TestPreviewRouteUsesSchemeAndPort(t *testing.T) {
	original := conf.RouterConfig()
	oldProxy := config.ProxyCmdline
	t.Cleanup(func() {
		conf.SetRouterConfig(original)
		config.ProxyCmdline = oldProxy
	})
	config.ProxyCmdline = ""
	conf.SetRouterConfig(&conf.Router{
		Default: conf.Default{Target: "localport", DNS: "remote", Proxy: "socks5://upstream.test:1080", LocalPort: []int{80, 8080}},
		Hosts:   []conf.Host{{Name: "same.test", IP: "203.0.113.10", Port: []conf.PortMap{{From: 8080, To: 8181}}}},
	})
	for _, tc := range []struct {
		target, protocol, kind string
		port                   uint16
	}{
		{"http://same.test", "http", "direct", 80},
		{"https://same.test", "https", "proxy", 443},
		{"http://same.test:8080", "http", "direct", 8181},
		{"https://same.test:80", "https", "direct", 80},
		{"same.test", "https", "proxy", 443},
		{"same.test:80", "https", "direct", 80},
		{"http://same.test:0", "http", "invalid", 0},
		{"https://same.test/private", "https", "invalid", 0},
		{"ftp://same.test", "", "invalid", 0},
	} {
		got := PreviewRoute(context.Background(), tc.target)
		if got.Protocol != tc.protocol || got.Kind != tc.kind || got.Port != tc.port {
			t.Errorf("PreviewRoute(%q) = %+v, want %s %s port %d", tc.target, got, tc.protocol, tc.kind, tc.port)
		}
	}
}
