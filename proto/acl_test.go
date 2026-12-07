package proto

import (
	"testing"

	"github.com/keminar/anyproxy/utils/conf"
)

func TestAuthorizeIngress(t *testing.T) {
	cfg := &conf.Router{AllowIP: []string{"192.0.2.0/24"}}
	host := conf.Host{AllowIP: []string{"198.51.100.10"}}
	for ip, allowed := range map[string]bool{
		"192.0.2.15":    true,
		"198.51.100.10": true,
		"203.0.113.7":   false,
		"127.0.0.1":     true,
	} {
		tunnel := &tunnel{req: &Request{}, inboundIP: ip}
		if err := tunnel.authorizeIngress(cfg, host); (err == nil) != allowed {
			t.Errorf("authorizeIngress(%s) = %v; want allowed = %t", ip, err, allowed)
		}
	}
}

func TestDirectAddressAppliesDestinationPolicy(t *testing.T) {
	cfg := &conf.Router{Hosts: []conf.Host{
		{Name: "allowed.example", Target: "local"},
		{Name: "192.0.2.5", Target: "deny"},
		{Name: "2001:0DB8:0:0:0:0:0:5", Target: "deny"},
	}}
	// No outbound socket is opened. Supply the resolved address directly.
	s := &tunnel{req: &Request{}}
	for _, ip := range []string{"192.0.2.5", "::ffff:192.0.2.5", "2001:db8::5"} {
		if _, addr, err := s.directAddress(cfg, "allowed.example", ip, 80); err == nil || addr != "" {
			t.Errorf("blocked destination %s produced address %q, err = %v", ip, addr, err)
		}
	}
}
