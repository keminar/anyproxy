//go:build linux

package proto

import (
	"errors"
	"net"
	"testing"

	"github.com/keminar/anyproxy/utils/conf"
)

func TestLocalInterfaceSource(t *testing.T) {
	lookup := func() ([]net.Addr, error) {
		return []net.Addr{
			&net.IPNet{IP: net.ParseIP("192.168.1.10"), Mask: net.CIDRMask(24, 32)},
			&net.IPNet{IP: net.ParseIP("2001:db8::10"), Mask: net.CIDRMask(64, 128)},
			&net.IPNet{IP: net.ParseIP("fe80::10"), Mask: net.CIDRMask(64, 128)},
		}, nil
	}
	for source, want := range map[string]bool{
		"192.168.1.10":           true,
		"::ffff:192.168.1.10":    true,
		"192.168.1.11":           false,
		"2001:0db8:0:0:0:0:0:10": true,
		"2001:db8::11":           false,
		"fe80::10%eth0":          true,
		"203.0.113.7":            false,
		"0.0.0.0":                false,
		"::":                     false,
		"invalid":                false,
	} {
		if got := localInterfaceSource(source, lookup); got != want {
			t.Errorf("localInterfaceSource(%q) = %v, want %v", source, got, want)
		}
	}
	failed := func() ([]net.Addr, error) { return nil, errors.New("enumeration failed") }
	if localInterfaceSource("192.168.1.10", failed) {
		t.Fatal("interface enumeration failure must not grant access")
	}
	// No cached exemption survives address removal.
	empty := func() ([]net.Addr, error) { return nil, nil }
	if localInterfaceSource("192.168.1.10", empty) {
		t.Fatal("removed address must not grant access")
	}
}

func TestAuthorizeIngressLocalInterfaces(t *testing.T) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, addr := range addrs {
		network, ok := addr.(*net.IPNet)
		if !ok || network.IP.IsUnspecified() || network.IP.IsMulticast() {
			continue
		}
		s := &tunnel{req: &Request{}, inboundIP: network.IP.String()}
		for _, cfg := range []*conf.Router{{}, {AllowIP: []string{"192.0.2.0/24"}}} {
			if err := s.authorizeIngress(cfg, conf.Host{}); err != nil {
				t.Errorf("local interface %s should be exempt: %v", network.IP, err)
			}
		}
	}
}
