package nat

import (
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestEntryIPAllowlist(t *testing.T) {
	list, err := parseEntryIPAllowlist([]string{" 127.0.0.1 ", "::1", "192.0.2.17/24", "2001:db8::/48", "::ffff:198.51.100.0/120"})
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		src  string
		want bool
	}{
		{"127.0.0.1", true},
		{"127.0.0.2", false},
		{"::1", true},
		{"::ffff:127.0.0.1", true},
		{"192.0.2.25", true},
		{"192.0.3.25", false},
		{"2001:db8::1", true},
		{"2001:db8:1::1", false},
		{"198.51.100.4", true},
	} {
		if got := list.allows(netip.MustParseAddr(tt.src)); got != tt.want {
			t.Errorf("allows(%s) = %t, want %t", tt.src, got, tt.want)
		}
	}
	for _, entries := range [][]string{nil, {}} {
		empty, err := parseEntryIPAllowlist(entries)
		if err != nil || !empty.allows(netip.MustParseAddr("203.0.113.20")) {
			t.Fatalf("omitted or empty allowIP must not restrict: %v", err)
		}
	}
	for _, invalid := range []string{"", "localhost", "192.0.2.0/33", "127.0.0.1:8080"} {
		if got, err := parseEntryIPAllowlist([]string{"127.0.0.1", invalid}); err == nil || got != nil {
			t.Errorf("parseEntryIPAllowlist accepted invalid entry %q", invalid)
		}
	}
}

func TestDirectUDPEntryAllowIP(t *testing.T) {
	for _, tt := range []struct {
		name    string
		entries []string
		want    int
	}{
		{"omitted", nil, 1},
		{"allowed", []string{"127.0.0.1"}, 1},
		{"denied", []string{"192.0.2.0/24"}, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			list, err := parseEntryIPAllowlist(tt.entries)
			if err != nil {
				t.Fatal(err)
			}
			listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			client, err := net.DialUDP("udp4", nil, listener.LocalAddr().(*net.UDPAddr))
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			if _, err := client.Write([]byte("test")); err != nil {
				t.Fatal(err)
			}
			if err := listener.SetReadDeadline(time.Now().Add(200 * time.Millisecond)); err != nil {
				t.Fatal(err)
			}
			entry := &directUDPEntry{peer: &directPeer{}, conn: listener, allowIP: list,
				byAddr: make(map[string]uint32), byID: make(map[uint32]*net.UDPAddr), lastSeen: make(map[uint32]time.Time)}
			calls := 0
			entry.pump(func() (*directSession, error) {
				calls++
				_ = listener.Close()
				return nil, errors.New("test session not available")
			})
			if calls != tt.want || len(entry.byAddr) != tt.want {
				t.Fatalf("session lookups = %d, allocated = %d, want both %d", calls, len(entry.byAddr), tt.want)
			}
		})
	}
}
