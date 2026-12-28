package nat

import (
	"errors"
	"log"
	"net"
	"net/netip"
	"strings"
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
		if err != nil {
			t.Fatal(err)
		}
		for _, loopback := range []string{"127.0.0.1", "::1", "::ffff:127.0.0.1"} {
			if !empty.allows(netip.MustParseAddr(loopback)) {
				t.Errorf("empty allowIP must permit loopback %s", loopback)
			}
		}
		if empty.allows(netip.MustParseAddr("203.0.113.20")) {
			t.Error("empty allowIP must reject non-loopback sources (secure default)")
		}
		if empty.allows(netip.Addr{}) {
			t.Error("empty allowIP must reject an unknown source")
		}
	}
	all, err := parseEntryIPAllowlist([]string{"0.0.0.0/0", "::/0"})
	if err != nil {
		t.Fatal(err)
	}
	for _, src := range []string{"203.0.113.20", "2001:db8::1", "::ffff:198.51.100.4"} {
		if !all.allows(netip.MustParseAddr(src)) {
			t.Errorf("0.0.0.0/0 plus ::/0 must allow every source, rejected %s", src)
		}
	}
	for _, invalid := range []string{"", "localhost", "192.0.2.0/33", "127.0.0.1:8080"} {
		if got, err := parseEntryIPAllowlist([]string{"127.0.0.1", invalid}); err == nil || got != nil {
			t.Errorf("parseEntryIPAllowlist accepted invalid entry %q", invalid)
		}
	}
}

func TestEntryIPDeniedLogLimit(t *testing.T) {
	var limiter entryIPDeniedLog
	now := time.Unix(1, 0)
	first := netip.MustParseAddr("192.0.2.1")
	if !limiter.allow(first, now) || limiter.allow(first, now) {
		t.Fatal("the first rejection should be logged, but not retries from the same IP")
	}
	for i := 2; i <= entryIPDeniedLogLimit; i++ {
		src := netip.AddrFrom4([4]byte{192, 0, 2, byte(i)})
		if !limiter.allow(src, now) {
			t.Fatalf("new source %v should be logged before the limit", src)
		}
	}
	extra := netip.MustParseAddr("2001:db8::1")
	if limiter.allow(extra, now) {
		t.Fatal("logs must be capped even when the source keeps changing")
	}
	next := now.Add(entryIPDeniedLogWindow)
	if !limiter.allow(extra, next) || !limiter.allow(first, next) {
		t.Fatal("sources should be logged again in the next window")
	}
}

func TestDirectUDPSessionReportsNewVisitor(t *testing.T) {
	entry := &directUDPEntry{
		byAddr:   make(map[string]uint32),
		byID:     make(map[uint32]*net.UDPAddr),
		lastSeen: make(map[uint32]time.Time),
	}
	first := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 10001}
	second := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 2), Port: 10001}
	id, created := entry.sessionFor(first)
	if !created {
		t.Fatal("first packet from a visitor must create a session")
	}
	if got, created := entry.sessionFor(first); created || got != id {
		t.Fatalf("repeat packet: session=%d created=%t, want session=%d reused", got, created, id)
	}
	if got, created := entry.sessionFor(second); !created || got == id {
		t.Fatalf("second visitor: session=%d created=%t, want a distinct session", got, created)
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

func TestDirectEntryDeniedLog(t *testing.T) {
	var out syncBuffer
	previous := log.Writer()
	log.SetOutput(&out)
	defer log.SetOutput(previous)

	var open entryIPAllowlist
	open.warnEmptyAllowIP("tcp", net.ParseIP("127.0.0.1"))
	open.warnEmptyAllowIP("udp", net.IPv6loopback)
	limited := entryIPAllowlist{netip.MustParsePrefix("192.0.2.0/24")}
	limited.warnEmptyAllowIP("tcp", net.IPv4zero)
	if strings.Contains(out.String(), "empty allowIP") {
		t.Fatal("unexpected warning for restricted or loopback listener")
	}
	open.warnEmptyAllowIP("udp", net.IPv6unspecified)

	var denied entryIPDeniedLog
	denied.denied("udp", netip.MustParseAddr("192.0.2.31"))
	text := out.String()
	if !strings.Contains(text, "non-loopback udp") || !strings.Contains(text, "external clients will be REJECTED") || !strings.Contains(text, "entry denied") {
		t.Fatal("expected a listener warning and a denial")
	}
	if !strings.Contains(text, "source=192.0.2.31") || !strings.Contains(text, "reason=source IP not in outbound allowIP") {
		t.Fatal("denial must name the blocked source IP")
	}
}
