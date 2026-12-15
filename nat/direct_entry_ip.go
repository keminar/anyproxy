package nat

import (
	"fmt"
	"log"
	"net"
	"net/netip"
	"strings"
	"time"
)

// entryIPAllowlist is compiled once per listener rule and shared by TCP and UDP.
type entryIPAllowlist []netip.Prefix

func parseEntryIPAllowlist(entries []string) (entryIPAllowlist, error) {
	var list entryIPAllowlist
	for _, entry := range entries {
		value := strings.TrimSpace(entry)
		if ip, err := netip.ParseAddr(value); err == nil && ip.Zone() == "" {
			ip = ip.Unmap()
			list = append(list, netip.PrefixFrom(ip, ip.BitLen()))
			continue
		}
		p, err := netip.ParsePrefix(value)
		if err != nil {
			return nil, fmt.Errorf("invalid allowIP entry %q: expected an IP address or CIDR", entry)
		}
		// Treat IPv4-mapped IPv6 CIDRs as IPv4 when wholly inside ::ffff:0:0/96.
		if p.Addr().Is4In6() && p.Bits() >= 96 {
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		list = append(list, p.Masked())
	}
	return list, nil
}

func (list entryIPAllowlist) allows(src netip.Addr) bool {
	if len(list) == 0 {
		return true
	}
	src = src.WithZone("").Unmap()
	for _, prefix := range list {
		if prefix.Contains(src) {
			return true
		}
	}
	return false
}

const (
	entryIPDeniedLogWindow = 10 * time.Second
	entryIPDeniedLogLimit  = 64
)

// Each listener loop owns its logger. Deduplicate retries and cap the number of
// logged sources per window so even UDP with changing source IPs cannot flood it.
type entryIPDeniedLog struct {
	until time.Time
	seen  map[netip.Addr]struct{}
}

func (l *entryIPDeniedLog) allow(src netip.Addr, now time.Time) bool {
	if !now.Before(l.until) {
		clear(l.seen)
		l.until = now.Add(entryIPDeniedLogWindow)
	}
	if _, ok := l.seen[src]; ok || len(l.seen) >= entryIPDeniedLogLimit {
		return false
	}
	if l.seen == nil {
		l.seen = make(map[netip.Addr]struct{})
	}
	l.seen[src] = struct{}{}
	return true
}

func (l *entryIPDeniedLog) denied(protocol string, src netip.Addr) {
	if l.allow(src.WithZone("").Unmap(), time.Now()) {
		log.Printf("nat direct entry denied: protocol=%s reason=source IP not in outbound allowIP", protocol)
	}
}

// Check the actual bound IP, including wildcard binds and resolved hostnames.
func (list entryIPAllowlist) warnIfOpen(protocol string, ip net.IP) {
	if len(list) == 0 && !ip.IsLoopback() {
		log.Printf("warning: non-loopback %s direct listener has no source restriction; configure direct.rules[].allowIP or bind to loopback", protocol)
	}
}
