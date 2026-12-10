package nat

import (
	"fmt"
	"net/netip"
	"strings"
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
