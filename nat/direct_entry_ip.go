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
// An empty list is a secure default: only loopback sources are permitted, the
// same rule as websocket.server.allowIP. To allow every source configure the
// CIDRs 0.0.0.0/0 (IPv4) plus ::/0 (IPv6); a bare 0.0.0.0 is an exact single-IP
// match and rejects everything.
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
	src = src.WithZone("").Unmap()
	if len(list) == 0 {
		return src.IsLoopback()
	}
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
	src = src.WithZone("").Unmap()
	if !l.allow(src, time.Now()) {
		return
	}
	// 写出实际被拒的源 IP：它就是访问本机 direct.rules[].listen 的那一端，
	// 通常是本机/局域网地址，排障时必须能直接对照 allowIP 名单。
	log.Printf("nat direct entry denied: protocol=%s source=%s reason=source IP not in outbound allowIP", protocol, src)
}

// warnEmptyAllowIP 在监听绑非回环地址、allowIP 却为空时提醒: 安全默认只放行
// 回环, 外部客户端会被拒。配了 allowIP 或只绑回环都不打, 免得正常配置刷屏。
// 检查实际绑定的 IP, 覆盖通配地址与解析出来的主机名。
func (list entryIPAllowlist) warnEmptyAllowIP(protocol string, ip net.IP) {
	if len(list) == 0 && !ip.IsLoopback() {
		log.Printf("warning: non-loopback %s direct listener has empty allowIP; only loopback sources are permitted and external clients will be REJECTED (secure default); configure direct.rules[].allowIP to admit them (0.0.0.0/0 plus ::/0 allows all), or bind to loopback", protocol)
	}
}
