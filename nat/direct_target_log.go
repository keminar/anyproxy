package nat

import (
	"fmt"
	"log"
	"net"
	"net/netip"

	"github.com/keminar/anyproxy/utils/trace"
)

// 仅在身份验证成功后使用 email。经 VPS 中继时 socket IP 是 VPS，不能冒充 A 的公网 IP。
func directTargetLog(email, vpsEmail string, remote net.Addr, tag, target, result, reason string) string {
	ip := "unknown"
	if remote != nil {
		if host, _, err := net.SplitHostPort(remote.String()); err == nil {
			ip = host
		}
	}
	_, port, _ := net.SplitHostPort(target)
	return fmt.Sprintf("nat direct target email=%q transport_ip=%q tag=%q target=%q port=%q result=%q reason=%q vps_email=%q", email, ip, tag, target, port, result, reason, vpsEmail)
}

// 只将当前 UDP 来源与本次中继会话的端点关联。端点不匹配时保留空值，避免把信令
// 里选中的 VPS 记成实际传输来源。这一判断只用于日志。
func (dc *directConn) transportVPSEmail(remote net.Addr) string {
	addr, ok := remote.(*net.UDPAddr)
	if !ok || addr == nil || dc.vpsEmail == "" {
		return ""
	}
	observed := addr.AddrPort()
	for _, candidate := range dc.vpsEndpoints {
		endpoint, err := netip.ParseAddrPort(candidate.Addr)
		if err == nil && endpoint.Port() == observed.Port() && endpoint.Addr().Unmap() == observed.Addr().Unmap() {
			return dc.vpsEmail
		}
	}
	return ""
}

func (dc *directConn) logTarget(id uint, remote net.Addr, tag, target, result, reason string) {
	log.Println(trace.ID(id), directTargetLog(dc.email, dc.transportVPSEmail(remote), remote, tag, target, result, reason))
}
