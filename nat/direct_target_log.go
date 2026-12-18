package nat

import (
	"fmt"
	"github.com/keminar/anyproxy/utils/trace"
	"log"
	"net"
)

// 仅在身份验证成功后使用 email。经 VPS 中继时 socket IP 是 VPS，不能冒充 A 的公网 IP。
func directTargetLog(email string, remote net.Addr, tag, target, result, reason string) string {
	ip := "unknown"
	if remote != nil {
		if host, _, err := net.SplitHostPort(remote.String()); err == nil {
			ip = host
		}
	}
	_, port, _ := net.SplitHostPort(target)
	return fmt.Sprintf("nat direct target email=%q transport_ip=%q tag=%q target=%q port=%q result=%q reason=%q", email, ip, tag, target, port, result, reason)
}

func logDirectTarget(id uint, email string, remote net.Addr, tag, target, result, reason string) {
	log.Println(trace.ID(id), directTargetLog(email, remote, tag, target, result, reason))
}
