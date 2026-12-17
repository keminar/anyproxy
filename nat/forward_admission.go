package nat

import "net"

// ForwardAdmission 是嵌入方可选的裸 TCP 入口准入回调，与 server.allowIP 叠加。
// sourceIP 只取真实 TCP 对端，不信任请求头。返回 false 时在创建 bridge 和
// 通知订阅方之前关闭连接。nil 保持独立部署的既有行为。
// 必须在启动服务前设置，运行期间不能修改；回调应快速返回且支持并发调用。
var ForwardAdmission func(sourceIP net.IP) bool

func forwardAdmissionAllowed(addr net.Addr) bool {
	if ForwardAdmission == nil {
		return true
	}
	peer, ok := addr.(*net.TCPAddr)
	if !ok || peer == nil || peer.IP == nil {
		return false
	}
	return ForwardAdmission(peer.IP)
}
