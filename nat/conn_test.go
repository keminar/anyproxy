package nat

import (
	"net"
	"net/http"
	"testing"

	"github.com/keminar/anyproxy/utils/conf"
)

// TestIPInCIDR allowIP 的匹配必须对 IPv6 成立, 且不受书写形式影响。
//
// 同一个 IPv6 地址有多种合法写法(大小写、是否压缩零段), 早先单 IP 分支比的是
// ip.String() == cidr, 而 String() 只产出规范形式 —— 配置里写 2001:0DB8::1 就会
// 匹配不上, 现象是白名单"配了却不生效", 且只在 IPv6 下出现(IPv4 写法唯一)。
func TestIPInCIDR(t *testing.T) {
	cases := []struct {
		name  string
		ip    string
		entry string
		want  bool
	}{
		{"ipv4 单地址", "192.0.2.10", "192.0.2.10", true},
		{"ipv4 不匹配", "192.0.2.11", "192.0.2.10", false},
		{"ipv4 网段", "172.17.0.9", "172.17.0.0/16", true},
		{"ipv4 网段外", "172.18.0.9", "172.17.0.0/16", false},

		{"ipv6 单地址", "2001:db8::1", "2001:db8::1", true},
		{"ipv6 单地址-大写", "2001:db8::1", "2001:0DB8::1", true},
		{"ipv6 单地址-未压缩", "2001:db8::1", "2001:db8:0:0:0:0:0:1", true},
		{"ipv6 不匹配", "2001:db8::2", "2001:db8::1", false},
		{"ipv6 网段", "2001:db8::1234", "2001:db8::/32", true},
		{"ipv6 网段外", "100::1", "2001:db8::/32", false},

		{"非法条目不放行", "192.0.2.10", "not-an-ip", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ip := net.ParseIP(c.ip)
			if ip == nil {
				t.Fatalf("bad test ip %q", c.ip)
			}
			if got := ipInCIDR(ip, c.entry); got != c.want {
				t.Fatalf("ipInCIDR(%s, %s) = %v, want %v", c.ip, c.entry, got, c.want)
			}
		})
	}
}

// TestEmptySubscribeAllowed 一条没有 subscribe 头部规则的连接, 只在它确实有事可干
// (转发目标/直连/接收文件三者之一)时才该被放行, 三者都没有的纯陪跑连接必须拒绝
// ——不然服务端也没法把它路由给任何请求方, 白占一个 hub 位置。
func TestEmptySubscribeAllowed(t *testing.T) {
	old := conf.RouterConfig()
	t.Cleanup(func() { conf.SetRouterConfig(old) })
	conf.SetRouterConfig(&conf.Router{Websocket: conf.Websocket{Server: conf.WsServer{
		Forward: []conf.ServerForward{{Listen: ":2222", Email: "forward-target@example.com"}},
	}}})

	cases := []struct {
		name       string
		user       AuthMessage
		wantOK     bool
		wantReason string
	}{
		{"forward target", AuthMessage{Email: "forward-target@example.com"}, true, "forward"},
		{"direct", AuthMessage{Email: "someone@example.com", Direct: true}, true, "direct"},
		{"receive", AuthMessage{Email: "someone@example.com", Receive: true}, true, "receive"},
		{"nothing configured", AuthMessage{Email: "someone@example.com"}, false, ""},
		{"forward rule exists but different email", AuthMessage{Email: "not-forward@example.com"}, false, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			reason, ok := emptySubscribeAllowed(c.user)
			if ok != c.wantOK {
				t.Fatalf("ok = %v, want %v", ok, c.wantOK)
			}
			if ok && reason != c.wantReason {
				t.Fatalf("reason = %q, want %q", reason, c.wantReason)
			}
		})
	}
}

// TestClientIPOf clientIPOf 是 allowIP 白名单与连接事件来源 IP 的唯一取值口径:
// 直连时头部一律不信; 只有对端显式配置进 trustedProxies 才认 X-Real-IP, 且该头
// 必须由代理覆盖写入(nginx: proxy_set_header X-Real-IP $remote_addr;)。
func TestClientIPOf(t *testing.T) {
	old := conf.RouterConfig()
	t.Cleanup(func() { conf.SetRouterConfig(old) })
	conf.SetRouterConfig(&conf.Router{Websocket: conf.Websocket{Server: conf.WsServer{
		TrustedProxies: []string{"127.0.0.1", "10.0.0.0/8"},
	}}})

	cases := []struct {
		name       string
		remoteAddr string
		realIP     string
		want       string
	}{
		// 直连: 客户端自己填的 X-Real-IP 是伪造, 不信
		{"direct connection ignores header", "203.0.113.7:443", "1.2.3.4", "203.0.113.7"},
		{"direct connection without header", "203.0.113.7:443", "", "203.0.113.7"},
		// 可信代理: 认覆盖写入的头
		{"trusted proxy uses X-Real-IP", "10.2.3.4:5555", "198.51.100.9", "198.51.100.9"},
		{"trusted proxy ipv6 client", "10.2.3.4:5555", "2001:db8::1", "2001:db8::1"},
		// 头缺失/是垃圾值: 退回对端地址, 宁可记成代理 IP 也不记错值
		{"trusted proxy without header falls back to peer", "10.2.3.4:5555", "", "10.2.3.4"},
		{"trusted proxy with garbage header falls back", "10.2.3.4:5555", "not-an-ip", "10.2.3.4"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r, _ := http.NewRequest(http.MethodGet, "/", nil)
			r.RemoteAddr = c.remoteAddr
			if c.realIP != "" {
				r.Header.Set("X-Real-IP", c.realIP)
			}
			if got := clientIPOf(r); got != c.want {
				t.Fatalf("clientIPOf(addr=%s, xri=%q) = %s, want %s", c.remoteAddr, c.realIP, got, c.want)
			}
		})
	}

	// trustedProxies 留空: 头一律不信, 即使对端是本机回环 —— 本机任何进程都能
	// 连上来伪造 X-Real-IP, 所以回环不隐式可信, 必须显式配置。
	conf.SetRouterConfig(&conf.Router{Websocket: conf.Websocket{Server: conf.WsServer{}}})
	r, _ := http.NewRequest(http.MethodGet, "/", nil)
	r.RemoteAddr = "127.0.0.1:9000"
	r.Header.Set("X-Real-IP", "6.6.6.6")
	if got := clientIPOf(r); got != "127.0.0.1" {
		t.Fatalf("empty trusted list: clientIPOf = %s, want 127.0.0.1", got)
	}
}

// TestClientIPOfSecret 网关密钥通道: 请求头 X-Gateway-Secret 与服务端配置一致
// (constant-time 比较)时, 即使对端不在 trustedProxies 里也信任 X-Real-IP ——
// 适合代理 IP 不可控(云 LB/容器)的场景。未配置密钥时通道必须关闭, 头一律不信。
func TestClientIPOfSecret(t *testing.T) {
	old := conf.RouterConfig()
	t.Cleanup(func() { conf.SetRouterConfig(old) })
	conf.SetRouterConfig(&conf.Router{Websocket: conf.Websocket{Server: conf.WsServer{
		TrustedProxySecret: "gateway-secret-1",
	}}})

	cases := []struct {
		name       string
		remoteAddr string
		secret     string
		realIP     string
		want       string
	}{
		// 密钥正确: 直连对端也认头
		{"correct secret trusts X-Real-IP", "203.0.113.7:443", "gateway-secret-1", "198.51.100.9", "198.51.100.9"},
		// 密钥错/缺失: 直连对端不认头
		{"wrong secret ignored", "203.0.113.7:443", "nope", "198.51.100.9", "203.0.113.7"},
		{"missing secret ignored", "203.0.113.7:443", "", "198.51.100.9", "203.0.113.7"},
		// 头里的 IP 是垃圾值: 退回对端, 宁可记成代理 IP 也不记错值
		{"correct secret with garbage X-Real-IP falls back", "203.0.113.7:443", "gateway-secret-1", "not-an-ip", "203.0.113.7"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r, _ := http.NewRequest(http.MethodGet, "/", nil)
			r.RemoteAddr = c.remoteAddr
			if c.secret != "" {
				r.Header.Set("X-Gateway-Secret", c.secret)
			}
			if c.realIP != "" {
				r.Header.Set("X-Real-IP", c.realIP)
			}
			if got := clientIPOf(r); got != c.want {
				t.Fatalf("clientIPOf(addr=%s, secret=%q, xri=%q) = %s, want %s", c.remoteAddr, c.secret, c.realIP, got, c.want)
			}
		})
	}

	// 服务端未配置密钥: 通道关闭, 即使客户端带了同名头也不认
	conf.SetRouterConfig(&conf.Router{Websocket: conf.Websocket{Server: conf.WsServer{}}})
	r, _ := http.NewRequest(http.MethodGet, "/", nil)
	r.RemoteAddr = "203.0.113.7:443"
	r.Header.Set("X-Gateway-Secret", "gateway-secret-1")
	r.Header.Set("X-Real-IP", "198.51.100.9")
	if got := clientIPOf(r); got != "203.0.113.7" {
		t.Fatalf("unconfigured secret: clientIPOf = %s, want 203.0.113.7", got)
	}
}
