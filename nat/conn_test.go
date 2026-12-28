package nat

import (
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gorilla/websocket"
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

func TestClientIPOf(t *testing.T) {
	old := conf.RouterConfig()
	t.Cleanup(func() { conf.SetRouterConfig(old) })
	cfg := &conf.Router{Websocket: conf.Websocket{Server: conf.WsServer{
		AllowIP:            []string{"198.51.100.0/24", "2001:db8::/32", "10.0.0.0/8"},
		TrustedProxies:     []string{"127.0.0.1", "10.0.0.0/8"},
		TrustedProxySecret: "test-secret",
	}}}
	conf.SetRouterConfig(cfg)

	cases := []struct {
		name       string
		remoteAddr string
		secret     string
		realIP     []string
		wantIP     string
		fromProxy  bool
		allowed    bool
	}{
		{"direct ignores header", "203.0.113.7:443", "", []string{"198.51.100.9"}, "203.0.113.7", false, false},
		{"direct allowlisted", "198.51.100.9:443", "", nil, "198.51.100.9", false, true},
		{"untrusted loopback direct", "[::1]:443", "", []string{"198.51.100.9"}, "::1", false, true},
		{"trusted proxy uses IPv4", "127.0.0.1:443", "", []string{"198.51.100.9"}, "198.51.100.9", true, true},
		{"trusted proxy uses IPv6", "10.2.3.4:443", "", []string{"2001:db8::1"}, "2001:db8::1", true, true},
		{"trusted proxy with blocked client", "10.2.3.4:443", "", []string{"203.0.113.7"}, "203.0.113.7", true, false},
		{"trusted loopback proxy without header", "127.0.0.1:443", "", nil, "", true, false},
		{"trusted allowlisted proxy with malformed header", "10.2.3.4:443", "", []string{"invalid"}, "", true, false},
		{"trusted proxy with comma-separated header", "10.2.3.4:443", "", []string{"198.51.100.9, 203.0.113.7"}, "", true, false},
		{"trusted proxy with repeated header", "10.2.3.4:443", "", []string{"198.51.100.9", "203.0.113.7"}, "", true, false},
		{"proxied loopback does not get direct exemption", "10.2.3.4:443", "", []string{"127.0.0.1"}, "127.0.0.1", true, false},
		{"matching gateway secret", "203.0.113.7:443", "test-secret", []string{"198.51.100.9"}, "198.51.100.9", true, true},
		{"wrong gateway secret ignored", "203.0.113.7:443", "wrong", []string{"198.51.100.9"}, "203.0.113.7", false, false},
		{"matching gateway secret without header", "198.51.100.9:443", "test-secret", nil, "", true, false},
		{"matching gateway secret with malformed header", "198.51.100.9:443", "test-secret", []string{"invalid"}, "", true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/ws", nil)
			r.RemoteAddr = tc.remoteAddr
			r.Header.Set("X-Gateway-Secret", tc.secret)
			for _, ip := range tc.realIP {
				r.Header.Add("X-Real-IP", ip)
			}
			ip, fromProxy := clientIPOf(r)
			if ip != tc.wantIP || fromProxy != tc.fromProxy {
				t.Fatalf("clientIPOf = (%q, %t), want (%q, %t)", ip, fromProxy, tc.wantIP, tc.fromProxy)
			}
			if allowed := serverIPAllowedWithLoopback(ip, !fromProxy); allowed != tc.allowed {
				t.Fatalf("allowIP = %t, want %t", allowed, tc.allowed)
			}
			if !tc.allowed {
				w := httptest.NewRecorder()
				serveWs(nil, nil, w, r)
				if w.Code != http.StatusForbidden {
					t.Fatalf("serveWs status = %d, want %d", w.Code, http.StatusForbidden)
				}
			}
		})
	}

	// 不配置白名单时是安全默认: 仅放行回环来源, 非回环/未知来源一律拒绝。
	conf.SetRouterConfig(&conf.Router{})
	if serverIPAllowedWithLoopback("", false) {
		t.Fatal("no allowIP configured, but missing client IP was accepted")
	}
	if !serverIPAllowedWithLoopback("127.0.0.1", true) {
		t.Fatal("no allowIP configured, but loopback was rejected")
	}
	if serverIPAllowedWithLoopback("198.51.100.9", true) {
		t.Fatal("no allowIP configured, but a non-loopback IP was accepted")
	}

	// 不配置可信代理或网关密钥时，忽略代理请求头。
	r := httptest.NewRequest(http.MethodGet, "/ws", nil)
	r.RemoteAddr = "127.0.0.1:9000"
	r.Header.Set("X-Real-IP", "198.51.100.9")
	r.Header.Set("X-Gateway-Secret", "test-secret")
	if ip, fromProxy := clientIPOf(r); ip != "127.0.0.1" || fromProxy {
		t.Fatalf("no proxy configured: clientIPOf = (%q, %t)", ip, fromProxy)
	}
}

func TestServeWsDynamicCredentials(t *testing.T) {
	oldConfig, oldLookup := conf.RouterConfig(), AuthLookup
	t.Cleanup(func() {
		conf.SetRouterConfig(oldConfig)
		AuthLookup = oldLookup
	})
	conf.SetRouterConfig(&conf.Router{Websocket: conf.Websocket{Server: conf.WsServer{
		Users: []conf.ServerUser{{User: "u"}},
	}}})
	priv, pub, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name      string
		dynamic   bool
		account   conf.ServerUser
		pass      string
		key       string
		wantError string
	}{
		{name: "dynamic account without credentials", dynamic: true, wantError: "no credentials configured"},
		{name: "dynamic password", dynamic: true, account: conf.ServerUser{Pass: "test-password"}, pass: "test-password"},
		{name: "dynamic single key", dynamic: true, account: conf.ServerUser{Key: pub}, key: priv},
		{name: "dynamic key list", dynamic: true, account: conf.ServerUser{Keys: []string{pub}}, key: priv},
		{name: "legacy static handshake unchanged"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			AuthLookup = nil
			if tc.dynamic {
				AuthLookup = func(_, _ string) (conf.ServerUser, bool) { return tc.account, true }
			}
			done := make(chan struct{})
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				defer close(done)
				// 只跑鉴权阶段，客户端不会发送订阅帧。
				serveWs(nil, nil, w, r)
			}))
			defer srv.Close()
			c, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http"), nil)
			if err != nil {
				t.Fatalf("dial: %v", err)
			}
			defer func() {
				c.Close()
				<-done
			}()
			err = newClientHandler(c).auth("u", tc.pass, tc.key, "e@example.com", false, false)
			if tc.wantError != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantError) {
					t.Fatalf("auth = %v, want error containing %q", err, tc.wantError)
				}
			} else if err != nil {
				t.Fatalf("auth: %v", err)
			}
		})
	}
}
