package nat

import (
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/keminar/anyproxy/config"
	"github.com/keminar/anyproxy/utils/conf"
)

// 这些用例覆盖直连的数据路径与准入判断, 但绕开 websocket 信令: 信令只负责把
// "端点/指纹/凭证"送到对面, 用例里直接把这几个值交给对应方法即可。
//
// 全部走 IPv6 回环(::1)。回环上没有防火墙也没有 NAT, 所以这里验证不了打洞本身,
// 只验证"拿到端点之后能不能真的把字节送到内网目标"。

// echoTarget 起一个把收到内容原样回写的 TCP 服务, 模拟 C 的内网目标。
func echoTarget(t *testing.T) (addr string, stop func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo target: %v", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				io.Copy(c, c)
			}()
		}
	}()
	return ln.Addr().String(), func() { ln.Close() }
}

// newAcceptPeer 起一个开了 direct.accept 的 C 侧 directPeer。
func newAcceptPeer(t *testing.T, forward map[string]string) *directPeer {
	t.Helper()
	d := newDirectPeer("test-c", conf.WsClient{}, forward)
	if err := d.ensureAccept(); err != nil {
		// 环境没有可用 IPv6 时直接跳过, 而不是判失败: 这套机制本来就以 IPv6 为前提。
		t.Skipf("cannot start ipv6 quic listener (no usable IPv6 here?): %v", err)
	}
	t.Cleanup(func() {
		if ln := d.acceptListener(); ln != nil {
			ln.Close()
		}
	})
	return d
}

// issueTestProofToken models an authenticated broker handoff without WS/network signalling.
func issueTestProofToken(target *directPeer, token, tag, sourceEmail string) {
	carrier := target.client()
	if carrier == nil {
		carrier = &Client{Email: "c@example.com"}
		target.setClient(carrier)
	}
	target.tokens.putEntry(token, directTokenEntry{tag: tag, email: sourceEmail, client: carrier})
}

func issueTestDataToken(target, source *directPeer, token, tag string) {
	source.cfg.Email, source.cfg.UUID = "a@example.com", testUUIDA
	target.cfg.Receive.Allow = []conf.AllowedSender{{Email: source.cfg.Email, UUID: source.cfg.UUID}}
	issueTestProofToken(target, token, tag, source.cfg.Email)
}

func newDialPeer(t *testing.T) *directPeer {
	t.Helper()
	d := newDirectPeer("test-a", conf.WsClient{}, nil)
	if _, err := d.ensureTransport(); err != nil {
		t.Skipf("cannot create ipv6 udp socket: %v", err)
	}
	return d
}

// peerEndpoint 拼出 C 在回环上的 QUIC 端点。真实部署里这个地址由服务端观测后下发,
// 用例里直接用 ::1。
func peerEndpoint(d *directPeer) string {
	return fmt.Sprintf("[::1]:%d", d.localUDPPort())
}

// TestEnsureTransportPlainUDPToggle 回归测试: config.DirectPlainUDP 必须真的让
// quic-go 探测不到底下是 *net.UDPConn(否则"绕开批量收发/ECN 快速路径"这个开关就是
// 摆设, 见 config.DirectPlainUDP 的注释), 关掉时则要保持原生 *net.UDPConn 不受影响
// (性能优化不能被这个开关误伤)。
func TestEnsureTransportPlainUDPToggle(t *testing.T) {
	old := config.DirectPlainUDP
	t.Cleanup(func() { config.DirectPlainUDP = old })

	config.DirectPlainUDP = false
	off := newDirectPeer("test-plain-off", conf.WsClient{}, nil)
	trOff, err := off.ensureTransport()
	if err != nil {
		t.Skipf("cannot create ipv6 udp socket: %v", err)
	}
	if _, ok := trOff.Conn.(*net.UDPConn); !ok {
		t.Fatalf("DirectPlainUDP=false: transport.Conn is %T, want *net.UDPConn (quic-go's fast path must stay enabled)", trOff.Conn)
	}

	config.DirectPlainUDP = true
	on := newDirectPeer("test-plain-on", conf.WsClient{}, nil)
	trOn, err := on.ensureTransport()
	if err != nil {
		t.Skipf("cannot create ipv6 udp socket: %v", err)
	}
	if _, ok := trOn.Conn.(*net.UDPConn); ok {
		t.Fatal("DirectPlainUDP=true: transport.Conn is still *net.UDPConn, quic-go's fast path would still trigger")
	}
}

func ptrBool(b bool) *bool { return &b }

// TestDirectPlainUDPResolution 覆盖 directPlainUDP 的三态解析规则: 每条
// websocket.client 的 direct.plainUdp 没配(nil)时跟随全局默认值, 配了 true/false
// 就不管全局值是什么, 以这条为准——这是"一台机器多条连接、只有某条路径的网卡有问题"
// 这个场景成立的前提, 见 conf.DirectSettings.PlainUDP 的注释。
func TestDirectPlainUDPResolution(t *testing.T) {
	old := config.DirectPlainUDP
	t.Cleanup(func() { config.DirectPlainUDP = old })

	cases := []struct {
		name      string
		global    bool
		perClient *bool
		wantPlain bool
	}{
		{"unset follows global off", false, nil, false},
		{"unset follows global on", true, nil, true},
		{"explicit true overrides global off", false, ptrBool(true), true},
		{"explicit false overrides global on", true, ptrBool(false), false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			config.DirectPlainUDP = c.global
			got := directPlainUDP(conf.WsClient{Direct: conf.DirectSettings{PlainUDP: c.perClient}})
			if got != c.wantPlain {
				t.Fatalf("directPlainUDP(global=%v, per-client=%v) = %v, want %v", c.global, c.perClient, got, c.wantPlain)
			}
		})
	}
}

// TestDirectEndToEnd 完整跑一遍: A 拨号 -> 出示凭证 -> C 查 forward 表 -> dial 内网目标 -> 双向搬字节。
func TestDirectEndToEnd(t *testing.T) {
	target, stopTarget := echoTarget(t)
	defer stopTarget()

	const port = "2222"
	c := newAcceptPeer(t, map[string]string{port: target})
	a := newDialPeer(t)

	// 模拟服务端把请求转交给 C: C 记下这个一次性凭证(回环上不需要真打洞)。
	const token = "test-token-1"
	issueTestDataToken(c, a, token, port)

	tr, err := a.ensureTransport()
	if err != nil {
		t.Fatalf("ensure transport: %v", err)
	}
	sess, err := a.dialQUIC(tr, "c@example.com", peerEndpoint(c), c.fingerprint)
	if err != nil {
		t.Fatalf("connect peer: %v", err)
	}
	if err := a.authenticateSession(sess, token, port); err != nil {
		t.Fatalf("authenticate: %v", err)
	}
	stream, err := a.openDataStream(sess, port)
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	defer stream.Close()

	want := "hello over direct quic"
	if _, err := stream.Write([]byte(want)); err != nil {
		t.Fatalf("write: %v", err)
	}
	got := make([]byte, len(want))
	stream.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.ReadFull(stream, got); err != nil {
		t.Fatalf("read back: %v", err)
	}
	if string(got) != want {
		t.Fatalf("echo mismatch: got %q want %q", got, want)
	}
}

// TestDirectRejectsUnknownToken 没有经服务端转交过的凭证必须被拒: 否则 QUIC 端口
// 一旦被扫到, 任何人都能穿到内网目标。
func TestDirectRejectsUnknownToken(t *testing.T) {
	target, stopTarget := echoTarget(t)
	defer stopTarget()

	const port = "2222"
	c := newAcceptPeer(t, map[string]string{port: target})
	a := newDialPeer(t)

	tr, err := a.ensureTransport()
	if err != nil {
		t.Fatalf("ensure transport: %v", err)
	}
	sess, err := a.dialQUIC(tr, "c@example.com", peerEndpoint(c), c.fingerprint)
	if err != nil {
		t.Fatalf("connect peer: %v", err)
	}
	a.cfg.UUID = testUUIDA
	if err := a.authenticateSession(sess, "never-issued", port); err == nil || sess.authenticated.Load() {
		t.Fatalf("a connection with an unknown token was authenticated: %v", err)
	}
}

// TestDirectRejectsUnmappedPort 端口没在 client.forward 里映射就必须拒绝, 与
// websocket 转发路径共用同一张白名单。
func TestDirectRejectsUnmappedPort(t *testing.T) {
	c := newAcceptPeer(t, map[string]string{"2222": "127.0.0.1:1"})
	a := newDialPeer(t)

	const unmapped = "3389"
	const token = "test-token-2"
	issueTestDataToken(c, a, token, unmapped) // 凭证有效, 但端口没映射

	tr, err := a.ensureTransport()
	if err != nil {
		t.Fatalf("ensure transport: %v", err)
	}
	sess, err := a.dialQUIC(tr, "c@example.com", peerEndpoint(c), c.fingerprint)
	if err != nil {
		t.Fatalf("connect peer: %v", err)
	}
	if err := a.authenticateSession(sess, token, unmapped); err != nil {
		t.Fatalf("authenticate: %v", err)
	}
	_, err = a.openDataStream(sess, unmapped)
	if rejected, ok := err.(*directRejectedError); !ok || !strings.Contains(rejected.reason, "no forward target") {
		t.Fatalf("unmapped tag was not rejected by the forward allowlist: %v", err)
	}
}

// TestDirectRejectReportsReason 数据流被 C 拒绝时(tag 没映射, 或映射了但落地目标拨不通),
// A 必须能读到明确原因, 而不是把它当成连接坏了(EOF/读超时)。两个用例分别覆盖
// direct_accept.go 里的两个拒绝点。
func TestDirectRejectReportsReason(t *testing.T) {
	c := newAcceptPeer(t, map[string]string{"echo": "127.0.0.1:1"}) // 映射了, 但拨不通
	a := newDialPeer(t)

	tr, err := a.ensureTransport()
	if err != nil {
		t.Fatalf("ensure transport: %v", err)
	}
	sess, err := a.dialQUIC(tr, "c@example.com", peerEndpoint(c), c.fingerprint)
	if err != nil {
		t.Fatalf("connect peer: %v", err)
	}
	const token = "test-token-reason"
	issueTestDataToken(c, a, token, "echo")
	if err := a.authenticateSession(sess, token, "echo"); err != nil {
		t.Fatalf("authenticate: %v", err)
	}
	if !sess.authenticated.Load() {
		t.Fatal("new peer did not advertise data stream ready ACK support")
	}

	cases := []struct {
		tag  string
		want string
	}{
		{"unmapped-tag", "authorized tag"}, // 连接已认证, 数据流不必再带 token/tag 白名单外的 tag
		{"echo", "dial"},                   // tag 映射了, 但目标拨不通
	}
	for _, tc := range cases {
		_, err := a.openDataStream(sess, tc.tag)
		if err == nil {
			t.Fatalf("tag %q: expected the stream to be rejected", tc.tag)
		}
		rejected, ok := err.(*directRejectedError)
		if !ok {
			t.Fatalf("tag %q: want a *directRejectedError, got %T: %v", tc.tag, err, err)
		}
		if !strings.Contains(rejected.reason, tc.want) {
			t.Fatalf("tag %q: reason %q does not mention %q", tc.tag, rejected.reason, tc.want)
		}
	}
}

// TestDirectRejectDoesNotRebuildSession 回归: C 明确拒绝一条数据流(tag 没有 forward 映射)
// 不该被 A 当成 session 坏了去重建——重建要重新走一遍信令, 而这里 A 根本没有信令连接
// (websocket not connected), 一旦误判就会把这个错误当成真正的失败原因, 还白白丢弃了一条
// 完好的 session。参见 nat/direct_accept.go 的 rejectDirectFlow 与
// nat/direct_entry.go 的 directRejectedError/openStream。
func TestDirectRejectDoesNotRebuildSession(t *testing.T) {
	c := newAcceptPeer(t, map[string]string{"2222": "127.0.0.1:1"}) // 没有 "ubnt"
	a := newDialPeer(t)

	const token = "test-token-no-rebuild"
	const tag = "ubnt"
	issueTestDataToken(c, a, token, tag)

	tr, err := a.ensureTransport()
	if err != nil {
		t.Fatalf("ensure transport: %v", err)
	}
	sess, err := a.dialQUIC(tr, "c@example.com", peerEndpoint(c), c.fingerprint)
	if err != nil {
		t.Fatalf("connect peer: %v", err)
	}
	if err := a.authenticateSession(sess, token, tag); err != nil {
		t.Fatalf("authenticate: %v", err)
	}

	r := conf.ClientDirect{Forward: conf.DirectForwardTarget{Email: "c@example.com", Tag: tag}}
	route := sessionRouteForRule(r)
	a.putSession(r.Forward.Email, sess, route)

	if _, _, err := a.openStream(r); err == nil {
		t.Fatal("a stream for an unmapped tag must fail")
	} else if !strings.Contains(err.Error(), "peer rejected") || !strings.Contains(err.Error(), tag) {
		t.Fatalf("error should report the peer's rejection and name the tag, got: %v", err)
	}

	// 关键点: session 必须还在原地, 没被当成坏连接丢弃、也没有尝试(注定失败的)重建。
	if got := a.session(r.Forward.Email, route); got != sess {
		t.Fatal("a rejected stream must not cause the session to be dropped and rebuilt")
	}
}

// TestDirectRejectsWrongFingerprint 指纹对不上必须拨号失败: 指纹固定供 A 验证 C(自签证书过不了 CA 校验, 我们靠经鉴权的 websocket 下发指纹)。
func TestDirectRejectsWrongFingerprint(t *testing.T) {
	c := newAcceptPeer(t, map[string]string{"2222": "127.0.0.1:1"})
	a := newDialPeer(t)

	tr, err := a.ensureTransport()
	if err != nil {
		t.Fatalf("ensure transport: %v", err)
	}
	wrong := strings.Repeat("00", 32)
	_, err = a.dialQUIC(tr, "c@example.com", peerEndpoint(c), wrong)
	if err == nil {
		t.Fatal("dial with a wrong fingerprint should fail")
	}
	if !strings.Contains(err.Error(), "fingerprint") {
		t.Fatalf("expected a fingerprint mismatch error, got: %v", err)
	}
}

// TestDirectParallelStreams 同一对端只用一条 QUIC 连接, 多个并发会话各占一条 stream
// (SSH/RDP 同时开多个是常态)。同时验证 stream 之间是独立的: 一条上的数据不会串到另一条。
func TestDirectParallelStreams(t *testing.T) {
	target, stopTarget := echoTarget(t)
	defer stopTarget()

	const port = "2222"
	c := newAcceptPeer(t, map[string]string{port: target})
	a := newDialPeer(t)

	tr, err := a.ensureTransport()
	if err != nil {
		t.Fatalf("ensure transport: %v", err)
	}
	// 一条连接, 认证一次。
	const token = "test-token-parallel"
	issueTestDataToken(c, a, token, port)
	sess, err := a.dialQUIC(tr, "c@example.com", peerEndpoint(c), c.fingerprint)
	if err != nil {
		t.Fatalf("connect peer: %v", err)
	}
	if err := a.authenticateSession(sess, token, port); err != nil {
		t.Fatalf("authenticate session: %v", err)
	}

	// 之后的会话都不带凭证, 复用这条已认证的连接。
	const n = 8
	a.putSession("c@example.com", sess)
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			stream, err := a.openDataStream(sess, port)
			if err != nil {
				errs <- fmt.Errorf("stream %d: open: %w", i, err)
				return
			}
			defer stream.Close()
			// 每条流写不同内容, 回声必须原样对上, 串流就能发现。
			want := fmt.Sprintf("session-%d-payload", i)
			if _, err := stream.Write([]byte(want)); err != nil {
				errs <- fmt.Errorf("stream %d: write: %w", i, err)
				return
			}
			got := make([]byte, len(want))
			stream.SetReadDeadline(time.Now().Add(10 * time.Second))
			if _, err := io.ReadFull(stream, got); err != nil {
				errs <- fmt.Errorf("stream %d: read: %w", i, err)
				return
			}
			if string(got) != want {
				errs <- fmt.Errorf("stream %d: got %q want %q", i, got, want)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}

	// 全程只应有一条 QUIC 连接。
	if got := a.session("c@example.com"); got != sess {
		t.Fatalf("expected all sessions to reuse one quic connection")
	}
}

// TestDirectSessionKeyIncludesEntryRoute 同一个目标和端口经不同 VPS、或来自不同本地入口，
// 都必须使用彼此隔离的 session。
func TestDirectSessionKeyIncludesEntryRoute(t *testing.T) {
	d := newDirectPeer("test-a", conf.WsClient{}, nil)
	const email = "c@example.com"
	directRoute := directSessionRoute{listen: "both://:10001", tag: "2222"}
	vps1Route := directSessionRoute{listen: "both://:10001", tag: "2222", via: "vps-1@example.com"}
	vps2Route := directSessionRoute{listen: "both://:10001", tag: "2222", via: "vps-2@example.com"}
	vps2OtherListenRoute := directSessionRoute{listen: "udp://:10002", tag: "2222", via: "vps-2@example.com"}
	directSess := &directSession{}
	vps1Sess := &directSession{}
	vps2Sess := &directSession{}
	vps2OtherListenSess := &directSession{}

	d.putSession(email, directSess, directRoute)
	d.putSession(email, vps1Sess, vps1Route)
	d.putSession(email, vps2Sess, vps2Route)
	d.putSession(email, vps2OtherListenSess, vps2OtherListenRoute)

	for _, tc := range []struct {
		name  string
		route directSessionRoute
		want  *directSession
	}{
		{name: "direct", route: directRoute, want: directSess},
		{name: "vps1", route: vps1Route, want: vps1Sess},
		{name: "vps2", route: vps2Route, want: vps2Sess},
		{name: "vps2-other-listen", route: vps2OtherListenRoute, want: vps2OtherListenSess},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := d.session(email, tc.route); got != tc.want {
				t.Fatalf("session = %p, want %p", got, tc.want)
			}
		})
	}
}

// TestDirectUDPRoundTrip UDP 通路: 用户 UDP -> A 入口 -> QUIC datagram -> C -> 内网目标,
// 回程原路返回。RDP 8+ 的图形通道走 UDP, 这条路通不通直接决定能不能用上它。
func TestDirectUDPRoundTrip(t *testing.T) {
	// 内网 UDP 目标: 原样回显。
	tconn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen udp target: %v", err)
	}
	defer tconn.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := tconn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			tconn.WriteToUDP(buf[:n], from)
		}
	}()

	const port = "3389"
	c := newAcceptPeer(t, map[string]string{port: tconn.LocalAddr().String()})
	a := newDialPeer(t)

	tr, err := a.ensureTransport()
	if err != nil {
		t.Fatalf("ensure transport: %v", err)
	}
	const token = "test-token-udp"
	issueTestDataToken(c, a, token, port)
	sess, err := a.dialQUIC(tr, "c@example.com", peerEndpoint(c), c.fingerprint)
	if err != nil {
		t.Fatalf("connect peer: %v", err)
	}
	// datagram 在连接认证之前会被丢弃, 所以必须先认证。
	if err := a.authenticateSession(sess, token, port); err != nil {
		t.Fatalf("authenticate session: %v", err)
	}
	go a.receiveDatagrams(sess)

	// 起 A 侧 UDP 入口, 并把回程分发绑上去。
	entry := &directUDPEntry{
		peer:     a,
		rule:     conf.ClientDirect{Listen: "127.0.0.1:0", Forward: conf.DirectForwardTarget{Email: "c@example.com", Tag: port}},
		byAddr:   make(map[string]uint32),
		byID:     make(map[uint32]*net.UDPAddr),
		lastSeen: make(map[uint32]time.Time),
	}
	econn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen udp entry: %v", err)
	}
	defer econn.Close()
	entry.conn = econn
	sess.bindUDPEntry(entry)
	go entry.pump(func() (*directSession, error) { return sess, nil })

	// 扮演用户: 往入口发 UDP, 应收到内网目标的回声。
	user, err := net.DialUDP("udp", nil, econn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatalf("dial entry: %v", err)
	}
	defer user.Close()

	want := "udp payload over quic datagram"
	if _, err := user.Write([]byte(want)); err != nil {
		t.Fatalf("send: %v", err)
	}
	user.SetReadDeadline(time.Now().Add(10 * time.Second))
	buf := make([]byte, 2048)
	n, err := user.Read(buf)
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	if string(buf[:n]) != want {
		t.Fatalf("udp echo mismatch: got %q want %q", buf[:n], want)
	}
}

// TestDirectUDPStats UDP 两个方向的字节都要被计入。
//
// UDP 没有"连接关闭"事件, 不主动统计就完全看不出数据有没有在走 —— 排查"mstsc 到底
// 用上 UDP 图形通道没有"时这是唯一依据, 统计恒为 0 会让人误判成没通。
func TestDirectUDPStats(t *testing.T) {
	tconn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen udp target: %v", err)
	}
	defer tconn.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := tconn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			tconn.WriteToUDP(buf[:n], from)
		}
	}()

	const port = "3389"
	c := newAcceptPeer(t, map[string]string{port: tconn.LocalAddr().String()})
	a := newDialPeer(t)

	tr, err := a.ensureTransport()
	if err != nil {
		t.Fatalf("ensure transport: %v", err)
	}
	const token = "test-token-udp-stats"
	issueTestDataToken(c, a, token, port)
	sess, err := a.dialQUIC(tr, "c@example.com", peerEndpoint(c), c.fingerprint)
	if err != nil {
		t.Fatalf("connect peer: %v", err)
	}
	if err := a.authenticateSession(sess, token, port); err != nil {
		t.Fatalf("authenticate session: %v", err)
	}
	go a.receiveDatagrams(sess)

	entry := &directUDPEntry{
		peer:     a,
		rule:     conf.ClientDirect{Listen: "127.0.0.1:0", Forward: conf.DirectForwardTarget{Email: "c@example.com", Tag: port}},
		byAddr:   make(map[string]uint32),
		byID:     make(map[uint32]*net.UDPAddr),
		lastSeen: make(map[uint32]time.Time),
	}
	econn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen udp entry: %v", err)
	}
	defer econn.Close()
	entry.conn = econn
	sess.bindUDPEntry(entry)
	go entry.pump(func() (*directSession, error) { return sess, nil })

	user, err := net.DialUDP("udp", nil, econn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatalf("dial entry: %v", err)
	}
	defer user.Close()

	payload := "counted bytes"
	if _, err := user.Write([]byte(payload)); err != nil {
		t.Fatalf("send: %v", err)
	}
	user.SetReadDeadline(time.Now().Add(10 * time.Second))
	buf := make([]byte, 2048)
	if _, err := user.Read(buf); err != nil {
		t.Fatalf("read back: %v", err)
	}

	// 计数是在 socket 写完之后加的, 所以 user.Read 返回时回程那两笔可能还没记上 ——
	// 等一下而不是立刻断言, 否则这是个偶发失败。
	waitFor(t, 3*time.Second, func() bool {
		_, _, down, downPkts := entry.stats()
		return down == int64(len(payload)) && downPkts == 1
	}, "downstream bytes were never counted")

	up, upPkts, down, downPkts := entry.stats()
	if up != int64(len(payload)) || upPkts != 1 {
		t.Errorf("up stats = %dB/%dpkt, want %dB/1pkt", up, upPkts, len(payload))
	}
	if down != int64(len(payload)) || downPkts != 1 {
		t.Errorf("down stats = %dB/%dpkt, want %dB/1pkt", down, downPkts, len(payload))
	}
	if n := entry.sessionCount(); n != 1 {
		t.Errorf("session count = %d, want 1", n)
	}
}

// TestReflectorAddrsLiteralFamilyMismatch 覆盖一个真实撞过的坑: connect 填字面量
// IPv6(而不是同时有 A/AAAA 记录的域名)时, IPv4 反射器地址天然解不出来——这不是网络
// 问题, 纯语法层面就注定了。关键是: 这个失败必须报出来, 不能因为 IPv6 那族成功了就
// 被吞掉, 否则"为什么没有 IPv4 候选"这种问题永远查不到。
func TestReflectorAddrsLiteralFamilyMismatch(t *testing.T) {
	v4, v6, v4Err, v6Err := reflectorAddrs("[2001:db8::1]:3002")
	if v4 != nil {
		t.Fatalf("an IPv6 literal should not resolve as udp4, got %v", v4)
	}
	if v4Err == nil {
		t.Fatal("want a per-family error for the failed udp4 resolution, got nil")
	}
	if v6 == nil || v6Err != nil {
		t.Fatalf("the udp6 family should still succeed: v6=%v err=%v", v6, v6Err)
	}

	// 反过来同理: connect 填 IPv4 字面量时 IPv6 那族解不出来, 也要单独报错。
	v4, v6, v4Err, v6Err = reflectorAddrs("192.0.2.10:3002")
	if v6 != nil {
		t.Fatalf("an IPv4 literal should not resolve as udp6, got %v", v6)
	}
	if v6Err == nil {
		t.Fatal("want a per-family error for the failed udp6 resolution, got nil")
	}
	if v4 == nil || v4Err != nil {
		t.Fatalf("the udp4 family should still succeed: v4=%v err=%v", v4, v4Err)
	}
}

// TestDirectProbeEndpoint 反射器必须把**QUIC 那个 socket**的真实源端口回给订阅方。
// 这是整套地址交换的地基: websocket 是 TCP、是另一个 socket, 它的地址不能拿来当 QUIC 的
// 端点用(内核按 RFC 6724 按目的地分别选源, 隐私临时地址还会轮换)。
func TestDirectProbeEndpoint(t *testing.T) {
	// 起一个只回显来源地址的反射器, 等价于服务端上的那个。nonce 要原样带回 —— 现在
	// 多条探测并行在飞, 回包靠 nonce 关联。
	rconn, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback})
	if err != nil {
		t.Skipf("cannot listen udp6 on loopback: %v", err)
	}
	defer rconn.Close()
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := rconn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			payload, ok := directPayload(buf[:n])
			if !ok {
				continue
			}
			verb, nonce, _ := splitPacket(payload)
			if verb != verbWhoami {
				continue
			}
			rconn.WriteToUDP(directPacket(fmt.Sprintf("%s %s %s", verbSeen, nonce, from)), from)
		}
	}()

	// cfg.Connect 指向反射器: 订阅方就是按 websocket 的连接地址推出反射器地址的。
	d := newDirectPeer("test-probe", conf.WsClient{Connect: rconn.LocalAddr().String()}, nil)
	if _, err := d.ensureTransport(); err != nil {
		t.Skipf("cannot create udp socket: %v", err)
	}

	endpoint, err := d.probeReflector(rconn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatalf("probe endpoint: %v", err)
	}
	_, portStr, err := net.SplitHostPort(endpoint)
	if err != nil {
		t.Fatalf("probed endpoint %q is not host:port: %v", endpoint, err)
	}
	// 关键断言: 探测结果必须反映 QUIC socket 自己的端口, 而不是别的 socket 的。
	//
	// 只有在回环上"观测端口 == 本地端口"才成立(没有 NAT / 端口映射)。真实路径上两者
	// 可能不同, 而且映射老化重建后还会变 —— 所以协议里传的一律是探测结果, 从不传
	// 本地端口。这条断言验的是"探测确实问的是这个 socket", 不是"两者恒等"。
	if portStr != fmt.Sprint(d.localUDPPort()) {
		t.Fatalf("probed port %s does not match the quic socket port %d (loopback has no NAT, so they must match here)", portStr, d.localUDPPort())
	}
}

// TestGatherCandidatesIncludesConfiguredLanAddrs websocket.client.directLanAddrs 里
// 配的地址不用探测, 应该原样拼上本机当前 QUIC 端口成为一条 candSrcLocal 候选; 格式
// 不对的条目只应该被跳过并计入失败原因, 不能拖垮其它候选的收集。
func TestGatherCandidatesIncludesConfiguredLanAddrs(t *testing.T) {
	d := newDirectPeer("test-lan", conf.WsClient{Direct: conf.DirectSettings{LanAddrs: []string{"192.168.1.50", "not-an-ip"}}}, nil)
	if _, err := d.ensureTransport(); err != nil {
		t.Skipf("cannot create ipv6 udp socket: %v", err)
	}

	cands, err := d.gatherCandidates()
	if err != nil {
		t.Fatalf("gatherCandidates: %v", err)
	}
	want := net.JoinHostPort("192.168.1.50", fmt.Sprint(d.localUDPPort()))
	var found *directCandidate
	for i := range cands {
		if cands[i].Addr == want {
			found = &cands[i]
		}
		if cands[i].Addr == "not-an-ip" {
			t.Fatalf("a malformed directLanAddrs entry must not become a candidate: %v", cands)
		}
	}
	if found == nil {
		t.Fatalf("candidates %v do not include the configured lan address %s", cands, want)
	}
	if found.Source != candSrcLocal {
		t.Fatalf("lan candidate source = %q, want %q", found.Source, candSrcLocal)
	}
}

// TestCheckDirectEndpoint 端点格式校验。注意这里**不再**排斥 IPv4 / 私有 / 回环 ——
// 多候选之后它们都是合法候选(同机同网段时反而是最优的那条), 通不通交给打洞去回答。
// 这里只挡格式上就没有意义的。
func TestCheckDirectEndpoint(t *testing.T) {
	cases := []struct {
		endpoint string
		ok       bool
	}{
		{"[2001:db8::1]:4242", true},
		{"192.0.2.10:4242", true}, // IPv4 现在与 IPv6 平等竞争
		{"[fe80::1]:4242", true},  // 链路本地: 同二层时是最优路径之一
		{"[::1]:4242", true},      // 回环: 同机
		{"192.168.1.5:4242", true},
		{"not-an-endpoint", false},  // 格式不对
		{"[2001:db8::1]", false},    // 缺端口
		{"example.com:4242", false}, // 只收 IP 字面量, 不让对端顺带做 DNS 去够任意主机
		{"[2001:db8::1]:0", false},  // 端口 0
		{"[::]:4242", false},        // 未指定地址
		{"224.0.0.1:4242", false},   // 多播不是端点
	}
	for _, c := range cases {
		err := checkDirectEndpoint(c.endpoint)
		if c.ok && err != nil {
			t.Errorf("%s should be accepted, got %v", c.endpoint, err)
		}
		if !c.ok && err == nil {
			t.Errorf("%s should be rejected", c.endpoint)
		}
	}
}

// 候选列表必须有上限。服务端会把这份列表转给对端, 对端朝**每一条**发打洞包 —— 不封顶
// 的话, 一个恶意订阅方报几百个地址就能借另一台机器朝任意目标扫射。
func TestCheckDirectCandidatesCaps(t *testing.T) {
	var many []directCandidate
	for i := 0; i < 50; i++ {
		many = append(many, directCandidate{Addr: fmt.Sprintf("10.0.0.%d:4242", i+1), Source: candSrcLocal})
	}
	got, err := checkDirectCandidates(many)
	if err != nil {
		t.Fatalf("check: %v", err)
	}
	if len(got) != directMaxCandidates {
		t.Fatalf("want the list capped at %d, got %d", directMaxCandidates, len(got))
	}
}

// 单条格式不对不该拖垮整次直连 —— 多候选的意义就是"有一条能用就行"。
func TestCheckDirectCandidatesKeepsGoodOnes(t *testing.T) {
	got, err := checkDirectCandidates([]directCandidate{
		{Addr: "garbage", Source: candSrcLocal},
		{Addr: "[2001:db8::1]:4242", Source: candSrcReflectV6},
	})
	if err != nil {
		t.Fatalf("one bad candidate should not fail the whole list: %v", err)
	}
	if len(got) != 1 || got[0].Addr != "[2001:db8::1]:4242" {
		t.Fatalf("unexpected result %v", got)
	}
	// 全部不可用时才报错, 且要带上每条的原因。
	_, err = checkDirectCandidates([]directCandidate{{Addr: "garbage"}, {Addr: "also-garbage"}})
	if err == nil {
		t.Fatal("want an error when every candidate is unusable")
	}
	for _, want := range []string{"garbage", "also-garbage"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error %q does not mention %q", err, want)
		}
	}
}

// TestDirectAcceptLifecycle C 侧监听是按需起、空闲放的: 放掉之后再起一个新的照样能用,
// 而且端口通常会变 —— 这正是"端点必须每次当场探测、不能缓存"的原因。
func TestDirectAcceptLifecycle(t *testing.T) {
	target, stopTarget := echoTarget(t)
	defer stopTarget()

	const port = "2222"
	c := newDirectPeer("test-c", conf.WsClient{Direct: conf.DirectSettings{Accept: true}}, map[string]string{port: target})

	// 一开始不该占任何端口。
	if c.acceptListener() != nil {
		t.Fatal("listener should not be running before anything asks for it")
	}

	if err := c.ensureAccept(); err != nil {
		t.Skipf("cannot start ipv6 quic listener: %v", err)
	}
	first := c.localUDPPort()
	if first == 0 {
		t.Fatal("expected a bound port after ensureAccept")
	}
	// 重复调用必须复用同一个监听, 不能重复绑定。
	if err := c.ensureAccept(); err != nil {
		t.Fatalf("second ensureAccept: %v", err)
	}
	if got := c.localUDPPort(); got != first {
		t.Fatalf("ensureAccept should reuse the listener, port changed %d -> %d", first, got)
	}

	// 释放: 监听与 socket 都该放掉。
	c.stopAccept()
	if c.acceptListener() != nil {
		t.Fatal("listener should be nil after stopAccept")
	}
	if c.localUDPPort() != 0 {
		t.Fatal("socket should be released after stopAccept")
	}

	// 再起一个: 必须能正常工作(端口大概率不同, 但这不影响, 因为端点是当场探的)。
	if err := c.ensureAccept(); err != nil {
		t.Fatalf("restart after release: %v", err)
	}
	defer c.stopAccept()

	a := newDialPeer(t)
	const token = "test-token-lifecycle"
	issueTestDataToken(c, a, token, port)
	tr, err := a.ensureTransport()
	if err != nil {
		t.Fatalf("ensure transport: %v", err)
	}
	sess, err := a.dialQUIC(tr, "c@example.com", peerEndpoint(c), c.fingerprint)
	if err != nil {
		t.Fatalf("connect to the restarted listener: %v", err)
	}
	if err := a.authenticateSession(sess, token, port); err != nil {
		t.Fatalf("authenticate: %v", err)
	}
	stream, err := a.openDataStream(sess, port)
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	defer stream.Close()

	want := "works after a restart"
	if _, err := stream.Write([]byte(want)); err != nil {
		t.Fatalf("write: %v", err)
	}
	got := make([]byte, len(want))
	stream.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.ReadFull(stream, got); err != nil {
		t.Fatalf("read back: %v", err)
	}
	if string(got) != want {
		t.Fatalf("echo mismatch after restart: got %q want %q", got, want)
	}
}

// TestDirectIdleKeepsQuietUDPAlive 长时间没数据的 UDP 会话不能被当成空闲回收。
//
// 现实场景: mstsc 走 UDP 图形通道时, 用户不操作就可能很久没有包。UDP 没有"连接"
// 可计数, 若只看"最近一次收发", 会话还活着却会被判定空闲、把 QUIC 连接关掉,
// 用户一动鼠标就得重新打洞建连。
func TestDirectIdleKeepsQuietUDPAlive(t *testing.T) {
	sess := &directSession{}
	// 模拟"很久没有数据流过": 最近一次使用时间推到远早于空闲阈值。
	sess.lastUse.Store(time.Now().Add(-10 * directSessionIdle).UnixNano())

	// 没有任何在用的东西时, 应当判定为空闲。
	if got := sess.idleFor(); got <= directSessionIdle {
		t.Fatalf("a session with nothing in use should look idle, got %s", got)
	}

	// 绑一个 UDP 入口, 且它有一个仍在空闲窗口内的用户会话。
	entry := &directUDPEntry{
		byAddr:   make(map[string]uint32),
		byID:     make(map[uint32]*net.UDPAddr),
		lastSeen: map[uint32]time.Time{1: time.Now().Add(-directUDPIdle / 2)},
	}
	sess.bindUDPEntry(entry)

	if got := sess.idleFor(); got != 0 {
		t.Fatalf("a session with a live UDP session must not look idle, got %s", got)
	}

	// 该 UDP 会话也过了自己的空闲窗口后, 才允许回收。
	entry.mu.Lock()
	entry.lastSeen[1] = time.Now().Add(-2 * directUDPIdle)
	entry.mu.Unlock()
	if got := sess.idleFor(); got <= directSessionIdle {
		t.Fatalf("once every UDP session expired the connection should look idle, got %s", got)
	}
}

// TestDirectTokenIsOneShot 凭证取走即失效, 重放无效。
func TestDirectTokenIsOneShot(t *testing.T) {
	s := newDirectTokenStore()
	s.putEntry("tok", directTokenEntry{tag: "2222"})

	e, ok := s.take("tok")
	if !ok || e.tag != "2222" {
		t.Fatalf("first take should succeed with the stored tag, got %q %v", e.tag, ok)
	}
	if _, ok := s.take("tok"); ok {
		t.Fatal("token should not be reusable")
	}
}

// TestDirectStreamHeadRoundTrip 首部编解码。
func TestDirectStreamHeadRoundTrip(t *testing.T) {
	var buf strings.Builder
	in := directStreamHead{Token: "abc", Tag: "3389"}
	if err := writeStreamHead(&buf, in); err != nil {
		t.Fatalf("write head: %v", err)
	}
	out, err := readStreamHead(strings.NewReader(buf.String()))
	if err != nil {
		t.Fatalf("read head: %v", err)
	}
	if out != in {
		t.Fatalf("round trip mismatch: got %+v want %+v", out, in)
	}
}

// 多条路并行打洞: 通的那条要被观测到, 不通的那条不能拖垮整次直连。
//
// 这条用例走的是真实的 UDP 收发(回环), 覆盖 punch -> 对端 drainNonQUIC 自动回 pong ->
// 本端按 nonce 关联并计 RTT 这一整条链路。
func TestDirectPunchAllPicksTheReachableOne(t *testing.T) {
	c := newAcceptPeer(t, nil)
	a := newDialPeer(t)

	live := directCandidate{Addr: peerEndpoint(c), Source: candSrcReflectV6}
	// 一个没人监听的端口。UDP 打过去要么静默丢弃、要么回 ICMP 不可达, 两种都该算失败。
	dead := directCandidate{Addr: "[::1]:1", Source: candSrcReflectV6}
	// 一个格式就不对的, 不该让整批探测崩掉。
	junk := directCandidate{Addr: "garbage", Source: candSrcLocal}

	results := a.punchAll("", []directCandidate{dead, junk, live})
	if len(results) != 3 {
		t.Fatalf("want a result per candidate, got %d", len(results))
	}
	byAddr := map[string]candidateResult{}
	for _, r := range results {
		byAddr[r.Cand.Addr] = r
	}
	if r := byAddr[live.Addr]; r.Err != nil {
		t.Fatalf("the reachable candidate should have answered: %v", r.Err)
	}
	if r := byAddr[dead.Addr]; r.Err == nil {
		t.Errorf("a port with nothing listening should not report success")
	}
	if r := byAddr[junk.Addr]; r.Err == nil {
		t.Errorf("a malformed candidate should not report success")
	}

	// 择优只在通了的里面挑, 所以必须选中活着的那条。
	winner, err := selectCandidate(results)
	if err != nil {
		t.Fatalf("select: %v", err)
	}
	if winner.Addr != live.Addr {
		t.Fatalf("selected %s, want the reachable %s", winner.Addr, live.Addr)
	}
}

// TestPunchFiresAfterFirstPacketOnly 中继腿"先打洞、后 nudge"的顺序就是靠这个回调保证的:
// 它必须发生在第一个包**确实发出去之后**, 且无论多少候选、连发多少包都只触发一次; 一个包
// 都没发出去时(候选全不可用)绝不能触发——nudge 谎报"我打过了"会骗 VPS 朝一个还没打过洞的
// 地址发包, 那正是这一整套顺序设计要避免的事(见 docs/direct-relay-design.md)。
func TestPunchFiresAfterFirstPacketOnly(t *testing.T) {
	c := newAcceptPeer(t, nil)
	a := newDialPeer(t)
	live := []directCandidate{{Addr: peerEndpoint(c), Source: candSrcReflectV6}}

	var n int32
	inc := func() { atomic.AddInt32(&n, 1) }

	// punchAllThen 等到收到 pong 或预算耗尽才返回, 回调在此之前必然已经发生过。
	a.punchAllThen("", live, inc)
	if got := atomic.LoadInt32(&n); got != 1 {
		t.Fatalf("punchAllThen fired the callback %d times, want exactly 1", got)
	}

	// punchOnlyThen 不等回执, 发包在 goroutine 里, 自己等一下。
	atomic.StoreInt32(&n, 0)
	a.punchOnlyThen("", live, inc)
	deadline := time.Now().Add(2 * time.Second)
	for atomic.LoadInt32(&n) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := atomic.LoadInt32(&n); got != 1 {
		t.Fatalf("punchOnlyThen fired the callback %d times, want exactly 1", got)
	}

	// 候选全不可用 -> 一个包都没发出去 -> 绝不能回调。
	atomic.StoreInt32(&n, 0)
	a.punchOnlyThen("", []directCandidate{{Addr: "garbage", Source: candSrcLocal}}, inc)
	time.Sleep(200 * time.Millisecond)
	if got := atomic.LoadInt32(&n); got != 0 {
		t.Fatalf("callback fired %d times although no packet was ever sent", got)
	}
}

// 打洞包必须换来一个 pong: 这是"这条路通了"的唯一凭据, 也是 RTT 的来源。
func TestDirectPunchGetsPong(t *testing.T) {
	c := newAcceptPeer(t, nil)
	a := newDialPeer(t)

	tr, err := a.ensureTransport()
	if err != nil {
		t.Fatalf("transport: %v", err)
	}
	addr, err := net.ResolveUDPAddr("udp", peerEndpoint(c))
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	rtt, err := a.punchOne(tr, "", addr)
	if err != nil {
		t.Fatalf("punch got no pong: %v", err)
	}
	// 只断言 RTT 在合理范围内, 不钉具体数值。回环上一个来回可能短到时钟粒度以下
	// (Windows 上就会量出 0), 所以下界是 0 而不是"必须大于 0"。
	if rtt < 0 || rtt > directPunchGap*directPunchCount {
		t.Fatalf("implausible rtt %s", rtt)
	}
}

// TestRaceQUICDialPicksFirstSuccess 打洞全灭之后的兜底: 死候选不该拖累活的那条,
// 谁先握手成功就该拿谁, 而且这条会话要真的登记进 d.sessions(不是回来后还要调用方
// 手动 putSession)。
func TestRaceQUICDialPicksFirstSuccess(t *testing.T) {
	c := newAcceptPeer(t, nil)
	a := newDialPeer(t)

	tr, err := a.ensureTransport()
	if err != nil {
		t.Fatalf("transport: %v", err)
	}
	live := directCandidate{Addr: peerEndpoint(c), Source: candSrcReflectV6}
	// 没人监听的端口, 真实 QUIC 拨号最终会失败, 但不该拖住活的那条候选先胜出。
	dead := directCandidate{Addr: "[::1]:1", Source: candSrcReflectV6}

	route := directSessionRoute{tag: "2222"}
	sess, err := a.raceQUICDial(tr, "c@example.com", c.fingerprint, []directCandidate{dead, live}, route)
	if err != nil {
		t.Fatalf("race: %v", err)
	}
	if sess.addr != live.Addr {
		t.Fatalf("won with %s, want the reachable %s", sess.addr, live.Addr)
	}
	if got := a.session("c@example.com", route); got != sess {
		t.Fatalf("the winner must already be registered in d.sessions, got %v want %v", got, sess)
	}
}

// TestRaceQUICDialNoUsableCandidates 候选全都本机解析不了时必须直接报错, 不能挂起
// 等一个永远不会到来的结果。
func TestRaceQUICDialNoUsableCandidates(t *testing.T) {
	a := newDialPeer(t)
	tr, err := a.ensureTransport()
	if err != nil {
		t.Fatalf("transport: %v", err)
	}
	junk := directCandidate{Addr: "garbage", Source: candSrcLocal}
	if _, err := a.raceQUICDial(tr, "c@example.com", "fp", []directCandidate{junk}, directSessionRoute{tag: "2222"}); err == nil {
		t.Fatalf("all-unusable candidates must fail, not hang or silently succeed")
	}
}

// TestRaceQUICDialClosesExtraWinners 不止一条候选握手成功时(这里用两条都指向同一个
// 可达地址来稳定复现), 只有最先到的赢家该留着, 其余晚到的连接要被关掉、不能泄漏。
func TestRaceQUICDialClosesExtraWinners(t *testing.T) {
	c := newAcceptPeer(t, nil)
	a := newDialPeer(t)

	tr, err := a.ensureTransport()
	if err != nil {
		t.Fatalf("transport: %v", err)
	}
	live := directCandidate{Addr: peerEndpoint(c), Source: candSrcReflectV6}

	if _, err := a.raceQUICDial(tr, "c@example.com", c.fingerprint, []directCandidate{live, live}, directSessionRoute{tag: "2222"}); err != nil {
		t.Fatalf("race: %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for {
		if c.acceptConns.Load() <= 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("extra winner connection was not closed in time, acceptConns=%d", c.acceptConns.Load())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestPrepareDirectCryptoNoopWhenDisabled encrypt=false 时是纯 opt-in 功能的落地点:
// 不该建立任何会话, 也不该报错——协议必须和没有这个功能之前完全一样。
func TestPrepareDirectCryptoNoopWhenDisabled(t *testing.T) {
	d := newDirectPeer("test", conf.WsClient{}, nil)
	if errMsg := d.prepareDirectCrypto(testDirectToken32, false, true); errMsg != "" {
		t.Fatalf("encrypt=false must be a no-op, got errMsg %q", errMsg)
	}
	if _, ok := d.crypto.get(testDirectToken32); ok {
		t.Fatalf("encrypt=false must not create a crypto session")
	}
}

// TestPrepareDirectCryptoEnabledNeedsNoUUID 打洞包密钥从 token 派生, 不依赖 uuid/
// receive.allow: A(initiator)空 uuid、C(responder)没配 receive.allow, 都应成功建好会话
// ——不再 fail-closed。这是"directEncrypt 变成纯开关、只防 DPI"这条决策的落地点。
func TestPrepareDirectCryptoEnabledNeedsNoUUID(t *testing.T) {
	a := newDirectPeer("test-a", conf.WsClient{}, nil) // UUID 为空
	if errMsg := a.prepareDirectCrypto(testDirectToken32, true, true); errMsg != "" {
		t.Fatalf("initiator with no uuid must still succeed, got %q", errMsg)
	}
	if _, ok := a.crypto.get(testDirectToken32); !ok {
		t.Fatalf("a successful prepare must register a session under the token")
	}

	c := newDirectPeer("test-c", conf.WsClient{}, nil) // 没有 receive.allow
	if errMsg := c.prepareDirectCrypto(testDirectToken32, true, false); errMsg != "" {
		t.Fatalf("responder with no receive.allow must still succeed, got %q", errMsg)
	}
	if _, ok := c.crypto.get(testDirectToken32); !ok {
		t.Fatalf("a successful prepare must register a session under the token")
	}
}

// TestDirectPunchEncryptedRoundTrip 端到端覆盖 A、C 各自按角色调 prepareDirectCrypto
// 建好会话后, punchOne 全程走加密路径(encodeDirectPacket 加密发出、drainNonQUIC
// 按 magic byte 识别并用会话表解密、回 pong 时自动沿用加密格式)仍然functional——
// 这是本次改动最终想要的效果: 打洞照常成功, 但线上再也看不到明文的 verb 字符串
// (payload 不含明文这件事已经在 TestSealOpenDirectPacketRoundTrip 里单独验证过)。
func TestDirectPunchEncryptedRoundTrip(t *testing.T) {
	c := newAcceptPeer(t, nil)
	a := newDialPeer(t)

	token, err := newDirectToken()
	if err != nil {
		t.Fatalf("new token: %v", err)
	}
	if errMsg := a.prepareDirectCrypto(token, true, true); errMsg != "" {
		t.Fatalf("initiator prepare: %s", errMsg)
	}
	if errMsg := c.prepareDirectCrypto(token, true, false); errMsg != "" {
		t.Fatalf("responder prepare: %s", errMsg)
	}

	tr, err := a.ensureTransport()
	if err != nil {
		t.Fatalf("transport: %v", err)
	}
	addr, err := net.ResolveUDPAddr("udp", peerEndpoint(c))
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	rtt, err := a.punchOne(tr, token, addr)
	if err != nil {
		t.Fatalf("encrypted punch got no pong: %v", err)
	}
	if rtt < 0 || rtt > directPunchGap*directPunchCount {
		t.Fatalf("implausible rtt %s", rtt)
	}
}

// TestEncodeDirectPacketFallsBackToPlaintextWithoutSession token 没有对应会话时
// (没开 Encrypt, 或本来就是明文场景传的 "")必须退回明文包, 调用方不需要分支判断,
// 也保证了 A、C 有一方未升级/未配置时不会互相发出对方读不懂的格式。
func TestEncodeDirectPacketFallsBackToPlaintextWithoutSession(t *testing.T) {
	d := newDirectPeer("test", conf.WsClient{}, nil)
	pkt := d.encodeDirectPacket("", verbPunch+" nonce")
	if pkt[0] != directPacketMagic {
		t.Fatalf("without a session, must fall back to the plaintext magic byte, got %#x", pkt[0])
	}
	payload, ok := directPayload(pkt)
	if !ok || payload != verbPunch+" nonce" {
		t.Fatalf("plaintext fallback payload mismatch: %q, %v", payload, ok)
	}

	pkt = d.encodeDirectPacket(testDirectToken32, verbPunch+" nonce") // token 未 put 过任何会话
	if pkt[0] != directPacketMagic {
		t.Fatalf("an unknown token must also fall back to plaintext, got magic %#x", pkt[0])
	}
}
