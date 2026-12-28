package nat

import (
	"crypto/md5"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"github.com/keminar/anyproxy/config"
	"github.com/keminar/anyproxy/utils/conf"
	"github.com/keminar/anyproxy/utils/tools"
)

// wsClientConn 订阅方单条 server 连接的私有状态。一个进程可同时订阅多台 server,
// 每台各自一份, 替代原来假设"只连一台"的包级全局单例(ClientHub/LocalBridge/tempDelay)。
// warnClientPassDeprecatedOnce 订阅端 pass 鉴权弃用提示, 每个进程只打一次。
var warnClientPassDeprecatedOnce sync.Once

type wsClientConn struct {
	cfg       conf.WsClient
	liveIndex int // 在 conf.RouterConfig().Websocket.ClientList() 里的下标, 用于热加载重新取值, 见 liveAuthCfg
	hub       *Hub
	bridge    *BridgeHub
	forward   map[string]string // 全量tag->目标, 给A的QUIC直连路径(direct)用
	// relayForward 是 forward 的子集(AllowRelay!=false 的部分), 给经服务端B中转的
	// 路径用(websocket裸TCP转发的 Client.forward、UDP relay 的 uplink)——两条路径
	// 权限不同, 不能共用同一张表, 见 conf.ClientForward.AllowRelay。
	relayForward map[string]string
	tempDelay    time.Duration
	tag          string      // 日志前缀, 用 cfg.Connect 区分是哪条连接
	direct       *directPeer // QUIC 直连运行时, 未启用时为 nil
	uplink       *udpUplink  // UDP 中继上行运行时, 没有 forward 目标时为 nil
}

// liveAuthCfg 每次重连前重新取一遍 user/pass/host/email/subscribe, 保留热加载语义
// (这几项在 docs/hot-reload.md 里承诺"下次重连时生效"); connect/forward 是启动时定的,
// 不随热加载变, 取自 w.cfg。用 liveIndex 定位到配置热加载后的同一条目, 而不是重新用地址
// 字符串匹配(地址会被 FillPort/去掉 ws:// 前缀改写, 直接比较不可靠)。
func (w *wsClientConn) liveAuthCfg() conf.WsClient {
	cfg := w.cfg
	list := conf.RouterConfig().Websocket.ClientList()
	if w.liveIndex < 0 || w.liveIndex >= len(list) {
		return cfg // 条目在热加载后消失(如数组变短), 用启动时的快照兜底
	}
	live := list[w.liveIndex]
	cfg.User, cfg.Pass, cfg.Host, cfg.Email, cfg.Subscribe = live.User, live.Pass, live.Host, live.Email, live.Subscribe
	return cfg
}

// livePeerReceive takes a target-side policy snapshot for a new flow.
// A removed or ambiguous profile fails closed, not back to the startup allow list.
func (w *wsClientConn) livePeerReceive(c *Client) conf.ClientReceive {
	router := conf.RouterConfig()
	if router == nil || c == nil {
		return conf.ClientReceive{}
	}
	var found *conf.ClientReceive
	for _, cfg := range router.Websocket.ClientList() {
		connect := strings.TrimPrefix(tools.FillPort(cfg.Connect), "ws://")
		if cfg.Email != c.Email || connect != w.cfg.Connect || cfg.Host != c.peerHost {
			continue
		}
		if found != nil {
			return conf.ClientReceive{}
		}
		found = &cfg.Receive
	}
	if found == nil {
		return conf.ClientReceive{}
	}
	return *found
}

// logf 带 [tag] 前缀打日志, 多条 server 连接并发时便于按前缀区分。
func (w *wsClientConn) logf(format string, args ...interface{}) {
	log.Printf("[%s] %s", w.tag, fmt.Sprintf(format, args...))
}

// ConnectServer 连接到websocket服务。cfg 为这一台 server 的独立配置(见
// conf.Websocket.ClientList), 可对多台 server 并发调用本函数。liveIndex 是 cfg 在
// ClientList() 里的下标, 热加载时用于重新取 user/pass/host/email/subscribe(见 liveAuthCfg)。
func ConnectServer(cfg conf.WsClient, liveIndex int) {
	// connect 对单个 client: 块已经由 conf.Websocket.ClientList() 挡掉了(为空整块
	// 被排除, 不会走到这里), 但 clients[] 数组是整体一起返回、不逐项过滤的(见
	// ClientList 的注释)——这里必须再单独判一次, 否则数组里漏配 connect 的那一项
	// 会真的拿一个空地址反复拨号重试, 而不是"这条不生效"。
	if cfg.Connect == "" || cfg.User == "" || cfg.Email == "" {
		log.Print("ws client entry incomplete; check connect, user and email")
		return
	}
	// 这条配置没有任何理由让常驻进程为它发起连接(见 conf.WsClient.
	// WantsPersistentConnect): 要么开着 sendRecvOnly 强制跳过, 要么
	// subscribe/forward/direct.rules/direct.accept/direct.relay/receive.dir 全是空的——
	// 服务端同样会因为它"什么都不做"而不断拒绝并断开(见 nat/conn.go
	// emptySubscribeAllowed), 常驻进程连上去纯属陪跑, 还会在服务端刷一片"ignore,
	// subscribe is empty"日志, 不如不发起。这条配置本身仍然完好, 可以被
	// pickClientConfig 挑去跑 -send/-recv, 那条路径不经过这里, 不受影响。
	if !cfg.WantsPersistentConnect() {
		log.Print("ws client has no persistent connection work or sendRecvOnly is set; skip connect")
		return
	}
	addrs := strings.Split(cfg.Connect, "://")
	if addrs[0] == "ws" && len(addrs) == 2 {
		cfg.Connect = addrs[1]
	}

	w := &wsClientConn{
		cfg:          cfg,
		liveIndex:    liveIndex,
		hub:          newHub(),
		bridge:       newBridgeHub(),
		forward:      buildForward(cfg.Forward),
		relayForward: buildRelayForward(cfg.Forward),
		tag:          cfg.Connect,
	}
	go w.bridge.run()

	// QUIC 直连。
	//
	// 入口 TCP/UDP 监听在这里起一次: 下面的 for 循环每次重连都会新建 Client, 放进
	// connect() 里会重复绑定同一端口。
	//
	// 但 C 侧的 QUIC 监听**不在这里起** —— 它是请求驱动的: 收到服务端转来的 punch 才
	// 起监听并当场探测端点, 没有活跃连接且空闲一段后自动释放。这样 C 平时不占端口、
	// 空闲时零后台流量, 也不存在"开机时 IPv6 还没就绪导致永久禁用"的问题。
	// UDP 中继上行: 只要本端有 forward 落地目标就备着。这里只建运行时不占端口 ——
	// 真正的 socket 要等服务端下发 u_open 才建(见 nat/relay_udp_client.go)。
	if len(w.relayForward) > 0 {
		w.uplink = newUDPUplink(w.tag, cfg.Connect, w.relayForward)
	}

	if cfg.Direct.Accept || len(cfg.Direct.Rules) > 0 || cfg.Direct.Relay {
		// direct.accept 与 direct.relay 是两种不同的角色, 一台机器同时开着不常见且值得留意:
		// accept 把本机自己的 forward 目标暴露给别人; relay 让本机替别人盲转发到第三方
		// (近似开放中继)。多数部署里两者应分开——纯中继 VPS 只开 relay 即可, 不必开
		// accept。这里只是提醒, 不阻止(确有既当接受方又当中继的合理场景)。
		if cfg.Direct.Accept && cfg.Direct.Relay {
			w.logf("warning: both direct.accept and direct.relay are enabled; this machine will BOTH accept direct connections to its own forward targets AND blindly relay others' traffic to third parties (open-relay-like). Enable only direct.relay for a dedicated relay VPS, or only direct.accept for a normal target host, unless you intentionally want both roles")
		}
		w.direct = newDirectPeer(w.tag, cfg, w.forward)
		w.direct.liveReceive = w.livePeerReceive
		w.direct.startEntries(cfg.Direct.Rules)
		go w.direct.reapSessions()
		if cfg.Direct.Accept {
			go w.direct.reapAccept()
		}
		if cfg.Direct.Relay {
			// VPS 盲转发中继: 周期回收空闲的中继绑定(见 direct_relay.go)。
			go w.direct.reapRelay()
		}
	}

	interruptClose = false
	interrupt := make(chan os.Signal, 1)
	signal.Notify(interrupt, os.Interrupt)

	for {
		w.connect(interrupt)
		if interruptClose {
			break
		}
	}
}

// 连接本地Proxy服务。ListenAddrs 可能配了多个监听地址(同时绑多个内网网段 IP),
// 通配地址(空/0.0.0.0/::)才拨 127.0.0.1, 具体 IP 直接拨该 IP 本身(本机绑定的
// IP 拨自己是通的), 逐个尝试直到拨通为止。
func dialProxy() net.Conn {
	connTimeout := time.Duration(5) * time.Second
	for _, addr := range config.ListenAddrs {
		localProxy := localDialAddr(addr)
		if localProxy == "" {
			continue
		}
		proxyConn, err := bypassDial("tcp", localProxy, connTimeout)
		if err != nil {
			log.Println("dial local proxy", localProxy, err)
			continue
		}
		log.Printf("local websocket connecting to %s", localProxy)
		return proxyConn
	}
	return nil
}

// localDialAddr 把一个监听地址转成本机可直接拨通的 host:port; 通配 host 换成 127.0.0.1。
func localDialAddr(addr string) string {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || port == "" {
		return ""
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, port)
}

// connect 认证连接并交换数据。方法接收者 w 持有这条 server 连接的私有状态
// (hub/bridge/forward/tempDelay), 与其它并发的 wsClientConn 互不干扰。
//
// 密码强度不在这里卡: 弱密码校验只在服务端(validateServerUsers)做, 订阅端不判断,
// 这样新版本订阅端也能照常连尚未升级的旧服务端(或密码还没改达标的账号), 不会因为
// 本地这关先拒了、白白拨不出去——服务端那关本来就够了。
func (w *wsClientConn) connect(interrupt chan os.Signal) {
	live := w.liveAuthCfg()

	u := url.URL{Scheme: "ws", Host: w.cfg.Connect, Path: "/ws"}
	w.logf("connecting to %s", u.String())

	h := http.Header{}
	if live.Host != "" {
		h.Add("Host", live.Host)
	}
	wsDialer := &websocket.Dialer{
		NetDial: func(network, addr string) (net.Conn, error) {
			if w.cfg.Proxy != "" {
				return dialThroughProxy(w.cfg.Proxy, network, addr, 30*time.Second)
			}
			return bypassDial(network, addr, 30*time.Second)
		},
		HandshakeTimeout: 45 * time.Second,
	}
	c, resp, err := wsDialer.Dial(u.String(), h)
	if err != nil {
		// 必须把 HTTP 响应也读出来: 服务端在 upgrade 之前拒绝时(如 allowIP 命中回
		// 403)只会返回普通 HTTP 响应, 而 gorilla 一律报 "websocket: bad handshake",
		// 把状态码和原因全丢掉 —— 现象是本端只看到"连不上"并无限重连, 完全不知道是
		// 被白名单挡了。
		w.logf("ws connect err: %v%s", err, httpRejectReason(resp))
		time.Sleep(time.Duration(3) * time.Second)
		return
	}
	defer c.Close()

	ch := newClientHandler(c)
	// pass 鉴权已弃用(2026-12 起): 走 md5 token 方案, 明文 ws 上可被嗅探/重放。
	// 只提醒不拦截(新订阅端要能连旧服务端), 建议迁到 -genkey 密钥鉴权。
	if live.Pass != "" && live.Key == "" {
		warnClientPassDeprecatedOnce.Do(func() {
			w.logf("warning: account %s authenticates with pass (DEPRECATED: md5 token over plaintext ws, replayable within the auth time window); prefer key auth from `anyproxy -genkey`: set client.key to the private key and users[].key on the server to the public key", live.User)
		})
	}
	err = ch.auth(live.User, live.Pass, live.Key, live.Email, w.direct != nil, w.cfg.Receive.Dir != "")
	if err != nil {
		w.logf("auth: %v", err)

		if w.tempDelay == 0 {
			w.tempDelay = 3 * time.Second
		} else {
			w.tempDelay *= 2
		}
		if max := 1 * time.Minute; w.tempDelay > max {
			w.tempDelay = max
		}
		time.Sleep(w.tempDelay)
		return
	}
	w.tempDelay = 0
	err = ch.subscribe(live.Subscribe)
	if err != nil {
		w.logf("subscribe: %v", err)
		time.Sleep(time.Duration(3) * time.Second)
		return
	}
	w.logf("websocket auth and subscribe ok")

	client := &Client{hub: w.hub, conn: c, send: make(chan *Message, SEND_CHAN_LEN), bridge: w.bridge, forward: w.relayForward, tag: w.tag, receive: w.cfg.Receive, uuid: w.cfg.UUID, Email: live.Email, peerHost: live.Host, liveReceive: w.livePeerReceive}
	client.hub.Register(client)
	defer client.hub.Unregister(client)
	if w.direct != nil {
		// 直连信令要经这条新连接收发, 每次重连都要重新挂上。
		// 不需要在这里通告端点: 端点是收到请求时当场探测的, 不预先上报。
		client.setDirectPeer(w.direct)
		w.direct.setClient(client)
	}
	if w.uplink != nil {
		// 只挂到新连接上, 不动已有的 UDP 上行: 上行与 websocket 各自独立, B 那侧记的
		// 是 C 的 UDP 端点, websocket 重连并不会让它失效。
		client.setUplink(w.uplink)
	}
	go client.writePump()
	done := make(chan struct{})
	go func() { //客户端的client.readRump
		defer close(done)
		client.localReadPump()
	}()
	for {
		select {
		case <-done:
			return
		case <-interrupt:
			w.logf("interrupt")
			interruptClose = true

			// Let writePump drain admitted messages and write the close frame; it is
			// the sole websocket writer.
			client.hub.Unregister(client)
			select {
			case <-done:
			case <-time.After(time.Second):
			}
			return
		}
	}
}

// httpRejectReason 从被拒的 HTTP 响应里提取状态码与响应体, 拼成可读的原因。
// 无响应(纯网络错误)时返回空串。
func httpRejectReason(resp *http.Response) string {
	if resp == nil {
		return ""
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	reason := strings.TrimSpace(string(body))
	if reason == "" {
		return fmt.Sprintf(" (server replied %s)", resp.Status)
	}
	hint := ""
	if resp.StatusCode == http.StatusForbidden {
		hint = "; this end's address is not in the server's websocket.server.allowIP (note IPv6 addresses rotate, prefer whitelisting a prefix/subnet)"
	}
	return fmt.Sprintf(" (server replied %s: %s%s)", resp.Status, reason, hint)
}

// ClientHandler 认证助手
type ClientHandler struct {
	c *websocket.Conn
}

func newClientHandler(c *websocket.Conn) *ClientHandler {
	return &ClientHandler{c: c}
}

// auth 认证。密码与密钥二选一: 配了 key 走挑战-应答(不依赖两端时钟), 否则走原来的
// md5(user|pass|xtime)。direct 表示本端参与 QUIC 直连, receive 表示本端配了
// receive.dir, 两者都供服务端放行空订阅(见 AuthMessage.Direct / AuthMessage.Receive)。
func (h *ClientHandler) auth(user, pass, key, email string, direct, receive bool) error {
	if key != "" {
		return h.authKey(user, key, email, direct, receive)
	}
	xtime := time.Now().Unix()
	token, err := tools.Md5Str(fmt.Sprintf("%s|%s|%d", user, pass, xtime))
	if err != nil {
		return err
	}
	msg := AuthMessage{User: user, Token: token, Xtime: xtime, Email: email, Direct: direct, Receive: receive}
	return h.ask(&msg)
}

// authKey 密钥鉴权: 先声明要走密钥, 服务端回一个一次性随机数, 本端用私钥签名再发回去。
// 服务端那边回的可能是挑战, 也可能是一句拒绝的说明(比如该账号其实配的是密码), 两者
// 都得能识别, 否则本端只会看到"连不上"。
func (h *ClientHandler) authKey(user, key, email string, direct, receive bool) error {
	// 先自检私钥: 配错了要在本端就说清楚, 不然错误要等服务端验签失败才回来, 看着像
	// 是对端的问题。
	if _, err := signChallenge(key, base64.StdEncoding.EncodeToString(make([]byte, authChallengeSize))); err != nil {
		return fmt.Errorf("websocket.client.key is invalid: %w", err)
	}
	if err := h.c.WriteJSON(&AuthMessage{User: user, Email: email, KeyAuth: true, Direct: direct, Receive: receive}); err != nil {
		return err
	}
	message, err := h.readReply()
	if err != nil {
		return err
	}
	var ch AuthChallenge
	if json.Unmarshal(message, &ch) != nil || ch.Challenge == "" {
		return errors.New("fail, " + string(message))
	}
	sig, err := signChallenge(key, ch.Challenge)
	if err != nil {
		return err
	}
	return h.ask(&AuthSignature{Signature: sig})
}

// subscribe 订阅
func (h *ClientHandler) subscribe(sub []conf.Subscribe) error {
	msg := []SubscribeMessage{}
	for _, s := range sub {
		msg = append(msg, SubscribeMessage{Key: s.Key, Val: s.Val})
	}
	return h.ask(&msg)
}

func (h *ClientHandler) ask(v interface{}) error {
	err := h.c.WriteJSON(v)
	if err != nil {
		return err
	}
	message, err := h.readReply()
	if err != nil {
		return err
	}
	if string(message) != "ok" {
		return errors.New("fail, " + string(message))
	}
	return nil
}

// readReply 读服务端的一条回包, 超时返回 error。
func (h *ClientHandler) readReply() ([]byte, error) {
	ticker := time.NewTicker(3 * time.Second)
	defer func() {
		ticker.Stop()
	}()

	// 带缓冲: 超时走掉后读到的包没人接, 无缓冲的话这个 goroutine 会永远卡在发送上。
	send := make(chan []byte, 1)
	go func() {
		defer close(send)
		_, message, _ := h.c.ReadMessage()
		send <- message
	}()
	select {
	case message, ok := <-send: //ok为判断channel是否关闭
		if !ok {
			return nil, errors.New("fail")
		}
		return message, nil
	case <-ticker.C:
		return nil, errors.New("timeout")
	}
}

// md5
func md5Byte(data []byte) (string, error) {
	h := md5.New()
	h.Write(data)
	cipherStr := h.Sum(nil)
	return hex.EncodeToString(cipherStr), nil
}
