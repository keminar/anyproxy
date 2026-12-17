package nat

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
	"github.com/keminar/anyproxy/utils/conf"
	"github.com/keminar/anyproxy/utils/tools"
)

const (
	// Time allowed to write a message to the peer.
	writeWait = 10 * time.Second

	// Time allowed to read the next pong message from the peer.
	pongWait = 60 * time.Second

	// Send pings to peer with this period. Must be less than pongWait.
	pingPeriod = (pongWait * 9) / 10

	// authSkewLimit 鉴权允许的最大时钟偏差(秒), 双向。token 里带时间戳是为了防重放,
	// 窗口越小越安全, 但两端时钟不同步就会连不上 —— 想彻底摆脱这个限制, 用密钥对
	// 鉴权(见 docs/websocket.md), 那套是挑战-应答, 不依赖时钟。
	authSkewLimit int64 = 300

	// authKeyWait 密钥鉴权里等对端回签名的时限。这一步多一个来回, 不设超时的话
	// 一个不回包的连接会一直占着。
	authKeyWait = 10 * time.Second
)

var (
	newline = []byte{'\n'}
	space   = []byte{' '}
)

var upgrader = websocket.Upgrader{
	ReadBufferSize:  1024,
	WriteBufferSize: 1024,
}

// AuthLookup 是可选的鉴权回调钩子。若非 nil，serveWs 会用它替代从全局 router 配置里
// 查 ServerUser，让外部进程（如 cloudme-broker）能在运行时动态查库鉴权，而不必把账号
// 写死在 router.yaml 里。
//
// 参数：
//   - user：订阅方发来的 user（对 cloudme 来说是机器所属真实用户的英文名 handle，全局唯一）。
//   - email：订阅方发来的 email，格式 "{machine_key}@{tenant_slug}"——因为同一用户可能拥有
//     多台机器（每机一把 Ed25519 密钥），仅靠 user 无法定位到具体那一台，必须借 email 里的
//     机器标识 + 租户标识反查该机器的公钥。
//
// 保持 nil 时退化为原来的配置查表行为（conf.RouterConfig().Websocket.Server.LookupUser），
// 现有 yaml 配置方式完全不受影响。cloudme 在启动信令服务端之前把它设成查库回调即可。
//
// 回调返回的 ServerUser 语义与 yaml 里的一致：Key 为该账号（具体那台机器）的 Ed25519 公钥（base64），
// 设为非空即走密钥挑战-应答鉴权（见 authByKeys）；Disable=true 或未提供任何凭据时直接拒绝。
var AuthLookup func(user, email string) (conf.ServerUser, bool)

// ClientAdmission optionally rechecks a dynamic account after authentication and
// subscription, before the client is visible to the hub. publicKey is the exact
// key that verified the challenge (empty for password auth). On success the hook
// must call register exactly once, synchronously, with its opaque Client.AuthData.
// register returns only once the client is visible; the hook may serialize it
// with revocation. Install the hook before starting the server.
// sourceIP is derived by clientIPOf, never directly from untrusted headers.
// viaProxy is true even when a trusted proxy supplied no usable sourceIP.
var ClientAdmission func(ctx context.Context, user, email, publicKey, sourceIP string, viaProxy bool, register func(any))

// connSeq 服务端(B)连接序号, 用于给每条连接生成一个贯穿其生命周期的日志前缀
// (见 serveWs 的 tag), 方便在同一 email 多次重连/并发中继时把日志行对上号。
var connSeq atomic.Uint64

// serverState 服务端(B 侧)的整套全局状态: hub(在线订阅方) + bridge(http/ws 桥接表)
// + 是否已启动。三者必须一起换、一起看 —— 分开成三个全局变量时, 读方可能读到"新 hub
// 配旧 bridge"这种半更新的组合。
//
// 生产上它只在 NewServer 启动时装配一次, 之后全是只读, 本来不会出问题。真正必须原子化
// 的是测试: fileRelayTestServer 会在每个用例里重新装配、结束时再还原这套状态, 而上一轮
// 用例遗留的 serverReadPump goroutine 可能还在跑(它的 websocket 是 hijack 的, httptest
// 的 Close 收不到它), 于是"用例写全局量、遗留 goroutine 读"就是实打实的 data race ——
// 看 client.go 的 serverReadPump, 它每条消息都要读 bridge; -race 下整个 nat 包直接判
// 失败(CI 上就是这么挂的)。打包成一个不可变快照、用原子指针发布: 写方先填好快照再
// Store, 读方 Load 到指针后再解引用, 原子操作本身提供 happens-before, 竞争检测器认。
type serverState struct {
	hub     *Hub
	bridge  *BridgeHub
	started bool
}

var serverStatePtr atomic.Pointer[serverState]

// currentServerState 取一份当前服务端全局状态的快照。未启动时各字段为零值
// (hub/bridge 为 nil, started 为 false), 所以调用方拿到后仍要判 nil。
func currentServerState() serverState {
	if s := serverStatePtr.Load(); s != nil {
		return *s
	}
	return serverState{}
}

// setServerState 原子地整体替换服务端全局状态: 生产在 NewServer 里调一次, 测试 helper
// 在装配与还原时各调一次。
func setServerState(hub *Hub, bridge *BridgeHub, started bool) {
	serverStatePtr.Store(&serverState{hub: hub, bridge: bridge, started: started})
}

// ServerHubAndBridge 取一份"当前服务端 hub + bridge"的快照, 给包外(proto 的 ws 转发)
// 用。未启动时两个都是 nil, 调用方必须判空。
//
// 以前这里是两个可直接读的导出变量(nat.ServerHub / nat.ServerBridge)。改成访问器是
// 因为裸读包级变量和测试装配/还原时的写会构成 data race; 而且分两次读还有可能读成
// "新 hub 配旧 bridge"——一次拿一份快照就没这个问题。
func ServerHubAndBridge() (*Hub, *BridgeHub) {
	st := currentServerState()
	return st.hub, st.bridge
}

// Eable 检查是否可以发送nat请求
func Eable() bool {
	st := currentServerState()
	if !st.started {
		return false
	}
	if st.hub == nil || st.hub.ClientCount() == 0 {
		return false
	}
	return true
}

// NewServer 开启服务
func NewServer(addr *string) {
	warnWsAllowIPEmpty(*addr)
	warnWsPassDeprecated()
	hub := newHub()
	bridge := newBridgeHub()
	go bridge.run()
	setServerState(hub, bridge, true)

	mux := newWebSocketMux(hub, bridge)

	// 直连用的 UDP 反射器, 绑同一个端口号(TCP/UDP 互不冲突), 订阅方可直接从 websocket
	// 的连接地址推出它, 不用额外配置。订阅方必须用 QUIC 那个 socket 去问它要端点 ——
	// websocket 是 TCP、是另一个 socket, 观测到的地址不能代表 UDP 会用哪个源地址。
	StartDirectReflector(*addr)

	log.Printf("Listening for websocket connections on %s\n", *addr)

	// 延迟启动
	time.Sleep(2 * time.Second)
	for i := 0; i < 1000; i++ {
		// 副服务，出错不退出并定时重试。方便主服务做平滑重启
		err := http.ListenAndServe(*addr, mux)
		if err != nil {
			log.Printf("ListenAndServe: num=%d, err=%v ,retry\n", i, err)
		}
		time.Sleep(10 * time.Second)
	}
}

// warnWsAllowIPEmpty 服务端起在非回环地址且 websocket.server.allowIP 为空时提醒:
// 安全默认下空白名单只放行回环来源, 外部订阅方会被 serveWs/handleForward/UDP 中继
// 拒绝, 必须显式配置 allowIP(订阅方出口 IP/CIDR)才能接入。每个进程只打一次。
var warnWsAllowIPEmptyOnce sync.Once

func warnWsAllowIPEmpty(addr string) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return
	}
	ip := net.ParseIP(host)
	open := host == "" || host == "0.0.0.0" || host == "::" || (ip != nil && !ip.IsLoopback())
	if !open {
		return
	}
	if len(conf.RouterConfig().Websocket.Server.AllowIP) > 0 {
		return
	}
	warnWsAllowIPEmptyOnce.Do(func() {
		log.Printf("warning: websocket.server listen %s is reachable from outside but allowIP is empty; external subscribers will be REJECTED (secure default: empty allowIP only permits loopback). Add your subscribers' egress IPs/CIDRs to websocket.server.allowIP (to allow ALL sources use 0.0.0.0/0 plus ::/0; bare 0.0.0.0 is an exact single-IP match and rejects everything)", addr)
	})
}

// warnWsPassDeprecated pass 鉴权已弃用(2026-12 起): 仍配 pass 的账号走的是 md5
// token 方案(明文 ws 上传输、时间窗口内可重放、服务端存有明文等价的密码)。提醒
// 迁移到 -genkey 密钥鉴权(挑战-应答、不依赖两端时钟、服务端只存公钥)。key/pass
// 都配的账号实际走密钥, pass 属冗余死配置, 也一并点名。热加载不重打, 每个进程
// 只提示一次。
var warnWsPassDeprecatedOnce sync.Once

func warnWsPassDeprecated() {
	var names []string
	for _, u := range conf.RouterConfig().Websocket.Server.Users {
		if u.Pass != "" {
			names = append(names, u.User)
		}
	}
	if len(names) == 0 {
		return
	}
	warnWsPassDeprecatedOnce.Do(func() {
		log.Printf("warning: websocket.server.users account(s) [%s] use pass auth, which is DEPRECATED (md5 token over plaintext ws, replayable within the auth time window); migrate to key auth: run `anyproxy -genkey`, put the private key in the subscriber's client.key and the public key in users[].key, then remove pass", strings.Join(names, ", "))
	})
}

// Do not serve the global mux: it may contain unrelated diagnostic handlers.
func newWebSocketMux(hub *Hub, bridge *BridgeHub) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/ws", func(w http.ResponseWriter, r *http.Request) {
		serveWs(hub, bridge, w, r)
	})
	return mux
}

// serveWs handles websocket requests from the peer.
func serveWs(hub *Hub, bridge *BridgeHub, w http.ResponseWriter, r *http.Request) {
	// 白名单非空时，可信代理必须提供真实客户端 IP，不能以代理地址代替。
	clientIP, fromProxy := clientIPOf(r)
	if !serverIPAllowedWithLoopback(clientIP, !fromProxy) {
		log.Print("serveWs denied by websocket.server.allowIP")
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		log.Println("serveWs", err)
		return
	}

	// 握手未完成时由当前处理函数关闭连接；成功后交给 Client 的读写循环。
	registered := false
	defer func() {
		if !registered {
			conn.Close()
		}
	}()

	// tag 贯穿这条连接生命周期的日志前缀, 见 connSeq 的注释。
	tag := fmt.Sprintf("#%d", connSeq.Add(1))

	// 认证
	var user AuthMessage
	err = conn.ReadJSON(&user)
	if err != nil {
		// 客户端没配置user, email会主动断开
		log.Println("serveWs", "maybe client close", err)
		return
	}
	if user.Email == "" { // 增强验证
		log.Println("serveWs", "client email is empty")
		conn.WriteMessage(websocket.TextMessage, []byte("email error"))
		return
	}
	// 先查账号再验凭据: 走哪套鉴权(密码还是密钥)由这个账号自己的配置决定, 而时钟检查
	// 只对密码方案有意义 —— 密钥方案存在的理由正是不依赖时钟, 不能放在分支前一刀切。
	//
	// 查账号优先走注入的 AuthLookup 钩子（cloudme-broker 的查库路径）；钩子为 nil 时
	// 退化为从全局 router 配置查表。两者返回语义一致。
	var su conf.ServerUser
	var found bool
	lookup := AuthLookup
	if lookup != nil {
		su, found = lookup(user.User, user.Email)
	} else {
		su, found = conf.RouterConfig().Websocket.Server.LookupUser(user.User)
	}
	if !found || su.Disable {
		if found {
			log.Printf("[%s] serveWs account disabled", tag)
		} else {
			log.Printf("[%s] serveWs unknown account", tag)
		}
		conn.WriteMessage(websocket.TextMessage, []byte("user err"))
		return
	}
	// 只收紧动态账号，避免修改旧 YAML 的空密码行为。
	if lookup != nil && len(su.Keys) == 0 && su.Key == "" && su.Pass == "" {
		log.Printf("[%s] serveWs missing dynamic credentials", tag)
		conn.WriteMessage(websocket.TextMessage, []byte("auth err: no credentials configured"))
		return
	}
	publicKey, err := authenticateClient(conn, user, su)
	if err != nil {
		log.Printf("[%s] serveWs authentication failed", tag)
		return
	}
	if err := conn.WriteMessage(websocket.TextMessage, []byte("ok")); err != nil {
		return
	}
	admit := ClientAdmission
	if lookup != nil && admit != nil {
		conn.SetReadDeadline(time.Now().Add(authKeyWait))
	}

	// 订阅
	var tmpSub []SubscribeMessage
	err = conn.ReadJSON(&tmpSub)
	if err != nil {
		log.Printf("[%s] serveWs could not read subscriptions", tag)
		return
	}
	var subscribe []SubscribeMessage
	for _, sub := range tmpSub {
		if sub.Key != "" && sub.Val != "" {
			subscribe = append(subscribe, sub)
		}
	}
	if len(subscribe) == 0 {
		// 动态鉴权模式下(AuthLookup 非 nil), 连接由 broker 托管, 其连通性由 broker
		// 而非静态 yaml 规则决定 —— 允许空订阅保持在线, 不必为了"有活干"而配
		// forward/direct/receive。静态配置模式仍走原规则(emptySubscribeAllowed)。
		if lookup != nil {
			log.Printf("[%s] serveWs empty subscriptions allowed (dynamic auth)", tag)
		} else if reason, ok := emptySubscribeAllowed(user); ok {
			log.Printf("[%s] serveWs empty subscriptions allowed for %s", tag, reason)
		} else {
			log.Printf("[%s] serveWs empty subscriptions rejected", tag)
			conn.WriteMessage(websocket.TextMessage, []byte("subscribe empty err"))
			return
		}
	}
	conn.SetReadDeadline(time.Time{})
	client := &Client{hub: hub, bridge: bridge, conn: conn, send: make(chan *Message, SEND_CHAN_LEN), User: user.User, Email: user.Email, Subscribe: subscribe, tag: tag, RemoteIP: clientIP, remoteIPViaProxy: fromProxy, traceForwardWrites: true}
	if lookup != nil && admit != nil {
		admit(r.Context(), user.User, user.Email, publicKey, clientIP, fromProxy, func(data any) {
			client.AuthData = data
			hub.Register(client)
			registered = true
		})
		if !registered {
			return
		}
		conn.SetWriteDeadline(time.Now().Add(writeWait))
		if err := conn.WriteMessage(websocket.TextMessage, []byte("ok")); err != nil {
			hub.Disconnect(client)
			return
		}
	} else {
		if err := conn.WriteMessage(websocket.TextMessage, []byte("ok")); err != nil {
			return
		}
		hub.Register(client)
		registered = true
	}

	log.Printf("[%s] serveWs connected subscriptions=%d clients=%d", tag, len(subscribe), hub.ClientCount())

	go client.writePump()
	go client.serverReadPump()
}

// emptySubscribeAllowed 判断一条没有 subscribe 头部规则的连接该不该被放行。
// ok=false 时 reason 无意义, 调用方应拒绝并断开。
//
// 空订阅只在三种情况下放行, 各自对应一种"这条连接虽然没有 subscribe, 但确实有活
// 要干"的场景, 缺了任何一种服务端都会一直拒绝:
//  1. isForwardEmail: 该 email 是某条 server.forward 规则的目标(仅走裸TCP转发),
//     这是服务端自己的配置, 不需要客户端声明什么。
//  2. user.Direct: 该订阅方参与 QUIC 直连(配了 direct.accept 或 direct.rules[]) ——
//     直连的入口在订阅方自己机器上, 服务端不需要配 server.forward, 订阅方也不需要
//     头部订阅规则, 不放行的话直连双方都会卡在这一步连不上。
//  3. user.Receive: 该订阅方配了 websocket.client.receive.dir, 可能被别人用
//     -send/-recv 中继(relay)方式收发文件——中继要靠服务端从 hub 按 email 查到这条
//     连接, 不要求配 direct.accept, 不放行的话 receive 永远收不到任何东西。
//
// 三者都没有的连接才是真的"什么都不做"——继续放行的话服务端也无法把它路由给任何
// 请求方, 保留这条连接纯属陪跑。
func emptySubscribeAllowed(user AuthMessage) (reason string, ok bool) {
	var reasons []string
	if isForwardEmail(user.Email) {
		reasons = append(reasons, "forward")
	}
	if user.Direct {
		reasons = append(reasons, "direct")
	}
	if user.Receive {
		reasons = append(reasons, "receive")
	}
	if len(reasons) == 0 {
		return "", false
	}
	return strings.Join(reasons, ","), true
}

// trustedProxyIP 判断这次握手的 TCP 直连对端是否是 websocket.server.trustedProxies
// 配置里的可信反向代理。列表为空则不存在可信代理, 一律按 TCP 对端当客户端。
// loopback 不隐式可信: 服务器本机的任何进程都能连上来并伪造 X-Real-IP, 必须显式
// 配置进 trustedProxies 才算数。
func trustedProxyIP(ip string) bool {
	trusted := conf.RouterConfig().Websocket.Server.TrustedProxies
	if len(trusted) == 0 {
		return false
	}
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return false
	}
	for _, p := range trusted {
		if ipInCIDR(parsed, p) {
			return true
		}
	}
	return false
}

// clientIPOf 解析这次 websocket 握手的"客户端 IP", serveWs 的 allowIP 白名单与
// Client.RemoteIP(进而连接事件记录的来源 IP)都以它为准。判定"这次连接是否经过
// 可信代理"有两条等价通道, 命中任一即认 X-Real-IP:
//   - TCP 对端命中 trustedProxies(CIDR/单IP);
//   - 请求头 X-Gateway-Secret 与 websocket.server.trustedProxySecret 一致
//     (constant-time 比较), 适合代理 IP 不可控(云 LB/容器)的场景。
//
// 两条通道都要求代理**覆盖写入** X-Real-IP(nginx: proxy_set_header X-Real-IP
// $remote_addr;), 且只接受一个有效 IP。头缺失或无效时 IP 为空，不以代理地址
// 代替；配置了 allowIP 就会拒绝。两条通道都未命中时一律按 TCP 对端判断，
// 不信请求头（回环也不隐式可信）。不采用 X-Forwarded-For。
//
// 安全前提: secret 通道挡不住"直连后端"的伪造 —— 攻击者直连时 secret 和
// X-Real-IP 两个头都能自己带, 所以配了 trustedProxySecret 的部署必须保证后端
// 端口只有代理可达(loopback/防火墙); CIDR 通道没有这个前提, 直连天然免疫。
func clientIPOf(r *http.Request) (ip string, fromProxy bool) {
	peerIP, _, _ := net.SplitHostPort(r.RemoteAddr)
	if !trustedProxyIP(peerIP) && !proxySecretOK(r.Header.Get("X-Gateway-Secret")) {
		return peerIP, false
	}
	values := r.Header.Values("X-Real-IP")
	if len(values) == 1 {
		ip := strings.TrimSpace(values[0])
		if net.ParseIP(ip) != nil {
			return ip, true
		}
	}
	return "", true
}

// proxySecretOK 判断请求头里的网关密钥是否与 websocket.server.trustedProxySecret
// 一致。服务端未配置时恒 false(通道关闭); 比较用 constant-time, 防逐字节爆破。
func proxySecretOK(given string) bool {
	want := conf.RouterConfig().Websocket.Server.TrustedProxySecret
	if want == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(given), []byte(want)) == 1
}

// serverIPAllowed 判断接入 websocket 服务端的客户端 IP 是否在 server.allowIP 内。
// 为空仅放行 loopback(本机直连); 支持 CIDR 与单 IP。放行所有来源要写 CIDR:
// 0.0.0.0/0(IPv4)与 ::/0(IPv6); 只写单个 0.0.0.0 是精确匹配、真实客户端源地址
// 不可能是它, 等于全部拒绝。
func serverIPAllowed(ip string) bool {
	return serverIPAllowedWithLoopback(ip, true)
}

// 只有 TCP 直连的回环地址可以免查白名单；代理转交的地址必须匹配配置。
// 白名单为空时是"安全默认仅放行本机"(2026-12 起), 不再等价于全放行: websocket
// 接入、裸TCP转发入口、UDP 中继入口、direct 反射器共用这条判定, 空白名单时
// 非回环来源一律拒绝; 要接入外部订阅方必须显式配置 websocket.server.allowIP。
// 放行所有来源写 0.0.0.0/0(IPv4)加 ::/0(IPv6), 不是单个 0.0.0.0。
func serverIPAllowedWithLoopback(ip string, allowLoopback bool) bool {
	allows := conf.RouterConfig().Websocket.Server.AllowIP
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return false
	}
	if allowLoopback && parsed.IsLoopback() {
		return true
	}
	if len(allows) == 0 {
		return false
	}
	for _, p := range allows {
		if ipInCIDR(parsed, p) {
			return true
		}
	}
	return false
}

// ipInCIDR 判断 IP 是否在 cidr 内(支持 ipv4/ipv6); 不是 CIDR 时按单 IP 比较。
// 注意全放行必须写成 CIDR 0.0.0.0/0, 单个 0.0.0.0 只匹配源地址 0.0.0.0(不存在的
// 情形), 不是"全部放行"。
//
// 单 IP 分支必须解析后用 IP.Equal 比, 不能比字符串: 同一个 IPv6 地址有多种写法
// (大小写、是否压缩零段), 而 IP.String() 只产出规范形式 —— 配置里写
// 2001:0DB8::1 或 2001:db8:0:0:0:0:0:1 都会匹配不上同一个地址。IPv4 因为写法
// 唯一所以看不出问题。
func ipInCIDR(ip net.IP, cidr string) bool {
	if _, ipNet, err := net.ParseCIDR(cidr); err == nil {
		return ipNet.Contains(ip)
	}
	if single := net.ParseIP(strings.TrimSpace(cidr)); single != nil {
		return single.Equal(ip)
	}
	return false
}

// authClient 校验一条订阅方的凭据。两套方案二选一, 由服务端上这个账号配了 key 还是
// pass 决定: 配了 key 就只认密钥, 否则只认密码。配错的一方要能从回包看出是哪种不匹配,
// 否则现象只是"连不上"。
//
// 失败时原因已经回给对端, 返回的 error 只用于服务端日志。
func authClient(conn *websocket.Conn, user AuthMessage, su conf.ServerUser) error {
	_, err := authenticateClient(conn, user, su)
	return err
}

func authenticateClient(conn *websocket.Conn, user AuthMessage, su conf.ServerUser) (string, error) {
	// Keys(多把)是 cloudme-broker 注入的活凭据集合, 优先于 yaml 里的单把 Key。
	if len(su.Keys) > 0 {
		if !user.KeyAuth {
			conn.WriteMessage(websocket.TextMessage, []byte(
				"auth err: server expects key auth for this user, please set websocket.client.key"))
			return "", fmt.Errorf("user %s is key-auth, but client sent a password token", user.User)
		}
		return authByKeys(conn, su.Keys)
	}
	if su.Key != "" {
		if !user.KeyAuth {
			conn.WriteMessage(websocket.TextMessage, []byte(
				"auth err: server expects key auth for this user, please set websocket.client.key"))
			return "", fmt.Errorf("user %s is key-auth, but client sent a password token", user.User)
		}
		return authByKeys(conn, []string{su.Key})
	}
	if user.KeyAuth {
		conn.WriteMessage(websocket.TextMessage, []byte(
			"auth err: server has no key for this user, please use websocket.client.pass"))
		return "", fmt.Errorf("user %s is password-auth, but client asked for key auth", user.User)
	}
	return "", authByPass(conn, user, su.Pass)
}

// authByPass 密码方案: token = md5(user|pass|xtime), xtime 必须落在时间窗口内。
func authByPass(conn *websocket.Conn, user AuthMessage, pass string) error {
	// 时间窗口必须取绝对值: 原先只判 xtime-user.Xtime > 300, 即只挡住"客户端慢于
	// 服务端", 客户端时钟快多少都能通过, 防重放窗口是漏的。
	skew := time.Now().Unix() - user.Xtime
	if skew < 0 {
		skew = -skew
	}
	if skew > authSkewLimit {
		// 把实际时差告诉对方: 只说"时间不对"的话, 对端不知道差多少、往哪个方向差,
		// 而它自己是看不到服务端时间的。
		conn.WriteMessage(websocket.TextMessage, []byte(fmt.Sprintf(
			"xtime err: your clock differs from the server by %ds (limit %ds), please sync time (NTP) or switch to key auth",
			skew, authSkewLimit)))
		return fmt.Errorf("clock skew %ds exceeds %ds", skew, authSkewLimit)
	}
	token, err := tools.Md5Str(fmt.Sprintf("%s|%s|%d", user.User, pass, user.Xtime))
	// 常量时间比对: user.Token 是对端送来的, 用 != 比字符串会在第一个不同的字节上短路,
	// 把"前几位对了"这个信息漏进响应时机里。同 relay_udp_server.go tryRegister 的理由,
	// 那边已经这么写了, 这里当初漏掉。
	//
	// 这条路上的时序测量并不好做(有 ±authSkewLimit 的时间窗兜底、Md5Str 本身有抖动、
	// 还隔着网络), 但防护是免费的, 没有理由把这个信息留在外面。
	//
	// err != nil 要单独判: 出错时 token 是空串, 直接拿去比对等于把"算失败"和"密码就是
	// 空的"混为一谈。
	if err != nil || subtle.ConstantTimeCompare([]byte(user.Token), []byte(token)) != 1 {
		conn.WriteMessage(websocket.TextMessage, []byte("token err"))
		return errors.New("token is error")
	}
	return nil
}

// authByKeys 是多把公钥版本: 挑战只发一次、签名只收一次, 然后拿候选公钥逐把验签。
//
// 为什么可以只发一次挑战: 挑战值与被验的是同一段字节, 换的只是"用哪把公钥解"。
// 一个账号名下有多台机器各自生成密钥对时(cloudme 的一人多钥), 只有这样才能让
// 任何一台都能连上, 而不是"必须跟最早那把一致"。
func authByKeys(conn *websocket.Conn, pubKeys []string) (string, error) {
	challengeB64, challenge, err := newAuthChallenge()
	if err != nil {
		conn.WriteMessage(websocket.TextMessage, []byte("auth err: server failed to create challenge"))
		return "", fmt.Errorf("create challenge: %w", err)
	}
	if err := conn.WriteJSON(AuthChallenge{Challenge: challengeB64}); err != nil {
		return "", fmt.Errorf("send challenge: %w", err)
	}
	// 这一步比密码方案多一个来回, 必须有超时: 对端不回签名的话, 没有 deadline 就会
	// 一直挂在这里占着连接。读完立刻清掉, 后面的 readPump 会设它自己的 deadline。
	conn.SetReadDeadline(time.Now().Add(authKeyWait))
	var sig AuthSignature
	err = conn.ReadJSON(&sig)
	conn.SetReadDeadline(time.Time{})
	if err != nil {
		return "", fmt.Errorf("read signature: %w", err)
	}
	var lastErr error
	for _, pubKey := range pubKeys {
		if err := verifyChallenge(pubKey, challenge, sig.Signature); err == nil {
			return pubKey, nil
		} else {
			lastErr = err
		}
	}
	if lastErr == nil {
		lastErr = errors.New("no public key configured for this user")
	}
	conn.WriteMessage(websocket.TextMessage, []byte("key err: "+lastErr.Error()))
	return "", fmt.Errorf("key auth failed: %w", lastErr)
}
