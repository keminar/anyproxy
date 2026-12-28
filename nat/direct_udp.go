package nat

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/keminar/anyproxy/utils/conf"
	quic "github.com/quic-go/quic-go"
)

// 直连的 UDP 通路: 用户 UDP -> A 入口 -> QUIC datagram -> C -> UDP 到内网目标, 回程同理。
//
// 为什么用 datagram 而不是 stream: QUIC 的 stream 是可靠有序的, 拿它扛 UDP 等于给 UDP
// 强加重传与保序, 把我们特意要避开的队头阻塞又请回来, 语义也不对。datagram(RFC 9221)
// 不可靠、不保序, 正好对得上 UDP。
//
// 这条通路对 RDP 尤其有用: RDP 8+ 的 Enhanced RDP 会用 UDP 3389 走图形通道专门对抗
// 卡顿, 只转发 TCP 等于把它堵死。

const (
	// directDatagramHead datagram 首部长度: sessionID(4)。
	//
	// 以前这里还带 2 字节的 port, 用来在收包时查该落到 forward 表里哪条规则; 现在
	// tag 是变长字符串, 定长帧塞不下。经确认这个信息在一条 QUIC 连接的生命周期内是
	// 常量(一条 directSession/directConn 严格 1:1 对应一条转发规则, 见
	// sessionRouteForRule 的注释与 authorize() 对 token 的一次性校验), 不需要每个
	// UDP 包都带: C 侧在 authorize() 时把 tag 解析进 directConn, A 侧则是
	// directSession 上绑定的那唯一一个 directUDPEntry, 都不用再逐包传。
	directDatagramHead = 4
	// directUDPIdle UDP 会话空闲多久回收。UDP 无连接可依据, 只能靠空闲判定。
	//
	// 取 30 分钟, 与 websocket 转发路径的 forwardIdleTimeout 一致: 交互式会话安静很久
	// 是常态 —— mstsc 走 UDP 图形通道时, 用户离开一会儿就完全没有包, 但会话并没有结束。
	// 窗口太短会把它判成结束, 用户一动鼠标就得重新走信令、打洞、建连。
	//
	// 代价是每个会话在最后一个包之后还会多占一个 UDP socket 与一个 goroutine(C 侧),
	// 以及一条 QUIC 连接。对 RDP/SSH 这类会话数不多的用法可以忽略; 若用来转发大量
	// 短生命周期的 UDP 流(如 DNS), 这个值应当调小。
	directUDPIdle = 30 * time.Minute
	// directUDPBuf 单个 UDP 包读缓冲。QUIC datagram 受 MTU 约束(约 1200 字节),
	// 超过的包送不出去, 这里留够读、由发送端判断并丢弃。
	directUDPBuf = 64 * 1024
)

// directConn C 侧一条 QUIC 连接的状态: 鉴权结果与该连接上的 UDP 会话表。
type directConn struct {
	peer *directPeer
	conn *quic.Conn

	authMu sync.Mutex
	authed atomic.Bool
	// Immutable once authed is published.
	rosterClient          *Client
	email                 string
	vpsEmail              string
	vpsEndpoints          []directCandidate
	credentialFingerprint [32]byte
	// tag 是 authorize() 校验 token 时顺带记下的转发规则标识, 只在 authed 变 true
	// 之前写入、之后只读——靠 authed 这个 atomic.Bool 的 store/load 提供的先后关系
	// 保证可见性, 不需要额外加锁(与 dc.authed 的用法一致: 别处也都是先看 authed
	// 再放心读这条连接上的其它状态)。
	tag string

	udpMu       sync.Mutex
	udpSessions map[uint32]*directUDPTarget
	udpClosed   bool

	// traffic 这条连接上 UDP 通路的累计流量 + 瞬时速率。up = A -> 内网目标(收到
	// datagram 后写给本地目标), down = 内网目标 -> A(读到目标回包后封成 datagram
	// 送回)。A 侧(directUDPEntry)一直有这个计数, C 侧原来完全没有——排查
	// "mstsc 用没用上 UDP 图形通道"时只能看 A 那一头, C 这一头是不是真收到、真转发
	// 出去了反而看不见, 这里补上让两头能对得上。
	traffic trafficMeter
}

// directUDPTarget C 侧一条 UDP 会话: 对应对端某个用户源地址, 连到一个内网目标。
// 这条连接上所有会话的目标其实是同一个(见 directConn.tag 的注释), 不用再各自记
// 一遍 tag/port。
type directUDPTarget struct {
	conn *net.UDPConn
}

// authorize establishes the connection identity, not permission to open an
// application flow. Publish the identity only after successful UUID proof.
func (dc *directConn) authorize(stream *quic.Stream, head directStreamHead) error {
	alreadyAuthenticated := func() error {
		if head.Kind == directStreamAuth {
			return errors.New("duplicate authentication stream")
		}
		return nil
	}
	if dc.authed.Load() {
		return alreadyAuthenticated()
	}
	if head.Kind != directStreamAuth {
		return errors.New("QUIC UUID proof is required before application streams")
	}
	dc.authMu.Lock()
	defer dc.authMu.Unlock()
	if dc.authed.Load() {
		return alreadyAuthenticated()
	}
	e, ok := dc.peer.tokens.take(head.Token)
	if !ok {
		return errors.New("token invalid or expired")
	}
	if e.tag != head.Tag || e.email == "" || e.client == nil || e.client != dc.peer.client() || e.client.isClosed() {
		return errors.New("invalid authentication handoff")
	}
	binding, err := directProofBinding(dc.conn)
	if err != nil {
		return err
	}
	uuid, err := verifyPeerCredential(stream, dc.peer.receiveFor(e.client), e.email, binding)
	if err != nil {
		return err
	}
	dc.rosterClient, dc.email, dc.tag = e.client, e.email, e.tag
	dc.vpsEmail, dc.vpsEndpoints = e.vpsEmail, e.vpsEndpoints
	dc.credentialFingerprint = directCredentialFingerprint(uuid)
	// Reject a credential removed or rotated while the challenge was in flight.
	if _, _, err := dc.currentSender(); err != nil {
		return err
	}
	dc.authed.Store(true)
	return nil
}

// receiveDatagrams C 侧收对端发来的 UDP 数据, 转成真正的 UDP 包发给内网目标。
func (dc *directConn) receiveDatagrams() {
	d := dc.peer
	remote := dc.conn.RemoteAddr()
	for {
		msg, err := dc.conn.ReceiveDatagram(context.Background())
		if err != nil {
			return
		}
		sessionID, payload, err := parseDatagram(msg)
		if err != nil {
			d.debugf("datagram from %s: %v", remote, err)
			continue
		}
		// datagram 不做逐包鉴权, 但连接必须先经首条 stream 认证过。
		if !dc.authed.Load() {
			d.debugf("datagram from %s before the connection was authenticated, dropped", remote)
			continue
		}
		target, err := dc.udpTarget(sessionID)
		if err != nil {
			d.debugf("datagram from %s: %v", remote, err)
			continue
		}
		if _, err := target.conn.Write(payload); err != nil {
			d.debugf("udp forward to target failed: %v", err)
			continue
		}
		dc.traffic.addUp(len(payload))
	}
}

// udpTarget 取(或新建)某个会话到内网目标的 UDP socket。新建时同样要过 forward 白名单——
// 用的是 authorize() 时已经校验过 token 的 dc.tag, 这条连接上所有会话都落到同一个目标。
func (dc *directConn) udpTarget(sessionID uint32) (*directUDPTarget, error) {
	if !dc.authed.Load() {
		return nil, errors.New("QUIC UUID proof is required before UDP associations")
	}
	dc.udpMu.Lock()
	defer dc.udpMu.Unlock()
	if dc.udpClosed {
		return nil, errors.New("connection is closing")
	}
	if dc.udpSessions == nil {
		dc.udpSessions = make(map[uint32]*directUDPTarget)
	}
	if t, ok := dc.udpSessions[sessionID]; ok {
		return t, nil
	}
	if dc.tag == directFileTag {
		return nil, errors.New("file-only authorization cannot open a UDP association")
	}
	if _, _, err := dc.currentSender(); err != nil {
		return nil, err
	}
	// 与 TCP 通路共用同一张白名单。
	addr, ok := dc.peer.forward[dc.tag]
	if !ok {
		return nil, fmt.Errorf("no forward target for tag %q", dc.tag)
	}
	raddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, fmt.Errorf("resolve udp target %s: %w", addr, err)
	}
	// 已连接的 socket: 只收该目标的回包, 也省掉每次发送重复解析地址。
	conn, err := net.DialUDP("udp", nil, raddr)
	if err != nil {
		return nil, fmt.Errorf("dial udp target %s: %w", addr, err)
	}
	t := &directUDPTarget{conn: conn}
	dc.udpSessions[sessionID] = t
	dc.peer.debugf("udp session %d -> %s (tag %q)", sessionID, addr, dc.tag)
	go dc.pumpTargetReplies(sessionID, t)
	return t, nil
}

// pumpTargetReplies 把内网目标的回包封成 datagram 送回对端。
func (dc *directConn) pumpTargetReplies(sessionID uint32, t *directUDPTarget) {
	defer func() {
		dc.udpMu.Lock()
		if cur, ok := dc.udpSessions[sessionID]; ok && cur == t {
			delete(dc.udpSessions, sessionID)
		}
		dc.udpMu.Unlock()
		t.conn.Close()
	}()
	buf := make([]byte, directUDPBuf)
	for {
		// UDP 无连接, 只能靠空闲超时回收。
		_ = t.conn.SetReadDeadline(time.Now().Add(directUDPIdle))
		n, err := t.conn.Read(buf)
		if err != nil {
			return
		}
		if err := sendDatagram(dc.conn, sessionID, buf[:n]); err != nil {
			dc.peer.debugf("udp reply for session %d dropped: %v", sessionID, err)
			continue
		}
		dc.traffic.addDown(n)
	}
}

func (dc *directConn) closeUDPSessions() {
	dc.udpMu.Lock()
	sessions := dc.udpSessions
	dc.udpSessions = nil
	dc.udpClosed = true
	dc.udpMu.Unlock()
	for _, t := range sessions {
		t.conn.Close()
	}
}

// logUDPTraffic 周期性汇报这条连接上 UDP 通路的流量, 直到连接关闭(ctx 是
// conn.Context(), 随 QUIC 连接一起结束, 不需要额外的收尾信号)。C 侧原来对这块完全
// 没有可观测性, 只能看 A 那一头; 现在两头都能看, 排查"到底是哪一段没转发/丢了包"
// 才有依据。
func (dc *directConn) logUDPTraffic(ctx context.Context) {
	t := time.NewTicker(directReapEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			snap, ok := dc.traffic.snapshot()
			if !ok {
				continue
			}
			dc.peer.debugf("udp from %s: up=%dB/%dpkt(%s) down=%dB/%dpkt(%s)",
				dc.conn.RemoteAddr(), snap.UpBytes, snap.UpPkts, snap.UpRate, snap.DownBytes, snap.DownPkts, snap.DownRate)
		}
	}
}

// ---------- A 侧 ----------

// directUDPEntry A 侧一条 UDP 入口监听的状态。用户的每个源地址算一个会话, 用一个
// sessionID 在 QUIC datagram 里区分。
type directUDPEntry struct {
	peer    *directPeer
	rule    conf.ClientDirect
	conn    *net.UDPConn
	allowIP entryIPAllowlist

	// 累计流量 + 瞬时速率。TCP 那条路每条连接关闭时会打 up/down 汇总, UDP 没有
	// "关闭"事件, 只能累计后按周期汇报 —— 排查"RDP 到底有没有走 UDP 通道、走多快"
	// 时这是唯一依据。up = 用户 -> 对端, down = 对端 -> 用户。
	traffic trafficMeter

	mu       sync.Mutex
	byAddr   map[string]uint32
	byID     map[uint32]*net.UDPAddr
	lastSeen map[uint32]time.Time
	nextID   uint32
}

// listenUDPEntry 起 UDP 入口。与 TCP 入口一样, 只在进程启动时起一次。
func (d *directPeer) listenUDPEntry(r conf.ClientDirect, allowIP entryIPAllowlist) {
	addr, err := net.ResolveUDPAddr("udp", r.Addr())
	if err != nil {
		d.logf("direct udp entry %s: resolve failed: %v", r.Listen, err)
		return
	}
	var conn *net.UDPConn
	err = bindRetry(func() (err error) {
		conn, err = net.ListenUDP("udp", addr)
		return err
	})
	if err != nil {
		d.logf("direct udp entry listen %s failed: %v", r.Listen, err)
		return
	}
	allowIP.warnEmptyAllowIP("udp", conn.LocalAddr().(*net.UDPAddr).IP)
	e := &directUDPEntry{
		peer:     d,
		rule:     r,
		conn:     conn,
		allowIP:  allowIP,
		byAddr:   make(map[string]uint32),
		byID:     make(map[uint32]*net.UDPAddr),
		lastSeen: make(map[uint32]time.Time),
	}
	d.logf("direct udp entry listening on %s", r.Listen)
	go e.run()
}

func (e *directUDPEntry) run() {
	// 每个包都要有一条已认证的 QUIC 连接: 已有就复用, 没有或已失效则重新走信令并拨号。
	e.pump(func() (*directSession, error) { return e.peer.udpSession(e.rule, e) })
}

// pump 收用户 UDP 包并转成 datagram 发走。会话获取做成参数, 便于测试直接注入一条
// 现成的连接, 不必把 websocket 信令也搭起来。
func (e *directUDPEntry) pump(getSession func() (*directSession, error)) {
	buf := make([]byte, directUDPBuf)
	var deniedLog entryIPDeniedLog
	for {
		n, from, err := e.conn.ReadFromUDP(buf)
		if err != nil {
			e.peer.logf("direct udp entry %s read: %v", e.rule.Listen, err)
			return
		}
		source := from.AddrPort()
		if !e.allowIP.allows(source.Addr()) {
			deniedLog.denied("udp", source.Addr())
			continue
		}
		sessionID, created := e.sessionFor(from)
		if created {
			log.Printf("nat direct entry accept: protocol=udp session=%d", sessionID)
		}
		sess, err := getSession()
		if err != nil {
			e.peer.debugf("direct udp entry %s: %v", e.rule.Listen, err)
			continue
		}
		// UDP 没有"连接"可计数, 靠每个包刷新使用时间, 否则正在跑 UDP 的连接会被空闲回收误杀。
		sess.touch()
		if err := sendDatagram(sess.conn, sessionID, buf[:n]); err != nil {
			e.peer.debugf("direct udp entry %s: send failed: %v", e.rule.Listen, err)
			continue
		}
		e.traffic.addUp(n)
	}
}

// sessionFor 给用户源地址分配(或复用)一个 sessionID，并报告是否新建会话。
func (e *directUDPEntry) sessionFor(from *net.UDPAddr) (uint32, bool) {
	key := from.String()
	now := time.Now()
	e.mu.Lock()
	defer e.mu.Unlock()
	if id, ok := e.byAddr[key]; ok {
		e.lastSeen[id] = now
		return id, false
	}
	// 顺带回收空闲会话, 免得表随源地址无限增长。
	for id, seen := range e.lastSeen {
		if now.Sub(seen) > directUDPIdle {
			if addr, ok := e.byID[id]; ok {
				delete(e.byAddr, addr.String())
			}
			delete(e.byID, id)
			delete(e.lastSeen, id)
		}
	}
	e.nextID++
	id := e.nextID
	e.byAddr[key] = id
	e.byID[id] = from
	e.lastSeen[id] = now
	return id, true
}

// stats 返回累计流量, 供周期汇报。
func (e *directUDPEntry) stats() (upBytes, upPkts, downBytes, downPkts int64) {
	return e.traffic.stats()
}

// sessionCount 当前活着的用户会话数。
func (e *directUDPEntry) sessionCount() int {
	now := time.Now()
	e.mu.Lock()
	defer e.mu.Unlock()
	n := 0
	for _, seen := range e.lastSeen {
		if now.Sub(seen) <= directUDPIdle {
			n++
		}
	}
	return n
}

// hasActiveSessions 是否还有活着的用户会话(任一源地址在空闲窗口内有过流量)。
// 供 QUIC 连接的空闲回收判断用: UDP 没有连接可数, 这是唯一能说明"还在用"的依据。
func (e *directUDPEntry) hasActiveSessions() bool {
	now := time.Now()
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, seen := range e.lastSeen {
		if now.Sub(seen) <= directUDPIdle {
			return true
		}
	}
	return false
}

// deliver 把对端回来的 datagram 写回对应的用户源地址。
func (e *directUDPEntry) deliver(sessionID uint32, payload []byte) {
	e.mu.Lock()
	addr, ok := e.byID[sessionID]
	if ok {
		e.lastSeen[sessionID] = time.Now()
	}
	e.mu.Unlock()
	if !ok {
		return // 会话已回收, 丢弃
	}
	if _, err := e.conn.WriteToUDP(payload, addr); err != nil {
		e.peer.debugf("direct udp entry %s: reply to %s failed: %v", e.rule.Listen, addr, err)
		return
	}
	e.traffic.addDown(len(payload))
}

// ---------- datagram 编解码 ----------

func sendDatagram(conn *quic.Conn, sessionID uint32, payload []byte) error {
	msg := make([]byte, directDatagramHead+len(payload))
	binary.BigEndian.PutUint32(msg[0:4], sessionID)
	copy(msg[directDatagramHead:], payload)
	err := conn.SendDatagram(msg)
	var tooLarge *quic.DatagramTooLargeError
	if errors.As(err, &tooLarge) {
		// QUIC datagram 必须装进单个 QUIC 包, 装不下的只能丢 —— 这与 UDP 本身"过大即丢"
		// 的语义一致, 但要记出来, 免得表现成莫名其妙的丢包。
		return fmt.Errorf("udp payload %d bytes exceeds the datagram limit %d, dropped", len(payload), tooLarge.MaxDatagramPayloadSize)
	}
	return err
}

func parseDatagram(msg []byte) (sessionID uint32, payload []byte, err error) {
	if len(msg) < directDatagramHead {
		return 0, nil, fmt.Errorf("datagram too short: %d bytes", len(msg))
	}
	sessionID = binary.BigEndian.Uint32(msg[0:4])
	return sessionID, msg[directDatagramHead:], nil
}
