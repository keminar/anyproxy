package nat

import (
	"io"
	"log"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
	"github.com/keminar/anyproxy/config"
	"github.com/keminar/anyproxy/utils/conf"
	"github.com/keminar/anyproxy/utils/trace"
)

var interruptClose bool

// Client is a middleman between the websocket connection and the hub.
type Client struct {
	hub *Hub

	// The websocket connection.
	conn *websocket.Conn

	// Buffered channel of outbound messages. It is never closed: lifecycle shutdown
	// uses done, while slots provides bounded per-client backpressure.
	send chan *Message

	lifecycleMu sync.Mutex
	done        chan struct{}
	slots       chan struct{}
	closed      bool

	// TCP bridges live as long as this exact WebSocket client. Keeping a separate
	// set lets disconnect also close bridges that have received a TCP half-close.
	tcpBridgeMu   sync.Mutex
	tcpBridges    map[*Bridge]struct{}
	tcpBridgeGone bool

	// 用户
	User string

	Email string
	peerHost string // subscriber-side Host used for the authenticated WS profile

	// AuthData is immutable application-owned admission data for this connection.
	AuthData any

	// RemoteIP 由服务端在握手时解析；只有可信代理提供的客户端 IP 才会被采纳。
	RemoteIP         string
	remoteIPViaProxy bool

	// 订阅特征
	Subscribe []SubscribeMessage

	bridge  *BridgeHub        // 固定使用接入时绑定的桥接表，避免跨连接或服务代际错投
	forward map[string]string // 仅订阅方使用，每条连接一份，避免入口 tag 撞车

	// tag 日志前缀, 区分多条并发连接。服务端(nat/conn.go 的 serveWs)按连接序号生成,
	// 订阅方(nat/handler.go)用 cfg.Connect, 两套编号各自只在自己进程的日志里有意义。
	tag string

	// QUIC 直连运行时(仅订阅方侧使用, 见 nat/direct_accept.go / direct_entry.go)。
	// 服务端侧不存端点: 端点由对端在收到请求时当场探测并回报, 不预先缓存。
	directMu sync.Mutex
	direct   *directPeer
	peerTCP  peerTCPClient // local broker TCP streams, scoped to this exact WS connection

	// UDP 中继运行时(仅订阅方侧, 见 nat/relay_udp_client.go)。与 direct 一样挂在
	// wsClientConn 上, 每次重连重新挂到新的 Client。
	uplink *udpUplink

	// receive 仅订阅方侧: 接收文件的配置, 供文件中继在这条连接上收文件时查
	// receive.dir/allow(见 file_relay.go 的 onFileRelayOpen)。不要求开 direct.accept——
	// 中继路径不依赖 QUIC 直连那一套。
	receive     conf.ClientReceive
	liveReceive func(*Client) conf.ClientReceive // file/WOL relay; resolved at each open

	// uuid 仅订阅方侧: 这台机器的身份凭证(websocket.client.uuid), 当自己是文件中继
	// 发起方时用来派生会话加密密钥(见 file_relay.go 的 sendFileViaRelay)。B 完全不
	// 感知这个字段——它只活在订阅方进程内, 从不经这条 websocket 发送。
	uuid string

	// relayInc 文件中继请求的本地 ID 计数器(发起方, 即 -send/-recv 一侧用), 只要求
	// 在这一个 Client 上不重复, 与其它路径的 ID 空间无关。
	relayInc atomic.Uint32

	// quiet 一次性的前台命令(-send/-recv)置 true: 连接生命周期那几行(注册、断开、
	// 收尾时读到的 EOF)降级成只在 -debug 时才打。同 directPeer.quiet —— 这些行在
	// 服务端和常驻订阅端是有用的运行记录, 在一条"传完就退"的命令里只是噪音, 而且
	// 恰好夹在进度和结果之间。
	quiet bool

	// Enable outbound TCP-forward timing on the server side only.
	traceForwardWrites bool
}

// quietLog 按 quiet 决定这条运行日志打不打。
func (c *Client) quietLog(format string, args ...interface{}) {
	if c.quiet && config.DebugLevel < config.LevelDebug {
		return
	}
	log.Printf(format, args...)
}

func (c *Client) initLifecycle() {
	c.lifecycleMu.Lock()
	defer c.lifecycleMu.Unlock()
	if c.done != nil {
		return
	}
	c.done = make(chan struct{})
	c.slots = make(chan struct{}, cap(c.send))
	for i := 0; i < cap(c.send); i++ {
		c.slots <- struct{}{}
	}
}

func (c *Client) enqueue(message *Message) error {
	c.initLifecycle()
	select {
	case <-c.done:
		return errClientClosed
	case <-c.slots:
	}
	return c.enqueueReserved(message)
}

func (c *Client) enqueueReserved(message *Message) error {
	c.lifecycleMu.Lock()
	if c.closed {
		c.lifecycleMu.Unlock()
		c.slots <- struct{}{}
		return errClientClosed
	}
	if c.traceForwardWrites && message.isTCPForwardMessage() {
		// The timestamp belongs to this queue admission, not the caller's message.
		queued := *message
		queued.queuedAt = time.Now()
		message = &queued
	}
	// A slot was reserved above, so this send cannot block while the lifecycle
	// lock excludes a concurrent close.
	c.send <- message
	c.lifecycleMu.Unlock()
	return nil
}

func (c *Client) releaseSlot() {
	c.slots <- struct{}{}
}

func (c *Client) closeLifecycle() {
	c.initLifecycle()
	c.lifecycleMu.Lock()
	if !c.closed {
		c.closed = true
		close(c.done)
	}
	c.lifecycleMu.Unlock()
}

func (c *Client) isClosed() bool {
	c.initLifecycle()
	select {
	case <-c.done:
		return true
	default:
		return false
	}
}

// nextRelayID 文件中继请求的下一个本地 ID。
func (c *Client) nextRelayID() uint {
	return uint(c.relayInc.Add(1))
}

// setDirectPeer 订阅方侧挂上本地直连运行时。
func (c *Client) setDirectPeer(p *directPeer) {
	c.directMu.Lock()
	c.direct = p
	c.directMu.Unlock()
}

// directPeerOf 取订阅方侧的直连运行时。
func (c *Client) directPeerOf() *directPeer {
	c.directMu.Lock()
	defer c.directMu.Unlock()
	return c.direct
}

// setUplink 订阅方侧挂上 UDP 中继运行时。
func (c *Client) setUplink(u *udpUplink) {
	c.directMu.Lock()
	c.uplink = u
	c.directMu.Unlock()
}

// uplinkOf 取订阅方侧的 UDP 中继运行时。
func (c *Client) uplinkOf() *udpUplink {
	c.directMu.Lock()
	defer c.directMu.Unlock()
	return c.uplink
}

const slowForwardWrite = 200 * time.Millisecond

// Log all CREATE writes and failures; sample slow data writes per WS connection.
func (c *Client) logForwardWrite(m *Message, stage string, queueWait, writeElapsed time.Duration, queueDepth, encodedBytes int, err error, lastSlowDataLog *time.Time) {
	if m.queuedAt.IsZero() {
		return
	}
	if m.Method != METHOD_CREATE && err == nil {
		if m.Method != "" || (queueWait < slowForwardWrite && writeElapsed < slowForwardWrite) {
			return
		}
		now := time.Now()
		if now.Sub(*lastSlowDataLog) < time.Second {
			return
		}
		*lastSlowDataLog = now
	}
	method := m.Method
	if method == "" {
		method = "data"
	}
	log.Printf("nat_forward_ws_write ws_conn=%q forward_id=%d method=%s stage=%s queue_wait=%s write_elapsed=%s queue_depth=%d queue_capacity=%d encoded_bytes=%d err=%v",
		c.tag, m.ID, method, stage, queueWait, writeElapsed, queueDepth, cap(c.send), encodedBytes, err)
}

func (c *Client) writeMessage(message *Message, lastSlowDataLog *time.Time) (stage string, err error) {
	var writeStart time.Time
	var encodedBytes int
	if !message.queuedAt.IsZero() {
		writeStart = time.Now()
		queueWait, queueDepth := writeStart.Sub(message.queuedAt), len(c.send)
		defer func() {
			c.logForwardWrite(message, stage, queueWait, time.Since(writeStart), queueDepth, encodedBytes, err, lastSlowDataLog)
		}()
	}
	if err := c.conn.SetWriteDeadline(time.Now().Add(writeWait)); err != nil {
		return "set-data-deadline", err
	}
	w, err := c.conn.NextWriter(websocket.BinaryMessage)
	if err != nil {
		return "next-writer", err
	}
	closed := false
	defer func() {
		if !closed {
			_ = w.Close()
		}
	}()

	if config.DebugLevel >= config.LevelDebugBody {
		md5Val, _ := md5Byte(message.Body)
		log.Println("nat_debug_write_websocket", message.ID, message.Method, md5Val, "\n", string(message.Body))
	}
	msgByte, err := message.encode()
	if err != nil {
		return "encode", err
	}
	encodedBytes = len(msgByte)
	if !writeStart.IsZero() {
		writeStart = time.Now()
	}
	n, err := w.Write(msgByte)
	if err != nil {
		return "write-frame", err
	}
	if n != len(msgByte) {
		return "write-frame", io.ErrShortWrite
	}
	closed = true
	if err := w.Close(); err != nil {
		return "close-writer", err
	}
	return "write-frame", nil
}

func (c *Client) writePing() (string, error) {
	if err := c.conn.SetWriteDeadline(time.Now().Add(writeWait)); err != nil {
		return "set-ping-deadline", err
	}
	if err := c.conn.WriteMessage(websocket.PingMessage, nil); err != nil {
		return "write-ping", err
	}
	return "", nil
}

func (c *Client) writeClose() (string, error) {
	if err := c.conn.SetWriteDeadline(time.Now().Add(writeWait)); err != nil {
		return "set-close-deadline", err
	}
	body := websocket.FormatCloseMessage(websocket.CloseNormalClosure, "")
	if err := c.conn.WriteMessage(websocket.CloseMessage, body); err != nil {
		return "write-close", err
	}
	return "client-lifecycle-closed", nil
}

// 写数据到websocket的对端
func (c *Client) writePump() {
	c.initLifecycle()
	ticker := time.NewTicker(pingPeriod)
	exitStage := "client-lifecycle-closed"
	var exitErr error
	defer func() {
		ticker.Stop()
		if exitErr != nil && !c.isClosed() {
			// A terminal writer failure must release producers waiting on queue
			// backpressure even if the read pump is itself blocked in Hub.Send.
			c.hub.Unregister(c)
		}
		if exitErr != nil {
			c.quietLog("[%s] websocket write pump exit email=%s stage=%s err=%v", c.tag, c.Email, exitStage, exitErr)
		} else {
			c.quietLog("[%s] websocket write pump exit email=%s stage=%s", c.tag, c.Email, exitStage)
		}
		if err := c.conn.Close(); err != nil {
			c.quietLog("[%s] websocket connection close email=%s err=%v", c.tag, c.Email, err)
		}
	}()
	var lastSlowDataLog time.Time
	write := func(message *Message) bool {
		c.releaseSlot()
		exitStage, exitErr = c.writeMessage(message, &lastSlowDataLog)
		return exitErr == nil
	}

	for {
		select {
		case message := <-c.send:
			if !write(message) {
				return
			}
		case <-ticker.C:
			exitStage, exitErr = c.writePing()
			if exitErr != nil {
				return
			}
		case <-c.done:
			// No new message can be admitted after done closes. Drain everything
			// already accepted before closing the websocket.
			for {
				select {
				case message := <-c.send:
					if !write(message) {
						return
					}
				default:
					exitStage, exitErr = c.writeClose()
					return
				}
			}
		}
	}
}

// 服务器从websocket的客户端读取数据
func (c *Client) serverReadPump() {
	defer c.hub.Disconnect(c)
	c.conn.SetReadDeadline(time.Now().Add(pongWait))
	c.conn.SetPongHandler(func(string) error { c.conn.SetReadDeadline(time.Now().Add(pongWait)); return nil })
	for {
		_, p, err := c.conn.ReadMessage()
		if err != nil {
			if websocket.IsUnexpectedCloseError(err, websocket.CloseGoingAway, websocket.CloseAbnormalClosure) {
				log.Printf("nat_debug_read_message_error: %v", err)
			}
			break
		}
		msg, err := decodeMessage(p)
		if err != nil {
			log.Printf("nat_debug_decode_message_error: %v", err)
			break
		}
		if config.DebugLevel >= config.LevelDebugBody {
			md5Val, _ := md5Byte(msg.Body)
			log.Println("nat_debug_read_from_websocket", msg.ID, msg.Method, md5Val)
		}
		if c.hub.peerTCP.handle(c, msg) {
			continue
		}
		// 直连信令不进数据面: 服务端只转交地址, 不参与 A<->C 的字节转发。
		if handleDirectServer(c, msg) {
			continue
		}
		// UDP 中继信令同理: 数据面走的是另一条 UDP 通道, websocket 上只有这条回执。
		if handleRelayUDPServer(c, msg) {
			continue
		}
		// 文件中继信令 + 数据: 与前两者不同, 数据本身也走这条 websocket(见
		// file_relay.go), 所以这里连普通数据消息也要接住, 不能只拦信令方法。
		if handleFileRelayServer(c, msg) {
			continue
		}
		// 每条服务端 websocket 固定使用接入时绑定的 BridgeHub；全局状态热切换时，
		// 旧连接不会把消息误投到新一代 bridge 表。
		if c.bridge != nil && (msg.Method == "" || msg.Method == METHOD_CLOSE) {
			msg.bridgeOwner = c
			c.bridge.broadcast <- msg
		}
	}
}

// 本地从websocket服务端取数据
func (c *Client) localReadPump() {
	for {
		_, p, err := c.conn.ReadMessage()
		if err != nil {
			// -send/-recv 收尾时主动关连接, 这里必然读到一个错误, 那不是故障。
			c.quietLog("%s nat_local_debug_read_error %s", c.tag, err.Error())
			return
		}

		msg, err := decodeMessage(p)
		if err != nil {
			c.quietLog("%s nat_local_debug_decode_error %s", c.tag, err.Error())
			return
		}
		if config.DebugLevel >= config.LevelDebugBody {
			md5Val, _ := md5Byte(msg.Body)
			log.Println(trace.ID(msg.ID), c.tag, "nat_local_read_from_websocket_message", msg.Method, md5Val)
		}

		if handlePeerTCPClient(c, msg) {
			continue
		}
		// 直连信令(d_punch / d_offer)由直连运行时消费, 不走 bridge。
		if handleDirectClient(c, msg) {
			continue
		}
		// UDP 中继信令(u_open)同理: 它只是让本端去建那条 UDP 上行, 数据不走 websocket。
		if handleRelayUDPClient(c, msg) {
			continue
		}
		// 文件中继(发送方等 ready、接收方收数据): 数据本身也走这条 websocket。
		if handleFileRelayClient(c, msg) {
			continue
		}

		if msg.Method == METHOD_CREATE {
			if msg.Type == ConnTCP {
				log.Printf("nat_forward_create_received server=%q forward_id=%d entry_tag=%q", c.tag, msg.ID, msg.Tag)
			}
			// ConnHTTP: dial 本地代理; ConnTCP: 按入口端口查写死的 target。
			// 查不到 target 或 dial 失败: 不建 bridge, 回 CLOSE 让服务端拆链。
			proxConn, derr := dialForCreate(c, msg)
			if derr != nil {
				log.Println(trace.ID(msg.ID), c.tag, "nat_local_debug dial error", msg.Type, msg.Tag, derr.Error())
				// 把拒绝原因带回给服务端(经 Body, METHOD_CLOSE 平时不用这个字段, 见
				// nat/message.go): 否则服务端只看得到"连接没数据就断了", 真正的原因
				// (比如查不到 forward 映射)只留在这台机器自己的本地日志里。
				closeMsg := &Message{ID: msg.ID, Type: msg.Type, Method: METHOD_CLOSE, Body: []byte(derr.Error())}
				if err := c.hub.Send(&CMessage{client: c, message: closeMsg}); err != nil {
					log.Println(trace.ID(msg.ID), c.tag, "nat_local_debug send close error", err)
				}
				continue
			}
			b := c.bridge.Register(c, msg.ID, msg.Type, proxConn)
			go func() {
				written, err := b.WritePump()
				logCopyErr(trace.ID(msg.ID), "nat_local_debug websocket->local", err)
				if config.DebugLevel >= config.LevelDebug {
					log.Println(trace.ID(msg.ID), c.tag, "nat debug response size", written)
				}
			}()

			// 从tcp返回数据到ws
			go func() {
				defer b.Unregister()
				if msg.Type == ConnTCP {
					defer log.Println(trace.ID(msg.ID), c.tag, "local tcp forward closed")
				}
				readSize, err := b.CopyBuffer(b, proxConn, "local")
				logCopyErr(trace.ID(msg.ID), "nat_local_debug local->websocket", err)
				if config.DebugLevel >= config.LevelDebug {
					log.Println(trace.ID(msg.ID), c.tag, "nat debug request body size", readSize)
				}
				b.CloseWrite()
			}()
		} else {
			c.bridge.broadcast <- msg
		}
	}
}

func logCopyErr(traceID, name string, err error) {
	if err == nil {
		return
	}
	if config.DebugLevel >= config.LevelLong {
		log.Println(traceID, name, err.Error())
	} else if err != io.EOF {
		log.Println(traceID, name, err.Error())
	}
}
