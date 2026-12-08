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

	// Buffered channel of outbound messages.
	send chan *Message

	// TCP bridges live as long as this exact WebSocket client. Keeping a separate
	// set lets disconnect also close bridges that have received a TCP half-close.
	tcpBridgeMu   sync.Mutex
	tcpBridges    map[*Bridge]struct{}
	tcpBridgeGone bool

	// 用户
	User string

	Email string

	// AuthData is immutable application-owned admission data for this connection.
	AuthData   any
	registered chan struct{} // optional acknowledgement for admission-controlled registration

	// RemoteIP 是这条连接建立时的 TCP 对端 IP。服务端(serveWs)才赋值, 订阅方侧
	// 保持零值。用对端地址而不是 X-Real-IP 等头部: 头部由客户端自己写, 可被伪造,
	// 生命周期事件里把它当"这台机器从哪连过来"的证据会误导排障。
	RemoteIP string

	// 订阅特征
	Subscribe []SubscribeMessage

	// 以下两个仅订阅方(client)侧使用, 服务端(nat/conn.go 的 serveWs 构造 Client 时)不赋值,
	// 保持零值即可(服务端连接不会走 localReadPump/dialForCreate)
	bridge  *BridgeHub        // 替代原全局 LocalBridge, 每条 server 连接一份, 避免多连接间请求ID撞车
	forward map[string]string // 替代原全局 localForward, 每条 server 连接一份, 避免入口 tag 撞车

	// tag 日志前缀, 区分多条并发连接。服务端(nat/conn.go 的 serveWs)按连接序号生成,
	// 订阅方(nat/handler.go)用 cfg.Connect, 两套编号各自只在自己进程的日志里有意义。
	tag string

	// QUIC 直连运行时(仅订阅方侧使用, 见 nat/direct_accept.go / direct_entry.go)。
	// 服务端侧不存端点: 端点由对端在收到请求时当场探测并回报, 不预先缓存。
	directMu sync.Mutex
	direct   *directPeer

	// UDP 中继运行时(仅订阅方侧, 见 nat/relay_udp_client.go)。与 direct 一样挂在
	// wsClientConn 上, 每次重连重新挂到新的 Client。
	uplink *udpUplink

	// receive 仅订阅方侧: 接收文件的配置, 供文件中继在这条连接上收文件时查
	// receive.dir/allow(见 file_relay.go 的 onFileRelayOpen)。不要求开 direct.accept——
	// 中继路径不依赖 QUIC 直连那一套。
	receive conf.ClientReceive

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

// 写数据到websocket的对端
func (c *Client) writePump() {
	ticker := time.NewTicker(pingPeriod)
	defer func() {
		ticker.Stop()
		c.conn.Close()
	}()
	var lastSlowDataLog time.Time
	for {
		select {
		case message, ok := <-c.send: //ok为判断channel是否关闭
			dequeuedAt := time.Now()
			c.conn.SetWriteDeadline(dequeuedAt.Add(writeWait))
			if !ok {
				// -send/-recv 收尾时正是这么退的(hub 注销 -> 关 send), 不是异常。
				c.quietLog("nat_debug_client_send_chan_close")
				// The hub closed the channel.
				c.conn.WriteMessage(websocket.CloseMessage, []byte{})
				return
			}

			var queueWait time.Duration
			var queueDepth int
			if !message.queuedAt.IsZero() {
				queueWait = dequeuedAt.Sub(message.queuedAt)
				queueDepth = len(c.send)
			}
			w, err := c.conn.NextWriter(websocket.BinaryMessage)
			if err != nil {
				c.logForwardWrite(message, "next-writer", queueWait, time.Since(dequeuedAt), queueDepth, 0, err, &lastSlowDataLog)
				return
			}

			if config.DebugLevel >= config.LevelDebugBody {
				md5Val, _ := md5Byte(message.Body)
				log.Println("nat_debug_write_websocket", message.ID, message.Method, md5Val, "\n", string(message.Body))
			}
			msgByte, _ := message.encode()
			var writeStart time.Time
			if !message.queuedAt.IsZero() {
				writeStart = time.Now()
			}
			_, writeErr := w.Write(msgByte)
			closeErr := w.Close()
			if !writeStart.IsZero() {
				stage, err := "write-frame", writeErr
				if err == nil {
					err = closeErr
				}
				c.logForwardWrite(message, stage, queueWait, time.Since(writeStart), queueDepth, len(msgByte), err, &lastSlowDataLog)
			}
			if closeErr != nil {
				return
			}
		case <-ticker.C:
			c.conn.SetWriteDeadline(time.Now().Add(writeWait))
			if err := c.conn.WriteMessage(websocket.PingMessage, nil); err != nil {
				return
			}
		}
	}
}

// 服务器从websocket的客户端读取数据
func (c *Client) serverReadPump() {
	defer func() {
		c.hub.unregister <- c
		c.conn.Close()
	}()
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
		// 先取一份快照再投递(见 conn.go 的 serverState)。拿不到 bridge 只有两种情况:
		// 服务没起来, 或者本用例已经收尾、这条连接是上一轮残留的 goroutine。以前这里
		// 直接解引用全局指针, 那两种情况下就是 nil 崩溃。
		b := currentServerState().bridge
		if b == nil {
			continue
		}
		b.broadcast <- msg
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
				c.hub.broadcast <- &CMessage{client: c, message: closeMsg}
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
