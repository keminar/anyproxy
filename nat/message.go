package nat

import (
	"bytes"
	"encoding/gob"
	"time"
)

// METHOD_CREATE 创建连接命令
const METHOD_CREATE = "create"

// METHOD_CLOSE 关闭连接命令
const METHOD_CLOSE = "close"

// 连接类型: 与 ID 组成复合键, 使 http 与 tcp 两路的 id 即便同号也不会在同一个
// BridgeHub(服务端全局 ServerBridge, 或订阅方每条 server 连接各自的 bridge)中
// 互相串扰(两路各自的采番器都可从 1 起步)。
const (
	ConnHTTP uint8 = 0 //现有 HTTP 转发路径
	ConnTCP  uint8 = 1 //裸 TCP 端口转发路径

	// ConnFileRelay 文件中继路径(见 nat/file_relay.go)。
	//
	// 必须与 ConnTCP 分开: 中继的 ID 来自 fileRelay.nextID, 裸TCP转发的 ID 来自
	// forwardInc, 两个计数器各自从 1 起步、互不知情, 共用同一个 Type 就迟早撞号。
	// 而订阅方那侧是文件中继**先**做分发判断的, 撞上之后转发的数据(比如 RDP)会被
	// 中继抢走推进加密字节流里 —— 结果是文件这边帧边界错位(报出离谱的帧长度), RDP
	// 那边数据被偷走当场断线。分开 Type 之后 (ID,Type) 复合键天然不会相交。
	ConnFileRelay uint8 = 2
	ConnPeerTCP   uint8 = 3 // client-initiated TCP via the WebSocket broker
)

// SEND_CHAN_LEN 发送通道长度
const SEND_CHAN_LEN = 400

// AuthMessage 认证
type AuthMessage struct {
	User  string
	Email string
	Token string
	Xtime int64

	// Direct 表示本订阅方参与 QUIC 直连(配了 direct.accept 或 direct.rules[])。
	//
	// 服务端据此放行空订阅: 直连拓扑下入口在订阅方自己机器上, 服务端不需要配
	// server.forward, 订阅方也不需要 subscribe 头部规则, 两边都为空时若不放行,
	// 直连的双方都会在握手阶段被 "subscribe empty err" 拒掉。
	// 不参与 token 计算; 旧版客户端不发这个字段, 反序列化为 false, 行为不变。
	Direct bool

	// Receive 表示本订阅方配了 websocket.client.receive.dir, 可能被别人 -send/-recv。
	//
	// 同样用于放行空订阅: 中继路径(-via relay)收发文件都要服务端从 hub 里按 email
	// 查到这条连接(见 nat/file_relay.go GetClientByEmail), 不要求配 direct.accept ——
	// 这条连接本身不参与直连打洞、也没有 forward/subscribe, 若不额外放行就会在这里
	// 被当成"什么都不做"的空连接拒掉, receive 也就永远收不到任何东西。
	// 不参与 token 计算; 旧版客户端不发这个字段, 反序列化为 false, 行为不变。
	Receive bool

	// KeyAuth 表示本端要走密钥对鉴权(client.key), 此时 Token/Xtime 无意义。
	// 服务端见到它会回一个 AuthChallenge 而不是 "ok", 客户端签名后再发
	// AuthSignature, 见 authkey.go。旧版客户端不发这个字段, 走原来的密码流程。
	KeyAuth bool
}

// SubscribeMessage 订阅
type SubscribeMessage struct {
	Key string
	Val string
}

// Message 普通消息体
type Message struct {
	ID     uint
	Type   uint8 //连接类型(ConnHTTP/ConnTCP), 与 ID 组成复合键
	Method string
	// Body 数据消息(Method 为空)时是要转发的业务字节; METHOD_CLOSE 时借用同一个字段
	// 承载拒绝/关闭原因(可为空), 两种用法按 Method 互斥, 不会混淆(见 Bridge.CloseReason)。
	Body []byte
	Tag  string //仅 METHOD_CREATE 用: 服务端裸TCP入口的 forward tag, 订阅方据此查固定 target

	// queuedAt is local to the send queue and is not encoded by gob.
	queuedAt time.Time

	// Authenticated sender for legacy server-side bridge delivery; never encoded.
	bridgeOwner *Client
}

func (m *Message) isTCPForwardMessage() bool {
	return m.Type == ConnTCP && (m.Method == "" || m.Method == METHOD_CREATE || m.Method == METHOD_CLOSE)
}

// CMessage 普通消息体的复合类型，标记要向哪个Client发送
type CMessage struct {
	client  *Client
	message *Message

	// done 可选: 非 nil 时 Hub.Send 会把投递结果回送一次(nil 表示已进入该 Client
	// 的发送队列, 非 nil 表示 Client 已注销/关闭)。队列满时 Hub.Send 会对该 Client
	// 的生产者施加反压, 不再丢消息或断开 websocket。
	done chan error
}

// signal 把投递结果回送给设置了 done 的调用方; 没设就是无操作。
// 使用缓冲为 1 的 channel；没有接收方时也不能阻塞发送方。
func (c *CMessage) signal(err error) {
	if c.done == nil {
		return
	}
	select {
	case c.done <- err:
	default:
	}
}

// 转成二进制
func (m *Message) encode() ([]byte, error) {
	var buf bytes.Buffer
	enc := gob.NewEncoder(&buf)
	err := enc.Encode(*m)
	return buf.Bytes(), err
}

// 转成struct
func decodeMessage(data []byte) (*Message, error) {
	var buf bytes.Buffer
	var m Message
	_, err := buf.Write(data)
	if err != nil {
		return &m, err
	}
	dec := gob.NewDecoder(&buf)
	err = dec.Decode(&m)
	return &m, err
}
