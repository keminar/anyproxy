package nat

import (
	"log"
	"net"
	"time"

	"github.com/keminar/anyproxy/config"
)

// BridgeHub 桥接组
type BridgeHub struct {
	// Registered clients.
	bridges map[*Bridge]bool

	// Inbound messages from the clients.
	broadcast chan *Message

	// Register requests from the clients.
	register chan *Bridge

	// Unregister requests from clients.
	unregister chan *Bridge

	dropClient chan dropClientRequest
}

type dropClientRequest struct {
	client *Client
	done   chan struct{}
}

func newBridgeHub() *BridgeHub {
	// 无缓冲通道，保证并发安全
	return &BridgeHub{
		broadcast:  make(chan *Message),
		register:   make(chan *Bridge),
		unregister: make(chan *Bridge),
		dropClient: make(chan dropClientRequest),
		bridges:    make(map[*Bridge]bool),
	}
}

func (h *BridgeHub) run() {
	for {
		select {
		case bridge := <-h.register:
			if bridge.client != nil && bridge.client.isClosed() {
				close(bridge.send)
				bridge.conn.Close()
				continue
			}
			if bridge.typ == ConnTCP && bridge.client != nil && !bridge.client.trackTCPBridge(bridge) {
				// Registration raced with disconnect after the caller selected this client.
				bridge.conn.Close()
				close(bridge.send)
				continue
			}
			h.bridges[bridge] = true
		case bridge := <-h.unregister:
			if bridge.typ == ConnTCP && bridge.client != nil {
				bridge.client.untrackTCPBridge(bridge)
			}
			if _, ok := h.bridges[bridge]; ok {
				delete(h.bridges, bridge)
				close(bridge.send)
				if bridge.client != nil && bridge.client.isClosed() {
					bridge.conn.Close()
				}
			}
		case req := <-h.dropClient:
			for bridge := range h.bridges {
				if bridge.client != req.client {
					continue
				}
				delete(h.bridges, bridge)
				close(bridge.send)
				bridge.conn.Close()
			}
			close(req.done)
		case message := <-h.broadcast:
			if config.DebugLevel >= config.LevelDebug {
				log.Println("bridge nums", len(h.bridges))
			}
			if config.DebugLevel >= config.LevelDebugBody {
				md5Val, _ := md5Byte(message.Body)
				log.Println("nat_debug_write_bridge_hub", message.ID, message.Method, md5Val)
			}
		Exit:
			for bridge := range h.bridges {
				if bridge.reqID != message.ID || bridge.typ != message.Type ||
					(message.bridgeOwner != nil && bridge.client != message.bridgeOwner) {
					continue
				}
				if message.Method == METHOD_CLOSE {
					// 顺序要紧: 必须先记原因再关通道, 靠 channel close 的 happens-before
					// 保证调用方在 WritePump 返回后读到的是这次写入的值(见 Bridge.CloseReason)。
					bridge.setCloseReason(string(message.Body))
					close(bridge.send)
					delete(h.bridges, bridge)
					// A normal CLOSE is a half-close: let WritePump drain queued data.
					// A rejection must also wake the TCP reader.
					if len(message.Body) != 0 {
						bridge.conn.Close()
					}
					break Exit
				}
				select {
				case bridge.send <- message.Body:
					break Exit
				default: // 当send chan写不进时会走进default，防止某一个send卡着影响整个系统
					log.Println("net_bridge_send_chan_full", message.ID)
					close(bridge.send)
					delete(h.bridges, bridge)
					bridge.conn.Close()
				}
			}
		}
	}
}

// DropClient closes every bridge owned by client and waits until the bridge map
// no longer contains any of them.
func (h *BridgeHub) DropClient(client *Client) {
	done := make(chan struct{})
	h.dropClient <- dropClientRequest{client: client, done: done}
	<-done
}

// Register 注册。typ 与 ID 组成复合键(ConnHTTP/ConnTCP)。
func (h *BridgeHub) Register(c *Client, ID uint, typ uint8, conn *net.TCPConn) *Bridge {
	b := &Bridge{bridgeHub: h, reqID: ID, typ: typ, conn: conn, send: make(chan []byte, 1000), client: c, lastActive: time.Now().UnixNano()}
	h.register <- b
	return b
}

func (c *Client) trackTCPBridge(b *Bridge) bool {
	c.tcpBridgeMu.Lock()
	defer c.tcpBridgeMu.Unlock()
	if c.tcpBridgeGone {
		return false
	}
	if c.tcpBridges == nil {
		c.tcpBridges = make(map[*Bridge]struct{})
	}
	c.tcpBridges[b] = struct{}{}
	return true
}

func (c *Client) untrackTCPBridge(b *Bridge) {
	c.tcpBridgeMu.Lock()
	delete(c.tcpBridges, b)
	c.tcpBridgeMu.Unlock()
}

func (c *Client) closeTCPBridges() {
	c.tcpBridgeMu.Lock()
	c.tcpBridgeGone = true
	bridges := c.tcpBridges
	c.tcpBridges = nil
	c.tcpBridgeMu.Unlock()

	for b := range bridges {
		// Closing the TCP socket wakes blocked reads and writes. Unregister also
		// wakes a WritePump waiting for its next message on the bridge channel.
		b.conn.Close()
		b.Unregister()
	}
}
