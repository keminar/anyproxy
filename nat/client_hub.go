package nat

import (
	"errors"
	"log"
	"sync"
	"sync/atomic"
	"time"

	"github.com/keminar/anyproxy/config"
	"github.com/keminar/anyproxy/proto/http"
)

// ClientLifecycleEvent 是订阅方连接的一次生命周期变化。connect 在 hub 登记
// 客户端时触发，disconnect 在 hub 注销客户端时触发——两个事件都来自 hub 自己的
// 串行 run() 循环，而不是靠读循环退出或超时推断，所以与实际连接状态一一对应。
type ClientLifecycleEvent struct {
	// Kind 取 "connect" 或 "disconnect"。
	Kind string
	// ConnID 在当前进程内唯一；同一连接的 connect 和 disconnect 使用相同 ID。
	// 进程重启后会重新编号，不是跨进程的持久标识。
	ConnID uint64
	// Email 是订阅方报上来的 email（cloudme 下为 "{machine_key}@{org_slug}"）。
	Email string
	// User 是订阅方报上来的用户名。
	User string
	// RemoteIP 是服务端解析的客户端地址，可能来自可信代理。
	RemoteIP string
	// At 是事件发生的时刻。
	At time.Time
}

// ClientLifecycle 是可选的客户端连接生命周期回调。供嵌入 nat 的服务端（如
// cloudme-broker）把连接/断开事件记到自己那侧；为 nil 时完全不触发，现有行为不变。
//
// 回调在 hub.run() 的串行循环里同步调用，**必须立即返回、不得阻塞**：这里卡住会
// 阻塞整条 hub 的消息广播。需要落库/网络 I/O 的实现应把事件投进自己的带缓冲队列
// 由后台 goroutine 消费，队列满时宁愿丢事件也不要等。
// 在线状态应按 Email 维护活跃 ConnID 集合；下线事件只移除对应连接。
var ClientLifecycle func(ClientLifecycleEvent)

var lifecycleConnSeq atomic.Uint64

// Hub maintains the set of active clients and broadcasts messages to the
// clients.
type Hub struct {
	// mu 保护 clients。register/unregister/broadcast 由 run() 那个 goroutine 串行处理,
	// 本来不需要加锁; 但 GetClientByEmail/GetClient(direct_broker.go、forward.go、
	// file_relay.go、relay_udp_server.go 等都会调)是从各自连接的读循环 goroutine 直接
	// 同步读 clients 的, 并不经过 run() 那几个 channel——不加锁就是并发读写 map, 轻则
	// -race 报错, 重则 "fatal error: concurrent map read and map write" 直接崩掉进程。
	mu sync.RWMutex
	// Clients and their lifecycle connection IDs.
	clients map[*Client]uint64

	// Inbound messages from the clients.
	broadcast chan *CMessage

	// Register requests from the clients.
	register chan *Client

	// Unregister requests from clients.
	unregister chan *Client
	disconnect chan disconnectRequest
}

type disconnectRequest struct {
	client *Client
	done   chan struct{}
}

func newHub() *Hub {
	// 无缓冲通道，保证并发安全
	return &Hub{
		broadcast:  make(chan *CMessage),
		register:   make(chan *Client),
		unregister: make(chan *Client),
		disconnect: make(chan disconnectRequest),
		clients:    make(map[*Client]uint64),
	}
}

func (h *Hub) run() {
	h.runWithLifecycle(func(event ClientLifecycleEvent) {
		if hook := ClientLifecycle; hook != nil {
			hook(event)
		}
	})
}

func (h *Hub) runWithLifecycle(hook func(ClientLifecycleEvent)) {
	// 始终在 Hub 锁外通知，回调可以查询 Hub 状态。
	emit := func(kind string, client *Client, id uint64) {
		hook(ClientLifecycleEvent{
			Kind:     kind,
			ConnID:   id,
			Email:    client.Email,
			User:     client.User,
			RemoteIP: client.RemoteIP,
			At:       time.Now(),
		})
	}
	remove := func(client *Client, force bool) {
		h.mu.Lock()
		id, ok := h.clients[client]
		if ok {
			delete(h.clients, client)
		}
		n := len(h.clients)
		h.mu.Unlock()
		if force && client.conn != nil {
			// Close the socket itself: closing send alone can drain queued frames first.
			client.conn.Close()
		}
		if ok {
			close(client.send)
			client.closeTCPBridges()
			client.quietLog("[%s] client email %s disconnected, total client nums %d\n", client.tag, client.Email, n)
			emit("disconnect", client, id)
			// Tear down file relay routes even if the reader hasn't stopped yet.
			fileRelay.clientGone(client)
		}
	}
	for {
		select {
		case client, ok := <-h.register:
			if !ok {
				return
			}
			h.mu.Lock()
			if _, exists := h.clients[client]; exists {
				h.mu.Unlock()
				continue
			}
			id := lifecycleConnSeq.Add(1)
			h.clients[client] = id
			h.mu.Unlock()
			emit("connect", client, id)
			if client.registered != nil {
				close(client.registered)
			}
		case client := <-h.unregister:
			remove(client, false)
		case request := <-h.disconnect:
			remove(request.client, true)
			close(request.done)
		case cmessage := <-h.broadcast:
			if config.DebugLevel >= config.LevelDebug {
				log.Println("client nums", h.ClientCount())
			}
			if config.DebugLevel >= config.LevelDebugBody {
				md5Val, _ := md5Byte(cmessage.message.Body)
				log.Println("nat_debug_write_client_hub", cmessage.message.ID, cmessage.message.Method, md5Val)
			}
			// 使用broadcast 无缓冲且不会关闭解决并发问题
			// 如果在外部直接写client.send,会与close()有并发安全冲突
			//
			// 投递结果要回报给调用方(见 CMessage.done): 队列满时这条消息是被丢掉的,
			// 不告知的话发送方会以为发成功了 —— 对文件中继这种"一个字节流切成多条
			// 消息"的用法, 悄悄少一条就是对端帧错位, 排查起来毫无头绪。
			err := errors.New("client is not registered on this hub")
			// 队列满被踢的客户端在这里记一次: 它不会走 unregister 分支, 不补上就
			// 少一条下线事件。先暂存 client、解锁后再发 hook, 避免在锁内调外部代码。
			var dropped *Client
			var droppedID uint64
			h.mu.Lock()
		Exit:
			for client, id := range h.clients {
				if client != cmessage.client {
					continue
				}
				message := cmessage.message
				if client.traceForwardWrites && message.isTCPForwardMessage() {
					// The timestamp belongs to this delivery, not the caller's message.
					queued := *message
					queued.queuedAt = time.Now()
					message = &queued
				}
				select {
				case client.send <- message:
					err = nil
					break Exit
				default: // 当send chan写不进时会走进default，防止某一个send卡着影响整个系统
					close(client.send)
					delete(h.clients, client)
					dropped, droppedID = client, id
					log.Printf("net_client_send_chan_full, client email %s disconnected\n", client.Email)
					err = errors.New("send queue is full, this client was disconnected")
					break Exit
				}
			}
			h.mu.Unlock()
			if dropped != nil {
				dropped.closeTCPBridges()
				emit("disconnect", dropped, droppedID)
			}
			cmessage.signal(err)
		}
	}
}

// Clients returns a snapshot of the currently registered clients. Callers must
// treat the Client fields as read-only and perform I/O outside the hub lock.
func (h *Hub) Clients() []*Client {
	h.mu.RLock()
	defer h.mu.RUnlock()
	clients := make([]*Client, 0, len(h.clients))
	for client := range h.clients {
		clients = append(clients, client)
	}
	return clients
}

// Disconnect removes and closes this exact connection, not a later connection
// with the same identity. It waits for the hub to complete the removal.
func (h *Hub) Disconnect(client *Client) {
	done := make(chan struct{})
	h.disconnect <- disconnectRequest{client: client, done: done}
	<-done
}

// ClientCount 目前登记着的客户端数量, 仅供日志/统计用。
func (h *Hub) ClientCount() int {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.clients)
}

// GetClientByEmail 按email获取订阅者(裸TCP转发用, 无http头可匹配)。
// 同email多连接时返回首个命中; 无命中返回nil。
func (h *Hub) GetClientByEmail(email string) *Client {
	if email == "" {
		return nil
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	for client := range h.clients {
		if client.Email == email {
			return client
		}
	}
	return nil
}

// GetClient 获取某一个订阅者
func (h *Hub) GetClient(header http.Header) *Client {
	h.mu.RLock()
	defer h.mu.RUnlock()
	for client := range h.clients {
		for _, s := range client.Subscribe {
			val := header.Get(s.Key)
			//log.Println("debug", client.Email, s.Key, s.Val, val)
			if val != "" && val == s.Val {
				return client
			}
		}
	}
	return nil
}
