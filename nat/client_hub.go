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

var (
	errClientNotRegistered = errors.New("client is not registered on this hub")
	errClientClosed        = errors.New("client is closed")
)

// ClientLifecycleEvent 是订阅方连接的一次生命周期变化。connect 在 hub 登记
// 客户端时触发，disconnect 在 hub 注销客户端时触发。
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
// cloudme-broker）把连接/断开事件记到自己那侧；请在启动服务前设置。
//
// 同一 Hub 的回调串行执行。回调可以查询 Hub 状态，但不得阻塞或注册、注销连接；
// 需要落库/网络 I/O 的实现应把事件投进自己的带缓冲队列，由后台 goroutine 消费。
// 在线状态应按 Email 维护活跃 ConnID 集合；下线事件只移除对应连接。
var ClientLifecycle func(ClientLifecycleEvent)

var lifecycleConnSeq atomic.Uint64

// Hub maintains the set of active clients. A full send queue only blocks
// producers targeting that client, not lifecycle operations or other clients.
type Hub struct {
	lifecycleMu sync.Mutex
	onLifecycle func(ClientLifecycleEvent)

	mu      sync.RWMutex
	clients map[*Client]uint64
	peerTCP peerTCPBroker
}

func newHub() *Hub {
	return &Hub{
		clients: make(map[*Client]uint64),
		onLifecycle: func(event ClientLifecycleEvent) {
			if hook := ClientLifecycle; hook != nil {
				hook(event)
			}
		},
	}
}

func (h *Hub) emit(kind string, client *Client, id uint64) {
	h.onLifecycle(ClientLifecycleEvent{
		Kind:     kind,
		ConnID:   id,
		Email:    client.Email,
		User:     client.User,
		RemoteIP: client.RemoteIP,
		At:       time.Now(),
	})
}

// Register makes the client visible and emits its connect event before returning.
func (h *Hub) Register(client *Client) int {
	client.initLifecycle()
	h.lifecycleMu.Lock()
	defer h.lifecycleMu.Unlock()

	h.mu.Lock()
	if _, exists := h.clients[client]; exists || client.isClosed() {
		n := len(h.clients)
		h.mu.Unlock()
		return n
	}
	id := lifecycleConnSeq.Add(1)
	h.clients[client] = id
	n := len(h.clients)
	h.mu.Unlock()
	h.emit("connect", client, id)
	return n
}

// Unregister removes the client and releases producers blocked by backpressure.
func (h *Hub) Unregister(client *Client) bool {
	return h.remove(client, false)
}

func (h *Hub) remove(client *Client, force bool) bool {
	h.lifecycleMu.Lock()
	defer h.lifecycleMu.Unlock()

	h.mu.Lock()
	id, ok := h.clients[client]
	if ok {
		delete(h.clients, client)
		client.closeLifecycle()
	}
	n := len(h.clients)
	h.mu.Unlock()
	if force && client.conn != nil {
		// Close the socket itself instead of waiting for the writer to drain.
		client.conn.Close()
	}
	if !ok {
		return false
	}

	client.closeTCPBridges()
	client.peerTCP.closeAll()
	h.peerTCP.clientGone(client)
	if client.bridge != nil {
		client.bridge.DropClient(client)
	}
	client.quietLog("[%s] client email %s disconnected, total client nums %d\n", client.tag, client.Email, n)
	h.emit("disconnect", client, id)
	fileRelay.clientGone(client)
	return true
}

// Send admits one message to the target client's bounded queue and returns
// when the message has been queued or the connection has closed.
func (h *Hub) Send(cmessage *CMessage) error {
	if cmessage == nil || cmessage.client == nil || cmessage.message == nil {
		if cmessage != nil {
			cmessage.signal(errClientNotRegistered)
		}
		return errClientNotRegistered
	}

	if config.DebugLevel >= config.LevelDebug {
		log.Println("client nums", h.ClientCount())
	}
	if config.DebugLevel >= config.LevelDebugBody {
		md5Val, _ := md5Byte(cmessage.message.Body)
		log.Println("nat_debug_write_client_hub", cmessage.message.ID, cmessage.message.Method, md5Val)
	}

	h.mu.RLock()
	_, registered := h.clients[cmessage.client]
	h.mu.RUnlock()
	if !registered {
		cmessage.signal(errClientNotRegistered)
		return errClientNotRegistered
	}

	err := cmessage.client.enqueue(cmessage.message)
	cmessage.signal(err)
	return err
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
	h.remove(client, true)
}

// ClientCount returns the number of registered clients.
func (h *Hub) ClientCount() int {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.clients)
}

// GetClientByEmail returns the first subscriber matching email.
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

// GetClient returns a subscriber matching the request headers.
func (h *Hub) GetClient(header http.Header) *Client {
	h.mu.RLock()
	defer h.mu.RUnlock()
	for client := range h.clients {
		for _, s := range client.Subscribe {
			val := header.Get(s.Key)
			if val != "" && val == s.Val {
				return client
			}
		}
	}
	return nil
}
