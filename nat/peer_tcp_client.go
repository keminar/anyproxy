package nat

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/keminar/anyproxy/utils/conf"
)

type peerTCPClient struct {
	mu           sync.Mutex
	nextID       uint
	gone         bool
	streams      map[uint]*peerTCPLocalStream
	pendingDials int // includes aborted dials that have not returned yet

	// Bound asynchronous abort delivery on a stalled carrier.
	abortWaiters atomic.Int32
}

type peerTCPLocalStream struct {
	id      uint
	ready   chan struct{} // closed when data transfer is allowed
	done    chan struct{} // closed on normal completion or abort
	bridge  *Bridge
	active  bool
	peerFIN bool

	peerEmail, tag string
	nonce          []byte // target challenge; consumed before dialing
	answered       bool   // initiator emitted its proof
}

func (p *peerTCPClient) addLocked(id uint) *peerTCPLocalStream {
	if p.gone || len(p.streams) >= peerTCPLimit || p.streams[id] != nil {
		return nil
	}
	if p.streams == nil {
		p.streams = make(map[uint]*peerTCPLocalStream)
	}
	s := &peerTCPLocalStream{id: id, ready: make(chan struct{}), done: make(chan struct{})}
	p.streams[id] = s
	return s
}

// Only p.mu owners send to or close Bridge.send. The shared Bridge pumps
// borrow the socket and queue, but don't register them with the legacy hub.
func (s *peerTCPLocalStream) attach(c *Client, conn *net.TCPConn) {
	s.bridge = &Bridge{client: c, reqID: s.id, typ: ConnPeerTCP, conn: conn,
		send: make(chan []byte, 256), peerTCPDone: s.done, lastActive: time.Now().UnixNano()}
}

func (p *peerTCPClient) stopLocked(s *peerTCPLocalStream) {
	delete(p.streams, s.id)
	close(s.done)
	if s.bridge != nil {
		if !s.peerFIN {
			close(s.bridge.send)
		}
		_ = s.bridge.conn.Close()
	}
}

func (p *peerTCPClient) closeAll() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.gone = true
	for _, s := range p.streams {
		p.stopLocked(s)
	}
}

func (p *peerTCPClient) finish(c *Client, s *peerTCPLocalStream, abort bool) {
	p.mu.Lock()
	if p.streams[s.id] != s {
		p.mu.Unlock()
		return
	}
	p.stopLocked(s)
	p.mu.Unlock()
	if abort {
		sendPeerTCPAbort(c, s.id, "")
	}
}

func (d *directPeer) handlePeerTCPEntry(conn *net.TCPConn, rule conf.ClientDirect) {
	defer conn.Close()
	c := d.client()
	if c == nil || c.isClosed() {
		d.logf("websocket TCP entry: broker not connected")
		return
	}
	p := &c.peerTCP
	p.mu.Lock()
	if p.nextID == ^uint(0)-1 {
		p.mu.Unlock()
		return
	}
	p.nextID += 2
	s := p.addLocked(p.nextID)
	if s != nil {
		s.attach(c, conn)
		s.peerEmail, s.tag = rule.Forward.Email, rule.Forward.Tag
	}
	p.mu.Unlock()
	if s == nil {
		d.logf("websocket TCP entry: broker disconnected or relay limit reached")
		return
	}
	m := peerTCPMessage(s.id, peerTCPRequest)
	m.Tag, m.Body = rule.Forward.Tag, []byte(rule.Forward.Email)
	if !c.enqueuePeerTCP(m, 0) {
		p.finish(c, s, false)
		d.logf("websocket TCP entry: broker disconnected or busy")
		return
	}
	timer := time.NewTimer(peerTCPSetupWait + peerTCPQueueWait)
	defer timer.Stop()
	select {
	case <-s.ready:
		timer.Stop()
		p.run(c, s)
	case <-s.done:
	case <-timer.C:
		d.logf("websocket TCP entry: relay setup timed out")
		p.finish(c, s, true)
	}
}

func handlePeerTCPClient(c *Client, m *Message) bool {
	if !isPeerTCPMessage(m) {
		return false
	}
	if m.Type != ConnPeerTCP || m.ID == 0 {
		return true
	}
	p := &c.peerTCP
	if m.Method == peerTCPOpen {
		if m.ID%2 == 1 && validPeerTCPDestination(string(m.Body), m.Tag) {
			p.open(c, m)
		}
		return true
	}
	if m.Tag != "" {
		return true
	}
	if m.Method == peerTCPProof {
		if m.ID%2 == 1 && len(m.Body) == sha256.Size {
			p.verifyAndDial(c, m)
		}
		return true
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	s := p.streams[m.ID]
	if s == nil {
		return true
	}
	switch m.Method {
	case peerTCPChallenge:
		if s.id%2 == 0 && !s.answered && !s.active && len(m.Body) == relayAuthNonceSize {
			if !conf.IsValidUUID(c.uuid) {
				p.stopLocked(s)
				sendPeerTCPAbort(c, s.id, "")
				break
			}
			proof := peerTCPMessage(s.id, peerTCPProof)
			proof.Body = relayAuthMAC(c.uuid, m.Body, peerTCPProofBinding(s.peerEmail, s.tag))
			if !c.enqueuePeerTCP(proof, 0) {
				p.stopLocked(s)
				sendPeerTCPAbort(c, s.id, "")
				break
			}
			s.answered = true
		}
	case peerTCPReady:
		if s.id%2 == 0 && s.answered && !s.active && len(m.Body) == 0 {
			s.active = true
			close(s.ready)
		}
	case peerTCPAbort:
		if len(m.Body) <= peerTCPMaxName {
			p.stopLocked(s)
			c.quietLog("[%s] websocket TCP relay aborted: %q", c.tag, string(m.Body))
		}
	case METHOD_CLOSE:
		if s.active && !s.peerFIN && len(m.Body) == 0 {
			s.peerFIN = true
			// Bound the final drain even when the local TCP consumer stopped reading.
			_ = s.bridge.conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
			close(s.bridge.send)
		}
	case "":
		if s.active && !s.peerFIN && len(m.Body) > 0 && len(m.Body) <= peerTCPMaxData {
			select {
			case s.bridge.send <- m.Body:
			default:
				// A stalled local TCP consumer must not block the WS read pump.
				p.stopLocked(s)
				sendPeerTCPAbort(c, s.id, "")
			}
		}
	}
	return true
}

func peerTCPProofBinding(targetEmail, tag string) string {
	return "anyproxy-ws-tcp-v1\x00" + targetEmail + "\x00" + tag
}

func (p *peerTCPClient) open(c *Client, m *Message) {
	// Accept must be set locally. Use the relay-eligible subset of the local
	// forward table (honors allowRelay:false). There is no address on the wire.
	d := c.directPeerOf()
	email := string(m.Body)
	if d == nil || c != d.client() || !d.cfg.Direct.Accept || c.forward[m.Tag] == "" || !validPeerTCPName(c.Email) {
		sendPeerTCPAbort(c, m.ID, "")
		return
	}
	uuid, ok := d.receiveFor(c).Lookup(email)
	if !ok || !conf.IsValidUUID(uuid) {
		sendPeerTCPAbort(c, m.ID, "")
		return
	}
	nonce := make([]byte, relayAuthNonceSize)
	if _, err := rand.Read(nonce); err != nil {
		sendPeerTCPAbort(c, m.ID, "")
		return
	}
	p.mu.Lock()
	if p.streams[m.ID] != nil {
		p.mu.Unlock()
		return
	}
	s := p.addLocked(m.ID)
	if s != nil {
		s.peerEmail, s.tag, s.nonce = email, m.Tag, nonce
		challenge := peerTCPMessage(s.id, peerTCPChallenge)
		challenge.Body = nonce
		if c.enqueuePeerTCP(challenge, 0) {
			p.mu.Unlock()
			return
		}
		p.stopLocked(s)
	}
	p.mu.Unlock()
	sendPeerTCPAbort(c, m.ID, "")
}

func (p *peerTCPClient) verifyAndDial(c *Client, m *Message) {
	d := c.directPeerOf()
	if d == nil || c != d.client() || c.isClosed() {
		return
	}
	p.mu.Lock()
	s := p.streams[m.ID]
	if s == nil || len(s.nonce) != relayAuthNonceSize {
		p.mu.Unlock()
		return
	}
	nonce := s.nonce
	s.nonce = nil // a proof is accepted at most once
	uuid, ok := d.receiveFor(c).Lookup(s.peerEmail)
	target := c.forward[s.tag]
	if target == "" || p.pendingDials >= peerTCPLimit || !ok || !conf.IsValidUUID(uuid) ||
		!hmac.Equal(m.Body, relayAuthMAC(uuid, nonce, peerTCPProofBinding(c.Email, s.tag))) {
		p.stopLocked(s)
		p.mu.Unlock()
		sendPeerTCPAbort(c, s.id, "")
		return
	}
	p.pendingDials++
	p.mu.Unlock()
	go func() {
		// The existing bypass dialer keeps this local leg out of any TUN loop.
		// A pending dial is bounded, and any result arriving after abort is closed.
		var conn net.Conn
		var err error
		select {
		case <-s.done:
			p.mu.Lock()
			p.pendingDials--
			p.mu.Unlock()
			return
		default:
			conn, err = bypassDial("tcp", target, peerTCPQueueWait)
		}
		p.mu.Lock()
		p.pendingDials--
		p.mu.Unlock()
		if err != nil {
			c.quietLog("[%s] websocket TCP relay dial for tag %q: %v", c.tag, s.tag, err)
			p.finish(c, s, true)
			return
		}
		tcp, ok := conn.(*net.TCPConn)
		if !ok {
			_ = conn.Close()
			p.finish(c, s, true)
			return
		}
		p.mu.Lock()
		if p.streams[s.id] != s {
			p.mu.Unlock()
			_ = tcp.Close()
			return
		}
		s.attach(c, tcp)
		if !c.enqueuePeerTCP(peerTCPMessage(s.id, peerTCPAccept), 0) {
			p.stopLocked(s)
			p.mu.Unlock()
			sendPeerTCPAbort(c, s.id, "")
			return
		}
		s.active = true
		p.mu.Unlock()
		p.run(c, s)
	}()
}

func (p *peerTCPClient) run(c *Client, s *peerTCPLocalStream) {
	b := s.bridge
	pumpDone := make(chan struct{})
	go func() {
		defer close(pumpDone)
		if _, err := b.WritePump(); err != nil {
			p.finish(c, s, true)
		}
	}()
	_, err := b.CopyBuffer(b, b.conn, "websocket TCP relay")
	if err != nil || !c.enqueuePeerTCPUntil(peerTCPMessage(s.id, METHOD_CLOSE), peerTCPQueueWait, s.done) {
		p.finish(c, s, true)
	}
	// An orderly EOF is only a half-close; let the reverse stream drain.
	<-pumpDone
	p.finish(c, s, false)
}
