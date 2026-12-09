package nat

import (
	"crypto/sha256"
	"log"
	"strings"
	"sync"
	"time"
)

// ConnPeerTCP wire protocol. Source request IDs are even; broker-allocated
// destination IDs are odd. Neither namespace overlaps other Message types.
// Request (A→B) names the target and tag. Open (B→C) carries the tag and
// broker-authenticated source email. Before dialing, C challenges A via B.
// Accept (C→B) follows local UUID proof and a successful local TCP dial and
// permits B to send Ready (B→A). Data and Close (FIN) are allowed only after
// acceptance; Abort terminates both directions, including pending setup.
const (
	peerTCPRequest   = "ws_tcp_request_proof" // old brokers must not set up a proof-less route
	peerTCPChallenge = "ws_tcp_challenge"
	peerTCPProof     = "ws_tcp_proof"
	peerTCPOpen      = "ws_tcp_open"
	peerTCPAccept    = "ws_tcp_accept"
	peerTCPReady     = "ws_tcp_ready"
	peerTCPAbort     = "ws_tcp_abort"

	peerTCPSetupWait = 15 * time.Second
	peerTCPQueueWait = 5 * time.Second
	peerTCPLimit     = 128 // concurrent streams per exact WebSocket connection
	peerTCPMaxName   = 255
	peerTCPMaxData   = 8 * 1024 // Bridge.CopyBuffer chunk size
)

func isPeerTCPMessage(m *Message) bool {
	switch m.Method {
	case peerTCPRequest, "ws_tcp_request", peerTCPOpen, peerTCPChallenge, peerTCPProof, peerTCPAccept, peerTCPReady, peerTCPAbort:
		return true // reserve these methods even if the sender forges the type
	}
	return m.Type == ConnPeerTCP
}

func validPeerTCPName(s string) bool {
	return len(s) > 0 && len(s) <= peerTCPMaxName && !strings.ContainsAny(s, "\x00\r\n")
}

func validPeerTCPDestination(email, tag string) bool {
	return validPeerTCPName(email) && validPeerTCPName(tag)
}

func peerTCPMessage(id uint, method string) *Message {
	return &Message{ID: id, Type: ConnPeerTCP, Method: method}
}

// The caller already operates on an exact authenticated Client. Reserve a slot
// on the existing mux queue; a zero wait is safe under the route/state locks.
func (c *Client) enqueuePeerTCP(m *Message, wait time.Duration) bool {
	return c.enqueuePeerTCPUntil(m, wait, nil)
}

func (c *Client) enqueuePeerTCPUntil(m *Message, wait time.Duration, streamDone <-chan struct{}) bool {
	c.initLifecycle()
	select {
	case <-streamDone:
		return false
	default:
	}
	select {
	case <-c.done:
		return false
	case <-c.slots:
		return c.enqueueReserved(m) == nil
	default:
	}
	if wait == 0 {
		return false
	}
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case <-c.done:
		return false
	case <-streamDone:
		return false
	case <-t.C:
		return false
	case <-c.slots:
		return c.enqueueReserved(m) == nil
	}
}

// Abort must not block a WS read pump or Hub removal. If the queue stays full,
// closing the stuck carrier is the last resort so its remote TCP sockets do not
// leak. The WebSocket writer remains the sole writer of frames.
func sendPeerTCPAbort(c *Client, id uint, reason string) {
	m := peerTCPMessage(id, peerTCPAbort)
	if reason != "" {
		m.Body = []byte(reason)
	}
	if c.isClosed() || c.enqueuePeerTCP(m, 0) {
		return
	}
	if c.peerTCP.abortWaiters.Add(1) > peerTCPLimit {
		c.peerTCP.abortWaiters.Add(-1)
		if c.conn != nil {
			_ = c.conn.Close()
		}
		return
	}
	go func() {
		defer c.peerTCP.abortWaiters.Add(-1)
		if !c.enqueuePeerTCP(m, peerTCPQueueWait) && !c.isClosed() && c.conn != nil {
			_ = c.conn.Close()
		}
	}()
}

type peerTCPKey struct {
	client *Client
	id     uint
}

type peerTCPRoute struct {
	source, target              peerTCPKey
	timer                       *time.Timer
	done                        chan struct{}
	challenged, proofForwarded  bool
	ready, sourceFIN, targetFIN bool
}

// One broker table per Hub. A key is a Client pointer, never an email or an
// ID alone: reconnects (even with the same email) do not inherit a route.
type peerTCPBroker struct {
	mu     sync.Mutex
	nextID uint
	routes map[peerTCPKey]*peerTCPRoute
	counts map[*Client]int
}

func (b *peerTCPBroker) handle(c *Client, m *Message) bool {
	if !isPeerTCPMessage(m) {
		return false
	}
	if m.Type != ConnPeerTCP || m.ID == 0 {
		return true
	}
	if m.Method == peerTCPRequest {
		if m.ID%2 == 0 && len(m.Body) <= peerTCPMaxName && validPeerTCPDestination(string(m.Body), m.Tag) {
			b.open(c, m)
		}
		return true
	}
	if m.Tag != "" {
		return true
	}
	key := peerTCPKey{c, m.ID}
	switch m.Method {
	case peerTCPChallenge:
		if len(m.Body) == relayAuthNonceSize {
			b.challenge(key, m.Body)
		}
	case peerTCPProof:
		if len(m.Body) == sha256.Size {
			b.proof(key, m.Body)
		}
	case peerTCPAccept, peerTCPAbort:
		if len(m.Body) == 0 {
			b.control(key, m.Method)
		}
	case "", METHOD_CLOSE:
		if (m.Method == "" && len(m.Body) > 0 && len(m.Body) <= peerTCPMaxData) ||
			(m.Method == METHOD_CLOSE && len(m.Body) == 0) {
			b.forward(key, m)
		}
	}
	// Server-originated Open/Ready and all unknown methods are consumed, never forwarded.
	return true
}

func (b *peerTCPBroker) open(source *Client, m *Message) {
	email := string(m.Body)
	key := peerTCPKey{source, m.ID}
	if !validPeerTCPName(source.Email) {
		sendPeerTCPAbort(source, m.ID, "missing authenticated source identity")
		return
	}
	if email == source.Email {
		sendPeerTCPAbort(source, m.ID, "cannot relay to yourself")
		return
	}
	target := source.hub.GetClientByEmail(email)
	if target == nil || !allowPeerSession(source, target, nil) {
		sendPeerTCPAbort(source, m.ID, "peer unavailable or request denied")
		publishPeerTCP(source.Email, email, "failed", false)
		return
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	if b.routes[key] != nil || source.isClosed() {
		return
	}
	if target.isClosed() || b.counts[source] >= peerTCPLimit || b.counts[target] >= peerTCPLimit || b.nextID == ^uint(0) {
		sendPeerTCPAbort(source, m.ID, "peer unavailable or relay limit reached")
		publishPeerTCP(source.Email, email, "failed", false)
		return
	}
	if b.routes == nil {
		b.routes = make(map[peerTCPKey]*peerTCPRoute)
		b.counts = make(map[*Client]int)
	}
	if b.nextID == 0 {
		b.nextID = 1
	} else {
		b.nextID += 2
	}
	r := &peerTCPRoute{source: key, target: peerTCPKey{target, b.nextID}, done: make(chan struct{})}
	open := peerTCPMessage(r.target.id, peerTCPOpen)
	open.Tag, open.Body = m.Tag, []byte(source.Email)
	if !target.enqueuePeerTCP(open, 0) {
		sendPeerTCPAbort(source, m.ID, "peer unavailable or busy")
		publishPeerTCP(source.Email, email, "failed", false)
		return
	}
	for _, k := range []peerTCPKey{r.source, r.target} {
		b.routes[k] = r
		b.counts[k.client]++
	}
	r.timer = time.AfterFunc(peerTCPSetupWait, func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		if b.routes[key] == r && !r.ready {
			b.abortLocked(r, peerTCPKey{}, "relay setup timed out", "timeout", false)
		}
	})
}

func (b *peerTCPBroker) challenge(key peerTCPKey, nonce []byte) {
	b.mu.Lock()
	defer b.mu.Unlock()
	r := b.routes[key]
	if r == nil || key != r.target || r.challenged || r.ready {
		return
	}
	out := peerTCPMessage(r.source.id, peerTCPChallenge)
	out.Body = nonce
	if !r.source.client.enqueuePeerTCP(out, 0) {
		b.abortLocked(r, peerTCPKey{}, "source unavailable or busy", "failed", true)
		return
	}
	r.challenged = true
}

func (b *peerTCPBroker) proof(key peerTCPKey, mac []byte) {
	b.mu.Lock()
	defer b.mu.Unlock()
	r := b.routes[key]
	if r == nil || key != r.source || !r.challenged || r.proofForwarded || r.ready {
		return
	}
	// Identity admission already ran at route creation. Only the target
	// interprets the proof and checks its current local roster.
	if r.source.client.isClosed() || r.target.client.isClosed() {
		b.abortLocked(r, peerTCPKey{}, "peer disconnected", "failed", true)
		return
	}
	out := peerTCPMessage(r.target.id, peerTCPProof)
	out.Body = mac
	if !r.target.client.enqueuePeerTCP(out, 0) {
		b.abortLocked(r, peerTCPKey{}, "target unavailable or busy", "failed", true)
		return
	}
	r.proofForwarded = true
}

func (b *peerTCPBroker) control(key peerTCPKey, method string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	r := b.routes[key]
	if r == nil {
		return
	}
	if method == peerTCPAbort {
		b.abortLocked(r, key, "peer closed or rejected the relay", "failed", key == r.target)
		return
	}
	if key != r.target || !r.proofForwarded || r.ready {
		return
	}
	// Queue Ready before unlocking: the source must never see destination data first.
	if !r.source.client.enqueuePeerTCP(peerTCPMessage(r.source.id, peerTCPReady), 0) {
		b.abortLocked(r, peerTCPKey{}, "source unavailable or busy", "failed", true)
		return
	}
	r.ready = true
	r.timer.Stop()
	publishPeerTCP(r.source.client.Email, r.target.client.Email, "ready", true)
}

func (b *peerTCPBroker) forward(key peerTCPKey, m *Message) {
	b.mu.Lock()
	r := b.routes[key]
	if r == nil || !r.ready {
		b.mu.Unlock()
		return
	}
	other, fin := r.target, &r.sourceFIN
	if key == r.target {
		other, fin = r.source, &r.targetFIN
	}
	if *fin {
		b.mu.Unlock()
		return
	}
	b.mu.Unlock()

	// Inbound messages per Client are read serially. Wait only on the other
	// carrier, without the table lock, and bound that wait to break stalls.
	out := peerTCPMessage(other.id, m.Method)
	out.Body = m.Body
	ok := other.client.enqueuePeerTCPUntil(out, peerTCPQueueWait, r.done)
	if !ok || m.Method == METHOD_CLOSE {
		b.mu.Lock()
		defer b.mu.Unlock()
		if b.routes[key] != r {
			return
		}
		if !ok {
			b.abortLocked(r, peerTCPKey{}, "relay queue stalled or peer disconnected", "failed", false)
			return
		}
		*fin = true
		if r.sourceFIN && r.targetFIN {
			b.dropLocked(r)
		}
	}
}

func (b *peerTCPBroker) dropLocked(r *peerTCPRoute) {
	r.timer.Stop()
	close(r.done)
	for _, key := range []peerTCPKey{r.source, r.target} {
		delete(b.routes, key)
		b.counts[key.client]--
		if b.counts[key.client] == 0 {
			delete(b.counts, key.client)
		}
	}
}

func (b *peerTCPBroker) abortLocked(r *peerTCPRoute, except peerTCPKey, reason, result string, responded bool) {
	b.dropLocked(r)
	for _, key := range []peerTCPKey{r.source, r.target} {
		if key != except {
			sendPeerTCPAbort(key.client, key.id, reason)
		}
	}
	if !r.ready {
		publishPeerTCP(r.source.client.Email, r.target.client.Email, result, responded)
	}
}

func (b *peerTCPBroker) clientGone(c *Client) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for key, r := range b.routes {
		if key.client == c {
			b.abortLocked(r, key, "peer disconnected", "failed", false)
		}
	}
}

func publishPeerTCP(from, to, result string, responded bool) {
	e := DirectSignallingEvent{Transport: "websocket", FromEmail: from, ToEmail: to,
		Result: result, TargetResponded: responded, At: time.Now()}
	if hook := DirectSignalling; hook != nil {
		hook(e)
	}
	log.Printf("nat websocket tcp signalling: from=%q to=%q result=%s target_responded=%t", from, to, result, responded)
}
