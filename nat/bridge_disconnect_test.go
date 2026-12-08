package nat

import (
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

func newBridgeTestClientHub(t *testing.T) *Hub {
	t.Helper()
	h := newHub()
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.runWithLifecycle(func(ClientLifecycleEvent) {})
	}()
	t.Cleanup(func() {
		close(h.register)
		<-done
	})
	return h
}

func TestBridgeCopyCountsOnlyAcceptedFrames(t *testing.T) {
	h := newBridgeTestClientHub(t)
	c := &Client{hub: h, send: make(chan *Message, 1)}
	h.register <- c
	bridges := newBridgeHub()
	go bridges.run()
	conn, peer := tcpPipe(t)
	defer conn.Close()
	defer peer.Close()
	b := bridges.Register(c, 1, ConnTCP, conn)
	defer b.Unregister()

	if n, err := b.CopyBuffer(b, strings.NewReader("accepted"), "test"); n != 8 || err != nil {
		t.Fatalf("accepted CopyBuffer = (%d, %v)", n, err)
	}
	// No writer is draining the channel; this frame should evict the client.
	if n, err := b.CopyBuffer(b, strings.NewReader("full"), "test"); n != 0 || err == nil || !strings.Contains(err.Error(), "queue is full") {
		t.Fatalf("full queue CopyBuffer = (%d, %v)", n, err)
	}
	if n, err := b.Write([]byte("gone")); n != 0 || err == nil || !strings.Contains(err.Error(), "not registered") {
		t.Fatalf("disconnected Write = (%d, %v)", n, err)
	}
	if up, _ := b.Stats(); up != 8 {
		t.Fatalf("up = %d, want only the 8 bytes accepted by the Hub", up)
	}
	if _, err := conn.Write([]byte("x")); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("evicted bridge TCP socket was not closed: %v", err)
	}
}

func TestBridgeDisconnectClosesOnlyOwnedTCPBridges(t *testing.T) {
	h := newBridgeTestClientHub(t)
	bridges := newBridgeHub()
	go bridges.run()
	old := &Client{hub: h, Email: "same@example.com", send: make(chan *Message, 1)}
	replacement := &Client{hub: h, Email: old.Email, send: make(chan *Message, 1)}
	h.register <- old
	h.register <- replacement

	register := func(c *Client, id uint) *Bridge {
		conn, peer := tcpPipe(t)
		t.Cleanup(func() {
			conn.Close()
			peer.Close()
		})
		return bridges.Register(c, id, ConnTCP, conn)
	}
	active := register(old, 1)
	halfClosed := register(old, 2)
	keep := register(replacement, 3)
	defer keep.Unregister()

	// METHOD_CLOSE removes the downstream route, but the upstream read can
	// remain blocked until disconnect closes the socket completely.
	bridges.broadcast <- &Message{ID: 2, Type: ConnTCP, Method: METHOD_CLOSE}
	select {
	case _, ok := <-halfClosed.send:
		if ok {
			t.Fatal("expected the downstream channel to be half-closed")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("METHOD_CLOSE was not processed")
	}

	// Use the same unregister path as the WebSocket reader on exit.
	h.unregister <- old
	select {
	case _, ok := <-active.send:
		if ok {
			t.Fatal("expected the active bridge channel to close")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("active TCP bridge was not unregistered")
	}
	// Simulate a forward that selected the old Client before unregister and
	// attempted to register the TCP bridge only after disconnect.
	late := register(old, 4)
	for _, b := range []*Bridge{active, halfClosed, late} {
		b.conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := b.conn.Read(make([]byte, 1)); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("bridge %d: read error = %v, want closed TCP socket", b.reqID, err)
		}
	}
	if n, err := keep.Write([]byte("ok")); n != 2 || err != nil {
		t.Fatalf("replacement bridge Write = (%d, %v)", n, err)
	}
	if _, err := keep.conn.Write([]byte("ok")); err != nil {
		t.Fatalf("replacement bridge TCP write: %v", err)
	}
}
