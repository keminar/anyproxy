package nat

import (
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

func TestBridgeCopyCountsOnlyAcceptedFrames(t *testing.T) {
	h := newHub()
	c := &Client{hub: h, send: make(chan *Message, 1)}
	h.Register(c)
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
	// A full queue backpressures the copy; disconnect rejects the pending frame.
	type result struct {
		n   int64
		err error
	}
	pending := make(chan result, 1)
	go func() {
		n, err := b.CopyBuffer(b, strings.NewReader("full"), "test")
		pending <- result{n, err}
	}()
	select {
	case got := <-pending:
		t.Fatalf("full queue CopyBuffer returned before disconnect: %+v", got)
	case <-time.After(100 * time.Millisecond):
	}
	h.Disconnect(c)
	select {
	case got := <-pending:
		if got.n != 0 || !errors.Is(got.err, errClientClosed) {
			t.Fatalf("full queue CopyBuffer = (%d, %v)", got.n, got.err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("disconnect did not release blocked copy")
	}
	if n, err := b.Write([]byte("gone")); n != 0 || !errors.Is(err, errClientNotRegistered) {
		t.Fatalf("disconnected Write = (%d, %v)", n, err)
	}
	if up, _ := b.Stats(); up != 8 {
		t.Fatalf("up = %d, want only the 8 bytes accepted by the Hub", up)
	}
	if _, err := conn.Write([]byte("x")); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("disconnected bridge TCP socket was not closed: %v", err)
	}
}

func TestBridgeDisconnectClosesOnlyOwnedTCPBridges(t *testing.T) {
	h := newHub()
	bridges := newBridgeHub()
	go bridges.run()
	old := &Client{hub: h, Email: "same@example.com", send: make(chan *Message, 1)}
	replacement := &Client{hub: h, Email: old.Email, send: make(chan *Message, 1)}
	h.Register(old)
	h.Register(replacement)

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
	if _, err := halfClosed.conn.Write([]byte("queued data")); err != nil {
		t.Fatalf("normal METHOD_CLOSE prevented the writer from draining queued data: %v", err)
	}

	h.Unregister(old)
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
