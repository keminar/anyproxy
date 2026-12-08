package nat

import (
	"testing"
	"time"
)

func TestBridgeHubDropClientClosesOnlyOwnedBridges(t *testing.T) {
	h := newBridgeHub()
	go h.run()

	clientA := &Client{send: make(chan *Message, 1)}
	clientA.initLifecycle()
	clientB := &Client{send: make(chan *Message, 1)}
	clientB.initLifecycle()

	aConn, aPeer := tcpPipe(t)
	defer aPeer.Close()
	bConn, bPeer := tcpPipe(t)
	defer bPeer.Close()

	a := h.Register(clientA, 1, ConnTCP, aConn)
	b := h.Register(clientB, 2, ConnTCP, bConn)

	h.DropClient(clientA)

	select {
	case _, ok := <-a.send:
		if ok {
			t.Fatal("client A bridge send channel remained open")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("client A bridge was not closed")
	}

	readDone := make(chan error, 1)
	go func() {
		var one [1]byte
		_, err := aPeer.Read(one[:])
		readDone <- err
	}()
	select {
	case err := <-readDone:
		if err == nil {
			t.Fatal("client A TCP peer read succeeded after bridge cleanup")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("client A TCP connection was not closed")
	}

	h.broadcast <- &Message{ID: 2, Type: ConnTCP, Body: []byte("ok")}
	select {
	case got, ok := <-b.send:
		if !ok || string(got) != "ok" {
			t.Fatalf("client B bridge got %q, open=%v", got, ok)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("unrelated client B bridge stopped receiving")
	}
	b.Unregister()
}

func TestHubUnregisterDropsClientBridges(t *testing.T) {
	bridges := newBridgeHub()
	go bridges.run()
	hub := newHub()
	client := &Client{hub: hub, bridge: bridges, send: make(chan *Message, 1)}
	hub.Register(client)

	conn, peer := tcpPipe(t)
	defer peer.Close()
	b := bridges.Register(client, 1, ConnTCP, conn)
	if !hub.Unregister(client) {
		t.Fatal("registered client was not unregistered")
	}
	select {
	case _, ok := <-b.send:
		if ok {
			t.Fatal("bridge remained open after client unregister")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("client unregister did not clean its bridges")
	}
}

func TestBridgeHubRejectsBridgeForClosedClient(t *testing.T) {
	h := newBridgeHub()
	go h.run()
	client := &Client{send: make(chan *Message, 1)}
	client.initLifecycle()
	client.closeLifecycle()

	conn, peer := tcpPipe(t)
	defer peer.Close()
	b := h.Register(client, 1, ConnTCP, conn)

	select {
	case _, ok := <-b.send:
		if ok {
			t.Fatal("bridge for a closed client remained open")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("bridge registration did not observe closed client")
	}
}
