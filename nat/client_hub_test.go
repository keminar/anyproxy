package nat

import (
	"errors"
	"testing"
	"time"
)

func TestClientLifecycleConnID(t *testing.T) {
	events := make(chan ClientLifecycleEvent, 16)
	startHub := func() *Hub {
		h := newHub()
		h.onLifecycle = func(event ClientLifecycleEvent) { events <- event }
		return h
	}
	nextID := func(kind string, c *Client) uint64 {
		t.Helper()
		select {
		case event := <-events:
			if event.Kind != kind || event.ConnID == 0 || event.Email != c.Email || event.User != c.User || event.RemoteIP != c.RemoteIP {
				t.Fatalf("got event %+v; want %s for %s with a nonzero connection ID", event, kind, c.Email)
			}
			return event.ConnID
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for %s event", kind)
			return 0
		}
	}

	h, otherHub := startHub(), startHub()
	older := &Client{hub: h, Email: "machine@example.com", User: "u", RemoteIP: "192.0.2.1", send: make(chan *Message, 1)}
	newer := &Client{hub: h, Email: older.Email, User: older.User, RemoteIP: "192.0.2.2", send: make(chan *Message, 1)}
	other := &Client{hub: otherHub, Email: older.Email, User: older.User, send: make(chan *Message, 1)}
	h.Register(older)
	oldID := nextID("connect", older)
	h.Register(newer)
	newID := nextID("connect", newer)
	otherHub.Register(other)
	otherID := nextID("connect", other)
	if oldID == newID || oldID == otherID || newID == otherID {
		t.Fatalf("connection IDs must differ across connections and hubs: %d, %d, %d", oldID, newID, otherID)
	}

	h.Unregister(older)
	if got := nextID("disconnect", older); got != oldID {
		t.Fatalf("old connection disconnect ID = %d, want %d", got, oldID)
	}
	if got := h.GetClientByEmail(older.Email); got != newer {
		t.Fatal("disconnecting the old connection removed the new one")
	}

	if err := h.Send(&CMessage{client: newer, message: &Message{}}); err != nil {
		t.Fatalf("fill newer client's queue: %v", err)
	}
	h.Disconnect(newer)
	if got := nextID("disconnect", newer); got != newID {
		t.Fatalf("forced disconnect ID = %d, want %d", got, newID)
	}

	// Later cleanup from the disconnected connection must not emit another event.
	h.Unregister(newer)
	reconnected := &Client{hub: h, Email: newer.Email, User: newer.User, send: make(chan *Message, 1)}
	h.Register(reconnected)
	reconnectedID := nextID("connect", reconnected)
	if reconnectedID == oldID || reconnectedID == newID || reconnectedID == otherID {
		t.Fatalf("reconnect reused ID %d", reconnectedID)
	}
	h.Unregister(reconnected)
	if got := nextID("disconnect", reconnected); got != reconnectedID {
		t.Fatalf("reconnected client disconnect ID = %d, want %d", got, reconnectedID)
	}
	otherHub.Unregister(other)
	if got := nextID("disconnect", other); got != otherID {
		t.Fatalf("other Hub disconnect ID = %d, want %d", got, otherID)
	}
}

func TestHubDisconnectExactConnection(t *testing.T) {
	h := newHub()
	events := make(chan ClientLifecycleEvent, 4)
	h.onLifecycle = func(event ClientLifecycleEvent) { events <- event }
	register := func() (*Client, uint64) {
		client := &Client{hub: h, Email: "machine@example", send: make(chan *Message, 1)}
		h.Register(client)
		return client, (<-events).ConnID
	}
	old, oldID := register()
	newer, _ := register()
	if got := len(h.Clients()); got != 2 {
		t.Fatalf("registered %d connections, want 2", got)
	}
	h.Disconnect(old)
	h.Disconnect(old) // the reader or a concurrent recheck can clean up again
	if event := <-events; event.Kind != "disconnect" || event.ConnID != oldID {
		t.Fatalf("disconnect event = %+v", event)
	}
	if len(events) != 0 {
		t.Fatal("duplicate disconnect event")
	}
	if !old.isClosed() || newer.isClosed() || h.ClientCount() != 1 || h.GetClientByEmail(old.Email) != newer {
		t.Fatal("disconnect did not remove exactly the requested connection")
	}
}

func testHubClient(h *Hub, capacity int, email string) *Client {
	c := &Client{hub: h, send: make(chan *Message, capacity), Email: email, tag: email}
	h.Register(c)
	return c
}

func takeClientMessage(c *Client) *Message {
	m := <-c.send
	c.releaseSlot()
	return m
}

func TestHubSendBackpressuresOnlyTargetClient(t *testing.T) {
	h := newHub()
	a := testHubClient(h, 1, "a@example.com")
	b := testHubClient(h, 1, "b@example.com")

	first := &Message{ID: 1}
	if err := h.Send(&CMessage{client: a, message: first}); err != nil {
		t.Fatalf("first send: %v", err)
	}

	blocked := make(chan error, 1)
	go func() {
		blocked <- h.Send(&CMessage{client: a, message: &Message{ID: 2}})
	}()
	select {
	case err := <-blocked:
		t.Fatalf("second send returned before queue space was available: %v", err)
	case <-time.After(100 * time.Millisecond):
	}

	if err := h.Send(&CMessage{client: b, message: &Message{ID: 3}}); err != nil {
		t.Fatalf("unrelated client send was blocked: %v", err)
	}
	if got := takeClientMessage(b); got.ID != 3 {
		t.Fatalf("client B got ID %d, want 3", got.ID)
	}
	if h.GetClientByEmail(a.Email) != a {
		t.Fatal("a full queue must not unregister the client")
	}

	if got := takeClientMessage(a); got != first {
		t.Fatalf("first queued message changed: %#v", got)
	}
	select {
	case err := <-blocked:
		if err != nil {
			t.Fatalf("blocked send after space: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("blocked send did not resume after queue space became available")
	}
	if got := takeClientMessage(a); got.ID != 2 {
		t.Fatalf("client A got ID %d, want 2", got.ID)
	}
}

func TestHubUnregisterReleasesBackpressuredSender(t *testing.T) {
	h := newHub()
	c := testHubClient(h, 1, "a@example.com")
	if err := h.Send(&CMessage{client: c, message: &Message{ID: 1}}); err != nil {
		t.Fatalf("fill queue: %v", err)
	}

	delivery := make(chan error, 1)
	result := make(chan error, 1)
	go func() {
		result <- h.Send(&CMessage{client: c, message: &Message{ID: 2}, done: delivery})
	}()
	select {
	case <-result:
		t.Fatal("send should be waiting for queue space")
	case <-time.After(100 * time.Millisecond):
	}

	if !h.Unregister(c) {
		t.Fatal("registered client was not unregistered")
	}
	select {
	case err := <-result:
		if !errors.Is(err, errClientClosed) {
			t.Fatalf("send error = %v, want errClientClosed", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("unregister did not release blocked sender")
	}
	select {
	case err := <-delivery:
		if !errors.Is(err, errClientClosed) {
			t.Fatalf("completion error = %v, want errClientClosed", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("completion was not signaled")
	}
}

func TestHubRegisterIsImmediatelyVisibleToSend(t *testing.T) {
	h := newHub()
	c := &Client{hub: h, send: make(chan *Message, 1)}
	h.Register(c)
	if err := h.Send(&CMessage{client: c, message: &Message{ID: 7}}); err != nil {
		t.Fatalf("send immediately after register: %v", err)
	}
	if got := takeClientMessage(c); got.ID != 7 {
		t.Fatalf("got ID %d, want 7", got.ID)
	}
}
