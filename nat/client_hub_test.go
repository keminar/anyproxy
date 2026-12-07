package nat

import (
	"testing"
	"time"
)

func TestClientLifecycleConnID(t *testing.T) {
	events := make(chan ClientLifecycleEvent, 16)
	startHub := func() *Hub {
		h := newHub()
		done := make(chan struct{})
		go func() {
			defer close(done)
			h.runWithLifecycle(func(event ClientLifecycleEvent) { events <- event })
		}()
		t.Cleanup(func() {
			close(h.register)
			<-done
		})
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
	h.register <- older
	oldID := nextID("connect", older)
	h.register <- newer
	newID := nextID("connect", newer)
	otherHub.register <- other
	otherID := nextID("connect", other)
	if oldID == newID || oldID == otherID || newID == otherID {
		t.Fatalf("connection IDs must differ across connections and hubs: %d, %d, %d", oldID, newID, otherID)
	}

	h.unregister <- older
	if got := nextID("disconnect", older); got != oldID {
		t.Fatalf("old connection disconnect ID = %d, want %d", got, oldID)
	}
	if got := h.GetClientByEmail(older.Email); got != newer {
		t.Fatal("disconnecting the old connection removed the new one")
	}

	// Fill the newer connection's queue so Hub evicts it via the broadcast path.
	newer.send <- &Message{}
	done := make(chan error, 1)
	h.broadcast <- &CMessage{client: newer, message: &Message{}, done: done}
	if got := nextID("disconnect", newer); got != newID {
		t.Fatalf("evicted connection disconnect ID = %d, want %d", got, newID)
	}
	if err := <-done; err == nil {
		t.Fatal("expected delivery to a full queue to fail")
	}

	// Later cleanup from the evicted connection must not emit another event.
	// The next registration is on the same Hub, so any duplicate would arrive first.
	h.unregister <- newer
	reconnected := &Client{hub: h, Email: newer.Email, User: newer.User, send: make(chan *Message, 1)}
	h.register <- reconnected
	reconnectedID := nextID("connect", reconnected)
	if reconnectedID == oldID || reconnectedID == newID || reconnectedID == otherID {
		t.Fatalf("reconnect reused ID %d", reconnectedID)
	}
	h.unregister <- reconnected
	if got := nextID("disconnect", reconnected); got != reconnectedID {
		t.Fatalf("reconnected client disconnect ID = %d, want %d", got, reconnectedID)
	}
	otherHub.unregister <- other
	if got := nextID("disconnect", other); got != otherID {
		t.Fatalf("other Hub disconnect ID = %d, want %d", got, otherID)
	}
}

func TestHubDisconnectExactConnection(t *testing.T) {
	h := newHub()
	events := make(chan ClientLifecycleEvent, 4)
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.runWithLifecycle(func(event ClientLifecycleEvent) { events <- event })
	}()
	defer func() {
		close(h.register)
		<-done
	}()
	register := func() (*Client, uint64) {
		client := &Client{hub: h, Email: "machine@example", send: make(chan *Message), registered: make(chan struct{})}
		h.register <- client
		<-client.registered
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
	if _, ok := <-old.send; ok || h.ClientCount() != 1 || h.GetClientByEmail(old.Email) != newer {
		t.Fatal("disconnect did not remove exactly the requested connection")
	}
}
