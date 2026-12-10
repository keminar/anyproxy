package nat

import "testing"

func TestDirectSignallingWaitsForAuthenticatedTarget(t *testing.T) {
	h := newTestBrokerHub(t)
	a := newTestBrokerClient(t, h, "a@example.com")
	b := newTestBrokerClient(t, h, "b@example.com")
	other := newTestBrokerClient(t, h, "other@example.com")
	a.User, a.RemoteIP, a.remoteIPViaProxy = "sourceAccount", "198.51.100.10", true
	b.User, b.RemoteIP = "targetAccount", "198.51.100.20"
	broker := &directBroker{pending: map[uint]*directPending{}}
	events := make(chan DirectSignallingEvent, 4)
	previous := DirectSignalling
	DirectSignalling = func(e DirectSignallingEvent) { events <- e }
	t.Cleanup(func() { DirectSignalling = previous })
	encode := func(v any) []byte {
		t.Helper()
		body, err := encodeDirect(v)
		if err != nil {
			t.Fatal(err)
		}
		return body
	}
	request := DirectRequest{Email: b.Email, Tag: "ssh", Token: "test", Endpoint: "192.0.2.1:1234"}
	broker.onRequest(a, &Message{ID: 1, Body: encode(request)})
	punch := recvDirectMsg(t, b.send, METHOD_DIRECT_PUNCH)
	ready := &Message{ID: punch.ID, Body: encode(DirectReady{Endpoint: "192.0.2.2:1234", Fingerprint: "fp"})}
	broker.onReady(other, ready)
	select {
	case e := <-events:
		t.Fatalf("unauthenticated target response recorded: %+v", e)
	default:
	}
	broker.onReady(b, ready)
	offer := decodeDirectMsg[DirectOffer](t, recvDirectMsg(t, a.send, METHOD_DIRECT_OFFER))
	if offer.Err != "" || offer.Fingerprint != "fp" {
		t.Fatalf("broker failed to forward legacy readiness: %+v", offer)
	}
	select {
	case e := <-events:
		if e.FromEmail != a.Email || e.ToEmail != b.Email || e.Result != "ready" || !e.TargetResponded ||
			e.FromUser != a.User || e.FromIP != a.RemoteIP || !e.FromProxy {
			t.Fatalf("unexpected event: %+v", e)
		}
	default:
		t.Fatal("no result recorded")
	}
	request.Email = "offline@example.com"
	broker.onRequest(a, &Message{ID: 2, Body: encode(request)})
	recvDirectMsg(t, a.send, METHOD_DIRECT_OFFER)
	select {
	case e := <-events:
		if e.ToEmail != request.Email || e.Result != "failed" || e.TargetResponded {
			t.Fatalf("unexpected offline result: %+v", e)
		}
	default:
		t.Fatal("no offline result recorded")
	}
	request.Tag = directFileTag
	broker.onRequest(a, &Message{ID: 3, Body: encode(request)})
	recvDirectMsg(t, a.send, METHOD_DIRECT_OFFER)
	select {
	case e := <-events:
		t.Fatalf("file transfer recorded as forwarding: %+v", e)
	default:
	}
}
