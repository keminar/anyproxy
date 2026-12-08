package nat

import "testing"

func TestDirectAdmissionChecksFinalTargetBeforeHandoff(t *testing.T) {
	h := newTestBrokerHub(t)
	source := newTestBrokerClient(t, h, "initiator@example.com")
	target := newTestBrokerClient(t, h, "target@example.com")
	relay := newTestBrokerClient(t, h, "relay@example.com")
	b := &directBroker{pending: make(map[uint]*directPending), relays: make(map[string]*relaySession)}
	previous := DirectAdmission
	t.Cleanup(func() { DirectAdmission = previous })
	for _, tc := range []struct{ name, via, tag string }{
		{"direct", "", "ssh"},
		{"relay", relay.Email, "ssh"},
		{"file", "", directFileTag},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			DirectAdmission = func(a, peer *Client) bool {
				calls++
				if a != source || peer != target {
					t.Fatal("policy did not receive the authenticated initiator and final target")
				}
				return false
			}
			body, err := encodeDirect(DirectRequest{Email: target.Email, Via: tc.via, Tag: tc.tag, Token: "test", Endpoint: "192.0.2.1:1234"})
			if err != nil {
				t.Fatal(err)
			}
			b.onRequest(source, &Message{ID: 1, Body: body})
			msg := recvDirectMsg(t, source.send, METHOD_DIRECT_OFFER)
			var offer DirectOffer
			if err := decodeDirect(msg.Body, &offer); err != nil || offer.Err != "inbound request denied by signalling policy" || calls != 1 {
				t.Fatalf("unexpected admission result: %+v, calls=%d, decode=%v", offer, calls, err)
			}
			if len(target.send) != 0 || len(relay.send) != 0 || len(b.pending) != 0 || len(b.relays) != 0 {
				t.Fatal("a denied request handed off signalling")
			}
		})
	}
}
