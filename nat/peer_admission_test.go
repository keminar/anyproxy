package nat

import "testing"

func TestPeerAdmissionReceivesExactRelayAndTakesPrecedence(t *testing.T) {
	previous, legacy := PeerAdmission, DirectAdmission
	t.Cleanup(func() { PeerAdmission, DirectAdmission = previous, legacy })
	source, target, relay := &Client{Email: "a@org"}, &Client{Email: "b@org"}, &Client{Email: "v@other"}
	DirectAdmission = func(*Client, *Client) bool {
		t.Fatal("legacy admission should not run when PeerAdmission is set")
		return true
	}
	PeerAdmission = func(a, b, v *Client) bool {
		if a != source || b != target || (v != nil && v != relay) {
			t.Fatal("wrong participants passed to admission")
		}
		return v == nil
	}
	if allowPeerSession(source, target, relay) || !allowPeerSession(source, target, nil) {
		t.Fatal("peer admission result was not enforced")
	}
}

func TestDirectReadyCannotReplaceExpectedConnection(t *testing.T) {
	b := &directBroker{pending: make(map[uint]*directPending)}
	source := &Client{Email: "a@org"}
	expected := &Client{Email: "b@org"}
	replacement := &Client{Email: "b@org"}
	id := b.track(source, 1, expected.Email, nil, expected)
	if b.takeReady(id, replacement) != nil {
		t.Fatal("replacement session claimed pending request")
	}
	if b.takeReady(id, expected) == nil {
		t.Fatal("the admitted session should still be able to answer")
	}
}
