package nat

import (
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/keminar/anyproxy/utils/conf"
	quic "github.com/quic-go/quic-go"
)

func TestDirectProofUsesLiveRosterWithoutBrokerAndKeepsEstablished(t *testing.T) {
	addr, stop := echoTarget(t)
	defer stop()
	c := newAcceptPeer(t, map[string]string{"echo": addr})
	defer c.closeTransport()
	a := newDialPeer(t)
	defer a.closeTransport()
	a.cfg.UUID = testUUIDA
	localHub := newHub()
	carrier := newTestBrokerClient(t, localHub, "c@example.com")
	c.setClient(carrier)
	const email = "a@example.com"
	const broker = "localhost:1234"
	dir := t.TempDir()
	previous := conf.RouterConfig()
	t.Cleanup(func() { conf.SetRouterConfig(previous) })
	publish := func(uuid string) {
		receive := conf.ClientReceive{Dir: dir}
		if uuid != "" {
			receive.Allow = []conf.AllowedSender{{Email: email, UUID: uuid}}
		}
		conf.SetRouterConfig(&conf.Router{Websocket: conf.Websocket{Client: conf.WsClient{
			Connect: "ws://" + broker, Email: carrier.Email, Receive: receive,
		}}})
	}
	w := &wsClientConn{cfg: conf.WsClient{Connect: broker}}
	c.liveReceive = w.livePeerReceive
	publish(testUUIDA)
	tr, err := a.ensureTransport()
	if err != nil {
		t.Fatal(err)
	}
	connect := func(token, tag string) *directSession {
		t.Helper()
		c.tokens.putEntry(token, directTokenEntry{tag: tag, email: email, client: carrier})
		s, err := a.dialQUIC(tr, carrier.Email, peerEndpoint(c), c.fingerprint)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.conn.CloseWithError(0, "test done") })
		return s
	}
	wrong := connect("wrong", "echo")
	a.cfg.UUID = testUUIDStranger
	if err := a.authenticateSession(wrong, "wrong", "echo"); err == nil {
		t.Fatal("wrong UUID authenticated on direct QUIC")
	}
	a.cfg.UUID = testUUIDA
	sess := connect("right", "echo")
	if err := a.authenticateSession(sess, "right", "echo"); err != nil {
		t.Fatal(err)
	}
	fileSession := connect("file", directFileTag)
	if err := a.authenticateSession(fileSession, "file", directFileTag); err != nil {
		t.Fatal(err)
	}
	// No broker request is necessary for any further flow on either connection.
	localHub.Unregister(carrier)
	rule := conf.ClientDirect{Forward: conf.DirectForwardTarget{Email: carrier.Email, Tag: "echo"}}
	route := sessionRouteForRule(rule)
	a.putSession(carrier.Email, sess, route)
	open := func() *directSession {
		t.Helper()
		got, stream, err := a.openStream(rule)
		if err != nil {
			t.Fatal(err)
		}
		stream.Close()
		return got
	}
	_, established, err := a.openStream(rule)
	if err != nil {
		t.Fatal(err)
	}
	defer established.Close()
	if open() != sess {
		t.Fatal("new logical stream did not reuse the existing QUIC connection")
	}
	checkEcho := func() {
		t.Helper()
		_ = established.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.WriteString(established, "still open"); err != nil {
			t.Fatal(err)
		}
		b := make([]byte, len("still open"))
		if _, err := io.ReadFull(established, b); err != nil || string(b) != "still open" {
			t.Fatalf("established stream was interrupted: %q %v", b, err)
		}
	}
	sourceFile := filepath.Join(t.TempDir(), "ok.txt")
	if err := os.WriteFile(sourceFile, []byte("allowed"), 0o600); err != nil {
		t.Fatal(err)
	}
	items, err := collectFiles([]string{sourceFile})
	if err != nil || len(items) != 1 {
		t.Fatalf("collectFiles: %v", err)
	}
	if saved, err := a.sendFile(fileSession, items[0], nil); err != nil || saved != "ok.txt" {
		t.Fatalf("proof-authenticated upload: %q, %v", saved, err)
	}
	list := func() ([]filePullEntry, error) {
		pull, err := a.openPullStream(fileSession)
		if err != nil {
			return nil, err
		}
		defer pull.Close()
		return pullList(pull, "")
	}
	if files, err := list(); err != nil || len(files) != 1 || files[0].Path != "ok.txt" {
		t.Fatalf("proof-authenticated pull listing: %+v, %v", files, err)
	}
	for _, uuid := range []string{"", testUUIDStranger} {
		publish(uuid) // remove, then replace the roster credential
		if _, _, err := a.openStream(rule); err == nil || !strings.Contains(err.Error(), "receive.allow") {
			t.Fatalf("new stream bypassed changed roster: %v", err)
		}
		item := items[0]
		item.name = "denied.txt"
		if _, err := a.sendFile(fileSession, item, nil); err == nil {
			t.Fatal("file upload bypassed changed roster")
		}
		if _, err := os.Stat(filepath.Join(dir, item.name)); !os.IsNotExist(err) {
			t.Fatalf("denied upload touched destination: %v", err)
		}
		if _, err := list(); err == nil {
			t.Fatal("file listing bypassed changed roster")
		}
		checkEcho()
	}
	publish(testUUIDA)
	if open() != sess {
		t.Fatal("roster rejection replaced the usable multiplexed connection")
	}
	checkEcho()
}

func TestDirectProofUDPChecksRosterOnlyForNewAssociations(t *testing.T) {
	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	const email = "a@example.com"
	d := newDirectPeer("test", conf.WsClient{}, map[string]string{"udp": listener.LocalAddr().String()})
	uuid := testUUIDA
	d.liveReceive = func(*Client) conf.ClientReceive {
		return conf.ClientReceive{Allow: []conf.AllowedSender{{Email: email, UUID: uuid}}}
	}
	dc := &directConn{peer: d, tag: "udp", email: email,
		credentialFingerprint: directCredentialFingerprint(testUUIDA)}
	dc.authed.Store(true)
	defer dc.closeUDPSessions()
	first, err := dc.udpTarget(1)
	if err != nil {
		t.Fatal(err)
	}
	uuid = testUUIDStranger
	if target, err := dc.udpTarget(1); err != nil || target != first {
		t.Fatalf("established UDP association no longer usable: %v", err)
	}
	if _, err := dc.udpTarget(2); err == nil || !strings.Contains(err.Error(), "receive.allow") {
		t.Fatalf("new UDP association bypassed credential rotation: %v", err)
	}
}

func TestDirectProofBrokerAdmitsExactIdentitiesOnce(t *testing.T) {
	h := newHub()
	a := newTestBrokerClient(t, h, "a@example.com")
	c := newTestBrokerClient(t, h, "c@example.com")
	relay := newTestBrokerClient(t, h, "relay@example.com")
	old := PeerAdmission
	t.Cleanup(func() { PeerAdmission = old })
	calls := 0
	allowed := true
	PeerAdmission = func(source, target, via *Client) bool {
		calls++
		return allowed && source == a && target == c && via == relay
	}
	if err := admitDirectRequest(a, c, relay); err != nil || calls != 1 {
		t.Fatalf("initial admission: calls=%d err=%v", calls, err)
	}
	allowed = false
	if err := admitDirectRequest(a, c, relay); err == nil || calls != 2 {
		t.Fatalf("new session after identity revocation: calls=%d err=%v", calls, err)
	}
}

// A requester-controlled email in the body is only the destination; the
// optional policy and the target handoff both use the logged-in source.
func TestDirectBrokerPreservesLegacyHandoff(t *testing.T) {
	h := newHub()
	a := newTestBrokerClient(t, h, "a@example.com")
	c := newTestBrokerClient(t, h, "c@example.com")
	old, legacy := PeerAdmission, DirectAdmission
	t.Cleanup(func() { PeerAdmission, DirectAdmission = old, legacy })
	PeerAdmission, DirectAdmission = nil, nil
	b := &directBroker{pending: make(map[uint]*directPending)}
	request := []byte(`{"email":"c@example.com","tag":"ssh","token":"token","endpoint":"192.0.2.1:1234"}`)
	b.onRequest(a, &Message{ID: 1, Type: ConnTCP, Method: METHOD_DIRECT_REQUEST, Body: request})
	msg := recvDirectMsg(t, c.send, METHOD_DIRECT_PUNCH)
	punch := decodeDirectMsg[DirectPunch](t, msg)
	if punch.Email != a.Email || punch.Tag != "ssh" || punch.Token != "token" || msg.ID == 0 {
		t.Fatalf("invalid legacy handoff: %+v (id %d)", punch, msg.ID)
	}
	b.onReady(c, &Message{ID: msg.ID, Body: []byte(`{"endpoint":"192.0.2.2:1234","fingerprint":"fp"}`)})
	offer := recvDirectMsg(t, a.send, METHOD_DIRECT_OFFER)
	if got := decodeDirectMsg[DirectOffer](t, offer); got.Err != "" || got.Fingerprint != "fp" || got.PeerAddr != "192.0.2.2:1234" || offer.ID != 1 {
		t.Fatalf("invalid legacy offer: %+v (id %d)", got, offer.ID)
	}
	for _, frame := range []*Message{msg, offer} {
		var keys map[string]any
		if err := decodeDirect(frame.Body, &keys); err != nil {
			t.Fatal(err)
		}
		for key := range keys {
			switch key {
			case "peerAddrs", "peerAddr", "token", "tag", "email", "fingerprint", "err":
			default:
				t.Fatalf("unexpected wire field in %s: %s", frame.Method, key)
			}
		}
	}
}

func TestDirectQUICRejectsMixedALPN(t *testing.T) {
	const legacyALPN = "anyproxy-direct"
	for _, tc := range []struct {
		name, source, target string
		wantOK               bool
	}{
		{"old to old", legacyALPN, legacyALPN, true},
		{"old to new", legacyALPN, "", false},
		{"new to old", "", legacyALPN, false},
		{"new to new", "", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tls, fp, err := directServerTLS()
			if err != nil {
				t.Fatal(err)
			}
			if tc.target != "" {
				tls.NextProtos = []string{tc.target}
			}
			server := newDialPeer(t)
			defer server.closeTransport()
			tr, err := server.ensureTransport()
			if err != nil {
				t.Fatal(err)
			}
			ln, err := tr.Listen(tls, directQUICConfig())
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			source := newDialPeer(t)
			defer source.closeTransport()
			tr, err = source.ensureTransport()
			if err != nil {
				t.Fatal(err)
			}
			addr, err := net.ResolveUDPAddr("udp", peerEndpoint(server))
			if err != nil {
				t.Fatal(err)
			}
			cfg := directClientTLS(fp)
			if tc.source != "" {
				cfg.NextProtos = []string{tc.source}
			}
			ctx, cancel := context.WithTimeout(context.Background(), directDialWait)
			defer cancel()
			conn, err := tr.Dial(ctx, addr, cfg, directQUICConfig())
			if err == nil {
				defer conn.CloseWithError(0, "test done")
			}
			if (err == nil) != tc.wantOK {
				t.Fatalf("unexpected handshake result: %v", err)
			}
		})
	}
}

func TestDirectProofRequiredForFileStreams(t *testing.T) {
	c := newAcceptPeer(t, nil)
	defer c.closeTransport()
	a := newDialPeer(t)
	defer a.closeTransport()
	const token = "file-token"
	issueTestDataToken(c, a, token, directFileTag)
	tr, err := a.ensureTransport()
	if err != nil {
		t.Fatal(err)
	}
	sess, err := a.dialQUIC(tr, c.client().Email, peerEndpoint(c), c.fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.conn.CloseWithError(0, "test done")
	for _, open := range []func(*directSession) (*quic.Stream, error){a.openFileStream, a.openPullStream} {
		if _, err := open(sess); err == nil || !strings.Contains(err.Error(), "UUID proof") {
			t.Fatalf("source opened a file flow before proving its credential: %v", err)
		}
	}
	for _, kind := range []string{directStreamFile, directStreamPull} {
		stream, err := a.openHeadedStream(sess, kind, token, directFileTag)
		if err != nil {
			t.Fatal(err)
		}
		_ = stream.Close()
		_ = stream.SetReadDeadline(time.Now().Add(directDialWait))
		var b [1]byte
		if n, err := stream.Read(b[:]); n != 0 || err != io.EOF {
			t.Fatalf("unproved %s flow was not closed: n=%d err=%v", kind, n, err)
		}
	}
	// An application stream cannot even consume the one-time token.
	if err := a.authenticateSession(sess, token, directFileTag); err != nil {
		t.Fatal(err)
	}
}

// Drive the real target handler with the legacy punch method and payload.
// The broker's source email selects the roster entry, including for files.
func TestDirectLegacyPunchBootstrapsMandatoryFileProof(t *testing.T) {
	ref, stop := startTestReflector(t)
	defer stop()
	a := newDialPeer(t)
	defer a.closeTransport()
	a.cfg.UUID = testUUIDA
	h := newTestBrokerHub(t)
	carrier := newTestBrokerClient(t, h, "target@example.com")
	c := newDirectPeer("test-target", conf.WsClient{
		Connect: ref,
		Direct:  conf.DirectSettings{Accept: true},
		Receive: conf.ClientReceive{Allow: []conf.AllowedSender{{Email: "source@example.com", UUID: testUUIDA}}},
	}, nil)
	defer c.closeTransport()
	c.setClient(carrier)
	punch := &Message{ID: 1, Type: ConnTCP, Method: METHOD_DIRECT_PUNCH,
		Body: []byte(`{"peerAddr":"192.0.2.1:1234","token":"handoff","tag":"` + directFileTag + `"}`)}
	c.onPunch(carrier, punch)
	if denied := decodeDirectMsg[DirectReady](t, recvDirectMsg(t, carrier.send, METHOD_DIRECT_READY)); denied.Err == "" || c.acceptListener() != nil {
		t.Fatal("target accepted a punch without a broker-authenticated email")
	}
	punch.Body = []byte(`{"peerAddr":"192.0.2.1:1234","token":"handoff","tag":"` + directFileTag + `","email":"source@example.com"}`)
	c.onPunch(carrier, punch)
	ready := decodeDirectMsg[DirectReady](t, recvDirectMsg(t, carrier.send, METHOD_DIRECT_READY))
	if ready.Err != "" || ready.Fingerprint == "" {
		t.Fatalf("target rejected legacy punch shape: %+v", ready)
	}
	tr, err := a.ensureTransport()
	if err != nil {
		t.Fatal(err)
	}
	sess, err := a.dialQUIC(tr, carrier.Email, peerEndpoint(c), ready.Fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.conn.CloseWithError(0, "test done")
	if err := a.authenticateSession(sess, "handoff", directFileTag); err != nil {
		t.Fatalf("proof after legacy broker handoff: %v", err)
	}
}
