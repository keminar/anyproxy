package nat

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/keminar/anyproxy/utils/conf"
	"gopkg.in/yaml.v2"
)

func TestPeerTCPRuleValidation(t *testing.T) {
	for _, tt := range []struct {
		name, listen, via, tag string
		valid                  bool
	}{
		{"direct TCP", "127.0.0.1:2222", "", "ssh", true},
		{"direct UDP", "udp://:3389", "", "rdp", true},
		{"QUIC via VPS", "both://:3389", "relay@example.com", "rdp", true},
		{"relay explicit TCP", "tcp://127.0.0.1:2222", "relay", "ssh", true},
		{"relay implicit TCP", "127.0.0.1:2222", "relay", "ssh", true},
		{"relay UDP rejected", "udp://:2222", "relay", "ssh", false},
		{"relay both rejected", "both://:2222", "relay", "ssh", false},
		{"relay unknown protocol rejected", "http://:2222", "relay", "ssh", false},
		{"relay missing tag rejected", ":2222", "relay", "", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := conf.ClientDirect{Listen: tt.listen, Via: tt.via,
				Forward: conf.DirectForwardTarget{Email: "c@example.com", Tag: tt.tag}}
			if err := validateDirectEntry(r); (err == nil) != tt.valid {
				t.Fatalf("validateDirectEntry = %v, want valid=%t", err, tt.valid)
			}
		})
	}
}

func TestPeerTCPRuleYAML(t *testing.T) {
	for _, tt := range []struct {
		input, via string
		relay      bool
	}{
		{"{}", "", false},
		{"via: ''", "", false},
		{"via: relay", "relay", true},
		{"via: Relay", "Relay", false},
		{"via: ' relay '", " relay ", false},
		{"via: relay@example.com", "relay@example.com", false},
	} {
		t.Run(tt.input, func(t *testing.T) {
			var r conf.ClientDirect
			if err := yaml.UnmarshalStrict([]byte(tt.input), &r); err != nil {
				t.Fatal(err)
			}
			if r.Via != tt.via || r.UsesWebSocketRelay() != tt.relay {
				t.Fatalf("via=%q websocket relay=%t, want via=%q websocket relay=%t", r.Via, r.UsesWebSocketRelay(), tt.via, tt.relay)
			}
		})
	}
	var r conf.ClientDirect
	if err := yaml.UnmarshalStrict([]byte("transport: websocket"), &r); err == nil {
		t.Fatal("obsolete transport key is still part of the rule schema")
	}
}

func TestPeerTCPRuleCannotEnterQUIC(t *testing.T) {
	r := conf.ClientDirect{Via: "relay"}
	// These paths must reject the rule before touching any QUIC state or broker signalling.
	var d *directPeer
	if _, err := d.ensureSession(r); err == nil {
		t.Fatal("via: relay reached the shared QUIC session path")
	}
	if _, err := d.newDirectSession(r); err == nil {
		t.Fatal("via: relay reached the new QUIC session path")
	}
	if _, _, err := d.requestPeer(r); err == nil {
		t.Fatal("via: relay reached QUIC broker signalling")
	}
}

func nextPeerTCPFrame(t *testing.T, c *Client, method string, id uint) *Message {
	t.Helper()
	select {
	case m := <-c.send:
		c.releaseSlot()
		if m.Type != ConnPeerTCP || m.Method != method || (id != 0 && m.ID != id) {
			t.Fatalf("got type=%d method=%q id=%d, want peer TCP %q id=%d", m.Type, m.Method, m.ID, method, id)
		}
		return m
	case <-time.After(2 * time.Second):
		t.Fatalf("missing peer TCP frame %q", method)
		return nil
	}
}

func noPeerTCPFrame(t *testing.T, clients ...*Client) {
	t.Helper()
	for _, c := range clients {
		select {
		case msg := <-c.send:
			c.releaseSlot()
			t.Fatalf("unexpected frame for %s: %+v", c.Email, msg)
		default:
		}
	}
}

func TestPeerTCPBrokerDirectionAndOwnership(t *testing.T) {
	h := newHub()
	events := make(chan DirectSignallingEvent, 8)
	previous := DirectSignalling
	DirectSignalling = func(e DirectSignallingEvent) {
		select {
		case events <- e:
		default:
		}
	}
	t.Cleanup(func() { DirectSignalling = previous })
	add := func(email string) *Client {
		c := &Client{hub: h, Email: email, User: email, RemoteIP: "198.51.100.20", send: make(chan *Message, 8)}
		if email == "a@example.com" {
			c.RemoteIP, c.remoteIPViaProxy = "198.51.100.10", true
		}
		h.Register(c)
		t.Cleanup(func() { h.Unregister(c) })
		return c
	}
	a, c := add("a@example.com"), add("c@example.com")
	b := &h.peerTCP
	const sourceID = 2
	// Client-originated server commands and reserved methods on forged types
	// are caught even with no live route and must never enter the legacy mux.
	forged := &Message{ID: sourceID, Type: ConnTCP, Method: peerTCPOpen, Tag: "ssh"}
	if !b.handle(a, forged) {
		t.Fatal("reserved method escaped to legacy mux")
	}
	b.handle(a, peerTCPMessage(sourceID, peerTCPReady))
	noPeerTCPFrame(t, a, c)

	request := peerTCPMessage(sourceID, peerTCPRequest)
	request.Tag, request.Body = "ssh", []byte(c.Email)
	b.handle(a, request)
	open := nextPeerTCPFrame(t, c, peerTCPOpen, 0)
	if open.ID%2 != 1 || open.Tag != "ssh" || string(open.Body) != a.Email {
		t.Fatalf("invalid broker-generated open: %+v", open)
	}
	// A second connection with the same identity does not acquire C's route.
	other := add(c.Email)
	b.handle(other, peerTCPMessage(open.ID, peerTCPAccept))
	b.handle(other, peerTCPMessage(open.ID, peerTCPAbort))
	b.handle(a, peerTCPMessage(sourceID, peerTCPAccept))
	b.handle(c, peerTCPMessage(open.ID, peerTCPReady))
	data := peerTCPMessage(sourceID, "")
	data.Body = []byte("hello")
	b.handle(a, data) // no data plane before destination dial acknowledgment
	noPeerTCPFrame(t, a, c, other)

	// The actual target cannot accept before its challenge has been routed
	// and the exact source has answered it.
	b.handle(c, peerTCPMessage(open.ID, peerTCPAccept))
	challenge := peerTCPMessage(open.ID, peerTCPChallenge)
	challenge.Body = make([]byte, relayAuthNonceSize)
	b.handle(other, challenge)
	noPeerTCPFrame(t, a, c, other)
	b.handle(c, challenge)
	nextPeerTCPFrame(t, a, peerTCPChallenge, sourceID)
	proof := peerTCPMessage(sourceID, peerTCPProof)
	proof.Body = relayAuthMAC(testUUIDA, challenge.Body, peerTCPProofBinding(c.Email, "ssh"))
	b.handle(other, proof)
	noPeerTCPFrame(t, a, c, other)
	b.handle(a, proof)
	nextPeerTCPFrame(t, c, peerTCPProof, open.ID)
	b.handle(c, peerTCPMessage(open.ID, peerTCPAccept))
	nextPeerTCPFrame(t, a, peerTCPReady, sourceID)
	select {
	case e := <-events:
		if e.Transport != "websocket" || e.Result != "ready" || !e.TargetResponded || e.FromEmail != a.Email || e.ToEmail != c.Email ||
			e.FromUser != a.User || e.FromIP != a.RemoteIP || !e.FromProxy {
			t.Fatalf("unexpected setup audit event: %+v", e)
		}
	default:
		t.Fatal("missing setup audit event")
	}
	b.handle(a, data)
	if m := nextPeerTCPFrame(t, c, "", open.ID); string(m.Body) != "hello" {
		t.Fatalf("forwarded data=%q", m.Body)
	}
	b.handle(a, peerTCPMessage(sourceID, METHOD_CLOSE))
	nextPeerTCPFrame(t, c, METHOD_CLOSE, open.ID)
	b.handle(a, data) // no more data after that leg's FIN
	noPeerTCPFrame(t, c)
	response := peerTCPMessage(open.ID, "")
	response.Body = []byte("still open")
	b.handle(c, response)
	nextPeerTCPFrame(t, a, "", sourceID)
	b.handle(c, peerTCPMessage(open.ID, METHOD_CLOSE))
	nextPeerTCPFrame(t, a, METHOD_CLOSE, sourceID)
	b.handle(c, response)
	noPeerTCPFrame(t, a)

	// A pending stream is immediately removed on disconnect, not inherited.
	h.Unregister(other)
	request.ID = 4
	b.handle(a, request)
	pending := nextPeerTCPFrame(t, c, peerTCPOpen, 0)
	h.Disconnect(c)
	nextPeerTCPFrame(t, a, peerTCPAbort, 4)
	b.handle(c, peerTCPMessage(pending.ID, peerTCPAccept))
	noPeerTCPFrame(t, a)
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.routes) != 0 || len(b.counts) != 0 {
		t.Fatal("broker retained closed streams")
	}
}

func TestPeerTCPBrokerChecksPeerAdmission(t *testing.T) {
	h := newHub()
	source := &Client{hub: h, Email: "a@example.com", send: make(chan *Message, 4)}
	target := &Client{hub: h, Email: "c@example.com", send: make(chan *Message, 4)}
	h.Register(source)
	h.Register(target)
	defer h.Unregister(source)
	defer h.Unregister(target)
	old := DirectAdmission
	defer func() { DirectAdmission = old }()
	checked := false
	DirectAdmission = func(a, c *Client) bool {
		checked = a == source && c == target
		return false
	}
	m := peerTCPMessage(2, peerTCPRequest)
	m.Body, m.Tag = []byte(target.Email), "ssh"
	h.peerTCP.handle(source, m)
	nextPeerTCPFrame(t, source, peerTCPAbort, 2)
	noPeerTCPFrame(t, target)
	if !checked || len(h.peerTCP.routes) != 0 {
		t.Fatal("relay admission did not check the exact endpoints before routing")
	}
}

func TestPeerTCPRejectsUnavailableTags(t *testing.T) {
	denied := false
	cfg := conf.WsClient{
		Direct: conf.DirectSettings{Accept: true},
		Forward: []conf.ClientForward{{Tag: "blocked", Target: "127.0.0.1:22", AllowRelay: &denied}},
		Receive: conf.ClientReceive{Allow: []conf.AllowedSender{{Email: "a@example.com", UUID: testUUIDA}}},
	}
	c := &Client{Email: "c@example.com", forward: buildRelayForward(cfg.Forward), send: make(chan *Message, 4)}
	d := newDirectPeer("test", cfg, nil)
	d.setClient(c)
	c.setDirectPeer(d)
	for _, tag := range []string{"blocked", "missing", "127.0.0.1:22"} {
		m := peerTCPMessage(1, peerTCPOpen)
		m.Tag, m.Body = tag, []byte("a@example.com")
		if !handlePeerTCPClient(c, m) {
			t.Fatal("open escaped to legacy mux")
		}
		nextPeerTCPFrame(t, c, peerTCPAbort, 1)
	}
}

func dialPeerTCPTestClient(t *testing.T, addr, user, pass, email string, cfg conf.WsClient) *directPeer {
	t.Helper()
	ws, _, err := websocket.DefaultDialer.Dial("ws://"+addr+"/ws", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ws.Close() })
	handler := newClientHandler(ws)
	if err := handler.auth(user, pass, "", email, true, false); err != nil {
		t.Fatal(err)
	}
	if err := handler.subscribe(nil); err != nil {
		t.Fatal(err)
	}
	h := newHub()
	c := &Client{hub: h, conn: ws, Email: email, uuid: cfg.UUID, send: make(chan *Message, SEND_CHAN_LEN), forward: buildRelayForward(cfg.Forward)}
	d := newDirectPeer("test", cfg, nil)
	c.setDirectPeer(d)
	d.setClient(c)
	h.Register(c)
	go c.writePump()
	go c.localReadPump()
	t.Cleanup(func() { h.Disconnect(c) })
	return d
}

func TestPeerTCPWebSocketRoundTripAndHalfClose(t *testing.T) {
	listen, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listen.Close()
	_ = listen.SetDeadline(time.Now().Add(5 * time.Second))
	broker := fileRelayTestServer(t, []conf.ServerUser{{User: "a", Pass: testPassA}, {User: "c", Pass: testPassC}})
	_ = dialPeerTCPTestClient(t, broker, "c", testPassC, "c@example.com", conf.WsClient{
		Direct: conf.DirectSettings{Accept: true},
		Forward: []conf.ClientForward{{Tag: "ssh", Target: listen.Addr().String()}},
		Receive: conf.ClientReceive{Allow: []conf.AllowedSender{{Email: "a@example.com", UUID: testUUIDA}}},
	})
	a := dialPeerTCPTestClient(t, broker, "a", testPassA, "a@example.com", conf.WsClient{UUID: testUUIDA})
	entry, ssh := tcpPipe(t)
	defer entry.Close()
	defer ssh.Close()
	_ = ssh.SetDeadline(time.Now().Add(5 * time.Second))
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		a.handleEntry(entry, conf.ClientDirect{Via: "relay",
			Forward: conf.DirectForwardTarget{Email: "c@example.com", Tag: "ssh"}})
	}()
	sshd, err := listen.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer sshd.Close()
	_ = sshd.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(sshd, "SSH-2.0-server\r\n"); err != nil {
		t.Fatal(err)
	}
	banner := make([]byte, len("SSH-2.0-server\r\n"))
	if _, err := io.ReadFull(ssh, banner); err != nil || string(banner) != "SSH-2.0-server\r\n" {
		t.Fatalf("server-first banner = %q, err=%v", banner, err)
	}
	if _, err := io.WriteString(ssh, "request"); err != nil {
		t.Fatal(err)
	}
	if err := ssh.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if got, err := io.ReadAll(sshd); err != nil || string(got) != "request" {
		t.Fatalf("read after source half-close = %q, err=%v", got, err)
	}
	if _, err := io.WriteString(sshd, "response after FIN"); err != nil {
		t.Fatal(err)
	}
	if err := sshd.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if got, err := io.ReadAll(ssh); err != nil || string(got) != "response after FIN" {
		t.Fatalf("reverse stream after source FIN = %q, err=%v", got, err)
	}
	select {
	case <-finished:
	case <-time.After(2 * time.Second):
		t.Fatal("source stream was not cleaned up after both halves closed")
	}
}

func TestPeerTCPTargetRejectsMissingWrongAndReplayedProof(t *testing.T) {
	ln, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	const sourceEmail = "a@example.com"
	cfg := conf.WsClient{Direct: conf.DirectSettings{Accept: true}}
	c := &Client{Email: "c@example.com", forward: map[string]string{"ssh": ln.Addr().String()}, send: make(chan *Message, 8)}
	d := newDirectPeer("test", cfg, nil)
	var allow conf.ClientReceive
	d.liveReceive = func(*Client) conf.ClientReceive { return allow }
	d.setClient(c)
	c.setDirectPeer(d)
	open := func(id uint) {
		m := peerTCPMessage(id, peerTCPOpen)
		m.Tag, m.Body = "ssh", []byte(sourceEmail)
		handlePeerTCPClient(c, m)
	}
	prove := func(id uint, mac []byte) {
		m := peerTCPMessage(id, peerTCPProof)
		m.Body = mac
		handlePeerTCPClient(c, m)
	}
	open(1)
	nextPeerTCPFrame(t, c, peerTCPAbort, 1)
	allow.Allow = []conf.AllowedSender{{Email: sourceEmail, UUID: testUUIDA}}
	open(3)
	first := nextPeerTCPFrame(t, c, peerTCPChallenge, 3)
	binding := peerTCPProofBinding(c.Email, "ssh")
	prove(3, relayAuthMAC(testUUIDStranger, first.Body, binding))
	nextPeerTCPFrame(t, c, peerTCPAbort, 3)
	open(5)
	nextPeerTCPFrame(t, c, peerTCPChallenge, 5)
	prove(5, relayAuthMAC(testUUIDA, first.Body, binding))
	nextPeerTCPFrame(t, c, peerTCPAbort, 5)
	open(7)
	last := nextPeerTCPFrame(t, c, peerTCPChallenge, 7)
	allow = conf.ClientReceive{}
	prove(7, relayAuthMAC(testUUIDA, last.Body, binding))
	nextPeerTCPFrame(t, c, peerTCPAbort, 7)
	_ = ln.SetDeadline(time.Now().Add(100 * time.Millisecond))
	if conn, err := ln.AcceptTCP(); err == nil {
		conn.Close()
		t.Fatal("unauthorized relay dialed the local target")
	}
}

func TestPeerTCPBrokerAdmitsOnceAndOnlyForwardsProof(t *testing.T) {
	h := newHub()
	a := newTestBrokerClient(t, h, "a@example.com")
	c := newTestBrokerClient(t, h, "c@example.com")
	old := PeerAdmission
	t.Cleanup(func() { PeerAdmission = old })
	calls := 0
	allowed := true
	PeerAdmission = func(source, target, relay *Client) bool {
		calls++
		return allowed && source == a && target == c && relay == nil
	}
	request := peerTCPMessage(2, peerTCPRequest)
	request.Tag, request.Body = "ssh", []byte(c.Email)
	h.peerTCP.handle(a, request)
	open := nextPeerTCPFrame(t, c, peerTCPOpen, 0)
	challenge := peerTCPMessage(open.ID, peerTCPChallenge)
	challenge.Body = make([]byte, relayAuthNonceSize)
	h.peerTCP.handle(c, challenge)
	nextPeerTCPFrame(t, a, peerTCPChallenge, request.ID)
	allowed = false
	proof := peerTCPMessage(request.ID, peerTCPProof)
	proof.Body = relayAuthMAC(testUUIDA, challenge.Body, peerTCPProofBinding(c.Email, request.Tag))
	h.peerTCP.handle(a, proof)
	forwarded := nextPeerTCPFrame(t, c, peerTCPProof, open.ID)
	if calls != 1 || !bytes.Equal(forwarded.Body, proof.Body) {
		t.Fatalf("proof forwarding performed a second admission or modified the proof: calls=%d", calls)
	}
	request = peerTCPMessage(4, peerTCPRequest)
	request.Tag, request.Body = "ssh", []byte(c.Email)
	h.peerTCP.handle(a, request)
	nextPeerTCPFrame(t, a, peerTCPAbort, request.ID)
	noPeerTCPFrame(t, a, c)
}
