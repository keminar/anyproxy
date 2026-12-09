package nat

import (
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/keminar/anyproxy/utils/conf"
)

func TestDirectLANRace(t *testing.T) {
	for _, tc := range []struct {
		name      string
		targetLAN bool
	}{
		{"LAN works without a regular offer", true},
		{"target without LAN still connects", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ref, stop := startTestReflector(t)
			defer stop()
			hub := newTestBrokerHub(t)
			source := newTestBrokerClient(t, hub, "lan-source@example.com")
			target := newTestBrokerClient(t, hub, "lan-target@example.com")
			broker := &directBroker{pending: make(map[uint]*directPending)}
			a := newDirectPeer("source", conf.WsClient{
				Connect: ref, UUID: testUUIDA,
				Direct: conf.DirectSettings{LanAddrs: []string{"::1"}},
			}, nil)
			cfg := conf.WsClient{
				Connect: ref,
				Direct:  conf.DirectSettings{Accept: true},
				Receive: conf.ClientReceive{Allow: []conf.AllowedSender{{Email: source.Email, UUID: testUUIDA}}},
			}
			if tc.targetLAN {
				cfg.Direct.LanAddrs = []string{"::1"}
			}
			c := newDirectPeer("target", cfg, nil)
			a.setClient(source)
			c.setClient(target)
			defer a.closeTransport()
			defer c.closeTransport()

			results := make(chan directDialAttempt, 1)
			go func() {
				rule := conf.ClientDirect{Forward: conf.DirectForwardTarget{Email: target.Email, Tag: directFileTag}}
				sess, err := a.newDirectSession(rule)
				results <- directDialAttempt{sess: sess, err: err}
			}()

			timer := time.NewTimer(8 * time.Second)
			defer timer.Stop()
			var sentLAN, sentRegular, receivedLANReady bool
			for {
				select {
				case m := <-source.send:
					switch m.Method {
					case METHOD_DIRECT_REQUEST:
						req := decodeDirectMsg[DirectRequest](t, m)
						if len(req.LAN) != 0 {
							if req.Endpoint != "" || len(req.Candidates) != 0 || sentRegular {
								t.Fatalf("LAN request was not independent and first: %+v", req)
							}
							sentLAN = true
						} else {
							sentRegular = true
							if tc.targetLAN {
								continue // Regular discovery/signalling may stall indefinitely.
							}
						}
						broker.onRequest(source, m)
					case METHOD_DIRECT_OFFER:
						a.onOffer(m)
					default:
						t.Fatalf("unexpected source method %s", m.Method)
					}
				case m := <-target.send:
					switch m.Method {
					case METHOD_DIRECT_PUNCH:
						c.onPunch(target, m)
					case METHOD_DIRECT_READY:
						if !receivedLANReady {
							ready := decodeDirectMsg[DirectReady](t, m)
							if tc.targetLAN != (ready.Err == "" && ready.Fingerprint != "") {
								t.Fatalf("unexpected LAN reply: %+v", ready)
							}
							receivedLANReady = true
						}
						broker.onReady(target, m)
					default:
						t.Fatalf("unexpected target method %s", m.Method)
					}
				case result := <-results:
					if result.err != nil {
						t.Fatal(result.err)
					}
					defer result.sess.conn.CloseWithError(0, "test done")
					if !sentLAN || !receivedLANReady || (!tc.targetLAN && !sentRegular) || !result.sess.authenticated.Load() {
						t.Fatal("did not complete the expected authenticated race")
					}
					if tc.targetLAN && result.sess.addr != net.JoinHostPort("::1", fmt.Sprint(c.localUDPPort())) {
						t.Fatalf("used %s, not the LAN endpoint", result.sess.addr)
					}
					return
				case <-timer.C:
					t.Fatal("direct race did not return")
				}
			}
		})
	}
}
