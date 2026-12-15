package nat

import (
	"context"
	"errors"
	"fmt"
	"net"

	"github.com/keminar/anyproxy/utils/conf"
	quic "github.com/quic-go/quic-go"
)

// lanCandidates uses the existing socket and never waits for DNS, reflection or
// port mapping. Callers must have already prepared the socket/listener.
func (d *directPeer) lanCandidates() []directCandidate {
	port := fmt.Sprint(d.localUDPPort())
	var cands []directCandidate
	for _, ip := range d.cfg.Direct.LanAddrs {
		if net.ParseIP(ip) != nil {
			cands = append(cands, directCandidate{Addr: net.JoinHostPort(ip, port), Source: candSrcLocal})
		}
	}
	return dedupCandidates(cands)
}

type directPathConnect func(context.Context) (*directSession, error)

// Each path owns a separate one-shot UUID proof token. The losing path must
// never close the winner or block it while finishing background discovery.
func firstDirectPath(ctx context.Context, paths ...directPathConnect) (*directSession, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make(chan directDialAttempt)
	for _, connect := range paths {
		go func() {
			sess, err := connect(ctx)
			select {
			case results <- directDialAttempt{sess: sess, err: err}:
			case <-ctx.Done():
				if sess != nil {
					_ = sess.conn.CloseWithError(0, "another direct path won")
				}
			}
		}()
	}
	var failures []error
	for range paths {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case res := <-results:
			if res.err == nil {
				return res.sess, nil
			}
			failures = append(failures, res.err)
		}
	}
	return nil, errors.Join(failures...)
}

func (d *directPeer) raceLANAndDirect(tr *quic.Transport, r conf.ClientDirect, lan []directCandidate) (*directSession, error) {
	// WAN discovery starts immediately. Only enqueue WAN signalling after the
	// LAN request: the receiver processes d_punch in order, and a regular
	// d_punch can block that reader doing its own WAN discovery.
	lanSent := make(chan struct{})
	return firstDirectPath(context.Background(), func(ctx context.Context) (*directSession, error) {
		sess, err := d.connectLAN(ctx, tr, r, lan, lanSent)
		if err != nil {
			return nil, fmt.Errorf("LAN direct: %w", err)
		}
		return sess, nil
	}, func(ctx context.Context) (*directSession, error) {
		sess, err := d.connectDirect(ctx, tr, r, lanSent)
		if err != nil {
			return nil, fmt.Errorf("regular direct: %w", err)
		}
		return sess, nil
	})
}

func (d *directPeer) connectLAN(ctx context.Context, tr *quic.Transport, r conf.ClientDirect, cands []directCandidate, sent chan<- struct{}) (*directSession, error) {
	id, offers, release := d.registerOffer()
	defer release()
	token, err := func() (string, error) {
		defer close(sent)
		token, err := newDirectToken()
		if err != nil {
			return "", err
		}
		if msg := d.prepareDirectCrypto(token, d.cfg.Direct.Encrypt, true); msg != "" {
			return "", errors.New(msg)
		}
		return token, d.send(METHOD_DIRECT_REQUEST, id, DirectRequest{Email: r.Forward.Email,
			Tag: r.Forward.Tag, Token: token, LAN: cands, Encrypt: d.cfg.Direct.Encrypt})
	}()
	if err != nil {
		return nil, err
	}
	offer, err := waitOfferContext(ctx, offers, directOfferWait, "LAN endpoints")
	if err != nil {
		return nil, err
	}
	hs, err := handshakeFromOffer(offer, offers, release)
	if err != nil {
		return nil, err
	}
	if hs.done == nil {
		return nil, errors.New("LAN offer has no fingerprint")
	}
	// LAN does not use the WAN punch-order delay. Send probes without
	// waiting for their replies before starting real QUIC handshakes.
	d.punchOnly(token, hs.addrs)
	sess, err := d.raceQUICDialContext(ctx, tr, r.Forward.Email, hs.done.Fingerprint, hs.addrs)
	if err != nil {
		return nil, err
	}
	return d.finishDirectDial(ctx, sess, token, r.Forward.Tag)
}
