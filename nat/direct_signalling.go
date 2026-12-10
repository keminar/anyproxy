package nat

import (
	"log"
	"sync"
	"time"
)

// DirectSignallingEvent is the broker's setup result, not proof of forwarded data.
// For QUIC it only describes endpoint exchange, not punch-through. For websocket
// a ready event means the destination acknowledged its local TCP dial.
// It intentionally excludes tokens, candidate addresses and freeform errors.
type DirectSignallingEvent struct {
	Transport       string // empty for existing QUIC signalling, "websocket" for broker TCP
	FromEmail       string
	FromUser        string
	FromIP          string // signalling ingress, not a data-plane endpoint
	FromProxy       bool   // FromIP was supplied by a trusted ingress proxy
	ToEmail         string
	Result          string // ready, failed or timeout
	TargetResponded bool
	At              time.Time
}

func directSignallingSource(source *Client, to string) DirectSignallingEvent {
	return DirectSignallingEvent{FromEmail: source.Email, FromUser: source.User,
		FromIP: source.RemoteIP, FromProxy: source.remoteIPViaProxy, ToEmail: to}
}

// DirectSignalling is an optional nonblocking callback, set before starting the server.
var DirectSignalling func(DirectSignallingEvent)

type directSignalAttempt struct {
	once     sync.Once
	timer    *time.Timer
	callback func(DirectSignallingEvent)
	source   DirectSignallingEvent
}

func newDirectSignalAttempt(source *Client, req DirectRequest) *directSignalAttempt {
	if req.Tag == directFileTag || req.Email == "" || req.Email == source.Email {
		return nil
	}
	// Snapshot the requesting connection; a reconnect can replace its email in the hub.
	a := &directSignalAttempt{callback: DirectSignalling, source: directSignallingSource(source, req.Email)}
	ttl := directPendingTTL
	if req.Via != "" {
		ttl *= 2 // relay endpoint registration followed by the target's reply
	}
	a.timer = time.AfterFunc(ttl, func() { a.publish("timeout", false) })
	return a
}

func (a *directSignalAttempt) finish(result string, targetResponded bool) {
	if a != nil {
		a.timer.Stop()
		a.publish(result, targetResponded)
	}
}

func (a *directSignalAttempt) publish(result string, targetResponded bool) {
	a.once.Do(func() {
		event := a.source
		event.Result, event.TargetResponded, event.At = result, targetResponded, time.Now()
		if a.callback != nil {
			a.callback(event)
		}
		log.Printf("nat direct signalling: from=%q to=%q result=%s target_responded=%t",
			event.FromEmail, event.ToEmail, event.Result, event.TargetResponded)
	})
}
