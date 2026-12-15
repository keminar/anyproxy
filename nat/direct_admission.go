package nat

import (
	"crypto/hmac"
	"crypto/sha256"
	"errors"

	"github.com/keminar/anyproxy/utils/conf"
	quic "github.com/quic-go/quic-go"
)

func directProofBinding(conn *quic.Conn) (string, error) {
	state := conn.ConnectionState().TLS
	binding, err := state.ExportKeyingMaterial("EXPORTER-anyproxy-direct-proof-v1", nil, 32)
	return string(binding), err
}

func directCredentialFingerprint(uuid string) [sha256.Size]byte {
	return sha256.Sum256([]byte("anyproxy-direct-credential-v1\x00" + uuid))
}

// The target proved the initiator's credential on this QUIC connection. Each
// new flow must match the current local entry, independently of the broker or
// the lifetime of the WS that delivered the original handoff. A rejected new
// flow does not affect application flows that have already been admitted.
func (dc *directConn) currentSender() (conf.ClientReceive, conf.AllowedSender, error) {
	cfg := dc.peer.receiveFor(dc.rosterClient)
	sender, ok := cfg.LookupSender(dc.email)
	if !ok || !conf.IsValidUUID(sender.UUID) {
		return cfg, conf.AllowedSender{}, errors.New("initiator no longer authorized by receive.allow")
	}
	current := directCredentialFingerprint(sender.UUID)
	if !hmac.Equal(current[:], dc.credentialFingerprint[:]) {
		return cfg, conf.AllowedSender{}, errors.New("initiator credential no longer matches receive.allow")
	}
	return cfg, sender, nil
}
