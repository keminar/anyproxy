package nat

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"github.com/keminar/anyproxy/utils/conf"
	quic "github.com/quic-go/quic-go"
)

// QUIC UUID proof: the target looks up the source from the broker handoff in
// receive.allow and sends a fresh nonce. The source responds with
// HMAC-SHA256(UUID, nonce || TLS exporter). The UUID never goes on the wire,
// and the proof cannot be replayed on another connection, direct or via VPS.

const (
	// relayAuthNonceSize 挑战随机数长度。32 字节足够, 与派生/HMAC 的安全边际匹配。
	relayAuthNonceSize = 32
	// relayAuthFrameMax 挑战/应答帧的大小上限, 防对端用超长帧撑爆内存。两个帧都很小。
	relayAuthFrameMax = 256
	// relayAuthWait 单个方向读挑战/应答的上限。走的是已建立的 e2e QUIC 流, 正常极快。
	relayAuthWait = 10 * time.Second
)

// relayChallenge C -> A 的挑战帧。Err 非空时表示 C 拒绝了这次鉴权(如 A 的 email 不在
// receive.allow), Nonce 随之留空——这种情况下这一帧就是唯一的一帧, C 写完即关流,
// 不会再等 A 的应答。放在这条已经建立的 e2e QUIC 流上传回去不经 B、也不给中继层
// (VPS 只盲转发不透明字节, 看不懂这一帧)增加信息暴露。
type relayChallenge struct {
	Nonce []byte `json:"nonce"`
	Err   string `json:"err,omitempty"`
}

// relayResponse A -> C 的应答帧。
type relayResponse struct {
	MAC []byte `json:"mac"`
}

// relayAuthMAC 计算 HMAC(uuid, nonce || binding)。两端算法必须一致。
func relayAuthMAC(uuid string, nonce []byte, binding string) []byte {
	m := hmac.New(sha256.New, []byte(uuid))
	m.Write(nonce)
	m.Write([]byte(binding))
	return m.Sum(nil)
}

var errUUIDProofMismatch = errors.New("uuid challenge failed (wrong uuid, tampering, or relay-layer replay)")

// Return the credential from the exact local snapshot verified by the proof.
func verifyPeerCredential(stream *quic.Stream, recv conf.ClientReceive, email, binding string) (string, error) {
	uuid, ok := recv.Lookup(email)
	if !ok || !conf.IsValidUUID(uuid) {
		// 没在 receive.allow 里配这个发起方(或配的 uuid 非法): QUIC 连接一律拒绝。
		// 把原因写回给 A(而不是直接关流让对面只看到一个 EOF): 这条 stream 是 A<->C
		// 端到端的, 中继层看不懂这一帧, 不存在信息暴露给不可信 VPS 的问题。
		errMsg := fmt.Sprintf("sender %s is not allowed (add it to receive.allow)", email)
		_ = writeFrame(stream, relayChallenge{Err: errMsg})
		return "", errors.New(errMsg)
	}
	nonce := make([]byte, relayAuthNonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("generate challenge nonce: %w", err)
	}
	if err := writeFrame(stream, relayChallenge{Nonce: nonce}); err != nil {
		return "", fmt.Errorf("send challenge: %w", err)
	}
	_ = stream.SetReadDeadline(time.Now().Add(relayAuthWait))
	var resp relayResponse
	if err := readFrame(stream, &resp, relayAuthFrameMax); err != nil {
		return "", fmt.Errorf("read challenge response: %w", err)
	}
	_ = stream.SetReadDeadline(time.Time{})
	want := relayAuthMAC(uuid, nonce, binding)
	if !hmac.Equal(want, resp.MAC) {
		return "", fmt.Errorf("%w for sender %q", errUUIDProofMismatch, email)
	}
	return uuid, nil
}

// answerRelayChallenge proves possession of the local UUID on this QUIC connection.
func answerRelayChallenge(stream *quic.Stream, uuid, binding string) error {
	if !conf.IsValidUUID(uuid) {
		return errors.New("this machine has no valid uuid for peer authentication")
	}
	_ = stream.SetReadDeadline(time.Now().Add(relayAuthWait))
	var ch relayChallenge
	if err := readFrame(stream, &ch, relayAuthFrameMax); err != nil {
		return fmt.Errorf("read challenge: %w", err)
	}
	_ = stream.SetReadDeadline(time.Time{})
	if ch.Err != "" {
		// C 主动拒绝(如 receive.allow 里没配我们), 它写完这帧就关流, 不会再有应答。
		return fmt.Errorf("peer rejected: %s", ch.Err)
	}
	if len(ch.Nonce) != relayAuthNonceSize {
		return errors.New("peer sent an invalid challenge nonce")
	}
	mac := relayAuthMAC(uuid, ch.Nonce, binding)
	if err := writeFrame(stream, relayResponse{MAC: mac}); err != nil {
		return fmt.Errorf("send challenge response: %w", err)
	}
	return nil
}
