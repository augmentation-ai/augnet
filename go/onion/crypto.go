// Package onion implements QuantNet's 3-hop layered post-quantum onion router,
// telescoping Hybrid X25519+ML-KEM-768 circuit construction, zero-exposed-port
// rendezvous splicing, and end-to-end post-quantum service sessions.
package onion

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/augmentation-ai/augnet/cell"
)

// RelayCmd identifies an inner command inside a fixed-size encrypted CmdRelay cell.
type RelayCmd uint8

const (
	RelayExtendPQ           RelayCmd = 0x10 // ask hop to dial next relay & run Hybrid PQ create
	RelayExtendedPQ         RelayCmd = 0x11 // reply with next relay's CreatedPQ payload
	RelayRendezvousRegister RelayCmd = 0x20 // zero-port service registers *.vpqn descriptor
	RelayRendezvousRegistered RelayCmd = 0x21
	RelayRendezvousJoin     RelayCmd = 0x22 // client joins *.vpqn target at rendezvous
	RelayRendezvousJoined   RelayCmd = 0x23 // rendezvous splices client & service streams
	RelayStreamData         RelayCmd = 0x30 // opaque E2E-encrypted frame on spliced stream
	RelayStreamClose        RelayCmd = 0x31 // close spliced stream
	RelayError              RelayCmd = 0x7f // error message from hop or rendezvous
)

const (
	relayHeaderSize = 1 + 2 + 2 + 2 + 32 // cmd(1) + streamID(2) + recognized(2) + len(2) + hmac(32) = 39
	MaxRelayPayload = cell.MaxBodySize - relayHeaderSize
)

// RelayMessage is a decrypted inner relay cell payload.
type RelayMessage struct {
	Cmd      RelayCmd
	StreamID uint16
	Payload  []byte
}

// HopCrypto holds the per-hop symmetric cipher & HMAC keys derived from a hop's
// Hybrid X25519+ML-KEM-768 shared secret. Each direction uses a strictly monotonic
// sequence counter so AES-256-CTR IVs and HMAC tags never repeat.
type HopCrypto struct {
	fwdBlock  cipher.Block
	bwdBlock  cipher.Block
	fwdMACKey []byte
	bwdMACKey []byte
	fwdSeq    uint64
	bwdSeq    uint64
}

// NewHopCrypto derives independent forward/backward AES-256 and HMAC-SHA256 keys
// from a 32-byte Hybrid X25519+ML-KEM-768 shared secret.
func NewHopCrypto(sharedSecret []byte) (*HopCrypto, error) {
	if len(sharedSecret) < 32 {
		return nil, errors.New("onion: shared secret too short")
	}
	salt := []byte("quantnet-onion-hop-keys-v1")
	fwdKey, err := hkdf.Key(sha256.New, sharedSecret, salt, "fwd-aes256", 32)
	if err != nil {
		return nil, err
	}
	bwdKey, err := hkdf.Key(sha256.New, sharedSecret, salt, "bwd-aes256", 32)
	if err != nil {
		return nil, err
	}
	fwdMAC, err := hkdf.Key(sha256.New, sharedSecret, salt, "fwd-hmac", 32)
	if err != nil {
		return nil, err
	}
	bwdMAC, err := hkdf.Key(sha256.New, sharedSecret, salt, "bwd-hmac", 32)
	if err != nil {
		return nil, err
	}
	fb, err := aes.NewCipher(fwdKey)
	if err != nil {
		return nil, err
	}
	bb, err := aes.NewCipher(bwdKey)
	if err != nil {
		return nil, err
	}
	return &HopCrypto{
		fwdBlock:  fb,
		bwdBlock:  bb,
		fwdMACKey: fwdMAC,
		bwdMACKey: bwdMAC,
	}, nil
}

func ctrIV(dir byte, seq uint64) []byte {
	var in [9]byte
	in[0] = dir
	binary.BigEndian.PutUint64(in[1:], seq)
	sum := sha256.Sum256(append([]byte("vpqn-ctr-iv-v1:"), in[:]...))
	return sum[:aes.BlockSize]
}

// WrapForward applies one forward onion layer (Client -> Hop) preserving exact MaxBodySize.
func (h *HopCrypto) WrapForward(body [cell.MaxBodySize]byte) [cell.MaxBodySize]byte {
	var out [cell.MaxBodySize]byte
	iv := ctrIV('F', h.fwdSeq)
	h.fwdSeq++
	cipher.NewCTR(h.fwdBlock, iv).XORKeyStream(out[:], body[:])
	return out
}

// PeelForward removes one forward onion layer at a relay (exact inverse of WrapForward).
func (h *HopCrypto) PeelForward(body [cell.MaxBodySize]byte) [cell.MaxBodySize]byte {
	return h.WrapForward(body)
}

// WrapBackward applies one backward onion layer (Hop -> Client) preserving exact MaxBodySize.
func (h *HopCrypto) WrapBackward(body [cell.MaxBodySize]byte) [cell.MaxBodySize]byte {
	var out [cell.MaxBodySize]byte
	iv := ctrIV('B', h.bwdSeq)
	h.bwdSeq++
	cipher.NewCTR(h.bwdBlock, iv).XORKeyStream(out[:], body[:])
	return out
}

// PeelBackward removes one backward onion layer at the client (exact inverse of WrapBackward).
func (h *HopCrypto) PeelBackward(body [cell.MaxBodySize]byte) [cell.MaxBodySize]byte {
	return h.WrapBackward(body)
}

// PackRelayPlaintext packs a relay command and payload into an exact MaxBodySize plaintext
// frame with HMAC-SHA256 authentication and CSPRNG tail padding.
func PackRelayPlaintext(cmd RelayCmd, streamID uint16, payload []byte, macKey []byte, seq uint64) ([cell.MaxBodySize]byte, error) {
	var body [cell.MaxBodySize]byte
	if len(payload) > MaxRelayPayload {
		return body, fmt.Errorf("onion: relay payload %d exceeds max %d", len(payload), MaxRelayPayload)
	}
	body[0] = byte(cmd)
	binary.BigEndian.PutUint16(body[1:3], streamID)
	binary.BigEndian.PutUint16(body[3:5], 0) // Recognized == 0x0000
	binary.BigEndian.PutUint16(body[5:7], uint16(len(payload)))
	tag := computeRelayMAC(macKey, seq, cmd, streamID, payload)
	copy(body[7:39], tag)
	copy(body[39:39+len(payload)], payload)
	if 39+len(payload) < cell.MaxBodySize {
		if _, err := rand.Read(body[39+len(payload):]); err != nil {
			return body, err
		}
	}
	return body, nil
}

// TryUnpackRelayPlaintext checks whether a peeled cell body is addressed to this hop
// by verifying Recognized==0x0000 and constant-time HMAC-SHA256 over (seq, cmd, streamID, payload).
func TryUnpackRelayPlaintext(body [cell.MaxBodySize]byte, macKey []byte, seq uint64) (*RelayMessage, bool) {
	if binary.BigEndian.Uint16(body[3:5]) != 0 {
		return nil, false
	}
	n := int(binary.BigEndian.Uint16(body[5:7]))
	if n > MaxRelayPayload {
		return nil, false
	}
	cmd := RelayCmd(body[0])
	streamID := binary.BigEndian.Uint16(body[1:3])
	payload := body[39 : 39+n]
	want := computeRelayMAC(macKey, seq, cmd, streamID, payload)
	if subtle.ConstantTimeCompare(body[7:39], want) != 1 {
		return nil, false
	}
	cp := make([]byte, n)
	copy(cp, payload)
	return &RelayMessage{Cmd: cmd, StreamID: streamID, Payload: cp}, true
}

func computeRelayMAC(macKey []byte, seq uint64, cmd RelayCmd, streamID uint16, payload []byte) []byte {
	m := hmac.New(sha256.New, macKey)
	var hdr [13]byte
	binary.BigEndian.PutUint64(hdr[0:8], seq)
	hdr[8] = byte(cmd)
	binary.BigEndian.PutUint16(hdr[9:11], streamID)
	binary.BigEndian.PutUint16(hdr[11:13], uint16(len(payload)))
	m.Write(hdr[:])
	m.Write(payload)
	return m.Sum(nil)
}

// KeyConfirmTag computes a 32-byte key confirmation MAC proving a relay holds the
// decapsulated Hybrid X25519+ML-KEM-768 shared secret.
func KeyConfirmTag(sharedSecret []byte, hopAddr string) []byte {
	m := hmac.New(sha256.New, sharedSecret)
	m.Write([]byte("quantnet-created-pq-v1:"))
	m.Write([]byte(hopAddr))
	return m.Sum(nil)
}
