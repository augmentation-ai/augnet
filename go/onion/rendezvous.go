package onion

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/augmentation-ai/augnet/addr"
	"github.com/augmentation-ai/augnet/pq"
	"github.com/augmentation-ai/augnet/safety"
)

// ServiceDescriptor is a self-certifying, Ed25519-signed announcement registered by
// a zero-exposed-port *.vpqn service at a rendezvous relay.
type ServiceDescriptor struct {
	ServiceAddr string                       `json:"service_addr"`
	SignPub     ed25519.PublicKey            `json:"sign_pub"`
	KEMPub      []byte                       `json:"kem_pub"`
	AccessMode  string                       `json:"access_mode"` // "private", "allowlist", or "public"
	Profile     safety.ServiceProfile        `json:"profile"`     // typed service profile
	Attestation *safety.PublisherAttestation `json:"attestation,omitempty"`
	IssuedAt    int64                        `json:"issued_at"`
	Signature   []byte                       `json:"signature"`
}

// NewSignedServiceDescriptor builds and signs a ServiceDescriptor for id.
func NewSignedServiceDescriptor(
	id *addr.Identity,
	accessMode string,
	profile safety.ServiceProfile,
	att *safety.PublisherAttestation,
	now time.Time,
) (*ServiceDescriptor, error) {
	switch accessMode {
	case "private", "allowlist", "public":
	default:
		return nil, fmt.Errorf("onion: invalid access mode %q", accessMode)
	}
	d := &ServiceDescriptor{
		ServiceAddr: id.Address(),
		SignPub:     append([]byte(nil), id.SignPub...),
		KEMPub:      append([]byte(nil), id.KEMPubBytes()...),
		AccessMode:  accessMode,
		Profile:     profile,
		Attestation: att,
		IssuedAt:    now.UTC().Unix(),
	}
	d.Signature = id.Sign(d.canonicalPayload())
	return d, nil
}

func (d *ServiceDescriptor) canonicalPayload() []byte {
	var b bytes.Buffer
	b.WriteString("vpqn-service-descriptor-v1\x00")
	b.WriteString(d.ServiceAddr)
	b.WriteByte(0)
	b.Write(d.SignPub)
	b.Write(d.KEMPub)
	b.WriteString(d.AccessMode)
	b.WriteByte(0)
	b.WriteString(string(d.Profile))
	b.WriteByte(0)
	var ts [8]byte
	binary.BigEndian.PutUint64(ts[:], uint64(d.IssuedAt))
	b.Write(ts[:])
	if d.Attestation != nil {
		ab, _ := json.Marshal(d.Attestation)
		b.Write(ab)
	}
	return b.Bytes()
}

// Verify checks self-certifying *.vpqn binding and Ed25519 signature.
func (d *ServiceDescriptor) Verify() error {
	if d == nil {
		return errors.New("onion: nil service descriptor")
	}
	if err := addr.VerifyBinding(d.ServiceAddr, d.SignPub, d.KEMPub); err != nil {
		return err
	}
	if len(d.Signature) != ed25519.SignatureSize {
		return errors.New("onion: invalid descriptor signature length")
	}
	if !ed25519.Verify(d.SignPub, d.canonicalPayload(), d.Signature) {
		return errors.New("onion: service descriptor signature invalid")
	}
	return nil
}

// SplicedStream represents a bidirectional stream spliced at a Rendezvous relay
// across two independent 3-hop post-quantum onion circuits (Client <-> RV <-> Service).
type SplicedStream struct {
	StreamID uint16
	sendFn   func([]byte) error
	closeFn  func() error
	incoming chan []byte
	closed   chan struct{}
	once     sync.Once
}

func newSplicedStream(streamID uint16, sendFn func([]byte) error, closeFn func() error) *SplicedStream {
	return &SplicedStream{
		StreamID: streamID,
		sendFn:   sendFn,
		closeFn:  closeFn,
		incoming: make(chan []byte, 64),
		closed:   make(chan struct{}),
	}
}

func (s *SplicedStream) deliver(data []byte) {
	select {
	case <-s.closed:
	case s.incoming <- data:
	}
}

func (s *SplicedStream) markClosed() {
	s.once.Do(func() { close(s.closed) })
}

// SendFrame sends one opaque frame across the spliced stream (automatically chunked into fixed-size cells).
func (s *SplicedStream) SendFrame(frame []byte) error {
	// Frame header: 4-byte total length + payload, split into <= MaxRelayPayload chunks.
	buf := make([]byte, 4+len(frame))
	binary.BigEndian.PutUint32(buf[0:4], uint32(len(frame)))
	copy(buf[4:], frame)
	for len(buf) > 0 {
		n := len(buf)
		if n > MaxRelayPayload {
			n = MaxRelayPayload
		}
		if err := s.sendFn(buf[:n]); err != nil {
			return err
		}
		buf = buf[n:]
	}
	return nil
}

// RecvFrame reassembles one length-prefixed frame from the spliced stream.
func (s *SplicedStream) RecvFrame(ctx context.Context) ([]byte, error) {
	var acc []byte
	want := -1
	for {
		if want >= 0 && len(acc) >= 4+want {
			return acc[4 : 4+want], nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-s.closed:
			return nil, errors.New("onion: spliced stream closed")
		case chunk := <-s.incoming:
			acc = append(acc, chunk...)
			if want < 0 && len(acc) >= 4 {
				want = int(binary.BigEndian.Uint32(acc[0:4]))
				if want > 4<<20 {
					return nil, errors.New("onion: frame exceeds 4 MiB limit")
				}
			}
		}
	}
}

// Close closes the spliced stream.
func (s *SplicedStream) Close() error {
	s.markClosed()
	if s.closeFn != nil {
		return s.closeFn()
	}
	return nil
}

// E2ESession provides a 4th end-to-end post-quantum layer (Hybrid X25519+ML-KEM-768 +
// AES-256-GCM + Ed25519 self-certifying identity proof) directly between Client and Service
// over the spliced rendezvous stream, so even the Rendezvous relay cannot read or tamper
// with application payloads.
type E2ESession struct {
	stream   *SplicedStream
	sendGCM  cipher.AEAD
	recvGCM  cipher.AEAD
	sendSeq  uint64
	recvSeq  uint64
	sendMu   sync.Mutex
	recvMu   sync.Mutex
	peerAddr string
}

// PeerAddr returns the verified self-certifying *.vpqn address of the remote service.
func (e *E2ESession) PeerAddr() string { return e.peerAddr }

// Close terminates the E2E session and underlying spliced stream.
func (e *E2ESession) Close() error { return e.stream.Close() }

type e2eClientHello struct {
	KEMCiphertext []byte `json:"kem_ct"`
	ClientNonce   []byte `json:"client_nonce"`
}

type e2eServerHello struct {
	ServerNonce []byte `json:"server_nonce"`
	Signature   []byte `json:"signature"` // Ed25519 signature over transcript proving possession of *.vpqn private key
}

// DialE2ESession performs the client side of the End-to-End Hybrid X25519+ML-KEM-768 handshake
// pinned to the target service's verified self-certifying ServiceDescriptor.
func DialE2ESession(ctx context.Context, stream *SplicedStream, desc *ServiceDescriptor) (*E2ESession, error) {
	if err := desc.Verify(); err != nil {
		return nil, fmt.Errorf("onion: invalid service descriptor before E2E handshake: %w", err)
	}
	clientNonce := make([]byte, 32)
	if _, err := rand.Read(clientNonce); err != nil {
		return nil, err
	}
	ct, shared, err := pq.HybridEncapsulate(desc.KEMPub, []byte("vpqn-e2e-v1:"+desc.ServiceAddr))
	if err != nil {
		return nil, fmt.Errorf("onion: e2e hybrid encapsulate: %w", err)
	}
	helloBytes, _ := json.Marshal(e2eClientHello{KEMCiphertext: ct, ClientNonce: clientNonce})
	if err := stream.SendFrame(helloBytes); err != nil {
		return nil, err
	}
	respBytes, err := stream.RecvFrame(ctx)
	if err != nil {
		return nil, err
	}
	var sh e2eServerHello
	if err := json.Unmarshal(respBytes, &sh); err != nil {
		return nil, fmt.Errorf("onion: bad e2e server hello: %w", err)
	}
	transcript := e2eTranscript(desc.ServiceAddr, ct, clientNonce, sh.ServerNonce)
	if len(sh.Signature) != ed25519.SignatureSize || !ed25519.Verify(desc.SignPub, transcript, sh.Signature) {
		return nil, errors.New("onion: e2e server self-certifying identity proof failed")
	}
	c2s, s2c, err := deriveE2EKeys(shared, transcript)
	if err != nil {
		return nil, err
	}
	return &E2ESession{stream: stream, sendGCM: c2s, recvGCM: s2c, peerAddr: desc.ServiceAddr}, nil
}

// AcceptE2ESession performs the service side of the End-to-End Hybrid X25519+ML-KEM-768 handshake.
func AcceptE2ESession(ctx context.Context, stream *SplicedStream, id *addr.Identity) (*E2ESession, error) {
	helloBytes, err := stream.RecvFrame(ctx)
	if err != nil {
		return nil, err
	}
	var ch e2eClientHello
	if err := json.Unmarshal(helloBytes, &ch); err != nil {
		return nil, fmt.Errorf("onion: bad e2e client hello: %w", err)
	}
	if len(ch.ClientNonce) != 32 {
		return nil, errors.New("onion: invalid client nonce")
	}
	shared, err := id.KEM.Decapsulate(ch.KEMCiphertext, []byte("vpqn-e2e-v1:"+id.Address()))
	if err != nil {
		return nil, fmt.Errorf("onion: e2e hybrid decapsulate: %w", err)
	}
	serverNonce := make([]byte, 32)
	if _, err := rand.Read(serverNonce); err != nil {
		return nil, err
	}
	transcript := e2eTranscript(id.Address(), ch.KEMCiphertext, ch.ClientNonce, serverNonce)
	sig := id.Sign(transcript)
	respBytes, _ := json.Marshal(e2eServerHello{ServerNonce: serverNonce, Signature: sig})
	if err := stream.SendFrame(respBytes); err != nil {
		return nil, err
	}
	c2s, s2c, err := deriveE2EKeys(shared, transcript)
	if err != nil {
		return nil, err
	}
	return &E2ESession{stream: stream, sendGCM: s2c, recvGCM: c2s, peerAddr: id.Address()}, nil
}

func e2eTranscript(serviceAddr string, ct, cNonce, sNonce []byte) []byte {
	h := sha256.New()
	h.Write([]byte("quantnet-e2e-transcript-v1\x00"))
	h.Write([]byte(strings.ToLower(serviceAddr)))
	h.Write(ct)
	h.Write(cNonce)
	h.Write(sNonce)
	return h.Sum(nil)
}

func deriveE2EKeys(shared, transcript []byte) (c2s cipher.AEAD, s2c cipher.AEAD, err error) {
	k1, err := hkdf.Key(sha256.New, shared, transcript, "e2e-c2s-aes256gcm", 32)
	if err != nil {
		return nil, nil, err
	}
	k2, err := hkdf.Key(sha256.New, shared, transcript, "e2e-s2c-aes256gcm", 32)
	if err != nil {
		return nil, nil, err
	}
	b1, err := aes.NewCipher(k1)
	if err != nil {
		return nil, nil, err
	}
	b2, err := aes.NewCipher(k2)
	if err != nil {
		return nil, nil, err
	}
	g1, err := cipher.NewGCM(b1)
	if err != nil {
		return nil, nil, err
	}
	g2, err := cipher.NewGCM(b2)
	if err != nil {
		return nil, nil, err
	}
	return g1, g2, nil
}

func gcmNonce(seq uint64) []byte {
	var n [12]byte
	binary.BigEndian.PutUint64(n[4:], seq)
	return n[:]
}

// Send encrypts plaintext with AES-256-GCM and transmits it over the spliced 3-hop circuit.
func (e *E2ESession) Send(plaintext []byte) error {
	e.sendMu.Lock()
	defer e.sendMu.Unlock()
	nonce := gcmNonce(e.sendSeq)
	e.sendSeq++
	sealed := e.sendGCM.Seal(nil, nonce, plaintext, nonce)
	return e.stream.SendFrame(sealed)
}

// Recv receives and authenticates one AES-256-GCM encrypted message from the peer.
func (e *E2ESession) Recv(ctx context.Context) ([]byte, error) {
	e.recvMu.Lock()
	defer e.recvMu.Unlock()
	sealed, err := e.stream.RecvFrame(ctx)
	if err != nil {
		return nil, err
	}
	nonce := gcmNonce(e.recvSeq)
	e.recvSeq++
	return e.recvGCM.Open(nil, nonce, sealed, nonce)
}
