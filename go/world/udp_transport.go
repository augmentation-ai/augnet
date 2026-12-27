package world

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
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/augmentation-ai/augnet/addr"
	"github.com/augmentation-ai/augnet/pq"
	"github.com/augmentation-ai/augnet/safety"
)

var pqUDPMagic = [4]byte{'V', 'Q', 'U', 'D'}

const (
	udpMsgClientHello byte = 0x01
	udpMsgServerHello byte = 0x02
	udpMsgData        byte = 0x03
	udpMsgClose       byte = 0x04

	// ClientHello: magic(4) + type(1) + sessionID(8) + clientNonce(16) + kemCT(1120) + clientSignPub(32) + sig(64) = 1245 bytes
	// Fits cleanly inside a single standard 1280-byte minimum IPv6 / Ethernet UDP datagram!
	clientHelloLen = 4 + 1 + 8 + 16 + pq.HybridCiphertextSize + ed25519.PublicKeySize + ed25519.SignatureSize
	// ServerHello: magic(4) + type(1) + sessionID(8) + serverNonce(16) + sig(64) = 93 bytes
	serverHelloLen = 4 + 1 + 8 + 16 + ed25519.SignatureSize
	// Data header: magic(4) + type(1) + sessionID(8) + seq(8) = 21 bytes
	dataHeaderLen        = 4 + 1 + 8 + 8
	maxUDPPacket         = 64 * 1024
	maxActiveUDPSessions = 4096
)

// ShardEndpointTicket is a signed zero-port-forwarding UDP punch/rendezvous announcement
// binding a <planet>.vpqn alias and self-certifying shard address to an ephemeral UDP endpoint.
type ShardEndpointTicket struct {
	WorldAlias string            `json:"world_alias"`
	ShardAddr  string            `json:"shard_addr"`
	SignPub    ed25519.PublicKey `json:"sign_pub"`
	KEMPub     []byte            `json:"kem_pub"`
	UDPAddr    string            `json:"udp_addr"`
	IssuedAt   int64             `json:"issued_at"`
	ExpiresAt  int64             `json:"expires_at"`
	Signature  []byte            `json:"signature"`
}

func (t *ShardEndpointTicket) canonicalPayload() []byte {
	var b bytes.Buffer
	b.WriteString("vpqn-world-udp-ticket-v2\x00")
	writeLenStr(&b, t.WorldAlias)
	writeLenStr(&b, t.ShardAddr)
	writeLenBytes(&b, t.SignPub)
	writeLenBytes(&b, t.KEMPub)
	writeLenStr(&b, t.UDPAddr)
	var nums [16]byte
	binary.BigEndian.PutUint64(nums[0:8], uint64(t.IssuedAt))
	binary.BigEndian.PutUint64(nums[8:16], uint64(t.ExpiresAt))
	b.Write(nums[:])
	return b.Bytes()
}

// Verify checks CRL status, self-certifying address binding, valid non-unspecified UDP endpoint,
// validity window, and Ed25519 signature.
func (t *ShardEndpointTicket) Verify(crl *safety.RevocationList, now time.Time) error {
	if t == nil {
		return errors.New("world: nil endpoint ticket")
	}
	if crl != nil && crl.IsRevoked(t.ShardAddr, t.SignPub) {
		return fmt.Errorf("world: shard %s is revoked in CRL", t.ShardAddr)
	}
	if err := addr.VerifyBinding(t.ShardAddr, t.SignPub, t.KEMPub); err != nil {
		return fmt.Errorf("world: ticket self-certifying binding invalid: %w", err)
	}
	host, port, err := net.SplitHostPort(strings.TrimSpace(t.UDPAddr))
	if err != nil || host == "" || port == "" {
		return errors.New("world: ticket udp_addr must be valid host:port")
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsUnspecified() {
		return errors.New("world: ticket unspecified UDP IP (0.0.0.0/::) refused")
	}
	if now.IsZero() {
		now = time.Now()
	}
	ts := now.UTC().Unix()
	if t.ExpiresAt <= t.IssuedAt || ts > t.ExpiresAt || ts < t.IssuedAt-300 {
		return errors.New("world: endpoint ticket expired or not yet valid")
	}
	if len(t.Signature) != ed25519.SignatureSize || !ed25519.Verify(t.SignPub, t.canonicalPayload(), t.Signature) {
		return errors.New("world: endpoint ticket signature invalid")
	}
	return nil
}

// UDPBroker provides zero-port-forwarding UDP peer introduction (STUN/rendezvous style)
// so game shards bind ephemeral local UDP ports and players establish direct PQ UDP sessions
// without any router port forwarding.
type UDPBroker struct {
	mu      sync.RWMutex
	crl     *safety.RevocationList
	byAddr  map[string]*ShardEndpointTicket
	byAlias map[string]*ShardEndpointTicket
}

// NewUDPBroker creates a zero-port UDP introduction broker with live CRL eviction.
func NewUDPBroker(crl *safety.RevocationList) *UDPBroker {
	b := &UDPBroker{
		crl:     crl,
		byAddr:  make(map[string]*ShardEndpointTicket),
		byAlias: make(map[string]*ShardEndpointTicket),
	}
	if crl != nil {
		crl.OnRevoke(func(cert *safety.AbuseRevocationCert) {
			norm := strings.ToLower(strings.TrimSpace(cert.TargetAddr))
			b.mu.Lock()
			if old, ok := b.byAddr[norm]; ok {
				delete(b.byAlias, strings.ToLower(old.WorldAlias))
				delete(b.byAddr, norm)
			}
			b.mu.Unlock()
		})
	}
	return b
}

// Register verifies and publishes a shard's signed UDP endpoint ticket.
func (b *UDPBroker) Register(ticket *ShardEndpointTicket, now time.Time) error {
	if err := ticket.Verify(b.crl, now); err != nil {
		return err
	}
	cp := *ticket
	b.mu.Lock()
	b.byAddr[strings.ToLower(ticket.ShardAddr)] = &cp
	if ticket.WorldAlias != "" {
		b.byAlias[strings.ToLower(ticket.WorldAlias)] = &cp
	}
	b.mu.Unlock()
	return nil
}

// Resolve looks up a verified non-revoked shard endpoint by <planet>.vpqn alias or self-certifying address.
func (b *UDPBroker) Resolve(target string, aliases *addr.AliasBook, now time.Time) (*ShardEndpointTicket, error) {
	norm := strings.ToLower(strings.TrimSpace(target))
	if now.IsZero() {
		now = time.Now()
	}
	if aliases != nil {
		if resolved, err := aliases.Resolve(norm, now); err == nil {
			norm = strings.ToLower(resolved)
		}
	}
	b.mu.RLock()
	t, ok := b.byAddr[norm]
	if !ok {
		t, ok = b.byAlias[strings.ToLower(strings.TrimSpace(target))]
	}
	b.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("world: no active UDP endpoint registered for %q", target)
	}
	if err := t.Verify(b.crl, now); err != nil {
		return nil, err
	}
	cp := *t
	return &cp, nil
}

// ReplayWindow implements a 64-packet sliding anti-replay window for out-of-order UDP datagrams.
type ReplayWindow struct {
	mu      sync.Mutex
	inited  bool
	highest uint64
	bitmap  uint64
}

// Accept returns true if seq has not been seen before and lies within the sliding window.
func (rw *ReplayWindow) Accept(seq uint64) bool {
	rw.mu.Lock()
	defer rw.mu.Unlock()
	if !rw.inited {
		rw.inited = true
		rw.highest = seq
		rw.bitmap = 1
		return true
	}
	if seq > rw.highest {
		shift := seq - rw.highest
		if shift >= 64 {
			rw.bitmap = 1
		} else {
			rw.bitmap = (rw.bitmap << shift) | 1
		}
		rw.highest = seq
		return true
	}
	diff := rw.highest - seq
	if diff >= 64 {
		return false
	}
	mask := uint64(1) << diff
	if rw.bitmap&mask != 0 {
		return false
	}
	rw.bitmap |= mask
	return true
}

func pqUDPClientHelloSigPayload(shardAddr string, sessionID uint64, clientNonce, kemCT []byte, clientPub ed25519.PublicKey) []byte {
	var b bytes.Buffer
	b.WriteString("vpqn-pqudp-ch-v1\x00")
	b.WriteString(strings.ToLower(shardAddr))
	b.WriteByte(0)
	var sid [8]byte
	binary.BigEndian.PutUint64(sid[:], sessionID)
	b.Write(sid[:])
	b.Write(clientNonce)
	b.Write(kemCT)
	b.Write(clientPub)
	return b.Bytes()
}

func pqUDPTranscriptHash(shardAddr string, sessionID uint64, clientNonce, serverNonce, kemCT []byte, clientPub ed25519.PublicKey) []byte {
	h := sha256.New()
	h.Write([]byte("vpqn-pqudp-transcript-v1\x00"))
	h.Write([]byte(strings.ToLower(shardAddr)))
	var sid [8]byte
	binary.BigEndian.PutUint64(sid[:], sessionID)
	h.Write(sid[:])
	h.Write(clientNonce)
	h.Write(serverNonce)
	h.Write(kemCT)
	h.Write(clientPub)
	return h.Sum(nil)
}

func derivePQUDPKeys(shared, transcript []byte) (c2s cipher.AEAD, s2c cipher.AEAD, err error) {
	k1, err := hkdf.Key(sha256.New, shared, transcript, "pqudp-c2s-aes256gcm", 32)
	if err != nil {
		return nil, nil, err
	}
	k2, err := hkdf.Key(sha256.New, shared, transcript, "pqudp-s2c-aes256gcm", 32)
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

func udpGCMNonce(dir byte, sessionID, seq uint64) []byte {
	var n [12]byte
	n[0] = dir
	n[1] = byte(sessionID >> 16)
	n[2] = byte(sessionID >> 8)
	n[3] = byte(sessionID)
	binary.BigEndian.PutUint64(n[4:12], seq)
	return n[:]
}

func encodeTypedPacket(msgType byte, sessionID, seq uint64, dir byte, gcm cipher.AEAD, plaintext []byte) []byte {
	hdr := make([]byte, dataHeaderLen)
	copy(hdr[0:4], pqUDPMagic[:])
	hdr[4] = msgType
	binary.BigEndian.PutUint64(hdr[5:13], sessionID)
	binary.BigEndian.PutUint64(hdr[13:21], seq)
	nonce := udpGCMNonce(dir, sessionID, seq)
	return gcm.Seal(hdr, nonce, plaintext, hdr)
}

func decodeTypedPacket(expectedMsgType byte, raw []byte, dir byte, gcm cipher.AEAD, rw *ReplayWindow) (uint64, []byte, error) {
	if len(raw) < dataHeaderLen+gcm.Overhead() {
		return 0, nil, errors.New("world: udp packet too short")
	}
	if !bytes.Equal(raw[0:4], pqUDPMagic[:]) || raw[4] != expectedMsgType {
		return 0, nil, errors.New("world: invalid udp packet header")
	}
	sid := binary.BigEndian.Uint64(raw[5:13])
	seq := binary.BigEndian.Uint64(raw[13:21])
	nonce := udpGCMNonce(dir, sid, seq)
	plain, err := gcm.Open(nil, nonce, raw[dataHeaderLen:], raw[:dataHeaderLen])
	if err != nil {
		return 0, nil, errors.New("world: udp packet authentication failed")
	}
	if rw != nil && !rw.Accept(seq) {
		return 0, nil, fmt.Errorf("world: replayed udp datagram seq=%d rejected", seq)
	}
	return seq, plain, nil
}

func encodeDataPacket(sessionID, seq uint64, dir byte, gcm cipher.AEAD, plaintext []byte) []byte {
	return encodeTypedPacket(udpMsgData, sessionID, seq, dir, gcm, plaintext)
}

func decodeDataPacket(raw []byte, dir byte, gcm cipher.AEAD, rw *ReplayWindow) (uint64, []byte, error) {
	return decodeTypedPacket(udpMsgData, raw, dir, gcm, rw)
}

// PQUDPServerSession represents one mutually authenticated post-quantum UDP client session on a shard.
type PQUDPServerSession struct {
	SessionID  uint64
	ClientPub  ed25519.PublicKey
	RemoteAddr *net.UDPAddr
	sendGCM    cipher.AEAD
	recvGCM    cipher.AEAD
	sendSeq    atomic.Uint64
	replay     ReplayWindow
	conn       *net.UDPConn
}

// Send encrypts and transmits one low-latency AES-256-GCM UDP datagram back to the player.
func (s *PQUDPServerSession) Send(plaintext []byte) error {
	seq := s.sendSeq.Add(1)
	pkt := encodeDataPacket(s.SessionID, seq, 'S', s.sendGCM, plaintext)
	_, err := s.conn.WriteToUDP(pkt, s.RemoteAddr)
	return err
}

// PQUDPHandler processes authenticated, decrypted game packets from a player session.
type PQUDPHandler func(sess *PQUDPServerSession, payload []byte)

// PQUDPServerConfig configures a direct low-latency PQ-authenticated UDP listener.
type PQUDPServerConfig struct {
	Identity    *addr.Identity
	WorldAlias  string
	AccessMode  string // "private", "allowlist", "public"
	OwnerPub    ed25519.PublicKey
	Allowlist   []ed25519.PublicKey
	Revocations *safety.RevocationList
	Broker      *UDPBroker
	Handler     PQUDPHandler
	MaxSessions int // optional bounded active session cap (defaults to maxActiveUDPSessions = 4096)
}

// PQUDPServer listens on an ephemeral local UDP socket (zero port-forwarding) and runs
// 1-RTT Hybrid X25519+ML-KEM-768 + Ed25519 mutual auth for direct game shard traffic.
type PQUDPServer struct {
	id          *addr.Identity
	worldAlias  string
	accessMode  string
	ownerPub    ed25519.PublicKey
	allowlist   map[string]struct{}
	crl         *safety.RevocationList
	broker      *UDPBroker
	handler     PQUDPHandler
	conn        *net.UDPConn
	maxSessions int

	mu       sync.RWMutex
	sessions map[uint64]*PQUDPServerSession
	closed   bool

	handshakesOK atomic.Uint64
	packetsIn    atomic.Uint64
	replaysDrop  atomic.Uint64
}

// StartPQUDPServer binds an ephemeral UDP socket (127.0.0.1:0, zero manual port-forwarding)
// and optionally publishes a signed ShardEndpointTicket to cfg.Broker.
func StartPQUDPServer(cfg PQUDPServerConfig) (*PQUDPServer, error) {
	if cfg.Identity == nil {
		return nil, errors.New("world: nil shard identity for PQUDPServer")
	}
	if cfg.Revocations != nil && cfg.Revocations.IsRevoked(cfg.Identity.Address(), cfg.Identity.SignPub) {
		return nil, errors.New("world: cannot start shard with revoked identity")
	}
	mode := cfg.AccessMode
	if mode == "" {
		mode = "private"
	}
	al := make(map[string]struct{}, len(cfg.Allowlist))
	for _, k := range cfg.Allowlist {
		if len(k) == ed25519.PublicKeySize {
			al[hex.EncodeToString(k)] = struct{}{}
		}
	}
	laddr, err := net.ResolveUDPAddr("udp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	conn, err := net.ListenUDP("udp", laddr)
	if err != nil {
		return nil, fmt.Errorf("world: listen udp: %w", err)
	}
	maxSess := cfg.MaxSessions
	if maxSess <= 0 || maxSess > maxActiveUDPSessions {
		maxSess = maxActiveUDPSessions
	}
	s := &PQUDPServer{
		id:          cfg.Identity,
		worldAlias:  strings.ToLower(strings.TrimSpace(cfg.WorldAlias)),
		accessMode:  mode,
		ownerPub:    append([]byte(nil), cfg.OwnerPub...),
		allowlist:   al,
		crl:         cfg.Revocations,
		broker:      cfg.Broker,
		handler:     cfg.Handler,
		conn:        conn,
		maxSessions: maxSess,
		sessions:    make(map[uint64]*PQUDPServerSession),
	}

	if cfg.Broker != nil {
		ticket := s.SignEndpointTicket(time.Now(), 24*time.Hour)
		if err := cfg.Broker.Register(ticket, time.Now()); err != nil {
			_ = conn.Close()
			return nil, err
		}
	}

	if cfg.Revocations != nil {
		cfg.Revocations.OnRevoke(func(rev *safety.AbuseRevocationCert) {
			if strings.EqualFold(rev.TargetAddr, s.id.Address()) {
				_ = s.Close()
				return
			}
			// Evict any active session belonging to the revoked player key immediately!
			s.mu.Lock()
			for sid, sess := range s.sessions {
				if bytes.Equal(sess.ClientPub, rev.TargetSignPub) {
					delete(s.sessions, sid)
				}
			}
			s.mu.Unlock()
		})
	}

	go s.readLoop()
	return s, nil
}

// UDPAddr returns the ephemeral local UDP address bound by this shard (no static port forwarding).
func (s *PQUDPServer) UDPAddr() string { return s.conn.LocalAddr().String() }

// SignEndpointTicket creates a signed ShardEndpointTicket for zero-port UDP introduction.
func (s *PQUDPServer) SignEndpointTicket(now time.Time, ttl time.Duration) *ShardEndpointTicket {
	t := &ShardEndpointTicket{
		WorldAlias: s.worldAlias,
		ShardAddr:  s.id.Address(),
		SignPub:    append([]byte(nil), s.id.SignPub...),
		KEMPub:     append([]byte(nil), s.id.KEMPubBytes()...),
		UDPAddr:    s.UDPAddr(),
		IssuedAt:   now.UTC().Unix(),
		ExpiresAt:  now.UTC().Add(ttl).Unix(),
	}
	t.Signature = s.id.Sign(t.canonicalPayload())
	return t
}

// HandshakesOK returns the number of completed 1-RTT PQ UDP handshakes.
func (s *PQUDPServer) HandshakesOK() uint64 { return s.handshakesOK.Load() }

// PacketsIn returns the number of authenticated game datagrams received.
func (s *PQUDPServer) PacketsIn() uint64 { return s.packetsIn.Load() }

// Close shuts down the UDP server.
func (s *PQUDPServer) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	s.mu.Unlock()
	return s.conn.Close()
}

func (s *PQUDPServer) isClientAllowed(clientPub ed25519.PublicKey) bool {
	if s.crl != nil && s.crl.IsRevoked("", clientPub) {
		return false
	}
	switch s.accessMode {
	case "public":
		return true
	case "private":
		return len(s.ownerPub) == ed25519.PublicKeySize && bytes.Equal(clientPub, s.ownerPub)
	case "allowlist":
		if len(s.ownerPub) == ed25519.PublicKeySize && bytes.Equal(clientPub, s.ownerPub) {
			return true
		}
		_, ok := s.allowlist[hex.EncodeToString(clientPub)]
		return ok
	default:
		return false
	}
}

func (s *PQUDPServer) readLoop() {
	buf := make([]byte, maxUDPPacket)
	for {
		n, raddr, err := s.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		s.handlePacket(pkt, raddr)
	}
}

func (s *PQUDPServer) handlePacket(pkt []byte, raddr *net.UDPAddr) {
	if len(pkt) < 13 || !bytes.Equal(pkt[0:4], pqUDPMagic[:]) {
		return
	}
	if s.crl != nil && s.crl.IsRevoked(s.id.Address(), s.id.SignPub) {
		return
	}
	msgType := pkt[4]
	switch msgType {
	case udpMsgClientHello:
		s.handleClientHello(pkt, raddr)
	case udpMsgData:
		sid := binary.BigEndian.Uint64(pkt[5:13])
		s.mu.RLock()
		sess := s.sessions[sid]
		s.mu.RUnlock()
		if sess == nil {
			return
		}
		if s.crl != nil && s.crl.IsRevoked("", sess.ClientPub) {
			s.mu.Lock()
			delete(s.sessions, sid)
			s.mu.Unlock()
			return
		}
		_, plain, err := decodeDataPacket(pkt, 'C', sess.recvGCM, &sess.replay)
		if err != nil {
			if strings.Contains(err.Error(), "replayed") {
				s.replaysDrop.Add(1)
			}
			return
		}
		s.packetsIn.Add(1)
		if s.handler != nil {
			go s.handler(sess, plain)
		}
	case udpMsgClose:
		sid := binary.BigEndian.Uint64(pkt[5:13])
		s.mu.RLock()
		sess := s.sessions[sid]
		s.mu.RUnlock()
		if sess == nil {
			return
		}
		// Authenticate close packet with AEAD + replay window before tearing down live session!
		if _, _, err := decodeTypedPacket(udpMsgClose, pkt, 'C', sess.recvGCM, &sess.replay); err != nil {
			return
		}
		s.mu.Lock()
		if cur, ok := s.sessions[sid]; ok && cur == sess {
			delete(s.sessions, sid)
		}
		s.mu.Unlock()
	}
}

func (s *PQUDPServer) handleClientHello(pkt []byte, raddr *net.UDPAddr) {
	if len(pkt) != clientHelloLen {
		return
	}
	sid := binary.BigEndian.Uint64(pkt[5:13])

	// Fast fail-closed check before expensive KEM decapsulation: reject colliding SessionID or full table.
	s.mu.RLock()
	_, dupSID := s.sessions[sid]
	atCap := len(s.sessions) >= s.maxSessions
	s.mu.RUnlock()
	if dupSID || atCap {
		return
	}

	cNonce := pkt[13:29]
	kemCT := pkt[29 : 29+pq.HybridCiphertextSize]
	cPubOff := 29 + pq.HybridCiphertextSize
	clientPub := ed25519.PublicKey(append([]byte(nil), pkt[cPubOff:cPubOff+ed25519.PublicKeySize]...))
	sig := pkt[cPubOff+ed25519.PublicKeySize:]

	if !s.isClientAllowed(clientPub) {
		return
	}
	sigMsg := pqUDPClientHelloSigPayload(s.id.Address(), sid, cNonce, kemCT, clientPub)
	if !ed25519.Verify(clientPub, sigMsg, sig) {
		return
	}
	shared, err := s.id.KEM.Decapsulate(kemCT, []byte("vpqn-pqudp-v1:"+s.id.Address()))
	if err != nil {
		return
	}
	var sNonce [16]byte
	if _, err := rand.Read(sNonce[:]); err != nil {
		return
	}
	transcript := pqUDPTranscriptHash(s.id.Address(), sid, cNonce, sNonce[:], kemCT, clientPub)
	serverSig := s.id.Sign(transcript)
	c2s, s2c, err := derivePQUDPKeys(shared, transcript)
	if err != nil {
		return
	}

	sess := &PQUDPServerSession{
		SessionID:  sid,
		ClientPub:  clientPub,
		RemoteAddr: raddr,
		sendGCM:    s2c,
		recvGCM:    c2s,
		conn:       s.conn,
	}
	// Atomic collision + active-session cap re-check under write lock (never overwrite a live session!).
	s.mu.Lock()
	if _, exists := s.sessions[sid]; exists || len(s.sessions) >= s.maxSessions {
		s.mu.Unlock()
		return
	}
	s.sessions[sid] = sess
	s.mu.Unlock()
	s.handshakesOK.Add(1)

	resp := make([]byte, 0, serverHelloLen)
	resp = append(resp, pqUDPMagic[:]...)
	resp = append(resp, udpMsgServerHello)
	var sidB [8]byte
	binary.BigEndian.PutUint64(sidB[:], sid)
	resp = append(resp, sidB[:]...)
	resp = append(resp, sNonce[:]...)
	resp = append(resp, serverSig...)
	_, _ = s.conn.WriteToUDP(resp, raddr)
}

// PQUDPClient is a client-side 1-RTT post-quantum authenticated UDP session to a WorldShard.
type PQUDPClient struct {
	SessionID uint64
	ShardAddr string
	conn      *net.UDPConn
	sendGCM   cipher.AEAD
	recvGCM   cipher.AEAD
	sendSeq   atomic.Uint64
	replay    ReplayWindow
}

// DialPQUDP performs a 1-RTT Hybrid X25519+ML-KEM-768 + Ed25519 mutually authenticated UDP
// handshake directly to ticket.UDPAddr (verified against ticket.ShardAddr and crl).
func DialPQUDP(ctx context.Context, clientID *addr.Identity, ticket *ShardEndpointTicket, crl *safety.RevocationList) (*PQUDPClient, error) {
	if clientID == nil {
		return nil, errors.New("world: nil client identity")
	}
	if err := ticket.Verify(crl, time.Now()); err != nil {
		return nil, err
	}
	if crl != nil && crl.IsRevoked(clientID.Address(), clientID.SignPub) {
		return nil, errors.New("world: local client identity is revoked in CRL")
	}
	raddr, err := net.ResolveUDPAddr("udp", ticket.UDPAddr)
	if err != nil {
		return nil, err
	}
	conn, err := net.DialUDP("udp", nil, raddr)
	if err != nil {
		return nil, err
	}

	var sidBytes [8]byte
	var cNonce [16]byte
	if _, err := rand.Read(sidBytes[:]); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if _, err := rand.Read(cNonce[:]); err != nil {
		_ = conn.Close()
		return nil, err
	}
	sid := binary.BigEndian.Uint64(sidBytes[:])

	kemCT, shared, err := pq.HybridEncapsulate(ticket.KEMPub, []byte("vpqn-pqudp-v1:"+ticket.ShardAddr))
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	sigMsg := pqUDPClientHelloSigPayload(ticket.ShardAddr, sid, cNonce[:], kemCT, clientID.SignPub)
	clientSig := clientID.Sign(sigMsg)

	hello := make([]byte, 0, clientHelloLen)
	hello = append(hello, pqUDPMagic[:]...)
	hello = append(hello, udpMsgClientHello)
	hello = append(hello, sidBytes[:]...)
	hello = append(hello, cNonce[:]...)
	hello = append(hello, kemCT...)
	hello = append(hello, clientID.SignPub...)
	hello = append(hello, clientSig...)

	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	}
	if _, err := conn.Write(hello); err != nil {
		_ = conn.Close()
		return nil, err
	}

	resp := make([]byte, 512)
	n, err := conn.Read(resp)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("world: pqudp handshake rejected or timed out: %w", err)
	}
	resp = resp[:n]
	if len(resp) != serverHelloLen || !bytes.Equal(resp[0:4], pqUDPMagic[:]) || resp[4] != udpMsgServerHello {
		_ = conn.Close()
		return nil, errors.New("world: malformed pqudp server hello")
	}
	if binary.BigEndian.Uint64(resp[5:13]) != sid {
		_ = conn.Close()
		return nil, errors.New("world: pqudp server hello session_id mismatch")
	}
	sNonce := resp[13:29]
	serverSig := resp[29:]
	transcript := pqUDPTranscriptHash(ticket.ShardAddr, sid, cNonce[:], sNonce, kemCT, clientID.SignPub)
	if !ed25519.Verify(ticket.SignPub, transcript, serverSig) {
		_ = conn.Close()
		return nil, errors.New("world: pqudp server self-certifying identity proof failed")
	}
	c2s, s2c, err := derivePQUDPKeys(shared, transcript)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return &PQUDPClient{
		SessionID: sid,
		ShardAddr: ticket.ShardAddr,
		conn:      conn,
		sendGCM:   c2s,
		recvGCM:   s2c,
	}, nil
}

// Send transmits an encrypted AES-256-GCM game datagram to the shard.
func (c *PQUDPClient) Send(plaintext []byte) error {
	seq := c.sendSeq.Add(1)
	pkt := encodeDataPacket(c.SessionID, seq, 'C', c.sendGCM, plaintext)
	_, err := c.conn.Write(pkt)
	return err
}

// Recv receives and authenticates one AES-256-GCM game datagram from the shard.
func (c *PQUDPClient) Recv(ctx context.Context) ([]byte, error) {
	if dl, ok := ctx.Deadline(); ok {
		_ = c.conn.SetReadDeadline(dl)
	} else {
		_ = c.conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	}
	buf := make([]byte, maxUDPPacket)
	n, err := c.conn.Read(buf)
	if err != nil {
		return nil, err
	}
	_, plain, err := decodeDataPacket(buf[:n], 'S', c.recvGCM, &c.replay)
	return plain, err
}

// Close sends an AEAD-authenticated close datagram and closes the UDP socket.
func (c *PQUDPClient) Close() error {
	seq := c.sendSeq.Add(1)
	pkt := encodeTypedPacket(udpMsgClose, c.SessionID, seq, 'C', c.sendGCM, nil)
	_, _ = c.conn.Write(pkt)
	return c.conn.Close()
}
