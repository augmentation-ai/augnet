package onion

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/augmentation-ai/augnet/addr"
	"github.com/augmentation-ai/augnet/cell"
	"github.com/augmentation-ai/augnet/pq"
	"github.com/augmentation-ai/augnet/safety"
)

// RelayRole classifies a relay's position in a 3-hop circuit.
type RelayRole string

const (
	RoleAny        RelayRole = "any"
	RoleEntry      RelayRole = "entry"
	RoleMiddle     RelayRole = "middle"
	RoleRendezvous RelayRole = "rendezvous"
)

// HopSpec identifies a relay in a circuit path.
type HopSpec struct {
	Name    string `json:"name"`
	Address string `json:"address"` // self-certifying *.vpqn identity of this relay
	Addr    string `json:"addr"`    // host:port transport endpoint
	CertPin string `json:"cert_pin"`
	KEMPub  []byte `json:"kem_pub"`
}

// RelayReceiptInfo carries deterministic Proof-of-Relay accounting emitted by a relay
// for optional micro-settlement in vpqn-ledger.
type RelayReceiptInfo struct {
	RelayName    string
	RelayAddr    string
	CircuitID    uint32
	CellsRelayed uint64
	BytesRelayed uint64
	Timestamp    int64
}

// RelayConfig configures a QuantNet PQ onion relay.
type RelayConfig struct {
	Name                     string
	Role                     RelayRole
	ListenAddr               string // default 127.0.0.1:0
	PQMode                   pq.PQMode
	Identity                 *addr.Identity
	Revocations              *safety.RevocationList
	RequirePublicAttestation bool
	TrustedIssuers           map[string]ed25519.PublicKey
	MinPublicBond            uint64
	AllowedNextHops          []string      // optional strict next-hop host:port allowlist when non-empty
	DialTimeout              time.Duration // bounded dial + handshake timeout for handleExtendPQ (default 5s)
	OnProofOfRelay           func(RelayReceiptInfo)
}

// RelayStats reports verifiable isolation and transport invariants for a relay.
type RelayStats struct {
	Name                string
	Role                RelayRole
	CellsRelayed        uint64
	BytesRelayed        uint64
	AllLinksPQ          bool
	AllCellsExactSize   bool
	ObservedPeerAddrs   []string
	ObservedTargetVPQNs []string
}

// Relay is a single post-quantum onion relay supporting Entry, Middle, and Rendezvous roles.
type Relay struct {
	cfg     RelayConfig
	id      *addr.Identity
	cert    tls.Certificate
	certPin string
	ln      net.Listener

	mu                sync.Mutex
	closed            bool
	services          map[string]*registeredService // target .vpqn -> active service circuit
	observedPeerAddrs []string
	observedVPQNs     []string
	allLinksPQ        bool
	allCellsExactSize bool
	cellsRelayed      atomic.Uint64
	bytesRelayed      atomic.Uint64
}

type registeredService struct {
	desc    *ServiceDescriptor
	circuit *relayCircuit
	streams map[uint16]*relayCircuit // streamID -> client circuit
	mu      sync.Mutex
}

type relayConn struct {
	conn    *tls.Conn
	writeMu sync.Mutex
}

func (rc *relayConn) writeCell(c *cell.Cell) error {
	rc.writeMu.Lock()
	defer rc.writeMu.Unlock()
	return cell.WriteCell(rc.conn, c)
}

type relayCircuit struct {
	relay        *Relay
	prevConn     *relayConn
	prevCID      uint32
	crypto       *HopCrypto
	cellsRelayed atomic.Uint64
	mu           sync.Mutex
	nextConn     *relayConn
	nextCID      uint32
	joinedSvc    *registeredService
	joinedStream uint16
	hostedAddr   string
	closed       bool
}

// StartRelay launches a TLS 1.3 (X25519MLKEM768) QuantNet onion relay.
func StartRelay(cfg RelayConfig) (*Relay, error) {
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = "127.0.0.1:0"
	}
	if cfg.Role == "" {
		cfg.Role = RoleAny
	}
	id := cfg.Identity
	if id == nil {
		var err error
		id, err = addr.GenerateIdentity()
		if err != nil {
			return nil, err
		}
	}
	cert, err := pq.NewNodeCertFromKey(id.Address(), id.SignPriv)
	if err != nil {
		return nil, err
	}
	rawLn, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return nil, err
	}
	tlsLn := tls.NewListener(rawLn, pq.ServerConfig(cert, cfg.PQMode))

	r := &Relay{
		cfg:               cfg,
		id:                id,
		cert:              cert,
		certPin:           pq.Fingerprint(cert.Certificate[0]),
		ln:                tlsLn,
		services:          make(map[string]*registeredService),
		allLinksPQ:        true,
		allCellsExactSize: true,
	}

	// Register instant fail-closed circuit teardown when a revocation cert is applied!
	if cfg.Revocations != nil {
		cfg.Revocations.OnRevoke(func(c *safety.AbuseRevocationCert) {
			r.dropRevokedService(c.TargetAddr)
		})
	}

	go r.acceptLoop()
	return r, nil
}

// Addr returns the relay's listening address.
func (r *Relay) Addr() string { return r.ln.Addr().String() }

// Spec returns the HopSpec clients use to include this relay in a circuit.
func (r *Relay) Spec() HopSpec {
	return HopSpec{
		Name:    r.cfg.Name,
		Address: r.id.Address(),
		Addr:    r.Addr(),
		CertPin: r.certPin,
		KEMPub:  r.id.KEMPubBytes(),
	}
}

// Stats returns verifiable telemetry for testing isolation, PQ links, and fixed cell sizes.
func (r *Relay) Stats() RelayStats {
	r.mu.Lock()
	defer r.mu.Unlock()
	return RelayStats{
		Name:                r.cfg.Name,
		Role:                r.cfg.Role,
		CellsRelayed:        r.cellsRelayed.Load(),
		BytesRelayed:        r.bytesRelayed.Load(),
		AllLinksPQ:          r.allLinksPQ,
		AllCellsExactSize:   r.allCellsExactSize,
		ObservedPeerAddrs:   append([]string(nil), r.observedPeerAddrs...),
		ObservedTargetVPQNs: append([]string(nil), r.observedVPQNs...),
	}
}

// Close shuts down the relay listener.
func (r *Relay) Close() error {
	r.mu.Lock()
	r.closed = true
	r.mu.Unlock()
	return r.ln.Close()
}

func (r *Relay) dropRevokedService(targetAddr string) {
	norm := strings.ToLower(strings.TrimSpace(targetAddr))
	r.mu.Lock()
	reg, ok := r.services[norm]
	if ok {
		delete(r.services, norm)
	}
	r.mu.Unlock()
	if ok && reg != nil {
		destroy, _ := cell.New(reg.circuit.prevCID, cell.CmdDestroy, nil)
		_ = reg.circuit.prevConn.writeCell(destroy)
		reg.mu.Lock()
		for _, cliCirc := range reg.streams {
			d2, _ := cell.New(cliCirc.prevCID, cell.CmdDestroy, nil)
			_ = cliCirc.prevConn.writeCell(d2)
		}
		reg.mu.Unlock()
	}
}

func (r *Relay) acceptLoop() {
	for {
		conn, err := r.ln.Accept()
		if err != nil {
			return
		}
		go r.serveConn(conn.(*tls.Conn))
	}
}

func (r *Relay) serveConn(tc *tls.Conn) {
	defer tc.Close()
	if err := tc.Handshake(); err != nil {
		return
	}
	cs := tc.ConnectionState()
	r.mu.Lock()
	if !pq.IsPQ(cs) {
		r.allLinksPQ = false
	}
	r.observedPeerAddrs = append(r.observedPeerAddrs, tc.RemoteAddr().String())
	r.mu.Unlock()

	rc := &relayConn{conn: tc}
	circuits := make(map[uint32]*relayCircuit)
	var circMu sync.Mutex

	defer func() {
		circMu.Lock()
		for _, c := range circuits {
			c.cleanup()
		}
		circMu.Unlock()
	}()

	for {
		c, err := cell.ReadCell(tc)
		if err != nil {
			return
		}
		r.cellsRelayed.Add(1)
		r.bytesRelayed.Add(cell.CellSize)

		switch c.Cmd {
		case cell.CmdPadding:
			// Cover traffic cell: silently drop.
			continue

		case cell.CmdCreatePQ:
			// Body[0:2] = len(kemCT), Body[2:2+len] = kemCT
			ctLen := int(binary.BigEndian.Uint16(c.Body[0:2]))
			if ctLen != pq.HybridCiphertextSize || 2+ctLen > cell.MaxBodySize {
				return
			}
			ct := c.Body[2 : 2+ctLen]
			shared, err := r.id.KEM.Decapsulate(ct, []byte("quantnet-hop-create-v1:"+r.id.Address()))
			if err != nil {
				return
			}
			hc, err := NewHopCrypto(shared)
			if err != nil {
				return
			}
			circ := &relayCircuit{relay: r, prevConn: rc, prevCID: c.CircuitID, crypto: hc}
			circ.cellsRelayed.Add(1)
			circMu.Lock()
			circuits[c.CircuitID] = circ
			circMu.Unlock()

			confirm := KeyConfirmTag(shared, r.id.Address())
			reply, err := cell.New(c.CircuitID, cell.CmdCreatedPQ, confirm)
			if err != nil {
				return
			}
			if err := rc.writeCell(reply); err != nil {
				return
			}

		case cell.CmdRelay:
			circMu.Lock()
			circ := circuits[c.CircuitID]
			circMu.Unlock()
			if circ == nil {
				continue
			}
			circ.cellsRelayed.Add(1)
			circ.handleForwardRelay(c.Body)

		case cell.CmdDestroy:
			circMu.Lock()
			circ := circuits[c.CircuitID]
			delete(circuits, c.CircuitID)
			circMu.Unlock()
			if circ != nil {
				circ.cleanup()
			}
		}
	}
}

func (c *relayCircuit) cleanup() {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.closed = true
	nc := c.nextConn
	ncid := c.nextCID
	hosted := c.hostedAddr
	c.mu.Unlock()

	if nc != nil {
		d, _ := cell.New(ncid, cell.CmdDestroy, nil)
		_ = nc.writeCell(d)
		_ = nc.conn.Close()
	}
	if hosted != "" {
		c.relay.mu.Lock()
		if reg, ok := c.relay.services[hosted]; ok && reg.circuit == c {
			delete(c.relay.services, hosted)
		}
		c.relay.mu.Unlock()
	}
	if c.relay.cfg.OnProofOfRelay != nil {
		cells := c.cellsRelayed.Load()
		c.relay.cfg.OnProofOfRelay(RelayReceiptInfo{
			RelayName:    c.relay.cfg.Name,
			RelayAddr:    c.relay.id.Address(),
			CircuitID:    c.prevCID,
			CellsRelayed: cells,
			BytesRelayed: cells * uint64(cell.CellSize),
			Timestamp:    time.Now().UTC().Unix(),
		})
	}
}

func (c *relayCircuit) sendBackward(cmd RelayCmd, streamID uint16, payload []byte) error {
	c.mu.Lock()
	body, err := PackRelayPlaintext(cmd, streamID, payload, c.crypto.bwdMACKey, c.crypto.bwdSeq)
	if err != nil {
		c.mu.Unlock()
		return err
	}
	wrapped := c.crypto.WrapBackward(body)
	c.mu.Unlock()
	out := &cell.Cell{CircuitID: c.prevCID, Cmd: cell.CmdRelay, Body: wrapped}
	return c.prevConn.writeCell(out)
}

func (c *relayCircuit) wrapAndSendBackwardRaw(body [cell.MaxBodySize]byte) error {
	c.mu.Lock()
	wrapped := c.crypto.WrapBackward(body)
	c.mu.Unlock()
	out := &cell.Cell{CircuitID: c.prevCID, Cmd: cell.CmdRelay, Body: wrapped}
	return c.prevConn.writeCell(out)
}

type extendPQPayload struct {
	NextAddr      string `json:"next_addr"`
	NextCertPin   string `json:"next_cert_pin"`
	KEMCiphertext []byte `json:"kem_ct"`
}

type joinPayload struct {
	TargetAddr string `json:"target_addr"`
}

type joinedPayload struct {
	StreamID   uint16             `json:"stream_id"`
	Descriptor *ServiceDescriptor `json:"descriptor,omitempty"`
}

func (c *relayCircuit) handleForwardRelay(rawBody [cell.MaxBodySize]byte) {
	c.mu.Lock()
	seq := c.crypto.fwdSeq
	peeled := c.crypto.PeelForward(rawBody)
	msg, recognized := TryUnpackRelayPlaintext(peeled, c.crypto.fwdMACKey, seq)
	nextConn := c.nextConn
	nextCID := c.nextCID
	c.mu.Unlock()

	if !recognized {
		// Not for this hop! Forward opaque fixed-size cell to next hop with link-local CircuitID.
		if nextConn != nil {
			fwd := &cell.Cell{CircuitID: nextCID, Cmd: cell.CmdRelay, Body: peeled}
			_ = nextConn.writeCell(fwd)
		}
		return
	}

	switch msg.Cmd {
	case RelayExtendPQ:
		c.handleExtendPQ(msg.Payload)
	case RelayRendezvousRegister:
		c.handleRendezvousRegister(msg.Payload)
	case RelayRendezvousJoin:
		c.handleRendezvousJoin(msg.Payload)
	case RelayStreamData:
		c.handleSplicedStreamData(msg.StreamID, msg.Payload)
	case RelayStreamClose:
		c.handleSplicedStreamClose(msg.StreamID)
	}
}

func isValidSHA256PinHex(pin string) bool {
	if len(pin) != 64 {
		return false
	}
	_, err := hex.DecodeString(pin)
	return err == nil
}

func (c *relayCircuit) nextHopAllowed(nextAddr string) error {
	host, port, err := net.SplitHostPort(strings.TrimSpace(nextAddr))
	if err != nil || host == "" || port == "" {
		return errors.New("invalid next hop host:port")
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsUnspecified() {
		return errors.New("unspecified next-hop IP (0.0.0.0/::) refused")
	}
	if len(c.relay.cfg.AllowedNextHops) > 0 {
		allowed := false
		for _, a := range c.relay.cfg.AllowedNextHops {
			if strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(nextAddr)) {
				allowed = true
				break
			}
		}
		if !allowed {
			return errors.New("next hop not in relay AllowedNextHops allowlist")
		}
	}
	return nil
}

func (c *relayCircuit) handleExtendPQ(payload []byte) {
	var req extendPQPayload
	if err := json.Unmarshal(payload, &req); err != nil {
		_ = c.sendBackward(RelayError, 0, []byte("invalid extend payload"))
		return
	}
	if !isValidSHA256PinHex(req.NextCertPin) {
		_ = c.sendBackward(RelayError, 0, []byte("next_cert_pin must be a 64-hex SHA-256 fingerprint"))
		return
	}
	if err := c.nextHopAllowed(req.NextAddr); err != nil {
		_ = c.sendBackward(RelayError, 0, []byte("next hop refused: "+err.Error()))
		return
	}
	if len(req.KEMCiphertext) != pq.HybridCiphertextSize {
		_ = c.sendBackward(RelayError, 0, []byte("invalid hybrid KEM ciphertext size"))
		return
	}

	dialTimeout := c.relay.cfg.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = 5 * time.Second
	}

	// Dial next hop with bounded timeout strictly over PQ TLS 1.3 (X25519MLKEM768) pinned to NextCertPin!
	dialer := &net.Dialer{Timeout: dialTimeout}
	tc, err := tls.DialWithDialer(dialer, "tcp", req.NextAddr, pq.ClientConfig(c.relay.cfg.PQMode, req.NextCertPin))
	if err != nil {
		_ = c.sendBackward(RelayError, 0, []byte("dial next hop failed: "+err.Error()))
		return
	}
	_ = tc.SetDeadline(time.Now().Add(dialTimeout))
	if !pq.IsPQ(tc.ConnectionState()) {
		c.relay.mu.Lock()
		c.relay.allLinksPQ = false
		c.relay.mu.Unlock()
		if c.relay.cfg.PQMode == pq.PQRequire {
			tc.Close()
			_ = c.sendBackward(RelayError, 0, []byte("next hop not PQ"))
			return
		}
	}

	// Allocate a fresh random link-local CircuitID for the next hop (prevents cross-hop correlation).
	var cidBuf [4]byte
	_, _ = rand.Read(cidBuf[:])
	nextCID := binary.BigEndian.Uint32(cidBuf[:])
	if nextCID == 0 {
		nextCID = 1
	}

	createPayload := make([]byte, 2+len(req.KEMCiphertext))
	binary.BigEndian.PutUint16(createPayload[0:2], uint16(len(req.KEMCiphertext)))
	copy(createPayload[2:], req.KEMCiphertext)
	createCell, err := cell.New(nextCID, cell.CmdCreatePQ, createPayload)
	if err != nil {
		tc.Close()
		_ = c.sendBackward(RelayError, 0, []byte(err.Error()))
		return
	}
	nrc := &relayConn{conn: tc}
	if err := nrc.writeCell(createCell); err != nil {
		tc.Close()
		_ = c.sendBackward(RelayError, 0, []byte("write create to next hop: "+err.Error()))
		return
	}

	createdCell, err := cell.ReadCell(tc)
	if err != nil || createdCell.Cmd != cell.CmdCreatedPQ || createdCell.CircuitID != nextCID {
		tc.Close()
		_ = c.sendBackward(RelayError, 0, []byte("next hop did not answer CreatedPQ"))
		return
	}
	_ = tc.SetDeadline(time.Time{})

	c.mu.Lock()
	c.nextConn = nrc
	c.nextCID = nextCID
	c.mu.Unlock()

	// Forward backward cells from next hop back through this hop (wrapped with this hop's backward layer).
	go c.backwardForwardLoop(tc, nextCID)

	// Send key confirmation tag (32 bytes) back to client inside RelayExtendedPQ.
	_ = c.sendBackward(RelayExtendedPQ, 0, createdCell.Body[:32])
}

func (c *relayCircuit) backwardForwardLoop(nextConn *tls.Conn, expectedCID uint32) {
	defer nextConn.Close()
	for {
		inCell, err := cell.ReadCell(nextConn)
		if err != nil {
			if !errors.Is(err, io.EOF) {
				// Peer closed
			}
			return
		}
		c.relay.cellsRelayed.Add(1)
		c.relay.bytesRelayed.Add(cell.CellSize)
		if inCell.Cmd == cell.CmdPadding {
			continue
		}
		if inCell.CircuitID != expectedCID {
			continue
		}
		c.cellsRelayed.Add(1)
		if inCell.Cmd == cell.CmdDestroy {
			d, _ := cell.New(c.prevCID, cell.CmdDestroy, nil)
			_ = c.prevConn.writeCell(d)
			return
		}
		if inCell.Cmd == cell.CmdRelay {
			if err := c.wrapAndSendBackwardRaw(inCell.Body); err != nil {
				return
			}
		}
	}
}

func (c *relayCircuit) handleRendezvousRegister(payload []byte) {
	var desc ServiceDescriptor
	if err := json.Unmarshal(payload, &desc); err != nil {
		_ = c.sendBackward(RelayError, 0, []byte("invalid service descriptor JSON"))
		return
	}
	if err := desc.Verify(); err != nil {
		_ = c.sendBackward(RelayError, 0, []byte("descriptor verification failed: "+err.Error()))
		return
	}
	// Fail-closed CRL check!
	if c.relay.cfg.Revocations != nil && c.relay.cfg.Revocations.IsRevoked(desc.ServiceAddr, desc.SignPub) {
		_ = c.sendBackward(RelayError, 0, []byte("service key is revoked by AbuseRevocationCert"))
		return
	}
	// Hosted public directory/relay policy: require verified/bonded attestation + typed profile ONLY for PUBLIC services!
	// Private and allowlist meshes remain peer-private and general-purpose.
	if desc.AccessMode == "public" && c.relay.cfg.RequirePublicAttestation {
		if err := safety.ValidatePublicProfile(desc.Profile); err != nil {
			_ = c.sendBackward(RelayError, 0, []byte(err.Error()))
			return
		}
		if err := desc.Attestation.Verify(
			c.relay.cfg.TrustedIssuers,
			desc.ServiceAddr,
			desc.SignPub,
			c.relay.cfg.MinPublicBond,
			time.Now(),
		); err != nil {
			_ = c.sendBackward(RelayError, 0, []byte("public publisher attestation failed: "+err.Error()))
			return
		}
	}

	norm := strings.ToLower(strings.TrimSpace(desc.ServiceAddr))
	reg := &registeredService{
		desc:    &desc,
		circuit: c,
		streams: make(map[uint16]*relayCircuit),
	}
	c.relay.mu.Lock()
	c.relay.services[norm] = reg
	c.relay.observedVPQNs = append(c.relay.observedVPQNs, norm)
	c.relay.mu.Unlock()

	c.mu.Lock()
	c.hostedAddr = norm
	c.mu.Unlock()

	_ = c.sendBackward(RelayRendezvousRegistered, 0, []byte(norm))
}

func (c *relayCircuit) handleRendezvousJoin(payload []byte) {
	var req joinPayload
	if err := json.Unmarshal(payload, &req); err != nil {
		_ = c.sendBackward(RelayError, 0, []byte("invalid join payload"))
		return
	}
	norm := strings.ToLower(strings.TrimSpace(req.TargetAddr))

	// Fail-closed CRL check before lookup!
	if c.relay.cfg.Revocations != nil && c.relay.cfg.Revocations.IsRevoked(norm, nil) {
		_ = c.sendBackward(RelayError, 0, []byte("target .vpqn address is revoked"))
		return
	}

	c.relay.mu.Lock()
	reg, ok := c.relay.services[norm]
	c.relay.mu.Unlock()
	if !ok {
		_ = c.sendBackward(RelayError, 0, []byte("service not registered at rendezvous: "+norm))
		return
	}
	if c.relay.cfg.Revocations != nil && c.relay.cfg.Revocations.IsRevoked(reg.desc.ServiceAddr, reg.desc.SignPub) {
		c.relay.dropRevokedService(norm)
		_ = c.sendBackward(RelayError, 0, []byte("target .vpqn key is revoked"))
		return
	}

	reg.mu.Lock()
	var sid uint16
	for tries := 0; tries < 100; tries++ {
		var b [2]byte
		_, _ = rand.Read(b[:])
		cand := binary.BigEndian.Uint16(b[:])
		if cand == 0 {
			cand = 1
		}
		if _, exists := reg.streams[cand]; !exists {
			sid = cand
			break
		}
	}
	if sid == 0 {
		reg.mu.Unlock()
		_ = c.sendBackward(RelayError, 0, []byte("rendezvous stream table full"))
		return
	}
	reg.streams[sid] = c
	reg.mu.Unlock()

	c.mu.Lock()
	c.joinedSvc = reg
	c.joinedStream = sid
	c.mu.Unlock()

	// Notify service circuit (over service's own 3-hop circuit!) that a new client stream arrived.
	svcNotify, _ := json.Marshal(joinedPayload{StreamID: sid})
	if err := reg.circuit.sendBackward(RelayRendezvousJoined, sid, svcNotify); err != nil {
		_ = c.sendBackward(RelayError, 0, []byte("service circuit unreachable"))
		return
	}
	// Notify client circuit with StreamID + verified ServiceDescriptor.
	cliReply, _ := json.Marshal(joinedPayload{StreamID: sid, Descriptor: reg.desc})
	_ = c.sendBackward(RelayRendezvousJoined, sid, cliReply)
}

func (c *relayCircuit) handleSplicedStreamData(streamID uint16, payload []byte) {
	c.mu.Lock()
	joinedSvc := c.joinedSvc
	hosted := c.hostedAddr
	c.mu.Unlock()

	if joinedSvc != nil {
		// Client -> Service direction (spliced at Rendezvous; payload stays E2E encrypted!)
		_ = joinedSvc.circuit.sendBackward(RelayStreamData, streamID, payload)
		return
	}
	if hosted != "" {
		// Service -> Client direction
		c.relay.mu.Lock()
		reg := c.relay.services[hosted]
		c.relay.mu.Unlock()
		if reg == nil {
			return
		}
		reg.mu.Lock()
		cliCirc := reg.streams[streamID]
		reg.mu.Unlock()
		if cliCirc != nil {
			_ = cliCirc.sendBackward(RelayStreamData, streamID, payload)
		}
	}
}

func (c *relayCircuit) handleSplicedStreamClose(streamID uint16) {
	c.mu.Lock()
	joinedSvc := c.joinedSvc
	hosted := c.hostedAddr
	c.mu.Unlock()

	if joinedSvc != nil {
		joinedSvc.mu.Lock()
		delete(joinedSvc.streams, streamID)
		joinedSvc.mu.Unlock()
		_ = joinedSvc.circuit.sendBackward(RelayStreamClose, streamID, nil)
		return
	}
	if hosted != "" {
		c.relay.mu.Lock()
		reg := c.relay.services[hosted]
		c.relay.mu.Unlock()
		if reg != nil {
			reg.mu.Lock()
			cliCirc := reg.streams[streamID]
			delete(reg.streams, streamID)
			reg.mu.Unlock()
			if cliCirc != nil {
				_ = cliCirc.sendBackward(RelayStreamClose, streamID, nil)
			}
		}
	}
}
