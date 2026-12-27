package swarm

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/augmentation-ai/augnet/addr"
	"github.com/augmentation-ai/augnet/pq"
	"github.com/augmentation-ai/augnet/safety"
)

const (
	maxSwarmFrameBytes = 16 << 20 // 16 MiB per RPC frame for high-throughput lawful chunks
	defaultFetchWorker = 4
)

// PeerRecord is a cryptographically signed swarm peer advertisement binding a peer's
// self-certifying *.vpqn address, PQ TLS certificate fingerprint, endpoint, and hosted assets.
type PeerRecord struct {
	PeerAddr        string            `json:"peer_addr"`
	SignPub         ed25519.PublicKey `json:"sign_pub"`
	KEMPub          []byte            `json:"kem_pub"`
	Endpoint        string            `json:"endpoint"`
	CertFingerprint string            `json:"cert_fingerprint"`
	Assets          []string          `json:"assets"`
	IssuedAt        int64             `json:"issued_at"`
	Signature       []byte            `json:"signature"`
}

func writeLenBytes(b *bytes.Buffer, data []byte) {
	var ln [4]byte
	binary.BigEndian.PutUint32(ln[:], uint32(len(data)))
	b.Write(ln[:])
	b.Write(data)
}

func writeLenStr(b *bytes.Buffer, s string) {
	writeLenBytes(b, []byte(s))
}

func isValidSHA256Fingerprint(fp string) bool {
	if len(fp) != 64 {
		return false
	}
	_, err := hex.DecodeString(fp)
	return err == nil
}

func validateEndpointHostPort(ep string) error {
	host, port, err := net.SplitHostPort(strings.TrimSpace(ep))
	if err != nil || host == "" || port == "" {
		return errors.New("swarm: peer endpoint must be valid host:port")
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsUnspecified() {
		return errors.New("swarm: unspecified endpoint IP (0.0.0.0/::) refused")
	}
	return nil
}

func (r *PeerRecord) canonicalPayload() []byte {
	var b bytes.Buffer
	b.WriteString("vpqn-swarm-peer-record-v2\x00")
	writeLenStr(&b, r.PeerAddr)
	writeLenBytes(&b, r.SignPub)
	writeLenBytes(&b, r.KEMPub)
	writeLenStr(&b, r.Endpoint)
	writeLenStr(&b, r.CertFingerprint)
	var cnt [4]byte
	binary.BigEndian.PutUint32(cnt[:], uint32(len(r.Assets)))
	b.Write(cnt[:])
	for _, a := range r.Assets {
		writeLenStr(&b, a)
	}
	var ts [8]byte
	binary.BigEndian.PutUint64(ts[:], uint64(r.IssuedAt))
	b.Write(ts[:])
	return b.Bytes()
}

// Verify checks self-certifying *.vpqn binding, 64-hex SHA-256 cert fingerprint,
// non-unspecified endpoint, Ed25519 signature, and CRL revocation.
func (r *PeerRecord) Verify(crl *safety.RevocationList) error {
	if r == nil {
		return errors.New("swarm: nil peer record")
	}
	if crl != nil && crl.IsRevoked(r.PeerAddr, r.SignPub) {
		return fmt.Errorf("swarm: peer %s is revoked in CRL", r.PeerAddr)
	}
	if err := addr.VerifyBinding(r.PeerAddr, r.SignPub, r.KEMPub); err != nil {
		return fmt.Errorf("swarm: peer self-certifying binding invalid: %w", err)
	}
	if err := validateEndpointHostPort(r.Endpoint); err != nil {
		return err
	}
	if !isValidSHA256Fingerprint(r.CertFingerprint) {
		return errors.New("swarm: peer record cert_fingerprint must be a 64-hex SHA-256 digest")
	}
	if len(r.Signature) != ed25519.SignatureSize {
		return errors.New("swarm: invalid peer record signature length")
	}
	if !ed25519.Verify(r.SignPub, r.canonicalPayload(), r.Signature) {
		return errors.New("swarm: peer record signature invalid")
	}
	return nil
}

// SwarmResolver is a thread-safe peer resolver for content-addressed swarm assets
// with live fail-closed CRL enforcement.
type SwarmResolver struct {
	mu    sync.RWMutex
	crl   *safety.RevocationList
	peers map[string]*PeerRecord // peerAddr -> verified PeerRecord
}

// NewSwarmResolver creates a new swarm peer resolver bound to an optional CRL.
func NewSwarmResolver(crl *safety.RevocationList) *SwarmResolver {
	r := &SwarmResolver{
		crl:   crl,
		peers: make(map[string]*PeerRecord),
	}
	if crl != nil {
		crl.OnRevoke(func(cert *safety.AbuseRevocationCert) {
			r.mu.Lock()
			delete(r.peers, strings.ToLower(strings.TrimSpace(cert.TargetAddr)))
			r.mu.Unlock()
		})
	}
	return r
}

// RegisterPeer verifies and stores a signed PeerRecord. Revoked peers fail closed.
func (r *SwarmResolver) RegisterPeer(rec *PeerRecord) error {
	if err := rec.Verify(r.crl); err != nil {
		return err
	}
	cp := *rec
	cp.Assets = append([]string(nil), rec.Assets...)
	r.mu.Lock()
	r.peers[strings.ToLower(rec.PeerAddr)] = &cp
	r.mu.Unlock()
	return nil
}

// ResolveAsset returns all non-revoked, verified peers currently advertising assetID.
func (r *SwarmResolver) ResolveAsset(assetID string) []*PeerRecord {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var out []*PeerRecord
	for _, p := range r.peers {
		if r.crl != nil && r.crl.IsRevoked(p.PeerAddr, p.SignPub) {
			continue
		}
		for _, a := range p.Assets {
			if a == assetID {
				cp := *p
				cp.Assets = append([]string(nil), p.Assets...)
				out = append(out, &cp)
				break
			}
		}
	}
	return out
}

type swarmRPCReq struct {
	Op         string            `json:"op"` // "get_manifest", "get_chunk", "pouw_challenge"
	AssetID    string            `json:"asset_id"`
	ChunkIndex int               `json:"chunk_index,omitempty"`
	Challenge  *StorageChallenge `json:"challenge,omitempty"`
}

type swarmRPCResp struct {
	OK       bool           `json:"ok"`
	Error    string         `json:"error,omitempty"`
	Manifest *AssetManifest `json:"manifest,omitempty"`
	Chunk    []byte         `json:"chunk,omitempty"`
	Proof    *MerkleProof   `json:"proof,omitempty"`
	PoUW     *StorageProof  `json:"pouw,omitempty"`
}

// PeerConfig configures a VPQN PQ-TLS SwarmPeer.
type PeerConfig struct {
	Identity      *addr.Identity
	ListenAddr    string // defaults to "127.0.0.1:0"
	Revocations   *safety.RevocationList
	SafetyChecker safety.MediaSafetyChecker // optional; enforced on hosted public storage boundaries
	Resolver      *SwarmResolver            // optional; automatically updated on PublishAsset
}

// SwarmPeer serves verified content-addressed chunks and answers PoUW storage challenges
// over post-quantum TLS 1.3 (X25519MLKEM768, PQRequire).
type SwarmPeer struct {
	id            *addr.Identity
	crl           *safety.RevocationList
	safetyChecker safety.MediaSafetyChecker
	resolver      *SwarmResolver
	certFP        string
	ln            net.Listener

	mu          sync.RWMutex
	manifests   map[string]*AssetManifest
	chunks      map[string]map[int][]byte
	activeConns map[net.Conn]struct{}
	closed      bool

	chunksServed atomic.Uint64
	pouwServed   atomic.Uint64
	allLinksPQ   atomic.Bool
}

// StartSwarmPeer starts a PQ-TLS 1.3 (X25519MLKEM768) swarm peer node.
func StartSwarmPeer(cfg PeerConfig) (*SwarmPeer, error) {
	if cfg.Identity == nil {
		var err error
		cfg.Identity, err = addr.GenerateIdentity()
		if err != nil {
			return nil, err
		}
	}
	if cfg.Revocations != nil && cfg.Revocations.IsRevoked(cfg.Identity.Address(), cfg.Identity.SignPub) {
		return nil, errors.New("swarm: cannot start peer with revoked identity")
	}
	cert, err := pq.NewNodeCertFromKey(cfg.Identity.Address(), cfg.Identity.SignPriv)
	if err != nil {
		return nil, err
	}
	listenAddr := cfg.ListenAddr
	if listenAddr == "" {
		listenAddr = "127.0.0.1:0"
	}
	ln, err := tls.Listen("tcp", listenAddr, pq.ServerConfig(cert, pq.PQRequire))
	if err != nil {
		return nil, fmt.Errorf("swarm: pq-tls listen: %w", err)
	}
	p := &SwarmPeer{
		id:            cfg.Identity,
		crl:           cfg.Revocations,
		safetyChecker: cfg.SafetyChecker,
		resolver:      cfg.Resolver,
		certFP:        pq.Fingerprint(cert.Certificate[0]),
		ln:            ln,
		manifests:     make(map[string]*AssetManifest),
		chunks:        make(map[string]map[int][]byte),
		activeConns:   make(map[net.Conn]struct{}),
	}
	p.allLinksPQ.Store(true)

	if cfg.Revocations != nil {
		cfg.Revocations.OnRevoke(func(rev *safety.AbuseRevocationCert) {
			if strings.EqualFold(rev.TargetAddr, p.id.Address()) {
				_ = p.Close()
			}
		})
	}

	go p.acceptLoop()
	return p, nil
}

// Identity returns the peer's self-certifying QuantNet identity.
func (p *SwarmPeer) Identity() *addr.Identity { return p.id }

// Endpoint returns the bound TCP address of the PQ-TLS listener.
func (p *SwarmPeer) Endpoint() string { return p.ln.Addr().String() }

// CertFingerprint returns the SHA-256 hex fingerprint of the peer's TLS certificate.
func (p *SwarmPeer) CertFingerprint() string { return p.certFP }

// ChunksServed returns the count of chunks served by this peer.
func (p *SwarmPeer) ChunksServed() uint64 { return p.chunksServed.Load() }

// PoUWServed returns the count of PoUW storage challenges answered by this peer.
func (p *SwarmPeer) PoUWServed() uint64 { return p.pouwServed.Load() }

// AllLinksPQ reports whether every accepted TLS connection negotiated X25519MLKEM768.
func (p *SwarmPeer) AllLinksPQ() bool { return p.allLinksPQ.Load() }

// Record produces a freshly signed PeerRecord advertising all assets hosted by this peer.
func (p *SwarmPeer) Record() *PeerRecord {
	p.mu.RLock()
	assets := make([]string, 0, len(p.manifests))
	for id := range p.manifests {
		assets = append(assets, id)
	}
	p.mu.RUnlock()

	rec := &PeerRecord{
		PeerAddr:        p.id.Address(),
		SignPub:         append([]byte(nil), p.id.SignPub...),
		KEMPub:          append([]byte(nil), p.id.KEMPubBytes()...),
		Endpoint:        p.Endpoint(),
		CertFingerprint: p.certFP,
		Assets:          assets,
		IssuedAt:        time.Now().UTC().Unix(),
	}
	rec.Signature = p.id.Sign(rec.canonicalPayload())
	return rec
}

// PublishAsset verifies a signed manifest and its chunks, runs the safety-hash hook if
// configured, stores the chunks locally, and registers this peer with its resolver.
func (p *SwarmPeer) PublishAsset(ctx context.Context, manifest *AssetManifest, chunks [][]byte) error {
	if err := manifest.Verify(p.crl); err != nil {
		return err
	}
	if p.crl != nil && p.crl.IsRevoked(p.id.Address(), p.id.SignPub) {
		return errors.New("swarm: local peer is revoked in CRL")
	}
	if len(chunks) != len(manifest.Chunks) {
		return fmt.Errorf("swarm: chunk slice count %d != manifest count %d", len(chunks), len(manifest.Chunks))
	}
	leaves := manifest.ChunkLeaves()
	var fullBuf bytes.Buffer
	storeMap := make(map[int][]byte, len(chunks))
	for i, ch := range chunks {
		proof, err := BuildMerkleProof(manifest.HashAlg, leaves, i)
		if err != nil {
			return err
		}
		if err := manifest.VerifyChunk(i, ch, proof); err != nil {
			return err
		}
		cp := make([]byte, len(ch))
		copy(cp, ch)
		storeMap[i] = cp
		if p.safetyChecker != nil {
			fullBuf.Write(cp)
		}
	}
	if p.safetyChecker != nil {
		raw := fullBuf.Bytes()
		sum := sha256.Sum256(raw)
		verdict, err := p.safetyChecker.CheckMediaHash(ctx, safety.MediaBoundaryMeta{
			Boundary:    "swarm_peer_storage:" + manifest.AccessMode,
			ServiceAddr: p.id.Address(),
			ContentType: string(manifest.Category),
			ByteLength:  len(raw),
		}, sum[:], raw)
		if err != nil {
			return fmt.Errorf("swarm: storage safety hash error (fail-closed): %w", err)
		}
		if verdict.Blocked {
			return fmt.Errorf("swarm: peer storage blocked by %s (%s, report=%s)", verdict.Provider, verdict.Reason, verdict.ReportRef)
		}
	}

	p.mu.Lock()
	p.manifests[manifest.AssetID] = manifest
	p.chunks[manifest.AssetID] = storeMap
	p.mu.Unlock()

	if p.resolver != nil {
		return p.resolver.RegisterPeer(p.Record())
	}
	return nil
}

// PublishPartialAsset stores a subset of verified chunks (by chunk index) so multi-peer
// swarm tests can prove parallel assembly across peers holding complementary chunks.
func (p *SwarmPeer) PublishPartialAsset(manifest *AssetManifest, subset map[int][]byte) error {
	if err := manifest.Verify(p.crl); err != nil {
		return err
	}
	if p.crl != nil && p.crl.IsRevoked(p.id.Address(), p.id.SignPub) {
		return errors.New("swarm: local peer is revoked in CRL")
	}
	leaves := manifest.ChunkLeaves()
	storeMap := make(map[int][]byte, len(subset))
	for idx, ch := range subset {
		proof, err := BuildMerkleProof(manifest.HashAlg, leaves, idx)
		if err != nil {
			return err
		}
		if err := manifest.VerifyChunk(idx, ch, proof); err != nil {
			return err
		}
		cp := make([]byte, len(ch))
		copy(cp, ch)
		storeMap[idx] = cp
	}
	p.mu.Lock()
	p.manifests[manifest.AssetID] = manifest
	p.chunks[manifest.AssetID] = storeMap
	p.mu.Unlock()

	if p.resolver != nil {
		return p.resolver.RegisterPeer(p.Record())
	}
	return nil
}

// InjectCorruptedChunkForTest intentionally overwrites one stored chunk's bytes to simulate
// a Byzantine or bit-rotted peer during tamper-rejection tests.
func (p *SwarmPeer) InjectCorruptedChunkForTest(assetID string, chunkIndex int, badBytes []byte) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if m, ok := p.chunks[assetID]; ok {
		cp := make([]byte, len(badBytes))
		copy(cp, badBytes)
		m[chunkIndex] = cp
	}
}

// Close shuts down the peer listener and terminates active connections.
func (p *SwarmPeer) Close() error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = true
	for c := range p.activeConns {
		_ = c.Close()
	}
	p.mu.Unlock()
	return p.ln.Close()
}

func (p *SwarmPeer) acceptLoop() {
	for {
		conn, err := p.ln.Accept()
		if err != nil {
			return
		}
		go p.handleConn(conn)
	}
}

func (p *SwarmPeer) handleConn(conn net.Conn) {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		_ = conn.Close()
		return
	}
	p.activeConns[conn] = struct{}{}
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		delete(p.activeConns, conn)
		p.mu.Unlock()
		_ = conn.Close()
	}()

	tc, ok := conn.(*tls.Conn)
	if !ok {
		p.allLinksPQ.Store(false)
		return
	}
	// Bounded server-side deadline across TLS handshake, request read, and response write (anti-slowloris).
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	if err := tc.Handshake(); err != nil {
		return
	}
	if !pq.IsPQ(tc.ConnectionState()) {
		p.allLinksPQ.Store(false)
		return
	}
	if p.crl != nil && p.crl.IsRevoked(p.id.Address(), p.id.SignPub) {
		return
	}

	reqBytes, err := readSwarmFrame(tc)
	if err != nil {
		return
	}
	var req swarmRPCReq
	if err := json.Unmarshal(reqBytes, &req); err != nil {
		_ = writeSwarmJSON(tc, swarmRPCResp{OK: false, Error: "invalid request json"})
		return
	}

	resp := p.dispatchRPC(req)
	_ = writeSwarmJSON(tc, resp)
}

func (p *SwarmPeer) dispatchRPC(req swarmRPCReq) swarmRPCResp {
	if p.crl != nil && p.crl.IsRevoked(p.id.Address(), p.id.SignPub) {
		return swarmRPCResp{OK: false, Error: "peer revoked in CRL"}
	}
	p.mu.RLock()
	manifest, ok := p.manifests[req.AssetID]
	chunkMap := p.chunks[req.AssetID]
	var chunkBytes []byte
	if ok && chunkMap != nil {
		if raw, exists := chunkMap[req.ChunkIndex]; exists {
			chunkBytes = append([]byte(nil), raw...)
		}
	}
	p.mu.RUnlock()

	if !ok {
		return swarmRPCResp{OK: false, Error: "asset not found on peer"}
	}
	if err := manifest.Verify(p.crl); err != nil {
		return swarmRPCResp{OK: false, Error: "manifest revoked or invalid: " + err.Error()}
	}

	switch req.Op {
	case "get_manifest":
		return swarmRPCResp{OK: true, Manifest: manifest}

	case "get_chunk":
		if chunkBytes == nil {
			return swarmRPCResp{OK: false, Error: fmt.Sprintf("chunk %d not held by peer", req.ChunkIndex)}
		}
		proof, err := BuildMerkleProof(manifest.HashAlg, manifest.ChunkLeaves(), req.ChunkIndex)
		if err != nil {
			return swarmRPCResp{OK: false, Error: err.Error()}
		}
		p.chunksServed.Add(1)
		return swarmRPCResp{OK: true, Chunk: chunkBytes, Proof: proof}

	case "pouw_challenge":
		if req.Challenge == nil {
			return swarmRPCResp{OK: false, Error: "missing challenge"}
		}
		p.mu.RLock()
		chData := append([]byte(nil), chunkMap[req.Challenge.ChunkIndex]...)
		p.mu.RUnlock()
		if len(chData) == 0 {
			return swarmRPCResp{OK: false, Error: "challenged chunk not held by peer"}
		}
		proof, err := AnswerStorageChallenge(p.id, manifest, chData, req.Challenge, time.Now())
		if err != nil {
			return swarmRPCResp{OK: false, Error: err.Error()}
		}
		p.pouwServed.Add(1)
		return swarmRPCResp{OK: true, PoUW: proof}

	default:
		return swarmRPCResp{OK: false, Error: "unknown swarm rpc op: " + req.Op}
	}
}

const defaultPeerRPCTimeout = 5 * time.Second

func dialPeerRPC(ctx context.Context, rec *PeerRecord, crl *safety.RevocationList, req swarmRPCReq) (swarmRPCResp, error) {
	if err := rec.Verify(crl); err != nil {
		return swarmRPCResp{}, err
	}
	rpcCtx := ctx
	var cancel context.CancelFunc
	if _, hasDL := ctx.Deadline(); !hasDL {
		rpcCtx, cancel = context.WithTimeout(ctx, defaultPeerRPCTimeout)
		defer cancel()
	}
	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: defaultPeerRPCTimeout},
		Config:    pq.ClientConfig(pq.PQRequire, rec.CertFingerprint),
	}
	conn, err := dialer.DialContext(rpcCtx, "tcp", rec.Endpoint)
	if err != nil {
		return swarmRPCResp{}, fmt.Errorf("swarm: pq-tls dial %s: %w", rec.PeerAddr, err)
	}
	defer conn.Close()

	if dl, ok := rpcCtx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(defaultPeerRPCTimeout))
	}
	tc, ok := conn.(*tls.Conn)
	if !ok || !pq.IsPQ(tc.ConnectionState()) {
		return swarmRPCResp{}, errors.New("swarm: peer connection did not negotiate PQ X25519MLKEM768")
	}
	if err := writeSwarmJSON(conn, req); err != nil {
		return swarmRPCResp{}, err
	}
	raw, err := readSwarmFrame(conn)
	if err != nil {
		return swarmRPCResp{}, err
	}
	var resp swarmRPCResp
	if err := json.Unmarshal(raw, &resp); err != nil {
		return swarmRPCResp{}, fmt.Errorf("swarm: invalid rpc response: %w", err)
	}
	return resp, nil
}

// RequestPoUWChallenge sends a live PoUW storage challenge over VPQN PQ-TLS to peerRec
// and verifies the returned StorageProof fail-closed against manifest and crl.
func RequestPoUWChallenge(
	ctx context.Context,
	manifest *AssetManifest,
	peerRec *PeerRecord,
	ch *StorageChallenge,
	crl *safety.RevocationList,
) (*StorageProof, error) {
	if ch == nil || manifest == nil || peerRec == nil {
		return nil, errors.New("swarm: nil challenge, manifest, or peer")
	}
	resp, err := dialPeerRPC(ctx, peerRec, crl, swarmRPCReq{
		Op:        "pouw_challenge",
		AssetID:   manifest.AssetID,
		Challenge: ch,
	})
	if err != nil {
		return nil, err
	}
	if !resp.OK || resp.PoUW == nil {
		return nil, fmt.Errorf("swarm: peer %s failed pouw challenge: %s", peerRec.PeerAddr, resp.Error)
	}
	if !strings.EqualFold(resp.PoUW.SeederAddr, peerRec.PeerAddr) {
		return nil, errors.New("swarm: pouw proof seeder_addr does not match challenged peer")
	}
	if err := VerifyStorageProof(manifest, ch, resp.PoUW, crl, time.Now()); err != nil {
		return nil, err
	}
	return resp.PoUW, nil
}

// FetchOptions configures parallel Merkle-verified swarm chunk fetching.
type FetchOptions struct {
	Resolver      *SwarmResolver
	Peers         []*PeerRecord // optional explicit peer list (combined with Resolver)
	Revocations   *safety.RevocationList
	SafetyChecker safety.MediaSafetyChecker // optional ingress safety-hash gate
	Concurrency   int
}

// FetchResult summarizes a completed, Merkle-verified multi-peer swarm download.
type FetchResult struct {
	AssetID          string         `json:"asset_id"`
	Data             []byte         `json:"data"`
	Verified         bool           `json:"verified"`
	PQVerified       bool           `json:"pq_verified"`
	ChunksByPeer     map[string]int `json:"chunks_by_peer"`
	TamperRejections int            `json:"tamper_rejections"`
	QuarantinedPeers []string       `json:"quarantined_peers"`
}

// FetchAsset downloads all chunks of manifest in parallel across swarm peers over VPQN PQ-TLS,
// enforces strict per-chunk Merkle proof verification + CRL revocation + tamper quarantine &
// automatic failover to honest peers, and verifies the final assembled asset Merkle root.
func FetchAsset(ctx context.Context, manifest *AssetManifest, opts FetchOptions) (*FetchResult, error) {
	if err := manifest.Verify(opts.Revocations); err != nil {
		return nil, err
	}

	// Collect unique verified non-revoked peers.
	peerMap := make(map[string]*PeerRecord)
	if opts.Resolver != nil {
		for _, p := range opts.Resolver.ResolveAsset(manifest.AssetID) {
			peerMap[strings.ToLower(p.PeerAddr)] = p
		}
	}
	for _, p := range opts.Peers {
		if p != nil && p.Verify(opts.Revocations) == nil {
			peerMap[strings.ToLower(p.PeerAddr)] = p
		}
	}
	peers := make([]*PeerRecord, 0, len(peerMap))
	for _, p := range peerMap {
		peers = append(peers, p)
	}
	if len(peers) == 0 {
		return nil, fmt.Errorf("swarm: no verified non-revoked peers available for asset %s", manifest.AssetID)
	}

	workers := opts.Concurrency
	if workers <= 0 {
		workers = defaultFetchWorker
	}
	if workers > len(manifest.Chunks) {
		workers = len(manifest.Chunks)
	}

	var (
		mu              sync.Mutex
		quarantined     = make(map[string]bool)
		chunksByPeer    = make(map[string]int)
		tamperRejects   int
		assembledChunks = make([][]byte, len(manifest.Chunks))
		firstErr        error
	)

	jobCh := make(chan int, len(manifest.Chunks))
	for i := range manifest.Chunks {
		jobCh <- i
	}
	close(jobCh)

	ctxFetch, cancel := context.WithCancel(ctx)
	defer cancel()

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			for idx := range jobCh {
				if ctxFetch.Err() != nil {
					return
				}
				fetched := false
				var lastErr error
				// Rotate starting peer by chunk index so load spreads across all healthy peers.
				for attempt := 0; attempt < len(peers); attempt++ {
					peer := peers[(idx+attempt)%len(peers)]
					mu.Lock()
					isBad := quarantined[peer.PeerAddr]
					mu.Unlock()
					if isBad {
						continue
					}
					if opts.Revocations != nil && opts.Revocations.IsRevoked(peer.PeerAddr, peer.SignPub) {
						mu.Lock()
						quarantined[peer.PeerAddr] = true
						mu.Unlock()
						lastErr = fmt.Errorf("peer %s revoked in CRL", peer.PeerAddr)
						continue
					}
					resp, err := dialPeerRPC(ctxFetch, peer, opts.Revocations, swarmRPCReq{
						Op:         "get_chunk",
						AssetID:    manifest.AssetID,
						ChunkIndex: idx,
					})
					if err != nil {
						lastErr = err
						continue
					}
					if !resp.OK {
						lastErr = errors.New(resp.Error)
						continue
					}
					if err := manifest.VerifyChunk(idx, resp.Chunk, resp.Proof); err != nil {
						// Fail-closed: tampered chunk detected! Quarantine this peer immediately and failover.
						mu.Lock()
						tamperRejects++
						quarantined[peer.PeerAddr] = true
						mu.Unlock()
						lastErr = fmt.Errorf("tampered chunk[%d] from %s rejected: %w", idx, peer.PeerAddr, err)
						continue
					}

					mu.Lock()
					assembledChunks[idx] = resp.Chunk
					chunksByPeer[peer.PeerAddr]++
					mu.Unlock()
					fetched = true
					break
				}
				if !fetched {
					mu.Lock()
					if firstErr == nil {
						firstErr = fmt.Errorf("swarm: failed to fetch verified chunk[%d]: %v", idx, lastErr)
					}
					mu.Unlock()
					cancel()
					return
				}
			}
		}(w)
	}
	wg.Wait()

	if firstErr != nil {
		return nil, firstErr
	}

	// Reassemble complete asset and double-check top-level Merkle root.
	data := make([]byte, 0, manifest.TotalSize)
	leaves := make([][32]byte, len(assembledChunks))
	for i, ch := range assembledChunks {
		if ch == nil {
			return nil, fmt.Errorf("swarm: missing chunk[%d] after parallel fetch", i)
		}
		leaves[i] = HashLeaf(manifest.HashAlg, ch)
		data = append(data, ch...)
	}
	if ComputeMerkleRoot(manifest.HashAlg, leaves) != manifest.MerkleRoot {
		return nil, errors.New("swarm: assembled asset merkle root mismatch")
	}

	// Optional hosted ingress safety-hash check.
	if opts.SafetyChecker != nil {
		sum := sha256.Sum256(data)
		verdict, err := opts.SafetyChecker.CheckMediaHash(ctx, safety.MediaBoundaryMeta{
			Boundary:    "swarm_fetch_ingress:" + manifest.AccessMode,
			ServiceAddr: manifest.PublisherAddr,
			ContentType: string(manifest.Category),
			ByteLength:  len(data),
		}, sum[:], data)
		if err != nil {
			return nil, fmt.Errorf("swarm: ingress safety check error (fail-closed): %w", err)
		}
		if verdict.Blocked {
			return nil, fmt.Errorf("swarm: fetched asset blocked by %s (%s, report=%s)", verdict.Provider, verdict.Reason, verdict.ReportRef)
		}
	}

	qList := make([]string, 0, len(quarantined))
	for addrStr := range quarantined {
		qList = append(qList, addrStr)
	}
	return &FetchResult{
		AssetID:          manifest.AssetID,
		Data:             data,
		Verified:         true,
		PQVerified:       true,
		ChunksByPeer:     chunksByPeer,
		TamperRejections: tamperRejects,
		QuarantinedPeers: qList,
	}, nil
}

func writeSwarmJSON(w io.Writer, v any) error {
	payload, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(payload) > maxSwarmFrameBytes {
		return errors.New("swarm: rpc frame exceeds limit")
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(payload)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err = w.Write(payload)
	return err
}

func readSwarmFrame(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 || n > maxSwarmFrameBytes {
		return nil, fmt.Errorf("swarm: invalid rpc frame size %d", n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}
