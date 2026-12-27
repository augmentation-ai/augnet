package world

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/augmentation-ai/augnet/addr"
	"github.com/augmentation-ai/augnet/safety"
)

// ShardConfig configures a federated <planet>.vpqn multiplayer WorldShard.
type ShardConfig struct {
	Identity       *addr.Identity
	WorldAlias     string // e.g. "tatooine.vpqn"
	GameID         string
	RulesetVersion string
	AccessMode     string // "private", "allowlist", "public"
	OwnerPub       ed25519.PublicKey
	Allowlist      []ed25519.PublicKey
	Mods           []ModAssetEntry
	RoyaltySplits  []RoyaltySplit
	Attestation    *safety.PublisherAttestation
	Aliases        *addr.AliasBook
	Broker         *UDPBroker
	Ledger         PortalLockLedger
	Revocations    *safety.RevocationList
	PortalFeeMicro uint64
}

type worldWireReq struct {
	Op          string          `json:"op"` // "get_manifest", "move", "portal_export", "portal_admit"
	CharacterID string          `json:"character_id,omitempty"`
	PosX        float64         `json:"pos_x,omitempty"`
	PosY        float64         `json:"pos_y,omitempty"`
	PosZ        float64         `json:"pos_z,omitempty"`
	DestAlias   string          `json:"dest_alias,omitempty"`
	DestAddr    string          `json:"dest_addr,omitempty"`
	Bundle      *PortalBundle   `json:"bundle,omitempty"`
	// PlayerAuthSig allows a player to co-sign a portal export request.
	PortalToken *PortalHandoffToken `json:"portal_token,omitempty"`
}

type worldWireResp struct {
	OK             bool                     `json:"ok"`
	Error          string                   `json:"error,omitempty"`
	Manifest       *WorldProvenanceManifest `json:"manifest,omitempty"`
	Character      *CharacterState          `json:"character,omitempty"`
	Bundle         *PortalBundle            `json:"bundle,omitempty"`
	ImportReceipt  *ImportReceipt           `json:"import_receipt,omitempty"`
	RoyaltyReceipt *WorldRoyaltyReceipt     `json:"royalty_receipt,omitempty"`
	ServerTickUnix int64                    `json:"server_tick_unix,omitempty"`
}

// WorldShard is a federated multiplayer game world shard reachable at <planet>.vpqn over
// direct low-latency PQ-authenticated UDP (zero port-forwarding) with atomic cross-shard
// portal handoffs and provenance royalty splits.
type WorldShard struct {
	id             *addr.Identity
	manifest       *WorldProvenanceManifest
	aliasRec       *addr.SignedAliasRecord
	udp            *PQUDPServer
	aliases        *addr.AliasBook
	broker         *UDPBroker
	ledger         PortalLockLedger
	crl            *safety.RevocationList
	portalFeeMicro uint64

	mu             sync.Mutex
	players        map[string]CharacterState // active characters currently in-world on this shard
	lockEpoch      uint64
	consumedLocal  map[[32]byte]struct{}
	royaltyHistory []*WorldRoyaltyReceipt
}

// StartWorldShard starts a federated <planet>.vpqn game world shard over direct PQ UDP.
func StartWorldShard(cfg ShardConfig) (*WorldShard, error) {
	if cfg.Identity == nil {
		var err error
		cfg.Identity, err = addr.GenerateIdentity()
		if err != nil {
			return nil, err
		}
	}
	if cfg.Revocations != nil && cfg.Revocations.IsRevoked(cfg.Identity.Address(), cfg.Identity.SignPub) {
		return nil, errors.New("world: cannot start shard with revoked identity")
	}
	manifest, err := SignWorldManifest(cfg.Identity, ManifestConfig{
		WorldAlias:     cfg.WorldAlias,
		GameID:         cfg.GameID,
		RulesetVersion: cfg.RulesetVersion,
		AccessMode:     cfg.AccessMode,
		Mods:           cfg.Mods,
		RoyaltySplits:  cfg.RoyaltySplits,
		Attestation:    cfg.Attestation,
		Now:            time.Now(),
	})
	if err != nil {
		return nil, err
	}
	aliasRec, err := cfg.Identity.SignAlias(manifest.WorldAlias, 1, time.Now(), 24*time.Hour)
	if err != nil {
		return nil, err
	}
	if cfg.Aliases != nil {
		if err := cfg.Aliases.Register(aliasRec, time.Now()); err != nil {
			return nil, err
		}
	}

	ws := &WorldShard{
		id:             cfg.Identity,
		manifest:       manifest,
		aliasRec:       aliasRec,
		aliases:        cfg.Aliases,
		broker:         cfg.Broker,
		ledger:         cfg.Ledger,
		crl:            cfg.Revocations,
		portalFeeMicro: cfg.PortalFeeMicro,
		players:        make(map[string]CharacterState),
		consumedLocal:  make(map[[32]byte]struct{}),
	}

	udpSrv, err := StartPQUDPServer(PQUDPServerConfig{
		Identity:    cfg.Identity,
		WorldAlias:  manifest.WorldAlias,
		AccessMode:  manifest.AccessMode,
		OwnerPub:    cfg.OwnerPub,
		Allowlist:   cfg.Allowlist,
		Revocations: cfg.Revocations,
		Broker:      cfg.Broker,
		Handler:     ws.handleUDPPacket,
	})
	if err != nil {
		return nil, err
	}
	ws.udp = udpSrv
	return ws, nil
}

// Identity returns the shard's self-certifying QuantNet identity.
func (w *WorldShard) Identity() *addr.Identity { return w.id }

// Alias returns the shard's human-readable <planet>.vpqn alias.
func (w *WorldShard) Alias() string { return w.manifest.WorldAlias }

// Manifest returns the shard's signed WorldProvenanceManifest.
func (w *WorldShard) Manifest() *WorldProvenanceManifest { return w.manifest }

// UDP returns the underlying PQUDPServer.
func (w *WorldShard) UDP() *PQUDPServer { return w.udp }

// Close shuts down the shard's PQ UDP transport.
func (w *WorldShard) Close() error { return w.udp.Close() }

// SpawnPlayer places a character directly into this shard's active world state.
func (w *WorldShard) SpawnPlayer(ch CharacterState) error {
	if strings.TrimSpace(ch.CharacterID) == "" || len(ch.PlayerPub) != ed25519.PublicKeySize {
		return errors.New("world: invalid character state for spawn")
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if _, exists := w.players[ch.CharacterID]; exists {
		return fmt.Errorf("world: character %q already active on shard %s", ch.CharacterID, w.Alias())
	}
	w.players[ch.CharacterID] = ch.Clone()
	return nil
}

// GetPlayer returns a snapshot of a character if currently active on this shard.
func (w *WorldShard) GetPlayer(characterID string) (CharacterState, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	ch, ok := w.players[characterID]
	if !ok {
		return CharacterState{}, false
	}
	return ch.Clone(), true
}

// RoyaltyHistory returns all provenance royalty receipts generated by this shard.
func (w *WorldShard) RoyaltyHistory() []*WorldRoyaltyReceipt {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := make([]*WorldRoyaltyReceipt, len(w.royaltyHistory))
	copy(out, w.royaltyHistory)
	return out
}

// ExportCharacterForPortal freezes and removes characterID from this shard's active world state,
// dual-signs a PortalHandoffToken (with playerID's authorization), and atomically registers the
// anti-duplication lock on the PortalLockLedger.
func (w *WorldShard) ExportCharacterForPortal(
	characterID string,
	playerID *addr.Identity,
	destAlias string,
	destShardAddr string,
	ttl time.Duration,
) (*PortalBundle, error) {
	if w.ledger == nil {
		return nil, errors.New("world: shard has no PortalLockLedger configured")
	}
	if w.crl != nil {
		if w.crl.IsRevoked(w.id.Address(), w.id.SignPub) || w.crl.IsRevoked(destShardAddr, nil) || w.crl.IsRevoked("", playerID.SignPub) {
			return nil, errors.New("world: portal export blocked by CRL revocation")
		}
	}

	w.mu.Lock()
	ch, ok := w.players[characterID]
	if !ok {
		w.mu.Unlock()
		return nil, fmt.Errorf("world: character %q not active on shard %s", characterID, w.Alias())
	}
	if !bytes.Equal(ch.PlayerPub, playerID.SignPub) {
		w.mu.Unlock()
		return nil, errors.New("world: unauthorized portal export (player key mismatch)")
	}
	w.lockEpoch++
	epoch := w.lockEpoch
	// Atomically remove/freeze character from Shard A BEFORE issuing token (prevents duping!).
	delete(w.players, characterID)
	w.mu.Unlock()

	tok, err := SignPortalHandoffToken(
		w.id, w.Alias(),
		destShardAddr, destAlias,
		playerID, ch,
		epoch, w.portalFeeMicro,
		time.Now(), ttl,
	)
	if err != nil {
		// Restore character on local construction error.
		w.mu.Lock()
		w.players[characterID] = ch
		w.mu.Unlock()
		return nil, err
	}

	lockProof, err := w.ledger.LockExport(tok, time.Now())
	if err != nil {
		// Restore character if ledger refused lock.
		w.mu.Lock()
		w.players[characterID] = ch
		w.mu.Unlock()
		return nil, err
	}
	return &PortalBundle{Token: tok, LockProof: lockProof}, nil
}

// AdmitCharacterFromPortal verifies a PortalBundle fail-closed, atomically claims the
// anti-duplication lock on the PortalLockLedger, admits the exact Character/Inventory/Reputation
// into this shard's active world state, and records a vpqn-ledger royalty receipt if a fee applies.
func (w *WorldShard) AdmitCharacterFromPortal(
	bundle *PortalBundle,
	callerPub ed25519.PublicKey,
) (*ImportReceipt, *WorldRoyaltyReceipt, error) {
	if bundle == nil || bundle.Token == nil {
		return nil, nil, errors.New("world: missing portal handoff bundle")
	}
	if w.ledger == nil {
		return nil, nil, errors.New("world: shard has no PortalLockLedger configured")
	}
	tok := bundle.Token
	if len(callerPub) != ed25519.PublicKeySize || !bytes.Equal(callerPub, tok.PlayerPub) {
		return nil, nil, errors.New("world: portal admission requires valid callerPub matching token player key")
	}
	if !strings.EqualFold(tok.DestShardAddr, w.id.Address()) {
		return nil, nil, fmt.Errorf("world: portal token intended for %s, not %s", tok.DestShardAddr, w.id.Address())
	}
	if err := tok.Verify(w.crl, time.Now()); err != nil {
		return nil, nil, err
	}

	// Fast local replay & duplicate active character guard BEFORE consuming the ledger lock.
	w.mu.Lock()
	if _, seen := w.consumedLocal[tok.Nullifier]; seen {
		w.mu.Unlock()
		return nil, nil, ErrPortalReplayDetected
	}
	if _, active := w.players[tok.Character.CharacterID]; active {
		w.mu.Unlock()
		return nil, nil, fmt.Errorf("world: character %q is already active on shard %s", tok.Character.CharacterID, w.Alias())
	}
	w.mu.Unlock()

	// Atomic single-use claim on PortalLockLedger (blocks all concurrent & cross-shard replays!).
	receipt, err := w.ledger.ClaimImport(tok, bundle.LockProof, w.id, time.Now())
	if err != nil {
		return nil, nil, err
	}

	var royaltyRec *WorldRoyaltyReceipt
	if tok.PortalFeeMicro > 0 {
		royaltyRec, err = w.manifest.BuildWorldRoyaltyReceipt(tok.PortalFeeMicro, "testnet_credits", "portal:"+hex.EncodeToString(tok.Nullifier[:12]))
		if err != nil {
			return nil, nil, err
		}
	}

	w.mu.Lock()
	w.consumedLocal[tok.Nullifier] = struct{}{}
	w.players[tok.Character.CharacterID] = tok.Character.Clone()
	if royaltyRec != nil {
		w.royaltyHistory = append(w.royaltyHistory, royaltyRec)
	}
	w.mu.Unlock()

	return &receipt, royaltyRec, nil
}

func (w *WorldShard) handleUDPPacket(sess *PQUDPServerSession, payload []byte) {
	var req worldWireReq
	if err := json.Unmarshal(payload, &req); err != nil {
		w.sendResp(sess, worldWireResp{OK: false, Error: "invalid world packet json"})
		return
	}

	switch req.Op {
	case "get_manifest":
		w.sendResp(sess, worldWireResp{OK: true, Manifest: w.manifest, ServerTickUnix: time.Now().UTC().Unix()})

	case "move":
		if err := validateCoords(req.PosX, req.PosY, req.PosZ); err != nil {
			w.sendResp(sess, worldWireResp{OK: false, Error: err.Error()})
			return
		}
		w.mu.Lock()
		ch, ok := w.players[req.CharacterID]
		if !ok {
			w.mu.Unlock()
			w.sendResp(sess, worldWireResp{OK: false, Error: "character not active on shard"})
			return
		}
		if !bytes.Equal(ch.PlayerPub, sess.ClientPub) {
			w.mu.Unlock()
			w.sendResp(sess, worldWireResp{OK: false, Error: "character owned by a different player key"})
			return
		}
		ch.PosX, ch.PosY, ch.PosZ = req.PosX, req.PosY, req.PosZ
		w.players[req.CharacterID] = ch
		snap := ch.Clone()
		w.mu.Unlock()
		w.sendResp(sess, worldWireResp{OK: true, Character: &snap, ServerTickUnix: time.Now().UTC().Unix()})

	case "portal_admit":
		rec, royalty, err := w.AdmitCharacterFromPortal(req.Bundle, sess.ClientPub)
		if err != nil {
			w.sendResp(sess, worldWireResp{OK: false, Error: err.Error()})
			return
		}
		ch, _ := w.GetPlayer(req.Bundle.Token.Character.CharacterID)
		w.sendResp(sess, worldWireResp{
			OK:             true,
			Character:      &ch,
			ImportReceipt:  rec,
			RoyaltyReceipt: royalty,
			ServerTickUnix: time.Now().UTC().Unix(),
		})

	default:
		w.sendResp(sess, worldWireResp{OK: false, Error: "unknown world op: " + req.Op})
	}
}

func (w *WorldShard) sendResp(sess *PQUDPServerSession, resp worldWireResp) {
	b, err := json.Marshal(resp)
	if err != nil {
		return
	}
	_ = sess.Send(b)
}

// PlayerClient connects to federated <planet>.vpqn shards over direct 1-RTT PQ UDP.
type PlayerClient struct {
	id      *addr.Identity
	aliases *addr.AliasBook
	broker  *UDPBroker
	crl     *safety.RevocationList
}

// NewPlayerClient creates a client capable of connecting to any <planet>.vpqn WorldShard.
func NewPlayerClient(id *addr.Identity, aliases *addr.AliasBook, broker *UDPBroker, crl *safety.RevocationList) *PlayerClient {
	return &PlayerClient{
		id:      id,
		aliases: aliases,
		broker:  broker,
		crl:     crl,
	}
}

// DialShard resolves <planet>.vpqn via AliasBook + UDPBroker and completes a 1-RTT PQ UDP handshake.
func (c *PlayerClient) DialShard(ctx context.Context, planetAliasOrAddr string) (*PQUDPClient, *ShardEndpointTicket, error) {
	ticket, err := c.broker.Resolve(planetAliasOrAddr, c.aliases, time.Now())
	if err != nil {
		return nil, nil, err
	}
	conn, err := DialPQUDP(ctx, c.id, ticket, c.crl)
	if err != nil {
		return nil, nil, err
	}
	return conn, ticket, nil
}

func (c *PlayerClient) roundTrip(ctx context.Context, conn *PQUDPClient, req worldWireReq) (worldWireResp, error) {
	b, err := json.Marshal(req)
	if err != nil {
		return worldWireResp{}, err
	}
	if err := conn.Send(b); err != nil {
		return worldWireResp{}, err
	}
	raw, err := conn.Recv(ctx)
	if err != nil {
		return worldWireResp{}, err
	}
	var resp worldWireResp
	if err := json.Unmarshal(raw, &resp); err != nil {
		return worldWireResp{}, err
	}
	return resp, nil
}

// FetchManifest retrieves and verifies a shard's signed WorldProvenanceManifest over PQ UDP.
func (c *PlayerClient) FetchManifest(ctx context.Context, conn *PQUDPClient) (*WorldProvenanceManifest, error) {
	resp, err := c.roundTrip(ctx, conn, worldWireReq{Op: "get_manifest"})
	if err != nil {
		return nil, err
	}
	if !resp.OK || resp.Manifest == nil {
		return nil, errors.New("world: failed to fetch manifest: " + resp.Error)
	}
	if !strings.EqualFold(resp.Manifest.ShardAddr, conn.ShardAddr) {
		return nil, errors.New("world: manifest shard_addr mismatch")
	}
	if err := resp.Manifest.Verify(c.crl); err != nil {
		return nil, err
	}
	return resp.Manifest, nil
}

// Move sends a low-latency encrypted PQ UDP movement tick to the connected shard.
func (c *PlayerClient) Move(ctx context.Context, conn *PQUDPClient, characterID string, x, y, z float64) (*CharacterState, error) {
	if err := validateCoords(x, y, z); err != nil {
		return nil, err
	}
	resp, err := c.roundTrip(ctx, conn, worldWireReq{
		Op:          "move",
		CharacterID: characterID,
		PosX:        x,
		PosY:        y,
		PosZ:        z,
	})
	if err != nil {
		return nil, err
	}
	if !resp.OK || resp.Character == nil {
		return nil, errors.New("world: move rejected: " + resp.Error)
	}
	return resp.Character, nil
}

// SubmitPortalAdmission submits a signed PortalBundle over direct PQ UDP to Planet Shard B.
func (c *PlayerClient) SubmitPortalAdmission(ctx context.Context, conn *PQUDPClient, bundle *PortalBundle) (*CharacterState, *ImportReceipt, *WorldRoyaltyReceipt, error) {
	resp, err := c.roundTrip(ctx, conn, worldWireReq{
		Op:     "portal_admit",
		Bundle: bundle,
	})
	if err != nil {
		return nil, nil, nil, err
	}
	if !resp.OK {
		return nil, nil, nil, errors.New("world: portal admission rejected: " + resp.Error)
	}
	return resp.Character, resp.ImportReceipt, resp.RoyaltyReceipt, nil
}
