// Package world implements QuantNet's Federated Multiplayer Game World Shards
// (<planet>.vpqn, Decision #24186): direct low-latency post-quantum authenticated
// UDP transport (zero port-forwarding, un-nerfed private/allowlist/self-hosted
// high-throughput per Decision #24172), signed cross-shard World Portal handoff
// tokens with anti-duplication ledger locks, and mod/asset/world provenance
// manifests with 10,000 bps royalty splits compatible with vpqn-ledger.
package world

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/augmentation-ai/augnet/addr"
	"github.com/augmentation-ai/augnet/safety"
)

// TotalRoyaltyBPS is 100.00% in basis points (matching vpqn-ledger/src/receipts.rs).
const TotalRoyaltyBPS uint32 = 10_000

// RoyaltySplit declares one recipient's basis-point share of world/mod/portal micro-settlements,
// directly compatible with vpqn-ledger's receipts::RoyaltySplit (summing strictly to 10,000 bps).
type RoyaltySplit struct {
	RecipientID    string `json:"recipient_id"`
	RecipientAddr  string `json:"recipient_addr,omitempty"`
	Role           string `json:"role"` // e.g. "world_host", "engine_creator", "planet_modder", "asset_artist"
	BPS            uint16 `json:"bps"`
	ProvenanceHash string `json:"provenance_hash,omitempty"`
}

// RoyaltyAllocation is the exact microcredit payout for one split entry (zero rounding loss).
type RoyaltyAllocation struct {
	Index        int          `json:"index"`
	Split        RoyaltySplit `json:"split"`
	Microcredits uint64       `json:"microcredits"`
}

// ValidateRoyaltySplits enforces non-empty splits, bps > 0 per entry, and exact 10,000 bps total.
func ValidateRoyaltySplits(splits []RoyaltySplit) error {
	if len(splits) == 0 {
		return errors.New("world: royalty splits must not be empty")
	}
	var sum uint32
	for i, s := range splits {
		if strings.TrimSpace(s.RecipientID) == "" || strings.TrimSpace(s.Role) == "" {
			return fmt.Errorf("world: royalty split[%d] requires non-empty recipient_id and role", i)
		}
		if s.BPS == 0 {
			return fmt.Errorf("world: royalty split[%d] (%s) must have bps > 0", i, s.RecipientID)
		}
		sum += uint32(s.BPS)
	}
	if sum != TotalRoyaltyBPS {
		return fmt.Errorf("world: royalty splits sum to %d bps, must equal %d", sum, TotalRoyaltyBPS)
	}
	return nil
}

// AllocateRoyaltySplits deterministically splits totalMicrocredits across splits with zero
// rounding loss (remainder allocated to index 0, matching vpqn-ledger).
func AllocateRoyaltySplits(totalMicrocredits uint64, splits []RoyaltySplit) ([]RoyaltyAllocation, error) {
	if err := ValidateRoyaltySplits(splits); err != nil {
		return nil, err
	}
	out := make([]RoyaltyAllocation, len(splits))
	var distributed uint64
	for i, s := range splits {
		bps := uint64(s.BPS)
		q := totalMicrocredits / uint64(TotalRoyaltyBPS)
		r := totalMicrocredits % uint64(TotalRoyaltyBPS)
		share := q*bps + (r*bps)/uint64(TotalRoyaltyBPS)
		out[i] = RoyaltyAllocation{
			Index:        i,
			Split:        s,
			Microcredits: share,
		}
		distributed += share
	}
	if totalMicrocredits > distributed {
		out[0].Microcredits += totalMicrocredits - distributed
	}
	return out, nil
}

// ModAssetEntry declares a lawful, licensed game mod or world asset pack loaded by a shard.
type ModAssetEntry struct {
	ModID        string `json:"mod_id"`
	Name         string `json:"name"`
	Version      string `json:"version"`
	SwarmAssetID string `json:"swarm_asset_id"` // content-addressed swarm manifest ID ("blake3:..." / "sha256:...")
	LicenseID    string `json:"license_id"`
	CreatorAddr  string `json:"creator_addr"`
}

// WorldProvenanceManifest is a cryptographically signed declaration of a <planet>.vpqn game
// shard's identity, loaded lawful mods/assets, and vpqn-ledger-compatible 10,000 bps royalty splits.
type WorldProvenanceManifest struct {
	WorldAlias     string                       `json:"world_alias"` // e.g. "tatooine.vpqn"
	ShardAddr      string                       `json:"shard_addr"`
	SignPub        ed25519.PublicKey            `json:"sign_pub"`
	KEMPub         []byte                       `json:"kem_pub"`
	GameID         string                       `json:"game_id"`
	RulesetVersion string                       `json:"ruleset_version"`
	AccessMode     string                       `json:"access_mode"` // "private", "allowlist", "public"
	Mods           []ModAssetEntry              `json:"mods,omitempty"`
	RoyaltySplits  []RoyaltySplit               `json:"royalty_splits"`
	Attestation    *safety.PublisherAttestation `json:"attestation,omitempty"`
	IssuedAt       int64                        `json:"issued_at"`
	Signature      []byte                       `json:"signature"`
}

// ManifestConfig provides inputs for signing a WorldProvenanceManifest.
type ManifestConfig struct {
	WorldAlias     string
	GameID         string
	RulesetVersion string
	AccessMode     string
	Mods           []ModAssetEntry
	RoyaltySplits  []RoyaltySplit
	Attestation    *safety.PublisherAttestation
	Now            time.Time
}

// SignWorldManifest validates and signs a WorldProvenanceManifest with shardID.
func SignWorldManifest(shardID *addr.Identity, cfg ManifestConfig) (*WorldProvenanceManifest, error) {
	if shardID == nil {
		return nil, errors.New("world: nil shard identity")
	}
	alias := strings.ToLower(strings.TrimSpace(cfg.WorldAlias))
	if !strings.HasSuffix(alias, addr.Suffix) || len(alias) <= len(addr.Suffix) {
		return nil, fmt.Errorf("world: world_alias %q must be a <planet>.vpqn name", cfg.WorldAlias)
	}
	if strings.TrimSpace(cfg.GameID) == "" || strings.TrimSpace(cfg.RulesetVersion) == "" {
		return nil, errors.New("world: game_id and ruleset_version are required")
	}
	mode := strings.TrimSpace(cfg.AccessMode)
	if mode == "" {
		mode = "private"
	}
	switch mode {
	case "private", "allowlist", "public":
	default:
		return nil, fmt.Errorf("world: invalid access_mode %q", mode)
	}
	for i, mod := range cfg.Mods {
		if strings.TrimSpace(mod.ModID) == "" || strings.TrimSpace(mod.LicenseID) == "" || strings.TrimSpace(mod.SwarmAssetID) == "" {
			return nil, fmt.Errorf("world: mod[%d] requires mod_id, swarm_asset_id, and lawful license_id", i)
		}
	}
	if err := ValidateRoyaltySplits(cfg.RoyaltySplits); err != nil {
		return nil, err
	}
	now := cfg.Now
	if now.IsZero() {
		now = time.Now()
	}
	m := &WorldProvenanceManifest{
		WorldAlias:     alias,
		ShardAddr:      shardID.Address(),
		SignPub:        append([]byte(nil), shardID.SignPub...),
		KEMPub:         append([]byte(nil), shardID.KEMPubBytes()...),
		GameID:         strings.TrimSpace(cfg.GameID),
		RulesetVersion: strings.TrimSpace(cfg.RulesetVersion),
		AccessMode:     mode,
		Mods:           append([]ModAssetEntry(nil), cfg.Mods...),
		RoyaltySplits:  append([]RoyaltySplit(nil), cfg.RoyaltySplits...),
		Attestation:    cfg.Attestation,
		IssuedAt:       now.UTC().Unix(),
	}
	m.Signature = shardID.Sign(m.canonicalPayload())
	return m, nil
}

func (m *WorldProvenanceManifest) canonicalPayload() []byte {
	var b bytes.Buffer
	b.WriteString("vpqn-world-manifest-v1\x00")
	b.WriteString(m.WorldAlias)
	b.WriteByte(0)
	b.WriteString(m.ShardAddr)
	b.WriteByte(0)
	b.Write(m.SignPub)
	b.Write(m.KEMPub)
	b.WriteString(m.GameID)
	b.WriteByte(0)
	b.WriteString(m.RulesetVersion)
	b.WriteByte(0)
	b.WriteString(m.AccessMode)
	b.WriteByte(0)
	mb, _ := json.Marshal(m.Mods)
	b.Write(mb)
	rb, _ := json.Marshal(m.RoyaltySplits)
	b.Write(rb)
	var ts [8]byte
	binary.BigEndian.PutUint64(ts[:], uint64(m.IssuedAt))
	b.Write(ts[:])
	if m.Attestation != nil {
		ab, _ := json.Marshal(m.Attestation)
		b.Write(ab)
	}
	return b.Bytes()
}

// Verify checks CRL status, self-certifying binding, lawful mod licenses, exact 10,000 bps splits,
// and the shard's Ed25519 signature.
func (m *WorldProvenanceManifest) Verify(crl *safety.RevocationList) error {
	if m == nil {
		return errors.New("world: nil world provenance manifest")
	}
	if crl != nil && crl.IsRevoked(m.ShardAddr, m.SignPub) {
		return fmt.Errorf("world: shard %s is revoked in CRL", m.ShardAddr)
	}
	if !strings.HasSuffix(m.WorldAlias, addr.Suffix) {
		return fmt.Errorf("world: invalid world_alias %q", m.WorldAlias)
	}
	if err := addr.VerifyBinding(m.ShardAddr, m.SignPub, m.KEMPub); err != nil {
		return fmt.Errorf("world: shard self-certifying binding invalid: %w", err)
	}
	for i, mod := range m.Mods {
		if strings.TrimSpace(mod.ModID) == "" || strings.TrimSpace(mod.LicenseID) == "" || strings.TrimSpace(mod.SwarmAssetID) == "" {
			return fmt.Errorf("world: mod[%d] missing required provenance/license fields", i)
		}
	}
	if err := ValidateRoyaltySplits(m.RoyaltySplits); err != nil {
		return err
	}
	if len(m.Signature) != ed25519.SignatureSize {
		return errors.New("world: invalid manifest signature length")
	}
	if !ed25519.Verify(m.SignPub, m.canonicalPayload(), m.Signature) {
		return errors.New("world: manifest signature verification failed")
	}
	return nil
}

// WorldRoyaltyReceipt is a vpqn-ledger-compatible micro-settlement receipt generated for
// shard sessions, mod provenance royalties, or cross-shard portal tolls.
type WorldRoyaltyReceipt struct {
	ReceiptType       string              `json:"receipt_type"` // "world_provenance_v1"
	ChainID           string              `json:"chain_id"`     // "quantnet-testnet-v1"
	WorldAlias        string              `json:"world_alias"`
	ShardAddr         string              `json:"shard_addr"`
	TxRef             string              `json:"tx_ref"`
	SettlementRail    string              `json:"settlement_rail"`
	TotalMicrocredits uint64              `json:"total_microcredits"`
	RoyaltySplits     []RoyaltySplit      `json:"royalty_splits"`
	Allocations       []RoyaltyAllocation `json:"allocations"`
}

// BuildWorldRoyaltyReceipt builds a verified vpqn-ledger-compatible provenance split receipt.
func (m *WorldProvenanceManifest) BuildWorldRoyaltyReceipt(totalMicrocredits uint64, rail, txRef string) (*WorldRoyaltyReceipt, error) {
	if totalMicrocredits == 0 {
		return nil, errors.New("world: total_microcredits must be positive")
	}
	if rail == "" {
		rail = "testnet_credits"
	}
	switch rail {
	case "fiat_usage_credits", "testnet_credits":
	default:
		return nil, fmt.Errorf("world: invalid settlement rail %q", rail)
	}
	allocs, err := AllocateRoyaltySplits(totalMicrocredits, m.RoyaltySplits)
	if err != nil {
		return nil, err
	}
	return &WorldRoyaltyReceipt{
		ReceiptType:       "world_provenance_v1",
		ChainID:           "quantnet-testnet-v1",
		WorldAlias:        m.WorldAlias,
		ShardAddr:         m.ShardAddr,
		TxRef:             txRef,
		SettlementRail:    rail,
		TotalMicrocredits: totalMicrocredits,
		RoyaltySplits:     append([]RoyaltySplit(nil), m.RoyaltySplits...),
		Allocations:       allocs,
	}, nil
}
