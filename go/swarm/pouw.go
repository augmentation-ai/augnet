package swarm

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/augmentation-ai/augnet/addr"
	"github.com/augmentation-ai/augnet/safety"
)

// StorageChallenge is a fresh, non-replayable Proof-of-Useful-Work (PoUW)
// Proof-of-Storage challenge asking a seeder to prove possession of one sub-block
// slice inside a specific content-addressed chunk.
type StorageChallenge struct {
	ChallengeID    [32]byte `json:"challenge_id"`
	AssetID        string   `json:"asset_id"`
	ChunkIndex     int      `json:"chunk_index"`
	SliceIndex     int      `json:"slice_index"`
	ChallengerAddr string   `json:"challenger_addr"`
	IssuedAt       int64    `json:"issued_at"`
	ExpiresAt      int64    `json:"expires_at"`
}

// NewStorageChallenge creates a fresh PoUW storage challenge with a 32-byte CSPRNG nonce.
func NewStorageChallenge(
	manifest *AssetManifest,
	challengerAddr string,
	chunkIndex int,
	sliceIndex int,
	now time.Time,
	ttl time.Duration,
) (*StorageChallenge, error) {
	if manifest == nil {
		return nil, errors.New("swarm: nil manifest for storage challenge")
	}
	if chunkIndex < 0 || chunkIndex >= len(manifest.Chunks) {
		return nil, fmt.Errorf("swarm: challenge chunk_index %d out of range", chunkIndex)
	}
	desc := manifest.Chunks[chunkIndex]
	if sliceIndex < 0 || sliceIndex >= desc.SliceCount {
		return nil, fmt.Errorf("swarm: challenge slice_index %d out of range (count=%d)", sliceIndex, desc.SliceCount)
	}
	if ttl <= 0 {
		return nil, errors.New("swarm: challenge ttl must be positive")
	}
	if err := addr.ValidateSyntax(challengerAddr); err != nil {
		return nil, fmt.Errorf("swarm: invalid challenger address: %w", err)
	}
	var cid [32]byte
	if _, err := rand.Read(cid[:]); err != nil {
		return nil, err
	}
	if now.IsZero() {
		now = time.Now()
	}
	return &StorageChallenge{
		ChallengeID:    cid,
		AssetID:        manifest.AssetID,
		ChunkIndex:     chunkIndex,
		SliceIndex:     sliceIndex,
		ChallengerAddr: strings.ToLower(strings.TrimSpace(challengerAddr)),
		IssuedAt:       now.UTC().Unix(),
		ExpiresAt:      now.UTC().Add(ttl).Unix(),
	}, nil
}

// StorageProof proves a seeder held the exact challenged sub-block of an asset chunk
// at challenge time, verifiable by anyone holding only the compact AssetManifest.
type StorageProof struct {
	ChallengeID    [32]byte          `json:"challenge_id"`
	AssetID        string            `json:"asset_id"`
	ChunkIndex     int               `json:"chunk_index"`
	SliceIndex     int               `json:"slice_index"`
	SeederAddr     string            `json:"seeder_addr"`
	SeederSignPub  ed25519.PublicKey `json:"seeder_sign_pub"`
	SeederKEMPub   []byte            `json:"seeder_kem_pub"`
	SliceBytes     []byte            `json:"slice_bytes"`
	SliceProof     *MerkleProof      `json:"slice_proof"`
	ChunkProof     *MerkleProof      `json:"chunk_proof"`
	TranscriptHash [32]byte          `json:"transcript_hash"`
	RespondedAt    int64             `json:"responded_at"`
	Signature      []byte            `json:"signature"`
}

func computePoUWTranscript(
	alg HashAlgorithm,
	challengeID [32]byte,
	assetID string,
	chunkIndex int,
	sliceIndex int,
	sliceBytes []byte,
	seederAddr string,
) [32]byte {
	var b bytes.Buffer
	b.WriteString("vpqn-pouw-storage-v2\x00")
	b.Write(challengeID[:])
	writeLenStr(&b, assetID)
	var nums [8]byte
	binary.BigEndian.PutUint32(nums[0:4], uint32(chunkIndex))
	binary.BigEndian.PutUint32(nums[4:8], uint32(sliceIndex))
	b.Write(nums[:])
	writeLenBytes(&b, sliceBytes)
	writeLenStr(&b, strings.ToLower(strings.TrimSpace(seederAddr)))
	return sumUnchecked(alg, b.Bytes())
}

func (p *StorageProof) canonicalPayload() []byte {
	var b bytes.Buffer
	b.WriteString("vpqn-pouw-proof-sig-v2\x00")
	b.Write(p.ChallengeID[:])
	writeLenStr(&b, p.AssetID)
	var nums [16]byte
	binary.BigEndian.PutUint32(nums[0:4], uint32(p.ChunkIndex))
	binary.BigEndian.PutUint32(nums[4:8], uint32(p.SliceIndex))
	binary.BigEndian.PutUint64(nums[8:16], uint64(p.RespondedAt))
	b.Write(nums[:])
	writeLenStr(&b, p.SeederAddr)
	writeLenBytes(&b, p.SeederSignPub)
	writeLenBytes(&b, p.SeederKEMPub)
	b.Write(p.TranscriptHash[:])
	return b.Bytes()
}

// AnswerStorageChallenge generates a signed O(log N) two-level Merkle PoUW StorageProof
// from the seeder's locally stored chunk bytes.
func AnswerStorageChallenge(
	seeder *addr.Identity,
	manifest *AssetManifest,
	chunkData []byte,
	ch *StorageChallenge,
	now time.Time,
) (*StorageProof, error) {
	if seeder == nil || manifest == nil || ch == nil {
		return nil, errors.New("swarm: nil seeder, manifest, or challenge")
	}
	if ch.AssetID != manifest.AssetID {
		return nil, errors.New("swarm: challenge asset_id does not match manifest")
	}
	if ch.ChunkIndex < 0 || ch.ChunkIndex >= len(manifest.Chunks) {
		return nil, fmt.Errorf("swarm: challenge chunk_index %d out of range", ch.ChunkIndex)
	}
	desc := manifest.Chunks[ch.ChunkIndex]
	if len(chunkData) != desc.Size {
		return nil, fmt.Errorf("swarm: local chunk[%d] length %d != manifest size %d", ch.ChunkIndex, len(chunkData), desc.Size)
	}
	sliceLeaves := buildSliceLeaves(manifest.HashAlg, chunkData, manifest.PoUWSliceSize)
	if ch.SliceIndex < 0 || ch.SliceIndex >= len(sliceLeaves) {
		return nil, fmt.Errorf("swarm: challenge slice_index %d out of range", ch.SliceIndex)
	}
	start := ch.SliceIndex * manifest.PoUWSliceSize
	end := start + manifest.PoUWSliceSize
	if end > len(chunkData) {
		end = len(chunkData)
	}
	sliceBytes := make([]byte, end-start)
	copy(sliceBytes, chunkData[start:end])

	sliceProof, err := BuildMerkleProof(manifest.HashAlg, sliceLeaves, ch.SliceIndex)
	if err != nil {
		return nil, err
	}
	chunkProof, err := BuildMerkleProof(manifest.HashAlg, manifest.ChunkLeaves(), ch.ChunkIndex)
	if err != nil {
		return nil, err
	}

	if now.IsZero() {
		now = time.Now()
	}
	transcript := computePoUWTranscript(manifest.HashAlg, ch.ChallengeID, ch.AssetID, ch.ChunkIndex, ch.SliceIndex, sliceBytes, seeder.Address())
	proof := &StorageProof{
		ChallengeID:    ch.ChallengeID,
		AssetID:        ch.AssetID,
		ChunkIndex:     ch.ChunkIndex,
		SliceIndex:     ch.SliceIndex,
		SeederAddr:     seeder.Address(),
		SeederSignPub:  append([]byte(nil), seeder.SignPub...),
		SeederKEMPub:   append([]byte(nil), seeder.KEMPubBytes()...),
		SliceBytes:     sliceBytes,
		SliceProof:     sliceProof,
		ChunkProof:     chunkProof,
		TranscriptHash: transcript,
		RespondedAt:    now.UTC().Unix(),
	}
	proof.Signature = seeder.Sign(proof.canonicalPayload())
	return proof, nil
}

// VerifyStorageProof verifies a seeder's PoUW StorageProof fail-closed using only
// the compact AssetManifest, the issued StorageChallenge, and the active CRL.
func VerifyStorageProof(
	manifest *AssetManifest,
	ch *StorageChallenge,
	proof *StorageProof,
	crl *safety.RevocationList,
	now time.Time,
) error {
	if manifest == nil || ch == nil || proof == nil {
		return errors.New("swarm: nil manifest, challenge, or proof")
	}
	if err := manifest.Verify(crl); err != nil {
		return fmt.Errorf("swarm: pouw manifest invalid: %w", err)
	}
	if crl != nil && crl.IsRevoked(proof.SeederAddr, proof.SeederSignPub) {
		return fmt.Errorf("swarm: pouw seeder %s is revoked in CRL", proof.SeederAddr)
	}
	if now.IsZero() {
		now = time.Now()
	}
	ts := now.UTC().Unix()
	if ts > ch.ExpiresAt || proof.RespondedAt > ch.ExpiresAt || proof.RespondedAt < ch.IssuedAt-300 {
		return errors.New("swarm: pouw storage proof expired or outside challenge window")
	}
	if subtle.ConstantTimeCompare(proof.ChallengeID[:], ch.ChallengeID[:]) != 1 {
		return errors.New("swarm: pouw challenge_id mismatch")
	}
	if proof.AssetID != ch.AssetID || proof.AssetID != manifest.AssetID {
		return errors.New("swarm: pouw asset_id mismatch")
	}
	if proof.ChunkIndex != ch.ChunkIndex || proof.SliceIndex != ch.SliceIndex {
		return errors.New("swarm: pouw chunk/slice index mismatch")
	}
	if ch.ChunkIndex < 0 || ch.ChunkIndex >= len(manifest.Chunks) {
		return errors.New("swarm: pouw chunk index out of range")
	}
	desc := manifest.Chunks[ch.ChunkIndex]
	if ch.SliceIndex < 0 || ch.SliceIndex >= desc.SliceCount {
		return errors.New("swarm: pouw slice index out of range")
	}
	if err := addr.VerifyBinding(proof.SeederAddr, proof.SeederSignPub, proof.SeederKEMPub); err != nil {
		return fmt.Errorf("swarm: pouw seeder self-certifying binding invalid: %w", err)
	}
	if len(proof.Signature) != ed25519.SignatureSize {
		return errors.New("swarm: invalid pouw proof signature length")
	}
	if !ed25519.Verify(proof.SeederSignPub, proof.canonicalPayload(), proof.Signature) {
		return errors.New("swarm: pouw proof signature invalid")
	}
	// Verify expected slice length bounds.
	expectedSliceLen := manifest.PoUWSliceSize
	if ch.SliceIndex == desc.SliceCount-1 {
		rem := desc.Size % manifest.PoUWSliceSize
		if rem != 0 {
			expectedSliceLen = rem
		}
	}
	if len(proof.SliceBytes) != expectedSliceLen {
		return fmt.Errorf("swarm: pouw slice length %d != expected %d", len(proof.SliceBytes), expectedSliceLen)
	}
	// Verify challenge-bound transcript hash (prevents stolen/precomputed responses).
	wantTranscript := computePoUWTranscript(manifest.HashAlg, ch.ChallengeID, ch.AssetID, ch.ChunkIndex, ch.SliceIndex, proof.SliceBytes, proof.SeederAddr)
	if subtle.ConstantTimeCompare(proof.TranscriptHash[:], wantTranscript[:]) != 1 {
		return errors.New("swarm: pouw transcript hash mismatch")
	}
	// Verify Level-1 Merkle proof: slice -> ChunkDescriptor.PoUWRoot (strictly bound to SliceIndex & SliceCount).
	if proof.SliceProof == nil || proof.SliceProof.LeafIndex != ch.SliceIndex {
		return errors.New("swarm: pouw slice merkle proof index mismatch")
	}
	sliceLeaf := HashLeaf(manifest.HashAlg, proof.SliceBytes)
	if !VerifyMerkleProofBound(manifest.HashAlg, desc.PoUWRoot, sliceLeaf, proof.SliceProof, ch.SliceIndex, desc.SliceCount) {
		return errors.New("swarm: pouw slice merkle proof invalid")
	}
	// Verify Level-2 Merkle proof: chunk leaf -> AssetManifest.MerkleRoot (strictly bound to ChunkIndex & len(Chunks)).
	if proof.ChunkProof == nil || proof.ChunkProof.LeafIndex != ch.ChunkIndex {
		return errors.New("swarm: pouw chunk merkle proof index mismatch")
	}
	if !VerifyMerkleProofBound(manifest.HashAlg, manifest.MerkleRoot, desc.LeafHash, proof.ChunkProof, ch.ChunkIndex, len(manifest.Chunks)) {
		return errors.New("swarm: pouw chunk merkle proof invalid")
	}
	return nil
}

// PoUWSettlementReceipt is a vpqn-ledger-compatible micro-settlement receipt generated
// from a verified PoUW StorageProof, splitting rewards atomically across creators,
// upstream provenance holders, and the verified seeder (summing strictly to 10,000 bps).
type PoUWSettlementReceipt struct {
	ReceiptType       string              `json:"receipt_type"` // "pouw_storage_v1"
	ChainID           string              `json:"chain_id"`     // "quantnet-testnet-v1"
	AssetID           string              `json:"asset_id"`
	SeederAddr        string              `json:"seeder_addr"`
	ChunkIndex        int                 `json:"chunk_index"`
	SliceIndex        int                 `json:"slice_index"`
	ChallengeID       [32]byte            `json:"challenge_id"`
	Nullifier         [32]byte            `json:"nullifier"`
	SettlementRail    string              `json:"settlement_rail"` // "fiat_usage_credits" or "testnet_credits"
	TotalMicrocredits uint64              `json:"total_microcredits"`
	RoyaltySplits     []RoyaltySplit      `json:"royalty_splits"`
	Allocations       []RoyaltyAllocation `json:"allocations"`
}

// BuildPoUWSettlementReceipt converts a verified PoUW StorageProof into a vpqn-ledger-compatible
// settlement receipt with exact 10,000 bps creator + seeder royalty splits and a replay nullifier.
// If seederShareBPS > 0, it carves out an explicit verified_seeder split (scaling existing splits
// proportionally so the total remains strictly 10,000 bps); if seederShareBPS == 0, any split with
// role "seeder_pool" is bound directly to proof.SeederAddr.
func BuildPoUWSettlementReceipt(
	manifest *AssetManifest,
	proof *StorageProof,
	totalMicrocredits uint64,
	rail string,
	seederShareBPS uint16,
) (*PoUWSettlementReceipt, error) {
	if manifest == nil || proof == nil {
		return nil, errors.New("swarm: nil manifest or proof for settlement receipt")
	}
	if totalMicrocredits == 0 {
		return nil, errors.New("swarm: settlement total_microcredits must be positive")
	}
	if rail == "" {
		rail = "testnet_credits"
	}
	switch rail {
	case "fiat_usage_credits", "testnet_credits":
	default:
		return nil, fmt.Errorf("swarm: invalid settlement rail %q", rail)
	}
	if err := ValidateRoyaltySplits(manifest.RoyaltySplits); err != nil {
		return nil, err
	}

	var splits []RoyaltySplit
	if seederShareBPS == 0 {
		splits = make([]RoyaltySplit, len(manifest.RoyaltySplits))
		for i, s := range manifest.RoyaltySplits {
			if s.Role == "seeder_pool" && s.RecipientAddr == "" {
				s.RecipientAddr = proof.SeederAddr
			}
			splits[i] = s
		}
	} else {
		if uint32(seederShareBPS) >= TotalRoyaltyBPS {
			return nil, fmt.Errorf("swarm: seeder_share_bps %d must be < %d", seederShareBPS, TotalRoyaltyBPS)
		}
		remainingBPS := TotalRoyaltyBPS - uint32(seederShareBPS)
		splits = make([]RoyaltySplit, 0, len(manifest.RoyaltySplits)+1)
		var scaledSum uint32
		for _, s := range manifest.RoyaltySplits {
			scaled := (uint32(s.BPS) * remainingBPS) / TotalRoyaltyBPS
			if scaled == 0 {
				scaled = 1
			}
			cp := s
			cp.BPS = uint16(scaled)
			splits = append(splits, cp)
			scaledSum += scaled
		}
		// Adjust index 0 deterministically so total creator+seeder splits equal strictly 10,000 bps.
		if scaledSum < remainingBPS {
			splits[0].BPS += uint16(remainingBPS - scaledSum)
		} else if scaledSum > remainingBPS {
			diff := scaledSum - remainingBPS
			if uint32(splits[0].BPS) <= diff {
				return nil, errors.New("swarm: cannot scale splits cleanly while preserving bps > 0")
			}
			splits[0].BPS -= uint16(diff)
		}
		splits = append(splits, RoyaltySplit{
			RecipientID:    "seeder:" + proof.SeederAddr[:12],
			RecipientAddr:  proof.SeederAddr,
			Role:           "pouw_verified_seeder",
			BPS:            seederShareBPS,
			ProvenanceHash: manifest.AssetID,
		})
	}

	allocs, err := AllocateRoyaltySplits(totalMicrocredits, splits)
	if err != nil {
		return nil, err
	}

	// Compute deterministic replay-preventing nullifier matching vpqn-ledger's nullifier pattern.
	var nb bytes.Buffer
	nb.WriteString("vpqn-pouw-nullifier-v1\x00")
	nb.Write(proof.ChallengeID[:])
	nb.WriteString(manifest.AssetID)
	nb.WriteByte(0)
	nb.WriteString(proof.SeederAddr)
	var idx [8]byte
	binary.BigEndian.PutUint32(idx[0:4], uint32(proof.ChunkIndex))
	binary.BigEndian.PutUint32(idx[4:8], uint32(proof.SliceIndex))
	nb.Write(idx[:])
	nullifier := sumUnchecked(manifest.HashAlg, nb.Bytes())

	return &PoUWSettlementReceipt{
		ReceiptType:       "pouw_storage_v1",
		ChainID:           "quantnet-testnet-v1",
		AssetID:           manifest.AssetID,
		SeederAddr:        proof.SeederAddr,
		ChunkIndex:        proof.ChunkIndex,
		SliceIndex:        proof.SliceIndex,
		ChallengeID:       proof.ChallengeID,
		Nullifier:         nullifier,
		SettlementRail:    rail,
		TotalMicrocredits: totalMicrocredits,
		RoyaltySplits:     splits,
		Allocations:       allocs,
	}, nil
}
