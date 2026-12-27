package swarm

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/augmentation-ai/augnet/addr"
	"github.com/augmentation-ai/augnet/safety"
)

const (
	// DefaultChunkSize is 64 KiB for balanced parallel swarm fetching and Merkle verification.
	DefaultChunkSize = 64 * 1024
	// DefaultPoUWSliceSize is the sub-block size (1 KiB) used for O(log N) PoUW storage challenges.
	DefaultPoUWSliceSize = 1024
	// TotalRoyaltyBPS is 100.00% in basis points (matching vpqn-ledger/src/receipts.rs).
	TotalRoyaltyBPS uint32 = 10_000
)

// AssetCategory restricts swarm manifests strictly to lawful, licensed, or open
// creator assets, AI weights, datasets, game world packs, and cold memory shards.
type AssetCategory string

const (
	CategoryOpenModelWeights AssetCategory = "open_model_weights"
	CategoryColdMemoryShard  AssetCategory = "cold_memory_shard"
	CategoryLicensedMedia    AssetCategory = "licensed_media"
	CategoryGameWorldPack    AssetCategory = "game_world_pack"
	CategoryOpenDataset      AssetCategory = "open_dataset"
)

// ValidateAssetCategory enforces lawful declared asset classes.
func ValidateAssetCategory(c AssetCategory) error {
	switch c {
	case CategoryOpenModelWeights, CategoryColdMemoryShard, CategoryLicensedMedia, CategoryGameWorldPack, CategoryOpenDataset:
		return nil
	default:
		return fmt.Errorf("swarm: invalid or unsupported asset category %q", c)
	}
}

// RoyaltySplit declares one recipient's basis-point share of swarm/PoUW micro-settlements,
// directly compatible with vpqn-ledger's receipts::RoyaltySplit (summing strictly to 10,000 bps).
type RoyaltySplit struct {
	RecipientID    string `json:"recipient_id"`
	RecipientAddr  string `json:"recipient_addr,omitempty"` // optional *.vpqn or stealth address
	Role           string `json:"role"`                     // e.g. "primary_creator", "seeder_pool", "upstream_provenance"
	BPS            uint16 `json:"bps"`
	ProvenanceHash string `json:"provenance_hash,omitempty"`
}

// RoyaltyAllocation is the exact microcredit payout for a single split entry.
type RoyaltyAllocation struct {
	Index        int          `json:"index"`
	Split        RoyaltySplit `json:"split"`
	Microcredits uint64       `json:"microcredits"`
}

// ValidateRoyaltySplits verifies that splits is non-empty, every split has bps > 0 and non-empty
// recipient_id/role, and total bps equals exactly 10,000.
func ValidateRoyaltySplits(splits []RoyaltySplit) error {
	if len(splits) == 0 {
		return errors.New("swarm: royalty splits must not be empty")
	}
	var sum uint32
	for i, s := range splits {
		if strings.TrimSpace(s.RecipientID) == "" {
			return fmt.Errorf("swarm: royalty split[%d] missing recipient_id", i)
		}
		if strings.TrimSpace(s.Role) == "" {
			return fmt.Errorf("swarm: royalty split[%d] missing role", i)
		}
		if s.BPS == 0 {
			return fmt.Errorf("swarm: royalty split[%d] (%s) must have bps > 0", i, s.RecipientID)
		}
		sum += uint32(s.BPS)
	}
	if sum != TotalRoyaltyBPS {
		return fmt.Errorf("swarm: royalty splits sum to %d bps, must equal %d", sum, TotalRoyaltyBPS)
	}
	return nil
}

// AllocateRoyaltySplits deterministically allocates totalMicrocredits across splits
// with zero rounding loss (remainder allocated to index 0, matching vpqn-ledger).
func AllocateRoyaltySplits(totalMicrocredits uint64, splits []RoyaltySplit) ([]RoyaltyAllocation, error) {
	if err := ValidateRoyaltySplits(splits); err != nil {
		return nil, err
	}
	out := make([]RoyaltyAllocation, len(splits))
	var distributed uint64
	for i, s := range splits {
		// Use integer math carefully avoiding overflow via split quotient/remainder.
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

// ChunkDescriptor records the cryptographic commitments for one chunk of an AssetManifest.
type ChunkDescriptor struct {
	Index      int      `json:"index"`
	Offset     int64    `json:"offset"`
	Size       int      `json:"size"`
	Digest     [32]byte `json:"digest"`      // raw H(chunkBytes)
	LeafHash   [32]byte `json:"leaf_hash"`   // HashLeaf(alg, chunkBytes)
	PoUWRoot   [32]byte `json:"pouw_root"`   // Merkle root of PoUWSliceSize sub-blocks inside this chunk
	SliceCount int      `json:"slice_count"` // number of sub-blocks in this chunk
}

// AssetManifest is a signed, content-addressed swarm manifest for large lawful assets.
type AssetManifest struct {
	AssetID          string                       `json:"asset_id"` // "<alg>:<hex(merkle_root)>"
	HashAlg          HashAlgorithm                `json:"hash_alg"`
	Category         AssetCategory                `json:"category"`
	Name             string                       `json:"name"`
	LicenseID        string                       `json:"license_id"`
	ProvenanceURI    string                       `json:"provenance_uri,omitempty"`
	AccessMode       string                       `json:"access_mode"` // "private", "allowlist", or "public"
	PublisherAddr    string                       `json:"publisher_addr"`
	PublisherSignPub ed25519.PublicKey            `json:"publisher_sign_pub"`
	PublisherKEMPub  []byte                       `json:"publisher_kem_pub"`
	Attestation      *safety.PublisherAttestation `json:"attestation,omitempty"`
	TotalSize        int64                        `json:"total_size"`
	ChunkSize        int                          `json:"chunk_size"`
	PoUWSliceSize    int                          `json:"pouw_slice_size"`
	MerkleRoot       [32]byte                     `json:"merkle_root"`
	Chunks           []ChunkDescriptor            `json:"chunks"`
	RoyaltySplits    []RoyaltySplit               `json:"royalty_splits"`
	IssuedAt         int64                        `json:"issued_at"`
	Signature        []byte                       `json:"signature"`
}

// ManifestOptions configures how a large asset is chunked, safety-checked, and signed.
type ManifestOptions struct {
	HashAlg       HashAlgorithm
	Category      AssetCategory
	Name          string
	LicenseID     string
	ProvenanceURI string
	AccessMode    string // defaults to "private"
	ChunkSize     int    // defaults to DefaultChunkSize
	PoUWSliceSize int    // defaults to DefaultPoUWSliceSize
	RoyaltySplits []RoyaltySplit
	Attestation   *safety.PublisherAttestation
	SafetyChecker safety.MediaSafetyChecker // optional; enforced on hosted public ingress/storage boundaries
	Revocations   *safety.RevocationList    // optional; rejects revoked publisher
	Now           time.Time
}

// ChunkAndSignManifest chunks raw asset bytes into content-addressed chunks, computes the
// top-level Merkle root and per-chunk PoUW sub-block Merkle roots, enforces lawful licensing
// and optional safety-hash / CRL checks, and signs the manifest with publisher's identity.
func ChunkAndSignManifest(
	ctx context.Context,
	publisher *addr.Identity,
	data []byte,
	opts ManifestOptions,
) (*AssetManifest, [][]byte, error) {
	if publisher == nil {
		return nil, nil, errors.New("swarm: nil publisher identity")
	}
	if len(data) == 0 {
		return nil, nil, errors.New("swarm: cannot publish empty asset")
	}
	if opts.Revocations != nil && opts.Revocations.IsRevoked(publisher.Address(), publisher.SignPub) {
		return nil, nil, errors.New("swarm: publisher identity is revoked in CRL")
	}
	alg := opts.HashAlg
	if alg == "" {
		alg = HashBLAKE3
	}
	if err := ValidateHashAlg(alg); err != nil {
		return nil, nil, err
	}
	if err := ValidateAssetCategory(opts.Category); err != nil {
		return nil, nil, err
	}
	if strings.TrimSpace(opts.Name) == "" {
		return nil, nil, errors.New("swarm: asset name is required")
	}
	if strings.TrimSpace(opts.LicenseID) == "" {
		return nil, nil, errors.New("swarm: explicit lawful license_id is required")
	}
	accessMode := strings.TrimSpace(opts.AccessMode)
	if accessMode == "" {
		accessMode = "private"
	}
	switch accessMode {
	case "private", "allowlist", "public":
	default:
		return nil, nil, fmt.Errorf("swarm: invalid access_mode %q", accessMode)
	}
	if err := ValidateRoyaltySplits(opts.RoyaltySplits); err != nil {
		return nil, nil, err
	}
	chunkSize := opts.ChunkSize
	if chunkSize <= 0 {
		chunkSize = DefaultChunkSize
	}
	sliceSize := opts.PoUWSliceSize
	if sliceSize <= 0 {
		sliceSize = DefaultPoUWSliceSize
	}
	if sliceSize > chunkSize {
		sliceSize = chunkSize
	}

	// Enforce pluggable NCMEC / Cybertip.ca / safety-hash hook if configured.
	if opts.SafetyChecker != nil {
		sum := sha256.Sum256(data)
		bondID := ""
		if opts.Attestation != nil {
			bondID = opts.Attestation.BondID
		}
		verdict, err := opts.SafetyChecker.CheckMediaHash(ctx, safety.MediaBoundaryMeta{
			Boundary:    "swarm_manifest_publish:" + accessMode,
			ServiceAddr: publisher.Address(),
			ContentType: string(opts.Category),
			ByteLength:  len(data),
			BondID:      bondID,
		}, sum[:], data)
		if err != nil {
			return nil, nil, fmt.Errorf("swarm: safety hash check error (fail-closed): %w", err)
		}
		if verdict.Blocked {
			return nil, nil, fmt.Errorf("swarm: asset blocked by %s (%s, report=%s)", verdict.Provider, verdict.Reason, verdict.ReportRef)
		}
	}

	numChunks := (len(data) + chunkSize - 1) / chunkSize
	chunks := make([][]byte, numChunks)
	descs := make([]ChunkDescriptor, numChunks)
	leaves := make([][32]byte, numChunks)

	for i := 0; i < numChunks; i++ {
		start := i * chunkSize
		end := start + chunkSize
		if end > len(data) {
			end = len(data)
		}
		chunkCopy := make([]byte, end-start)
		copy(chunkCopy, data[start:end])
		chunks[i] = chunkCopy

		digest := sumUnchecked(alg, chunkCopy)
		leaf := HashLeaf(alg, chunkCopy)
		sliceLeaves := buildSliceLeaves(alg, chunkCopy, sliceSize)
		pouwRoot := ComputeMerkleRoot(alg, sliceLeaves)

		descs[i] = ChunkDescriptor{
			Index:      i,
			Offset:     int64(start),
			Size:       len(chunkCopy),
			Digest:     digest,
			LeafHash:   leaf,
			PoUWRoot:   pouwRoot,
			SliceCount: len(sliceLeaves),
		}
		leaves[i] = leaf
	}

	root := ComputeMerkleRoot(alg, leaves)
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	splitsCopy := append([]RoyaltySplit(nil), opts.RoyaltySplits...)
	m := &AssetManifest{
		AssetID:          fmt.Sprintf("%s:%s", alg, hex.EncodeToString(root[:])),
		HashAlg:          alg,
		Category:         opts.Category,
		Name:             strings.TrimSpace(opts.Name),
		LicenseID:        strings.TrimSpace(opts.LicenseID),
		ProvenanceURI:    strings.TrimSpace(opts.ProvenanceURI),
		AccessMode:       accessMode,
		PublisherAddr:    publisher.Address(),
		PublisherSignPub: append([]byte(nil), publisher.SignPub...),
		PublisherKEMPub:  append([]byte(nil), publisher.KEMPubBytes()...),
		Attestation:      opts.Attestation,
		TotalSize:        int64(len(data)),
		ChunkSize:        chunkSize,
		PoUWSliceSize:    sliceSize,
		MerkleRoot:       root,
		Chunks:           descs,
		RoyaltySplits:    splitsCopy,
		IssuedAt:         now.UTC().Unix(),
	}
	m.Signature = publisher.Sign(m.canonicalPayload())
	return m, chunks, nil
}

func buildSliceLeaves(alg HashAlgorithm, chunk []byte, sliceSize int) [][32]byte {
	if len(chunk) == 0 {
		return nil
	}
	if sliceSize <= 0 {
		sliceSize = DefaultPoUWSliceSize
	}
	n := (len(chunk) + sliceSize - 1) / sliceSize
	leaves := make([][32]byte, n)
	for i := 0; i < n; i++ {
		start := i * sliceSize
		end := start + sliceSize
		if end > len(chunk) {
			end = len(chunk)
		}
		leaves[i] = HashLeaf(alg, chunk[start:end])
	}
	return leaves
}

func (m *AssetManifest) canonicalPayload() []byte {
	var b bytes.Buffer
	b.WriteString("vpqn-swarm-manifest-v1\x00")
	b.WriteString(m.AssetID)
	b.WriteByte(0)
	b.WriteString(string(m.HashAlg))
	b.WriteByte(0)
	b.WriteString(string(m.Category))
	b.WriteByte(0)
	b.WriteString(m.Name)
	b.WriteByte(0)
	b.WriteString(m.LicenseID)
	b.WriteByte(0)
	b.WriteString(m.ProvenanceURI)
	b.WriteByte(0)
	b.WriteString(m.AccessMode)
	b.WriteByte(0)
	b.WriteString(m.PublisherAddr)
	b.WriteByte(0)
	b.Write(m.PublisherSignPub)
	b.Write(m.PublisherKEMPub)
	var nums [32]byte
	binary.BigEndian.PutUint64(nums[0:8], uint64(m.TotalSize))
	binary.BigEndian.PutUint64(nums[8:16], uint64(m.ChunkSize))
	binary.BigEndian.PutUint64(nums[16:24], uint64(m.PoUWSliceSize))
	binary.BigEndian.PutUint64(nums[24:32], uint64(m.IssuedAt))
	b.Write(nums[:])
	b.Write(m.MerkleRoot[:])
	cb, _ := json.Marshal(m.Chunks)
	b.Write(cb)
	rb, _ := json.Marshal(m.RoyaltySplits)
	b.Write(rb)
	if m.Attestation != nil {
		ab, _ := json.Marshal(m.Attestation)
		b.Write(ab)
	}
	return b.Bytes()
}

// ChunkLeaves returns the ordered slice of chunk leaf hashes committed in the manifest.
func (m *AssetManifest) ChunkLeaves() [][32]byte {
	leaves := make([][32]byte, len(m.Chunks))
	for i, c := range m.Chunks {
		leaves[i] = c.LeafHash
	}
	return leaves
}

// Verify performs complete fail-closed verification of an AssetManifest:
// CRL check, self-certifying publisher binding, Ed25519 signature, lawful metadata,
// Merkle root integrity, and exact 10,000 bps royalty splits.
func (m *AssetManifest) Verify(crl *safety.RevocationList) error {
	if m == nil {
		return errors.New("swarm: nil asset manifest")
	}
	if crl != nil && crl.IsRevoked(m.PublisherAddr, m.PublisherSignPub) {
		return fmt.Errorf("swarm: manifest publisher %s is revoked in CRL", m.PublisherAddr)
	}
	if err := ValidateHashAlg(m.HashAlg); err != nil {
		return err
	}
	if err := ValidateAssetCategory(m.Category); err != nil {
		return err
	}
	if strings.TrimSpace(m.Name) == "" || strings.TrimSpace(m.LicenseID) == "" {
		return errors.New("swarm: manifest missing required name or lawful license_id")
	}
	if err := ValidateRoyaltySplits(m.RoyaltySplits); err != nil {
		return err
	}
	if err := addr.VerifyBinding(m.PublisherAddr, m.PublisherSignPub, m.PublisherKEMPub); err != nil {
		return fmt.Errorf("swarm: manifest publisher self-certifying binding invalid: %w", err)
	}
	if len(m.Chunks) == 0 || m.TotalSize <= 0 || m.ChunkSize <= 0 || m.PoUWSliceSize <= 0 {
		return errors.New("swarm: manifest has invalid chunk geometry")
	}
	var expectedOffset int64
	leaves := make([][32]byte, len(m.Chunks))
	for i, c := range m.Chunks {
		if c.Index != i || c.Offset != expectedOffset || c.Size <= 0 || c.Size > m.ChunkSize {
			return fmt.Errorf("swarm: manifest chunk[%d] has invalid index/offset/size", i)
		}
		expectedSlices := (c.Size + m.PoUWSliceSize - 1) / m.PoUWSliceSize
		if c.SliceCount != expectedSlices {
			return fmt.Errorf("swarm: manifest chunk[%d] slice_count %d != expected %d", i, c.SliceCount, expectedSlices)
		}
		expectedOffset += int64(c.Size)
		leaves[i] = c.LeafHash
	}
	if expectedOffset != m.TotalSize {
		return fmt.Errorf("swarm: manifest chunk sizes sum to %d, want total_size %d", expectedOffset, m.TotalSize)
	}
	computedRoot := ComputeMerkleRoot(m.HashAlg, leaves)
	if computedRoot != m.MerkleRoot {
		return errors.New("swarm: manifest merkle_root mismatch")
	}
	expectedID := fmt.Sprintf("%s:%s", m.HashAlg, hex.EncodeToString(computedRoot[:]))
	if m.AssetID != expectedID {
		return fmt.Errorf("swarm: manifest asset_id %q does not match content hash %q", m.AssetID, expectedID)
	}
	if len(m.Signature) != ed25519.SignatureSize {
		return errors.New("swarm: invalid manifest signature length")
	}
	if !ed25519.Verify(m.PublisherSignPub, m.canonicalPayload(), m.Signature) {
		return errors.New("swarm: manifest signature verification failed")
	}
	return nil
}

// VerifyChunk validates raw chunk bytes and an inclusion proof against this manifest.
func (m *AssetManifest) VerifyChunk(index int, data []byte, proof *MerkleProof) error {
	if index < 0 || index >= len(m.Chunks) {
		return fmt.Errorf("swarm: chunk index %d out of range", index)
	}
	desc := m.Chunks[index]
	if len(data) != desc.Size {
		return fmt.Errorf("swarm: chunk[%d] length %d != expected %d", index, len(data), desc.Size)
	}
	if proof == nil {
		return errNilProof
	}
	if proof.LeafIndex != index {
		return fmt.Errorf("swarm: proof leaf_index %d != chunk index %d", proof.LeafIndex, index)
	}
	digest := sumUnchecked(m.HashAlg, data)
	if digest != desc.Digest {
		return fmt.Errorf("swarm: chunk[%d] digest mismatch (tampered data)", index)
	}
	leaf := HashLeaf(m.HashAlg, data)
	if leaf != desc.LeafHash {
		return fmt.Errorf("swarm: chunk[%d] leaf hash mismatch", index)
	}
	if !VerifyMerkleProofBound(m.HashAlg, m.MerkleRoot, leaf, proof, index, len(m.Chunks)) {
		return fmt.Errorf("swarm: chunk[%d] merkle inclusion proof invalid", index)
	}
	return nil
}
