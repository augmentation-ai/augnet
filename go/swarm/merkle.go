// Package swarm implements QuantNet's content-addressed P2P swarm chunk resolver,
// parallel Merkle-verified chunk fetcher over VPQN, CRL/safety-hash guardrails,
// and Proof-of-Useful-Work (PoUW) Proof-of-Storage challenges hookable to vpqn-ledger
// provenance royalty splits.
package swarm

import (
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
)

// HashAlgorithm selects the cryptographic hash used for chunk content-addressing
// and domain-separated Merkle trees.
type HashAlgorithm string

const (
	HashBLAKE3 HashAlgorithm = "blake3"
	HashSHA256 HashAlgorithm = "sha256"
)

// ValidateHashAlg checks that alg is a supported content-addressing hash algorithm.
func ValidateHashAlg(alg HashAlgorithm) error {
	switch alg {
	case HashBLAKE3, HashSHA256:
		return nil
	default:
		return fmt.Errorf("swarm: unsupported hash algorithm %q", alg)
	}
}

// Sum computes a 32-byte cryptographic digest under alg.
func Sum(alg HashAlgorithm, data []byte) ([32]byte, error) {
	switch alg {
	case HashBLAKE3:
		return SumBLAKE3(data), nil
	case HashSHA256:
		return sha256.Sum256(data), nil
	default:
		return [32]byte{}, fmt.Errorf("swarm: unsupported hash algorithm %q", alg)
	}
}

func sumUnchecked(alg HashAlgorithm, data []byte) [32]byte {
	if alg == HashSHA256 {
		return sha256.Sum256(data)
	}
	return SumBLAKE3(data)
}

// MerkleProofStep is one sibling step in a domain-separated Merkle inclusion proof.
// Wire-compatible with vpqn-ledger/src/merkle.rs.
type MerkleProofStep struct {
	Sibling        [32]byte `json:"sibling"`
	SiblingIsRight bool     `json:"sibling_is_right"`
}

// MerkleProof proves inclusion of a single leaf at LeafIndex in a Merkle root.
type MerkleProof struct {
	LeafIndex int               `json:"leaf_index"`
	Steps     []MerkleProofStep `json:"steps"`
}

// HashLeaf computes the domain-separated leaf hash H(0x00 || data),
// matching vpqn-ledger's merkle::hash_leaf.
func HashLeaf(alg HashAlgorithm, data []byte) [32]byte {
	buf := make([]byte, 1+len(data))
	buf[0] = 0x00
	copy(buf[1:], data)
	return sumUnchecked(alg, buf)
}

// HashInternal computes the domain-separated internal node hash H(0x01 || left || right),
// matching vpqn-ledger's merkle::hash_internal.
func HashInternal(alg HashAlgorithm, left, right [32]byte) [32]byte {
	var buf [65]byte
	buf[0] = 0x01
	copy(buf[1:33], left[:])
	copy(buf[33:65], right[:])
	return sumUnchecked(alg, buf[:])
}

// ComputeMerkleRoot computes the deterministic Merkle root over leaves.
// For empty leaf slices it uses the domain-separated empty root H("vpqn-empty-merkle-root-v1").
func ComputeMerkleRoot(alg HashAlgorithm, leaves [][32]byte) [32]byte {
	if len(leaves) == 0 {
		return sumUnchecked(alg, []byte("vpqn-empty-merkle-root-v1"))
	}
	level := make([][32]byte, len(leaves))
	copy(level, leaves)
	for len(level) > 1 {
		next := make([][32]byte, 0, (len(level)+1)/2)
		for i := 0; i < len(level); i += 2 {
			left := level[i]
			right := left
			if i+1 < len(level) {
				right = level[i+1]
			}
			next = append(next, HashInternal(alg, left, right))
		}
		level = next
	}
	return level[0]
}

// BuildMerkleProof constructs a Merkle inclusion proof for leaves[index].
func BuildMerkleProof(alg HashAlgorithm, leaves [][32]byte, index int) (*MerkleProof, error) {
	if index < 0 || index >= len(leaves) {
		return nil, fmt.Errorf("swarm: leaf index %d out of range (len=%d)", index, len(leaves))
	}
	leafIndex := index
	level := make([][32]byte, len(leaves))
	copy(level, leaves)
	var steps []MerkleProofStep
	for len(level) > 1 {
		isRight := index%2 == 0
		var sibling [32]byte
		if isRight {
			if index+1 < len(level) {
				sibling = level[index+1]
			} else {
				sibling = level[index]
			}
		} else {
			sibling = level[index-1]
		}
		steps = append(steps, MerkleProofStep{
			Sibling:        sibling,
			SiblingIsRight: isRight,
		})
		next := make([][32]byte, 0, (len(level)+1)/2)
		for i := 0; i < len(level); i += 2 {
			left := level[i]
			right := left
			if i+1 < len(level) {
				right = level[i+1]
			}
			next = append(next, HashInternal(alg, left, right))
		}
		level = next
		index /= 2
	}
	return &MerkleProof{LeafIndex: leafIndex, Steps: steps}, nil
}

// VerifyMerkleProofBound verifies in constant time that leaf hashes up to root via proof,
// strictly binding expectedIndex, totalLeaves, exact tree height, per-level left/right
// direction (SiblingIsRight == (curIdx%2 == 0)), and trailing odd-node self-duplication.
func VerifyMerkleProofBound(alg HashAlgorithm, root, leaf [32]byte, proof *MerkleProof, expectedIndex, totalLeaves int) bool {
	if proof == nil || totalLeaves <= 0 || expectedIndex < 0 || expectedIndex >= totalLeaves {
		return false
	}
	if proof.LeafIndex != expectedIndex {
		return false
	}
	if err := ValidateHashAlg(alg); err != nil {
		return false
	}
	cur := leaf
	curIdx := expectedIndex
	curLen := totalLeaves
	stepIdx := 0
	for curLen > 1 {
		if stepIdx >= len(proof.Steps) {
			return false
		}
		step := proof.Steps[stepIdx]
		wantRight := (curIdx % 2) == 0
		if step.SiblingIsRight != wantRight {
			return false
		}
		if curIdx == curLen-1 && wantRight && subtle.ConstantTimeCompare(step.Sibling[:], cur[:]) != 1 {
			return false
		}
		if wantRight {
			cur = HashInternal(alg, cur, step.Sibling)
		} else {
			cur = HashInternal(alg, step.Sibling, cur)
		}
		curIdx /= 2
		curLen = (curLen + 1) / 2
		stepIdx++
	}
	if stepIdx != len(proof.Steps) || curLen != 1 || curIdx != 0 {
		return false
	}
	return subtle.ConstantTimeCompare(cur[:], root[:]) == 1
}

// VerifyMerkleProof verifies in constant time that leaf hashes up to root via proof,
// enforcing per-level path direction consistency with proof.LeafIndex.
// Callers knowing the tree leaf count should prefer VerifyMerkleProofBound.
func VerifyMerkleProof(alg HashAlgorithm, root, leaf [32]byte, proof *MerkleProof) bool {
	if proof == nil || proof.LeafIndex < 0 {
		return false
	}
	if err := ValidateHashAlg(alg); err != nil {
		return false
	}
	cur := leaf
	curIdx := proof.LeafIndex
	for _, step := range proof.Steps {
		wantRight := (curIdx % 2) == 0
		if step.SiblingIsRight != wantRight {
			return false
		}
		if wantRight {
			cur = HashInternal(alg, cur, step.Sibling)
		} else {
			cur = HashInternal(alg, step.Sibling, cur)
		}
		curIdx /= 2
	}
	if curIdx != 0 {
		return false
	}
	return subtle.ConstantTimeCompare(cur[:], root[:]) == 1
}

// errNilProof is returned when a required Merkle proof is missing.
var errNilProof = errors.New("swarm: missing merkle proof")
