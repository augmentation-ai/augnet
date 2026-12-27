//! Deterministic domain-separated BLAKE3 Merkle tree and inclusion proofs.

use blake3::Hasher;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerkleProofStep {
    pub sibling: [u8; 32],
    pub sibling_is_right: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerkleProof {
    pub leaf_index: usize,
    pub steps: Vec<MerkleProofStep>,
}

pub fn hash_leaf(data: &[u8]) -> [u8; 32] {
    let mut h = Hasher::new();
    h.update(&[0x00]);
    h.update(data);
    *h.finalize().as_bytes()
}

fn hash_internal(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Hasher::new();
    h.update(&[0x01]);
    h.update(left);
    h.update(right);
    *h.finalize().as_bytes()
}

pub fn compute_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    if leaves.is_empty() {
        return *blake3::hash(b"vpqn-empty-merkle-root-v1").as_bytes();
    }
    let mut level: Vec<[u8; 32]> = leaves.to_vec();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut i = 0;
        while i < level.len() {
            let left = level[i];
            let right = if i + 1 < level.len() {
                level[i + 1]
            } else {
                left
            };
            next.push(hash_internal(&left, &right));
            i += 2;
        }
        level = next;
    }
    level[0]
}

pub fn build_proof(leaves: &[[u8; 32]], mut index: usize) -> Option<MerkleProof> {
    if index >= leaves.len() {
        return None;
    }
    let leaf_index = index;
    let mut steps = Vec::new();
    let mut level: Vec<[u8; 32]> = leaves.to_vec();
    while level.len() > 1 {
        let is_right = index.is_multiple_of(2);
        let sibling = if is_right {
            if index + 1 < level.len() {
                level[index + 1]
            } else {
                level[index]
            }
        } else {
            level[index - 1]
        };
        steps.push(MerkleProofStep {
            sibling,
            sibling_is_right: is_right,
        });
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut i = 0;
        while i < level.len() {
            let left = level[i];
            let right = if i + 1 < level.len() {
                level[i + 1]
            } else {
                left
            };
            next.push(hash_internal(&left, &right));
            i += 2;
        }
        level = next;
        index /= 2;
    }
    Some(MerkleProof { leaf_index, steps })
}

pub fn verify_proof(root: &[u8; 32], leaf: [u8; 32], proof: &MerkleProof) -> bool {
    let mut cur = leaf;
    for step in &proof.steps {
        cur = if step.sibling_is_right {
            hash_internal(&cur, &step.sibling)
        } else {
            hash_internal(&step.sibling, &cur)
        };
    }
    cur.ct_eq(root).unwrap_u8() == 1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merkle_proof_roundtrip_and_tamper_rejection() {
        let leaves: Vec<[u8; 32]> = (0..5u8).map(|i| hash_leaf(&[i; 8])).collect();
        let root = compute_root(&leaves);
        for (i, &leaf) in leaves.iter().enumerate() {
            let proof = build_proof(&leaves, i).unwrap();
            assert!(verify_proof(&root, leaf, &proof));
            assert!(!verify_proof(&root, hash_leaf(b"forged"), &proof));
        }
    }
}
