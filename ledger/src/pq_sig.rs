//! Dual Ed25519 + Post-Quantum Hash-Based (WOTS+ Merkle Tree over BLAKE3) signatures.
//!
//! Every validator block header and settlement receipt can carry BOTH a compact Ed25519
//! signature and a stateless-verifiable BLAKE3 WOTS+ Merkle signature (same hash-based
//! security foundation as NIST FIPS 205 SLH-DSA / XMSS), with zero external C dependencies.

use blake3::Hasher;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// Winternitz parameter w = 16 (4-bit nibbles):
/// 64 message nibbles (256-bit BLAKE3 digest) + 3 checksum nibbles = 67 hash chains.
const WOTS_CHAINS: usize = 67;
const WOTS_MAX_STEP: u8 = 15;
/// Per-identity Merkle tree of 32 one-time WOTS+ keys (depth 5) for multi-use signing in nodes/tests.
const PQ_TREE_LEAVES: usize = 32;
const PQ_TREE_DEPTH: usize = 5;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DualPublicKey {
    pub ed25519_pub: [u8; 32],
    pub pq_merkle_root: [u8; 32],
}

impl DualPublicKey {
    /// Deterministically derives the canonical self-certifying account ID bound to this
    /// DualPublicKey (Ed25519 + PQ WOTS+ Merkle root): `acct_<64-hex-sha256>`.
    pub fn account_id(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"vpqn-ledger-account-id-v1\0");
        h.update(self.ed25519_pub);
        h.update(self.pq_merkle_root);
        let digest = h.finalize();
        let mut out = String::with_capacity(5 + 64);
        out.push_str("acct_");
        for b in digest {
            out.push_str(&format!("{:02x}", b));
        }
        out
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DualSignature {
    pub ed25519_sig: Vec<u8>,
    pub pq_leaf_index: u32,
    pub pq_wots_sig: Vec<[u8; 32]>,
    pub pq_auth_path: Vec<[u8; 32]>,
}

pub struct DualKeypair {
    ed_signing: SigningKey,
    pq_seed: [u8; 32],
    pq_leaf_pubs: Vec<[u8; 32]>,
    pq_root: [u8; 32],
    next_leaf: u32,
}

impl DualKeypair {
    pub fn generate() -> Self {
        let mut ed_seed = [0u8; 32];
        let mut pq_seed = [0u8; 32];
        OsRng.fill_bytes(&mut ed_seed);
        OsRng.fill_bytes(&mut pq_seed);
        Self::from_seeds(ed_seed, pq_seed)
    }

    pub fn from_seeds(ed_seed: [u8; 32], pq_seed: [u8; 32]) -> Self {
        let ed_signing = SigningKey::from_bytes(&ed_seed);
        let mut pq_leaf_pubs = Vec::with_capacity(PQ_TREE_LEAVES);
        for idx in 0..PQ_TREE_LEAVES as u32 {
            pq_leaf_pubs.push(wots_public_key(&pq_seed, idx));
        }
        let pq_root = merkle_root_pow2(&pq_leaf_pubs);
        Self {
            ed_signing,
            pq_seed,
            pq_leaf_pubs,
            pq_root,
            next_leaf: 0,
        }
    }

    pub fn public_key(&self) -> DualPublicKey {
        DualPublicKey {
            ed25519_pub: self.ed_signing.verifying_key().to_bytes(),
            pq_merkle_root: self.pq_root,
        }
    }

    pub fn sign(&mut self, msg: &[u8]) -> Result<DualSignature, String> {
        if (self.next_leaf as usize) >= PQ_TREE_LEAVES {
            return Err("pq_sig: WOTS+ Merkle key pool exhausted; rotate keypair".into());
        }
        let leaf_idx = self.next_leaf;
        self.next_leaf += 1;

        let ed_sig = self.ed_signing.sign(msg);
        let digest = blake3::hash(msg);
        let nibbles = message_nibbles_with_checksum(digest.as_bytes());

        let mut wots_sig = Vec::with_capacity(WOTS_CHAINS);
        for (chain_idx, &steps) in nibbles.iter().enumerate() {
            let sk = wots_secret_elem(&self.pq_seed, leaf_idx, chain_idx as u16);
            wots_sig.push(hash_chain(sk, steps));
        }
        let auth_path = merkle_auth_path_pow2(&self.pq_leaf_pubs, leaf_idx as usize);

        Ok(DualSignature {
            ed25519_sig: ed_sig.to_bytes().to_vec(),
            pq_leaf_index: leaf_idx,
            pq_wots_sig: wots_sig,
            pq_auth_path: auth_path,
        })
    }
}

pub fn verify_dual_signature(
    pub_key: &DualPublicKey,
    msg: &[u8],
    sig: &DualSignature,
) -> Result<(), String> {
    // 1. Verify classical Ed25519 signature.
    let vk = VerifyingKey::from_bytes(&pub_key.ed25519_pub)
        .map_err(|_| "pq_sig: invalid Ed25519 public key".to_string())?;
    let ed_bytes: [u8; 64] = sig
        .ed25519_sig
        .as_slice()
        .try_into()
        .map_err(|_| "pq_sig: invalid Ed25519 signature length".to_string())?;
    let ed_sig = Signature::from_bytes(&ed_bytes);
    vk.verify(msg, &ed_sig)
        .map_err(|_| "pq_sig: Ed25519 signature verification failed".to_string())?;

    // 2. Verify post-quantum WOTS+ signature + Merkle auth path against pq_merkle_root.
    if sig.pq_wots_sig.len() != WOTS_CHAINS {
        return Err("pq_sig: invalid WOTS+ chain count".into());
    }
    if (sig.pq_leaf_index as usize) >= PQ_TREE_LEAVES {
        return Err("pq_sig: WOTS+ leaf index out of range".into());
    }
    let digest = blake3::hash(msg);
    let nibbles = message_nibbles_with_checksum(digest.as_bytes());
    let mut leaf_hasher = Hasher::new();
    leaf_hasher.update(b"vpqn-wots-pk-v1");
    for (chain_idx, &steps) in nibbles.iter().enumerate() {
        let remaining = WOTS_MAX_STEP - steps;
        let pk_elem = hash_chain(sig.pq_wots_sig[chain_idx], remaining);
        leaf_hasher.update(&pk_elem);
    }
    let computed_leaf = *leaf_hasher.finalize().as_bytes();
    let computed_root =
        verify_merkle_path_pow2(computed_leaf, sig.pq_leaf_index as usize, &sig.pq_auth_path)?;
    if computed_root.ct_eq(&pub_key.pq_merkle_root).unwrap_u8() != 1 {
        return Err("pq_sig: post-quantum WOTS+ Merkle root mismatch".into());
    }
    Ok(())
}

fn wots_secret_elem(seed: &[u8; 32], leaf_idx: u32, chain_idx: u16) -> [u8; 32] {
    let mut h = Hasher::new();
    h.update(b"vpqn-wots-sk-v1");
    h.update(seed);
    h.update(&leaf_idx.to_be_bytes());
    h.update(&chain_idx.to_be_bytes());
    *h.finalize().as_bytes()
}

fn hash_chain(mut x: [u8; 32], steps: u8) -> [u8; 32] {
    for _ in 0..steps {
        let mut h = Hasher::new();
        h.update(b"vpqn-wots-step-v1");
        h.update(&x);
        x = *h.finalize().as_bytes();
    }
    x
}

fn wots_public_key(seed: &[u8; 32], leaf_idx: u32) -> [u8; 32] {
    let mut h = Hasher::new();
    h.update(b"vpqn-wots-pk-v1");
    for chain_idx in 0..WOTS_CHAINS as u16 {
        let sk = wots_secret_elem(seed, leaf_idx, chain_idx);
        let pk = hash_chain(sk, WOTS_MAX_STEP);
        h.update(&pk);
    }
    *h.finalize().as_bytes()
}

fn message_nibbles_with_checksum(digest: &[u8; 32]) -> [u8; WOTS_CHAINS] {
    let mut out = [0u8; WOTS_CHAINS];
    let mut checksum: u16 = 0;
    for (i, &b) in digest.iter().enumerate() {
        let hi = (b >> 4) & 0x0f;
        let lo = b & 0x0f;
        out[2 * i] = hi;
        out[2 * i + 1] = lo;
        checksum += (WOTS_MAX_STEP - hi) as u16 + (WOTS_MAX_STEP - lo) as u16;
    }
    out[64] = ((checksum >> 8) & 0x0f) as u8;
    out[65] = ((checksum >> 4) & 0x0f) as u8;
    out[66] = (checksum & 0x0f) as u8;
    out
}

fn hash_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Hasher::new();
    h.update(&[0x01]);
    h.update(left);
    h.update(right);
    *h.finalize().as_bytes()
}

fn merkle_root_pow2(leaves: &[[u8; 32]]) -> [u8; 32] {
    let mut level: Vec<[u8; 32]> = leaves.to_vec();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len() / 2);
        for pair in level.chunks(2) {
            next.push(hash_node(&pair[0], &pair[1]));
        }
        level = next;
    }
    level[0]
}

fn merkle_auth_path_pow2(leaves: &[[u8; 32]], mut idx: usize) -> Vec<[u8; 32]> {
    let mut path = Vec::new();
    let mut level: Vec<[u8; 32]> = leaves.to_vec();
    while level.len() > 1 {
        let sibling = if idx.is_multiple_of(2) {
            level[idx + 1]
        } else {
            level[idx - 1]
        };
        path.push(sibling);
        let mut next = Vec::with_capacity(level.len() / 2);
        for pair in level.chunks(2) {
            next.push(hash_node(&pair[0], &pair[1]));
        }
        level = next;
        idx /= 2;
    }
    path
}

fn verify_merkle_path_pow2(
    mut node: [u8; 32],
    mut idx: usize,
    path: &[[u8; 32]],
) -> Result<[u8; 32], String> {
    if path.len() != PQ_TREE_DEPTH {
        return Err("pq_sig: invalid Merkle auth path depth".into());
    }
    for sibling in path {
        node = if idx.is_multiple_of(2) {
            hash_node(&node, sibling)
        } else {
            hash_node(sibling, &node)
        };
        idx /= 2;
    }
    Ok(node)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dual_ed25519_and_pq_wots_roundtrip_and_tamper_fail() {
        let mut kp = DualKeypair::generate();
        let pk = kp.public_key();
        let msg = b"quantnet-testnet-block-header-v1";
        let sig = kp.sign(msg).expect("sign");
        verify_dual_signature(&pk, msg, &sig).expect("valid dual signature");

        // Tampered message MUST fail.
        assert!(verify_dual_signature(&pk, b"tampered-header", &sig).is_err());

        // Tampered PQ WOTS+ element MUST fail even when Ed25519 is intact!
        let mut bad_pq = sig.clone();
        bad_pq.pq_wots_sig[0][0] ^= 0x01;
        assert!(verify_dual_signature(&pk, msg, &bad_pq).is_err());
    }
}
