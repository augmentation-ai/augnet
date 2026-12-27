//! Federated self-hosted peering:
//! - Signed seed-peer bootstrap lists & peer-exchange (PEX) discovery
//! - Minimum contribution ratio enforcement (anti-leech tit-for-tat for full peers)
//! - Pluggable voluntary `SnapshotPinBackend` trait for encrypted Merkle ledger chunk mirroring
//!   strictly across operator-authorized backends (local / object-store / IPFS / peer-mesh)
//! - Longest valid signed chain fork-choice with deterministic hash tiebreak

use std::collections::BTreeMap;

use blake3::Hasher;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use crate::block::Block;
use crate::pq_sig::{verify_dual_signature, DualKeypair, DualPublicKey, DualSignature};
use crate::settlement::Ledger;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeedPeer {
    pub node_id: String,
    pub vpqn_addr: String,
    pub endpoint: String,
    pub pub_key: DualPublicKey,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedSeedList {
    pub seq: u64,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    pub seeds: Vec<SeedPeer>,
    pub authority_pub: DualPublicKey,
    pub authority_sig: DualSignature,
}

impl SignedSeedList {
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"vpqn-seed-list-v1\0");
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.extend_from_slice(&self.issued_at_unix.to_be_bytes());
        out.extend_from_slice(&self.expires_at_unix.to_be_bytes());
        let sb = serde_json::to_vec(&self.seeds).expect("serialize seeds");
        out.extend_from_slice(&sb);
        out
    }

    pub fn sign_new(
        seq: u64,
        issued_at_unix: u64,
        expires_at_unix: u64,
        seeds: Vec<SeedPeer>,
        authority_kp: &mut DualKeypair,
    ) -> Result<Self, String> {
        if expires_at_unix <= issued_at_unix {
            return Err("peering: seed list expiry must be after issued_at".into());
        }
        let mut sl = Self {
            seq,
            issued_at_unix,
            expires_at_unix,
            seeds,
            authority_pub: authority_kp.public_key(),
            authority_sig: DualSignature {
                ed25519_sig: vec![],
                pq_leaf_index: 0,
                pq_wots_sig: vec![],
                pq_auth_path: vec![],
            },
        };
        let msg = sl.canonical_bytes();
        sl.authority_sig = authority_kp.sign(&msg)?;
        Ok(sl)
    }

    pub fn verify(&self, trusted_authority: &DualPublicKey, now_unix: u64) -> Result<(), String> {
        if &self.authority_pub != trusted_authority {
            return Err("peering: untrusted seed-list authority".into());
        }
        if now_unix > self.expires_at_unix {
            return Err("peering: seed list expired".into());
        }
        verify_dual_signature(
            trusted_authority,
            &self.canonical_bytes(),
            &self.authority_sig,
        )
    }
}

/// Anti-leech tit-for-tat accounting per full peer.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContributionStats {
    pub contributed_units: u64, // relay cells + mirrored storage chunks served
    pub consumed_units: u64,    // relay cells + sync bandwidth consumed
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AntiLeechPolicy {
    /// Minimum contribution ratio in basis points (e.g. 5000 = 0.50 = 50%).
    pub min_ratio_bps: u16,
    /// Free bootstrap grace allowance before ratio enforcement activates.
    pub bootstrap_grace_units: u64,
}

impl Default for AntiLeechPolicy {
    fn default() -> Self {
        Self {
            min_ratio_bps: 5_000, // 50% minimum tit-for-tat ratio
            bootstrap_grace_units: 100,
        }
    }
}

impl AntiLeechPolicy {
    pub fn check_standing(&self, peer_id: &str, stats: &ContributionStats) -> Result<(), String> {
        if stats.consumed_units <= self.bootstrap_grace_units {
            return Ok(());
        }
        let ratio_bps =
            ((stats.contributed_units as u128 * 10_000u128) / stats.consumed_units as u128) as u64;
        if ratio_bps < self.min_ratio_bps as u64 {
            return Err(format!(
                "peering: anti-leech enforcement refused peer {} (contribution ratio {} bps < minimum {} bps)",
                peer_id, ratio_bps, self.min_ratio_bps
            ));
        }
        Ok(())
    }
}

/// Encrypted Merkle ledger snapshot chunk mirrored voluntarily to operator-authorized storage.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedSnapshotChunk {
    pub chunk_cid: [u8; 32],
    pub from_height: u64,
    pub to_height: u64,
    pub tip_hash: [u8; 32],
    pub nonce: [u8; 24],
    pub ciphertext: Vec<u8>,
    pub mac: [u8; 32],
}

/// Pluggable voluntary snapshot pinning backend (local disk, S3/object-store, IPFS, or peer-mesh).
/// Strictly requires explicit operator authorization (`is_operator_authorized() == true`).
pub trait SnapshotPinBackend {
    fn backend_kind(&self) -> &str;
    fn is_operator_authorized(&self) -> bool;
    fn pin_chunk(&mut self, chunk: EncryptedSnapshotChunk) -> Result<[u8; 32], String>;
    fn fetch_chunk(&self, cid: &[u8; 32]) -> Result<EncryptedSnapshotChunk, String>;
}

/// Voluntary operator-configured SnapshotPinBackend (supports "local", "object-store", "ipfs", "peer-mesh").
#[derive(Clone, Debug)]
pub struct VoluntaryPinStore {
    pub kind: String,
    pub operator_authorized: bool,
    chunks: BTreeMap<[u8; 32], EncryptedSnapshotChunk>,
}

impl VoluntaryPinStore {
    pub fn new(kind: &str, operator_authorized: bool) -> Self {
        Self {
            kind: kind.to_string(),
            operator_authorized,
            chunks: BTreeMap::new(),
        }
    }
}

impl SnapshotPinBackend for VoluntaryPinStore {
    fn backend_kind(&self) -> &str {
        &self.kind
    }

    fn is_operator_authorized(&self) -> bool {
        self.operator_authorized
    }

    fn pin_chunk(&mut self, chunk: EncryptedSnapshotChunk) -> Result<[u8; 32], String> {
        if !self.operator_authorized {
            return Err(format!(
                "snapshot: backend '{}' is not explicitly operator-authorized (refusing unauthorized planting)",
                self.kind
            ));
        }
        let cid = chunk.chunk_cid;
        self.chunks.insert(cid, chunk);
        Ok(cid)
    }

    fn fetch_chunk(&self, cid: &[u8; 32]) -> Result<EncryptedSnapshotChunk, String> {
        self.chunks
            .get(cid)
            .cloned()
            .ok_or_else(|| "snapshot: chunk CID not found".into())
    }
}

pub fn export_encrypted_snapshot_chunk(
    ledger: &Ledger,
    from_height: u64,
    to_height: u64,
    key: &[u8; 32],
) -> Result<EncryptedSnapshotChunk, String> {
    let slice: Vec<Block> = ledger
        .blocks
        .iter()
        .filter(|b| b.header.height >= from_height && b.header.height <= to_height)
        .cloned()
        .collect();
    if slice.is_empty() {
        return Err("snapshot: no blocks in requested height range".into());
    }
    let tip_hash = slice.last().unwrap().hash();
    let plain = serde_json::to_vec(&slice).map_err(|e| e.to_string())?;
    let mut nonce = [0u8; 24];
    OsRng.fill_bytes(&mut nonce);

    let ciphertext = snap_xor_stream(key, &nonce, &plain);
    let mac = snap_mac(key, from_height, to_height, &tip_hash, &nonce, &ciphertext);
    let chunk_cid = *blake3::hash(&ciphertext).as_bytes();

    Ok(EncryptedSnapshotChunk {
        chunk_cid,
        from_height,
        to_height,
        tip_hash,
        nonce,
        ciphertext,
        mac,
    })
}

pub fn restore_encrypted_snapshot_chunk(
    chunk: &EncryptedSnapshotChunk,
    key: &[u8; 32],
) -> Result<Vec<Block>, String> {
    let expected_cid = *blake3::hash(&chunk.ciphertext).as_bytes();
    if expected_cid.ct_eq(&chunk.chunk_cid).unwrap_u8() != 1 {
        return Err("snapshot: chunk CID integrity mismatch".into());
    }
    let expected_mac = snap_mac(
        key,
        chunk.from_height,
        chunk.to_height,
        &chunk.tip_hash,
        &chunk.nonce,
        &chunk.ciphertext,
    );
    if expected_mac.ct_eq(&chunk.mac).unwrap_u8() != 1 {
        return Err("snapshot: chunk MAC authentication failed".into());
    }
    let plain = snap_xor_stream(key, &chunk.nonce, &chunk.ciphertext);
    let blocks: Vec<Block> = serde_json::from_slice(&plain).map_err(|e| e.to_string())?;
    for b in &blocks {
        b.verify_structure_and_sig()?;
    }
    Ok(blocks)
}

fn snap_xor_stream(key: &[u8; 32], nonce: &[u8; 24], data: &[u8]) -> Vec<u8> {
    let mut h = Hasher::new_keyed(key);
    h.update(b"vpqn-snapshot-stream-v1");
    h.update(nonce);
    let mut ks = vec![0u8; data.len()];
    h.finalize_xof().fill(&mut ks);
    data.iter().zip(ks.iter()).map(|(a, b)| a ^ b).collect()
}

fn snap_mac(
    key: &[u8; 32],
    from_h: u64,
    to_h: u64,
    tip: &[u8; 32],
    nonce: &[u8; 24],
    ct: &[u8],
) -> [u8; 32] {
    let mut h = Hasher::new_keyed(key);
    h.update(b"vpqn-snapshot-mac-v1");
    h.update(&from_h.to_be_bytes());
    h.update(&to_h.to_be_bytes());
    h.update(tip);
    h.update(nonce);
    h.update(ct);
    *h.finalize().as_bytes()
}

pub struct FederatedNode {
    pub node_id: String,
    pub ledger: Ledger,
    pub peers: Vec<String>,
    pub peer_directory: BTreeMap<String, SeedPeer>,
    pub anti_leech: AntiLeechPolicy,
    pub peer_contributions: BTreeMap<String, ContributionStats>,
}

impl FederatedNode {
    pub fn new(
        node_id: &str,
        trusted_validators: Vec<DualPublicKey>,
        trusted_abuse_authorities: Vec<DualPublicKey>,
    ) -> Self {
        Self {
            node_id: node_id.to_string(),
            ledger: Ledger::new(trusted_validators, trusted_abuse_authorities),
            peers: Vec::new(),
            peer_directory: BTreeMap::new(),
            anti_leech: AntiLeechPolicy::default(),
            peer_contributions: BTreeMap::new(),
        }
    }

    pub fn add_peer(&mut self, peer_id: &str) {
        if !self.peers.iter().any(|p| p == peer_id) {
            self.peers.push(peer_id.to_string());
        }
    }

    /// Bootstraps peers from a cryptographically verified SignedSeedList (Ed25519 + PQ WOTS+).
    pub fn bootstrap_from_seed_list(
        &mut self,
        seed_list: &SignedSeedList,
        trusted_authority: &DualPublicKey,
        now_unix: u64,
    ) -> Result<usize, String> {
        seed_list.verify(trusted_authority, now_unix)?;
        let mut added = 0usize;
        for seed in &seed_list.seeds {
            if seed.node_id != self.node_id {
                self.add_peer(&seed.node_id);
                if self
                    .peer_directory
                    .insert(seed.node_id.clone(), seed.clone())
                    .is_none()
                {
                    added += 1;
                }
            }
        }
        Ok(added)
    }

    /// Peer-Exchange (PEX) discovery: merges verified known peers advertised by a connected peer.
    pub fn peer_exchange_from(&mut self, peer: &FederatedNode) -> usize {
        let mut discovered = 0usize;
        for (id, info) in &peer.peer_directory {
            if id != &self.node_id && !self.peer_directory.contains_key(id) {
                self.add_peer(id);
                self.peer_directory.insert(id.clone(), info.clone());
                discovered += 1;
            }
        }
        discovered
    }

    pub fn record_peer_activity(&mut self, peer_id: &str, contributed: u64, consumed: u64) {
        let entry = self
            .peer_contributions
            .entry(peer_id.to_string())
            .or_default();
        entry.contributed_units += contributed;
        entry.consumed_units += consumed;
    }

    pub fn check_peer_contribution_ratio(&self, peer_id: &str) -> Result<(), String> {
        let stats = self
            .peer_contributions
            .get(peer_id)
            .cloned()
            .unwrap_or_default();
        self.anti_leech.check_standing(peer_id, &stats)
    }

    /// Synchronizes from another self-hosted federated node using longest valid signed chain
    /// fork-choice (with deterministic tip-hash tiebreak). Invalid or tampered chains are rejected.
    /// Also enforces anti-leech ratio checks on the requesting peer if serving full-peer sync.
    pub fn sync_from(&mut self, peer: &FederatedNode) -> Result<bool, String> {
        peer.check_peer_contribution_ratio(&self.node_id)?;

        // Verify candidate chain from genesis before adopting!
        let mut candidate = Ledger::new(
            self.ledger.trusted_validators.clone(),
            self.ledger.state.trusted_abuse_authorities.clone(),
        );
        for blk in &peer.ledger.blocks {
            candidate
                .apply_block(blk.clone())
                .map_err(|e| e.to_string())?;
        }

        let peer_h = candidate.height();
        let my_h = self.ledger.height();
        let should_adopt = peer_h > my_h
            || (peer_h == my_h && peer_h > 0 && candidate.tip_hash() < self.ledger.tip_hash());

        if should_adopt {
            self.ledger = candidate;
            return Ok(true);
        }
        Ok(false)
    }

    pub fn receive_gossip_block(&mut self, block: Block) -> Result<(), String> {
        self.ledger.apply_block(block).map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::LedgerTx;

    #[test]
    fn signed_seed_list_pex_anti_leech_and_voluntary_snapshot_pinning() {
        let mut bootstrap_auth = DualKeypair::generate();
        let mut val_kp = DualKeypair::generate();
        let seed_a = SeedPeer {
            node_id: "seed-a".into(),
            vpqn_addr: "seeda.vpqn".into(),
            endpoint: "127.0.0.1:9001".into(),
            pub_key: val_kp.public_key(),
        };
        let seed_b = SeedPeer {
            node_id: "seed-b".into(),
            vpqn_addr: "seedb.vpqn".into(),
            endpoint: "127.0.0.1:9002".into(),
            pub_key: DualKeypair::generate().public_key(),
        };

        let sl = SignedSeedList::sign_new(1, 1000, 5000, vec![seed_a, seed_b], &mut bootstrap_auth)
            .unwrap();
        let mut node_x = FederatedNode::new("node-x", vec![val_kp.public_key()], vec![]);
        let mut node_y = FederatedNode::new("node-y", vec![val_kp.public_key()], vec![]);

        // Valid signed seed list bootstraps node_x; forged authority or expired list fails closed!
        let wrong_auth = DualKeypair::generate().public_key();
        assert!(node_x
            .bootstrap_from_seed_list(&sl, &wrong_auth, 2000)
            .is_err());
        assert!(node_x
            .bootstrap_from_seed_list(&sl, &bootstrap_auth.public_key(), 9999)
            .is_err());
        assert_eq!(
            node_x
                .bootstrap_from_seed_list(&sl, &bootstrap_auth.public_key(), 2000)
                .unwrap(),
            2
        );

        // Peer-exchange (PEX) shares discovered peers from node_x to node_y!
        assert_eq!(node_y.peer_exchange_from(&node_x), 2);
        assert!(node_y.peer_directory.contains_key("seed-a"));

        // Anti-leech tit-for-tat: free-rider consuming 1000 units while contributing 100 (10% < 50%) is rejected!
        node_x.record_peer_activity("node-y", 100, 1000);
        assert!(node_x.check_peer_contribution_ratio("node-y").is_err());
        // Once node-y contributes 500 more units (600/1000 = 60% >= 50%), sync is allowed!
        node_x.record_peer_activity("node-y", 500, 0);
        assert!(node_x.check_peer_contribution_ratio("node-y").is_ok());

        // Voluntary SnapshotPinBackend: unauthorized backend MUST refuse planting; authorized backend mirrors & restores encrypted chunk!
        let _ = node_x
            .ledger
            .mine_block(
                "node-x",
                &mut val_kp,
                2000,
                vec![LedgerTx::TestnetFaucet {
                    account_id: "alice".into(),
                    amount_microcredits: 5_000,
                }],
            )
            .unwrap();
        let mut enc_key = [0u8; 32];
        OsRng.fill_bytes(&mut enc_key);
        let chunk = export_encrypted_snapshot_chunk(&node_x.ledger, 1, 1, &enc_key).unwrap();
        assert!(!String::from_utf8_lossy(&chunk.ciphertext).contains("alice"));

        let mut unauthorized = VoluntaryPinStore::new("ipfs-unapproved", false);
        assert!(unauthorized.pin_chunk(chunk.clone()).is_err());

        let mut authorized_ipfs = VoluntaryPinStore::new("ipfs-operator-node", true);
        let cid = authorized_ipfs.pin_chunk(chunk).unwrap();
        let fetched = authorized_ipfs.fetch_chunk(&cid).unwrap();
        let restored = restore_encrypted_snapshot_chunk(&fetched, &enc_key).unwrap();
        assert_eq!(restored.len(), 1);
        assert_eq!(restored[0].hash(), node_x.ledger.tip_hash());
    }
}
