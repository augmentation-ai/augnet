//! Micro-settlement receipts (Proof-of-Relay & Proof-of-Compute), Signed Transfers,
//! atomic multi-recipient Provenance Royalty Splits (bps summing to 10,000),
//! signed Publisher Bonds, and Abuse Slashing.
//!
//! All canonical signing preimages use 4-byte big-endian (u32) length prefixes on
//! variable-length strings and slices to prevent boundary-collision forgery.

use serde::{Deserialize, Serialize};

use crate::pq_sig::{verify_dual_signature, DualKeypair, DualPublicKey, DualSignature};
use crate::stealth::{OneTimeStealthOutput, PedersenCommitment};

/// Appends a u32 big-endian length prefix followed by raw bytes.
pub fn write_len_bytes(out: &mut Vec<u8>, data: &[u8]) {
    let len = u32::try_from(data.len()).expect("canonical field exceeds u32::MAX");
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(data);
}

/// Appends a u32 big-endian byte length prefix followed by UTF-8 bytes.
pub fn write_len_str(out: &mut Vec<u8>, s: &str) {
    write_len_bytes(out, s.as_bytes());
}

/// Dual-rail settlement accounting.
/// Strictly isolated local/federated testnet + prepaid fiat usage metering (ZERO public token sale/ICO).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SettlementRail {
    /// Rail A: Prepaid fiat-backed Usage Credits (non-speculative usage metering).
    FiatUsageCredits,
    /// Rail B: Peer-earned decentralized testnet micro-credits (strictly testnet chain_id).
    TestnetCredits,
}

impl SettlementRail {
    pub fn tag(self) -> u8 {
        match self {
            SettlementRail::FiatUsageCredits => 1,
            SettlementRail::TestnetCredits => 2,
        }
    }
}

/// One recipient in a native atomic multi-recipient Provenance Royalty Split.
/// All `bps` values across a split list MUST sum strictly to 10,000 (100.00%).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoyaltySplit {
    pub recipient_id: String,
    pub recipient_stealth: OneTimeStealthOutput,
    pub role: String, // e.g. "primary_creator", "upstream_provenance", "relay_fee"
    pub bps: u16,     // basis points (10_000 = 100%)
    pub provenance_hash: Option<String>,
}

/// Validates that splits sum to exactly 10,000 bps and computes exact microcredit
/// allocations with zero rounding loss (remainder allocated deterministically to index 0).
pub fn allocate_royalty_splits(
    total_microcredits: u64,
    splits: &[RoyaltySplit],
) -> Result<Vec<(usize, u64)>, String> {
    if splits.is_empty() {
        return Err("royalty: splits[] must not be empty".into());
    }
    let mut sum_bps: u32 = 0;
    for s in splits {
        if s.bps == 0 {
            return Err(format!(
                "royalty: split for {} must have bps > 0",
                s.recipient_id
            ));
        }
        sum_bps += s.bps as u32;
    }
    if sum_bps != 10_000 {
        return Err(format!(
            "royalty: splits[] bps sum to {}, must equal 10000",
            sum_bps
        ));
    }

    let mut allocated = Vec::with_capacity(splits.len());
    let mut distributed: u64 = 0;
    for (i, s) in splits.iter().enumerate() {
        let share = ((total_microcredits as u128 * s.bps as u128) / 10_000u128) as u64;
        allocated.push((i, share));
        distributed += share;
    }
    let remainder = total_microcredits.saturating_sub(distributed);
    if remainder > 0 {
        allocated[0].1 += remainder;
    }
    Ok(allocated)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofOfRelayReceipt {
    pub circuit_id_hash: [u8; 32],
    pub relay_id: String,
    pub relay_stealth: OneTimeStealthOutput,
    pub cells_relayed: u64,
    pub bytes_relayed: u64,
    pub epoch: u64,
    pub amount_microcredits: u64,
    pub commitment: PedersenCommitment,
    pub rail: SettlementRail,
    pub nullifier: [u8; 32],
    pub payer_id: String,
    pub payer_pub: DualPublicKey,
    pub payer_sig: DualSignature,
}

impl ProofOfRelayReceipt {
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"vpqn-por-receipt-v2\0");
        out.extend_from_slice(&self.circuit_id_hash);
        write_len_str(&mut out, &self.relay_id);
        out.extend_from_slice(&self.relay_stealth.ephemeral_pub);
        out.extend_from_slice(&self.relay_stealth.one_time_pub);
        out.extend_from_slice(&self.cells_relayed.to_be_bytes());
        out.extend_from_slice(&self.bytes_relayed.to_be_bytes());
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.extend_from_slice(&self.amount_microcredits.to_be_bytes());
        out.extend_from_slice(&self.commitment.point);
        out.push(self.rail.tag());
        out.extend_from_slice(&self.nullifier);
        write_len_str(&mut out, &self.payer_id);
        out
    }

    pub fn sign_new(
        mut draft: ProofOfRelayReceipt,
        payer_kp: &mut DualKeypair,
    ) -> Result<Self, String> {
        draft.payer_pub = payer_kp.public_key();
        if draft.payer_id.is_empty() {
            draft.payer_id = draft.payer_pub.account_id();
        }
        let msg = draft.canonical_bytes();
        draft.payer_sig = payer_kp.sign(&msg)?;
        Ok(draft)
    }

    pub fn verify(&self) -> Result<(), String> {
        if self.cells_relayed == 0 || self.bytes_relayed == 0 || self.amount_microcredits == 0 {
            return Err("por: cells, bytes, and amount must be positive".into());
        }
        if self.payer_id != self.payer_pub.account_id() {
            return Err("por: payer_id is not cryptographically bound to payer_pub".into());
        }
        verify_dual_signature(&self.payer_pub, &self.canonical_bytes(), &self.payer_sig)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofOfComputeReceipt {
    pub service_vpqn_addr: String,
    pub tool_name: String,
    pub request_hash: [u8; 32],
    pub response_hash: [u8; 32],
    pub compute_units: u64,
    pub amount_microcredits: u64,
    pub commitment: PedersenCommitment,
    pub rail: SettlementRail,
    pub royalty_splits: Vec<RoyaltySplit>,
    pub nullifier: [u8; 32],
    pub payer_id: String,
    pub payer_pub: DualPublicKey,
    pub payer_sig: DualSignature,
}

impl ProofOfComputeReceipt {
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"vpqn-poc-receipt-v2\0");
        write_len_str(&mut out, &self.service_vpqn_addr);
        write_len_str(&mut out, &self.tool_name);
        out.extend_from_slice(&self.request_hash);
        out.extend_from_slice(&self.response_hash);
        out.extend_from_slice(&self.compute_units.to_be_bytes());
        out.extend_from_slice(&self.amount_microcredits.to_be_bytes());
        out.extend_from_slice(&self.commitment.point);
        out.push(self.rail.tag());
        let split_count = u32::try_from(self.royalty_splits.len()).expect("too many splits");
        out.extend_from_slice(&split_count.to_be_bytes());
        for sp in &self.royalty_splits {
            write_len_str(&mut out, &sp.recipient_id);
            write_len_str(&mut out, &sp.role);
            out.extend_from_slice(&sp.recipient_stealth.ephemeral_pub);
            out.extend_from_slice(&sp.recipient_stealth.one_time_pub);
            out.extend_from_slice(&sp.bps.to_be_bytes());
            match &sp.provenance_hash {
                Some(h) => {
                    out.push(1);
                    write_len_str(&mut out, h);
                }
                None => out.push(0),
            }
        }
        out.extend_from_slice(&self.nullifier);
        write_len_str(&mut out, &self.payer_id);
        out
    }

    pub fn sign_new(
        mut draft: ProofOfComputeReceipt,
        payer_kp: &mut DualKeypair,
    ) -> Result<Self, String> {
        let _ = allocate_royalty_splits(draft.amount_microcredits, &draft.royalty_splits)?;
        draft.payer_pub = payer_kp.public_key();
        if draft.payer_id.is_empty() {
            draft.payer_id = draft.payer_pub.account_id();
        }
        let msg = draft.canonical_bytes();
        draft.payer_sig = payer_kp.sign(&msg)?;
        Ok(draft)
    }

    pub fn verify(&self) -> Result<(), String> {
        if self.compute_units == 0 || self.amount_microcredits == 0 {
            return Err("poc: compute_units and amount must be positive".into());
        }
        if self.payer_id != self.payer_pub.account_id() {
            return Err("poc: payer_id is not cryptographically bound to payer_pub".into());
        }
        let _ = allocate_royalty_splits(self.amount_microcredits, &self.royalty_splits)?;
        verify_dual_signature(&self.payer_pub, &self.canonical_bytes(), &self.payer_sig)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedTransfer {
    pub from_id: String,
    pub to_id: String,
    pub amount_microcredits: u64,
    pub rail: SettlementRail,
    pub nonce: u64,
    pub nullifier: [u8; 32],
    pub sender_pub: DualPublicKey,
    pub sender_sig: DualSignature,
}

impl SignedTransfer {
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"vpqn-transfer-v1\0");
        write_len_str(&mut out, &self.from_id);
        write_len_str(&mut out, &self.to_id);
        out.extend_from_slice(&self.amount_microcredits.to_be_bytes());
        out.push(self.rail.tag());
        out.extend_from_slice(&self.nonce.to_be_bytes());
        out.extend_from_slice(&self.nullifier);
        out
    }

    pub fn sign_new(
        to_id: String,
        amount_microcredits: u64,
        rail: SettlementRail,
        nonce: u64,
        nullifier: [u8; 32],
        sender_kp: &mut DualKeypair,
    ) -> Result<Self, String> {
        let sender_pub = sender_kp.public_key();
        let from_id = sender_pub.account_id();
        let mut tx = Self {
            from_id,
            to_id,
            amount_microcredits,
            rail,
            nonce,
            nullifier,
            sender_pub,
            sender_sig: DualSignature {
                ed25519_sig: vec![],
                pq_leaf_index: 0,
                pq_wots_sig: vec![],
                pq_auth_path: vec![],
            },
        };
        let msg = tx.canonical_bytes();
        tx.sender_sig = sender_kp.sign(&msg)?;
        Ok(tx)
    }

    pub fn verify(&self) -> Result<(), String> {
        if self.amount_microcredits == 0 {
            return Err("transfer: amount must be positive".into());
        }
        if self.to_id.trim().is_empty() {
            return Err("transfer: recipient to_id required".into());
        }
        if self.from_id != self.sender_pub.account_id() {
            return Err("transfer: from_id is not cryptographically bound to sender_pub".into());
        }
        verify_dual_signature(&self.sender_pub, &self.canonical_bytes(), &self.sender_sig)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublisherBondDeposit {
    pub bond_id: String,
    pub service_vpqn_addr: String,
    pub publisher_id: String,
    pub amount_microcredits: u64,
    pub rail: SettlementRail,
    pub publisher_pub: DualPublicKey,
    pub publisher_sig: DualSignature,
}

impl PublisherBondDeposit {
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"vpqn-bond-deposit-v2\0");
        write_len_str(&mut out, &self.bond_id);
        write_len_str(&mut out, &self.service_vpqn_addr);
        write_len_str(&mut out, &self.publisher_id);
        out.extend_from_slice(&self.amount_microcredits.to_be_bytes());
        out.push(self.rail.tag());
        out
    }

    pub fn sign_new(
        bond_id: String,
        service_vpqn_addr: String,
        amount_microcredits: u64,
        rail: SettlementRail,
        publisher_kp: &mut DualKeypair,
    ) -> Result<Self, String> {
        let publisher_pub = publisher_kp.public_key();
        let publisher_id = publisher_pub.account_id();
        let mut dep = Self {
            bond_id,
            service_vpqn_addr,
            publisher_id,
            amount_microcredits,
            rail,
            publisher_pub,
            publisher_sig: DualSignature {
                ed25519_sig: vec![],
                pq_leaf_index: 0,
                pq_wots_sig: vec![],
                pq_auth_path: vec![],
            },
        };
        let msg = dep.canonical_bytes();
        dep.publisher_sig = publisher_kp.sign(&msg)?;
        Ok(dep)
    }

    pub fn verify(&self) -> Result<(), String> {
        if self.amount_microcredits == 0 || self.bond_id.trim().is_empty() {
            return Err("bond: invalid deposit".into());
        }
        if self.publisher_id != self.publisher_pub.account_id() {
            return Err(
                "bond: publisher_id is not cryptographically bound to publisher_pub".into(),
            );
        }
        verify_dual_signature(
            &self.publisher_pub,
            &self.canonical_bytes(),
            &self.publisher_sig,
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AbuseRevocationSlash {
    pub bond_id: String,
    pub revoked_vpqn_addr: String,
    pub reason_code: String, // e.g. "CSAM_ZERO_TOLERANCE"
    pub revoked_at_unix: u64,
    pub escrow_report_ref: Option<String>,
    pub authority_pub: DualPublicKey,
    pub authority_sig: DualSignature,
}

impl AbuseRevocationSlash {
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"vpqn-abuse-slash-v2\0");
        write_len_str(&mut out, &self.bond_id);
        write_len_str(&mut out, &self.revoked_vpqn_addr);
        write_len_str(&mut out, &self.reason_code);
        out.extend_from_slice(&self.revoked_at_unix.to_be_bytes());
        match &self.escrow_report_ref {
            Some(r) => {
                out.push(1);
                write_len_str(&mut out, r);
            }
            None => out.push(0),
        }
        out
    }

    pub fn sign_new(
        mut draft: AbuseRevocationSlash,
        authority_kp: &mut DualKeypair,
    ) -> Result<Self, String> {
        draft.authority_pub = authority_kp.public_key();
        let msg = draft.canonical_bytes();
        draft.authority_sig = authority_kp.sign(&msg)?;
        Ok(draft)
    }

    pub fn verify(&self) -> Result<(), String> {
        verify_dual_signature(
            &self.authority_pub,
            &self.canonical_bytes(),
            &self.authority_sig,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stealth::{derive_one_time_output, StealthKeypair};

    #[test]
    fn royalty_splits_enforce_exact_10000_bps_and_zero_rounding_loss() {
        let k1 = StealthKeypair::generate();
        let k2 = StealthKeypair::generate();
        let k3 = StealthKeypair::generate();
        let splits = vec![
            RoyaltySplit {
                recipient_id: "creator".into(),
                recipient_stealth: derive_one_time_output(&k1.public_address()).unwrap(),
                role: "primary_creator".into(),
                bps: 7000,
                provenance_hash: Some("blake3:orig-art".into()),
            },
            RoyaltySplit {
                recipient_id: "upstream-dataset".into(),
                recipient_stealth: derive_one_time_output(&k2.public_address()).unwrap(),
                role: "upstream_provenance".into(),
                bps: 2500,
                provenance_hash: Some("blake3:parent-dag".into()),
            },
            RoyaltySplit {
                recipient_id: "relay-pool".into(),
                recipient_stealth: derive_one_time_output(&k3.public_address()).unwrap(),
                role: "relay_fee".into(),
                bps: 500,
                provenance_hash: None,
            },
        ];

        let alloc = allocate_royalty_splits(1001, &splits).unwrap();
        let sum: u64 = alloc.iter().map(|(_, amt)| *amt).sum();
        assert_eq!(sum, 1001);
        assert_eq!(alloc[0].1, 701); // 700 + 1 remainder
        assert_eq!(alloc[1].1, 250);
        assert_eq!(alloc[2].1, 50);

        // Sum != 10000 MUST fail!
        let mut bad = splits.clone();
        bad[2].bps = 499;
        assert!(allocate_royalty_splits(1001, &bad).is_err());
    }

    #[test]
    fn length_prefixed_canonical_preimages_prevent_boundary_collisions() {
        let kp = DualKeypair::generate();
        let sk = StealthKeypair::generate();
        let st = derive_one_time_output(&sk.public_address()).unwrap();
        let empty_sig = DualSignature {
            ed25519_sig: vec![],
            pq_leaf_index: 0,
            pq_wots_sig: vec![],
            pq_auth_path: vec![],
        };
        let r1 = ProofOfRelayReceipt {
            circuit_id_hash: [1u8; 32],
            relay_id: "ab".into(),
            relay_stealth: st.clone(),
            cells_relayed: 1,
            bytes_relayed: 4096,
            epoch: 1,
            amount_microcredits: 10,
            commitment: PedersenCommitment { point: [2u8; 32] },
            rail: SettlementRail::TestnetCredits,
            nullifier: [3u8; 32],
            payer_id: "c".into(),
            payer_pub: kp.public_key(),
            payer_sig: empty_sig.clone(),
        };
        let mut r2 = r1.clone();
        r2.relay_id = "a".into();
        r2.payer_id = "bc".into();
        assert_ne!(r1.canonical_bytes(), r2.canonical_bytes());
    }
}
