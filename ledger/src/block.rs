//! Append-only hash-chained BLAKE3 Merkle blocks with dual Ed25519 + PQ WOTS+ validator signatures.

use blake3::Hasher;
use serde::{Deserialize, Serialize};

use crate::escrow::ThresholdEscrowRecord;
use crate::htlc::HtlcContract;
use crate::merkle::{compute_root, hash_leaf};
use crate::pq_sig::{verify_dual_signature, DualKeypair, DualPublicKey, DualSignature};
use crate::receipts::{
    AbuseRevocationSlash, ProofOfComputeReceipt, ProofOfRelayReceipt, PublisherBondDeposit,
    SignedTransfer,
};

pub const TESTNET_CHAIN_ID: &str = "augnet-testnet-v1";
pub const MAINNET_ENABLED: bool = false;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum LedgerTx {
    /// Mint prepaid Fiat Usage Credits backed by an off-chain billing voucher (non-speculative).
    MintFiatUsageCredits {
        account_id: String,
        voucher_ref: String,
        amount_microcredits: u64,
    },
    /// Testnet faucet / genesis allocation (strictly testnet_credits only).
    TestnetFaucet {
        account_id: String,
        amount_microcredits: u64,
    },
    /// Signed Proof-of-Relay micro-settlement receipt.
    SettleProofOfRelay(ProofOfRelayReceipt),
    /// Signed Proof-of-Compute micro-settlement receipt with atomic multi-recipient provenance royalty splits.
    SettleProofOfCompute(ProofOfComputeReceipt),
    /// Lock a revocable publisher bond for hosted public *.vpqn directory publishing.
    DepositPublisherBond(PublisherBondDeposit),
    /// Execute fail-closed AbuseRevocationCert bond slashing (+ optional threshold LE escrow record).
    SlashAbusiveBond {
        slash: AbuseRevocationSlash,
        escrow: Option<ThresholdEscrowRecord>,
    },
    /// Lock an HTLC atomic swap (QuantNet testnet credits <-> Bitcoin/Lightning testnet or Fiat voucher).
    HtlcLock(HtlcContract),
    /// Claim a locked HTLC by revealing its SHA-256 preimage.
    HtlcClaim { swap_id: String, preimage: [u8; 32] },
    /// Refund an expired HTLC after timelock_height.
    HtlcRefund { swap_id: String },
    /// Signed dual-rail transfer (non-zero amount, sender DualKeypair signature + nullifier replay guard).
    Transfer(SignedTransfer),
}

impl LedgerTx {
    pub fn leaf_hash(&self) -> [u8; 32] {
        let encoded = serde_json::to_vec(self).expect("serialize tx");
        hash_leaf(&encoded)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockHeader {
    pub chain_id: String,
    pub height: u64,
    pub prev_hash: [u8; 32],
    pub merkle_root: [u8; 32],
    pub state_root: [u8; 32],
    pub timestamp_unix: u64,
    pub validator_id: String,
    pub validator_pub: DualPublicKey,
}

impl BlockHeader {
    pub fn header_hash(&self) -> [u8; 32] {
        let mut h = Hasher::new();
        h.update(b"vpqn-block-header-v1\0");
        h.update(self.chain_id.as_bytes());
        h.update(&self.height.to_be_bytes());
        h.update(&self.prev_hash);
        h.update(&self.merkle_root);
        h.update(&self.state_root);
        h.update(&self.timestamp_unix.to_be_bytes());
        h.update(self.validator_id.as_bytes());
        h.update(&self.validator_pub.ed25519_pub);
        h.update(&self.validator_pub.pq_merkle_root);
        *h.finalize().as_bytes()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Block {
    pub header: BlockHeader,
    pub validator_sig: DualSignature,
    pub txs: Vec<LedgerTx>,
}

impl Block {
    pub fn seal(
        height: u64,
        prev_hash: [u8; 32],
        state_root: [u8; 32],
        timestamp_unix: u64,
        validator_id: &str,
        validator_kp: &mut DualKeypair,
        txs: Vec<LedgerTx>,
    ) -> Result<Self, String> {
        let leaves: Vec<[u8; 32]> = txs.iter().map(|t| t.leaf_hash()).collect();
        let merkle_root = compute_root(&leaves);
        let header = BlockHeader {
            chain_id: TESTNET_CHAIN_ID.to_string(),
            height,
            prev_hash,
            merkle_root,
            state_root,
            timestamp_unix,
            validator_id: validator_id.to_string(),
            validator_pub: validator_kp.public_key(),
        };
        let hh = header.header_hash();
        let validator_sig = validator_kp.sign(&hh)?;
        Ok(Self {
            header,
            validator_sig,
            txs,
        })
    }

    pub fn hash(&self) -> [u8; 32] {
        self.header.header_hash()
    }

    pub fn verify_structure_and_sig(&self) -> Result<(), String> {
        if self.header.chain_id != TESTNET_CHAIN_ID || MAINNET_ENABLED {
            return Err(format!(
                "block: invalid chain_id {} (testnet only)",
                self.header.chain_id
            ));
        }
        let leaves: Vec<[u8; 32]> = self.txs.iter().map(|t| t.leaf_hash()).collect();
        let expected_root = compute_root(&leaves);
        if expected_root != self.header.merkle_root {
            return Err("block: Merkle root mismatch (tampered transactions)".into());
        }
        verify_dual_signature(
            &self.header.validator_pub,
            &self.hash(),
            &self.validator_sig,
        )
    }
}
