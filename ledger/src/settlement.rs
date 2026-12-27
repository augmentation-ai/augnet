//! Dual-rail confidential micro-settlement ledger state machine with:
//! - Cryptographic signer-to-account binding (`account_id == signer_pub.account_id()`)
//! - Signed dual-rail transfers with non-zero enforcement and nullifier replay protection
//! - Checked `u64` arithmetic returning typed `LedgerError::Overflow`
//! - Full deterministic `compute_state_root()` hashing balances, `spent_nullifiers`, `bonds`, `htlcs`, `slashed_pool_microcredits`, and `escrow_records`

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use blake3::Hasher;
use serde::{Deserialize, Serialize};

use crate::block::{Block, LedgerTx, TESTNET_CHAIN_ID};
use crate::escrow::ThresholdEscrowRecord;
use crate::htlc::{HtlcContract, HtlcStatus};
use crate::pq_sig::{DualKeypair, DualPublicKey};
use crate::receipts::{allocate_royalty_splits, SettlementRail};
use crate::stealth::OneTimeStealthOutput;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LedgerError {
    Overflow(String),
    InvalidTx(String),
}

impl fmt::Display for LedgerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LedgerError::Overflow(msg) => write!(f, "Overflow: {msg}"),
            LedgerError::InvalidTx(msg) => write!(f, "{msg}"),
        }
    }
}

impl std::error::Error for LedgerError {}

impl From<String> for LedgerError {
    fn from(s: String) -> Self {
        LedgerError::InvalidTx(s)
    }
}

impl From<&str> for LedgerError {
    fn from(s: &str) -> Self {
        LedgerError::InvalidTx(s.to_string())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BondRecord {
    pub bond_id: String,
    pub service_vpqn_addr: String,
    pub publisher_id: String,
    pub amount_microcredits: u64,
    pub rail: SettlementRail,
    pub slashed: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StealthCreditEntry {
    pub output: OneTimeStealthOutput,
    pub amount_microcredits: u64,
    pub rail: SettlementRail,
    pub tag: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct LedgerState {
    pub fiat_balances: BTreeMap<String, u64>,
    pub testnet_balances: BTreeMap<String, u64>,
    pub stealth_outputs: Vec<StealthCreditEntry>,
    pub spent_nullifiers: BTreeSet<[u8; 32]>,
    pub bonds: BTreeMap<String, BondRecord>,
    pub slashed_pool_microcredits: u64,
    pub htlcs: BTreeMap<String, HtlcContract>,
    pub escrow_records: Vec<ThresholdEscrowRecord>,
    pub trusted_abuse_authorities: Vec<DualPublicKey>,
    pub height: u64,
}

impl LedgerState {
    pub fn balance(&self, account_id: &str, rail: SettlementRail) -> u64 {
        match rail {
            SettlementRail::FiatUsageCredits => *self.fiat_balances.get(account_id).unwrap_or(&0),
            SettlementRail::TestnetCredits => *self.testnet_balances.get(account_id).unwrap_or(&0),
        }
    }

    fn debit(
        &mut self,
        account_id: &str,
        rail: SettlementRail,
        amount: u64,
    ) -> Result<(), LedgerError> {
        let map = match rail {
            SettlementRail::FiatUsageCredits => &mut self.fiat_balances,
            SettlementRail::TestnetCredits => &mut self.testnet_balances,
        };
        let cur = *map.get(account_id).unwrap_or(&0);
        let next = cur.checked_sub(amount).ok_or_else(|| {
            LedgerError::InvalidTx(format!(
                "settlement: insufficient {:?} balance for {} (have {}, need {})",
                rail, account_id, cur, amount
            ))
        })?;
        map.insert(account_id.to_string(), next);
        Ok(())
    }

    fn credit(
        &mut self,
        account_id: &str,
        rail: SettlementRail,
        amount: u64,
    ) -> Result<(), LedgerError> {
        let map = match rail {
            SettlementRail::FiatUsageCredits => &mut self.fiat_balances,
            SettlementRail::TestnetCredits => &mut self.testnet_balances,
        };
        let cur = *map.get(account_id).unwrap_or(&0);
        let next = cur.checked_add(amount).ok_or_else(|| {
            LedgerError::Overflow(format!("credit balance overflow for {account_id}"))
        })?;
        map.insert(account_id.to_string(), next);
        Ok(())
    }

    /// Computes a full deterministic BLAKE3 state root committing to ALL balances,
    /// the entire `spent_nullifiers` BTreeSet, all `bonds`, all `htlcs`, `slashed_pool_microcredits`,
    /// and all public `escrow_records`.
    pub fn compute_state_root(&self) -> [u8; 32] {
        let mut h = Hasher::new();
        h.update(b"vpqn-state-root-v3\0");
        h.update(TESTNET_CHAIN_ID.as_bytes());
        h.update(&self.height.to_be_bytes());
        let encoded = serde_json::to_vec(&(
            &self.fiat_balances,
            &self.testnet_balances,
            &self.spent_nullifiers,
            &self.bonds,
            &self.htlcs,
            &self.slashed_pool_microcredits,
            &self.escrow_records,
        ))
        .expect("serialize full deterministic state");
        h.update(&encoded);
        *h.finalize().as_bytes()
    }

    pub fn apply_tx(&mut self, tx: &LedgerTx, block_height: u64) -> Result<(), LedgerError> {
        match tx {
            LedgerTx::MintFiatUsageCredits {
                account_id,
                voucher_ref,
                amount_microcredits,
            } => {
                if voucher_ref.trim().is_empty() || *amount_microcredits == 0 {
                    return Err("settlement: invalid fiat usage credit voucher".into());
                }
                self.credit(
                    account_id,
                    SettlementRail::FiatUsageCredits,
                    *amount_microcredits,
                )
            }
            LedgerTx::TestnetFaucet {
                account_id,
                amount_microcredits,
            } => {
                if *amount_microcredits == 0 {
                    return Err("settlement: faucet amount must be positive".into());
                }
                self.credit(
                    account_id,
                    SettlementRail::TestnetCredits,
                    *amount_microcredits,
                )
            }
            LedgerTx::SettleProofOfRelay(por) => {
                por.verify()?;
                if self.spent_nullifiers.contains(&por.nullifier) {
                    return Err("settlement: duplicate PoR nullifier (double-spend blocked)".into());
                }
                self.debit(&por.payer_id, por.rail, por.amount_microcredits)?;
                self.credit(&por.relay_id, por.rail, por.amount_microcredits)?;
                self.stealth_outputs.push(StealthCreditEntry {
                    output: por.relay_stealth.clone(),
                    amount_microcredits: por.amount_microcredits,
                    rail: por.rail,
                    tag: format!("por:{}", por.relay_id),
                });
                self.spent_nullifiers.insert(por.nullifier);
                Ok(())
            }
            LedgerTx::SettleProofOfCompute(poc) => {
                poc.verify()?;
                if self.spent_nullifiers.contains(&poc.nullifier) {
                    return Err("settlement: duplicate PoC nullifier (double-spend blocked)".into());
                }
                let allocations =
                    allocate_royalty_splits(poc.amount_microcredits, &poc.royalty_splits)?;
                self.debit(&poc.payer_id, poc.rail, poc.amount_microcredits)?;
                for (idx, share_amt) in allocations {
                    let sp = &poc.royalty_splits[idx];
                    self.credit(&sp.recipient_id, poc.rail, share_amt)?;
                    self.stealth_outputs.push(StealthCreditEntry {
                        output: sp.recipient_stealth.clone(),
                        amount_microcredits: share_amt,
                        rail: poc.rail,
                        tag: format!("poc:{}:{}", poc.tool_name, sp.role),
                    });
                }
                self.spent_nullifiers.insert(poc.nullifier);
                Ok(())
            }
            LedgerTx::DepositPublisherBond(dep) => {
                dep.verify()?;
                if self.bonds.contains_key(&dep.bond_id) {
                    return Err(format!("bond: {} already exists", dep.bond_id).into());
                }
                self.debit(&dep.publisher_id, dep.rail, dep.amount_microcredits)?;
                self.bonds.insert(
                    dep.bond_id.clone(),
                    BondRecord {
                        bond_id: dep.bond_id.clone(),
                        service_vpqn_addr: dep.service_vpqn_addr.clone(),
                        publisher_id: dep.publisher_id.clone(),
                        amount_microcredits: dep.amount_microcredits,
                        rail: dep.rail,
                        slashed: false,
                    },
                );
                Ok(())
            }
            LedgerTx::SlashAbusiveBond { slash, escrow } => {
                slash.verify()?;
                if !self
                    .trusted_abuse_authorities
                    .contains(&slash.authority_pub)
                {
                    return Err("slash: untrusted abuse revocation authority".into());
                }
                let bond = self.bonds.get_mut(&slash.bond_id).ok_or_else(|| {
                    LedgerError::InvalidTx(format!("slash: unknown bond {}", slash.bond_id))
                })?;
                if bond.slashed {
                    return Err(format!("slash: bond {} already slashed", slash.bond_id).into());
                }
                if bond.service_vpqn_addr != slash.revoked_vpqn_addr {
                    return Err("slash: bond service address mismatch".into());
                }
                let next_pool = self
                    .slashed_pool_microcredits
                    .checked_add(bond.amount_microcredits)
                    .ok_or_else(|| {
                        LedgerError::Overflow("slashed_pool_microcredits overflow".into())
                    })?;
                bond.slashed = true;
                self.slashed_pool_microcredits = next_pool;
                if let Some(esc) = escrow {
                    self.escrow_records.push(esc.clone());
                }
                Ok(())
            }
            LedgerTx::HtlcLock(contract) => {
                contract.validate_testnet_and_auth()?;
                if self.htlcs.contains_key(&contract.swap_id) {
                    return Err(format!("htlc: swap {} already exists", contract.swap_id).into());
                }
                self.debit(
                    &contract.sender_id,
                    contract.rail,
                    contract.amount_microcredits,
                )?;
                let mut c = contract.clone();
                c.status = HtlcStatus::Locked;
                self.htlcs.insert(c.swap_id.clone(), c);
                Ok(())
            }
            LedgerTx::HtlcClaim { swap_id, preimage } => {
                let c = self.htlcs.get_mut(swap_id).ok_or_else(|| {
                    LedgerError::InvalidTx(format!("htlc: unknown swap {swap_id}"))
                })?;
                c.verify_claim(preimage, block_height)?;
                let receiver_id = c.receiver_id.clone();
                let rail = c.rail;
                let amount = c.amount_microcredits;
                let stealth = c.receiver_stealth.clone();
                c.status = HtlcStatus::Claimed {
                    preimage: *preimage,
                };
                self.credit(&receiver_id, rail, amount)?;
                self.stealth_outputs.push(StealthCreditEntry {
                    output: stealth,
                    amount_microcredits: amount,
                    rail,
                    tag: format!("htlc-claim:{swap_id}"),
                });
                Ok(())
            }
            LedgerTx::HtlcRefund { swap_id } => {
                let c = self.htlcs.get_mut(swap_id).ok_or_else(|| {
                    LedgerError::InvalidTx(format!("htlc: unknown swap {swap_id}"))
                })?;
                c.verify_refund(block_height)?;
                let sender_id = c.sender_id.clone();
                let rail = c.rail;
                let amount = c.amount_microcredits;
                c.status = HtlcStatus::Refunded;
                self.credit(&sender_id, rail, amount)?;
                Ok(())
            }
            LedgerTx::Transfer(tx) => {
                tx.verify()?;
                if self.spent_nullifiers.contains(&tx.nullifier) {
                    return Err("settlement: duplicate transfer nullifier (replay blocked)".into());
                }
                self.debit(&tx.from_id, tx.rail, tx.amount_microcredits)?;
                self.credit(&tx.to_id, tx.rail, tx.amount_microcredits)?;
                self.spent_nullifiers.insert(tx.nullifier);
                Ok(())
            }
        }
    }
}

/// Append-only verifiable blockchain ledger instance.
#[derive(Clone, Debug)]
pub struct Ledger {
    pub state: LedgerState,
    pub blocks: Vec<Block>,
    pub trusted_validators: Vec<DualPublicKey>,
}

impl Ledger {
    pub fn new(
        trusted_validators: Vec<DualPublicKey>,
        trusted_abuse_authorities: Vec<DualPublicKey>,
    ) -> Self {
        let state = LedgerState {
            trusted_abuse_authorities,
            ..Default::default()
        };
        Self {
            state,
            blocks: Vec::new(),
            trusted_validators,
        }
    }

    pub fn tip_hash(&self) -> [u8; 32] {
        self.blocks.last().map(|b| b.hash()).unwrap_or([0u8; 32])
    }

    pub fn height(&self) -> u64 {
        self.blocks.len() as u64
    }

    /// Executes `txs` atomically against a clone of state, seals a signed Merkle block, and commits it.
    pub fn mine_block(
        &mut self,
        validator_id: &str,
        validator_kp: &mut DualKeypair,
        timestamp_unix: u64,
        txs: Vec<LedgerTx>,
    ) -> Result<Block, LedgerError> {
        let next_height = self.height() + 1;
        let mut next_state = self.state.clone();
        for tx in &txs {
            next_state.apply_tx(tx, next_height)?;
        }
        next_state.height = next_height;
        let state_root = next_state.compute_state_root();
        let block = Block::seal(
            next_height,
            self.tip_hash(),
            state_root,
            timestamp_unix,
            validator_id,
            validator_kp,
            txs,
        )?;
        self.apply_block(block.clone())?;
        Ok(block)
    }

    /// Verifies and appends an externally received block from a federated peer.
    pub fn apply_block(&mut self, block: Block) -> Result<(), LedgerError> {
        block.verify_structure_and_sig()?;
        if !self
            .trusted_validators
            .contains(&block.header.validator_pub)
        {
            return Err("ledger: block validator is not in federated validator set".into());
        }
        let expected_height = self.height() + 1;
        if block.header.height != expected_height {
            return Err(format!(
                "ledger: height mismatch (got {}, want {})",
                block.header.height, expected_height
            )
            .into());
        }
        if block.header.prev_hash != self.tip_hash() {
            return Err("ledger: prev_hash chain break".into());
        }
        let mut next_state = self.state.clone();
        for tx in &block.txs {
            next_state.apply_tx(tx, expected_height)?;
        }
        next_state.height = expected_height;
        if next_state.compute_state_root() != block.header.state_root {
            return Err("ledger: state_root mismatch".into());
        }
        self.state = next_state;
        self.blocks.push(block);
        Ok(())
    }

    /// Re-verifies the entire append-only chain from genesis (catching any tampered block/tx/sig).
    pub fn verify_full_chain(&self) -> Result<(), LedgerError> {
        let mut replay = Ledger::new(
            self.trusted_validators.clone(),
            self.state.trusted_abuse_authorities.clone(),
        );
        for b in &self.blocks {
            replay.apply_block(b.clone())?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::htlc::{sha256_hashlock, ExternalSwapRail};
    use crate::pq_sig::DualSignature;
    use crate::receipts::{
        AbuseRevocationSlash, ProofOfComputeReceipt, ProofOfRelayReceipt, PublisherBondDeposit,
        RoyaltySplit, SignedTransfer,
    };
    use crate::stealth::{derive_one_time_output, PedersenCommitment, StealthKeypair};

    #[test]
    fn cross_account_debit_rejected_across_all_tx_types() {
        let mut alice = DualKeypair::generate();
        let bob = DualKeypair::generate();
        let bob_acct = bob.public_key().account_id();

        let mut st = LedgerState::default();
        st.credit(&bob_acct, SettlementRail::TestnetCredits, 100_000)
            .unwrap();

        let sk = StealthKeypair::generate();
        let out = derive_one_time_output(&sk.public_address()).unwrap();
        let empty_sig = DualSignature {
            ed25519_sig: vec![],
            pq_leaf_index: 0,
            pq_wots_sig: vec![],
            pq_auth_path: vec![],
        };

        // 1. Alice tries to sign a ProofOfRelay debiting Bob's account!
        let forged_por = ProofOfRelayReceipt::sign_new(
            ProofOfRelayReceipt {
                circuit_id_hash: [1; 32],
                relay_id: "r1".into(),
                relay_stealth: out.clone(),
                cells_relayed: 1,
                bytes_relayed: 4096,
                epoch: 1,
                amount_microcredits: 100,
                commitment: PedersenCommitment { point: [2; 32] },
                rail: SettlementRail::TestnetCredits,
                nullifier: [3; 32],
                payer_id: bob_acct.clone(),
                payer_pub: alice.public_key(),
                payer_sig: empty_sig.clone(),
            },
            &mut alice,
        )
        .unwrap();
        assert!(st
            .apply_tx(&LedgerTx::SettleProofOfRelay(forged_por), 1)
            .is_err());

        // 2. Alice tries to sign a ProofOfCompute debiting Bob's account!
        let forged_poc = ProofOfComputeReceipt::sign_new(
            ProofOfComputeReceipt {
                service_vpqn_addr: "svc.vpqn".into(),
                tool_name: "t".into(),
                request_hash: [1; 32],
                response_hash: [2; 32],
                compute_units: 1,
                amount_microcredits: 100,
                commitment: PedersenCommitment { point: [2; 32] },
                rail: SettlementRail::TestnetCredits,
                royalty_splits: vec![RoyaltySplit {
                    recipient_id: "r".into(),
                    recipient_stealth: out.clone(),
                    role: "primary_creator".into(),
                    bps: 10_000,
                    provenance_hash: None,
                }],
                nullifier: [4; 32],
                payer_id: bob_acct.clone(),
                payer_pub: alice.public_key(),
                payer_sig: empty_sig.clone(),
            },
            &mut alice,
        )
        .unwrap();
        assert!(st
            .apply_tx(&LedgerTx::SettleProofOfCompute(forged_poc), 1)
            .is_err());

        // 3. Alice tries to sign a BondDeposit debiting Bob's account!
        let mut forged_bond = PublisherBondDeposit::sign_new(
            "b1".into(),
            "s.vpqn".into(),
            100,
            SettlementRail::TestnetCredits,
            &mut alice,
        )
        .unwrap();
        forged_bond.publisher_id = bob_acct.clone();
        assert!(st
            .apply_tx(&LedgerTx::DepositPublisherBond(forged_bond), 1)
            .is_err());

        // 4. Alice tries to sign an HTLC lock debiting Bob's account!
        let hl = sha256_hashlock(&[9; 32]);
        let forged_htlc = HtlcContract::sign_new(
            HtlcContract {
                swap_id: "s1".into(),
                hash_lock_sha256: hl,
                sender_id: bob_acct.clone(),
                sender_pub: alice.public_key(),
                sender_sig: empty_sig,
                receiver_id: "r".into(),
                receiver_stealth: out,
                amount_microcredits: 100,
                rail: SettlementRail::TestnetCredits,
                external_rail: ExternalSwapRail::BitcoinLightningTestnet {
                    payment_hash_sha256: hl,
                    satoshis: 10,
                    network: "signet".into(),
                },
                timelock_height: 5,
                status: HtlcStatus::Locked,
            },
            &mut alice,
        )
        .unwrap();
        assert!(st.apply_tx(&LedgerTx::HtlcLock(forged_htlc), 1).is_err());

        // 5. Alice tries to Transfer from Bob's account!
        let mut forged_xfer = SignedTransfer::sign_new(
            "evil".into(),
            100,
            SettlementRail::TestnetCredits,
            1,
            [5; 32],
            &mut alice,
        )
        .unwrap();
        forged_xfer.from_id = bob_acct.clone();
        assert!(st.apply_tx(&LedgerTx::Transfer(forged_xfer), 1).is_err());

        // Bob's balance MUST remain 100% untouched!
        assert_eq!(
            st.balance(&bob_acct, SettlementRail::TestnetCredits),
            100_000
        );
    }

    #[test]
    fn signed_transfer_enforces_nonzero_signature_and_replay_protection() {
        let mut alice = DualKeypair::generate();
        let alice_acct = alice.public_key().account_id();
        let mut st = LedgerState::default();
        st.credit(&alice_acct, SettlementRail::TestnetCredits, 1_000)
            .unwrap();

        // Zero amount MUST fail.
        let zero_tx = SignedTransfer::sign_new(
            "bob".into(),
            0,
            SettlementRail::TestnetCredits,
            1,
            [1; 32],
            &mut alice,
        )
        .unwrap();
        assert!(st.apply_tx(&LedgerTx::Transfer(zero_tx), 1).is_err());

        // Valid signed transfer succeeds.
        let valid_tx = SignedTransfer::sign_new(
            "bob".into(),
            400,
            SettlementRail::TestnetCredits,
            2,
            [2; 32],
            &mut alice,
        )
        .unwrap();
        st.apply_tx(&LedgerTx::Transfer(valid_tx.clone()), 1)
            .unwrap();
        assert_eq!(st.balance(&alice_acct, SettlementRail::TestnetCredits), 600);
        assert_eq!(st.balance("bob", SettlementRail::TestnetCredits), 400);

        // Replay of exact same transfer nullifier MUST fail!
        assert!(st
            .apply_tx(&LedgerTx::Transfer(valid_tx.clone()), 1)
            .is_err());

        // Tampered amount with original signature MUST fail!
        let mut tampered = valid_tx;
        tampered.nullifier = [9; 32];
        tampered.amount_microcredits = 500;
        assert!(st.apply_tx(&LedgerTx::Transfer(tampered), 1).is_err());
    }

    #[test]
    fn checked_arithmetic_returns_typed_overflow_error() {
        let mut st = LedgerState::default();
        st.credit("alice", SettlementRail::TestnetCredits, u64::MAX)
            .unwrap();
        let err = st
            .credit("alice", SettlementRail::TestnetCredits, 1)
            .unwrap_err();
        assert!(
            matches!(err, LedgerError::Overflow(_)),
            "expected Overflow, got {err:?}"
        );

        // Slashed pool overflow test!
        let mut pub_kp = DualKeypair::generate();
        let mut auth_kp = DualKeypair::generate();
        let pub_acct = pub_kp.public_key().account_id();
        st.trusted_abuse_authorities.push(auth_kp.public_key());
        st.credit(&pub_acct, SettlementRail::TestnetCredits, 100)
            .unwrap();
        let dep = PublisherBondDeposit::sign_new(
            "b-ovf".into(),
            "x.vpqn".into(),
            100,
            SettlementRail::TestnetCredits,
            &mut pub_kp,
        )
        .unwrap();
        st.apply_tx(&LedgerTx::DepositPublisherBond(dep), 1)
            .unwrap();
        st.slashed_pool_microcredits = u64::MAX - 50;
        let slash = AbuseRevocationSlash::sign_new(
            AbuseRevocationSlash {
                bond_id: "b-ovf".into(),
                revoked_vpqn_addr: "x.vpqn".into(),
                reason_code: "CSAM_ZERO_TOLERANCE".into(),
                revoked_at_unix: 100,
                escrow_report_ref: None,
                authority_pub: auth_kp.public_key(),
                authority_sig: DualSignature {
                    ed25519_sig: vec![],
                    pq_leaf_index: 0,
                    pq_wots_sig: vec![],
                    pq_auth_path: vec![],
                },
            },
            &mut auth_kp,
        )
        .unwrap();
        let err2 = st
            .apply_tx(
                &LedgerTx::SlashAbusiveBond {
                    slash,
                    escrow: None,
                },
                1,
            )
            .unwrap_err();
        assert!(
            matches!(err2, LedgerError::Overflow(_)),
            "expected Overflow on slashed pool, got {err2:?}"
        );
    }

    #[test]
    fn state_root_commits_full_nullifiers_bonds_and_htlcs() {
        let mut base = LedgerState::default();
        base.spent_nullifiers.insert([1u8; 32]);
        let r0 = base.compute_state_root();

        // Swapping one nullifier (same len == 1!) MUST change state_root!
        let mut diff_null = base.clone();
        diff_null.spent_nullifiers.clear();
        diff_null.spent_nullifiers.insert([2u8; 32]);
        assert_ne!(r0, diff_null.compute_state_root());

        // Adding a bond MUST change state_root!
        let mut diff_bond = base.clone();
        diff_bond.bonds.insert(
            "b1".into(),
            BondRecord {
                bond_id: "b1".into(),
                service_vpqn_addr: "a.vpqn".into(),
                publisher_id: "p".into(),
                amount_microcredits: 10,
                rail: SettlementRail::TestnetCredits,
                slashed: false,
            },
        );
        assert_ne!(r0, diff_bond.compute_state_root());

        // Adding an HTLC MUST change state_root!
        let mut kp = DualKeypair::generate();
        let sk = StealthKeypair::generate();
        let hl = sha256_hashlock(&[7; 32]);
        let contract = HtlcContract::sign_new(
            HtlcContract {
                swap_id: "h1".into(),
                hash_lock_sha256: hl,
                sender_id: String::new(),
                sender_pub: kp.public_key(),
                sender_sig: DualSignature {
                    ed25519_sig: vec![],
                    pq_leaf_index: 0,
                    pq_wots_sig: vec![],
                    pq_auth_path: vec![],
                },
                receiver_id: "r".into(),
                receiver_stealth: derive_one_time_output(&sk.public_address()).unwrap(),
                amount_microcredits: 10,
                rail: SettlementRail::TestnetCredits,
                external_rail: ExternalSwapRail::FiatUsageCreditVoucher {
                    voucher_id: "v1".into(),
                    fiat_cents: 100,
                },
                timelock_height: 5,
                status: HtlcStatus::Locked,
            },
            &mut kp,
        )
        .unwrap();
        let mut diff_htlc = base.clone();
        diff_htlc.htlcs.insert("h1".into(), contract);
        assert_ne!(r0, diff_htlc.compute_state_root());

        // Adding, mutating, or removing a public escrow record MUST change state_root!
        let trustees = vec!["cybertip-ca".into(), "ncmec-us".into(), "counsel".into()];
        let (esc_rec, _shares) = crate::escrow::seal_threshold_escrow(
            "rep-root-1",
            "bad.vpqn",
            b"audit-meta",
            2,
            &trustees,
        )
        .unwrap();
        let mut with_esc = base.clone();
        with_esc.escrow_records.push(esc_rec);
        let r_esc = with_esc.compute_state_root();
        assert_ne!(r0, r_esc);

        let mut mutated_esc = with_esc.clone();
        mutated_esc.escrow_records[0].ciphertext[0] ^= 0xff;
        assert_ne!(r_esc, mutated_esc.compute_state_root());

        let mut removed_esc = with_esc;
        removed_esc.escrow_records.clear();
        assert_eq!(r0, removed_esc.compute_state_root());
    }
}
