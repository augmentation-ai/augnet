//! HTLC (Hash Time-Locked Contract) Atomic-Swap Settlement Adapter.
//!
//! Enables trustless atomic swaps pairing QuantNet's native testnet credit unit against:
//! - Bitcoin / Lightning Network testnet (BTC satoshis via SHA-256 BOLT-2 preimage lock)
//! - Prepaid Fiat Usage Credit vouchers
//!
//! Strictly protocol & isolated testnet ONLY (zero mainnet issuance, zero public token sale).

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::pq_sig::{verify_dual_signature, DualKeypair, DualPublicKey, DualSignature};
use crate::receipts::{write_len_str, SettlementRail};
use crate::stealth::OneTimeStealthOutput;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExternalSwapRail {
    /// Trustless Bitcoin / Lightning testnet HTLC pairing (standard SHA-256 payment_hash).
    BitcoinLightningTestnet {
        payment_hash_sha256: [u8; 32],
        satoshis: u64,
        network: String, // strictly "testnet" or "signet" or "regtest"
    },
    /// Prepaid Fiat Usage Credit voucher swap.
    FiatUsageCreditVoucher { voucher_id: String, fiat_cents: u64 },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum HtlcStatus {
    Locked,
    Claimed { preimage: [u8; 32] },
    Refunded,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HtlcContract {
    pub swap_id: String,
    pub hash_lock_sha256: [u8; 32],
    pub sender_id: String,
    pub sender_pub: DualPublicKey,
    pub sender_sig: DualSignature,
    pub receiver_id: String,
    pub receiver_stealth: OneTimeStealthOutput,
    pub amount_microcredits: u64,
    pub rail: SettlementRail,
    pub external_rail: ExternalSwapRail,
    pub timelock_height: u64,
    pub status: HtlcStatus,
}

pub fn sha256_hashlock(preimage: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(preimage);
    let out = h.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

impl HtlcContract {
    pub fn canonical_lock_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"vpqn-htlc-lock-v2\0");
        write_len_str(&mut out, &self.swap_id);
        out.extend_from_slice(&self.hash_lock_sha256);
        write_len_str(&mut out, &self.sender_id);
        write_len_str(&mut out, &self.receiver_id);
        out.extend_from_slice(&self.receiver_stealth.ephemeral_pub);
        out.extend_from_slice(&self.receiver_stealth.one_time_pub);
        out.extend_from_slice(&self.amount_microcredits.to_be_bytes());
        out.push(self.rail.tag());
        match &self.external_rail {
            ExternalSwapRail::BitcoinLightningTestnet {
                payment_hash_sha256,
                satoshis,
                network,
            } => {
                out.push(1);
                out.extend_from_slice(payment_hash_sha256);
                out.extend_from_slice(&satoshis.to_be_bytes());
                write_len_str(&mut out, network);
            }
            ExternalSwapRail::FiatUsageCreditVoucher {
                voucher_id,
                fiat_cents,
            } => {
                out.push(2);
                write_len_str(&mut out, voucher_id);
                out.extend_from_slice(&fiat_cents.to_be_bytes());
            }
        }
        out.extend_from_slice(&self.timelock_height.to_be_bytes());
        out
    }

    pub fn sign_new(mut draft: HtlcContract, sender_kp: &mut DualKeypair) -> Result<Self, String> {
        draft.sender_pub = sender_kp.public_key();
        if draft.sender_id.is_empty() {
            draft.sender_id = draft.sender_pub.account_id();
        }
        let msg = draft.canonical_lock_bytes();
        draft.sender_sig = sender_kp.sign(&msg)?;
        Ok(draft)
    }

    pub fn validate_testnet_and_auth(&self) -> Result<(), String> {
        self.validate_testnet_only()?;
        if self.sender_id != self.sender_pub.account_id() {
            return Err("htlc: sender_id is not cryptographically bound to sender_pub".into());
        }
        verify_dual_signature(
            &self.sender_pub,
            &self.canonical_lock_bytes(),
            &self.sender_sig,
        )
    }

    pub fn validate_testnet_only(&self) -> Result<(), String> {
        if self.amount_microcredits == 0 {
            return Err("htlc: amount must be positive".into());
        }
        if let ExternalSwapRail::BitcoinLightningTestnet {
            ref network,
            payment_hash_sha256,
            satoshis,
        } = self.external_rail
        {
            if network != "testnet" && network != "signet" && network != "regtest" {
                return Err(format!(
                    "htlc: only testnet/signet/regtest allowed, refused network {network}"
                ));
            }
            if satoshis == 0 {
                return Err("htlc: satoshis must be positive".into());
            }
            if payment_hash_sha256
                .ct_eq(&self.hash_lock_sha256)
                .unwrap_u8()
                != 1
            {
                return Err(
                    "htlc: Lightning payment_hash must match QuantNet hash_lock_sha256".into(),
                );
            }
        }
        Ok(())
    }

    pub fn verify_claim(&self, preimage: &[u8; 32], current_height: u64) -> Result<(), String> {
        if self.status != HtlcStatus::Locked {
            return Err("htlc: contract is not locked".into());
        }
        if current_height >= self.timelock_height {
            return Err("htlc: timelock expired; must refund".into());
        }
        let digest = sha256_hashlock(preimage);
        if digest.ct_eq(&self.hash_lock_sha256).unwrap_u8() != 1 {
            return Err("htlc: invalid SHA-256 preimage".into());
        }
        Ok(())
    }

    pub fn verify_refund(&self, current_height: u64) -> Result<(), String> {
        if self.status != HtlcStatus::Locked {
            return Err("htlc: contract is not locked".into());
        }
        if current_height < self.timelock_height {
            return Err(format!(
                "htlc: cannot refund before timelock height {} (current {})",
                self.timelock_height, current_height
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stealth::{derive_one_time_output, StealthKeypair};

    #[test]
    fn htlc_atomic_swap_enforces_preimage_timelock_auth_and_testnet_only() {
        let preimage = [0x42u8; 32];
        let hash_lock = sha256_hashlock(&preimage);
        let recv = StealthKeypair::generate();
        let mut alice_kp = DualKeypair::generate();

        let contract = HtlcContract::sign_new(
            HtlcContract {
                swap_id: "swap-btc-001".into(),
                hash_lock_sha256: hash_lock,
                sender_id: String::new(),
                sender_pub: DualPublicKey {
                    ed25519_pub: [0; 32],
                    pq_merkle_root: [0; 32],
                },
                sender_sig: DualSignature {
                    ed25519_sig: vec![],
                    pq_leaf_index: 0,
                    pq_wots_sig: vec![],
                    pq_auth_path: vec![],
                },
                receiver_id: "bob".into(),
                receiver_stealth: derive_one_time_output(&recv.public_address()).unwrap(),
                amount_microcredits: 50_000,
                rail: SettlementRail::TestnetCredits,
                external_rail: ExternalSwapRail::BitcoinLightningTestnet {
                    payment_hash_sha256: hash_lock,
                    satoshis: 1_000,
                    network: "signet".into(),
                },
                timelock_height: 10,
                status: HtlcStatus::Locked,
            },
            &mut alice_kp,
        )
        .unwrap();
        contract.validate_testnet_and_auth().unwrap();

        // Wrong preimage MUST fail.
        assert!(contract.verify_claim(&[0x99u8; 32], 5).is_err());
        // Valid preimage before timelock succeeds.
        contract.verify_claim(&preimage, 5).unwrap();
        // Refund before timelock MUST fail; refund at/after timelock succeeds.
        assert!(contract.verify_refund(9).is_err());
        contract.verify_refund(10).unwrap();

        // Mainnet BTC rail MUST be refused in testnet prototype!
        let mut mainnet_attempt = contract.clone();
        mainnet_attempt.external_rail = ExternalSwapRail::BitcoinLightningTestnet {
            payment_hash_sha256: hash_lock,
            satoshis: 1_000,
            network: "mainnet".into(),
        };
        assert!(mainnet_attempt.validate_testnet_only().is_err());
    }
}
