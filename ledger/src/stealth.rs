//! Blinded stealth accounts & Pedersen confidential amount commitments over Ristretto255.
//!
//! - Stealth accounts: Recipient publishes `(S = s*G, V = v*G)`. Senders derive a fresh
//!   unlinkable one-time destination `(R = r*G, P = H_s(r*V)*G + S)`. Only the holder of
//!   `v` can recognize outputs addressed to them, and only the holder of `(s, v)` can derive
//!   the one-time spend key `p = H_s(v*R) + s`.
//! - Confidential commitments: `C = amount*G + blinding*H` allows verifying conservation of
//!   value (`sum(C_in) - sum(C_out) - fee*G == delta_blinding*H`) without exposing amounts.

use blake3::Hasher;
use curve25519_dalek::{
    constants::RISTRETTO_BASEPOINT_POINT,
    ristretto::{CompressedRistretto, RistrettoPoint},
    scalar::Scalar,
};
use rand_core::OsRng;
use serde::{Deserialize, Serialize};
use sha2::Sha512;
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StealthPublicAddress {
    pub spend_pub: [u8; 32],
    pub view_pub: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OneTimeStealthOutput {
    pub ephemeral_pub: [u8; 32],
    pub one_time_pub: [u8; 32],
}

pub struct StealthKeypair {
    spend_secret: Scalar,
    view_secret: Scalar,
}

impl Drop for StealthKeypair {
    fn drop(&mut self) {
        self.spend_secret.zeroize();
        self.view_secret.zeroize();
    }
}

impl StealthKeypair {
    pub fn generate() -> Self {
        Self {
            spend_secret: Scalar::random(&mut OsRng),
            view_secret: Scalar::random(&mut OsRng),
        }
    }

    pub fn public_address(&self) -> StealthPublicAddress {
        let s_pub = (self.spend_secret * RISTRETTO_BASEPOINT_POINT)
            .compress()
            .to_bytes();
        let v_pub = (self.view_secret * RISTRETTO_BASEPOINT_POINT)
            .compress()
            .to_bytes();
        StealthPublicAddress {
            spend_pub: s_pub,
            view_pub: v_pub,
        }
    }

    /// Scans a one-time output using the view key; returns the derived one-time spend secret
    /// if and only if this output belongs to this stealth keypair.
    pub fn scan_and_recover_spend_key(&self, out: &OneTimeStealthOutput) -> Option<Scalar> {
        let ephem = CompressedRistretto(out.ephemeral_pub).decompress()?;
        let shared_point = (self.view_secret * ephem).compress();
        let hs = hash_to_scalar(shared_point.as_bytes());
        let expected_p = (hs + self.spend_secret) * RISTRETTO_BASEPOINT_POINT;
        if expected_p
            .compress()
            .to_bytes()
            .ct_eq(&out.one_time_pub)
            .unwrap_u8()
            == 1
        {
            Some(hs + self.spend_secret)
        } else {
            None
        }
    }
}

/// Derives a fresh unlinkable one-time stealth destination for `recipient`.
pub fn derive_one_time_output(
    recipient: &StealthPublicAddress,
) -> Result<OneTimeStealthOutput, String> {
    let s_point = CompressedRistretto(recipient.spend_pub)
        .decompress()
        .ok_or_else(|| "stealth: invalid spend public key".to_string())?;
    let v_point = CompressedRistretto(recipient.view_pub)
        .decompress()
        .ok_or_else(|| "stealth: invalid view public key".to_string())?;
    let r = Scalar::random(&mut OsRng);
    let r_pub = (r * RISTRETTO_BASEPOINT_POINT).compress().to_bytes();
    let shared_point = (r * v_point).compress();
    let hs = hash_to_scalar(shared_point.as_bytes());
    let p_point = hs * RISTRETTO_BASEPOINT_POINT + s_point;
    Ok(OneTimeStealthOutput {
        ephemeral_pub: r_pub,
        one_time_pub: p_point.compress().to_bytes(),
    })
}

fn hash_to_scalar(shared: &[u8; 32]) -> Scalar {
    let mut h = Hasher::new();
    h.update(b"vpqn-stealth-v1");
    h.update(shared);
    let mut wide = [0u8; 64];
    h.finalize_xof().fill(&mut wide);
    Scalar::from_bytes_mod_order_wide(&wide)
}

fn pedersen_h() -> RistrettoPoint {
    RistrettoPoint::hash_from_bytes::<Sha512>(b"quantnet-vpqn-pedersen-H-generator-v1")
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PedersenCommitment {
    pub point: [u8; 32],
}

impl PedersenCommitment {
    pub fn commit(amount: u64, blinding: Scalar) -> Self {
        let p = Scalar::from(amount) * RISTRETTO_BASEPOINT_POINT + blinding * pedersen_h();
        Self {
            point: p.compress().to_bytes(),
        }
    }

    pub fn verify_opening(&self, amount: u64, blinding: Scalar) -> bool {
        let expected = Self::commit(amount, blinding);
        expected.point.ct_eq(&self.point).unwrap_u8() == 1
    }
}

/// Verifies confidential conservation of value:
/// `sum(inputs) - sum(outputs) - fee*G == delta_blinding * H`.
pub fn verify_confidential_conservation(
    inputs: &[PedersenCommitment],
    outputs: &[PedersenCommitment],
    fee_microcredits: u64,
    delta_blinding: Scalar,
) -> Result<(), String> {
    let mut sum_in = RistrettoPoint::default();
    for c in inputs {
        let pt = CompressedRistretto(c.point)
            .decompress()
            .ok_or_else(|| "stealth: invalid input commitment".to_string())?;
        sum_in += pt;
    }
    let mut sum_out = RistrettoPoint::default();
    for c in outputs {
        let pt = CompressedRistretto(c.point)
            .decompress()
            .ok_or_else(|| "stealth: invalid output commitment".to_string())?;
        sum_out += pt;
    }
    let lhs = sum_in - sum_out - Scalar::from(fee_microcredits) * RISTRETTO_BASEPOINT_POINT;
    let rhs = delta_blinding * pedersen_h();
    if lhs
        .compress()
        .to_bytes()
        .ct_eq(&rhs.compress().to_bytes())
        .unwrap_u8()
        != 1
    {
        return Err("stealth: confidential commitment conservation failed".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stealth_addresses_unlinkable_and_recoverable_only_by_recipient() {
        let alice = StealthKeypair::generate();
        let bob = StealthKeypair::generate();

        let out1 = derive_one_time_output(&alice.public_address()).unwrap();
        let out2 = derive_one_time_output(&alice.public_address()).unwrap();
        // Two payments to the same recipient produce completely distinct on-chain addresses!
        assert_ne!(out1.one_time_pub, out2.one_time_pub);
        assert_ne!(out1.ephemeral_pub, out2.ephemeral_pub);

        let sk1 = alice
            .scan_and_recover_spend_key(&out1)
            .expect("alice recovers out1");
        assert_eq!(
            (sk1 * RISTRETTO_BASEPOINT_POINT).compress().to_bytes(),
            out1.one_time_pub
        );
        assert!(bob.scan_and_recover_spend_key(&out1).is_none());
    }

    #[test]
    fn pedersen_confidential_conservation_detects_inflation() {
        let b_in = Scalar::random(&mut OsRng);
        let b_out1 = Scalar::random(&mut OsRng);
        let b_out2 = Scalar::random(&mut OsRng);

        let c_in = PedersenCommitment::commit(1000, b_in);
        let c_out1 = PedersenCommitment::commit(700, b_out1);
        let c_out2 = PedersenCommitment::commit(250, b_out2);
        let delta = b_in - (b_out1 + b_out2);

        // 1000 == 700 + 250 + 50 fee -> PASS
        verify_confidential_conservation(
            std::slice::from_ref(&c_in),
            &[c_out1.clone(), c_out2.clone()],
            50,
            delta,
        )
        .unwrap();
        // Tampered fee / inflated output -> FAIL
        assert!(verify_confidential_conservation(&[c_in], &[c_out1, c_out2], 49, delta).is_err());
    }
}
