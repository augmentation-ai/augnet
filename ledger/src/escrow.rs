//! Threshold-encrypted Law-Enforcement Escrow (t-of-n Shamir Secret Sharing over GF(256))
//! for verified CSAM abuse reports.
//!
//! Design invariant:
//! - Publicly on the ledger, ONLY the signed Revocation Certificate (revoked .vpqn key ID,
//!   timestamp, reason code, bond slash) and the public `ThresholdEscrowRecord` ciphertext/MAC
//!   are visible -- ZERO raw illegal content, ZERO public doxxing, and ZERO Shamir shares.
//! - Shamir shares are returned out-of-band by `seal_threshold_escrow` for private delivery to
//!   independent compliance trustees (Cybertip.ca / NCMEC / independent counsel), so fewer than
//!   `t` trustees learn zero bits, while `>= t` authorized trustees supplying distinct shares
//!   can recover the lawful audit report.

use std::collections::BTreeSet;

use blake3::Hasher;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EscrowShare {
    pub trustee_id: String,
    pub x: u8,       // non-zero GF(256) evaluation point (1..=total_trustees)
    pub y: [u8; 32], // 32-byte Shamir share
}

/// Public on-ledger threshold escrow record.
/// Strictly NEVER stores Shamir shares (`deny_unknown_fields` rejects any payload carrying `shares`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThresholdEscrowRecord {
    pub report_ref: String,
    pub revoked_vpqn_addr: String,
    pub threshold: u8,
    pub total_trustees: u8,
    pub nonce: [u8; 24],
    pub ciphertext: Vec<u8>,
    pub mac: [u8; 32],
}

/// Seals `audit_metadata` with a random 256-bit key and splits that key across `trustees`
/// requiring `threshold` distinct shares to reconstruct.
///
/// Returns `(public_record, out_of_band_trustee_shares)`. Only `public_record` may be published
/// on the ledger; `out_of_band_trustee_shares` MUST be distributed privately to each trustee.
pub fn seal_threshold_escrow(
    report_ref: &str,
    revoked_vpqn_addr: &str,
    audit_metadata: &[u8],
    threshold: u8,
    trustees: &[String],
) -> Result<(ThresholdEscrowRecord, Vec<EscrowShare>), String> {
    if report_ref.trim().is_empty() || revoked_vpqn_addr.trim().is_empty() {
        return Err("escrow: report_ref and revoked_vpqn_addr must be non-empty".into());
    }
    if threshold < 2 || (threshold as usize) > trustees.len() || trustees.len() > 255 {
        return Err("escrow: threshold must satisfy 2 <= t <= n <= 255".into());
    }
    let mut seen_trustees = BTreeSet::new();
    for tid in trustees {
        let trimmed = tid.trim();
        if trimmed.is_empty() {
            return Err("escrow: trustee_id must be non-empty".into());
        }
        if !seen_trustees.insert(trimmed.to_string()) {
            return Err(format!("escrow: duplicate trustee_id {trimmed}"));
        }
    }

    let total_trustees = trustees.len() as u8;
    let mut key = [0u8; 32];
    let mut nonce = [0u8; 24];
    OsRng.fill_bytes(&mut key);
    OsRng.fill_bytes(&mut nonce);

    let ciphertext = xor_keystream(&key, &nonce, audit_metadata);
    let mac = compute_mac(
        &key,
        report_ref,
        revoked_vpqn_addr,
        threshold,
        total_trustees,
        &nonce,
        &ciphertext,
    );

    let raw_shares = shamir_split(&key, threshold, total_trustees);
    let shares = trustees
        .iter()
        .zip(raw_shares)
        .map(|(tid, (x, y))| EscrowShare {
            trustee_id: tid.trim().to_string(),
            x,
            y,
        })
        .collect();

    let rec = ThresholdEscrowRecord {
        report_ref: report_ref.to_string(),
        revoked_vpqn_addr: revoked_vpqn_addr.to_string(),
        threshold,
        total_trustees,
        nonce,
        ciphertext,
        mac,
    };
    Ok((rec, shares))
}

/// Recovers the sealed lawful audit metadata given at least `threshold` externally supplied,
/// strictly distinct trustee shares (`1 <= x <= total_trustees`, distinct `x`, non-empty distinct `trustee_id`).
pub fn open_threshold_escrow(
    rec: &ThresholdEscrowRecord,
    provided_shares: &[EscrowShare],
) -> Result<Vec<u8>, String> {
    if rec.threshold < 2 || rec.threshold > rec.total_trustees {
        return Err("escrow: invalid threshold/total_trustees bounds".into());
    }
    if provided_shares.len() < rec.threshold as usize {
        return Err(format!(
            "escrow: insufficient shares ({} provided, {} required)",
            provided_shares.len(),
            rec.threshold
        ));
    }

    let mut seen_x = BTreeSet::new();
    let mut seen_trustees = BTreeSet::new();
    let mut subset: Vec<(u8, [u8; 32])> = Vec::with_capacity(rec.threshold as usize);

    for s in provided_shares.iter().take(rec.threshold as usize) {
        let tid = s.trustee_id.trim();
        if tid.is_empty() {
            return Err("escrow: share trustee_id must be non-empty".into());
        }
        if s.x == 0 || s.x > rec.total_trustees {
            return Err(format!(
                "escrow: share x={} out of range 1..={}",
                s.x, rec.total_trustees
            ));
        }
        if !seen_x.insert(s.x) {
            return Err(format!(
                "escrow: duplicate share evaluation point x={}",
                s.x
            ));
        }
        if !seen_trustees.insert(tid.to_string()) {
            return Err(format!("escrow: duplicate trustee_id {tid}"));
        }
        subset.push((s.x, s.y));
    }

    let key = shamir_reconstruct(&subset)?;
    let expected_mac = compute_mac(
        &key,
        &rec.report_ref,
        &rec.revoked_vpqn_addr,
        rec.threshold,
        rec.total_trustees,
        &rec.nonce,
        &rec.ciphertext,
    );
    if expected_mac.ct_eq(&rec.mac).unwrap_u8() != 1 {
        return Err("escrow: MAC authentication failed (invalid or forged shares)".into());
    }
    Ok(xor_keystream(&key, &rec.nonce, &rec.ciphertext))
}

fn xor_keystream(key: &[u8; 32], nonce: &[u8; 24], data: &[u8]) -> Vec<u8> {
    let mut h = Hasher::new_keyed(key);
    h.update(b"vpqn-le-escrow-stream-v1");
    h.update(nonce);
    let mut ks = vec![0u8; data.len()];
    h.finalize_xof().fill(&mut ks);
    data.iter().zip(ks.iter()).map(|(a, b)| a ^ b).collect()
}

fn update_len_prefixed(h: &mut Hasher, data: &[u8]) {
    let len: u32 = data.len().try_into().expect("field exceeds u32");
    h.update(&len.to_be_bytes());
    h.update(data);
}

fn compute_mac(
    key: &[u8; 32],
    report_ref: &str,
    addr: &str,
    threshold: u8,
    total_trustees: u8,
    nonce: &[u8; 24],
    ct: &[u8],
) -> [u8; 32] {
    let mut h = Hasher::new_keyed(key);
    h.update(b"vpqn-le-escrow-mac-v2\0");
    update_len_prefixed(&mut h, report_ref.as_bytes());
    update_len_prefixed(&mut h, addr.as_bytes());
    h.update(&[threshold, total_trustees]);
    h.update(nonce);
    update_len_prefixed(&mut h, ct);
    *h.finalize().as_bytes()
}

// GF(2^8) arithmetic with AES irreducible polynomial x^8 + x^4 + x^3 + x + 1 (0x11b).
fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p: u8 = 0;
    for _ in 0..8 {
        if (b & 1) != 0 {
            p ^= a;
        }
        let hi = (a & 0x80) != 0;
        a <<= 1;
        if hi {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    p
}

fn gf_pow(mut base: u8, mut exp: u8) -> u8 {
    let mut res: u8 = 1;
    while exp > 0 {
        if (exp & 1) != 0 {
            res = gf_mul(res, base);
        }
        base = gf_mul(base, base);
        exp >>= 1;
    }
    res
}

fn gf_inv(a: u8) -> Result<u8, String> {
    if a == 0 {
        return Err("escrow: division by zero in GF(256)".into());
    }
    Ok(gf_pow(a, 254))
}

fn shamir_split(secret: &[u8; 32], t: u8, n: u8) -> Vec<(u8, [u8; 32])> {
    let degree = (t - 1) as usize;
    let mut coeffs = vec![[0u8; 32]; degree];
    for c in &mut coeffs {
        OsRng.fill_bytes(c);
    }
    let mut out = Vec::with_capacity(n as usize);
    for idx in 1..=n {
        let mut y = [0u8; 32];
        for byte_i in 0..32 {
            // Horner evaluation: f(x) = secret[byte_i] + c1*x + ... + c_{t-1}*x^{t-1}
            let mut val = 0u8;
            for c in coeffs.iter().rev() {
                val = gf_mul(val, idx) ^ c[byte_i];
            }
            val = gf_mul(val, idx) ^ secret[byte_i];
            y[byte_i] = val;
        }
        out.push((idx, y));
    }
    out
}

fn shamir_reconstruct(shares: &[(u8, [u8; 32])]) -> Result<[u8; 32], String> {
    let mut secret = [0u8; 32];
    for i in 0..shares.len() {
        let (xi, yi) = shares[i];
        if xi == 0 {
            return Err("escrow: invalid x=0 share".into());
        }
        let mut num = 1u8;
        let mut den = 1u8;
        for (j, sj) in shares.iter().enumerate() {
            if i == j {
                continue;
            }
            let xj = sj.0;
            if xi == xj {
                return Err("escrow: duplicate trustee share".into());
            }
            num = gf_mul(num, xj); // 0 ^ xj
            den = gf_mul(den, xi ^ xj); // xi - xj in GF(2^8)
        }
        let lagrange = gf_mul(num, gf_inv(den)?);
        for b in 0..32 {
            secret[b] ^= gf_mul(yi[b], lagrange);
        }
    }
    Ok(secret)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn threshold_2_of_3_escrow_keeps_shares_out_of_band_and_recovers_on_quorum() {
        let trustees = vec![
            "cybertip-ca".to_string(),
            "ncmec-us".to_string(),
            "independent-counsel".to_string(),
        ];
        let audit = b"{\"bond_id\":\"bond-99\",\"publisher_kyc_ref\":\"sealed-ref-42\"}";
        let (rec, shares) =
            seal_threshold_escrow("rep-001", "revoked-key.vpqn", audit, 2, &trustees).unwrap();
        assert_eq!(shares.len(), 3);

        // Public record MUST NOT contain plaintext or any Shamir share bytes.
        assert!(!String::from_utf8_lossy(&rec.ciphertext).contains("sealed-ref-42"));
        let serialized_rec = serde_json::to_string(&rec).unwrap();
        assert!(!serialized_rec.contains("shares"));
        for s in &shares {
            let y_json = serde_json::to_string(&s.y).unwrap();
            assert!(
                !serialized_rec.contains(&y_json),
                "public record leaked share y bytes!"
            );
        }

        // Deserializing a public record containing an injected "shares" field MUST fail closed.
        let mut val = serde_json::to_value(&rec).unwrap();
        val.as_object_mut()
            .unwrap()
            .insert("shares".into(), serde_json::to_value(&shares).unwrap());
        assert!(serde_json::from_value::<ThresholdEscrowRecord>(val).is_err());

        // 0 shares and 1 share (< threshold 2) MUST fail!
        assert!(open_threshold_escrow(&rec, &[]).is_err());
        assert!(open_threshold_escrow(&rec, &shares[0..1]).is_err());

        // Mutating threshold or total_trustees MUST break MAC verification!
        let mut bad_t = rec.clone();
        bad_t.total_trustees = 4;
        assert!(open_threshold_escrow(&bad_t, &[shares[0].clone(), shares[1].clone()]).is_err());

        // Any 2 distinct out-of-band shares reconstruct the exact lawful audit report!
        let opened_01 =
            open_threshold_escrow(&rec, &[shares[0].clone(), shares[1].clone()]).unwrap();
        let opened_12 =
            open_threshold_escrow(&rec, &[shares[1].clone(), shares[2].clone()]).unwrap();
        assert_eq!(opened_01, audit);
        assert_eq!(opened_12, audit);
    }

    #[test]
    fn open_threshold_escrow_rejects_duplicate_invalid_x_and_empty_or_duplicate_trustees() {
        let trustees = vec![
            "cybertip-ca".to_string(),
            "ncmec-us".to_string(),
            "independent-counsel".to_string(),
        ];
        let audit = b"lawful-audit-payload";
        let (rec, shares) =
            seal_threshold_escrow("rep-002", "bad.vpqn", audit, 2, &trustees).unwrap();

        // Duplicate identical share MUST fail.
        assert!(open_threshold_escrow(&rec, &[shares[0].clone(), shares[0].clone()]).is_err());

        // Duplicate x with different trustee_id MUST fail.
        let mut dup_x = shares[0].clone();
        dup_x.trustee_id = "other-trustee".into();
        assert!(open_threshold_escrow(&rec, &[shares[0].clone(), dup_x]).is_err());

        // Duplicate trustee_id with different x MUST fail.
        let mut dup_tid = shares[1].clone();
        dup_tid.trustee_id = shares[0].trustee_id.clone();
        assert!(open_threshold_escrow(&rec, &[shares[0].clone(), dup_tid]).is_err());

        // Empty trustee_id MUST fail.
        let mut empty_tid = shares[1].clone();
        empty_tid.trustee_id = "   ".into();
        assert!(open_threshold_escrow(&rec, &[shares[0].clone(), empty_tid]).is_err());

        // x == 0 and x > total_trustees MUST fail.
        let mut zero_x = shares[1].clone();
        zero_x.x = 0;
        assert!(open_threshold_escrow(&rec, &[shares[0].clone(), zero_x]).is_err());

        let mut high_x = shares[1].clone();
        high_x.x = rec.total_trustees + 1;
        assert!(open_threshold_escrow(&rec, &[shares[0].clone(), high_x]).is_err());
    }
}
