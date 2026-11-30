use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::constants::MIN_SHAMIR_THRESHOLD;
use crate::error::CryptoError;

/// One Shamir secret share (x-coordinate in 1..=255 and share bytes), zeroized on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretShare {
    pub index: u8,
    pub threshold: u8,
    pub data: Vec<u8>,
}

/// Splits `secret` into `total_shares` shares where any `threshold` shares reconstruct it.
pub fn split_secret(
    secret: &[u8],
    threshold: u8,
    total_shares: u8,
) -> Result<Vec<SecretShare>, CryptoError> {
    if secret.is_empty() {
        return Err(CryptoError::InvalidShamirShares("secret cannot be empty"));
    }
    if threshold < MIN_SHAMIR_THRESHOLD || threshold > total_shares {
        return Err(CryptoError::InvalidShamirParams {
            threshold,
            total: total_shares,
        });
    }

    let degree = usize::from(threshold - 1);
    let mut coeffs = vec![0u8; degree * secret.len()];
    getrandom::fill(&mut coeffs).map_err(|_| CryptoError::RngFailed)?;

    let mut shares = Vec::with_capacity(usize::from(total_shares));
    for x in 1..=total_shares {
        let mut share_data = Vec::with_capacity(secret.len());
        for (byte_idx, &secret_byte) in secret.iter().enumerate() {
            let offset = byte_idx * degree;
            let poly_coeffs = &coeffs[offset..offset + degree];
            share_data.push(eval_poly(secret_byte, poly_coeffs, x));
        }
        shares.push(SecretShare {
            index: x,
            threshold,
            data: share_data,
        });
    }

    coeffs.zeroize();
    Ok(shares)
}

/// Reconstructs the original secret from at least `threshold` distinct Shamir shares.
pub fn recover_secret(shares: &[SecretShare]) -> Result<Vec<u8>, CryptoError> {
    let Some(first) = shares.first() else {
        return Err(CryptoError::InvalidShamirShares("no shares provided"));
    };
    let threshold = usize::from(first.threshold);
    if first.threshold < MIN_SHAMIR_THRESHOLD || shares.len() < threshold {
        return Err(CryptoError::InvalidShamirShares("insufficient shares"));
    }
    let secret_len = first.data.len();
    if secret_len == 0 {
        return Err(CryptoError::InvalidShamirShares("empty share payload"));
    }

    let used = &shares[..threshold];
    validate_share_set(used, first.threshold, secret_len)?;

    let mut recovered = vec![0u8; secret_len];
    for (byte_idx, out_byte) in recovered.iter_mut().enumerate() {
        let mut acc = 0u8;
        for (i, share_i) in used.iter().enumerate() {
            let basis = lagrange_basis_at_zero(used, i)?;
            acc ^= gf256_mul(share_i.data[byte_idx], basis);
        }
        *out_byte = acc;
    }

    Ok(recovered)
}

fn validate_share_set(
    shares: &[SecretShare],
    expected_threshold: u8,
    expected_len: usize,
) -> Result<(), CryptoError> {
    let mut seen = [false; 256];
    for share in shares {
        if share.index == 0 {
            return Err(CryptoError::InvalidShamirShares("share index cannot be 0"));
        }
        if share.threshold != expected_threshold || share.data.len() != expected_len {
            return Err(CryptoError::InvalidShamirShares(
                "mismatched share metadata",
            ));
        }
        if seen[usize::from(share.index)] {
            return Err(CryptoError::InvalidShamirShares("duplicate share index"));
        }
        seen[usize::from(share.index)] = true;
    }
    Ok(())
}

fn eval_poly(constant_term: u8, high_coeffs: &[u8], x: u8) -> u8 {
    // Horner's method in GF(2^8): a_0 + x*(a_1 + x*(...)).
    let mut acc = 0u8;
    for &coeff in high_coeffs.iter().rev() {
        acc = gf256_mul(acc, x) ^ coeff;
    }
    gf256_mul(acc, x) ^ constant_term
}

fn lagrange_basis_at_zero(shares: &[SecretShare], idx: usize) -> Result<u8, CryptoError> {
    let x_i = shares[idx].index;
    let mut num = 1u8;
    let mut den = 1u8;
    for (j, share_j) in shares.iter().enumerate() {
        if j == idx {
            continue;
        }
        num = gf256_mul(num, share_j.index);
        den = gf256_mul(den, x_i ^ share_j.index);
    }
    let den_inv = gf256_inv(den)?;
    Ok(gf256_mul(num, den_inv))
}

/// Constant-time GF(2^8) multiplication modulo AES polynomial 0x11B (no lookup-table leaks).
fn gf256_mul(mut a: u8, mut b: u8) -> u8 {
    let mut product = 0u8;
    for _ in 0..8 {
        let mask = 0u8.wrapping_sub(b & 1);
        product ^= a & mask;
        let carry = 0u8.wrapping_sub(a >> 7);
        a = (a << 1) ^ (0x1B & carry);
        b >>= 1;
    }
    product
}

/// Constant-time multiplicative inverse in GF(2^8) via Fermat's Little Theorem: a^254.
fn gf256_inv(a: u8) -> Result<u8, CryptoError> {
    if bool::from(a.ct_eq(&0u8)) {
        return Err(CryptoError::InvalidShamirShares(
            "zero denominator in GF256",
        ));
    }
    let mut result = 1u8;
    let mut base = a;
    let mut exp = 254u8;
    for _ in 0..8 {
        let bit_mask = 0u8.wrapping_sub(exp & 1);
        let mul = gf256_mul(result, base);
        result = (result & !bit_mask) | (mul & bit_mask);
        base = gf256_mul(base, base);
        exp >>= 1;
    }
    Ok(result)
}
