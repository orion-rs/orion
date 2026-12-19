// MIT License

// Copyright (c) 2026 The orion Developers

// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:

// The above copyright notice and this permission notice shall be included in
// all copies or substantial portions of the Software.

// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

use crate::errors::UnknownCryptoError;
use crate::hazardous::dsa::ml_dsa::internal::MlDsaParameters;
use crate::hazardous::dsa::ml_dsa::internal::fe::{
    DILITHIUM_Q, FieldElement, RInv, RingElement, RingElementNTT, Standard, Vector, VectorNTT,
    conditional_sub_u32,
};
use crate::hazardous::hash::sha3::shake128::{SHAKE_128_RATE, Shake128};
use crate::hazardous::hash::sha3::shake256::{SHAKE_256_RATE, Shake256};
#[cfg(any(feature = "alloc", feature = "safe_api"))]
use core::ops::Mul;

#[cfg(any(feature = "alloc", feature = "safe_api"))]
use alloc::{vec, vec::Vec};

/// FIPS-204, Algorithm 14.
pub(crate) fn coeff_from_three_bytes(b0: u8, b1: u8, b2: u8) -> Option<FieldElement<Standard>> {
    // Combine clearing of bits and masking
    let z: u32 = ((b0 as u32) | ((b1 as u32) << 8) | ((b2 as u32) << 16)) & 0x7F_FFFF;

    if z < DILITHIUM_Q {
        Some(FieldElement::new(z))
    } else {
        None
    }
}

/// FIPS-204, Algorithm 15.
pub(crate) fn coeff_from_half_byte<P: MlDsaParameters>(b: u32) -> Option<FieldElement<Standard>> {
    debug_assert!((0..=15).contains(&b));

    match P::ETA {
        2 => {
            // (205 * b) >> 10 => floor(b/5)
            // b - 5 * floor(b/5) => b mod 5
            let b_mod_5 = b - 5 * ((205 * b) >> 10);
            (b < 15).then_some(FieldElement::new(conditional_sub_u32(
                2 + DILITHIUM_Q - b_mod_5,
            )))
        }
        4 => (b < 9).then_some(FieldElement::new(conditional_sub_u32(4 + DILITHIUM_Q - b))),
        _ => unreachable!("incorrectly defined ML-DSA MlDsaParameters"),
    }
}

/// FIPS-204, Algorithm 29.
pub fn sample_in_ball<P: MlDsaParameters>(seed: &[u8]) -> Result<RingElement, UnknownCryptoError> {
    let mut c = RingElement::zero();
    let mut ctx = Shake256::new();
    ctx.absorb(seed)?;

    // Squeeze entire block (also done in ref impl) to save squeezes for better performance.
    let mut shake_block = [0u8; SHAKE_256_RATE];
    ctx.squeeze(&mut shake_block)?;
    // SAFETY: Const-sized above to SHAKE_256_RATE.
    let mut signs = u64::from_le_bytes(shake_block[..size_of::<u64>()].try_into().unwrap());
    let mut blockpos = size_of::<u64>();

    for i in (256 - P::TAU)..256 {
        let j: usize;
        loop {
            if blockpos == SHAKE_256_RATE {
                ctx.squeeze(&mut shake_block)?;
                blockpos = 0;
            }

            if shake_block[blockpos] <= i as u8 {
                j = shake_block[blockpos] as usize;
                blockpos += 1;
                break;
            }

            blockpos += 1;
        }

        c[i] = c[j];
        c[j] = FieldElement::new(1) - &FieldElement::new(2 * (signs & 1) as u32);

        signs >>= 1;
    }

    Ok(c)
}

/// FIPS-204, Algorithm 32.
///
/// Shake128 ctx is passed pre-initialized with absorbed rho.
fn rej_ntt_poly(
    shake: &Shake128,
    j: u8,
    i: u8,
    out: &mut RingElementNTT<Standard>,
) -> Result<(), UnknownCryptoError> {
    // rho remains fixed for each of these invocations
    let mut g = shake.clone();
    g.absorb(&[j, i])?; // rho prime

    let mut j = 0;

    // Squeeze entire block (also done in ref impl) to save squeezes for better performance.
    // Because SHAKE_128_RATE evenly divides the per-iter 3 pair sample, we can easily do it
    // here without buffering extra leftover.
    let mut shake_block = [0u8; SHAKE_128_RATE];
    debug_assert_eq!(SHAKE_128_RATE % 3, 0);
    g.squeeze(&mut shake_block)?;
    let mut blockpos = 0usize;

    while j < 256 {
        if blockpos == SHAKE_128_RATE {
            g.squeeze(&mut shake_block)?;
            blockpos = 0;
        }

        // Here again, the indices are safe due to SHAKE_128_RATE % 3 = 0.
        debug_assert!(blockpos + 2 < SHAKE_128_RATE);
        if let Some(coeff) = coeff_from_three_bytes(
            shake_block[blockpos],
            shake_block[blockpos + 1],
            shake_block[blockpos + 2],
        ) {
            out[j] = coeff;
            j += 1;
        }

        blockpos += 3;
    }

    Ok(())
}

#[cfg(any(test, not(any(feature = "alloc", feature = "safe_api"))))]
/// FIPS-204, Algorithm 32 and Algorithm 31.
/// Here we generate the matrix on-the-fly, for each entry needed. This avoids holding
/// the entirety of the matrix in memory at once.
///
/// Matrix A is fully derived from rho, so computing its entries on-the-fly
/// is the exact same as pre-computation.
pub(crate) fn mul_vec_ntt<const K: usize, const L: usize>(
    rho: &[u8],
    v_hat: &VectorNTT<L, Standard>,
    out: &mut VectorNTT<K, RInv>,
) -> Result<(), UnknownCryptoError> {
    debug_assert_eq!(rho.len(), 32);

    let mut ctx = Shake128::new();
    ctx.absorb(rho)?;

    let mut mat_a_ij = RingElementNTT::zero();
    for (i, out_i) in out.elems.iter_mut().enumerate().take(K) {
        *out_i = RingElementNTT::<RInv>::zero();
        for (j, v_hat_j) in v_hat.elems.iter().enumerate().take(L) {
            rej_ntt_poly(&ctx, j as u8, i as u8, &mut mat_a_ij)?;
            *out_i += &(mat_a_ij * *v_hat_j);
        }
    }

    Ok(())
}

#[cfg(any(feature = "alloc", feature = "safe_api"))]
#[derive(Debug, Clone, PartialEq)]
/// Fully expanded matrix A, which we store on the heap as it has previously put too much pressure
/// on the stack.
pub(crate) struct MatrixNTT<const K: usize, const L: usize> {
    // We want to avoid copies on the stack before being moved to heap
    // as happens with Vector(NTT) newtypes, so here we simply define as standard `Vec`.
    mat: Vec<Vec<RingElementNTT<Standard>>>,
}

#[cfg(any(feature = "alloc", feature = "safe_api"))]
impl<const K: usize, const L: usize> Mul<&VectorNTT<L, Standard>> for &MatrixNTT<K, L> {
    type Output = VectorNTT<K, RInv>;

    /// FIPS-204, Algorithm 45 (product operator).
    fn mul(self, rhs: &VectorNTT<L, Standard>) -> Self::Output {
        let mut w_hat = VectorNTT::<K, RInv>::zero();
        for i in 0..K {
            for j in 0..L {
                w_hat[i] += &(self.mat[i][j] * rhs[j]);
            }
        }

        w_hat
    }
}

#[cfg(any(feature = "alloc", feature = "safe_api"))]
impl<const K: usize, const L: usize> MatrixNTT<K, L> {
    /// FIPS-204, Algorithm 32 and Algorithm 31.
    /// Merged to avoid useless re-instantiations of SHAKE128.
    pub(crate) fn expand_a<P: MlDsaParameters>(seed: &[u8]) -> Result<Self, UnknownCryptoError> {
        debug_assert_eq!(K, P::DIM_K);
        debug_assert_eq!(L, P::DIM_L);
        debug_assert_eq!(seed.len(), 32);

        let mut mat_hat = vec![vec![RingElementNTT::<Standard>::zero(); L]; K];
        let mut ctx = Shake128::new();
        ctx.absorb(seed)?;

        for (r, row) in mat_hat.iter_mut().enumerate() {
            for (s, entry) in row.iter_mut().enumerate() {
                // FIPS-204, Algorithm 31:
                rej_ntt_poly(&ctx, s as u8, r as u8, entry)?;
            }
        }

        Ok(Self { mat: mat_hat })
    }
}

/// FIPS-204, Algorithm 33 and Algorithm 30.
/// Merged to avoid useless re-instantiations of SHAKE256.
pub(crate) fn expand_s<const K: usize, const L: usize, P: MlDsaParameters>(
    seed: &[u8],
) -> Result<(Vector<L>, Vector<K>), UnknownCryptoError> {
    debug_assert_eq!(K, P::DIM_K);
    debug_assert_eq!(L, P::DIM_L);
    debug_assert_eq!(seed.len(), 64);

    let mut s1 = Vector::<L>::zero();
    let mut s2 = Vector::<K>::zero();

    let mut ctx = Shake256::new();
    ctx.absorb(seed)?;

    // Squeeze entire block (also done in ref impl) to save squeezes for better performance.
    let mut shake_block = zeroize_wrap!([0u8; SHAKE_256_RATE]);
    let mut blockpos: usize;

    for r in 0..L as u16 {
        let mut h = ctx.clone();
        h.absorb(&r.to_le_bytes())?;

        let mut j = 0;
        h.squeeze(shake_block.as_mut())?;
        blockpos = 0;

        while j < 256 {
            if blockpos == SHAKE_256_RATE {
                h.squeeze(shake_block.as_mut())?;
                blockpos = 0;
            }
            let z = shake_block[blockpos] as u32;
            blockpos += 1;

            if let Some(z0) = coeff_from_half_byte::<P>(z & 0x0F) {
                s1[r as usize][j] = z0;
                j += 1;
            }

            if j < 256
                && let Some(z1) = coeff_from_half_byte::<P>(z >> 4)
            {
                s1[r as usize][j] = z1;
                j += 1;
            }
        }
    }

    for r in 0..K as u16 {
        let mut h = ctx.clone();
        h.absorb(&(r + L as u16).to_le_bytes())?;

        let mut j = 0;
        h.squeeze(shake_block.as_mut())?;
        blockpos = 0;

        while j < 256 {
            if blockpos == SHAKE_256_RATE {
                h.squeeze(shake_block.as_mut())?;
                blockpos = 0;
            }
            let z = shake_block[blockpos] as u32;
            blockpos += 1;

            if let Some(z0) = coeff_from_half_byte::<P>(z & 0x0F) {
                s2[r as usize][j] = z0;
                j += 1;
            }

            if j < 256
                && let Some(z1) = coeff_from_half_byte::<P>(z >> 4)
            {
                s2[r as usize][j] = z1;
                j += 1;
            }
        }
    }

    Ok((s1, s2))
}

/// FIPS-204, Algorithm 34.
///
/// `CLEN`: 32 * c, where c = 1 + bitlen (γ1 − 1)
///
/// - MlDsa44::GAMMA_1_BITLEN = 17 => 576
/// - MlDsa65::GAMMA_1_BITLEN = 19 => 640
/// - MlDsa87::GAMMA_1_BITLEN = 19 => 640
pub(crate) fn expand_mask<const CLEN: usize, const K: usize, const L: usize, P: MlDsaParameters>(
    seed: &[u8],
    kappa: u32,
) -> Result<Vector<L>, UnknownCryptoError> {
    debug_assert_eq!(K, P::DIM_K);
    debug_assert_eq!(L, P::DIM_L);
    debug_assert_eq!(seed.len(), 64);

    let mut y = Vector::<L>::zero();
    let mut v = zeroize_wrap!([0u8; CLEN]);

    let mut ctx = Shake256::new();
    ctx.absorb(seed)?;

    for r in 0..L as u16 {
        let mut h = ctx.clone();
        // NOTE: This would require an unrealistic amount of rejections
        // to actually overflow.
        // kappa should be in range [IntegerToBytes(., 2)]
        if let Some(kappa_r) = kappa
            .checked_add(u32::from(r))
            .and_then(|kappa_r| u16::try_from(kappa_r).ok())
        {
            h.absorb(&kappa_r.to_le_bytes())?;
            h.squeeze(v.as_mut())?;
            P::bitunpack_ring_element_gamma(v.as_ref(), &mut y[r as usize]);
        } else {
            return Err(UnknownCryptoError);
        }
    }

    Ok(y)
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::hazardous::dsa::ml_dsa::internal::{
        MlDsa44, MlDsa65, MlDsa87, MlDsaParameters, fe::DILITHIUM_Q,
        sampling::coeff_from_three_bytes,
    };

    #[test]
    fn test_expand_mask_will_err_kappa_overflow() {
        let seed = [0u8; 64];
        assert!(
            expand_mask::<{ MlDsa44::CLEN }, { MlDsa44::DIM_K }, { MlDsa44::DIM_L }, MlDsa44>(
                &seed,
                u16::MAX as u32
            )
            .is_err()
        );
        assert!(
            expand_mask::<{ MlDsa65::CLEN }, { MlDsa65::DIM_K }, { MlDsa65::DIM_L }, MlDsa65>(
                &seed,
                u16::MAX as u32
            )
            .is_err()
        );
        assert!(
            expand_mask::<{ MlDsa87::CLEN }, { MlDsa87::DIM_K }, { MlDsa87::DIM_L }, MlDsa87>(
                &seed,
                u16::MAX as u32
            )
            .is_err()
        );
        // The signing loop increments kappa by L, so for L = 4 the first value
        // that does not fit in u16 is 65536 (kappa as u16 == 0).
        assert!(
            expand_mask::<{ MlDsa44::CLEN }, { MlDsa44::DIM_K }, { MlDsa44::DIM_L }, MlDsa44>(
                &seed,
                u16::MAX as u32 + 1
            )
            .is_err()
        );
        assert!(
            expand_mask::<{ MlDsa44::CLEN }, { MlDsa44::DIM_K }, { MlDsa44::DIM_L }, MlDsa44>(
                &seed,
                u16::MAX as u32 - (MlDsa44::DIM_L as u32 - 1)
            )
            .is_ok()
        );
    }

    #[test]
    fn test_coeff_from_three_bytes() {
        fn spec(b0: u8, b1: u8, b2: u8) -> Option<u32> {
            let mut b2 = b2;
            if b2 > 127 {
                b2 -= 128;
            }
            let z = 65536 * b2 as u32 + 256 * b1 as u32 + b0 as u32;
            if z < DILITHIUM_Q { Some(z) } else { None }
        }

        // full space for the three bytes is 2.pow(24)
        let mut non_rejected: u64 = 0;
        let mut accepted_z = 0u64;
        for n in 0..(1u32 << 24) {
            let (b0, b1, b2) = (n as u8, (n >> 8) as u8, (n >> 16) as u8);
            if let Some(fe) = coeff_from_three_bytes(b0, b1, b2) {
                assert_eq!(spec(b0, b1, b2).expect("failed"), fe.0);
                non_rejected += 1;
                if b2 < 128 {
                    // b2 bit 7 clearated out
                    accepted_z += 1;
                }
            } else {
                assert!(spec(b0, b1, b2).is_none());
            }
        }

        // if z < DILITHIUM_Q and two byte combinations will hit every z, b2 last bit is cleared.
        assert_eq!(non_rejected, 2 * DILITHIUM_Q as u64);
        assert_eq!(accepted_z, DILITHIUM_Q as u64);
    }

    #[test]
    fn sample_in_ball_has_tau_hammingdistance() {
        let c = sample_in_ball::<MlDsa44>(&[9u8; 64]).unwrap();
        let nonzero = c.coefficients.iter().filter(|&&x| x.0 != 0).count();
        let ones = c
            .coefficients
            .iter()
            .filter(|&&x| x.0 == 1 || x.0 == DILITHIUM_Q - 1)
            .count();

        assert_eq!(nonzero, MlDsa44::TAU);
        assert_eq!(ones, MlDsa44::TAU);

        let c = sample_in_ball::<MlDsa65>(&[9u8; 64]).unwrap();
        let nonzero = c.coefficients.iter().filter(|&&x| x.0 != 0).count();
        let ones = c
            .coefficients
            .iter()
            .filter(|&&x| x.0 == 1 || x.0 == DILITHIUM_Q - 1)
            .count();

        assert_eq!(nonzero, MlDsa65::TAU);
        assert_eq!(ones, MlDsa65::TAU);

        let c = sample_in_ball::<MlDsa87>(&[9u8; 64]).unwrap();
        let nonzero = c.coefficients.iter().filter(|&&x| x.0 != 0).count();
        let ones = c
            .coefficients
            .iter()
            .filter(|&&x| x.0 == 1 || x.0 == DILITHIUM_Q - 1)
            .count();

        assert_eq!(nonzero, MlDsa87::TAU);
        assert_eq!(ones, MlDsa87::TAU);
    }

    #[test]
    #[cfg(any(feature = "alloc", feature = "safe_api"))]
    // NOTE: The difference between pure no_std ML-DSA and heap-available
    // is the caching of matrix A. This tests that both approaches to generating
    // the matrix are equivalent.
    fn test_mul_vec_ntt_matrix_expand_a_equivalence() {
        fn check_equivalence<
            const CLEN: usize,
            const K: usize,
            const L: usize,
            P: MlDsaParameters,
        >() {
            // Deterministically dervie rho and seed for tests
            let mut xof = Shake128::new();
            xof.absorb(b"test_mul_vec_ntt_matrix_expand_a_equivalence")
                .unwrap();

            for _ in 0..64 {
                let (mut rho, mut seed) = ([0u8; 32], [0u8; 64]);
                xof.squeeze(&mut rho).unwrap();
                xof.squeeze(&mut seed).unwrap();

                let v_hat = expand_mask::<CLEN, K, L, P>(&seed, 0).unwrap().ntt();

                let expected = &MatrixNTT::<K, L>::expand_a::<P>(&rho).unwrap() * &v_hat;
                let mut actual = VectorNTT::<K, RInv>::zero();
                mul_vec_ntt::<K, L>(&rho, &v_hat, &mut actual).unwrap();

                assert_eq!(expected, actual);
            }
        }

        check_equivalence::<{ MlDsa44::CLEN }, { MlDsa44::DIM_K }, { MlDsa44::DIM_L }, MlDsa44>();
        check_equivalence::<{ MlDsa65::CLEN }, { MlDsa65::DIM_K }, { MlDsa65::DIM_L }, MlDsa65>();
        check_equivalence::<{ MlDsa87::CLEN }, { MlDsa87::DIM_K }, { MlDsa87::DIM_L }, MlDsa87>();
    }
}
