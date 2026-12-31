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

use crate::hazardous::dsa::ml_dsa::internal::fe::RInv;
use crate::{
    errors::UnknownCryptoError,
    generics::sealed::{Data, Sealed, TryFromBytes},
    hazardous::{
        dsa::ml_dsa::internal::{
            fe::{FieldElement, Hint, RingElement, Standard, Vector, VectorNTT},
            sampling::{expand_mask, expand_s, sample_in_ball},
        },
        hash::sha3::shake256::Shake256,
    },
    util::{array_chunks, array_chunks_mut},
};
use core::{fmt::Debug, marker::PhantomData};
use subtle::{Choice, ConstantTimeEq, ConstantTimeGreater};

#[cfg(not(any(feature = "alloc", feature = "safe_api")))]
use crate::hazardous::dsa::ml_dsa::internal::sampling::mul_vec_ntt;

#[cfg(any(feature = "alloc", feature = "safe_api"))]
use crate::hazardous::dsa::ml_dsa::internal::sampling::MatrixNTT;

#[cfg(feature = "zeroize")]
use zeroize::Zeroize;

pub mod fe;
pub(crate) mod sampling;

pub(crate) const fn bitlen(a: u32) -> u32 {
    u32::BITS.wrapping_sub(a.leading_zeros())
}

#[test]
fn test_bitlen() {
    assert_eq!(bitlen(32), 6);
    assert_eq!(bitlen(31), 5);

    assert_eq!(MlDsa44::GAMMA_1_BITLEN, 17);
    assert_eq!(MlDsa65::GAMMA_1_BITLEN, 19);
    assert_eq!(MlDsa87::GAMMA_1_BITLEN, 19);
}

/// Internal parameters for the three parameter-sets that ML-DSA supports.
pub trait MlDsaParameters: Debug + Sized {
    /// Dilithium constant Q.
    const Q: u32 = 8380417;
    /// Polynomial sizes in T_q/R_q.
    const N: usize = 256;

    /// "# of ±1’s in polynomial c"
    const TAU: usize;
    /// "collision strength of c ̃"
    const LAMBDA: usize;
    /// "private key range"
    const ETA: usize;
    /// bytes used to bitpack a FieldElement for this ETA
    const ETA_BITPACK_SIZE: usize;
    /// "dimensions of A", K
    const DIM_K: usize;
    /// "dimensions of A", L
    const DIM_L: usize;
    /// "coefficient range of y"
    const GAMMA_1: u32;
    /// "low-order rounding range"
    const GAMMA_2: u32;
    /// `bitlen (γ1 − 1)`
    const GAMMA_1_BITLEN: u32 = bitlen(Self::GAMMA_1 - 1);
    /// "# of dropped bits from t"
    const D: u32 = 13;
    /// bytes used to bitpack a FieldElement for this d
    const D_BITPACK_SIZE: usize = 416;
    /// byte used to bitpack w1 during signing
    const W1_BITPACK_SIZE: usize;
    /// maximum w1 value and thus bits needed to repr
    const W1_MAX_VALUE: u32;
    /// "β = τ ⋅ η"
    const BETA: u32;
    /// "max # of 1’s in the hint h"
    const OMEGA: u32;
    /// bytes used to represent the commitment hash during signing.
    const COMMITMENT_HASH_LEN: usize = Self::LAMBDA / 4;
    /// 32 * c, where c = 1 + bitlen (γ1 − 1)
    const CLEN: usize;

    /// Barret M for constant-time Decompose().
    const DECOMPOSE_BARRETT_M: u32;
    /// Barret shift for constant-time Decompose().
    const DECOMPOSE_BARRETT_SHIFT: u32 = 24; // fits all three paramsets
    /// Constant-time Decompose().
    const DECOMPOSE_W1_MAX: u32;

    /// bytes used to encode polynomial as byte signature
    const Z_BITPACK_SIZE: usize;

    /// Size of private signing key in bytes.
    const PRIVATE_KEY_SIZE: usize;
    /// Size of public verification key in bytes.
    const PUBLIC_KEY_SIZE: usize;
    /// Size of public signature in bytes.
    const SIGNATURE_SIZE: usize;

    /// FIPS-204, Algorithm 17.
    fn bitpack_ring_element_eta(w: &RingElement, out: &mut [u8]);

    /// FIPS-204, Algorithm 19.
    fn bitunpack_ring_element_eta(v: &[u8], w: &mut RingElement);

    /// FIPS-204, Algorithm 19.
    fn bitunpack_ring_element_gamma(v: &[u8], w: &mut RingElement);

    /// FIPS-204, Algorithm 28.
    fn bitpack_polynomial_vector_w1(w1: &RingElement, out: &mut [u8]);

    /// FIPS-204, Algorithm 28.
    fn bitpack_polynomial_z(z: &RingElement, out: &mut [u8]);

    #[allow(clippy::chunks_exact_to_as_chunks)] // Self::CONST does not work on as_chunks_mut
    /// FIPS-204, Algorithm 28.
    fn w1_encode<const K: usize>(w1: &Vector<K>, out: &mut [u8]) {
        debug_assert_eq!(K, Self::DIM_K);
        debug_assert_eq!(out.len(), const { K * Self::W1_BITPACK_SIZE });

        for (poly, chunk) in w1
            .elems
            .iter()
            .zip(out.chunks_exact_mut(Self::W1_BITPACK_SIZE))
        {
            Self::bitpack_polynomial_vector_w1(poly, chunk);
        }
    }

    /// FIPS-204, Algorithm 17.
    fn bitpack_ring_element_d(w: &RingElement, out: &mut [u8]) {
        debug_assert_eq!(MlDsa44::D, MlDsa65::D);
        debug_assert_eq!(MlDsa65::D, MlDsa87::D);
        debug_assert_eq!(out.len(), Self::D_BITPACK_SIZE);

        let fe_2power12 = FieldElement::new(1 << 12);
        for (out, coeffs) in
            array_chunks_mut::<_, 13>(out).zip(array_chunks::<_, 8>(&w.coefficients))
        {
            let t = coeffs.map(|coeff| (fe_2power12 - &coeff).0);
            out[0] = t[0] as u8;
            out[1] = ((t[0] >> 8) | (t[1] << 5)) as u8;
            out[2] = (t[1] >> 3) as u8;
            out[3] = ((t[1] >> 11) | (t[2] << 2)) as u8;
            out[4] = ((t[2] >> 6) | (t[3] << 7)) as u8;
            out[5] = (t[3] >> 1) as u8;
            out[6] = ((t[3] >> 9) | (t[4] << 4)) as u8;
            out[7] = (t[4] >> 4) as u8;
            out[8] = ((t[4] >> 12) | (t[5] << 1)) as u8;
            out[9] = ((t[5] >> 7) | (t[6] << 6)) as u8;
            out[10] = (t[6] >> 2) as u8;
            out[11] = ((t[6] >> 10) | (t[7] << 3)) as u8;
            out[12] = (t[7] >> 5) as u8;
        }
    }

    /// FIPS-204, Algorithm 19.
    fn bitunpack_ring_element_d(v: &[u8], w: &mut RingElement) {
        debug_assert_eq!(MlDsa44::D, MlDsa65::D);
        debug_assert_eq!(MlDsa65::D, MlDsa87::D);
        debug_assert_eq!(v.len(), Self::D_BITPACK_SIZE);

        let fe_2power12 = FieldElement::new(1 << 12);
        for (fe, blk) in array_chunks_mut::<_, 8>(&mut w.coefficients).zip(array_chunks::<_, 13>(v))
        {
            let b = blk.map(u32::from);
            let t = [
                b[0] | (b[1] << 8),
                (b[1] >> 5) | (b[2] << 3) | (b[3] << 11),
                (b[3] >> 2) | (b[4] << 6),
                (b[4] >> 7) | (b[5] << 1) | (b[6] << 9),
                (b[6] >> 4) | (b[7] << 4) | (b[8] << 12),
                (b[8] >> 1) | (b[9] << 7),
                (b[9] >> 6) | (b[10] << 2) | (b[11] << 10),
                (b[11] >> 3) | (b[12] << 5),
            ];
            for (dst, &tj) in fe.iter_mut().zip(t.iter()) {
                *dst = fe_2power12 - &FieldElement::new(tj & 0x1FFF);
            }
        }
    }

    /// FIPS-204, Algorithm 22.
    fn pk_encode<const PK_ENCODED_SIZE: usize>(
        rho: &[u8],
        t1: &[RingElement],
    ) -> Result<[u8; PK_ENCODED_SIZE], UnknownCryptoError> {
        debug_assert_eq!(rho.len(), 32);
        debug_assert_eq!(PK_ENCODED_SIZE, Self::PUBLIC_KEY_SIZE);

        let mut pk = [0u8; PK_ENCODED_SIZE];
        let (pk_rho, pk_t1) = pk.split_first_chunk_mut::<32>().ok_or(UnknownCryptoError)?;
        pk_rho.copy_from_slice(rho);

        for (poly, encpoly) in t1
            .iter()
            .take(Self::DIM_K)
            .zip(array_chunks_mut::<_, 320>(pk_t1))
        {
            for (out, coeffs) in
                array_chunks_mut::<_, 5>(encpoly).zip(array_chunks::<_, 4>(&poly.coefficients))
            {
                let c = coeffs.map(|coeff| coeff.0);
                out[0] = c[0] as u8;
                out[1] = ((c[0] >> 8) | (c[1] << 2)) as u8;
                out[2] = ((c[1] >> 6) | (c[2] << 4)) as u8;
                out[3] = ((c[2] >> 4) | (c[3] << 6)) as u8;
                out[4] = (c[3] >> 2) as u8;
            }
        }

        Ok(pk)
    }

    /// FIPS-204, Algorithm 23.
    fn pk_decode<const K: usize>(pk: &[u8]) -> Result<([u8; 32], Vector<K>), UnknownCryptoError> {
        if pk.len() != Self::PUBLIC_KEY_SIZE {
            return Err(UnknownCryptoError);
        }

        let (rho, t1_bytes) = pk.split_first_chunk::<32>().ok_or(UnknownCryptoError)?;

        let mut t1 = Vector::<K>::zero();

        for (poly, encpoly) in t1.elems.iter_mut().zip(array_chunks::<_, 320>(t1_bytes)) {
            for (fe, blk) in
                array_chunks_mut::<_, 4>(&mut poly.coefficients).zip(array_chunks::<_, 5>(encpoly))
            {
                let c = blk.map(u32::from);
                fe[0].0 = (c[0] | (c[1] << 8)) & 0x3FF;
                fe[1].0 = ((c[1] >> 2) | (c[2] << 6)) & 0x3FF;
                fe[2].0 = ((c[2] >> 4) | (c[3] << 4)) & 0x3FF;
                fe[3].0 = ((c[3] >> 6) | (c[4] << 2)) & 0x3FF;
            }
        }

        Ok((*rho, t1))
    }

    #[allow(clippy::chunks_exact_to_as_chunks)] // Self::CONST does not work on as_chunks_mut
    /// FIPS-204, Algorithm 24.
    fn sk_encode<const SK_ENCODED_SIZE: usize, const K: usize, const L: usize>(
        rho: &[u8],
        k: &[u8],
        tr: &[u8],
        s1: &[RingElement],
        s2: &[RingElement],
        t0: &[RingElement],
    ) -> Result<[u8; SK_ENCODED_SIZE], UnknownCryptoError> {
        debug_assert_eq!(rho.len(), 32);
        debug_assert_eq!(k.len(), 32);
        debug_assert_eq!(tr.len(), 64);
        debug_assert_eq!(s1.len(), Self::DIM_L);
        debug_assert_eq!(s2.len(), Self::DIM_K);
        debug_assert_eq!(t0.len(), Self::DIM_K);
        debug_assert_eq!(SK_ENCODED_SIZE, Self::PRIVATE_KEY_SIZE);

        let mut sk = [0u8; SK_ENCODED_SIZE];
        let (sk_rho, rest) = sk.split_first_chunk_mut::<32>().ok_or(UnknownCryptoError)?;
        let (sk_k, rest) = rest
            .split_first_chunk_mut::<32>()
            .ok_or(UnknownCryptoError)?;
        let (sk_tr, rest) = rest
            .split_first_chunk_mut::<64>()
            .ok_or(UnknownCryptoError)?;
        let (sk_s1, rest) = rest
            .split_at_mut_checked(const { Self::ETA_BITPACK_SIZE * Self::DIM_L })
            .ok_or(UnknownCryptoError)?;
        let (sk_s2, sk_t0) = rest
            .split_at_mut_checked(const { Self::ETA_BITPACK_SIZE * Self::DIM_K })
            .ok_or(UnknownCryptoError)?;
        debug_assert_eq!(sk_t0.len(), const { Self::D_BITPACK_SIZE * Self::DIM_K });

        sk_rho.copy_from_slice(rho);
        sk_k.copy_from_slice(k);
        sk_tr.copy_from_slice(tr);
        for (w, out) in s1
            .iter()
            .zip(sk_s1.chunks_exact_mut(Self::ETA_BITPACK_SIZE))
        {
            Self::bitpack_ring_element_eta(w, out);
        }
        for (w, out) in s2
            .iter()
            .zip(sk_s2.chunks_exact_mut(Self::ETA_BITPACK_SIZE))
        {
            Self::bitpack_ring_element_eta(w, out);
        }
        for (w, out) in t0.iter().zip(sk_t0.chunks_exact_mut(Self::D_BITPACK_SIZE)) {
            Self::bitpack_ring_element_d(w, out);
        }

        Ok(sk)
    }

    #[allow(clippy::chunks_exact_to_as_chunks)] // Self::CONST does not work on as_chunks_mut
    #[allow(clippy::type_complexity)]
    /// FIPS-204, Algorithm 25.
    fn sk_decode<const K: usize, const L: usize>(
        sk: &[u8],
    ) -> Result<
        (
            [u8; 32],
            [u8; 32],
            [u8; 64],
            Vector<L>,
            Vector<K>,
            Vector<K>,
        ),
        UnknownCryptoError,
    > {
        if sk.len() != Self::PRIVATE_KEY_SIZE {
            return Err(UnknownCryptoError);
        }

        let (rho, rest) = sk.split_first_chunk::<32>().ok_or(UnknownCryptoError)?;
        let (k, rest) = rest.split_first_chunk::<32>().ok_or(UnknownCryptoError)?;
        let (tr, rest) = rest.split_first_chunk::<64>().ok_or(UnknownCryptoError)?;
        let (sk_s1, rest) = rest
            .split_at_checked(const { Self::ETA_BITPACK_SIZE * Self::DIM_L })
            .ok_or(UnknownCryptoError)?;
        let (sk_s2, sk_t0) = rest
            .split_at_checked(const { Self::ETA_BITPACK_SIZE * Self::DIM_K })
            .ok_or(UnknownCryptoError)?;

        let mut s1 = Vector::<L>::zero();
        let mut s2 = Vector::<K>::zero();
        let mut t0 = Vector::<K>::zero();

        let eta_bound = const { Self::ETA as u32 + 1 };
        let mut reject_outside_bound = Choice::from(0u8);

        for (s1i, bytes) in s1
            .elems
            .iter_mut()
            .zip(sk_s1.chunks_exact(Self::ETA_BITPACK_SIZE))
        {
            Self::bitunpack_ring_element_eta(bytes, s1i);
            reject_outside_bound |= s1i.is_outside_bound(eta_bound);
        }
        for (s2i, bytes) in s2
            .elems
            .iter_mut()
            .zip(sk_s2.chunks_exact(Self::ETA_BITPACK_SIZE))
        {
            Self::bitunpack_ring_element_eta(bytes, s2i);
            reject_outside_bound |= s2i.is_outside_bound(eta_bound);
        }
        for (t0i, bytes) in t0
            .elems
            .iter_mut()
            .zip(sk_t0.chunks_exact(Self::D_BITPACK_SIZE))
        {
            Self::bitunpack_ring_element_d(bytes, t0i);
        }

        if reject_outside_bound.into() {
            return Err(UnknownCryptoError);
        }

        Ok((*rho, *k, *tr, s1, s2, t0))
    }

    #[allow(clippy::chunks_exact_to_as_chunks)] // Self::CONST does not work on as_chunks_mut
    /// FIPS-204, Algorithm 26.
    fn sig_encode<const K: usize, const L: usize, const COMMITHASH_LEN: usize>(
        c_tilde: &[u8],
        z: &Vector<L>,
        h: &Hint<K>,
        out: &mut [u8],
    ) -> Result<(), UnknownCryptoError> {
        debug_assert_eq!(
            Self::SIGNATURE_SIZE,
            const { (Self::Z_BITPACK_SIZE * L) + COMMITHASH_LEN + Self::OMEGA as usize + K }
        );
        debug_assert_eq!(c_tilde.len(), COMMITHASH_LEN);
        debug_assert_eq!(
            out.len(),
            const { (Self::Z_BITPACK_SIZE * L) + COMMITHASH_LEN + Self::OMEGA as usize + K }
        );

        let (cpart, rem) = out
            .split_at_mut_checked(COMMITHASH_LEN)
            .ok_or(UnknownCryptoError)?;
        cpart.copy_from_slice(c_tilde);
        let (zpart, hpart) = rem
            .split_at_mut_checked(const { Self::Z_BITPACK_SIZE * L })
            .ok_or(UnknownCryptoError)?;
        for (p, c) in z
            .elems
            .iter()
            .zip(zpart.chunks_exact_mut(Self::Z_BITPACK_SIZE))
        {
            Self::bitpack_polynomial_z(p, c);
        }

        h.hint_bitpack::<Self>(hpart)
    }

    #[allow(clippy::chunks_exact_to_as_chunks)] // Self::CONST does not work on as_chunks_mut
    /// FIPS-204, Algorithm 27.
    fn sig_decode<const K: usize, const L: usize, const COMMITHASH_LEN: usize>(
        sigma: &[u8],
    ) -> Result<([u8; COMMITHASH_LEN], Vector<L>, Hint<K>), UnknownCryptoError> {
        debug_assert_eq!(
            Self::SIGNATURE_SIZE,
            const { (Self::Z_BITPACK_SIZE * L) + COMMITHASH_LEN + Self::OMEGA as usize + K }
        );

        if sigma.len() != Self::SIGNATURE_SIZE {
            return Err(UnknownCryptoError);
        }

        let (c_tilde, rem) = sigma
            .split_at_checked(COMMITHASH_LEN)
            .ok_or(UnknownCryptoError)?;
        let (polyparts, hintparts) = rem
            .split_at_checked(const { Self::Z_BITPACK_SIZE * L })
            .ok_or(UnknownCryptoError)?;

        let mut z = Vector::<L>::zero();
        for (p, c) in z
            .elems
            .iter_mut()
            .zip(polyparts.chunks_exact(Self::Z_BITPACK_SIZE))
        {
            Self::bitunpack_ring_element_gamma(c, p);
        }

        let h = Hint::<K>::hint_bitunpack::<Self>(hintparts)?;

        let mut c_out = [0u8; COMMITHASH_LEN];
        c_out.copy_from_slice(c_tilde);

        Ok((c_out, z, h))
    }
}

#[derive(Debug, PartialEq, Clone)]
/// ML-DSA-44.
pub struct MlDsa44;

impl MlDsaParameters for MlDsa44 {
    const TAU: usize = 39;
    const LAMBDA: usize = 128;
    const ETA: usize = 2;
    const ETA_BITPACK_SIZE: usize = 96;
    const DIM_K: usize = 4;
    const DIM_L: usize = 4;
    const GAMMA_1: u32 = 1 << 17;
    const GAMMA_2: u32 = (Self::Q - 1) / 88;
    const CLEN: usize = 576;

    const BETA: u32 = 78;
    const OMEGA: u32 = 80;

    const W1_BITPACK_SIZE: usize = 256 * 6 / 8;
    const W1_MAX_VALUE: u32 = 43;

    const DECOMPOSE_BARRETT_M: u32 = 88;
    const DECOMPOSE_W1_MAX: u32 = 43;

    const Z_BITPACK_SIZE: usize = 576;

    const PRIVATE_KEY_SIZE: usize = 2560;
    const PUBLIC_KEY_SIZE: usize = 1312;
    const SIGNATURE_SIZE: usize = 2420;

    fn bitunpack_ring_element_gamma(v: &[u8], w: &mut RingElement) {
        debug_assert_eq!(v.len(), 576);
        let fe_gamma1 = FieldElement::new(Self::GAMMA_1);

        for (a, blk) in array_chunks_mut::<_, 4>(&mut w.coefficients).zip(array_chunks::<_, 9>(v)) {
            let b = blk.map(u32::from);
            let t = [
                b[0] | (b[1] << 8) | (b[2] << 16),
                (b[2] >> 2) | (b[3] << 6) | (b[4] << 14),
                (b[4] >> 4) | (b[5] << 4) | (b[6] << 12),
                (b[6] >> 6) | (b[7] << 2) | (b[8] << 10),
            ];
            for (dst, &tj) in a.iter_mut().zip(t.iter()) {
                *dst = fe_gamma1 - &FieldElement::new(tj & 0x3FFFF);
            }
        }
    }

    fn bitpack_ring_element_eta(w: &RingElement, out: &mut [u8]) {
        debug_assert_eq!(out.len(), Self::ETA_BITPACK_SIZE);
        let fe_eta = FieldElement::new(Self::ETA as u32);
        for (out, coeffs) in
            array_chunks_mut::<_, 3>(out).zip(array_chunks::<_, 8>(&w.coefficients))
        {
            let t = coeffs.map(|coeff| (fe_eta - &coeff).0);
            out[0] = (t[0] | (t[1] << 3) | (t[2] << 6)) as u8;
            out[1] = ((t[2] >> 2) | (t[3] << 1) | (t[4] << 4) | (t[5] << 7)) as u8;
            out[2] = ((t[5] >> 1) | (t[6] << 2) | (t[7] << 5)) as u8;
        }
    }

    fn bitunpack_ring_element_eta(v: &[u8], w: &mut RingElement) {
        debug_assert_eq!(v.len(), Self::ETA_BITPACK_SIZE);
        let fe_eta = FieldElement::new(Self::ETA as u32);
        for (fe, blk) in array_chunks_mut::<_, 8>(&mut w.coefficients).zip(array_chunks::<_, 3>(v))
        {
            let b = blk.map(u32::from);
            fe[0] = fe_eta - &FieldElement::new(b[0] & 7);
            fe[1] = fe_eta - &FieldElement::new((b[0] >> 3) & 7);
            fe[2] = fe_eta - &FieldElement::new((b[0] >> 6) | ((b[1] << 2) & 4));
            fe[3] = fe_eta - &FieldElement::new((b[1] >> 1) & 7);
            fe[4] = fe_eta - &FieldElement::new((b[1] >> 4) & 7);
            fe[5] = fe_eta - &FieldElement::new((b[1] >> 7) | ((b[2] << 1) & 6));
            fe[6] = fe_eta - &FieldElement::new((b[2] >> 2) & 7);
            fe[7] = fe_eta - &FieldElement::new((b[2] >> 5) & 7);
        }
    }

    fn bitpack_polynomial_vector_w1(w1: &RingElement, out: &mut [u8]) {
        debug_assert_eq!(out.len(), Self::W1_BITPACK_SIZE);
        debug_assert!(
            w1.coefficients
                .iter()
                .all(|coeff| coeff.0 <= Self::W1_MAX_VALUE)
        );

        // three bytes will fit 4 coefficients given 6 bits per
        for (o, coeffs) in array_chunks_mut::<_, 3>(out).zip(array_chunks(&w1.coefficients)) {
            let [a, b, c, d] = coeffs.map(|coeff| coeff.0 as u8);

            o[0] = a | (b << 6);
            o[1] = (b >> 2) | (c << 4);
            o[2] = (c >> 4) | (d << 2);
        }
    }

    fn bitpack_polynomial_z(z: &RingElement, out: &mut [u8]) {
        debug_assert_eq!(out.len(), Self::Z_BITPACK_SIZE);

        // nine bytes with 4 cofficients given 18 bits per
        for (o, coeffs) in array_chunks_mut::<_, 9>(out).zip(array_chunks(&z.coefficients)) {
            let [a, b, c, d] = coeffs.map(|coeff| coeff.bitpack_gamma1_offset::<Self>());

            o[0] = a as u8;
            o[1] = (a >> 8) as u8;
            o[2] = ((a >> 16) | (b << 2)) as u8;
            o[3] = (b >> 6) as u8;
            o[4] = ((b >> 14) | (c << 4)) as u8;
            o[5] = (c >> 4) as u8;
            o[6] = ((c >> 12) | (d << 6)) as u8;
            o[7] = (d >> 2) as u8;
            o[8] = (d >> 10) as u8;
        }
    }
}

#[derive(Debug, PartialEq, Clone)]
/// ML-DSA-65.
pub struct MlDsa65;

impl MlDsaParameters for MlDsa65 {
    const TAU: usize = 49;
    const LAMBDA: usize = 192;
    const ETA: usize = 4;
    const ETA_BITPACK_SIZE: usize = 128;
    const DIM_K: usize = 6;
    const DIM_L: usize = 5;
    const GAMMA_1: u32 = 1 << 19;
    const GAMMA_2: u32 = (Self::Q - 1) / 32;
    const CLEN: usize = 640;

    const BETA: u32 = 196;
    const OMEGA: u32 = 55;

    const W1_BITPACK_SIZE: usize = 256 * 4 / 8;
    const W1_MAX_VALUE: u32 = 15;

    const DECOMPOSE_BARRETT_M: u32 = 32;
    const DECOMPOSE_W1_MAX: u32 = 15;

    const Z_BITPACK_SIZE: usize = 640;

    const PRIVATE_KEY_SIZE: usize = 4032;
    const PUBLIC_KEY_SIZE: usize = 1952;
    const SIGNATURE_SIZE: usize = 3309;

    fn bitunpack_ring_element_gamma(v: &[u8], w: &mut RingElement) {
        debug_assert_eq!(v.len(), 640);
        let fe_gamma1 = FieldElement::new(Self::GAMMA_1);

        for (a, blk) in array_chunks_mut::<_, 2>(&mut w.coefficients).zip(array_chunks::<_, 5>(v)) {
            let b = blk.map(u32::from);
            let t0 = b[0] | (b[1] << 8) | (b[2] << 16);
            let t1 = (b[2] >> 4) | (b[3] << 4) | (b[4] << 12);
            a[0] = fe_gamma1 - &FieldElement::new(t0 & 0xFFFFF);
            a[1] = fe_gamma1 - &FieldElement::new(t1 & 0xFFFFF);
        }
    }

    fn bitpack_ring_element_eta(w: &RingElement, out: &mut [u8]) {
        debug_assert_eq!(out.len(), Self::ETA_BITPACK_SIZE);
        let fe_eta = FieldElement::new(Self::ETA as u32);

        for (outelem, [c0, c1]) in out.iter_mut().zip(array_chunks(&w.coefficients)) {
            let t0 = fe_eta - c0;
            let t1 = fe_eta - c1;
            *outelem = (t0.0 | (t1.0 << 4)) as u8;
        }
    }

    fn bitunpack_ring_element_eta(v: &[u8], w: &mut RingElement) {
        debug_assert_eq!(v.len(), Self::ETA_BITPACK_SIZE);
        let fe_eta = FieldElement::new(Self::ETA as u32);

        for (fe, &byte) in array_chunks_mut::<_, 2>(&mut w.coefficients).zip(v.iter()) {
            fe[0] = fe_eta - &FieldElement::new((byte & 0x0F) as u32);
            fe[1] = fe_eta - &FieldElement::new((byte >> 4) as u32);
        }
    }

    fn bitpack_polynomial_vector_w1(w1: &RingElement, out: &mut [u8]) {
        debug_assert_eq!(out.len(), Self::W1_BITPACK_SIZE);
        debug_assert!(
            w1.coefficients
                .iter()
                .all(|coeff| coeff.0 <= Self::W1_MAX_VALUE)
        );

        for (o, [c0, c1]) in out.iter_mut().zip(array_chunks(&w1.coefficients)) {
            *o = c0.0 as u8 | (c1.0 as u8) << 4;
        }
    }

    fn bitpack_polynomial_z(z: &RingElement, out: &mut [u8]) {
        debug_assert_eq!(out.len(), Self::Z_BITPACK_SIZE);

        // 5 bytes with 2 cofficients given 20 bits per
        for (o, coeffs) in array_chunks_mut::<_, 5>(out).zip(array_chunks(&z.coefficients)) {
            let [a, b] = coeffs.map(|coeff| coeff.bitpack_gamma1_offset::<Self>());

            o[0] = a as u8;
            o[1] = (a >> 8) as u8;
            o[2] = ((a >> 16) | (b << 4)) as u8;
            o[3] = (b >> 4) as u8;
            o[4] = (b >> 12) as u8;
        }
    }
}

#[derive(Debug, PartialEq, Clone)]
/// ML-DSA-87.
pub struct MlDsa87;

impl MlDsaParameters for MlDsa87 {
    const TAU: usize = 60;
    const LAMBDA: usize = 256;
    const ETA: usize = 2;
    const ETA_BITPACK_SIZE: usize = 96;
    const DIM_K: usize = 8;
    const DIM_L: usize = 7;
    const GAMMA_1: u32 = 1 << 19;
    const GAMMA_2: u32 = MlDsa65::GAMMA_2;
    const CLEN: usize = MlDsa65::CLEN;

    const BETA: u32 = 120;
    const OMEGA: u32 = 75;

    const W1_BITPACK_SIZE: usize = MlDsa65::W1_BITPACK_SIZE;
    const W1_MAX_VALUE: u32 = MlDsa65::W1_MAX_VALUE;

    const DECOMPOSE_BARRETT_M: u32 = MlDsa65::DECOMPOSE_BARRETT_M;
    const DECOMPOSE_W1_MAX: u32 = MlDsa65::DECOMPOSE_W1_MAX;

    const Z_BITPACK_SIZE: usize = MlDsa65::Z_BITPACK_SIZE;

    const PRIVATE_KEY_SIZE: usize = 4896;
    const PUBLIC_KEY_SIZE: usize = 2592;
    const SIGNATURE_SIZE: usize = 4627;

    fn bitunpack_ring_element_gamma(v: &[u8], w: &mut RingElement) {
        debug_assert_eq!(Self::GAMMA_1, MlDsa65::GAMMA_1);
        debug_assert_eq!(Self::GAMMA_2, MlDsa65::GAMMA_2);
        MlDsa65::bitunpack_ring_element_gamma(v, w);
    }

    fn bitpack_ring_element_eta(w: &RingElement, out: &mut [u8]) {
        debug_assert_eq!(Self::ETA, MlDsa44::ETA);
        MlDsa44::bitpack_ring_element_eta(w, out);
    }

    fn bitunpack_ring_element_eta(v: &[u8], w: &mut RingElement) {
        debug_assert_eq!(Self::ETA, MlDsa44::ETA);
        MlDsa44::bitunpack_ring_element_eta(v, w);
    }

    fn bitpack_polynomial_vector_w1(w1: &RingElement, out: &mut [u8]) {
        MlDsa65::bitpack_polynomial_vector_w1(w1, out);
    }

    fn bitpack_polynomial_z(w1: &RingElement, out: &mut [u8]) {
        MlDsa65::bitpack_polynomial_z(w1, out);
    }
}

/// Internal, generic signing key used across the three ML-DSA parametersets.
pub struct KeyPairInternal<
    const SK_ENCODED_SIZE: usize,
    const PK_ENCODED_SIZE: usize,
    const SIG_ENCODED_SIZE: usize,
    const CLEN: usize,
    const COMMITHASH_LEN: usize,
    const W1_ENCODE_SIZE: usize,
    const K: usize,
    const L: usize,
    P: MlDsaParameters,
> {
    pub(crate) sk: InternalSigningKey<
        SK_ENCODED_SIZE,
        SIG_ENCODED_SIZE,
        CLEN,
        COMMITHASH_LEN,
        W1_ENCODE_SIZE,
        K,
        L,
        P,
    >,
    pub(crate) pk: InternalVerifyingKey<
        PK_ENCODED_SIZE,
        SIG_ENCODED_SIZE,
        CLEN,
        COMMITHASH_LEN,
        W1_ENCODE_SIZE,
        K,
        L,
        P,
    >,
    _phantom: PhantomData<P>,
}

impl<
    const SK_ENCODED_SIZE: usize,
    const PK_ENCODED_SIZE: usize,
    const SIG_ENCODED_SIZE: usize,
    const CLEN: usize,
    const COMMITHASH_LEN: usize,
    const W1_ENCODE_SIZE: usize,
    const K: usize,
    const L: usize,
    P: MlDsaParameters,
>
    KeyPairInternal<
        SK_ENCODED_SIZE,
        PK_ENCODED_SIZE,
        SIG_ENCODED_SIZE,
        CLEN,
        COMMITHASH_LEN,
        W1_ENCODE_SIZE,
        K,
        L,
        P,
    >
{
    /// FIPS-204, Algorithm 6.
    pub fn keygen_internal(seed: &[u8]) -> Result<Self, UnknownCryptoError> {
        debug_assert_eq!(K, P::DIM_K);
        debug_assert_eq!(L, P::DIM_L);
        debug_assert_eq!(seed.len(), 32);

        let mut h = Shake256::new();
        h.absorb(seed)?;
        h.absorb(&[K as u8, L as u8])?;

        let mut expanded_seed = zeroize_wrap!([0u8; 128]);
        h.squeeze(expanded_seed.as_mut())?;

        let (rho, rest) = expanded_seed
            .split_first_chunk::<32>()
            .ok_or(UnknownCryptoError)?;
        let (rhoprime, k) = rest.split_first_chunk::<64>().ok_or(UnknownCryptoError)?;
        let rho = *rho;

        #[cfg(feature = "zeroize")]
        let (mut s1, mut s2) = expand_s::<K, L, P>(rhoprime)?;
        #[cfg(not(feature = "zeroize"))]
        let (s1, s2) = expand_s::<K, L, P>(rhoprime)?;

        let s1_hat = s1.ntt();

        #[allow(unused_mut)]
        // mut not needed normally but allowed here for no_std or there'll be too many cfg's
        let mut t_hat: VectorNTT<K, RInv>;

        #[cfg(any(feature = "alloc", feature = "safe_api"))]
        let mat_a_hat = MatrixNTT::<K, L>::expand_a::<P>(&rho)?;
        #[cfg(any(feature = "alloc", feature = "safe_api"))]
        {
            t_hat = &mat_a_hat * &s1_hat;
        }

        #[cfg(not(any(feature = "alloc", feature = "safe_api")))]
        {
            t_hat = VectorNTT::zero();
            mul_vec_ntt::<K, L>(&rho, &s1_hat, &mut t_hat)?;
        }

        #[cfg(feature = "zeroize")]
        let mut t = t_hat.inverse_ntt_mont() + &s2;
        #[cfg(not(feature = "zeroize"))]
        let t = t_hat.inverse_ntt_mont() + &s2;

        #[cfg(feature = "zeroize")]
        let (mut t1, mut t0) = t.power2round::<P>();
        #[cfg(not(feature = "zeroize"))]
        let (t1, t0) = t.power2round::<P>();

        let pk = P::pk_encode::<PK_ENCODED_SIZE>(&rho, &t1.elems)?;

        let mut tr = [0u8; 64];
        h.reset();
        h.absorb(&pk)?;
        h.squeeze(tr.as_mut())?;

        let sk =
            P::sk_encode::<SK_ENCODED_SIZE, K, L>(&rho, k, &tr, &s1.elems, &s2.elems, &t0.elems)?;

        let ret = Self {
            sk: InternalSigningKey {
                rho,
                sk,
                k: k.try_into().map_err(|_| UnknownCryptoError)?,
                tr_hash: tr,
                s1_hat,
                s2_hat: s2.ntt(),
                t0_hat: t0.ntt(),
                shake256: Shake256::new(),
                is_initialized: false,
                _phantom: PhantomData,
            },
            pk: InternalVerifyingKey {
                rho,
                pk,
                t1,
                #[cfg(any(feature = "alloc", feature = "safe_api"))]
                mat_a_hat,
                shake256: Shake256::new(),
                is_initialized: false,
                _phantom: PhantomData,
            },
            _phantom: PhantomData,
        };

        #[cfg(feature = "zeroize")]
        {
            s1.zeroize();
            s2.zeroize();
            t_hat.zeroize();
            t.zeroize();
            t0.zeroize();
            t1.zeroize();
        }

        Ok(ret)
    }
}

#[cfg_attr(test, derive(Clone))]
/// Internal, generic signing key used across the three ML-DSA parametersets.
pub struct InternalSigningKey<
    const SK_ENCODED_SIZE: usize,
    const SIG_ENCODED_SIZE: usize,
    const CLEN: usize,
    const COMMITHASH_LEN: usize,
    const W1_ENCODE_SIZE: usize,
    const K: usize,
    const L: usize,
    P: MlDsaParameters,
> {
    rho: [u8; 32],
    pub(crate) sk: [u8; SK_ENCODED_SIZE],
    k: [u8; 32],                    // PRIVATE random seed,
    tr_hash: [u8; 64],              // hash of public key `tr`
    s1_hat: VectorNTT<L, Standard>, // SECRET polyvector
    s2_hat: VectorNTT<K, Standard>, // SECRET polyvector
    t0_hat: VectorNTT<K, Standard>, // uncompressed public key
    shake256: Shake256,             // SHAK256 instance for streaming signing
    is_initialized: bool,
    _phantom: PhantomData<P>,
}

impl<
    const SK_ENCODED_SIZE: usize,
    const SIG_ENCODED_SIZE: usize,
    const CLEN: usize,
    const COMMITHASH_LEN: usize,
    const W1_ENCODE_SIZE: usize,
    const K: usize,
    const L: usize,
    P: MlDsaParameters,
> Debug
    for InternalSigningKey<
        SK_ENCODED_SIZE,
        SIG_ENCODED_SIZE,
        CLEN,
        COMMITHASH_LEN,
        W1_ENCODE_SIZE,
        K,
        L,
        P,
    >
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{} {{***OMITTED***}}", stringify!(InternalSigningKey))
    }
}

impl<
    const SK_ENCODED_SIZE: usize,
    const SIG_ENCODED_SIZE: usize,
    const CLEN: usize,
    const COMMITHASH_LEN: usize,
    const W1_ENCODE_SIZE: usize,
    const K: usize,
    const L: usize,
    P: MlDsaParameters,
> Drop
    for InternalSigningKey<
        SK_ENCODED_SIZE,
        SIG_ENCODED_SIZE,
        CLEN,
        COMMITHASH_LEN,
        W1_ENCODE_SIZE,
        K,
        L,
        P,
    >
{
    fn drop(&mut self) {
        #[cfg(feature = "zeroize")]
        {
            self.memzero();
        }
    }
}

impl<
    const SK_ENCODED_SIZE: usize,
    const SIG_ENCODED_SIZE: usize,
    const CLEN: usize,
    const COMMITHASH_LEN: usize,
    const W1_ENCODE_SIZE: usize,
    const K: usize,
    const L: usize,
    P: MlDsaParameters,
> TryFrom<&[u8]>
    for InternalSigningKey<
        SK_ENCODED_SIZE,
        SIG_ENCODED_SIZE,
        CLEN,
        COMMITHASH_LEN,
        W1_ENCODE_SIZE,
        K,
        L,
        P,
    >
{
    type Error = UnknownCryptoError;

    fn try_from(value: &[u8]) -> Result<Self, Self::Error> {
        #[cfg(feature = "zeroize")]
        let (rho, k, tr, mut s1, mut s2, mut t0) = P::sk_decode(value)?;
        #[cfg(not(feature = "zeroize"))]
        let (rho, k, tr, s1, s2, t0) = P::sk_decode(value)?;

        let ret = Self {
            rho,
            sk: value.try_into().map_err(|_| UnknownCryptoError)?, // length check is part of P::sk_decode()
            k,
            tr_hash: tr,
            // Precompute and store NTT of s1,s2,t0 and matrix A hat.
            s1_hat: s1.ntt(),
            s2_hat: s2.ntt(),
            t0_hat: t0.ntt(),
            shake256: Shake256::new(),
            is_initialized: false,
            _phantom: PhantomData,
        };

        #[cfg(feature = "zeroize")]
        {
            s1.zeroize();
            s2.zeroize();
            t0.zeroize();
        }

        Ok(ret)
    }
}

impl<
    const SK_ENCODED_SIZE: usize,
    const SIG_ENCODED_SIZE: usize,
    const CLEN: usize,
    const COMMITHASH_LEN: usize,
    const W1_ENCODE_SIZE: usize,
    const K: usize,
    const L: usize,
    P: MlDsaParameters,
>
    InternalSigningKey<
        SK_ENCODED_SIZE,
        SIG_ENCODED_SIZE,
        CLEN,
        COMMITHASH_LEN,
        W1_ENCODE_SIZE,
        K,
        L,
        P,
    >
{
    /// Signing with `mu` precomputed.
    pub fn sign_internal_with_mu(
        &self,
        mu: &[u8],
        rnd: &[u8],
    ) -> Result<InternalSignature<SIG_ENCODED_SIZE, COMMITHASH_LEN, K, L, P>, UnknownCryptoError>
    {
        debug_assert_eq!(mu.len(), 64);
        debug_assert_eq!(rnd.len(), 32);

        let mut h = Shake256::new();
        h.absorb(&self.k)?;
        h.absorb(rnd)?;
        h.absorb(mu)?;
        let mut rhoprimeprime = zeroize_wrap!([0u8; 64]);
        h.squeeze(rhoprimeprime.as_mut())?;

        let mut counter = 0u32;
        let mut valid_sample = false;

        let mut w1_bytes = zeroize_wrap!([0u8; W1_ENCODE_SIZE]);

        // Commitment hash
        let mut c_tilde = [0u8; COMMITHASH_LEN];
        let mut hint = Hint::<K>::zero();
        let mut z = Vector::<L>::zero();

        // NOTE: We do fully expand the matrix here, if we're provided a heap.
        // If it weren't, we have to re-compute the entire matrix on each rejection sampling iteration
        // as is the case on stack-only operations.
        #[cfg(any(feature = "alloc", feature = "safe_api"))]
        let mat_a_hat = MatrixNTT::<K, L>::expand_a::<P>(&self.rho)?;

        while !valid_sample {
            let y = zeroize_wrap!(expand_mask::<CLEN, K, L, P>(
                rhoprimeprime.as_slice(),
                counter
            )?);

            // If we have heap, use the fully expanded matrix, otherwise compute it on-the-fly.
            #[cfg(any(feature = "alloc", feature = "safe_api"))]
            let w = zeroize_wrap!((&mat_a_hat * &y.ntt()).inverse_ntt_mont());

            #[cfg(not(any(feature = "alloc", feature = "safe_api")))]
            let mut w_hat = zeroize_wrap!(VectorNTT::<K, RInv>::zero());

            #[cfg(not(any(feature = "alloc", feature = "safe_api")))]
            mul_vec_ntt::<K, L>(&self.rho, &y.ntt(), &mut w_hat)?;

            #[cfg(not(any(feature = "alloc", feature = "safe_api")))]
            let w = zeroize_wrap!(w_hat.inverse_ntt_mont());

            let w1 = zeroize_wrap!(w.high_bits::<P>());
            P::w1_encode(&w1, w1_bytes.as_mut());

            // Commitment hash
            h.reset();
            h.absorb(mu)?;
            h.absorb(w1_bytes.as_slice())?;
            h.squeeze(&mut c_tilde)?;

            let c = sample_in_ball::<P>(&c_tilde)?;
            let c_hat = c.into_ntt();
            let c_mul_s1 = zeroize_wrap!((&c_hat * &self.s1_hat).inverse_ntt_mont());
            let c_mul_s2 = zeroize_wrap!((&c_hat * &self.s2_hat).inverse_ntt_mont());

            let w_sub_cs2;
            #[cfg(feature = "zeroize")]
            {
                z = *y + &*c_mul_s1;
                w_sub_cs2 = zeroize_wrap!(*w - &*c_mul_s2);
            }
            #[cfg(not(feature = "zeroize"))]
            {
                z = y + &c_mul_s1;
                w_sub_cs2 = zeroize_wrap!(w - &c_mul_s2);
            }

            let r0 = zeroize_wrap!(w_sub_cs2.low_bits::<P>());
            if bool::from(
                z.is_outside_bound(const { P::GAMMA_1 - P::BETA })
                    | r0.is_outside_bound(const { P::GAMMA_2 - P::BETA }),
            ) {
                // Rejected
                counter = counter.checked_add(L as u32).ok_or(UnknownCryptoError)?;
                continue;
            }

            let c_mul_t0 = zeroize_wrap!((&c_hat * &self.t0_hat).inverse_ntt_mont());
            #[cfg(feature = "zeroize")]
            {
                hint = Hint::<K>::make::<P>(&-*c_mul_t0, &(*w_sub_cs2 + &c_mul_t0));
            }
            #[cfg(not(feature = "zeroize"))]
            {
                hint = Hint::<K>::make::<P>(&-c_mul_t0, &(w_sub_cs2 + &c_mul_t0));
            }

            if bool::from(c_mul_t0.is_outside_bound(P::GAMMA_2) | hint.weight().ct_gt(&P::OMEGA)) {
                // Rejected
                counter = counter.checked_add(L as u32).ok_or(UnknownCryptoError)?;
                continue;
            }

            valid_sample = true;
        }

        let mut sigma = [0u8; SIG_ENCODED_SIZE];
        P::sig_encode::<K, L, COMMITHASH_LEN>(&c_tilde, &z, &hint, &mut sigma)?;

        Ok(InternalSignature {
            sig: sigma,
            c: c_tilde,
            z,
            h: hint,
            _phantom: PhantomData,
        })
    }

    /// FIPS-204, Algorithm 7.
    pub fn sign_internal(
        &self,
        mprime: &[&[u8]],
        rnd: &[u8],
    ) -> Result<InternalSignature<SIG_ENCODED_SIZE, COMMITHASH_LEN, K, L, P>, UnknownCryptoError>
    {
        debug_assert_eq!(rnd.len(), 32);

        let mut h = Shake256::new();
        h.absorb(&self.tr_hash)?;
        for mpart in mprime {
            h.absorb(mpart)?;
        }
        let mut mu = [0u8; 64];
        h.squeeze(&mut mu)?;

        self.sign_internal_with_mu(&mu, rnd)
    }

    /// FIPS-204, Algorithm 2.
    pub fn sign(
        &self,
        m: &[u8],
        ctx: &[u8],
        rnd: &[u8],
    ) -> Result<InternalSignature<SIG_ENCODED_SIZE, COMMITHASH_LEN, K, L, P>, UnknownCryptoError>
    {
        debug_assert_eq!(rnd.len(), 32);
        if ctx.len() > 255 {
            return Err(UnknownCryptoError);
        }

        self.sign_internal(&[&[0u8, ctx.len() as u8], ctx, m], rnd)
    }

    /// Initilize this signing keys internal H, to the state up to where an arbitrarly long
    /// message is hashed before signing.
    pub fn init(&mut self, ctx: &[u8]) -> Result<(), UnknownCryptoError> {
        if ctx.len() > 255 {
            return Err(UnknownCryptoError);
        }

        // The usual streaming is_finalized logic is simply delegated
        // to Shake256. Streaming signing here is basically just a wrapper
        // around this instance. We reset() here everytime beucase init()
        // is the same as new() and a user shouldn't have to call reset()
        // before an init(). reset() direclty isn't provided, as the `ctx`
        // argument is required in terms of mu-input hashing order. So,
        // init() essentially serves as a reset() here as well.

        self.shake256.reset();
        self.shake256.absorb(&self.tr_hash)?;
        self.shake256.absorb(&[0u8, ctx.len() as u8])?;
        self.shake256.absorb(ctx)?;
        self.is_initialized = true;

        Ok(())
    }

    /// Essentially a wrapper over the internal H that hashes a message before signing.
    pub fn update(&mut self, msg: &[u8]) -> Result<(), UnknownCryptoError> {
        if !self.is_initialized {
            return Err(UnknownCryptoError);
        }

        self.shake256.absorb(msg)
    }

    /// Finalize by finishing computation of `mu`.
    pub fn finalize(
        &mut self,
        rnd: &[u8],
    ) -> Result<InternalSignature<SIG_ENCODED_SIZE, COMMITHASH_LEN, K, L, P>, UnknownCryptoError>
    {
        if !self.is_initialized {
            return Err(UnknownCryptoError);
        }

        debug_assert_eq!(rnd.len(), 32);

        let mut mu = [0u8; 64];
        self.shake256.squeeze(&mut mu)?;
        self.is_initialized = false; // shake256 state must not be used again
        self.sign_internal_with_mu(&mu, rnd)
    }
}

#[derive(Debug, Clone)]
/// Internal, generic verifying key used across the three ML-DSA parametersets.
pub struct InternalVerifyingKey<
    const PK_ENCODED_SIZE: usize,
    const SIG_ENCODED_SIZE: usize,
    const CLEN: usize,
    const COMMITHASH_LEN: usize,
    const W1_ENCODE_SIZE: usize,
    const K: usize,
    const L: usize,
    P: MlDsaParameters,
> {
    // rho is only needed to expand matrix A when no heap is available.
    #[cfg_attr(any(feature = "alloc", feature = "safe_api"), allow(dead_code))]
    rho: [u8; 32],
    pub(crate) pk: [u8; PK_ENCODED_SIZE],
    t1: Vector<K>,
    // Only ever store the fully expanded matrix if we have a heap allocator
    // available.
    #[cfg(any(feature = "alloc", feature = "safe_api"))]
    pub(crate) mat_a_hat: MatrixNTT<K, L>,
    shake256: Shake256,
    is_initialized: bool,
    _phantom: PhantomData<P>,
}

impl<
    const PK_ENCODED_SIZE: usize,
    const SIG_ENCODED_SIZE: usize,
    const CLEN: usize,
    const COMMITHASH_LEN: usize,
    const W1_ENCODE_SIZE: usize,
    const K: usize,
    const L: usize,
    P: MlDsaParameters,
> PartialEq
    for InternalVerifyingKey<
        PK_ENCODED_SIZE,
        SIG_ENCODED_SIZE,
        CLEN,
        COMMITHASH_LEN,
        W1_ENCODE_SIZE,
        K,
        L,
        P,
    >
{
    fn eq(&self, other: &Self) -> bool {
        // NOTE: Only compare the encoded key type.
        // This is in line with how mldsa44/65/87 Public<VerifyingKey> is built.
        self.pk == other.pk
    }
}

impl<
    const PK_ENCODED_SIZE: usize,
    const SIG_ENCODED_SIZE: usize,
    const CLEN: usize,
    const COMMITHASH_LEN: usize,
    const W1_ENCODE_SIZE: usize,
    const K: usize,
    const L: usize,
    P: MlDsaParameters,
> TryFrom<&[u8]>
    for InternalVerifyingKey<
        PK_ENCODED_SIZE,
        SIG_ENCODED_SIZE,
        CLEN,
        COMMITHASH_LEN,
        W1_ENCODE_SIZE,
        K,
        L,
        P,
    >
{
    type Error = UnknownCryptoError;

    fn try_from(value: &[u8]) -> Result<Self, Self::Error> {
        let (rho, t1) = P::pk_decode::<K>(value)?;

        Ok(Self {
            rho,
            pk: value.try_into().map_err(|_| UnknownCryptoError)?, // length check is part of P::pk_decode()
            t1,
            #[cfg(any(feature = "alloc", feature = "safe_api"))]
            mat_a_hat: MatrixNTT::<K, L>::expand_a::<P>(&rho)?,
            shake256: Shake256::new(),
            is_initialized: false,
            _phantom: PhantomData,
        })
    }
}

impl<
    const SK_ENCODED_SIZE: usize,
    const PK_ENCODED_SIZE: usize,
    const SIG_ENCODED_SIZE: usize,
    const CLEN: usize,
    const COMMITHASH_LEN: usize,
    const W1_ENCODE_SIZE: usize,
    const K: usize,
    const L: usize,
    P: MlDsaParameters,
>
    TryFrom<
        &InternalSigningKey<
            SK_ENCODED_SIZE,
            SIG_ENCODED_SIZE,
            CLEN,
            COMMITHASH_LEN,
            W1_ENCODE_SIZE,
            K,
            L,
            P,
        >,
    >
    for InternalVerifyingKey<
        PK_ENCODED_SIZE,
        SIG_ENCODED_SIZE,
        CLEN,
        COMMITHASH_LEN,
        W1_ENCODE_SIZE,
        K,
        L,
        P,
    >
{
    type Error = UnknownCryptoError;

    fn try_from(
        value: &InternalSigningKey<
            SK_ENCODED_SIZE,
            SIG_ENCODED_SIZE,
            CLEN,
            COMMITHASH_LEN,
            W1_ENCODE_SIZE,
            K,
            L,
            P,
        >,
    ) -> Result<Self, Self::Error> {
        #[cfg(feature = "zeroize")]
        let (rho, mut k, _tr, mut s1, mut s2, mut t0) = P::sk_decode::<K, L>(&value.sk)?;
        #[cfg(feature = "zeroize")]
        {
            k.zeroize();
            t0.zeroize();
            s1.zeroize();
        }

        #[cfg(not(feature = "zeroize"))]
        let (rho, _k, _tr, _s1, s2, _t0) = P::sk_decode::<K, L>(&value.sk)?;

        #[allow(unused_mut)]
        // mut not needed normally but allowed here for no_std or there'll be too many cfg's
        let mut t_hat: VectorNTT<K, RInv>;

        #[cfg(any(feature = "alloc", feature = "safe_api"))]
        let mat_a_hat = MatrixNTT::<K, L>::expand_a::<P>(&rho)?;
        #[cfg(any(feature = "alloc", feature = "safe_api"))]
        {
            t_hat = &mat_a_hat * &value.s1_hat;
        }

        #[cfg(not(any(feature = "alloc", feature = "safe_api")))]
        {
            t_hat = VectorNTT::zero();
            mul_vec_ntt::<K, L>(&rho, &value.s1_hat, &mut t_hat)?;
        }

        #[cfg(feature = "zeroize")]
        let mut t = t_hat.inverse_ntt_mont() + &s2;
        #[cfg(not(feature = "zeroize"))]
        let t = t_hat.inverse_ntt_mont() + &s2;

        #[cfg(feature = "zeroize")]
        let (t1, mut t0) = t.power2round::<P>();
        #[cfg(not(feature = "zeroize"))]
        let (t1, _t0) = t.power2round::<P>();

        let pk = P::pk_encode::<PK_ENCODED_SIZE>(&rho, &t1.elems)?;

        #[cfg(feature = "zeroize")]
        {
            t_hat.zeroize();
            t.zeroize();
            s2.zeroize();
            t0.zeroize();
        }

        Ok(Self {
            rho,
            pk,
            t1,
            #[cfg(any(feature = "alloc", feature = "safe_api"))]
            mat_a_hat,
            shake256: Shake256::new(),
            is_initialized: false,
            _phantom: PhantomData,
        })
    }
}

impl<
    const PK_ENCODED_SIZE: usize,
    const SIG_ENCODED_SIZE: usize,
    const CLEN: usize,
    const COMMITHASH_LEN: usize,
    const W1_ENCODE_SIZE: usize,
    const K: usize,
    const L: usize,
    P: MlDsaParameters,
>
    InternalVerifyingKey<
        PK_ENCODED_SIZE,
        SIG_ENCODED_SIZE,
        CLEN,
        COMMITHASH_LEN,
        W1_ENCODE_SIZE,
        K,
        L,
        P,
    >
{
    /// FIPS-204, Algorithm 8.
    pub fn verify_internal_with_mu(
        &self,
        mu: &[u8],
        sigma: &InternalSignature<SIG_ENCODED_SIZE, COMMITHASH_LEN, K, L, P>,
    ) -> Result<(), UnknownCryptoError> {
        debug_assert_eq!(mu.len(), 64);

        let c = sample_in_ball::<P>(&sigma.c)?;
        // Az − ct1 ⋅ 2d
        let mut w_approx_hat: VectorNTT<K, RInv>;

        #[cfg(any(feature = "alloc", feature = "safe_api"))]
        {
            w_approx_hat = &self.mat_a_hat * &sigma.z.ntt()
        }
        #[cfg(not(any(feature = "alloc", feature = "safe_api")))]
        {
            w_approx_hat = VectorNTT::zero();
            mul_vec_ntt::<K, L>(&self.rho, &sigma.z.ntt(), &mut w_approx_hat)?
        }

        w_approx_hat -= &(&c.into_ntt() * &self.t1.shift_left_d::<P>().ntt());
        let w_approx = w_approx_hat.inverse_ntt_mont();

        let w1 = w_approx.use_hint::<P>(&sigma.h);
        let mut c_tilde_prime = [0u8; COMMITHASH_LEN];
        let mut w1encoded = [0u8; W1_ENCODE_SIZE];
        P::w1_encode(&w1, &mut w1encoded);

        let mut h = Shake256::new();
        h.absorb(mu)?;
        h.absorb(&w1encoded)?;
        h.squeeze(&mut c_tilde_prime)?;

        // SECURITY: While this is VerifyingKey and therefore should
        // be no leak of secret data if this were vartime, we keep it
        // because is_outside_bound() return Choice and it is the careful
        // approach.
        if bool::from(
            !sigma.z.is_outside_bound(const { P::GAMMA_1 - P::BETA })
                & sigma.c.as_slice().ct_eq(&c_tilde_prime),
        ) {
            Ok(())
        } else {
            Err(UnknownCryptoError)
        }
    }

    /// FIPS-204, Algorithm 8.
    pub fn verify_internal(
        &self,
        mprime: &[&[u8]],
        sigma: &InternalSignature<SIG_ENCODED_SIZE, COMMITHASH_LEN, K, L, P>,
    ) -> Result<(), UnknownCryptoError> {
        let mut tr = [0u8; 64];
        let mut h = Shake256::new();
        h.absorb(&self.pk)?;
        h.squeeze(&mut tr)?;
        h.reset();

        let mut mu = [0u8; 64];
        h.absorb(&tr)?;
        for mpart in mprime {
            h.absorb(mpart)?;
        }
        h.squeeze(&mut mu)?;

        self.verify_internal_with_mu(&mu, sigma)
    }

    /// FIPS-204, Algorithm 3.
    pub fn verify(
        &self,
        m: &[u8],
        sigma: &InternalSignature<SIG_ENCODED_SIZE, COMMITHASH_LEN, K, L, P>,
        ctx: &[u8],
    ) -> Result<(), UnknownCryptoError> {
        if ctx.len() > 255 {
            return Err(UnknownCryptoError);
        }
        self.verify_internal(&[&[0u8, ctx.len() as u8], ctx, m], sigma)
    }

    /// Initilize this signing keys internal H, to the state up to where an arbitrarly long
    /// message is hashed before signing.
    pub fn init(&mut self, ctx: &[u8]) -> Result<(), UnknownCryptoError> {
        if ctx.len() > 255 {
            return Err(UnknownCryptoError);
        }

        // The usual streaming is_finalized logic is simply delegated
        // to Shake256. Streaming signing here is basically just a wrapper
        // around this instance. We reset() here everytime beucase init()
        // is the same as new() and a user shouldn't have to call reset()
        // before an init(). reset() direclty isn't provided, as the `ctx`
        // argument is required in terms of mu-input hashing order. So,
        // init() essentially serves as a reset() here as well.

        self.shake256.reset();
        let mut tr = [0u8; 64];
        self.shake256.absorb(&self.pk)?;
        self.shake256.squeeze(&mut tr)?;

        self.shake256.reset();
        self.shake256.absorb(&tr)?;
        self.shake256.absorb(&[0u8, ctx.len() as u8])?;
        self.shake256.absorb(ctx)?;
        self.is_initialized = true;

        Ok(())
    }

    /// Essentially a wrapper over the internal H that hashes a message before signing.
    pub fn update(&mut self, msg: &[u8]) -> Result<(), UnknownCryptoError> {
        if !self.is_initialized {
            return Err(UnknownCryptoError);
        }

        self.shake256.absorb(msg)
    }

    /// Finalize by finishing computation of `mu`.
    pub fn finalize(
        &mut self,
        sigma: &InternalSignature<SIG_ENCODED_SIZE, COMMITHASH_LEN, K, L, P>,
    ) -> Result<(), UnknownCryptoError> {
        if !self.is_initialized {
            return Err(UnknownCryptoError);
        }

        let mut mu = [0u8; 64];
        self.shake256.squeeze(&mut mu)?;
        self.is_initialized = false; // shake256 state must not be used again
        self.verify_internal_with_mu(&mu, sigma)
    }
}

#[derive(Debug, PartialEq, Clone)]
/// Internal, generic signature used across the three ML-DSA parametersets.
pub struct InternalSignature<
    const SIGNATURE_SIZE: usize,
    const COMMITHASH_LEN: usize,
    const K: usize,
    const L: usize,
    P: MlDsaParameters,
> {
    pub sig: [u8; SIGNATURE_SIZE],
    pub c: [u8; COMMITHASH_LEN],
    pub z: Vector<L>,
    pub h: Hint<K>,
    _phantom: PhantomData<P>,
}

impl<
    const SIGNATURE_SIZE: usize,
    const COMMITHASH_LEN: usize,
    const K: usize,
    const L: usize,
    P: MlDsaParameters,
> TryFrom<&[u8]> for InternalSignature<SIGNATURE_SIZE, COMMITHASH_LEN, K, L, P>
{
    type Error = UnknownCryptoError;

    fn try_from(value: &[u8]) -> Result<Self, Self::Error> {
        let (c, z, h) = P::sig_decode::<K, L, COMMITHASH_LEN>(value)?;

        Ok(Self {
            sig: value.try_into().map_err(|_| UnknownCryptoError)?, // sig_decode() checked
            c,
            z,
            h,
            _phantom: PhantomData,
        })
    }
}

// TypePrimitive + TypeData + Data impls for InternalSigningKey, InternalVerifyingKey, InternalSignature

impl<
    const SIGNATURE_SIZE: usize,
    const COMMITHASH_LEN: usize,
    const K: usize,
    const L: usize,
    P: MlDsaParameters,
> Sealed for InternalSignature<SIGNATURE_SIZE, COMMITHASH_LEN, K, L, P>
{
}

impl<
    const SIGNATURE_SIZE: usize,
    const COMMITHASH_LEN: usize,
    const K: usize,
    const L: usize,
    P: MlDsaParameters,
> AsRef<[u8]> for InternalSignature<SIGNATURE_SIZE, COMMITHASH_LEN, K, L, P>
{
    fn as_ref(&self) -> &[u8] {
        &self.sig
    }
}

impl<
    const SK_ENCODED_SIZE: usize,
    const SIG_ENCODED_SIZE: usize,
    const CLEN: usize,
    const COMMITHASH_LEN: usize,
    const W1_ENCODE_SIZE: usize,
    const K: usize,
    const L: usize,
    P: MlDsaParameters,
> Sealed
    for InternalSigningKey<
        SK_ENCODED_SIZE,
        SIG_ENCODED_SIZE,
        CLEN,
        COMMITHASH_LEN,
        W1_ENCODE_SIZE,
        K,
        L,
        P,
    >
{
}

impl<
    const SK_ENCODED_SIZE: usize,
    const SIG_ENCODED_SIZE: usize,
    const CLEN: usize,
    const COMMITHASH_LEN: usize,
    const W1_ENCODE_SIZE: usize,
    const K: usize,
    const L: usize,
    P: MlDsaParameters,
> AsRef<[u8]>
    for InternalSigningKey<
        SK_ENCODED_SIZE,
        SIG_ENCODED_SIZE,
        CLEN,
        COMMITHASH_LEN,
        W1_ENCODE_SIZE,
        K,
        L,
        P,
    >
{
    // NOTE(brycx): required by `Data`, user-facing API
    // does not expose this directly.
    fn as_ref(&self) -> &[u8] {
        &self.sk
    }
}

impl<
    const PK_ENCODED_SIZE: usize,
    const SIG_ENCODED_SIZE: usize,
    const CLEN: usize,
    const COMMITHASH_LEN: usize,
    const W1_ENCODE_SIZE: usize,
    const K: usize,
    const L: usize,
    P: MlDsaParameters,
> Sealed
    for InternalVerifyingKey<
        PK_ENCODED_SIZE,
        SIG_ENCODED_SIZE,
        CLEN,
        COMMITHASH_LEN,
        W1_ENCODE_SIZE,
        K,
        L,
        P,
    >
{
}

impl<
    const PK_ENCODED_SIZE: usize,
    const SIG_ENCODED_SIZE: usize,
    const CLEN: usize,
    const COMMITHASH_LEN: usize,
    const W1_ENCODE_SIZE: usize,
    const K: usize,
    const L: usize,
    P: MlDsaParameters,
> AsRef<[u8]>
    for InternalVerifyingKey<
        PK_ENCODED_SIZE,
        SIG_ENCODED_SIZE,
        CLEN,
        COMMITHASH_LEN,
        W1_ENCODE_SIZE,
        K,
        L,
        P,
    >
{
    // NOTE(brycx): required by `Data`, user-facing API
    // does not expose this directly.
    fn as_ref(&self) -> &[u8] {
        &self.pk
    }
}

// NOTE: unimplemented!() for trait-required methods that are not applicable to this
// scenario using SigningKey<> and VerifyingKey<>.

impl<
    const SIGNATURE_SIZE: usize,
    const COMMITHASH_LEN: usize,
    const K: usize,
    const L: usize,
    P: MlDsaParameters,
> AsMut<[u8]> for InternalSignature<SIGNATURE_SIZE, COMMITHASH_LEN, K, L, P>
{
    fn as_mut(&mut self) -> &mut [u8] {
        unimplemented!("CORRECTNESS: VerifyingKey is not safe to modify only on encoded bytes.")
    }
}

impl<
    const SIGNATURE_SIZE: usize,
    const COMMITHASH_LEN: usize,
    const K: usize,
    const L: usize,
    P: MlDsaParameters,
> AsMut<[u8; SIGNATURE_SIZE]> for InternalSignature<SIGNATURE_SIZE, COMMITHASH_LEN, K, L, P>
{
    fn as_mut(&mut self) -> &mut [u8; SIGNATURE_SIZE] {
        unimplemented!("CORRECTNESS: VerifyingKey is not safe to modify only on encoded bytes.")
    }
}

impl<
    const PK_ENCODED_SIZE: usize,
    const SIG_ENCODED_SIZE: usize,
    const CLEN: usize,
    const COMMITHASH_LEN: usize,
    const W1_ENCODE_SIZE: usize,
    const K: usize,
    const L: usize,
    P: MlDsaParameters,
> AsMut<[u8]>
    for InternalVerifyingKey<
        PK_ENCODED_SIZE,
        SIG_ENCODED_SIZE,
        CLEN,
        COMMITHASH_LEN,
        W1_ENCODE_SIZE,
        K,
        L,
        P,
    >
{
    fn as_mut(&mut self) -> &mut [u8] {
        unimplemented!("CORRECTNESS: VerifyingKey is not safe to modify only on encoded bytes.")
    }
}

impl<
    const SK_ENCODED_SIZE: usize,
    const SIG_ENCODED_SIZE: usize,
    const CLEN: usize,
    const COMMITHASH_LEN: usize,
    const W1_ENCODE_SIZE: usize,
    const K: usize,
    const L: usize,
    P: MlDsaParameters,
> AsMut<[u8]>
    for InternalSigningKey<
        SK_ENCODED_SIZE,
        SIG_ENCODED_SIZE,
        CLEN,
        COMMITHASH_LEN,
        W1_ENCODE_SIZE,
        K,
        L,
        P,
    >
{
    fn as_mut(&mut self) -> &mut [u8] {
        unimplemented!("CORRECTNESS: SigningKey is not safe to modify only on encoded bytes.")
    }
}

impl<
    const PK_ENCODED_SIZE: usize,
    const SIG_ENCODED_SIZE: usize,
    const CLEN: usize,
    const COMMITHASH_LEN: usize,
    const W1_ENCODE_SIZE: usize,
    const K: usize,
    const L: usize,
    P: MlDsaParameters,
> AsMut<[u8; PK_ENCODED_SIZE]>
    for InternalVerifyingKey<
        PK_ENCODED_SIZE,
        SIG_ENCODED_SIZE,
        CLEN,
        COMMITHASH_LEN,
        W1_ENCODE_SIZE,
        K,
        L,
        P,
    >
{
    fn as_mut(&mut self) -> &mut [u8; PK_ENCODED_SIZE] {
        unimplemented!("CORRECTNESS: VerifyingKey is not safe to modify only on encoded bytes.")
    }
}

impl<
    const SK_ENCODED_SIZE: usize,
    const SIG_ENCODED_SIZE: usize,
    const CLEN: usize,
    const COMMITHASH_LEN: usize,
    const W1_ENCODE_SIZE: usize,
    const K: usize,
    const L: usize,
    P: MlDsaParameters,
> AsMut<[u8; SK_ENCODED_SIZE]>
    for InternalSigningKey<
        SK_ENCODED_SIZE,
        SIG_ENCODED_SIZE,
        CLEN,
        COMMITHASH_LEN,
        W1_ENCODE_SIZE,
        K,
        L,
        P,
    >
{
    fn as_mut(&mut self) -> &mut [u8; SK_ENCODED_SIZE] {
        unimplemented!("CORRECTNESS: SigningKey is not safe to modify only on encoded bytes.")
    }
}

impl<
    const SIGNATURE_SIZE: usize,
    const COMMITHASH_LEN: usize,
    const K: usize,
    const L: usize,
    P: MlDsaParameters,
> Data for InternalSignature<SIGNATURE_SIZE, COMMITHASH_LEN, K, L, P>
{
    fn len(&self) -> usize {
        debug_assert_eq!(self.sig.len(), SIGNATURE_SIZE);
        SIGNATURE_SIZE
    }

    fn is_empty(&self) -> bool {
        SIGNATURE_SIZE == 0
    }

    fn new(_size: usize) -> Result<Self, UnknownCryptoError> {
        unimplemented!("CORRECTNESS: Not applicable for this type.")
    }

    #[cfg(feature = "zeroize")]
    fn memzero(&mut self) {
        unimplemented!(
            "SECURITY: InternalSignature<> is exposed as Public and should never need memzero as part of Drop."
        );
    }
}

impl<
    const SK_ENCODED_SIZE: usize,
    const SIG_ENCODED_SIZE: usize,
    const CLEN: usize,
    const COMMITHASH_LEN: usize,
    const W1_ENCODE_SIZE: usize,
    const K: usize,
    const L: usize,
    P: MlDsaParameters,
> Data
    for InternalSigningKey<
        SK_ENCODED_SIZE,
        SIG_ENCODED_SIZE,
        CLEN,
        COMMITHASH_LEN,
        W1_ENCODE_SIZE,
        K,
        L,
        P,
    >
{
    fn len(&self) -> usize {
        debug_assert_eq!(self.sk.len(), SK_ENCODED_SIZE);
        SK_ENCODED_SIZE
    }

    fn is_empty(&self) -> bool {
        SK_ENCODED_SIZE == 0
    }

    fn new(_size: usize) -> Result<Self, UnknownCryptoError> {
        unimplemented!("CORRECTNESS: Not applicable for this type.")
    }

    #[cfg(feature = "zeroize")]
    fn memzero(&mut self) {
        use zeroize::Zeroize;
        self.sk.iter_mut().zeroize();
        self.k.iter_mut().zeroize();
        self.s1_hat.zeroize();
        self.s2_hat.zeroize();
        self.t0_hat.zeroize();
    }
}

impl<
    const PK_ENCODED_SIZE: usize,
    const SIG_ENCODED_SIZE: usize,
    const CLEN: usize,
    const COMMITHASH_LEN: usize,
    const W1_ENCODE_SIZE: usize,
    const K: usize,
    const L: usize,
    P: MlDsaParameters,
> Data
    for InternalVerifyingKey<
        PK_ENCODED_SIZE,
        SIG_ENCODED_SIZE,
        CLEN,
        COMMITHASH_LEN,
        W1_ENCODE_SIZE,
        K,
        L,
        P,
    >
{
    fn len(&self) -> usize {
        debug_assert_eq!(self.pk.len(), PK_ENCODED_SIZE);
        PK_ENCODED_SIZE
    }

    fn is_empty(&self) -> bool {
        PK_ENCODED_SIZE == 0
    }

    fn new(_size: usize) -> Result<Self, UnknownCryptoError> {
        unimplemented!("CORRECTNESS: Not applicable for this type.")
    }

    #[cfg(feature = "zeroize")]
    fn memzero(&mut self) {
        unimplemented!(
            "SECURITY: InternalVerifyingKey<> is exposed as Public and should never need memzero as part of Drop."
        );
    }
}

impl<
    const SIGNATURE_SIZE: usize,
    const COMMITHASH_LEN: usize,
    const K: usize,
    const L: usize,
    P: MlDsaParameters,
> TryFromBytes for InternalSignature<SIGNATURE_SIZE, COMMITHASH_LEN, K, L, P>
{
    fn try_from_bytes(bytes: &[u8]) -> Result<Self, UnknownCryptoError> {
        // NOTE: Doesn't need the parse_bytes() because it already uses
        // the TypeData::try_from_bytes(), which we define to be custom here.
        Self::try_from(bytes)
    }
}

impl<
    const SK_ENCODED_SIZE: usize,
    const SIG_ENCODED_SIZE: usize,
    const CLEN: usize,
    const COMMITHASH_LEN: usize,
    const W1_ENCODE_SIZE: usize,
    const K: usize,
    const L: usize,
    P: MlDsaParameters,
> TryFromBytes
    for InternalSigningKey<
        SK_ENCODED_SIZE,
        SIG_ENCODED_SIZE,
        CLEN,
        COMMITHASH_LEN,
        W1_ENCODE_SIZE,
        K,
        L,
        P,
    >
{
    fn try_from_bytes(bytes: &[u8]) -> Result<Self, UnknownCryptoError> {
        // NOTE: Doesn't need the parse_bytes() because it already uses
        // the TypeData::try_from_bytes(), which we define to be custom here.
        Self::try_from(bytes)
    }
}

impl<
    const PK_ENCODED_SIZE: usize,
    const SIG_ENCODED_SIZE: usize,
    const CLEN: usize,
    const COMMITHASH_LEN: usize,
    const W1_ENCODE_SIZE: usize,
    const K: usize,
    const L: usize,
    P: MlDsaParameters,
> TryFromBytes
    for InternalVerifyingKey<
        PK_ENCODED_SIZE,
        SIG_ENCODED_SIZE,
        CLEN,
        COMMITHASH_LEN,
        W1_ENCODE_SIZE,
        K,
        L,
        P,
    >
{
    fn try_from_bytes(bytes: &[u8]) -> Result<Self, UnknownCryptoError> {
        // NOTE: Doesn't need the parse_bytes() because it already uses
        // the TypeData::try_from_bytes(), which we define to be custom here.
        Self::try_from(bytes)
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    #[cfg(feature = "safe_api")]
    // format! is only available with std
    fn test_signing_key_omitted_debug() {
        use crate::hazardous::dsa::ml_dsa::internal::MlDsa44;

        let kp = KeyPairInternal::<
            { MlDsa44::PRIVATE_KEY_SIZE },
            { MlDsa44::PUBLIC_KEY_SIZE },
            { MlDsa44::SIGNATURE_SIZE },
            { MlDsa44::CLEN },
            { MlDsa44::COMMITMENT_HASH_LEN },
            { MlDsa44::W1_BITPACK_SIZE * MlDsa44::DIM_K },
            { MlDsa44::DIM_K },
            { MlDsa44::DIM_L },
            MlDsa44,
        >::keygen_internal(&[128u8; 32])
        .unwrap();

        let test_debug_contents = format!("{:?}", kp.sk);

        assert!(!test_debug_contents.contains(&format!("{:?}", kp.sk.rho)));
        assert!(!test_debug_contents.contains(&format!("{:?}", kp.sk.sk)));
        assert!(!test_debug_contents.contains(&format!("{:?}", kp.sk.k)));
        assert!(!test_debug_contents.contains(&format!("{:?}", kp.sk.tr_hash)));
        assert!(!test_debug_contents.contains(&format!("{:?}", kp.sk.s1_hat)));
        assert!(!test_debug_contents.contains(&format!("{:?}", kp.sk.s2_hat)));
        assert!(!test_debug_contents.contains(&format!("{:?}", kp.sk.t0_hat)));
        assert!(!test_debug_contents.contains(&format!("{:?}", kp.sk.shake256)));
        assert!(!test_debug_contents.contains(&format!("{:?}", kp.sk.is_initialized)));
    }

    #[test]
    fn test_err_bad_ctx_init() {
        let mut kp = KeyPairInternal::<
            { MlDsa44::PRIVATE_KEY_SIZE },
            { MlDsa44::PUBLIC_KEY_SIZE },
            { MlDsa44::SIGNATURE_SIZE },
            { MlDsa44::CLEN },
            { MlDsa44::COMMITMENT_HASH_LEN },
            { MlDsa44::W1_BITPACK_SIZE * MlDsa44::DIM_K },
            { MlDsa44::DIM_K },
            { MlDsa44::DIM_L },
            MlDsa44,
        >::keygen_internal(&[128u8; 32])
        .unwrap();

        assert!(kp.sk.init(&[0u8; 256]).is_err());
        assert!(kp.sk.init(&[0u8; 255]).is_ok());

        assert!(kp.pk.init(&[0u8; 256]).is_err());
        assert!(kp.pk.init(&[0u8; 255]).is_ok());
    }

    #[test]
    fn test_partial_eq_verifying_key() {
        let kp1 = KeyPairInternal::<
            { MlDsa44::PRIVATE_KEY_SIZE },
            { MlDsa44::PUBLIC_KEY_SIZE },
            { MlDsa44::SIGNATURE_SIZE },
            { MlDsa44::CLEN },
            { MlDsa44::COMMITMENT_HASH_LEN },
            { MlDsa44::W1_BITPACK_SIZE * MlDsa44::DIM_K },
            { MlDsa44::DIM_K },
            { MlDsa44::DIM_L },
            MlDsa44,
        >::keygen_internal(&[128u8; 32])
        .unwrap();

        let kp2 = KeyPairInternal::<
            { MlDsa44::PRIVATE_KEY_SIZE },
            { MlDsa44::PUBLIC_KEY_SIZE },
            { MlDsa44::SIGNATURE_SIZE },
            { MlDsa44::CLEN },
            { MlDsa44::COMMITMENT_HASH_LEN },
            { MlDsa44::W1_BITPACK_SIZE * MlDsa44::DIM_K },
            { MlDsa44::DIM_K },
            { MlDsa44::DIM_L },
            MlDsa44,
        >::keygen_internal(&[128u8; 32])
        .unwrap();

        let kp3 = KeyPairInternal::<
            { MlDsa44::PRIVATE_KEY_SIZE },
            { MlDsa44::PUBLIC_KEY_SIZE },
            { MlDsa44::SIGNATURE_SIZE },
            { MlDsa44::CLEN },
            { MlDsa44::COMMITMENT_HASH_LEN },
            { MlDsa44::W1_BITPACK_SIZE * MlDsa44::DIM_K },
            { MlDsa44::DIM_K },
            { MlDsa44::DIM_L },
            MlDsa44,
        >::keygen_internal(&[129u8; 32])
        .unwrap();

        assert_eq!(kp1.pk, kp2.pk);
        assert_ne!(kp2.pk, kp3.pk);
    }

    #[test]
    fn test_pk_decode_bad_size() {
        assert!(
            MlDsa44::pk_decode::<{ MlDsa44::DIM_K }>(&[127u8; MlDsa44::PUBLIC_KEY_SIZE - 1])
                .is_err()
        );
        assert!(
            MlDsa44::pk_decode::<{ MlDsa44::DIM_K }>(&[127u8; MlDsa44::PUBLIC_KEY_SIZE + 1])
                .is_err()
        );

        assert!(
            MlDsa65::pk_decode::<{ MlDsa65::DIM_K }>(&[127u8; MlDsa65::PUBLIC_KEY_SIZE - 1])
                .is_err()
        );
        assert!(
            MlDsa65::pk_decode::<{ MlDsa65::DIM_K }>(&[127u8; MlDsa65::PUBLIC_KEY_SIZE + 1])
                .is_err()
        );

        assert!(
            MlDsa87::pk_decode::<{ MlDsa87::DIM_K }>(&[127u8; MlDsa87::PUBLIC_KEY_SIZE - 1])
                .is_err()
        );
        assert!(
            MlDsa87::pk_decode::<{ MlDsa87::DIM_K }>(&[127u8; MlDsa87::PUBLIC_KEY_SIZE + 1])
                .is_err()
        );
    }

    #[test]
    fn test_sk_decode_bad_size() {
        assert!(
            MlDsa44::sk_decode::<{ MlDsa44::DIM_K }, { MlDsa44::DIM_L }>(
                &[127u8; MlDsa44::PRIVATE_KEY_SIZE - 1]
            )
            .is_err()
        );
        assert!(
            MlDsa44::sk_decode::<{ MlDsa44::DIM_K }, { MlDsa44::DIM_L }>(
                &[127u8; MlDsa44::PRIVATE_KEY_SIZE + 1]
            )
            .is_err()
        );

        assert!(
            MlDsa65::sk_decode::<{ MlDsa65::DIM_K }, { MlDsa65::DIM_L }>(
                &[127u8; MlDsa65::PRIVATE_KEY_SIZE - 1]
            )
            .is_err()
        );
        assert!(
            MlDsa65::sk_decode::<{ MlDsa65::DIM_K }, { MlDsa65::DIM_L }>(
                &[127u8; MlDsa65::PRIVATE_KEY_SIZE + 1]
            )
            .is_err()
        );

        assert!(
            MlDsa87::sk_decode::<{ MlDsa87::DIM_K }, { MlDsa87::DIM_L }>(
                &[127u8; MlDsa87::PRIVATE_KEY_SIZE - 1]
            )
            .is_err()
        );
        assert!(
            MlDsa87::sk_decode::<{ MlDsa87::DIM_K }, { MlDsa87::DIM_L }>(
                &[127u8; MlDsa87::PRIVATE_KEY_SIZE + 1]
            )
            .is_err()
        );
    }
}
