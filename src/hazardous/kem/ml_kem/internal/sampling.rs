// MIT License

// Copyright (c) 2025-2027 The orion Developers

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

use super::fe::*;
use super::re::*;
use super::serialization::bytes_to_bits;

use crate::errors::UnknownCryptoError;
use crate::hazardous::hash::sha3::{shake128, shake256};

/// FIPS-203, Algorithm 7.
pub fn sample_ntt(seed: &[u8; 32], ij: &[u8; 2]) -> Result<RingElementNTT, UnknownCryptoError> {
    let mut xof = shake128::Shake128::new();
    xof.absorb(seed)?;
    xof.absorb(ij)?;

    let mut a_hat = RingElementNTT::zero();

    let mut coefficients = a_hat.coefficients.iter_mut();
    while coefficients.len() > 0 {
        let mut c = [0u8; 3];
        xof.squeeze(&mut c)?;

        let d1: i16 = (c[0] as i16) | (((c[1] as i16) & 15) << 8);
        debug_assert!(d1 >= 0 && d1 < 2i16.pow(12));

        let d2: i16 = ((c[1] as i16) >> 4u16) | ((c[2] as i16) << 4u16);
        debug_assert!(d2 >= 0 && d2 < 2i16.pow(12));

        for (d, coeff) in [d1, d2]
            .into_iter()
            .filter(|d| *d < KYBER_Q as i16)
            .zip(coefficients.by_ref())
        {
            *coeff = FieldElement(d as u32);
        }
    }

    Ok(a_hat)
}

/// FIPS-203, Algorithm 8.
///
/// This is combined with PRF_{eta n}.
///
/// See section (4.2) in FIPS 203 on the instantiation of B^{65*eta} <=> PRF
pub fn sample_poly_cbd(
    seed: &[u8],
    b: u8,
    prf_out: &mut [u8],
    bits: &mut [u8],
    eta: usize,
) -> Result<RingElement, UnknownCryptoError> {
    debug_assert_eq!(seed.len(), 32);
    debug_assert!(eta == 2 || eta == 3);

    let mut prf = shake256::Shake256::new();
    prf.absorb(seed)?;
    prf.absorb(&[b])?;
    prf.squeeze(prf_out)?;

    bytes_to_bits(prf_out, bits);

    let mut f: RingElement = RingElement::zero();

    debug_assert_eq!(bits.len() / 512, eta);
    for (coeff, eta_bits) in f.coefficients.iter_mut().zip(bits.chunks_exact(eta << 1)) {
        let (x_bits, y_bits) = eta_bits.split_at(eta);
        let mut x: u8 = 0;
        let mut y: u8 = 0;

        for (x_bit, y_bit) in x_bits.iter().zip(y_bits.iter()) {
            x = x.wrapping_add(*x_bit);
            y = y.wrapping_add(*y_bit);
        }

        debug_assert!(x <= eta as u8);
        debug_assert!(y <= eta as u8);

        *coeff = FieldElement::new(x as u32) - FieldElement::new(y as u32);

        debug_assert!(
            (coeff.0 <= eta as u32)
                || (KYBER_Q.wrapping_sub(eta as u32) <= coeff.0 && coeff.0 < KYBER_Q)
        );
    }

    Ok(f)
}
