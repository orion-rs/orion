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

// Based off of the original Go implementation
//
// Copyright 2012 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//! # About:
//! scrypt as specified in [RFC 7914](https://datatracker.ietf.org/doc/html/rfc7914.html). This implementation is available with features `safe_api` and `alloc`.
//!
//! # Note:
//! - This implementation is only supported on platforms with pointer sizes of
//! at least 32 bits.
//! - This implementation is single-threaded. Values for `p > 1` will not
//!   benefit from the speedup of being run in parallel.
//!
//! # Parameters:
//! - `password`: Password.
//! - `salt`: Salt value.
//! - `logn`: The CPU/Memory cost parameter.
//! - `r`: The blocksize parameter.
//! - `p`: The parallelization parameter.
//! - `dst_out`: Destination buffer for the derived key. The length of the
//!   derived key is implied by the length of `dst_out`.
//! - `expected`: The expected derived key.
//!
//! # Errors:
//! An error will be returned if:
//! - `logn` is `0` or greater than [LOGN_MAX].
//! - `logn >= 16 * r`.
//! - `r` or `p` is 0.
//! - `r * p >=` [RP_MAX].
//! - `r * p >` [RP_BLK_MAX].
//! - `r >` [R_BLK_MAX].
//! - `(1 << logn) * 128 * r >=` [i32::MAX].
//! - The length of `dst_out` is less than 1.
//! - The hashed password does not match the expected when verifying.
//! - `salt` is empty when using [`Scrypt::derive_key_encoded`] or parsing a [`PasswordHash`].
//! - `expected` is empty.
//! - `hash_len` is greater than `(2^32 - 1) * 32` or less than `10` when using [`Scrypt::derive_key_encoded`].
//! - The P-H-C encoding of `salt` and the hash is longer than [`isize::MAX`] bytes when using [`Scrypt::derive_key_encoded`].
//!
//! # Security
//! - `PasswordHash::TryFrom<&str>` and later verification sets no additional bounds on cost parameters.
//!   If `PasswordHash` is attacker-controlled and the cost-parameters are not validated to be within
//!   reasonable bounds, then verifying that password hash may exhaust a machines resources (DoS)
//!   if costs are set too high. Therefor, you should always validate cost-parameters can not coming
//!   from a trusted source.
//! - Salts should always be generated using a CSPRNG.
//!   [`secure_rand_bytes()`] can be used for this.
//! - Please note that when verifying, a copy of the computed password hash is placed into
//! `dst_out`. If the derived hash is considered sensitive and you want to provide defense
//! in depth against an attacker reading your application's private memory, then you as
//! the user are responsible for zeroing out this buffer (see the [`zeroize` crate]).
//! - The minimum recommended length for a salt is `16` bytes.
//! - The minimum recommended length for a hashed password is `16` bytes.
//! - The minimum recommended `logn` is `17`
//! - The minimum recommended `r` is `8`.
//! - The minimum recommended `p` is `1`.
//! - Please check [OWASP] for changes to recommended cost parameters in the future.
//!
//! # Example:
//! ```rust
//! # #[cfg(feature = "safe_api")] {
//! use orion::{hazardous::kdf::scrypt, util};
//!
//! let cost = scrypt::CostParams::new(17, 8, 1).unwrap();
//!
//! let mut salt = [0u8; 64];
//! util::secure_rand_bytes(&mut salt)?;
//!
//! let mut dst_out = [0u8; 64];
//! scrypt::Scrypt::derive_key(b"Secret Password", &salt, &cost, &mut dst_out)?;
//!
//! let mut verify_dst_out = [0u8; 64];
//! assert!(scrypt::Scrypt::verify(&dst_out, b"Secret Password", &salt, &cost, &mut verify_dst_out).is_ok());
//! # }
//! # Ok::<(), orion::errors::UnknownCryptoError>(())
//! ```
//! [`secure_rand_bytes()`]: crate::util::secure_rand_bytes
//! [`zeroize` crate]: https://crates.io/crates/zeroize
//! [OWASP]: https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html#scrypt
//! [RP_MAX]: crate::hazardous::kdf::scrypt::RP_MAX
//! [RP_BLK_MAX]: crate::hazardous::kdf::scrypt::RP_BLK_MAX
//! [R_BLK_MAX]: crate::hazardous::kdf::scrypt::R_BLK_MAX
//! [LOGN_MAX]: crate::hazardous::kdf::scrypt::LOGN_MAX
//! [`Scrypt::derive_key_encoded`]: crate::hazardous::kdf::scrypt::Scrypt::derive_key_encoded
//! [`PasswordHash`]: crate::hazardous::kdf::scrypt::PasswordHash

#[cfg(feature = "safe_api")]
use core::str::FromStr;

use alloc::vec;

#[cfg(feature = "safe_api")]
use crate::Secret;
use crate::errors::UnknownCryptoError;
#[cfg(feature = "safe_api")]
use crate::generics::TypeSpec;
use crate::hazardous::kdf::pbkdf2;
#[cfg(feature = "safe_api")]
use crate::hazardous::kdf::{phc_string_capacity, scrypt::phc::ScryptPhc};
use crate::util::{self, array_chunks, array_chunks_mut};

#[cfg(all(feature = "serde", feature = "safe_api"))]
use serde::{
    de::{self, Deserialize, Deserializer},
    ser::{Serialize, Serializer},
};

#[cfg(feature = "safe_api")]
mod phc;

/// scrypt `r * p` must be less than `2^30`.
pub const RP_MAX: u64 = 1 << 30;
/// scrypt `r * 128 * p` must be less than [i32::MAX].
pub const RP_BLK_MAX: u32 = (i32::MAX as u32) / 128;
/// scrypt `r * 256` must be less than [i32::MAX].
pub const R_BLK_MAX: u32 = (i32::MAX as u32) / 256;
/// scrypt `n * 128 * r` must be less than [i32::MAX].
const N_MAX: u32 = (i32::MAX as u32) / 128;
/// scrypt `1 << logn` must fit in a [u32]. The usable `logn` is lower and depends on `r`,
/// as `(1 << logn) * 128 * r` must be less than [i32::MAX].
pub const LOGN_MAX: u32 = 31;
/// Minimum [`ScryptPasswordHash`] length.
pub const PHC_MIN_HASHLEN: usize = 10; // https://github.com/P-H-C/phc-string-format/blob/master/phc-sf-spec.md#function-duties

#[derive(Debug)]
#[cfg(feature = "safe_api")]
/// Marker type for a password hash, in P-H-C string format, produced by [`Scrypt`]. See [`PasswordHash`] type for convenience.
pub struct ScryptPasswordHash;

#[cfg(feature = "safe_api")]
impl crate::generics::sealed::Sealed for ScryptPasswordHash {}

#[cfg(feature = "safe_api")]
impl TypeSpec for ScryptPasswordHash {
    const NAME: &'static str = stringify!(PasswordHash);
    // Parsing logic in Data-impl under [`Scrypt`] (applies to `parse_bytes()`).
    type TypeData = ScryptPhc;
}

#[cfg(feature = "safe_api")]
#[cfg_attr(docsrs, doc(cfg(feature = "safe_api")))]
/// A type to represent the P-H-C encoded [`PasswordHash`] that [`Scrypt`] returns when used for password hashing.
///
///
/// # Errors:
/// An error will be returned if:
/// - Any of the parameter validations that apply to [`Scrypt`] fails.
/// - The encoded password hash contains whitespace.
/// - The encoded password contains any other fields than: The algorithm name,
///   version, ln, r, p and the salt and password hash.
/// - The encoded password hash contains invalid Base64 encoding.
/// - Any decimal parameter value, such as ln, contains leading zeroes, `+`, or is longer
///   than a single character.
/// - The encoded password hash contains numerical values that cannot
///   be represented as a `u32`.
/// - The parameters in the encoded password hash are not correctly ordered. The ordering must be:
///   - `$scrypt$ln=<value>,r=<value>,p=<value>$<salt>$<hash>`
/// - The decoded password hash is less than [`PHC_MIN_HASHLEN`] bytes.
///
/// # Panics:
/// A panic will occur if:
/// - Overflowing calculations happen on `usize` when decoding the password and salt from Base64.
///
/// # Security:
/// - __**Avoid using**__ `unprotected_as_ref()` to validate passwords. Use instead the provided [`Scrypt::verify`] functions.
/// - This is a secret type and does not include the password hashes in `Debug` impl. However, the entire purpose of this format
///   is for storage, so `unprotected_as_str()` is provided. Only use for storage operations and __**NOT**__ for debugging, risking password
///   hash leaks.
pub type PasswordHash = Secret<ScryptPasswordHash>;

#[cfg(feature = "safe_api")]
impl PasswordHash {
    /// Return the [`CostParams`] this [`PasswordHash`] was created with.
    pub fn cost_params(&self) -> CostParams {
        CostParams {
            logn: self.data.logn,
            blocksize: self.data.blocksize,
            parallelism: self.data.parallelism,
        }
    }
}

#[cfg(all(feature = "serde", feature = "safe_api"))]
#[cfg_attr(docsrs, doc(cfg(all(feature = "serde", feature = "safe_api"))))]
/// `PasswordHash` serializes as would a [`String`](std::string::String). Note that
/// the serialized type likely does not have the same protections that Orion
/// provides, such as constant-time operations. A good rule of thumb is to only
/// serialize these types for storage. Don't operate on the serialized types.
impl Serialize for PasswordHash {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let encoded_string = self.unprotected_as_ref::<str>();
        serializer.serialize_str(encoded_string)
    }
}

#[cfg(all(feature = "serde", feature = "safe_api"))]
#[cfg_attr(docsrs, doc(cfg(all(feature = "serde", feature = "safe_api"))))]
/// `PasswordHash` deserializes from a [`String`](std::string::String).
impl<'de> Deserialize<'de> for PasswordHash {
    fn deserialize<D>(deserializer: D) -> Result<PasswordHash, D::Error>
    where
        D: Deserializer<'de>,
    {
        let encoded_str = String::deserialize(deserializer)?;
        PasswordHash::try_from(encoded_str.as_str()).map_err(de::Error::custom)
    }
}

#[cfg(feature = "safe_api")]
impl TryFrom<&str> for PasswordHash {
    type Error = UnknownCryptoError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Ok(Self::from_data(ScryptPhc::from_str(value)?))
    }
}

#[cfg(feature = "safe_api")]
impl FromStr for PasswordHash {
    type Err = UnknownCryptoError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Ok(Self::from_data(ScryptPhc::from_str(value)?))
    }
}

#[derive(Debug, PartialEq, Clone, Copy)]
/// [`Scrypt`] cost parameters.
pub struct CostParams {
    pub(crate) logn: u32,
    pub(crate) blocksize: u32,
    pub(crate) parallelism: u32,
}

impl CostParams {
    fn validate_cost_parameters(
        logn: u32,
        blocksize: u32,
        parallelism: u32,
    ) -> Result<(), UnknownCryptoError> {
        if logn == 0 || blocksize == 0 || parallelism == 0 {
            return Err(UnknownCryptoError);
        }
        if logn as u64 >= 16u64 * blocksize as u64 {
            return Err(UnknownCryptoError);
        }
        let n = 1u32.checked_shl(logn).ok_or(UnknownCryptoError)?;
        let rp = u64::from(blocksize)
            .checked_mul(u64::from(parallelism))
            .ok_or(UnknownCryptoError)?;
        let blocksize_max = RP_BLK_MAX
            .checked_div(parallelism)
            .ok_or(UnknownCryptoError)?;
        let n_max = N_MAX.checked_div(blocksize).ok_or(UnknownCryptoError)?;
        let fits_indexing =
            rp < RP_MAX && blocksize <= blocksize_max && blocksize <= R_BLK_MAX && n <= n_max;
        if !fits_indexing {
            return Err(UnknownCryptoError);
        }

        Ok(())
    }

    /// Validate and create new [`CostParams`].
    pub fn new(logn: u32, blocksize: u32, parallelism: u32) -> Result<Self, UnknownCryptoError> {
        Self::validate_cost_parameters(logn, blocksize, parallelism)?;

        Ok(Self {
            logn,
            blocksize,
            parallelism,
        })
    }

    /// Convert traditional `n` cost parameter to `logn`.
    pub fn logn_from_n(n: u64) -> Result<u32, UnknownCryptoError> {
        if n < 2 || !n.is_power_of_two() {
            return Err(UnknownCryptoError);
        }

        Ok(n.trailing_zeros())
    }

    /// Get the `logn` parameter for this [`CostParams`].
    pub fn logn(&self) -> u32 {
        self.logn
    }

    /// Get the `blocksize` parameter for this [`CostParams`].
    pub fn blocksize(&self) -> u32 {
        self.blocksize
    }

    /// Get the `parallelism` parameter for this [`CostParams`].
    pub fn parallelism(&self) -> u32 {
        self.parallelism
    }
}

// Applies Salsa20/8 to the XOR of 16 numbers from tmp and inn,
// and puts the result into both tmp and out.
#[rustfmt::skip]
fn salsa_xor(tmp: &mut [u32; 16], inn: &[u32; 16], out: &mut [u32; 16]) {
    let w0 = tmp[0] ^ inn[0];
    let w1 = tmp[1] ^ inn[1];
    let w2 = tmp[2] ^ inn[2];
    let w3 = tmp[3] ^ inn[3];
    let w4 = tmp[4] ^ inn[4];
    let w5 = tmp[5] ^ inn[5];
    let w6 = tmp[6] ^ inn[6];
    let w7 = tmp[7] ^ inn[7];
    let w8 = tmp[8] ^ inn[8];
    let w9 = tmp[9] ^ inn[9];
    let w10 = tmp[10] ^ inn[10];
    let w11 = tmp[11] ^ inn[11];
    let w12 = tmp[12] ^ inn[12];
    let w13 = tmp[13] ^ inn[13];
    let w14 = tmp[14] ^ inn[14];
    let w15 = tmp[15] ^ inn[15];

    let mut x0 = w0;
    let mut x1 = w1;
    let mut x2 = w2;
    let mut x3 = w3;
    let mut x4 = w4;
    let mut x5 = w5;
    let mut x6 = w6;
    let mut x7 = w7;
    let mut x8 = w8;
    let mut x9 = w9;
    let mut x10 = w10;
    let mut x11 = w11;
    let mut x12 = w12;
    let mut x13 = w13;
    let mut x14 = w14;
    let mut x15 = w15;

    for _ in (0..8).step_by(2) {
        x4 ^= x0.wrapping_add(x12).rotate_left(7);
		x8 ^= x4.wrapping_add(x0).rotate_left(9);
		x12 ^= x8.wrapping_add(x4).rotate_left(13);
		x0 ^= x12.wrapping_add(x8).rotate_left(18);

		x9 ^= x5.wrapping_add(x1).rotate_left(7);
		x13 ^= x9.wrapping_add(x5).rotate_left(9);
		x1 ^= x13.wrapping_add(x9).rotate_left(13);
		x5 ^= x1.wrapping_add(x13).rotate_left(18);

		x14 ^= x10.wrapping_add(x6).rotate_left(7);
		x2 ^= x14.wrapping_add(x10).rotate_left(9);
		x6 ^= x2.wrapping_add(x14).rotate_left(13);
		x10 ^= x6.wrapping_add(x2).rotate_left(18);

		x3 ^= x15.wrapping_add(x11).rotate_left(7);
		x7 ^= x3.wrapping_add(x15).rotate_left(9);
		x11 ^= x7.wrapping_add(x3).rotate_left(13);
		x15 ^= x11.wrapping_add(x7).rotate_left(18);

		x1 ^= x0.wrapping_add(x3).rotate_left(7);
		x2 ^= x1.wrapping_add(x0).rotate_left(9);
		x3 ^= x2.wrapping_add(x1).rotate_left(13);
		x0 ^= x3.wrapping_add(x2).rotate_left(18);

		x6 ^= x5.wrapping_add(x4).rotate_left(7);
		x7 ^= x6.wrapping_add(x5).rotate_left(9);
		x4 ^= x7.wrapping_add(x6).rotate_left(13);
		x5 ^= x4.wrapping_add(x7).rotate_left(18);

		x11 ^= x10.wrapping_add(x9).rotate_left(7);
		x8 ^= x11.wrapping_add(x10).rotate_left(9);
		x9 ^= x8.wrapping_add(x11).rotate_left(13);
		x10 ^= x9.wrapping_add(x8).rotate_left(18);

		x12 ^= x15.wrapping_add(x14).rotate_left(7);
		x13 ^= x12.wrapping_add(x15).rotate_left(9);
		x14 ^= x13.wrapping_add(x12).rotate_left(13);
		x15 ^= x14.wrapping_add(x13).rotate_left(18);
    }

    x0 = x0.wrapping_add(w0);
    x1 = x1.wrapping_add(w1);
    x2 = x2.wrapping_add(w2);
    x3 = x3.wrapping_add(w3);
    x4 = x4.wrapping_add(w4);
    x5 = x5.wrapping_add(w5);
    x6 = x6.wrapping_add(w6);
    x7 = x7.wrapping_add(w7);
    x8 = x8.wrapping_add(w8);
    x9 = x9.wrapping_add(w9);
    x10 = x10.wrapping_add(w10);
    x11 = x11.wrapping_add(w11);
    x12 = x12.wrapping_add(w12);
    x13 = x13.wrapping_add(w13);
    x14 = x14.wrapping_add(w14);
    x15 = x15.wrapping_add(w15);

    out[0] = x0; tmp[0] = x0;
    out[1] = x1; tmp[1] = x1;
    out[2] = x2; tmp[2] = x2;
    out[3] = x3; tmp[3] = x3;
    out[4] = x4; tmp[4] = x4;
    out[5] = x5; tmp[5] = x5;
    out[6] = x6; tmp[6] = x6;
    out[7] = x7; tmp[7] = x7;
    out[8] = x8; tmp[8] = x8;
    out[9] = x9; tmp[9] = x9;
    out[10] = x10; tmp[10] = x10;
    out[11] = x11; tmp[11] = x11;
    out[12] = x12; tmp[12] = x12;
    out[13] = x13; tmp[13] = x13;
    out[14] = x14; tmp[14] = x14;
    out[15] = x15; tmp[15] = x15;
}

fn block_mix(tmp: &mut [u32; 16], inn: &[u32], out: &mut [u32]) -> Result<(), UnknownCryptoError> {
    debug_assert_eq!(inn.len(), out.len());

    *tmp = *inn.last_chunk().ok_or(UnknownCryptoError)?;
    let (even, odd) = out
        .split_at_mut_checked(out.len() / 2)
        .ok_or(UnknownCryptoError)?;

    for ((inn, even), odd) in array_chunks::<_, 32>(inn)
        .zip(array_chunks_mut(even))
        .zip(array_chunks_mut(odd))
    {
        let (inn_even, inn_odd) = inn.split_first_chunk().ok_or(UnknownCryptoError)?;
        salsa_xor(tmp, inn_even, even);
        salsa_xor(tmp, inn_odd.first_chunk().ok_or(UnknownCryptoError)?, odd);
    }

    Ok(())
}

// The first two numbers of the last block, as a LE.
fn integer(b: &[u32]) -> Result<u64, UnknownCryptoError> {
    let last = b.last_chunk::<16>().ok_or(UnknownCryptoError)?;

    Ok(u64::from(last[0]) | u64::from(last[1]) << 32)
}

#[allow(non_snake_case)]
fn xor_row(x: &mut [u32], N: usize, v: &[u32]) -> Result<(), UnknownCryptoError> {
    // NOTE: N is a power of two, larger than one.
    let j = (integer(x)? & N.wrapping_sub(1) as u64) as usize;
    let row = v.chunks_exact(x.len()).nth(j).ok_or(UnknownCryptoError)?;
    xor_slices!(row, x);

    Ok(())
}

// The length of x and y is 32 * r, b is 128 * r and v is 32 * N * r.
#[allow(non_snake_case)]
fn smix(
    b: &mut [u8],
    N: usize,
    v: &mut [u32],
    x: &mut [u32],
    y: &mut [u32],
) -> Result<(), UnknownCryptoError> {
    let R = x.len();
    if R == 0 {
        return Err(UnknownCryptoError);
    }
    debug_assert_eq!(R % 32, 0);
    debug_assert_eq!(R, y.len());
    debug_assert_eq!(Some(b.len()), R.checked_mul(4));
    debug_assert_eq!(Some(v.len()), R.checked_mul(N));
    debug_assert!(N.is_power_of_two() && N >= 2);

    let mut tmp = [0u32; 16];

    for (x, b) in x.iter_mut().zip(array_chunks(b)) {
        *x = u32::from_le_bytes(*b);
    }

    let mut rows = v.chunks_exact_mut(R);
    while let (Some(row_0), Some(row_1)) = (rows.next(), rows.next()) {
        row_0.copy_from_slice(x);
        block_mix(&mut tmp, x, y)?;

        row_1.copy_from_slice(y);
        block_mix(&mut tmp, y, x)?;
    }

    for _ in (0..N).step_by(2) {
        xor_row(x, N, v)?;
        block_mix(&mut tmp, x, y)?;

        xor_row(y, N, v)?;
        block_mix(&mut tmp, y, x)?;
    }

    for (x, b) in x.iter().zip(array_chunks_mut(b)) {
        *b = x.to_le_bytes();
    }

    Ok(())
}

#[derive(Debug)]
/// Scrypt Password-Based Key Derivation Function as specified in the [RFC 7914](https://datatracker.ietf.org/doc/html/rfc7914.html).
pub struct Scrypt {}

impl Scrypt {
    #[cfg(feature = "safe_api")]
    #[allow(clippy::too_many_arguments)]
    #[must_use = "SECURITY WARNING: Ignoring a Result can have real security implications."]
    /// Equivalent to [`Self::derive_key`] but returns a P-H-C encoded [`PasswordHash`] object.
    pub fn derive_key_encoded(
        password: &[u8],
        salt: &[u8],
        cost: &CostParams,
        hash_len: usize,
    ) -> Result<PasswordHash, UnknownCryptoError> {
        // RFC 7914 puts no length restrictions on salt, which is allowed empty
        // when working with raw KDF API (e.g. deriving encryption keys, not storing passwords)
        // but we restrict the password to non-empty when working with P-H-C encoded ones.
        if salt.is_empty() {
            return Err(UnknownCryptoError);
        }
        if hash_len < PHC_MIN_HASHLEN || hash_len as u64 > u64::from(u32::MAX) * 32 {
            return Err(UnknownCryptoError);
        }

        // Make sure we can allocate the P-H-C encoded hash vec![]
        let _ = phc_string_capacity(salt.len(), hash_len)?;

        let mut pwhash = ScryptPhc {
            variant: ScryptPhc::VALID_VARIANT.into(),
            logn: cost.logn,
            blocksize: cost.blocksize,
            parallelism: cost.parallelism,
            salt: salt.to_vec(),
            hash: vec![0u8; hash_len],
            phc_string: String::new(),
        };

        Self::derive_key(password, salt, cost, &mut pwhash.hash)?;
        pwhash.encode_to_phc()?;

        Ok(PasswordHash::from_data(pwhash))
    }

    #[cfg(feature = "safe_api")]
    #[allow(clippy::too_many_arguments)]
    #[must_use = "SECURITY WARNING: Ignoring a Result can have real security implications."]
    /// Equivalent to [`Self::verify`] but verifies a P-H-C encoded [`PasswordHash`] object.
    pub fn verify_encoded(
        expected: &PasswordHash,
        password: &[u8],
    ) -> Result<(), UnknownCryptoError> {
        let cost = CostParams::new(
            expected.data.logn,
            expected.data.blocksize,
            expected.data.parallelism,
        )?;

        let actual = Self::derive_key_encoded(
            password,
            &expected.data.salt,
            &cost,
            expected.data.hash.len(),
        )?;

        if expected != &actual {
            Err(UnknownCryptoError)
        } else {
            Ok(())
        }
    }

    #[must_use = "SECURITY WARNING: Ignoring a Result can have real security implications."]
    /// scrypt key derivation function as specified in [RFC 7914](https://datatracker.ietf.org/doc/html/rfc7914.html).
    pub fn derive_key(
        password: &[u8],
        salt: &[u8],
        cost: &CostParams,
        dst_out: &mut [u8],
    ) -> Result<(), UnknownCryptoError> {
        let n = (1u32 << cost.logn) as usize;
        let r = cost.blocksize as usize;
        let p = cost.parallelism as usize;

        let xlen: usize = r.checked_mul(32).ok_or(UnknownCryptoError)?;
        let vlen: usize = xlen.checked_mul(n).ok_or(UnknownCryptoError)?;
        let mut x = vec![0u32; xlen];
        let mut y = vec![0u32; xlen];
        let mut v = vec![0u32; vlen];
        let chunklen: usize = r.checked_mul(128).ok_or(UnknownCryptoError)?;
        let blen: usize = chunklen.checked_mul(p).ok_or(UnknownCryptoError)?;
        let mut b = zeroize_wrap!(vec![0u8; blen]);
        pbkdf2::Pbkdf2::<pbkdf2::SHA256>::derive_key(password, salt, 1, b.as_mut())?;

        if chunklen == 0 {
            // NOTE: Should never be 0 if [`CostParam`] validated fine
            return Err(UnknownCryptoError);
        }
        for chunk in b.chunks_exact_mut(chunklen) {
            smix(chunk, n, &mut v, &mut x, &mut y)?;
        }

        pbkdf2::Pbkdf2::<pbkdf2::SHA256>::derive_key(password, b.as_ref(), 1, dst_out)?;

        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    #[must_use = "SECURITY WARNING: Ignoring a Result can have real security implications."]
    /// Verify a scrypt derived key in constant time.
    pub fn verify(
        expected: &[u8],
        password: &[u8],
        salt: &[u8],
        cost: &CostParams,
        dst_out: &mut [u8],
    ) -> Result<(), UnknownCryptoError> {
        Self::derive_key(password, salt, cost, dst_out)?;
        util::secure_cmp(dst_out, expected)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(any(feature = "safe_api"))]
    use core::str::FromStr;

    #[cfg(any(feature = "safe_api"))]
    #[test]
    fn test_hashlen_max() {
        let cost = CostParams::new(4, 8, 1).unwrap();

        for hash_len in [
            #[cfg(target_pointer_width = "64")]
            0x1F_FFFF_FFE1,
            isize::MAX as usize / 4 * 3,
            isize::MAX as usize,
            isize::MAX as usize + 1,
            usize::MAX,
        ] {
            assert!(Scrypt::derive_key_encoded(b"password", b"salt", &cost, hash_len).is_err());
        }
    }

    #[cfg(all(feature = "serde", feature = "safe_api"))]
    mod test_serde_impls {
        use super::*;

        #[test]
        fn test_valid_deserialization() {
            let encoded_hash = "$scrypt$ln=16,r=8,p=1$aM15713r3Xsvxbi31lqr1Q$nFNh2CVHVjNldFVKDHDlm4CbdRSCdEBsjjJxD+iCs5E";
            let expected = PasswordHash::try_from(encoded_hash).unwrap();
            let deserialized: PasswordHash =
                serde_json::from_str(format!("\"{encoded_hash}\"").as_str()).unwrap();
            assert_eq!(deserialized, expected);
        }

        #[test]
        fn test_valid_serialization() {
            let encoded_hash = "$scrypt$ln=16,r=8,p=1$aM15713r3Xsvxbi31lqr1Q$nFNh2CVHVjNldFVKDHDlm4CbdRSCdEBsjjJxD+iCs5E";
            let hash = PasswordHash::try_from(encoded_hash).unwrap();
            let serialized: String = serde_json::to_string(&hash).unwrap();
            assert_eq!(serialized, format!("\"{encoded_hash}\""));
        }
    }

    #[test]
    #[cfg(feature = "safe_api")]
    fn test_get_cost_params() {
        let valid = "$scrypt$ln=16,r=8,p=1$aM15713r3Xsvxbi31lqr1Q$nFNh2CVHVjNldFVKDHDlm4CbdRSCdEBsjjJxD+iCs5E";
        let hash = PasswordHash::try_from(valid).unwrap();
        assert_eq!(PasswordHash::from_str(valid).unwrap(), hash);
        let costp = hash.cost_params();
        assert_eq!(CostParams::new(16, 8, 1).unwrap(), costp);
    }

    #[test]
    fn test_documented_cost_limits() {
        // logn >= 16 * r
        assert!(CostParams::new(15, 1, 1).is_ok());
        assert!(CostParams::new(16, 1, 1).is_err());
        // r * p > RP_BLK_MAX
        assert!(CostParams::new(1, 1, RP_BLK_MAX).is_ok());
        assert!(CostParams::new(1, 1, RP_BLK_MAX + 1).is_err());
        // r > R_BLK_MAX
        assert!(CostParams::new(1, R_BLK_MAX, 1).is_ok());
        assert!(CostParams::new(1, R_BLK_MAX + 1, 1).is_err());
        // (1 << logn) * 128 * r >= i32::MAX
        assert!(CostParams::new(20, 15, 1).is_ok());
        assert!(CostParams::new(20, 16, 1).is_err());
    }

    #[cfg(any(feature = "safe_api", feature = "alloc"))]
    mod test_verify {
        use crate::hazardous::kdf::scrypt::CostParams;

        use super::*;
        use alloc::vec;

        #[test]
        fn test_verify_input() {
            let password = b"password";
            let salt = b"salt";
            const DK_LEN: usize = 32;
            let cost = CostParams::new(CostParams::logn_from_n(2).unwrap(), 10, 10).unwrap();
            let expected_dk: [u8; DK_LEN] = [
                72, 44, 133, 142, 34, 144, 85, 230, 47, 65, 224, 236, 129, 154, 94, 225, 139, 219,
                135, 37, 26, 83, 79, 117, 172, 217, 90, 197, 229, 10, 161, 95,
            ];
            let modified_dk: [u8; DK_LEN] = [
                73, 44, 133, 142, 34, 144, 85, 230, 47, 65, 224, 236, 129, 154, 94, 225, 139, 219,
                135, 37, 26, 83, 79, 117, 172, 217, 90, 197, 229, 10, 161, 95,
            ];
            let mut dst_out = vec![0u8; DK_LEN];
            assert!(Scrypt::verify(&expected_dk, password, salt, &cost, &mut dst_out).is_ok());
            assert!(Scrypt::verify(&modified_dk, password, salt, &cost, &mut dst_out).is_err());
            assert!(Scrypt::verify(&expected_dk, password, b"tlas", &cost, &mut dst_out).is_err());

            let mut dkshort = [0u8; DK_LEN - 1];
            let mut dklong = [0u8; DK_LEN + 1];
            let mut dkzero = [0u8; 0];
            assert!(Scrypt::verify(&expected_dk, password, salt, &cost, &mut dkshort).is_err());
            assert!(Scrypt::verify(&expected_dk, password, salt, &cost, &mut dklong).is_err());
            assert!(Scrypt::verify(&expected_dk, password, salt, &cost, &mut dkzero).is_err());
        }
    }

    #[cfg(any(feature = "safe_api", feature = "alloc"))]
    mod test_derive_key {
        use crate::hazardous::kdf::scrypt::CostParams;

        use super::Scrypt;
        use alloc::vec;

        struct ScryptVector<'a> {
            password: &'a [u8],
            salt: &'a [u8],
            n: u32,
            r: u32,
            p: u32,
            dk_len: usize,
            expected_dk: &'a [u8],
        }

        // Test vectors are from [RFC 7914](https://datatracker.ietf.org/doc/html/rfc7914.html#section-12)
        static SCRYPT_VECTORS: [ScryptVector<'_>; 7] = [
            ScryptVector {
                password: b"password",
                salt: b"salt",
                n: 2,
                r: 10,
                p: 10,
                dk_len: 32,
                expected_dk: &[
                    72, 44, 133, 142, 34, 144, 85, 230, 47, 65, 224, 236, 129, 154, 94, 225, 139,
                    219, 135, 37, 26, 83, 79, 117, 172, 217, 90, 197, 229, 10, 161, 95,
                ],
            },
            ScryptVector {
                password: b"password",
                salt: b"salt",
                n: 16,
                r: 100,
                p: 100,
                dk_len: 32,
                expected_dk: &[
                    136, 189, 94, 219, 82, 209, 221, 0, 24, 135, 114, 173, 54, 23, 18, 144, 34, 78,
                    116, 130, 149, 37, 177, 141, 115, 35, 165, 127, 145, 150, 60, 55,
                ],
            },
            ScryptVector {
                password: b"this is a long \x00 password",
                salt: b"and this is a long \x00 salt",
                n: 16384,
                r: 8,
                p: 1,
                dk_len: 77,
                expected_dk: &[
                    195, 241, 130, 238, 45, 236, 132, 110, 112, 166, 148, 47, 181, 41, 152, 90, 58,
                    9, 118, 94, 240, 76, 97, 41, 35, 177, 127, 24, 85, 90, 55, 7, 109, 235, 43,
                    152, 48, 214, 157, 229, 73, 38, 81, 228, 80, 106, 229, 119, 109, 150, 212, 15,
                    103, 170, 238, 55, 225, 119, 123, 138, 213, 195, 17, 20, 50, 187, 59, 111, 126,
                    18, 100, 64, 24, 121, 230, 65, 174,
                ],
            },
            ScryptVector {
                password: b"p",
                salt: b"s",
                n: 2,
                r: 1,
                p: 1,
                dk_len: 16,
                expected_dk: &[
                    72, 176, 210, 168, 163, 39, 38, 17, 152, 76, 80, 235, 214, 48, 175, 82,
                ],
            },
            ScryptVector {
                password: b"",
                salt: b"",
                n: 16,
                r: 1,
                p: 1,
                dk_len: 64,
                expected_dk: &[
                    119, 214, 87, 98, 56, 101, 123, 32, 59, 25, 202, 66, 193, 138, 4, 151, 241,
                    107, 72, 68, 227, 7, 74, 232, 223, 223, 250, 63, 237, 226, 20, 66, 252, 208, 6,
                    157, 237, 9, 72, 248, 50, 106, 117, 58, 15, 200, 31, 23, 232, 211, 224, 251,
                    46, 13, 54, 40, 207, 53, 226, 12, 56, 209, 137, 6,
                ],
            },
            ScryptVector {
                password: b"password",
                salt: b"NaCl",
                n: 1024,
                r: 8,
                p: 16,
                dk_len: 64,
                expected_dk: &[
                    253, 186, 190, 28, 157, 52, 114, 0, 120, 86, 231, 25, 13, 1, 233, 254, 124,
                    106, 215, 203, 200, 35, 120, 48, 231, 115, 118, 99, 75, 55, 49, 98, 46, 175,
                    48, 217, 46, 34, 163, 136, 111, 241, 9, 39, 157, 152, 48, 218, 199, 39, 175,
                    185, 74, 131, 238, 109, 131, 96, 203, 223, 162, 204, 6, 64,
                ],
            },
            ScryptVector {
                password: b"pleaseletmein",
                salt: b"SodiumChloride",
                n: 16384,
                r: 8,
                p: 1,
                dk_len: 64,
                expected_dk: &[
                    112, 35, 189, 203, 58, 253, 115, 72, 70, 28, 6, 205, 129, 253, 56, 235, 253,
                    168, 251, 186, 144, 79, 142, 62, 169, 181, 67, 246, 84, 93, 161, 242, 213, 67,
                    41, 85, 97, 63, 15, 207, 98, 212, 151, 5, 36, 42, 154, 249, 230, 30, 133, 220,
                    13, 101, 30, 64, 223, 207, 1, 123, 69, 87, 88, 135,
                ],
            },
        ];

        #[test]
        fn test_scrypt_vectors() {
            for case in SCRYPT_VECTORS.iter().take(SCRYPT_VECTORS.len() - 1) {
                let mut got = vec![0u8; case.dk_len];
                let logn = CostParams::logn_from_n(case.n as u64).unwrap();
                let cost = CostParams::new(logn, case.r, case.p).unwrap();
                Scrypt::derive_key(case.password, case.salt, &cost, &mut got)
                    .expect("invalid scrypt parameters");
                let exp = case.expected_dk;
                assert_eq!(exp, got.as_slice());
            }
        }

        #[test]
        fn test_invalid_params() {
            let valid_n = CostParams::logn_from_n(1024).unwrap();
            let valid_r = 8;
            let valid_p = 1;
            let cost = CostParams::new(valid_n, valid_r, valid_p).unwrap();
            assert_eq!(cost.logn(), valid_n);
            assert_eq!(cost.blocksize(), valid_r);
            assert_eq!(cost.parallelism(), valid_p);

            // not a power of two
            assert!(CostParams::logn_from_n(1025).is_err());
            assert!(CostParams::new(1025, valid_r, valid_p).is_err());
            assert!(CostParams::new(valid_n, u32::MAX / 255, valid_p).is_err());
            assert!(CostParams::new(valid_n, valid_r, u32::MAX).is_err());

            // r=0 and p=0 must return Err, not panic via division by zero
            assert!(CostParams::new(valid_n, 0, valid_p).is_err());
            assert!(CostParams::new(valid_n, valid_r, 0).is_err());
        }
    }

    #[cfg(feature = "safe_api")]
    mod test_derive_key_encoded {
        use super::*;

        #[test]
        fn test_salt_out_cannot_be_empty_when_encoding() {
            let cost = CostParams::new(4, 8, 1).unwrap();

            // Rountrip
            let hash = Scrypt::derive_key_encoded(b"password", b"salt", &cost, 32).unwrap();
            let parsed = PasswordHash::try_from(hash.unprotected_as_ref::<str>()).unwrap();
            assert_eq!(hash, parsed);
            assert_eq!(
                PasswordHash::from_str(hash.unprotected_as_ref::<str>()).unwrap(),
                parsed
            );
            assert!(Scrypt::verify_encoded(&parsed, b"password").is_ok());

            assert!(Scrypt::derive_key_encoded(b"password", b"", &cost, 32).is_err());
            assert!(Scrypt::derive_key_encoded(b"password", b"", &cost, 0).is_err());
            assert!(
                PasswordHash::try_from(
                    "$scrypt$ln=17,r=8,p=1$$6EIh7dD/3Ap8lWSA1MpshgKf04pqs0TS4YncEhzCyKQ"
                )
                .is_err()
            );
        }

        #[test]
        fn test_hashlen_min() {
            let cost = CostParams::new(4, 8, 1).unwrap();

            assert!(Scrypt::derive_key_encoded(b"password", b"salt", &cost, 0).is_err());
            assert!(Scrypt::derive_key_encoded(b"password", b"salt", &cost, 9).is_err());
            assert!(Scrypt::derive_key_encoded(b"password", b"salt", &cost, 10).is_ok());
        }
    }
}
