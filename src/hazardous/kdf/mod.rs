// MIT License

// Copyright (c) 2018-2027 The orion Developers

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

#[cfg(feature = "safe_api")]
use crate::errors::UnknownCryptoError;

/// HKDF (HMAC-based Extract-and-Expand Key Derivation Function) as specified in the [RFC 5869](https://tools.ietf.org/html/rfc5869).
pub mod hkdf;

/// PBKDF2(Password-Based Key Derivation Function 2) as specified in the [RFC 8018](https://tools.ietf.org/html/rfc8018).
pub mod pbkdf2;

#[cfg(any(feature = "safe_api", feature = "alloc"))]
#[cfg_attr(docsrs, doc(cfg(any(feature = "safe_api", feature = "alloc"))))]
/// Scrypt Password-Based Key Derivation Function as specified in the [RFC 7914](https://datatracker.ietf.org/doc/html/rfc7914.html).
pub mod scrypt;

#[cfg(any(feature = "safe_api", feature = "alloc"))]
#[cfg_attr(docsrs, doc(cfg(any(feature = "safe_api", feature = "alloc"))))]
/// Argon2 password hashing function as described in the [P-H-C specification](https://github.com/P-H-C/phc-winner-argon2/blob/master/argon2-specs.pdf).
pub mod argon2;

#[cfg(feature = "safe_api")]
/// Parse a decimal parameter value to a u32. Returns an error on overflow
/// and if the value has leading zeroes.
pub(crate) fn parse_decimal_value(value: &str) -> Result<u32, UnknownCryptoError> {
    // See: https://github.com/C2SP/C2SP/blob/main/phc-strings.md#decimal-encoding
    if value.len() > 1 && value.starts_with('0') {
        return Err(UnknownCryptoError);
    }
    if value.len() > 1 && value.contains('+') {
        return Err(UnknownCryptoError);
    }

    // The specification allows `-` sign where the following digit must be non-zero.
    // However, since this is only used for Argon2/Scrypt where negative values are
    // invalid cost parameters, this is not implemented.

    // .parse::<T>() detects overflows (in debug and release builds)
    // and rejects empty strings. If the value contains spaces, parsing
    // also fails.
    Ok(value.parse::<u32>()?)
}

#[cfg(feature = "safe_api")]
/// Buffer size required for a given P-H-C string.
pub(crate) fn phc_string_capacity(
    salt_len: usize,
    hash_len: usize,
) -> Result<usize, UnknownCryptoError> {
    use ct_codecs::{Base64NoPadding, Encoder};

    // Arbitrary amount of space we "reserve" for:
    // - algorithm identifier
    // - version
    // - cost parameters
    // `$` delimiters
    let mut capacity = 64usize;
    for len in [salt_len, hash_len] {
        // See issue on `isize` limit: https://github.com/orion-rs/orion/issues/130
        if len > (isize::MAX as usize) {
            return Err(UnknownCryptoError);
        }
        capacity = match capacity.checked_add(Base64NoPadding::encoded_len(len)?) {
            Some(sum) if sum <= (isize::MAX as usize) => sum,
            _ => return Err(UnknownCryptoError),
        };
    }

    Ok(capacity)
}

#[cfg(feature = "safe_api")]
/// P-H-C string encoding.
pub(crate) fn encode_phc_string(
    params: &str,
    salt: &[u8],
    hash: &[u8],
) -> Result<String, UnknownCryptoError> {
    use ct_codecs::{Base64NoPadding, Encoder};

    // A single allocation of the checked size. Appending to a `String` grows it by
    // doubling, and that request can pass the `isize` limit when the result would fit.
    let mut phc = vec![0u8; phc_string_capacity(salt.len(), hash.len())?];
    let mut len = params.len();
    phc.get_mut(..len)
        .ok_or(UnknownCryptoError)?
        .copy_from_slice(params.as_bytes());
    for field in [salt, hash] {
        *phc.get_mut(len).ok_or(UnknownCryptoError)? = b'$';
        let len_plus_one = len.checked_add(1).ok_or(UnknownCryptoError)?;
        let encoded_part = phc.get_mut(len_plus_one..).ok_or(UnknownCryptoError)?;
        let encoded_len = Base64NoPadding::encode(encoded_part, field)?.len();
        len = len_plus_one
            .checked_add(encoded_len)
            .ok_or(UnknownCryptoError)?;
    }
    // phc_string_capacity() has allocated 64usize bytes for buffering parameters
    // so we truncate off here
    phc.truncate(len);

    String::from_utf8(phc).map_err(|_| UnknownCryptoError)
}

#[test]
#[cfg(feature = "safe_api")]
fn test_parse_decimal_value() {
    assert!(parse_decimal_value("-").is_err());
    assert!(parse_decimal_value("-0").is_err());
    assert!(parse_decimal_value("-1").is_err()); // should be true if we ever need to support it
    assert!(parse_decimal_value("+").is_err());
    assert!(parse_decimal_value("+0").is_err());
    assert!(parse_decimal_value("+1").is_err());
}

#[test]
#[cfg(feature = "safe_api")]
fn test_phc_string_capacity() {
    // Every 3 bytes become 4 Base64 characters.
    let limit = isize::MAX as usize / 4 * 3;

    assert!(phc_string_capacity(16, limit - 96).is_ok());
    assert!(phc_string_capacity(limit - 96, 16).is_ok());
    assert!(phc_string_capacity(limit / 2 - 48, limit / 2 - 48).is_ok());

    assert!(phc_string_capacity(16, limit).is_err());
    assert!(phc_string_capacity(limit, 16).is_err());
    assert!(phc_string_capacity(limit / 2, limit / 2).is_err());
    assert!(phc_string_capacity(16, isize::MAX as usize).is_err());
    assert!(phc_string_capacity(isize::MAX as usize, isize::MAX as usize).is_err());
    assert!(phc_string_capacity(16, usize::MAX / 4 * 3 + 2).is_err());
    assert!(phc_string_capacity(16, usize::MAX).is_err());
}
