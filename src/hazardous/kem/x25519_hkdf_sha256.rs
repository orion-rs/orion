// MIT License

// Copyright (c) 2023-2026 The orion Developers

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

//! # Parameters:
//! - `public_recipient`: The public X25519 key of the recipient.
//! - `public_ephemeral`: The ephemeral X25519 key for this KEM operation.
//! - `secret_recipient`: The private X25519 of the recipient.
//! - `secret_sender`: The private X25519 of the sender.
//! - `secret_ephemeral`: Ephemeral private key for deterministic encapsulation.
//!
//! # Errors:
//! An error will be returned if:
//! - If a shared X25519 secret is all-zero.
//! - If `ikm.len() < 32` when calling [`derive()`].
//! - [`generate()`] errors during [`encap()`], [`auth_encap()`], [`decap()`] or [`auth_decap()`].
//!
//! # Security:
//! - The `ikm` used as input for [`derive()`] must never be reused.
//! - The `secret_ephemeral` must never be reused.
//! - This KEM is vulnerable to key-compromise impersonation attacks (KCI), meaning
//! that if the recipients private key `secret_recipient` is leaked at any point, sender authentication
//! no longer holds. See [KCI section](https://www.rfc-editor.org/rfc/rfc9180.html#section-9.1.1) of the RFC
//! on recommendations on how to mitigate this.
//! - Please refer to the RFC for a detailed description of all security properties provided: <https://www.rfc-editor.org/rfc/rfc9180.html#section-9>.
//!
//! # Example:
//! ```rust
//! # #[cfg(feature = "safe_api")] {
//! use orion::hazardous::kem::x25519_hkdf_sha256::KeyPair;
//! use orion::KP;
//!
//! let sender_kp = KeyPair::generate()?;
//! let recipient_kp = KeyPair::generate()?;
//!
//! let (sender_shared_secret, public_eph) =
//!     KeyPair::auth_encap(recipient_kp.public(), sender_kp.private())?;
//! let recipient_shared_secret = KeyPair::auth_decap(&public_eph, recipient_kp.private(), sender_kp.public())?;
//!
//! assert_eq!(sender_shared_secret, recipient_shared_secret);
//! # }
//! # Ok::<(), orion::errors::UnknownCryptoError>(())
//! ```
//! [`encap()`]: x25519_hkdf_sha256::KeyPair::encap
//! [`decap()`]: x25519_hkdf_sha256::KeyPair::decap
//! [`auth_encap()`]: x25519_hkdf_sha256::KeyPair::auth_encap
//! [`auth_decap()`]: x25519_hkdf_sha256::KeyPair::auth_decap
//! [`derive()`]: x25519_hkdf_sha256::KeyPair::derive
//! [`generate()`]: crate::hazardous::ecc::x25519::PrivateKey::generate

use crate::errors::UnknownCryptoError;
use crate::hazardous::ecc::x25519;
use crate::hazardous::kdf::hkdf::{Hkdf, SHA256};
use crate::{GenerateSecret, KP};

use crate::generics::ByteArrayData;
use crate::generics::Secret;
use crate::generics::TypeSpec;
use crate::generics::sealed::Sealed;
pub use crate::hazardous::ecc::x25519::PublicKey;
pub use crate::hazardous::ecc::x25519::X25519PublicKey;

#[cfg(feature = "safe_api")]
use crate::generics::sealed::Data;
use crate::hazardous::mac::hmac;

/// Size of private [`SharedSecret`].
pub const SHARED_SECRET_SIZE: usize = 32;

/// DH-KEM(X25519, HKDF-SHA256) shared secret.
pub type SharedSecret = Secret<DhKemSharedSecret>;

/// DH-KEM(X25519, HKDF-SHA256) private key.
pub type PrivateKey = Secret<DhKemX25519PrivateKey>;

#[derive(Debug)]
/// DH-KEM(X25519, HKDF-SHA256) shared secret implementation. See [`SharedSecret`] type for convenience.
///
/// This type simply holds bytes. Creating an instance from slices or similar,
/// performs no checks whatsoever.
pub struct DhKemSharedSecret {}
impl Sealed for DhKemSharedSecret {}

impl TypeSpec for DhKemSharedSecret {
    const NAME: &'static str = stringify!(SharedSecret);
    type TypeData = ByteArrayData<SHARED_SECRET_SIZE>;
}

impl From<[u8; SHARED_SECRET_SIZE]> for SharedSecret {
    fn from(value: [u8; SHARED_SECRET_SIZE]) -> Self {
        Self::from_data(<DhKemSharedSecret as TypeSpec>::TypeData::from(value))
    }
}

#[derive(Debug)]
/// DH-KEM(X25519, HKDF-SHA256) private key implementation. See [`PrivateKey`] type for convenience.
pub struct DhKemX25519PrivateKey {}
impl Sealed for DhKemX25519PrivateKey {}

impl TypeSpec for DhKemX25519PrivateKey {
    const NAME: &'static str = stringify!(PrivateKey);

    type TypeData = ByteArrayData<{ x25519::PRIVATE_KEY_SIZE }>;

    /// # Note about serialized private keys for this suite
    /// RFC 9180 defines the format of X25519 serialized private keys as the clamped version. According to the standard,
    /// (de)serializing from/to a private key requires clamping input/output. This implementation adheres to this requirement,
    /// and as such, calling [`unprotected_as_ref()`] on the private key used with this suite will return its clamped version.
    ///
    /// The original RFC 9180 test vectors for this suite do on the contrary not include this clamping, so if someone were to compare
    /// or otherwise use the output of [`unprotected_as_ref()`], and expect it to be equal that of other implementations, it might not be.
    /// This does not affect interoperability in any other way, meaning HPKE data encrypted with Orion will still decrypt successfully with different
    /// HPKE implementations.
    ///
    /// The test-vector issues have been reported: <https://www.rfc-editor.org/errata/eid7121>, <https://github.com/cfrg/draft-irtf-cfrg-hpke/issues/255>
    ///
    /// In versions of Orion priot to `0.18.0` this was handeled directly in `hazardous::ecc::x25519`, but moved
    /// to separate types to isolate this weirdly specific requirement.
    fn parse_bytes(bytes: &[u8]) -> Result<Self::TypeData, UnknownCryptoError> {
        use crate::hazardous::ecc::x25519::X25519PrivateKey;

        let mut secret: [u8; x25519::PRIVATE_KEY_SIZE] =
            bytes.try_into().map_err(|_| UnknownCryptoError)?;
        X25519PrivateKey::clamp_mut(&mut secret);

        Ok(Self::TypeData::from(secret))
    }
}

impl GenerateSecret for DhKemX25519PrivateKey {
    #[cfg(feature = "safe_api")]
    #[cfg_attr(docsrs, doc(cfg(feature = "safe_api")))]
    fn generate() -> Result<Secret<DhKemX25519PrivateKey>, UnknownCryptoError> {
        let mut data = Self::TypeData::new(x25519::PRIVATE_KEY_SIZE)?;
        crate::util::secure_rand_bytes(&mut data.bytes)?;
        x25519::X25519PrivateKey::clamp_mut(&mut data.bytes);

        Ok(Secret::<DhKemX25519PrivateKey>::from_data(data))
    }
}

impl From<[u8; x25519::PRIVATE_KEY_SIZE]> for PrivateKey {
    fn from(value: [u8; x25519::PRIVATE_KEY_SIZE]) -> Self {
        let mut value = value;
        x25519::X25519PrivateKey::clamp_mut(&mut value);

        Self::from_data(<DhKemX25519PrivateKey as TypeSpec>::TypeData::from(value))
    }
}

impl TryFrom<&PrivateKey> for PublicKey {
    type Error = UnknownCryptoError;

    /// Identical to X25519 except using the internally pre-clamped private key.
    fn try_from(value: &PrivateKey) -> Result<Self, Self::Error> {
        Ok(Self::from(
            x25519::mont_ladder(&value.data.bytes, x25519::BASEPOINT).as_bytes(),
        ))
    }
}

impl From<&PrivateKey> for x25519::PrivateKey {
    /// Identical to X25519 except using the internally pre-clamped private key.
    fn from(value: &PrivateKey) -> Self {
        debug_assert!(x25519::X25519PrivateKey::is_clamped(&value.data.bytes));

        x25519::PrivateKey::from(value.data.bytes)
    }
}

#[derive(Debug, PartialEq)]
/// DHKEM keypair.
///
/// DHKEM(X25519, HKDF-SHA256) as specified in HPKE [RFC 9180](https://www.rfc-editor.org/rfc/rfc9180.html).
pub struct KeyPair {
    private: PrivateKey,
    public: PublicKey,
}

impl KP<DhKemX25519PrivateKey, X25519PublicKey> for KeyPair {
    fn private(&self) -> &Secret<DhKemX25519PrivateKey> {
        &self.private
    }

    fn public(&self) -> &crate::Public<X25519PublicKey> {
        &self.public
    }
}

impl TryFrom<&PrivateKey> for KeyPair {
    type Error = UnknownCryptoError;

    fn try_from(value: &PrivateKey) -> Result<Self, Self::Error> {
        let public = PublicKey::try_from(value)?;

        Ok(Self {
            private: PrivateKey::from_data(value.data.clone()),
            public,
        })
    }
}

impl KeyPair {
    /// ID for this DH-KEM. See <https://www.rfc-editor.org/rfc/rfc9180.html#section-7.1>
    pub const KEM_ID: u16 = 0x0020;

    /// Version of HPKE implemented. See <https://www.rfc-editor.org/rfc/rfc9180.html#section-4-10>.
    pub const HPKE_VERSION_ID: &'static str = "HPKE-v1";

    /// Length of bytes of a shared secret produced by this KEM. See <https://www.rfc-editor.org/rfc/rfc9180.html#section-4-1>.
    const N_SECRET: u16 = 32;

    fn labeled_extract(
        salt: &[u8],
        label: &[u8; 7],
        ikm: &[u8],
    ) -> Result<hmac::sha256::Tag, UnknownCryptoError> {
        Hkdf::<SHA256>::extract_with_parts(
            salt,
            &[
                Self::HPKE_VERSION_ID.as_bytes(),
                b"KEM",
                &Self::KEM_ID.to_be_bytes(),
                label,
                ikm,
            ],
        )
    }

    fn labeled_expand(
        prk: &hmac::sha256::Tag,
        label: &[u8],
        info: &[u8],
        out: &mut [u8],
    ) -> Result<(), UnknownCryptoError> {
        let l: u16 = out.len().try_into().map_err(|_| UnknownCryptoError)?;
        Hkdf::<SHA256>::expand_with_parts(
            prk.unprotected_as_ref(),
            Some(&[
                &l.to_be_bytes(),
                Self::HPKE_VERSION_ID.as_bytes(),
                b"KEM",
                &Self::KEM_ID.to_be_bytes(),
                label,
                info,
            ]),
            out,
        )?;

        Ok(())
    }

    fn extract_and_expand(
        dh: &[u8],
        kem_context: &[u8],
        out: &mut [u8],
    ) -> Result<(), UnknownCryptoError> {
        debug_assert_eq!(out.len(), Self::N_SECRET as usize);

        let eae_prk = Self::labeled_extract(b"", b"eae_prk", dh)?;
        Self::labeled_expand(&eae_prk, b"shared_secret", kem_context, out)?;

        Ok(())
    }

    #[cfg(feature = "safe_api")]
    #[cfg_attr(docsrs, doc(cfg(feature = "safe_api")))]
    #[must_use = "SECURITY WARNING: Ignoring a Result can have real security implications."]
    /// Generate a fresh [`KeyPair`].
    pub fn generate() -> Result<Self, UnknownCryptoError> {
        let private = PrivateKey::generate()?;
        let public = PublicKey::try_from(&private)?;

        Ok(Self { private, public })
    }

    #[must_use = "SECURITY WARNING: Ignoring a Result can have real security implications."]
    /// Deterministically derive a X25519 keypair from `ikm`.
    pub fn derive(ikm: &[u8]) -> Result<Self, UnknownCryptoError> {
        if ikm.len() < 32 {
            return Err(UnknownCryptoError);
        }

        let dkp_prk = Self::labeled_extract(b"", b"dkp_prk", ikm)?;
        let mut sk_bytes = zeroize_wrap!([0u8; x25519::PRIVATE_KEY_SIZE]);
        Self::labeled_expand(&dkp_prk, b"sk", b"", sk_bytes.as_mut_slice())?;

        let private = PrivateKey::try_from(sk_bytes.as_slice())?;
        let public = PublicKey::try_from(&private)?;

        Ok(Self { private, public })
    }

    #[cfg(feature = "safe_api")]
    #[cfg_attr(docsrs, doc(cfg(feature = "safe_api")))]
    #[must_use = "SECURITY WARNING: Ignoring a Result can have real security implications."]
    /// Derive ephemeral shared secret and encapsulation thereof, which can be
    /// decapsulated by the holder of `public_recipient`.
    pub fn encap(
        public_recipient: &PublicKey,
    ) -> Result<(SharedSecret, PublicKey), UnknownCryptoError> {
        let secret_ephemeral = PrivateKey::generate()?;
        Self::encap_deterministic(public_recipient, secret_ephemeral)
    }

    #[must_use = "SECURITY WARNING: Ignoring a Result can have real security implications."]
    /// Equivalent to [`Self::encap()`], but with a one-time use provided ephemeral private key.
    pub fn encap_deterministic(
        public_recipient: &PublicKey,
        secret_ephemeral: PrivateKey,
    ) -> Result<(SharedSecret, PublicKey), UnknownCryptoError> {
        let public_ephemeral = PublicKey::try_from(&secret_ephemeral)?;

        let dh = x25519::key_agreement(
            &x25519::PrivateKey::from(&secret_ephemeral),
            public_recipient,
        )?;
        let mut kem_context = [0u8; 32 + 32];
        kem_context[..32].copy_from_slice(public_ephemeral.as_ref());
        kem_context[32..64].copy_from_slice(public_recipient.as_ref());

        let mut shared_secret = SharedSecret::from([0u8; Self::N_SECRET as usize]);
        Self::extract_and_expand(
            dh.unprotected_as_ref(),
            &kem_context,
            shared_secret.data.as_mut(),
        )?;

        Ok((shared_secret, public_ephemeral))
    }

    #[must_use = "SECURITY WARNING: Ignoring a Result can have real security implications."]
    /// Decapsulate `public_ephemeral` and return the shared ephemeral secret,
    /// using `secret_recipient` private key.
    pub fn decap(
        public_ephemeral: &PublicKey,
        secret_recipient: &PrivateKey,
    ) -> Result<SharedSecret, UnknownCryptoError> {
        let dh = x25519::key_agreement(
            &x25519::PrivateKey::from(secret_recipient),
            public_ephemeral,
        )?;

        let mut kem_context = [0u8; 32 + 32];
        kem_context[..32].copy_from_slice(public_ephemeral.as_ref());
        kem_context[32..64].copy_from_slice(PublicKey::try_from(secret_recipient)?.as_ref());

        let mut shared_secret = SharedSecret::from([0u8; Self::N_SECRET as usize]);
        Self::extract_and_expand(
            dh.unprotected_as_ref(),
            &kem_context,
            shared_secret.data.as_mut(),
        )?;

        Ok(shared_secret)
    }

    #[cfg(feature = "safe_api")]
    #[cfg_attr(docsrs, doc(cfg(feature = "safe_api")))]
    #[must_use = "SECURITY WARNING: Ignoring a Result can have real security implications."]
    /// Equivalent to [`Self::encap()`], additionally ensuring the holder of `secret_sender` was
    /// the one to generate the shared secret.
    pub fn auth_encap(
        public_recipient: &PublicKey,
        secret_sender: &PrivateKey,
    ) -> Result<(SharedSecret, PublicKey), UnknownCryptoError> {
        let secret_ephemeral = PrivateKey::generate()?;
        Self::auth_encap_deterministic(public_recipient, secret_sender, secret_ephemeral)
    }

    #[must_use = "SECURITY WARNING: Ignoring a Result can have real security implications."]
    /// Equivalent to  [`Self::auth_encap()`], but with a one-time use provided ephemeral private key.
    pub fn auth_encap_deterministic(
        public_recipient: &PublicKey,
        secret_sender: &PrivateKey,
        secret_ephemeral: PrivateKey,
    ) -> Result<(SharedSecret, PublicKey), UnknownCryptoError> {
        let public_ephemeral = PublicKey::try_from(&secret_ephemeral)?;

        let mut dh = zeroize_wrap!([0u8; 64]);
        let dh: &mut [u8; 64] = &mut dh;
        dh[..32].copy_from_slice(
            x25519::key_agreement(
                &x25519::PrivateKey::from(&secret_ephemeral),
                public_recipient,
            )?
            .unprotected_as_ref(),
        );
        dh[32..64].copy_from_slice(
            x25519::key_agreement(&x25519::PrivateKey::from(secret_sender), public_recipient)?
                .unprotected_as_ref(),
        );

        let mut kem_context = [0u8; 32 * 3];
        kem_context[..32].copy_from_slice(public_ephemeral.as_ref());
        kem_context[32..64].copy_from_slice(public_recipient.as_ref());
        kem_context[64..96].copy_from_slice(PublicKey::try_from(secret_sender)?.as_ref());

        let mut shared_secret = SharedSecret::from([0u8; Self::N_SECRET as usize]);
        Self::extract_and_expand(dh.as_slice(), &kem_context, shared_secret.data.as_mut())?;

        Ok((shared_secret, public_ephemeral))
    }

    #[must_use = "SECURITY WARNING: Ignoring a Result can have real security implications."]
    /// Equivalent to [`Self::decap()`], additionally ensuring the holder of `secret_sender` was
    /// the one to generate the shared secret.
    pub fn auth_decap(
        public_ephemeral: &PublicKey,
        secret_recipient: &PrivateKey,
        public_sender: &PublicKey,
    ) -> Result<SharedSecret, UnknownCryptoError> {
        let secret_recipient_x25519 = x25519::PrivateKey::from(secret_recipient);
        let mut dh = zeroize_wrap!([0u8; 64]);
        let dh: &mut [u8; 64] = &mut dh;
        dh[..32].copy_from_slice(
            x25519::key_agreement(&secret_recipient_x25519, public_ephemeral)?.unprotected_as_ref(),
        );
        dh[32..64].copy_from_slice(
            x25519::key_agreement(&secret_recipient_x25519, public_sender)?.unprotected_as_ref(),
        );

        let mut kem_context = [0u8; 32 * 3];
        kem_context[..32].copy_from_slice(public_ephemeral.as_ref());
        kem_context[32..64].copy_from_slice(PublicKey::try_from(secret_recipient)?.as_ref());
        kem_context[64..96].copy_from_slice(public_sender.as_ref());

        let mut shared_secret = SharedSecret::from([0u8; Self::N_SECRET as usize]);
        Self::extract_and_expand(dh.as_slice(), &kem_context, shared_secret.data.as_mut())?;

        Ok(shared_secret)
    }
}

#[cfg(test)]
mod public {
    use super::*;

    #[test]
    #[cfg(feature = "safe_api")]
    fn test_rfc9180_serialize_deserialize_clapming_requirement() {
        use crate::hazardous::ecc::x25519::X25519PrivateKey;

        let kp = KeyPair::derive(&[42u8; 32]).unwrap();
        // Test it returns (SerializePrivateKey()) clamped
        let k: [u8; x25519::PRIVATE_KEY_SIZE] =
            kp.private().unprotected_as_ref().try_into().unwrap();
        assert!(X25519PrivateKey::is_clamped(&k));
        // Test it holds internally (DeserializePrivateKey()) clamped
        assert!(X25519PrivateKey::is_clamped(&kp.private().data.bytes));
        // Test it is applied from foreign-origin byte slice
        let mut k = [0u8; x25519::PRIVATE_KEY_SIZE];
        crate::util::secure_rand_bytes(&mut k).unwrap();

        while X25519PrivateKey::is_clamped(&k) {
            crate::util::secure_rand_bytes(&mut k).unwrap();
        }

        assert!(!X25519PrivateKey::is_clamped(&k));
        assert!(X25519PrivateKey::is_clamped(
            &PrivateKey::try_from(&k).unwrap().data.bytes
        ));
        assert!(X25519PrivateKey::is_clamped(
            &PrivateKey::from(k).data.bytes
        ));
    }

    #[test]
    fn test_shared_secret() {
        use crate::test_framework::newtypes::secret::SecretNewtype;
        SecretNewtype::test_no_generate::<SHARED_SECRET_SIZE, SHARED_SECRET_SIZE, DhKemSharedSecret>(
        );
    }

    #[test]
    fn error_on_short_ikm() {
        assert!(KeyPair::derive(&[0u8; 31]).is_err());
        assert!(KeyPair::derive(&[0u8; 32]).is_ok());
        assert!(KeyPair::derive(&[0u8; 65]).is_ok());
    }

    #[test]
    fn encap_deterministic() {
        let kp = KeyPair::derive(&[123u8; 32]).unwrap();
        let kp_eph1 = KeyPair::derive(&[123u8; 32]).unwrap();
        let kp_eph2 = KeyPair::derive(&[123u8; 32]).unwrap();

        let (shared_secret1, public_eph1) =
            KeyPair::encap_deterministic(kp.public(), kp_eph1.private).unwrap();
        let (shared_secret2, public_eph2) =
            KeyPair::encap_deterministic(kp.public(), kp_eph2.private).unwrap();

        assert_eq!(shared_secret1, shared_secret2);
        assert_eq!(public_eph1, public_eph2);
    }

    #[test]
    #[cfg(feature = "safe_api")]
    fn encap_decap_roundtrip() {
        let recipient_secret = PrivateKey::generate().unwrap();
        let recipient_public = PublicKey::try_from(&recipient_secret).unwrap();

        let (shared_secret_1, public_eph) = KeyPair::encap(&recipient_public).unwrap();
        let shared_secret_2 = KeyPair::decap(&public_eph, &recipient_secret).unwrap();

        assert_eq!(shared_secret_1, shared_secret_2);
    }

    #[test]
    #[cfg(feature = "safe_api")]
    fn auth_encap_decap_roundtrip() {
        let sender_secret = PrivateKey::generate().unwrap();
        let sender_public = PublicKey::try_from(&sender_secret).unwrap();

        let recipient_secret = PrivateKey::generate().unwrap();
        let recipient_public = PublicKey::try_from(&recipient_secret).unwrap();

        let (shared_secret_1, public_eph) =
            KeyPair::auth_encap(&recipient_public, &sender_secret).unwrap();
        let shared_secret_2 =
            KeyPair::auth_decap(&public_eph, &recipient_secret, &sender_public).unwrap();

        assert_eq!(shared_secret_1, shared_secret_2);
    }

    #[cfg(feature = "safe_api")]
    use crate::test_framework::kem_interface::{KemTester, TestableKem};

    #[cfg(feature = "safe_api")]
    impl TestableKem<SharedSecret, PublicKey> for KeyPair {
        fn keygen(seed: &[u8]) -> Result<(Vec<u8>, Vec<u8>), UnknownCryptoError> {
            let kp = KeyPair::derive(seed)?;

            Ok((
                kp.public().as_ref().to_vec(),
                kp.private().unprotected_as_ref().to_vec(),
            ))
        }

        fn ciphertext_from_bytes(b: &[u8]) -> Result<PublicKey, UnknownCryptoError> {
            PublicKey::try_from(b)
        }

        fn encap(ek: &[u8]) -> Result<(SharedSecret, PublicKey), UnknownCryptoError> {
            KeyPair::encap(&PublicKey::try_from(ek)?)
        }

        fn decap(dk: &[u8], c: &PublicKey) -> Result<SharedSecret, UnknownCryptoError> {
            KeyPair::decap(c, &PrivateKey::try_from(dk)?)
        }
    }

    #[test]
    #[cfg(feature = "safe_api")]
    fn run_basic_kem_tests() {
        // The seed only needs to be at least 32 bytes, which a freshly generated
        // private key satisfies.
        let seed = PrivateKey::generate().unwrap();
        KemTester::<KeyPair, SharedSecret, PublicKey>::run_all_tests(seed.unprotected_as_ref());
    }
}
