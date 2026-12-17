//! Constant-time verification Orion
//!
//! `PrivateRng` yields secret (symbolic) bytes and `PublicRng` public (symbolic)
//! bytes. Values that are neither are concrete.

use crate::rng::{PrivateRng, PublicRng};
use checkct_macros::checkct;
use core::hint::black_box;
use orion::hazardous::{
    dsa::{
        FieldElement as MlDsaFieldElement, MlDsa44, MlDsa65, MlDsa87, MlDsaParameters,
        RingElement as MlDsaRingElement, Standard,
    },
    ecc::x25519,
    kem::{self, FieldElement as MlKemFieldElement},
    mac::poly1305::{OneTimeKey, POLY1305_KEYSIZE, Poly1305},
    stream::chacha20::{CHACHA_KEYSIZE, SecretKey},
};

/// For each ML-KEM parameter set: `ek` and `H(ek)` of a valid decapsulation key,
/// and a valid ciphertext for it. Generated in build.rs.
mod mlkem_data {
    include!(concat!(env!("OUT_DIR"), "/mlkem.rs"));
}

fn secret<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    PrivateRng.fill_bytes(&mut b);
    b
}

fn public<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    PublicRng.fill_bytes(&mut b);
    b
}

// PartialEq + Eq

#[checkct]
pub fn checkct_newtype() {
    let sk0 = SecretKey::from(secret::<CHACHA_KEYSIZE>());
    let sk1 = SecretKey::from(secret::<CHACHA_KEYSIZE>());
    // The bool itself may depend on secrets; how it is computed may not.
    black_box(sk0 == sk1);
}

// Poly1305

#[checkct]
pub fn checkct_poly1305() {
    let key = OneTimeKey::from(secret::<POLY1305_KEYSIZE>());
    let msg = public::<64>();
    black_box(Poly1305::poly1305(&key, &msg).ok());
}

// X25519

#[checkct]
pub fn checkct_x25519_scalarmul_base() {
    let sk = x25519::PrivateKey::from(secret::<32>());
    black_box(x25519::PublicKey::try_from(&sk).ok());
}

#[checkct]
pub fn checkct_x25519_mont_ladder() {
    black_box(x25519::mont_ladder_bytes(&secret::<32>(), &public::<32>()));
}

// ML-KEM

#[checkct]
pub fn checkct_mlkem_barrett_reduce() {
    black_box(kem::barrett_reduce(PrivateRng.next_u32()));
}

#[checkct]
pub fn checkct_mlkem_conditional_sub() {
    black_box(kem::conditional_sub_u32(PrivateRng.next_u32()));
}

/// Compress then decompress a secret field element in `[0, q)`.
fn compress<const D: u8>() {
    // 12 bits are below 2q, so one conditional subtraction gives [0, q).
    let x = MlKemFieldElement::new(kem::conditional_sub_u32(PrivateRng.next_u32() & 0xfff));
    black_box(MlKemFieldElement::decompress(x.compress(D), D));
}

#[checkct]
pub fn checkct_compress_d1() {
    compress::<1>();
}

#[checkct]
pub fn checkct_compress_d4() {
    compress::<4>();
}

#[checkct]
pub fn checkct_compress_d5() {
    compress::<5>();
}

#[checkct]
pub fn checkct_compress_d6() {
    compress::<6>();
}

#[checkct]
pub fn checkct_compress_d10() {
    compress::<10>();
}

#[checkct]
pub fn checkct_compress_d11() {
    compress::<11>();
}

/// Decapsulation with a secret `dk_pke` and `z`.
///
/// FIPS-203 decapsulation key = dk_pke (384*k) || ek || H(ek) || z (32).
/// `ek`, `H(ek)` and the ciphertext are concrete values from build.rs (see there
/// why): with symbolic ones, BINSEC needs far more memory.
macro_rules! mlkem_decap {
    ($name:ident, $module:ident, $k:literal, $ek:ident, $h:ident, $ct:ident) => {
        #[checkct]
        pub fn $name() {
            use kem::$module::{Ciphertext, DecapsulationKey};
            const PKE: usize = 384 * $k;
            const EK: usize = PKE + 32;
            let mut dk = [0u8; PKE + EK + 32 + 32];
            dk[..PKE].copy_from_slice(&secret::<PKE>());
            dk[PKE..PKE + EK].copy_from_slice(&mlkem_data::$ek);
            dk[PKE + EK..PKE + EK + 32].copy_from_slice(&mlkem_data::$h);
            dk[PKE + EK + 32..].copy_from_slice(&secret::<32>());
            let ct = Ciphertext::from(mlkem_data::$ct);
            if let Ok(dk) = DecapsulationKey::unchecked_from_slice(&dk) {
                black_box(dk.decap(&ct).ok());
            }
        }
    };
}

mlkem_decap!(
    checkct_mlkem512_decap,
    mlkem512,
    2,
    MLKEM512_EK,
    MLKEM512_H,
    MLKEM512_CT
);
mlkem_decap!(
    checkct_mlkem768_decap,
    mlkem768,
    3,
    MLKEM768_EK,
    MLKEM768_H,
    MLKEM768_CT
);
mlkem_decap!(
    checkct_mlkem1024_decap,
    mlkem1024,
    4,
    MLKEM1024_EK,
    MLKEM1024_H,
    MLKEM1024_CT
);

// ML-DSA

#[checkct]
pub fn checkct_montgomery_reduce() {
    black_box(orion::hazardous::dsa::montgomery_reduce(
        PrivateRng.next_u64(),
    ));
}

/// A secret field element in `[0, q)`.
fn mldsa_fe() -> MlDsaFieldElement<Standard> {
    // Montgomery reduction maps any input below q * 2^32 (> 2^54) into [0, q).
    let x = PrivateRng.next_u64() & ((1 << 54) - 1);
    MlDsaFieldElement::<Standard>::new(orion::hazardous::dsa::montgomery_reduce(x))
}

/// A valid ML-DSA private key with secret contents.
///
/// Every s1/s2 coefficient is encoded as `eta - c` with a secret
/// `c` in `[0, 2^(w-1))`, which is always within `[0, 2*eta]`. The key therefore
/// always passes the range check of `sk_decode`, so that the final
/// accept/reject branch is public, as it is for keys generated by Orion.
fn mldsa_sk<P: MlDsaParameters, const SK: usize>() -> [u8; SK] {
    let mut sk = [0u8; SK];
    // rho || K || tr
    PrivateRng.fill_bytes(&mut sk[..128]);
    let eta_coeffs = (P::DIM_K + P::DIM_L) * 256;
    let eta_bytes = (P::DIM_K + P::DIM_L) * P::ETA_BITPACK_SIZE;
    let width = P::ETA_BITPACK_SIZE * 8 / 256; // 3 bits for eta = 2, 4 bits for eta = 4
    let value_mask = (1u32 << (width - 1)) - 1;

    let mut acc = 0u32;
    let mut bits = 0;
    let mut pos = 128;
    for _ in 0..eta_coeffs {
        let c = secret::<1>()[0];
        acc |= (u32::from(c) & value_mask) << bits;
        bits += width;
        while bits >= 8 {
            sk[pos] = acc as u8;
            acc >>= 8;
            bits -= 8;
            pos += 1;
        }
    }
    debug_assert_eq!(pos, 128 + eta_bytes);
    // t0: every 13-bit value is valid.
    PrivateRng.fill_bytes(&mut sk[128 + eta_bytes..]);
    sk
}

#[checkct]
pub fn checkct_sk_decode_mldsa44() {
    const SK: usize = MlDsa44::PRIVATE_KEY_SIZE;
    let sk = mldsa_sk::<MlDsa44, SK>();
    black_box(MlDsa44::sk_decode::<{ MlDsa44::DIM_K }, { MlDsa44::DIM_L }>(&sk).ok());
}

#[checkct]
pub fn checkct_sk_decode_mldsa65() {
    const SK: usize = MlDsa65::PRIVATE_KEY_SIZE;
    let sk = mldsa_sk::<MlDsa65, SK>();
    black_box(MlDsa65::sk_decode::<{ MlDsa65::DIM_K }, { MlDsa65::DIM_L }>(&sk).ok());
}

#[checkct]
pub fn checkct_sk_decode_mldsa87() {
    const SK: usize = MlDsa87::PRIVATE_KEY_SIZE;
    let sk = mldsa_sk::<MlDsa87, SK>();
    black_box(MlDsa87::sk_decode::<{ MlDsa87::DIM_K }, { MlDsa87::DIM_L }>(&sk).ok());
}

// ML-DSA `sk_decode`
//
// `checkct_sk_decode_*` decode all K + L secret polynomials and t0 in one run.
// BINSEC needs more than 1 GiB memory for ML-DSA-44 and more than 1.7 GiB for
// ML-DSA-65/87, on every target. To avoid the OOM, these check the per-polynomial unpack only,
// but in a few MiB (the range check is `checkct_is_outside_bound_*`). They do not
// cover the entire sk_decode entirely

/// One valid secret eta-packed polynomial of `N`/`ETA_BITPACK_SIZE` bytes.
fn mldsa_eta_poly<const N: usize>() -> [u8; N] {
    let width = N * 8 / 256;
    let value_mask = (1u32 << (width - 1)) - 1;
    let mut out = [0u8; N];
    let (mut acc, mut bits, mut pos) = (0u32, 0, 0);
    for _ in 0..256 {
        acc |= (u32::from(secret::<1>()[0]) & value_mask) << bits;
        bits += width;
        while bits >= 8 {
            out[pos] = acc as u8;
            acc >>= 8;
            bits -= 8;
            pos += 1;
        }
    }
    out
}

#[checkct]
pub fn checkct_sk_decode_stage_eta_mldsa44() {
    let v = mldsa_eta_poly::<{ MlDsa44::ETA_BITPACK_SIZE }>();
    let mut w = MlDsaRingElement::zero();
    MlDsa44::bitunpack_ring_element_eta(&v, &mut w);
    black_box(w);
}

#[checkct]
pub fn checkct_sk_decode_stage_eta_mldsa65() {
    let v = mldsa_eta_poly::<{ MlDsa65::ETA_BITPACK_SIZE }>();
    let mut w = MlDsaRingElement::zero();
    MlDsa65::bitunpack_ring_element_eta(&v, &mut w);
    black_box(w);
}

#[checkct]
pub fn checkct_sk_decode_stage_eta_mldsa87() {
    let v = mldsa_eta_poly::<{ MlDsa87::ETA_BITPACK_SIZE }>();
    let mut w = MlDsaRingElement::zero();
    MlDsa87::bitunpack_ring_element_eta(&v, &mut w);
    black_box(w);
}

/// t0: every 13-bit value is valid. The unpacking is the same for every parameter set.
#[checkct]
pub fn checkct_sk_decode_stage_t0() {
    let v = secret::<{ MlDsa44::D_BITPACK_SIZE }>();
    let mut w = MlDsaRingElement::zero();
    MlDsa44::bitunpack_ring_element_d(&v, &mut w);
    black_box(w);
}

#[checkct]
pub fn checkct_power2round_mldsa44() {
    black_box(mldsa_fe().power2round::<MlDsa44>());
}

#[checkct]
pub fn checkct_power2round_mldsa65() {
    black_box(mldsa_fe().power2round::<MlDsa65>());
}

#[checkct]
pub fn checkct_power2round_mldsa87() {
    black_box(mldsa_fe().power2round::<MlDsa87>());
}

#[checkct]
pub fn checkct_decompose_mldsa44() {
    black_box(mldsa_fe().decompose::<MlDsa44>());
}

#[checkct]
pub fn checkct_decompose_mldsa65() {
    black_box(mldsa_fe().decompose::<MlDsa65>());
}

#[checkct]
pub fn checkct_decompose_mldsa87() {
    black_box(mldsa_fe().decompose::<MlDsa87>());
}

// The bound is a public parameter of each parameter set (`ETA + 1`, as in `sk_decode`).

#[checkct]
pub fn checkct_is_outside_bound_mldsa44() {
    black_box(mldsa_fe().is_outside_bound(MlDsa44::ETA as u32 + 1));
}

#[checkct]
pub fn checkct_is_outside_bound_mldsa65() {
    black_box(mldsa_fe().is_outside_bound(MlDsa65::ETA as u32 + 1));
}

#[checkct]
pub fn checkct_is_outside_bound_mldsa87() {
    black_box(mldsa_fe().is_outside_bound(MlDsa87::ETA as u32 + 1));
}
