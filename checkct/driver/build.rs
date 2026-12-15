//! Generates the public data for the ML-KEM decapsulation entry points: for each
//! parameter set, `ek` and `H(ek)` of a valid decapsulation key, and a valid
//! ciphertext for it.
//!
//! `checkct_mlkem*_decap` makes the secret parts of the key (`dk_pke`, `z`)
//! symbolic and uses these concrete values for the rest:
//! - with a concrete `ek`, the solver does not have to reason about SHA3
//!   preimages in the check of `H(ek)`, and the matrix sampled from `ek` during
//!   re-encryption is concrete;
//! - the ciphertext is public, so a concrete one loses nothing for the
//!   constant-time property, but keeps BINSEC's formulas (and memory use) much smaller.
//!
//! Generating them here, with the Orion being verified, keeps them valid if
//! Orion's encodings change.

use std::fmt::Write as _;

fn array(out: &mut String, name: &str, bytes: &[u8]) {
    write!(out, "pub const {name}: [u8; {}] = [", bytes.len()).unwrap();
    for b in bytes {
        write!(out, "{b},").unwrap();
    }
    out.push_str("];\n");
}

macro_rules! mlkem {
    ($out:expr, $module:ident, $prefix:literal, $k:expr) => {{
        use orion::hazardous::kem::$module::{
            Ciphertext, DecapsulationKey, EncapsulationKey, ExplicitRandom, KeyPair, Seed,
        };
        let kp = KeyPair::try_from(&Seed::from([0x42u8; 64])).unwrap();
        let dk: &DecapsulationKey = orion::KP::private(&kp);
        let ek: &EncapsulationKey = orion::KP::public(&kp);
        let (_, ct): (_, Ciphertext) = ek
            .encap_deterministic(&ExplicitRandom::from([0x24u8; 32]))
            .unwrap();

        // FIPS-203: dk = dk_pke (384*k) || ek (384*k + 32) || H(ek) (32) || z (32)
        let dk: &[u8] = dk.unprotected_as_ref();
        let pke = 384 * $k;
        let ek_len = 384 * $k + 32;
        assert_eq!(dk.len(), pke + ek_len + 64);
        array($out, concat!($prefix, "_EK"), &dk[pke..pke + ek_len]);
        array(
            $out,
            concat!($prefix, "_H"),
            &dk[pke + ek_len..pke + ek_len + 32],
        );
        array($out, concat!($prefix, "_CT"), ct.as_ref());
    }};
}

fn main() {
    let mut out = String::new();
    mlkem!(&mut out, mlkem512, "MLKEM512", 2);
    mlkem!(&mut out, mlkem768, "MLKEM768", 3);
    mlkem!(&mut out, mlkem1024, "MLKEM1024", 4);

    let path = std::path::Path::new(&std::env::var("OUT_DIR").unwrap()).join("mlkem.rs");
    std::fs::write(path, out).unwrap();
    println!("cargo::rerun-if-changed=build.rs");
}
