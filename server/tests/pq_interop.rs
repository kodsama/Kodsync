// SPDX-License-Identifier: AGPL-3.0-only
//! Cross-implementation checks for the post-quantum primitives. The Dart package (OpenSSL 3.5
//! libcrypto through dart:ffi) and the Rust crates `ml-kem` and `ml-dsa`
//! must produce the same keys, ciphertexts and signatures from the same fixed seeds.
//!
//! The committed vectors under kodsync/test/vectors/ are the input: CI reads them and needs no
//! generator. Each side writes its own file. Regenerate the Rust side with
//!   cd server && cargo test --locked --test pq_interop -- --ignored write_rust_vectors
//! and the Dart side with
//!   cd kodsync && dart run tool/pq_interop_vectors.dart

use std::fs;

use ml_dsa::signature::Keypair;
use ml_dsa::{EncodedSignature, MlDsa87};
use ml_kem::{B32, Decapsulate, KeyExport as _, Seed};
use serde_json::{Value, json};

const DART_VECTORS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../kodsync/test/vectors/pq_interop_from_dart.json"
);
const RUST_VECTORS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../kodsync/test/vectors/pq_interop_from_rust.json"
);

fn load(path: &str) -> Value {
    serde_json::from_str(&fs::read_to_string(path).expect(path)).expect(path)
}

fn unhex(v: &Value) -> Vec<u8> {
    let s = v.as_str().expect("hex string");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex digit"))
        .collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn fill(n: usize, salt: u8) -> Vec<u8> {
    (0..n)
        .map(|i| (usize::from(salt) * 31 + i * 17) as u8)
        .collect()
}

fn array<const N: usize>(b: &[u8]) -> [u8; N] {
    b.try_into().expect("length")
}

fn ml_kem_case(salt: u8) -> Value {
    let seed = fill(64, salt);
    let m = fill(32, salt + 1);
    let dk = ml_kem::ml_kem_1024::DecapsulationKey::from_seed(
        Seed::try_from(seed.as_slice()).expect("seed"),
    );
    let ek = dk.encapsulation_key();
    let (ct, ss) = ek.encapsulate_deterministic(&B32::try_from(m.as_slice()).expect("m"));
    json!({
        "seed": hex(&seed),
        "ek": hex(&ek.to_bytes()),
        "m": hex(&m),
        "ct": hex(ct.as_slice()),
        "ss": hex(ss.as_slice()),
    })
}

fn ml_dsa_sign(seed: &[u8], msg: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let sk = ml_dsa::SigningKey::<MlDsa87>::from_seed(&array::<32>(seed).into());
    let pk = sk.verifying_key().to_bytes();
    let sig = sk
        .expanded_key()
        .sign_deterministic(msg, &[])
        .expect("ML-DSA-87 signs");
    (pk.to_vec(), sig.encode().to_vec())
}

fn ml_dsa_case(salt: u8, message: &str) -> Value {
    let seed = fill(32, salt);
    let (pk, sig) = ml_dsa_sign(&seed, message.as_bytes());
    json!({
        "seed": hex(&seed),
        "pk": hex(&pk),
        "msg": hex(message.as_bytes()),
        "sig": hex(&sig),
    })
}

fn rust_vectors() -> Value {
    json!({
        "generator": "server/tests/pq_interop.rs (ml-kem, ml-dsa)",
        "mlKem1024": [ml_kem_case(0x60), ml_kem_case(0x70)],
        "mlDsa87": [
            ml_dsa_case(0x80, "kodsync interop: ML-DSA-87, rust signs"),
            ml_dsa_case(0x90, "kodsync interop: ML-DSA-87, second message"),
        ],
    })
}

#[test]
fn dart_ml_kem_keys_and_ciphertexts_decapsulate_in_rust() {
    let doc = load(DART_VECTORS);
    let cases = doc["mlKem1024"].as_array().expect("mlKem1024");
    assert!(!cases.is_empty());
    for c in cases {
        let dk = ml_kem::ml_kem_1024::DecapsulationKey::from_seed(
            Seed::try_from(unhex(&c["seed"]).as_slice()).expect("seed"),
        );
        let ek = dk.encapsulation_key();
        assert_eq!(
            hex(&ek.to_bytes()),
            c["ek"].as_str().unwrap(),
            "ML-KEM key from seed"
        );
        let ct = ml_kem::ml_kem_1024::Ciphertext::try_from(unhex(&c["ct"]).as_slice())
            .expect("ciphertext length");
        assert_eq!(
            hex(dk.decapsulate(&ct).as_slice()),
            c["ss"].as_str().unwrap(),
            "decapsulation"
        );
        let (ct_again, ss_again) =
            ek.encapsulate_deterministic(&B32::try_from(unhex(&c["m"]).as_slice()).expect("m"));
        assert_eq!(
            hex(ct_again.as_slice()),
            c["ct"].as_str().unwrap(),
            "encapsulation with Dart's m"
        );
        assert_eq!(hex(ss_again.as_slice()), c["ss"].as_str().unwrap());
    }
}

#[test]
fn dart_ml_dsa_signatures_verify_in_rust() {
    let doc = load(DART_VECTORS);
    for c in doc["mlDsa87"].as_array().expect("mlDsa87") {
        let msg = unhex(&c["msg"]);
        let (pk, sig) = ml_dsa_sign(&unhex(&c["seed"]), &msg);
        assert_eq!(hex(&pk), c["pk"].as_str().unwrap(), "ML-DSA key from seed");
        let vk = ml_dsa::VerifyingKey::<MlDsa87>::decode(
            &ml_dsa::EncodedVerifyingKey::<MlDsa87>::try_from(pk.as_slice()).unwrap(),
        );
        let dart_sig = ml_dsa::Signature::decode(
            &EncodedSignature::<MlDsa87>::try_from(unhex(&c["sig"]).as_slice()).unwrap(),
        )
        .expect("ML-DSA signature decodes");
        assert!(
            vk.verify_with_context(&msg, &[], &dart_sig),
            "Dart ML-DSA-87 signature"
        );
        assert_eq!(
            hex(&sig),
            c["sig"].as_str().unwrap(),
            "deterministic signing matches Dart"
        );
    }
}

#[test]
fn committed_rust_vectors_match_the_rust_crates() {
    assert_eq!(
        load(RUST_VECTORS),
        rust_vectors(),
        "regenerate with write_rust_vectors"
    );
}

#[test]
#[ignore = "writes kodsync/test/vectors/pq_interop_from_rust.json"]
fn write_rust_vectors() {
    let text = serde_json::to_string_pretty(&rust_vectors()).unwrap();
    fs::write(RUST_VECTORS, format!("{text}\n")).expect(RUST_VECTORS);
}
