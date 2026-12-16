// SPDX-License-Identifier: AGPL-3.0-only
//! P1 signatures against OpenSSL. `fixtures/cms/` holds a key made by OpenSSL 3.5
//! (its 32-byte seed and raw public key), the body, and `cert.pem`: a certificate of
//! that key whose subjectKeyIdentifier is the signer identifier the profile
//! derives. `p1.der` is this crate's signature of the body. OpenSSL checks it with
//!   openssl cms -verify -inform DER -in p1.der -content body.bin -certfile cert.pem -noverify -binary
//! and reports `Verification successful`.

use std::fs;

use kodsync::cms;
use kodsync::sign::{SignKey, SignPub};

fn fixture(name: &str) -> Vec<u8> {
    fs::read(format!(
        "{}/tests/fixtures/cms/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap_or_else(|e| panic!("fixture {name}: {e}"))
}

fn key() -> SignKey {
    SignKey::from_secret(&fixture("seed.bin")).expect("a 32-byte seed")
}

#[test]
fn the_fixture_key_is_the_one_the_seed_makes() {
    let raw = fixture("pub.raw");
    assert_eq!(
        key().verifying().raw(),
        &raw[..],
        "the seed gives OpenSSL's key"
    );
}

#[test]
fn the_fixture_signature_verifies_under_its_key() {
    let public = SignPub::from_raw(&fixture("pub.raw")).unwrap();
    let body = fixture("body.bin");
    assert!(cms::verify_p1(&public, &body, &fixture("p1.der")));
    assert!(!cms::verify_p1(&public, b"other body", &fixture("p1.der")));
}

#[test]
fn a_fresh_signature_of_the_fixture_body_verifies_under_the_fixture_key() {
    let sig = cms::sign_p1(&key(), &fixture("body.bin"));
    let public = SignPub::from_raw(&fixture("pub.raw")).unwrap();
    assert!(cms::verify_p1(&public, &fixture("body.bin"), &sig));
}

/// Writes `fixtures/cms/p1.der`. Run once after a change to the profile:
///   cargo test --test cms_openssl -- --ignored write_p1_fixture
#[test]
#[ignore]
fn write_p1_fixture() {
    let sig = cms::sign_p1(&key(), &fixture("body.bin"));
    fs::write(
        format!("{}/tests/fixtures/cms/p1.der", env!("CARGO_MANIFEST_DIR")),
        sig,
    )
    .unwrap();
}
