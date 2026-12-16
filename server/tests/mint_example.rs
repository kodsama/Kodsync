// SPDX-License-Identifier: AGPL-3.0-only
//! The entitlement mint example in docs/integration.md, compiled and run
//! against the server's real verifier so the doc cannot drift.

use std::collections::HashMap;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use kodsync::entitlement::check;
use kodsync::sign::SignPub;

// The snippet is the doc's text verbatim, so rustfmt must not rewrite it.
#[rustfmt::skip]
#[path = "mint_example/snippet.rs"]
mod snippet;

use snippet::EntitlementKey;

const ORIGIN: &str = "https://sync.example.com";
const POOL: &str = "0123456789ABCDEF";
const NOW: i64 = 1_800_000_000;

#[test]
fn minted_token_is_accepted_only_for_its_audience_and_lifetime() {
    let key = EntitlementKey::from_seed([1; 32]);
    let public = URL_SAFE_NO_PAD.decode(key.public_b64u()).unwrap();
    let keys = HashMap::from([("photos".to_owned(), SignPub::from_bytes(&public).unwrap())]);
    let token = key.mint("photos", ORIGIN, POOL, NOW);
    let verify = |aud: &str, now: i64| check(&keys, Some(&token), "photos", POOL, aud, now);

    assert!(verify(ORIGIN, NOW).is_ok());
    assert!(verify("https://other.example.com", NOW).is_err());
    assert!(verify(ORIGIN, NOW + 601).is_err());
}

#[test]
fn doc_block_matches_the_tested_source() {
    let doc = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../docs/integration.md"
    ))
    .unwrap();
    let block = doc
        .split("```rust\n")
        .skip(1)
        .map(|b| b.split("\n```").next().unwrap())
        .find(|b| b.contains("pub struct EntitlementKey"))
        .expect("mint example missing from docs/integration.md");
    assert_eq!(
        block.trim_end(),
        include_str!("mint_example/snippet.rs").trim_end()
    );
}
