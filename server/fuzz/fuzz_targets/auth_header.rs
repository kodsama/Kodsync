//! The Authorization and Host headers, and the signature field, as a client sends
//! them. The input splits at its first newline: the header value before it, the
//! signature text after it. A header value cannot hold a newline, so the split is exact.
#![no_main]

use axum::http::header::{AUTHORIZATION, HOST};
use axum::http::{HeaderValue, Request};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use kodsync::auth::{bearer, origins};
use kodsync::wire::decode_signature;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let split = data
        .iter()
        .position(|byte| *byte == b'\n')
        .unwrap_or(data.len());
    let header = &data[..split];
    let signature = data.get(split + 1..).unwrap_or_default();
    if let Ok(value) = HeaderValue::from_bytes(header) {
        let (mut parts, ()) = Request::new(()).into_parts();
        parts.headers.insert(AUTHORIZATION, value.clone());
        if let Some(token) = bearer(&parts) {
            assert!(!token.is_empty());
            assert_eq!(token, token.trim());
        }
        parts.headers.insert(HOST, value);
        for origin in origins(None, &parts.headers) {
            assert!(origin.starts_with("https://"), "{origin}");
            assert_eq!(origin, origin.to_ascii_lowercase());
        }
    }
    let Ok(text) = std::str::from_utf8(signature) else {
        return;
    };
    if let Ok(bytes) = decode_signature("signature", text) {
        assert_eq!(URL_SAFE_NO_PAD.encode(bytes), text);
    }
});
