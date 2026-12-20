//! Every binary field of a request body is base64url text.
#![no_main]

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use kodsync::wire::decode_b64u;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    // Only the canonical text decodes: one encoding per value.
    if let Ok(bytes) = decode_b64u("field", text) {
        assert_eq!(URL_SAFE_NO_PAD.encode(bytes), text);
    }
});
