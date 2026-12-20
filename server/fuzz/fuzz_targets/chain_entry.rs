//! Chain entries arrive inside uploaded segments and pool creation requests.
#![no_main]

use kodsync::chain::{Entry, Payload};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(entry) = Entry::parse(data) {
        let _ = Payload::parse(entry.kind, &entry.payload);
    }
});
