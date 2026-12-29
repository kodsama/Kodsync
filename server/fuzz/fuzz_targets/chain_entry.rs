//! Chain entries arrive inside uploaded segments and pool creation requests.
#![no_main]

use kodsync::chain::{Entry, Genesis, Kind, Payload};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(entry) = Entry::parse(data) {
        // A genesis payload has its own reader, reached by an anonymous pool create.
        if entry.kind == Kind::Genesis {
            let _ = Genesis::parse(&entry.payload);
        } else {
            let _ = Payload::parse(entry.kind, &entry.payload);
        }
    }
    let _ = Genesis::parse(data);
});
