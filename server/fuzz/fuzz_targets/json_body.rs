//! JSON request bodies. Every route parses its body with one of these types, so
//! any input must come back as a value or an error, never a panic.
#![no_main]

use kodsync::auth::Proof;
use kodsync::routes::rendezvous::PostPresence;
use kodsync::routes::sessions::{FeedPoolBody, SessionBody};
use kodsync::wire::DeviceIn;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = serde_json::from_slice::<Proof>(data);
    let _ = serde_json::from_slice::<SessionBody>(data);
    let _ = serde_json::from_slice::<PostPresence>(data);
    let _ = serde_json::from_slice::<FeedPoolBody>(data);
    if let Ok(device) = serde_json::from_slice::<DeviceIn>(data) {
        let _ = device.validate("device");
    }
});
