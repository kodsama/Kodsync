//! Feed segments arrive as uploaded bytes from any device.
#![no_main]

use kodsync::feed::Segment;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(segment) = Segment::parse(data) {
        assert_eq!(segment.raw, data);
    }
});
