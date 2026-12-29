//! Sealed records (P2) and blob chunks (P3) are checked for shape before the
//! server stores them.
#![no_main]

use kodsync::cms::{check_p2, check_p3};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let len = data.len();
    let _ = check_p2(data, len);
    let _ = check_p3(data, len);
    let _ = check_p2(data, len / 2);
    let _ = check_p3(data, len / 2);
});
