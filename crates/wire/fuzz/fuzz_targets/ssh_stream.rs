// SPDX-License-Identifier: Apache-2.0
#![no_main]

mod records;

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let _ = records::tcp(data).ssh().outcome(true);
});
