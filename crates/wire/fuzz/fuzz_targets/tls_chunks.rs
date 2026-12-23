// SPDX-License-Identifier: Apache-2.0
#![no_main]

mod records;

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let hs = records::tcp(data).tls();
    for c in hs
        .client_certificates
        .iter()
        .chain(&hs.server_certificates)
        .flatten()
    {
        let _ = (c.key_algorithm(), c.check_composite_key_usage());
    }
});
