// SPDX-License-Identifier: Apache-2.0
#![no_main]

use wire::x509::{self, CertSummary};

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    for c in std::iter::once(CertSummary::from_der(data))
        .chain(x509::from_pem(data))
        .flatten()
    {
        let _ = (c.key_algorithm(), c.check_composite_key_usage());
    }
});
