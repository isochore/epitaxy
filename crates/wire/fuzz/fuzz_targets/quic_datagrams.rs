// SPDX-License-Identifier: Apache-2.0
#![no_main]

mod records;

use wire::{QuicDir, QuicFlow};

// Bit 0 of the control byte is the direction. Bit 1 reports a short header without data.
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let mut f = QuicFlow::new(0);
    for (ctl, dgram) in records::records(data) {
        let dir = if ctl & 1 == 0 {
            QuicDir::Egress
        } else {
            QuicDir::Ingress
        };
        if ctl & 2 != 0 {
            f.push_short(dir);
        } else {
            f.push(dir, dgram);
        }
        let _ = f.poll(0);
    }
    let _ = f.poll(u64::MAX);
});
