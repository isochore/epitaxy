// SPDX-License-Identifier: Apache-2.0

/// Splits fuzz input into records of a control byte, a 16-bit big-endian length and
/// data, the format of the fixtures in testdata/.
pub fn records(mut data: &[u8]) -> impl Iterator<Item = (u8, &[u8])> {
    std::iter::from_fn(move || {
        let [ctl, a, b, rest @ ..] = data else {
            return None;
        };
        let (chunk, next) =
            rest.split_at(usize::from(u16::from_be_bytes([*a, *b])).min(rest.len()));
        data = next;
        Some((*ctl, chunk))
    })
}

/// Bit 0 of the control byte is the direction. Bits 1 to 6 times 16 move the offset
/// back from the end of the direction, or forward to leave a gap when bit 7 is set.
#[allow(dead_code)]
pub fn tcp(data: &[u8]) -> wire::TcpCapture {
    let mut c = wire::TcpCapture::new();
    let mut end = [0u32; 2];
    for (ctl, chunk) in records(data) {
        let d = usize::from(ctl & 1);
        let shift = u32::from(ctl >> 1 & 0x3f) * 16;
        let off = if ctl & 0x80 != 0 {
            end[d].saturating_add(shift)
        } else {
            end[d].saturating_sub(shift)
        };
        c.push([wire::Dir::C2s, wire::Dir::S2c][d], off, chunk);
        end[d] = end[d].max(off.saturating_add(chunk.len() as u32));
    }
    c
}
