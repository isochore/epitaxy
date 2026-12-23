// SPDX-License-Identifier: Apache-2.0

//! Finds the functions of TLS libraries in the ELF files of pod processes.
//!
//! The files come from container images, so every offset, count and size in them is hostile
//! input. The reader uses bounded positional reads and maps nothing, because a file that shrinks
//! under a mapping raises SIGBUS. It returns file offsets, and only of functions in an
//! executable segment.

use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;

/// Section and program headers of one file.
const MAX_HEADERS: u16 = 4_096;
/// The largest table that the reader loads. The function table of a 100 MiB Go binary has about
/// 35 MiB.
const MAX_TABLE: u64 = 64 << 20;
/// How far a C startup can move the Go text inside `.text`.
const MAX_GO_SHIFT: u64 = 1 << 20;
const SEARCH_CHUNK: usize = 1 << 20;
/// Read-only data that a search covers. Node.js has 56 MiB.
const MAX_SEARCH: u64 = 128 << 20;

const SHT_NOBITS: u32 = 8;
const PT_LOAD: u32 = 1;
const PF_X: u32 = 1;
const STT_FUNC: u8 = 2;

#[derive(Debug)]
struct Section {
    name: Vec<u8>,
    kind: u32,
    addr: u64,
    offset: u64,
    size: u64,
    link: u32,
}

#[derive(Debug)]
struct Segment {
    offset: u64,
    addr: u64,
    size: u64,
}

pub struct Elf<'a> {
    file: &'a File,
    sections: Vec<Section>,
    /// The executable load segments.
    text: Vec<Segment>,
    arm64: bool,
}

fn bad(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("ELF: {what}"))
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    let end = at.checked_add(4)?;
    Some(u32::from_le_bytes(b.get(at..end)?.try_into().ok()?))
}

fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    let end = at.checked_add(8)?;
    Some(u64::from_le_bytes(b.get(at..end)?.try_into().ok()?))
}

fn read(file: &File, offset: u64, size: u64) -> io::Result<Vec<u8>> {
    if size > MAX_TABLE {
        return Err(bad("table is too large"));
    }
    // The size is a claim of the file, so the allocation follows its real length.
    if offset
        .checked_add(size)
        .is_none_or(|e| file.metadata().map_or(true, |m| e > m.len()))
    {
        return Err(bad("table ends after the file"));
    }
    let mut b = vec![0; size as usize];
    file.read_exact_at(&mut b, offset)?;
    Ok(b)
}

fn c_str(b: &[u8], at: usize) -> Option<&[u8]> {
    let b = b.get(at..)?;
    b.get(..b.iter().position(|&c| c == 0)?)
}

impl<'a> Elf<'a> {
    /// Reads the headers of a 64-bit little-endian file for x86-64 or arm64.
    pub fn open(file: &'a File) -> io::Result<Self> {
        let h = read(file, 0, 64)?;
        let field = |v: Option<u16>| v.ok_or_else(|| bad("header"));
        if !h.starts_with(b"\x7fELF\x02\x01") {
            return Err(bad("not a 64-bit little-endian file"));
        }
        let arm64 = match u16_at(&h, 18) {
            Some(183) => true,
            Some(62) => false,
            _ => return Err(bad("another architecture")),
        };
        let table = |offset: usize, count: u16, entry: u64| {
            if count > MAX_HEADERS {
                return Err(bad("too many headers"));
            }
            let offset = u64_at(&h, offset).ok_or_else(|| bad("header"))?;
            read(file, offset, u64::from(count) * entry)
        };
        if (u16_at(&h, 54), u16_at(&h, 58)) != (Some(56), Some(64)) {
            return Err(bad("header entry size"));
        }
        let ph = table(32, field(u16_at(&h, 56))?, 56)?;
        let sh = table(40, field(u16_at(&h, 60))?, 64)?;
        let text = ph
            .as_chunks::<56>()
            .0
            .iter()
            .filter_map(|p| {
                let exec = u32_at(p, 0)? == PT_LOAD && u32_at(p, 4)? & PF_X != 0;
                exec.then_some(())?;
                Some(Segment {
                    offset: u64_at(p, 8)?,
                    addr: u64_at(p, 16)?,
                    size: u64_at(p, 32)?,
                })
            })
            .collect();
        let mut sections: Vec<(u32, Section)> = sh
            .as_chunks::<64>()
            .0
            .iter()
            .filter_map(|s| {
                let section = Section {
                    name: Vec::new(),
                    kind: u32_at(s, 4)?,
                    addr: u64_at(s, 16)?,
                    offset: u64_at(s, 24)?,
                    size: u64_at(s, 32)?,
                    link: u32_at(s, 40)?,
                };
                Some((u32_at(s, 0)?, section))
            })
            .collect();
        if let Some((_, names)) = sections.get(usize::from(field(u16_at(&h, 62))?)) {
            let names = read(file, names.offset, names.size)?;
            for (at, s) in &mut sections {
                s.name = c_str(&names, *at as usize).unwrap_or_default().to_vec();
            }
        }
        Ok(Self {
            file,
            sections: sections.into_iter().map(|(_, s)| s).collect(),
            text,
            arm64,
        })
    }

    fn section(&self, name: &str) -> Option<&Section> {
        self.sections
            .iter()
            .find(|s| s.name == name.as_bytes() && s.kind != SHT_NOBITS)
    }

    /// The file offset of a function at a virtual address.
    fn text_offset(&self, addr: u64) -> Option<u64> {
        self.text
            .iter()
            .find(|s| addr >= s.addr && addr - s.addr < s.size)
            .and_then(|s| s.offset.checked_add(addr - s.addr))
    }

    /// The file offsets of the functions in `.dynsym`, or in `.symtab`, whose name passes `want`.
    pub fn functions(
        &self,
        table: &str,
        want: impl Fn(&[u8]) -> bool,
    ) -> io::Result<Vec<(String, u64)>> {
        let Some(table) = self.section(table) else {
            return Ok(Vec::new());
        };
        let Some(names) = self.sections.get(table.link as usize) else {
            return Err(bad("symbol table without names"));
        };
        let names = read(self.file, names.offset, names.size)?;
        let symbols = read(self.file, table.offset, table.size)?;
        Ok(symbols
            .as_chunks::<24>()
            .0
            .iter()
            .filter_map(|s| {
                let defined = u16_at(s, 6)? != 0;
                if s[4] & 0xf != STT_FUNC || !defined {
                    return None;
                }
                let name = c_str(&names, u32_at(s, 0)? as usize).filter(|n| want(n))?;
                let offset = self.text_offset(u64_at(s, 8)?)?;
                Some((String::from_utf8_lossy(name).into_owned(), offset))
            })
            .collect())
    }

    /// Whether the read-only data holds one of `needles`; the result has one entry per needle.
    pub fn rodata_contains<const N: usize>(&self, needles: [&[u8]; N]) -> io::Result<[bool; N]> {
        let mut found = [false; N];
        let Some(s) = self.section(".rodata") else {
            return Ok(found);
        };
        let overlap = needles.iter().map(|n| n.len()).max().unwrap_or(0);
        let mut buf = vec![0; SEARCH_CHUNK + overlap];
        let mut at = 0;
        let size = s.size.min(MAX_SEARCH);
        while at < size && found.contains(&false) {
            let want = (size - at).min(buf.len() as u64) as usize;
            let n = self
                .file
                .read_at(&mut buf[..want], s.offset.saturating_add(at))?;
            for (f, needle) in found.iter_mut().zip(needles) {
                *f |= find(&buf[..n], needle).is_some();
            }
            if n <= overlap {
                break;
            }
            at += (n - overlap) as u64;
        }
        Ok(found)
    }

    /// The table of Go functions, which a stripped Go binary also has.
    pub fn go(&self) -> io::Result<Option<GoTable>> {
        let Some(s) = self
            .section(".gopclntab")
            .or_else(|| self.section(".data.rel.ro.gopclntab"))
        else {
            return Ok(None);
        };
        let data = read(self.file, s.offset, s.size)?;
        GoTable::new(data)
            .map(Some)
            .ok_or_else(|| bad("Go function table"))
    }

    /// The file offsets of Go functions by name. The table holds offsets from the start of the
    /// Go text, and the header value of that start can be missing or not relocated. A start is
    /// accepted only when all functions in `want` begin with the stack check of the Go compiler.
    pub fn go_functions(&self, table: &GoTable, want: &[&str]) -> io::Result<Vec<Option<u64>>> {
        let entries = table.entries(want);
        let known: Vec<u64> = entries.iter().flatten().copied().collect();
        let Some(text) = self.section(".text").filter(|_| !known.is_empty()) else {
            return Ok(vec![None; want.len()]);
        };
        let matches = |start: u64| {
            known.iter().all(|e| {
                let mut b = [0; 8];
                start
                    .checked_add(*e)
                    .and_then(|a| self.text_offset(a))
                    .is_some_and(|o| self.file.read_exact_at(&mut b, o).is_ok())
                    && self.is_go_prologue(&b)
            })
        };
        // With external linking, the C startup code precedes the Go text in `.text`.
        let shifted = (0..=MAX_GO_SHIFT.min(text.size))
            .step_by(16)
            .map(|d| text.addr.saturating_add(d));
        let start = [table.text_start]
            .into_iter()
            .filter(|&t| t != 0)
            .chain(shifted)
            .find(|&s| matches(s));
        Ok(entries
            .into_iter()
            .map(|e| self.text_offset(start?.checked_add(e?)?))
            .collect())
    }

    fn is_go_prologue(&self, b: &[u8; 8]) -> bool {
        if self.arm64 {
            // ldr x16, [x28, #16]
            b.starts_with(&[0x90, 0x0b, 0x40, 0xf9])
        } else {
            // cmp rsp, [r14+0x10], or lea r12, [rsp-n] for a large frame
            b.starts_with(&[0x49, 0x3b, 0x66, 0x10])
                || b.starts_with(&[0x4c, 0x8d, 0x64, 0x24])
                || b.starts_with(&[0x4c, 0x8d, 0xa4, 0x24])
        }
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    let first = *needle.first()?;
    let mut at = 0;
    while let Some(i) = hay.get(at..)?.iter().position(|&b| b == first) {
        if hay[at + i..].starts_with(needle) {
            return Some(at + i);
        }
        at += i + 1;
    }
    None
}

/// The function table of Go 1.18 and later (`runtime.pcHeader`). Earlier releases have another
/// header and are out of support.
pub struct GoTable {
    data: Vec<u8>,
    text_start: u64,
    functions: usize,
    names: usize,
    table: usize,
}

impl GoTable {
    fn new(data: Vec<u8>) -> Option<Self> {
        let magic = u32_at(&data, 0)?;
        let pointer = *data.get(7)?;
        if !matches!(magic, 0xffff_fff0 | 0xffff_fff1) || pointer != 8 {
            return None;
        }
        let word = |n: usize| u64_at(&data, 8 + n * 8);
        let offset = |n: usize| usize::try_from(word(n)?).ok().filter(|&o| o < data.len());
        Some(Self {
            text_start: word(2)?,
            functions: usize::try_from(word(0)?).ok()?.min(data.len() / 8),
            names: offset(3)?,
            table: offset(7)?,
            data,
        })
    }

    /// The offsets of the functions with these names from the start of the Go text.
    fn entries(&self, want: &[&str]) -> Vec<Option<u64>> {
        let name_offsets: Vec<Option<u32>> = want
            .iter()
            .map(|w| {
                let needle = [b"\0", w.as_bytes(), b"\0"].concat();
                let at = find(&self.data[self.names..], &needle)?;
                u32::try_from(at + 1).ok()
            })
            .collect();
        let mut out = vec![None; want.len()];
        for i in 0..self.functions {
            let Some(entry) = self.function(i) else { break };
            for (o, name) in out.iter_mut().zip(&name_offsets) {
                if o.is_none() && *name == Some(entry.1) {
                    *o = Some(entry.0);
                }
            }
        }
        out
    }

    /// The entry offset and the name offset of function `i`.
    fn function(&self, i: usize) -> Option<(u64, u32)> {
        let at = self.table + i * 8;
        let info = self
            .table
            .checked_add(u32_at(&self.data, at + 4)? as usize)?;
        Some((
            u32_at(&self.data, at)?.into(),
            u32_at(&self.data, info.checked_add(4)?)?,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn file(b: &[u8]) -> File {
        let mut f = tempfile::tempfile().unwrap();
        f.write_all(b).unwrap();
        f
    }

    #[test]
    fn headers_that_lie_are_errors() {
        assert!(Elf::open(&file(b"")).is_err());
        assert!(Elf::open(&file(b"#!/bin/sh\n")).is_err());
        let mut h = vec![0u8; 64];
        h[..6].copy_from_slice(b"\x7fELF\x02\x01");
        h[18] = 62;
        h[54] = 56;
        h[58] = 64;
        assert!(Elf::open(&file(&h)).is_ok(), "no sections and no segments");
        for (at, v) in [(56, 0xffff_u16), (60, 0xffff), (56, 9), (60, 9)] {
            let mut h = h.clone();
            h[at..at + 2].copy_from_slice(&v.to_le_bytes());
            assert!(Elf::open(&file(&h)).is_err(), "{at} {v}");
        }
    }

    #[test]
    fn the_go_table_is_bounded() {
        let mut t = vec![0u8; 72];
        t[..4].copy_from_slice(&0xffff_fff1_u32.to_le_bytes());
        t[7] = 8;
        t[8..16].copy_from_slice(&u64::MAX.to_le_bytes());
        let table = GoTable::new(t.clone()).unwrap();
        assert_eq!(table.entries(&["crypto/tls.x"]), [None]);
        t[64..72].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(
            GoTable::new(t).is_none(),
            "the table offset is after the end"
        );
    }

    #[test]
    fn search_crosses_the_chunk_border() {
        assert_eq!(find(b"aab", b"ab"), Some(1));
        assert_eq!(find(b"aa", b"ab"), None);
        assert_eq!(find(b"", b"ab"), None);
    }
}
