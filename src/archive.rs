//! Strict ZIP32 subset. Cross-check the central directory against contiguous
//! local records before decompressing. Never interpret paths as host paths.
use crate::digest;
use anyhow::{Result, ensure};
use flate2::{Decompress, FlushDecompress, Status};
use std::{collections::BTreeMap, time::Instant};

pub const MAX: usize = 50 * 1024 * 1024;
/// How much one archive may hold.
#[derive(Clone, Copy)]
pub struct Limits {
    /// The archive itself.
    pub archive: usize,
    entry: usize,
    total: usize,
    seconds: u64,
    /// Whether members that only name a folder are passed over.
    folders: bool,
}
pub const PLAIN: Limits = Limits {
    archive: MAX,
    entry: 25 << 20,
    total: 200 << 20,
    seconds: 10,
    folders: false,
};
/// A wheel with compiled files. Its libraries are large, and the tools that
/// build these wheels list the folders as members too.
pub const COMPILED: Limits = Limits {
    archive: 100 << 20,
    entry: 256 << 20,
    total: 1 << 30,
    seconds: 30,
    folders: true,
};
pub struct Entry {
    pub hash: String,
    pub size: usize,
    pub text: Option<String>,
}
fn slice(data: &[u8], at: usize, len: usize) -> Result<&[u8]> {
    data.get(
        at..at
            .checked_add(len)
            .ok_or_else(|| anyhow::anyhow!("overflow"))?,
    )
    .ok_or_else(|| anyhow::anyhow!("truncated archive"))
}
fn small(d: &[u8], i: usize) -> usize {
    u16::from_le_bytes([d[i], d[i + 1]]) as usize
}
fn large(d: &[u8], i: usize) -> usize {
    u32::from_le_bytes([d[i], d[i + 1], d[i + 2], d[i + 3]]) as usize
}

#[cfg(any(test, all(unix, feature = "staging")))]
pub fn read(data: &[u8]) -> Result<BTreeMap<String, Entry>> {
    visit(data, |_, _| Ok(()))
}

#[cfg(any(test, all(unix, feature = "staging")))]
pub(crate) fn visit(
    data: &[u8],
    visitor: impl FnMut(&str, &[u8]) -> Result<()>,
) -> Result<BTreeMap<String, Entry>> {
    visit_entries(data, false, PLAIN, visitor)
}

// Inspection may retain a literal template directory. Never expand it or
// allow that path in the staging reader.
pub(crate) fn inspect(
    data: &[u8],
    limits: Limits,
    visitor: impl FnMut(&str, &[u8]) -> Result<()>,
) -> Result<BTreeMap<String, Entry>> {
    visit_entries(data, true, limits, visitor)
}

fn valid_path(path: &str, inspection: bool) -> bool {
    let mut parts = path.split('/').peekable();
    while let Some(part) = parts.next() {
        if part.is_empty() || part.trim() != part || part.ends_with('.') {
            return false;
        }
        if part
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_.+- ()".contains(&c))
        {
            continue;
        }
        if !inspection
            || parts.peek().is_none()
            || !part
                .strip_prefix("{{")
                .and_then(|s| s.strip_suffix("}}"))
                .is_some_and(crate::wheel::identifier)
        {
            return false;
        }
    }
    true
}

fn visit_entries(
    data: &[u8],
    inspection: bool,
    limits: Limits,
    mut visitor: impl FnMut(&str, &[u8]) -> Result<()>,
) -> Result<BTreeMap<String, Entry>> {
    let started = Instant::now();
    ensure!((22..=limits.archive).contains(&data.len()), "archive size");
    let end = data.len() - 22;
    let footer = &data[end..];
    ensure!(
        footer.starts_with(b"PK\x05\x06") && large(footer, 4) == 0 && small(footer, 20) == 0,
        "unsupported footer"
    );
    let count = small(footer, 10);
    let start = large(footer, 16);
    ensure!(
        count > 0
            && count <= 10000
            && count == small(footer, 8)
            && start + large(footer, 12) == end,
        "directory"
    );
    let mut retained = 0;
    let mut pos = start;
    let mut local = 0;
    let mut total = 0;
    let mut map = BTreeMap::new();
    let mut seen = std::collections::BTreeSet::new();
    let mut folders = std::collections::BTreeSet::new();
    for _ in 0..count {
        ensure!(
            started.elapsed().as_secs() < limits.seconds,
            "archive time limit"
        );
        let h = slice(data, pos, 46)?;
        ensure!(
            h.starts_with(b"PK\x01\x02") && large(h, 42) == local && small(h, 34) == 0,
            "directory mismatch"
        );
        let n = small(h, 28);
        let packed = large(h, 20);
        let size = large(h, 24);
        total += size;
        ensure!(
            (1..=512).contains(&n) && size <= limits.entry && total <= limits.total,
            "entry limit"
        );
        let raw = slice(data, pos + 46, n)?;
        let folder = limits.folders && raw.ends_with(b"/") && size == 0;
        let kind = large(h, 38) >> 28;
        ensure!(
            small(h, 8) & !0x806 == 0
                && matches!(small(h, 10), 0 | 8)
                && (large(h, 38) >> 16) & 0o7000 == 0
                && if folder {
                    matches!(kind, 0 | 4)
                } else {
                    matches!(kind, 0 | 8) && large(h, 38) & 0x10 == 0
                },
            "unsupported member"
        );
        ensure!(large(h, 30) == 0, "extra fields unsupported");
        let name = std::str::from_utf8(raw)?;
        let path = name.strip_suffix('/').filter(|_| folder).unwrap_or(name);
        let names = if folder { &mut folders } else { &mut seen };
        ensure!(
            valid_path(path, inspection) && names.insert(path.to_ascii_lowercase()),
            "unsafe or duplicate path"
        );
        let header = slice(data, local, 30)?;
        ensure!(
            header.starts_with(b"PK\x03\x04")
                && header[4..28] == h[6..30]
                && small(header, 28) == 0
                && slice(data, local + 30, n)? == raw,
            "local mismatch"
        );
        let input = slice(data, local + 30 + n, packed)?;
        local += 30 + n + packed;
        pos += 46 + n;
        ensure!(local <= start && pos <= end, "overlap");
        let is_text = path.split_once('/').is_some_and(|(dir, field)| {
            dir.ends_with(".dist-info") && matches!(field, "METADATA" | "WHEEL" | "RECORD")
        });
        if is_text {
            retained += size;
            ensure!(
                size <= 2 * 1024 * 1024 && retained <= 6 * 1024 * 1024,
                "metadata limit"
            );
        }
        let mut buf;
        let bytes = if small(h, 10) == 0 {
            input
        } else {
            buf = vec![0; size + 1];
            let mut decoder = Decompress::new(false);
            let state = decoder.decompress(input, &mut buf, FlushDecompress::Finish)?;
            ensure!(
                state == Status::StreamEnd
                    && decoder.total_in() == packed as u64
                    && decoder.total_out() == size as u64,
                "invalid deflate stream"
            );
            &buf[..size]
        };
        ensure!(
            bytes.len() == size && crc32fast::hash(bytes) as usize == large(h, 16),
            "entry mismatch"
        );
        if folder {
            continue;
        }
        visitor(path, bytes)?;
        map.insert(
            path.to_owned(),
            Entry {
                hash: digest(bytes),
                size,
                text: if is_text {
                    Some(std::str::from_utf8(bytes)?.to_owned())
                } else {
                    None
                },
            },
        );
    }
    ensure!(pos == end && local == start, "unexpected archive content");
    ensure!(folders.is_disjoint(&seen), "member path conflict");
    for path in &seen {
        ensure!(
            !path
                .match_indices('/')
                .any(|(i, _)| seen.contains(&path[..i])),
            "member path conflict"
        );
    }
    Ok(map)
}

#[cfg(test)]
mod tests {
    #[test]
    fn truncated_inputs() {
        for n in 0..512 {
            assert!(super::read(&vec![0; n]).is_err());
        }
    }
}
