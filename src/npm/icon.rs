//! A small, non-rendering reader for ICO tables, RGBA PNG and 32-bit DIB.
//! Every directory entry must own a complete, contiguous image with no tail.
use flate2::{Decompress, FlushDecompress, Status};

fn u16le(d: &[u8], at: usize) -> usize {
    u16::from_le_bytes([d[at], d[at + 1]]) as usize
}
fn u32le(d: &[u8], at: usize) -> usize {
    u32::from_le_bytes([d[at], d[at + 1], d[at + 2], d[at + 3]]) as usize
}
fn big(d: &[u8]) -> Option<usize> {
    Some(u32::from_be_bytes(*d.first_chunk()?) as usize)
}
const PNG: &[u8] = b"\x89PNG\r\n\x1a\n";

fn png(data: &[u8], expected: Option<(usize, usize)>) -> Option<()> {
    let mut rest = data.strip_prefix(PNG)?;
    let mut block = |kind: &[u8; 4]| {
        let n = big(rest)?;
        let (body, tail) = rest.get(4..)?.split_at_checked(n.checked_add(4)?)?;
        if !body.starts_with(kind) || crc32fast::hash(body) as usize != big(tail)? {
            return None;
        }
        rest = tail.get(4..)?;
        body.get(4..)
    };
    let header = block(b"IHDR")?;
    if header.get(8..)? != [8, 6, 0, 0, 0] {
        return None;
    }
    let (w, h) = (big(header)?, big(header.get(4..)?)?);
    if !(1..=256).contains(&w) || !(1..=256).contains(&h) || expected.is_some_and(|wh| wh != (w, h))
    {
        return None;
    }
    let compressed = block(b"IDAT")?;
    if !block(b"IEND")?.is_empty() || !rest.is_empty() {
        return None;
    }
    let stride = 4 * w + 1;
    let length = h * stride;
    let mut pixels = vec![0; length + 1];
    let mut zip = Decompress::new(true);
    let status = zip
        .decompress(compressed, &mut pixels, FlushDecompress::Finish)
        .ok()?;
    (status == Status::StreamEnd
        && zip.total_in() == compressed.len() as u64
        && zip.total_out() == length as u64
        && pixels[..length]
            .chunks_exact(stride)
            .all(|line| line[0] <= 4))
    .then_some(())
}

fn bitmap(data: &[u8], w: usize, h: usize) -> bool {
    let pixels = w * h * 4;
    let mask = w.div_ceil(32) * 4 * h;
    data.len() == 40 + pixels + mask
        && u32le(data, 0) == 40
        && u32le(data, 4) == w
        && u32le(data, 8) == 2 * h
        && u16le(data, 12) == 1
        && u16le(data, 14) == 32
        && u32le(data, 16) == 0
        && [0, pixels, pixels + mask].contains(&u32le(data, 20))
        && u32le(data, 32) == 0
        && u32le(data, 36) == 0
}

pub(super) fn inspect(data: &[u8], remaining: &mut usize) -> Option<()> {
    // Bound the maximum decoded footprint across all icons in an archive.
    // Charge before decompression, including malformed inputs.
    const IMAGE: usize = 256 * 1025;
    if data.len() > 512 * 1024 {
        return None;
    }
    if data.starts_with(PNG) {
        *remaining = remaining.checked_sub(IMAGE)?;
        return png(data, None);
    }
    if !data.starts_with(b"\0\0\x01\0") || data.len() < 6 {
        return None;
    }
    let count = u16le(data, 4);
    if !(1..=16).contains(&count) {
        return None;
    }
    let mut offset = 6 + 16 * count;
    for entry in data.get(6..offset)?.as_chunks::<16>().0 {
        if entry[2..4] != [0, 0]
            || u16le(entry, 4) != 1
            || u16le(entry, 6) != 32
            || u32le(entry, 12) != offset
        {
            return None;
        }
        let side = |byte: u8| if byte == 0 { 256 } else { usize::from(byte) };
        let (w, h) = (side(entry[0]), side(entry[1]));
        let end = offset.checked_add(u32le(entry, 8))?;
        let image = data.get(offset..end)?;
        if image.starts_with(PNG) {
            *remaining = remaining.checked_sub(IMAGE)?;
            png(image, Some((w, h)))?;
        } else if !bitmap(image, w, h) {
            return None;
        }
        offset = end;
    }
    (offset == data.len()).then_some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reject_gaps_and_overflow() {
        let mut icon = vec![0; 70];
        icon[2] = 1;
        icon[4] = 1;
        icon[6] = 1;
        icon[7] = 1;
        icon[10] = 1;
        icon[12] = 32;
        icon[14] = 48;
        icon[18] = 22;
        icon[22] = 40;
        icon[26] = 1;
        icon[30] = 2;
        icon[34] = 1;
        icon[36] = 32;
        let mut budget = 1024;
        assert!(inspect(&icon, &mut budget).is_some());
        for end in 0..icon.len() {
            assert!(inspect(&icon[..end], &mut budget).is_none());
        }
        icon[18] = 21;
        assert!(inspect(&icon, &mut budget).is_none());
        icon[18] = 22;
        icon[14..18].fill(255);
        assert!(inspect(&icon, &mut budget).is_none());
    }
}
