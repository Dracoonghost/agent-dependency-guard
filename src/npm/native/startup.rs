//! Loader declarations only. Every address translation stays inside file bytes.
//! Never follow a pointer in memory or infer execution from an entry or slot.
use super::{bytes, span, word};

fn wide_word(data: &[u8], at: usize, wide: bool) -> Option<u64> {
    if wide {
        Some(u64::from_le_bytes(bytes(data, at)?))
    } else {
        Some(word(data, at)? as u64)
    }
}

#[derive(Default)]
pub(super) struct Startup {
    pub(super) incomplete: bool,
    entry: bool,
    init: bool,
    slots: usize,
    tls: Option<usize>,
}

impl Startup {
    pub(super) fn describe(&self, s: &mut String) {
        if self.entry {
            s.push_str(" Declares a program or module entry point.");
        }
        if self.init {
            s.push_str(" Declares an initialization routine.");
        }
        if self.slots != 0 {
            s.push_str(&format!(" Declared initializer slots: {}.", self.slots));
        }
        if let Some(count) = self.tls {
            s.push_str(&format!(" Declared TLS callbacks: {count}."));
        }
        if self.incomplete {
            s.push_str(" Native initialization inventory incomplete.");
        }
    }

    pub(super) fn elf(&mut self, data: &[u8], headers: &[u8], wide: bool) -> Option<()> {
        self.entry = wide_word(data, 24, wide)? != 0;
        let (size, width, off, addr, len) = if wide {
            (56, 8, 8, 16, 32)
        } else {
            (32, 4, 4, 8, 16)
        };
        let mut dynamic = headers.chunks_exact(size).filter(|h| word(h, 0) == Some(2));
        let Some(h) = dynamic.next() else {
            return Some(());
        };
        if dynamic.next().is_some() {
            return None;
        }
        let extent = |h: &[u8]| {
            let at = usize::try_from(wide_word(h, off, wide)?).ok()?;
            let n = usize::try_from(wide_word(h, len, wide)?).ok()?;
            span(data, at, n)
        };
        let table = extent(h)?;
        let stride = 2 * width;
        if !table.len().is_multiple_of(stride) || table.len() / stride > 4096 {
            return None;
        }
        // DT_INIT, DT_INIT_ARRAY/SZ and DT_PREINIT_ARRAY/SZ. Sizes count
        // slots, not distinct functions. A loader can relocate them later.
        let mut tags = [None; 5];
        let mut terminated = false;
        for pair in table.chunks_exact(stride) {
            let index = match wide_word(pair, 0, wide)? {
                0 => {
                    terminated = true;
                    break;
                }
                12 => 0,
                25 => 1,
                27 => 2,
                32 => 3,
                33 => 4,
                _ => continue,
            };
            if tags[index].replace(wide_word(pair, width, wide)?).is_some() {
                return None;
            }
        }
        if !terminated {
            return None;
        }
        self.init = tags[0].is_some_and(|v| v != 0);
        for (base, bytes) in [(tags[1], tags[2]), (tags[3], tags[4])] {
            let (base, bytes) = match (base, bytes) {
                (None, None) | (_, Some(0)) => continue,
                (Some(base), Some(bytes)) => (base, usize::try_from(bytes).ok()?),
                _ => return None,
            };
            let mut backing = 0;
            for load in headers.chunks_exact(size).filter(|e| word(e, 0) == Some(1)) {
                let offset = base.checked_sub(wide_word(load, addr, wide)?);
                if let Some(offset) = offset.and_then(|v| usize::try_from(v).ok())
                    && span(extent(load)?, offset, bytes).is_some()
                {
                    backing += 1;
                }
            }
            if backing != 1 || bytes % width != 0 {
                return None;
            }
            self.slots = self.slots.checked_add(bytes / width)?;
        }
        Some(())
    }

    pub(super) fn mach_command(&mut self, data: &[u8], cmd: &[u8]) -> Option<()> {
        match word(cmd, 0)? {
            0x80000028 if cmd.len() == 24 => self.entry = true, // LC_MAIN
            0x1a if cmd.len() == 72 => self.init |= wide_word(cmd, 8, true)? != 0, // LC_ROUTINES_64
            0x80000028 | 0x1a => return None,
            0x19 => {
                let at = usize::try_from(wide_word(cmd, 40, true)?).ok()?;
                let len = usize::try_from(wide_word(cmd, 48, true)?).ok()?;
                let segment = span(data, at, len)?;
                for section in cmd.get(72..)?.as_chunks::<80>().0 {
                    let width = match word(section, 64)? & 0xff {
                        9 => 8,    // S_MOD_INIT_FUNC_POINTERS
                        0x16 => 4, // S_INIT_FUNC_OFFSETS
                        _ => continue,
                    };
                    let bytes = usize::try_from(wide_word(section, 40, true)?).ok()?;
                    if bytes == 0 {
                        continue;
                    }
                    span(segment, word(section, 48)?.checked_sub(at)?, bytes)?;
                    if bytes % width != 0 {
                        return None;
                    }
                    self.slots = self.slots.checked_add(bytes / width)?;
                }
            }
            _ => {}
        }
        Some(())
    }

    pub(super) fn pe(&mut self, image: &PeImage<'_>, optional: &[u8], wide: bool) -> Option<()> {
        self.entry = word(optional, 16)? != 0;
        let Some(dir) = image.directory(9)? else {
            return Some(());
        };
        let width = if wide { 8 } else { 4 };
        if dir.len() != 4 * width + 8 {
            return None;
        }
        let base = wide_word(optional, if wide { 24 } else { 28 }, wide)?;
        let rva = |value: u64| {
            u32::try_from(value.checked_sub(base)?)
                .ok()
                .map(|v| v as usize)
        };
        let array = wide_word(dir, width * 3, wide)?;
        if array == 0 {
            self.tls = Some(0);
            return Some(());
        }
        for (count, slot) in image
            .lookup(rva(array)?)?
            .chunks_exact(width)
            .take(1025)
            .enumerate()
        {
            let value = wide_word(slot, 0, wide)?;
            if value == 0 {
                self.tls = Some(count);
                return Some(());
            }
            image.lookup(rva(value)?)?.first()?;
        }
        None
    }
}

pub(super) struct PeImage<'a> {
    directories: &'a [u8],
    regions: Vec<(usize, &'a [u8])>,
}

impl<'a> PeImage<'a> {
    pub(super) fn new(
        data: &'a [u8],
        optional: &'a [u8],
        sections: &[u8],
        min: usize,
    ) -> Option<Self> {
        let count = word(optional, min - 4)?;
        let directories = span(optional, min, count.checked_mul(8)?)?;
        let mut regions = Vec::new();
        for hdr in sections.as_chunks::<40>().0 {
            let size = word(hdr, 16)?;
            if size != 0 {
                regions.push((word(hdr, 12)?, span(data, word(hdr, 20)?, size)?));
            }
        }
        regions.sort_unstable_by_key(|r| r.0);
        for pair in regions.windows(2) {
            if pair[0].0.checked_add(pair[0].1.len())? > pair[1].0 {
                return None;
            }
        }
        Some(Self {
            directories,
            regions,
        })
    }

    pub(super) fn lookup(&self, rva: usize) -> Option<&'a [u8]> {
        if rva == 0 {
            return None;
        }
        let idx = self
            .regions
            .partition_point(|&(start, _)| start <= rva)
            .checked_sub(1)?;
        let (start, region) = self.regions[idx];
        let tail = region.get(rva - start..)?;
        (!tail.is_empty()).then_some(tail)
    }

    // Absent and malformed directories are distinct.
    pub(super) fn directory(&self, index: usize) -> Option<Option<&'a [u8]>> {
        if index >= self.directories.len() / 8 {
            return Some(None);
        }
        let rva = word(self.directories, index * 8)?;
        let size = word(self.directories, index * 8 + 4)?;
        if rva == 0 && size == 0 {
            return Some(None);
        }
        if size == 0 {
            return None;
        }
        Some(Some(self.lookup(rva)?.get(..size)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn put(buf: &mut [u8], at: usize, n: u32) {
        buf[at..at + 4].copy_from_slice(&n.to_le_bytes());
    }

    #[test]
    fn elf_dynamic_array_sizes_require_file_backing_and_terminator() {
        for wide in [false, true] {
            let (size, width, off, addr, len) = if wide {
                (56, 8, 8, 16, 32)
            } else {
                (32, 4, 4, 8, 16)
            };
            let mut image = [0u8; 256];
            let mut headers = vec![0; size * 2];
            headers[0] = 1;
            put(&mut headers, addr, 4096);
            put(&mut headers, len, 256);
            headers[size] = 2;
            headers[size + off] = 64;
            headers[size + len] = (12 * width) as u8;
            for (i, v) in [12, 4096, 25, 4288, 27, 16, 32, 4304, 33, 8, 0, 0]
                .into_iter()
                .enumerate()
            {
                put(&mut image, 64 + i * width, v);
            }
            let mut st = Startup::default();
            st.elf(&image, &headers, wide).unwrap();
            assert!(st.init);
            assert_eq!(st.slots, 24 / width);
            for (idx, v) in [(3, 4351), (5, 3), (10, 1), (8, 25), (9, u32::MAX)] {
                let mut bad = image;
                put(&mut bad, 64 + idx * width, v);
                assert!(Startup::default().elf(&bad, &headers, wide).is_none());
            }
            for end in 0..256 {
                assert!(
                    Startup::default()
                        .elf(&image[..end], &headers, wide)
                        .is_none()
                );
            }
        }
    }

    #[test]
    fn mach_initializers_stay_in_their_segment() {
        let mut cmd = [0u8; 232];
        cmd[0] = 0x19;
        cmd[40] = 64;
        cmd[48] = 32;
        cmd[64] = 2;
        for (section, offset, kind) in [(72, 64, 9), (152, 80, 0x16)] {
            cmd[section + 40] = 16;
            cmd[section + 48] = offset;
            cmd[section + 64] = kind;
        }
        let data = [0u8; 128];
        let mut st = Startup::default();
        st.mach_command(&data, &cmd).unwrap();
        assert_eq!(st.slots, 6);
        for (at, n) in [(112, 9), (120, 63), (200, 81), (48, 65)] {
            let mut bad = cmd;
            bad[at] = n;
            assert!(Startup::default().mach_command(&data, &bad).is_none());
        }
    }

    #[test]
    fn pe_tls_counts_only_terminated_file_backed_lists() {
        for (min, width, base) in [(96, 4, 28), (112, 8, 24)] {
            let mut opt = [0u8; 240];
            put(&mut opt, base, 0x400000);
            opt[min - 4] = 16;
            put(&mut opt, min + 72, 0x1000);
            opt[min + 76] = (4 * width + 8) as u8;
            let mut hdr = [0u8; 40];
            put(&mut hdr, 12, 0x1000);
            hdr[16] = 96;
            let mut data = [0u8; 96];
            put(&mut data, 3 * width, 0x401040);
            put(&mut data, 64, 0x401020);
            put(&mut data, 64 + width, 0x401024);
            let read = |data: &[u8]| {
                let mut st = Startup::default();
                st.pe(&PeImage::new(data, &opt, &hdr, min)?, &opt, width == 8)?;
                st.tls
            };
            assert_eq!(read(&data), Some(2));
            for (at, n) in [
                (3 * width, 0x400),
                (3 * width, 0x40105f),
                (64, 0x401060),
                (64 + width, u32::MAX),
            ] {
                let mut bad = data;
                put(&mut bad, at, n);
                assert_eq!(read(&bad), None);
            }
            for at in (64..96).step_by(width) {
                put(&mut data, at, 0x401020);
            }
            assert_eq!(read(&data), None);
        }
    }
}
