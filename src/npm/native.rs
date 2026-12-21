//! Bounded, read-only inventory of declared CPU, permissions and imports.
//! Never follow virtual addresses. No result from this reader clears a binary.
mod imports;
mod startup;
use std::collections::BTreeSet;

fn bytes<const N: usize>(data: &[u8], at: usize) -> Option<[u8; N]> {
    data.get(at..)?.first_chunk().copied()
}
fn short(data: &[u8], at: usize) -> Option<usize> {
    Some(u16::from_le_bytes(bytes(data, at)?) as usize)
}
fn word(data: &[u8], at: usize) -> Option<usize> {
    Some(u32::from_le_bytes(bytes(data, at)?) as usize)
}
fn big(data: &[u8], at: usize) -> Option<usize> {
    Some(u32::from_be_bytes(bytes(data, at)?) as usize)
}
fn span(data: &[u8], at: usize, size: usize) -> Option<&[u8]> {
    data.get(at..)?.get(..size)
}

struct Layout {
    imports: imports::Inventory,
    startup: startup::Startup,
    targets: BTreeSet<&'static str>,
    wx: usize,
    exec_stack: bool,
}
impl Layout {
    fn elf(&mut self, data: &[u8]) -> Option<()> {
        let wide = match data.get(4..7)? {
            [1, 1, 1] => false,
            [2, 1, 1] => true,
            _ => return None,
        };
        let cpu = match (wide, short(data, 18)?) {
            (true, 62) => "x86_64",
            (true, 183) => "arm64",
            (false, 3) => "x86",
            (false, 40) => "arm",
            _ => return None,
        };
        let (at, header, size, field) = if wide {
            (
                usize::try_from(u64::from_le_bytes(bytes(data, 32)?)).ok()?,
                64,
                56,
                52,
            )
        } else {
            (word(data, 28)?, 52, 32, 40)
        };
        let count = short(data, field + 4)?;
        if at < header
            || short(data, field)? != header
            || short(data, field + 2)? != size
            || !(1..=1024).contains(&count)
            || !matches!(short(data, 16)?, 2 | 3)
            || word(data, 20)? != 1
        {
            return None;
        }
        let headers = span(data, at, count * size)?;
        self.startup.incomplete = self.startup.elf(data, headers, wide).is_none();
        for entry in headers.chunks_exact(size) {
            let flags = word(entry, if wide { 4 } else { 24 })?;
            match word(entry, 0)? {
                1 if flags & 3 == 3 => self.wx += 1,
                0x6474e551 if flags & 1 != 0 => self.exec_stack = true,
                _ => {}
            }
        }
        self.imports.incomplete = self.imports.elf(data, wide).is_none();
        self.targets.insert(cpu);
        Some(())
    }
    fn pe(&mut self, data: &[u8]) -> Option<()> {
        let offset = word(data, 60)?;
        let pe = data.get(offset..)?;
        if offset < 64 || !pe.starts_with(b"PE\0\0") {
            return None;
        }
        let (cpu, min) = match (short(pe, 4)?, short(pe, 24)?) {
            (0x14c, 0x10b) => ("x86", 96),
            (0x8664, 0x20b) => ("x86_64", 112),
            (0xaa64, 0x20b) => ("arm64", 112),
            _ => return None,
        };
        let count = short(pe, 6)?;
        let optional = short(pe, 20)?;
        if optional < min || !(1..=96).contains(&count) {
            return None;
        }
        let sections = span(pe, 24 + optional, count * 40)?;
        let header = span(pe, 24, optional)?;
        if let Some(image) = startup::PeImage::new(data, header, sections, min) {
            self.imports.incomplete = self.imports.pe(&image, min == 112).is_none();
            self.startup.incomplete = self.startup.pe(&image, header, min == 112).is_none();
        } else {
            self.imports.incomplete = true;
            self.startup.incomplete = true;
        }
        for entry in sections.as_chunks::<40>().0 {
            if word(entry, 36)? & 0xa0000000 == 0xa0000000 {
                self.wx += 1;
            }
        }
        self.targets.insert(cpu);
        Some(())
    }
    fn macho(&mut self, data: &[u8]) -> Option<()> {
        if !data.starts_with(b"\xcf\xfa\xed\xfe") {
            return None;
        }
        let cpu = match word(data, 4)? {
            0x01000007 => "x86_64",
            0x0100000c => "arm64",
            _ => return None,
        };
        let count = word(data, 16)?;
        let size = word(data, 20)?;
        if !(1..=4096).contains(&count) || size > 512 * 1024 {
            return None;
        }
        let mut cmds = span(data, 32, size)?;
        let mut symbols = None;
        for _ in 0..count {
            let len = word(cmds, 4)?;
            if len < 8 || len % 8 != 0 {
                return None;
            }
            let (cmd, rest) = cmds.split_at_checked(len)?;
            if word(cmd, 0)? == 0x19 {
                let sections = word(cmd, 64)?;
                if sections > 4096 || len != 72 + 80 * sections {
                    return None;
                }
                if word(cmd, 60)? & 6 == 6 {
                    self.wx += 1;
                }
            }
            if word(cmd, 0)? == 2 && symbols.replace(cmd).is_some() {
                self.imports.incomplete = true;
            }
            self.startup.incomplete |= self.startup.mach_command(data, cmd).is_none();
            cmds = rest;
        }
        if !cmds.is_empty() {
            return None;
        }
        if symbols
            .and_then(|cmd| self.imports.macho(data, cmd))
            .is_none()
        {
            self.imports.incomplete = true;
        }
        self.targets.insert(cpu);
        Some(())
    }
    fn universal(&mut self, data: &[u8]) -> Option<()> {
        let count = big(data, 4)?;
        if !(1..=16).contains(&count) {
            return None;
        }
        let mut end = 8 + count * 20;
        for arch in span(data, 8, count * 20)?.as_chunks::<20>().0 {
            let at = big(arch, 8)?;
            let size = big(arch, 12)?;
            let align = big(arch, 16)?;
            if at < end || align > 30 || at % (1usize << align) != 0 {
                return None;
            }
            let slice = span(data, at, size)?;
            if big(arch, 0)? != word(slice, 4)? {
                return None;
            }
            self.macho(slice)?;
            end = at.checked_add(size)?;
        }
        Some(())
    }
}

pub(super) fn describe(data: &[u8]) -> Option<String> {
    let mut layout = Layout {
        imports: imports::Inventory::new(data.len()),
        startup: startup::Startup::default(),
        targets: BTreeSet::new(),
        wx: 0,
        exec_stack: false,
    };
    match data.get(..4)? {
        b"\x7fELF" => layout.elf(data)?,
        b"\xcf\xfa\xed\xfe" => layout.macho(data)?,
        b"\xca\xfe\xba\xbe" => layout.universal(data)?,
        [b'M', b'Z', ..] => layout.pe(data)?,
        _ => return None,
    }
    let mut summary = format!(
        "Header targets {}.",
        layout.targets.into_iter().collect::<Vec<_>>().join(", ")
    );
    if layout.wx > 0 {
        summary.push_str(" Declares writable and executable mappings.");
    }
    if layout.exec_stack {
        summary.push_str(" Requests an executable stack.");
    }
    layout.imports.describe(&mut summary);
    layout.startup.describe(&mut summary);
    Some(summary)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn checked_native_tables() {
        let mut elf = [0u8; 120];
        elf[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        elf[16] = 3;
        elf[18] = 62;
        elf[20] = 1;
        elf[32] = 64;
        elf[52] = 64;
        elf[54] = 56;
        elf[56] = 1;
        elf[64] = 1;
        elf[68] = 7;
        assert!(describe(&elf).unwrap().contains("writable and executable"));
        for n in 0..elf.len() {
            assert!(describe(&elf[..n]).is_none());
        }
        elf[32..40].fill(255);
        assert!(describe(&elf).is_none());
        let mut pe = [0u8; 240];
        pe[..2].copy_from_slice(b"MZ");
        pe[60] = 64;
        pe[64..68].copy_from_slice(b"PE\0\0");
        pe[68..70].copy_from_slice(&0x8664u16.to_le_bytes());
        pe[70] = 1;
        pe[84] = 112;
        pe[88] = 11;
        pe[89] = 2;
        pe[239] = 160;
        assert!(describe(&pe).unwrap().contains("writable and executable"));
        for n in 0..pe.len() {
            assert!(describe(&pe[..n]).is_none());
        }
        let mut fat = [0u8; 136];
        fat[..4].copy_from_slice(b"\xca\xfe\xba\xbe");
        fat[7] = 1;
        fat[8..12].copy_from_slice(&0x0100000cu32.to_be_bytes());
        fat[19] = 32;
        fat[23] = 104;
        fat[32..36].copy_from_slice(b"\xcf\xfa\xed\xfe");
        fat[36..40].copy_from_slice(&0x0100000cu32.to_le_bytes());
        fat[48] = 1;
        fat[52] = 72;
        fat[64] = 0x19;
        fat[68] = 72;
        fat[124] = 6;
        assert!(describe(&fat).unwrap().contains("arm64"));
        for n in 0..fat.len() {
            assert!(describe(&fat[..n]).is_none());
        }
        fat[68] = 0;
        assert!(describe(&fat).is_none());
        fat[16..20].fill(255);
        assert!(describe(&fat).is_none());
    }
}
