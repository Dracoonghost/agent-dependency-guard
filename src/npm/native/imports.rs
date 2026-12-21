//! Inspect only file-backed import records. Never resolve a symbol or a library.
//! Count references (including repetitions across slices), not unique APIs.
use super::{bytes, short, span, startup::PeImage, word};
use std::collections::BTreeSet;

pub(super) struct Inventory {
    remaining: usize,
    name_bytes: usize,
    named: usize,
    ordinal: usize,
    delayed: usize,
    labels: BTreeSet<&'static str>,
    pub(super) incomplete: bool,
}

#[derive(Clone, Copy)]
enum Format {
    Elf,
    Mach,
    Pe,
}

fn integer(data: &[u8], at: usize, wide: bool) -> Option<usize> {
    if wide {
        usize::try_from(u64::from_le_bytes(bytes(data, at)?)).ok()
    } else {
        word(data, at)
    }
}

impl Inventory {
    pub(super) fn new(len: usize) -> Self {
        // Bound repeated work even if many entries alias a single string,
        // import table, or section. Universal slices share these budgets.
        Self {
            remaining: (len / 4).min(65536),
            name_bytes: len.saturating_mul(4).min(4 * 1024 * 1024),
            named: 0,
            ordinal: 0,
            delayed: 0,
            labels: BTreeSet::new(),
            incomplete: false,
        }
    }

    pub(super) fn describe(&self, summary: &mut String) {
        if self.incomplete {
            summary.push_str(" Native import inventory incomplete.");
        }
        if !self.incomplete || self.named + self.ordinal > 0 {
            summary.push_str(&format!(
                " Observed {} named and {} ordinal import references.",
                self.named, self.ordinal
            ));
        }
        if self.delayed > 0 {
            summary.push_str(&format!(" {} delay-loaded.", self.delayed));
        }
        if !self.labels.is_empty() {
            summary.push_str(&format!(
                " Import names suggest {}.",
                self.labels.iter().copied().collect::<Vec<_>>().join(", ")
            ));
        }
    }

    fn name<'a>(&mut self, data: &'a [u8]) -> Option<&'a [u8]> {
        let limit = data.len().min(4096).min(self.name_bytes);
        let end = data[..limit].iter().position(|&b| b == 0)?;
        self.name_bytes -= end + 1;
        (end > 0).then_some(&data[..end])
    }

    fn record(&mut self, data: &[u8], format: Format) -> Option<()> {
        let name = self.name(data)?;
        self.named += 1;
        let name = match format {
            Format::Mach => {
                let plain = name.strip_prefix(b"_").unwrap_or(name);
                [
                    b"$INODE64".as_slice(),
                    b"$UNIX2003",
                    b"$NOCANCEL",
                    b"$DARWIN_EXTSN",
                ]
                .iter()
                .find_map(|suffix| plain.strip_suffix(*suffix))
                .unwrap_or(plain)
            }
            // ELF symbol versions are separate from the referenced string.
            Format::Elf | Format::Pe => name,
        };
        let category = match name {
            b"socket" | b"connect" | b"getaddrinfo" | b"sendto" | b"recvfrom" | b"WSAConnect"
            | b"WSASocketW" | b"WSASocketA" | b"WinHttpOpen" | b"InternetOpenW"
            | b"InternetOpenA" | b"uv_tcp_connect" => "network",
            b"execve" | b"execv" | b"execvp" | b"execvpe" | b"execl" | b"execlp"
            | b"posix_spawn" | b"posix_spawnp" | b"popen" | b"system" | b"uv_spawn"
            | b"CreateProcessW" | b"CreateProcessA" | b"ShellExecuteW" | b"ShellExecuteA" => {
                "process launch"
            }
            b"napi_run_script" => "script evaluation",
            b"OpenClipboard" | b"GetClipboardData" | b"SetClipboardData" => "clipboard access",
            b"mprotect" | b"VirtualProtect" | b"VirtualProtectEx" => "memory protection changes",
            b"_NSGetEnviron"
            | b"getenv"
            | b"secure_getenv"
            | b"getenv_s"
            | b"_wgetenv"
            | b"uv_os_getenv"
            | b"GetEnvironmentVariableW"
            | b"GetEnvironmentVariableA"
            | b"GetEnvironmentStringsW"
            | b"GetEnvironmentStringsA" => "environment",
            b"dlopen" | b"dlsym" | b"uv_dlopen" | b"GetProcAddress" | b"LoadLibraryW"
            | b"LoadLibraryA" | b"LoadLibraryExW" | b"LoadLibraryExA" => "runtime linking",
            b"opendir" | b"_wfopen" | b"open" | b"open64" | b"openat" | b"openat64" | b"fopen"
            | b"fopen64" | b"CreateFileA" | b"CreateFileW" | b"uv_fs_open" => "filesystem",
            _ => return Some(()),
        };
        self.labels.insert(category);
        Some(())
    }

    pub(super) fn elf(&mut self, data: &[u8], wide: bool) -> Option<()> {
        let (offset, field, size, link, stride) = if wide {
            (40, 58, 64, 40, 24)
        } else {
            (32, 46, 40, 24, 16)
        };
        let count = short(data, field + 2)?;
        if !(1..=4096).contains(&count) || short(data, field)? != size {
            return None;
        }
        let sections = span(data, integer(data, offset, wide)?, count * size)?;
        let content = |sh: &[u8]| {
            let at = integer(sh, if wide { 24 } else { 16 }, wide)?;
            span(data, at, integer(sh, if wide { 32 } else { 20 }, wide)?)
        };
        let mut tables = sections
            .chunks_exact(size)
            .filter(|s| word(s, 4) == Some(11)); // SHT_DYNSYM
        let sh = tables.next()?;
        if tables.next().is_some() || integer(sh, if wide { 56 } else { 36 }, wide)? != stride {
            return None;
        }
        let strings = span(sections, word(sh, link)?.checked_mul(size)?, size)?;
        if word(strings, 4)? != 3 {
            return None;
        }
        let strings = content(strings)?;
        let symbols = content(sh)?;
        if !strings.starts_with(&[0]) || symbols.len() < stride || symbols.len() % stride != 0 {
            return None;
        }
        self.remaining = self.remaining.checked_sub(symbols.len() / stride)?;
        for sym in symbols.chunks_exact(stride) {
            let binding = sym[if wide { 4 } else { 12 }] >> 4;
            if short(sym, if wide { 6 } else { 14 })? == 0 && matches!(binding, 1 | 2) {
                self.record(strings.get(word(sym, 0)?..)?, Format::Elf)?;
            }
        }
        Some(())
    }

    pub(super) fn macho(&mut self, data: &[u8], cmd: &[u8]) -> Option<()> {
        if cmd.len() != 24 {
            return None;
        }
        let count = word(cmd, 12)?;
        self.remaining = self.remaining.checked_sub(count)?;
        let symbols = span(data, word(cmd, 8)?, count * 16)?;
        let strings = span(data, word(cmd, 16)?, word(cmd, 20)?)?;
        for sym in symbols.as_chunks::<16>().0 {
            // External N_UNDF, excluding debug entries and common definitions.
            if sym[4] & 0xef == 1 && sym[5] == 0 && bytes::<8>(sym, 8)? == [0; 8] {
                self.record(strings.get(word(sym, 0)?..)?, Format::Mach)?;
            }
        }
        Some(())
    }

    pub(super) fn pe(&mut self, image: &PeImage<'_>, wide: bool) -> Option<()> {
        for (index, stride, delay) in [(1, 20, false), (13, 32, true)] {
            let Some(descriptors) = image.directory(index)? else {
                continue;
            };
            let mut terminated = false;
            for desc in descriptors.chunks_exact(stride).take(1024) {
                if desc.iter().all(|&b| b == 0) {
                    terminated = true;
                    break;
                }
                self.remaining = self.remaining.checked_sub(1)?;
                self.name(image.lookup(word(desc, if delay { 4 } else { 12 })?)?)?;
                let first = word(desc, 0)?;
                if delay && first != 1 {
                    return None;
                } // Only RVA-based delay descriptors.
                let table = if delay || first == 0 {
                    word(desc, 16)?
                } else {
                    first
                };
                let width = if wide { 8 } else { 4 };
                let mut thunks = image.lookup(table)?.chunks_exact(width);
                loop {
                    let thunk = thunks.next()?;
                    if thunk.iter().all(|&b| b == 0) {
                        break;
                    }
                    self.remaining = self.remaining.checked_sub(1)?;
                    let value = if width == 8 {
                        u64::from_le_bytes(bytes(thunk, 0)?)
                    } else {
                        word(thunk, 0)? as u64
                    };
                    let flag = 1u64 << (width * 8 - 1);
                    if value & flag != 0 {
                        if value & !(flag | 0xffff) != 0 {
                            return None;
                        }
                        self.ordinal += 1;
                    } else {
                        let address = u32::try_from(value).ok()? as usize;
                        self.record(image.lookup(address)?.get(2..)?, Format::Pe)?;
                    }
                    self.delayed += usize::from(delay);
                }
            }
            if !terminated {
                return None;
            }
        }
        Some(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put(buf: &mut [u8], pos: usize, value: u32) {
        buf[pos..pos + 4].copy_from_slice(&value.to_le_bytes());
    }

    #[test]
    fn import_names_need_a_supported_spelling() {
        let mut inv = Inventory::new(512);
        inv.record(b"_connect$PRIVATE\0", Format::Mach).unwrap();
        inv.record(b"system@PRIVATE\0", Format::Elf).unwrap();
        inv.record(b"GetProcAddressExample\0", Format::Pe).unwrap();
        assert!(inv.labels.is_empty());
        inv.record(b"_opendir$INODE64\0", Format::Mach).unwrap();
        inv.record(b"napi_run_script\0", Format::Elf).unwrap();
        assert_eq!(
            inv.labels,
            BTreeSet::from(["filesystem", "script evaluation"])
        );
        assert!(inv.record(&[b'A'; 4097], Format::Pe).is_none());
    }

    #[test]
    fn elf_uses_only_undefined_symbols_and_linked_strings() {
        for wide in [false, true] {
            let (off, field, size, link, stride, pos, len, ent, info, ndx) = if wide {
                (40, 58, 64, 40, 24, 24, 32, 56, 4, 6)
            } else {
                (32, 46, 40, 24, 16, 16, 20, 36, 12, 14)
            };
            let mut data = [0u8; 352];
            put(&mut data, off, 64);
            data[field] = size as u8;
            data[field + 2] = 3;
            let table = 64 + size;
            let strings = table + size;
            data[table + 4] = 11;
            data[table + link] = 2;
            data[table + ent] = stride as u8;
            put(&mut data, table + pos, 256);
            data[table + len] = (stride * 3) as u8;
            data[strings + 4] = 3;
            put(&mut data, strings + pos, 328);
            data[strings + len] = 24;
            data[328..344].copy_from_slice(b"\0connect\0system\0");
            let sym = 256 + stride;
            data[sym] = 1;
            data[sym + info] = 0x22;
            data[sym + stride] = 9;
            data[sym + stride + info] = 0x12;
            data[sym + stride + ndx] = 1;
            let mut inv = Inventory::new(data.len());
            inv.elf(&data, wide).unwrap();
            assert_eq!(inv.named, 1);
            assert_eq!(inv.labels, BTreeSet::from(["network"]));
            for end in 0..data.len() {
                assert!(Inventory::new(end).elf(&data[..end], wide).is_none());
            }
            for pos in [table + link, table + len, strings + pos, sym] {
                let mut bad = data;
                put(&mut bad, pos, u32::MAX);
                assert!(Inventory::new(bad.len()).elf(&bad, wide).is_none());
            }
        }
    }

    #[test]
    fn mach_symbols_share_limits_and_skip_debug_and_common_entries() {
        let mut cmd = [0u8; 24];
        cmd[12] = 3;
        cmd[16] = 48;
        cmd[20] = 16;
        let mut data = [0u8; 64];
        data[48..].copy_from_slice(b"_dlopen\0_system\0");
        data[4] = 1;
        data[16] = 8;
        data[20] = 0xe1;
        data[32] = 8;
        data[36] = 1;
        data[40] = 1;
        let mut inv = Inventory::new(data.len());
        inv.macho(&data, &cmd).unwrap();
        assert_eq!(inv.named, 1);
        assert_eq!(inv.labels, BTreeSet::from(["runtime linking"]));
        inv.name_bytes = 7;
        assert!(inv.macho(&data, &cmd).is_none());
        inv.remaining = 2;
        assert!(inv.macho(&data, &cmd).is_none());
        for end in 0..data.len() {
            assert!(Inventory::new(end).macho(&data[..end], &cmd).is_none());
        }
        put(&mut cmd, 12, u32::MAX);
        assert!(Inventory::new(data.len()).macho(&data, &cmd).is_none());
    }

    fn imports(data: &[u8], opt: &[u8], sections: &[u8], min: usize) -> Option<Inventory> {
        let mut inv = Inventory::new(data.len());
        inv.pe(&PeImage::new(data, opt, sections, min)?, min == 112)?;
        Some(inv)
    }

    #[test]
    fn pe_regular_delay_and_ordinal_imports_are_bounded() {
        for (min, width) in [(96, 4), (112, 8)] {
            let mut opt = [0u8; 240];
            opt[min - 4] = 16;
            put(&mut opt, min + 8, 0x1000);
            opt[min + 12] = 40;
            put(&mut opt, min + 104, 0x1028);
            opt[min + 108] = 64;
            let mut sections = [0u8; 80];
            put(&mut sections, 12, 0x1000);
            put(&mut sections, 16, 192);
            let mut data = [0u8; 192];
            put(&mut data, 12, 0x1088);
            put(&mut data, 16, 0x1068);
            data[40] = 1;
            put(&mut data, 44, 0x1088);
            put(&mut data, 56, 0x1090);
            put(&mut data, 104, 0x10a8);
            data[104 + width] = 7;
            data[104 + 2 * width - 1] = 128;
            data[136] = b'x';
            put(&mut data, 144, 0x10b0);
            data[170..174].copy_from_slice(b"open");
            data[178..191].copy_from_slice(b"OpenClipboard");
            let inv = imports(&data, &opt, &sections, min).unwrap();
            assert_eq!((inv.named, inv.ordinal, inv.delayed), (2, 1, 1));
            assert_eq!(
                inv.labels,
                BTreeSet::from(["filesystem", "clipboard access"])
            );
            for end in 0..data.len() {
                assert!(imports(&data[..end], &opt, &sections, min).is_none());
            }
            for pos in [12, 16, 20, 40, 56, 104, 144, 188] {
                let mut bad = data;
                put(&mut bad, pos, u32::MAX);
                assert!(imports(&bad, &opt, &sections, min).is_none());
            }
            put(&mut sections, 52, 0x1001);
            sections[56] = 16;
            assert!(imports(&data, &opt, &sections, min).is_none());
        }
    }
}
