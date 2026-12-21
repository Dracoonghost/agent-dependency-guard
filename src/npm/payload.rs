//! Byte signatures and bounded WebAssembly import inventory. Never load a
//! library, instantiate a module or infer safe behavior from its headers.
mod frames;
mod start;
use adg::{Decision, digest, signals::Scan};
use frames::{Frames, limits};
use std::collections::BTreeSet;

pub(super) fn inspect(scan: &mut Scan, path: &str, data: &[u8]) -> bool {
    let (rule, description) = if data.starts_with(b"\0asm") {
        let detail = match wasm_imports(data) {
            Some(summary) => summary.describe(),
            None => "Incomplete or unsupported section or import framing.".to_owned(),
        };
        (
            "npm.wasm-payload",
            format!("WebAssembly signature. {detail}"),
        )
    } else if let Some(kind) = native_signature(data) {
        let layout = super::native::describe(data)
            .unwrap_or_else(|| "Unsupported or incomplete native header.".into());
        ("npm.native-payload", format!("{kind} signature. {layout}"))
    } else {
        return false;
    };
    scan.add(
        Decision::Review,
        rule,
        path,
        &format!(
            "{description} {} bytes. SHA-256 {}.",
            data.len(),
            digest(data)
        ),
        "Compare this member with an independently trusted build and review its origin.",
    );
    scan.add(
        Decision::Unknown,
        "package.uninspected-members",
        path,
        "Binary behavior was not inspected.",
        "Inspect the compiled code separately before approving this package.",
    );
    true
}

fn native_signature(data: &[u8]) -> Option<&'static str> {
    match data.get(..4)? {
        b"\x7fELF" => Some("ELF"),
        b"\xcf\xfa\xed\xfe" | b"\xce\xfa\xed\xfe" | b"\xfe\xed\xfa\xcf" | b"\xfe\xed\xfa\xce" => {
            Some("Mach-O")
        }
        // CAFEBABE is also the Java class magic. Do not infer the CPU or ABI.
        b"\xca\xfe\xba\xbe" => Some("Universal Mach-O or Java class"),
        b"\xca\xfe\xba\xbf" | b"\xbe\xba\xfe\xca" | b"\xbf\xba\xfe\xca" => Some("Universal Mach-O"),
        [b'M', b'Z', ..] => {
            let offset = u32::from_le_bytes(data.get(60..64)?.try_into().ok()?) as usize;
            (offset >= 64 && data.get(offset..)?.starts_with(b"PE\0\0")).then_some("Windows PE")
        }
        _ => None,
    }
}

fn byte(input: &mut &[u8]) -> Option<u8> {
    let (first, rest) = input.split_first()?;
    *input = rest;
    Some(*first)
}

fn uleb(input: &mut &[u8]) -> Option<u32> {
    let mut value = 0;
    for shift in (0..32).step_by(7) {
        let b = byte(input)?;
        if shift == 28 && b > 15 {
            return None;
        }
        value |= u32::from(b & 127) << shift;
        if b < 128 {
            return Some(value);
        }
    }
    None
}

fn section<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    let size = uleb(input)? as usize;
    let (head, tail) = input.split_at_checked(size)?;
    *input = tail;
    Some(head)
}

#[derive(Default, Debug, PartialEq)]
struct Imports {
    frames: Frames,
    total: u32,
    wasi: u32,
    start: bool,
    names: BTreeSet<&'static str>,
}

impl Imports {
    fn record(&mut self, module: &str, name: &str, kind: u8) {
        let wasi = matches!(module, "wasi_snapshot_preview1" | "wasi_unstable")
            || module.starts_with("wasi:");
        self.wasi += u32::from(wasi);
        if kind != 0 {
            return;
        }
        self.frames.imported_functions += 1;
        let label = if wasi {
            match name {
                n if n.starts_with("sock_") || module.starts_with("wasi:sockets/") => "network",
                n if n.starts_with("path_") || module.starts_with("wasi:filesystem/") => {
                    "filesystem"
                }
                "environ_get" | "environ_sizes_get" => "environment",
                "proc_exit" | "proc_raise" => "process",
                "random_get" => "host randomness",
                "fd_read" | "fd_write" | "fd_pread" | "fd_pwrite" => "descriptor I/O",
                _ => return,
            }
        } else {
            // Match exact host function names or their hashed bindgen forms.
            let Some(raw) = name.strip_prefix("__wbg_") else {
                return;
            };
            let operation = raw
                .rsplit_once('_')
                .filter(|(_, suffix)| {
                    suffix.len() == 16 && suffix.bytes().all(|c| c.is_ascii_hexdigit())
                })
                .map_or(raw, |(prefix, _)| prefix);
            match operation {
                "fetch" | "sendBeacon" => "network",
                "eval" | "newnoargs" => "dynamic evaluation",
                "require" => "module loading",
                "process" => "process",
                "static_accessor_GLOBAL" | "static_accessor_GLOBAL_THIS" => "host global access",
                "getRandomValues" | "randomFillSync" => "host randomness",
                _ => return,
            }
        };
        self.names.insert(label);
    }

    fn describe(&self) -> String {
        let mut s = format!(
            "Version 1 framing. {} declared imports, {} from WASI.",
            self.total, self.wasi
        );
        if self.start {
            s.push_str(" Declares a start function.");
        }
        if !self.names.is_empty() {
            s.push_str(&format!(
                " Import names suggest {}.",
                self.names.iter().copied().collect::<Vec<_>>().join(", ")
            ));
        }
        self.frames.describe(&mut s);
        s
    }
}

fn wasm_imports(data: &[u8]) -> Option<Imports> {
    let mut input = data.strip_prefix(b"\0asm\x01\0\0\0")?;
    let mut summary = Imports::default();
    let mut found = false;
    let mut sections = 0;
    while !input.is_empty() {
        sections += 1;
        if sections > 256 {
            return None;
        }
        let id = byte(&mut input)?;
        let mut body = section(&mut input)?;
        if !summary.frames.incomplete && summary.frames.observe(id, body).is_none() {
            summary.frames.incomplete = true;
        }
        if id == 8 {
            uleb(&mut body)?;
            if summary.start || !body.is_empty() {
                return None;
            }
            summary.start = true;
        }
        if id != 2 {
            continue;
        }
        if found || body.len() > 512 * 1024 {
            return None;
        }
        let count = uleb(&mut body)?;
        if count > 4096 {
            return None;
        }
        summary.total = count;
        for _ in 0..count {
            let module = std::str::from_utf8(section(&mut body)?).ok()?;
            let name = std::str::from_utf8(section(&mut body)?).ok()?;
            let kind = byte(&mut body)?;
            summary.record(module, name, kind);
            match kind {
                0 => {
                    uleb(&mut body)?;
                }
                1 if matches!(byte(&mut body)?, 0x70 | 0x6f) => {
                    if limits(&mut body)?.shared {
                        summary.frames.incomplete = true;
                    }
                }
                2 => {
                    if summary.frames.memory(limits(&mut body)?, true).is_none() {
                        summary.frames.incomplete = true;
                    }
                }
                3 if matches!(byte(&mut body)?, 0x7b..=0x7f | 0x70 | 0x6f)
                    && byte(&mut body)? <= 1 => {}
                _ => return None,
            }
        }
        if !body.is_empty() {
            return None;
        }
        found = true;
    }
    Some(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_wasm_inventory() {
        let mut data = b"\0asm\x01\0\0\0".to_vec();
        let section = b"\x02\x0c\x01\x06wasi:x\x01f\0\0";
        data.extend_from_slice(section);
        assert_eq!(wasm_imports(&data).map(|i| (i.total, i.wasi)), Some((1, 1)));
        for i in 9..data.len() {
            assert_eq!(wasm_imports(&data[..i]), None);
        }
        data.extend_from_slice(section);
        assert_eq!(wasm_imports(&data), None);
        for tail in [
            b"\x02\xff\xff\xff\xff\x10".as_slice(),
            b"\x02\x02\x81\x20",
            b"\x02\x02\0\0",
            b"\x02\x01\x01",
        ] {
            let invalid = [b"\0asm\x01\0\0\0".as_slice(), tail].concat();
            assert_eq!(wasm_imports(&invalid), None);
        }
    }

    #[test]
    fn windows_signature_needs_in_bounds_header() {
        let mut data = [0u8; 68];
        data[..2].copy_from_slice(b"MZ");
        data[60..64].fill(255);
        assert_eq!(native_signature(&data), None);
        data[60..64].copy_from_slice(&64u32.to_le_bytes());
        data[64..].copy_from_slice(b"PE\0\0");
        assert_eq!(native_signature(&data), Some("Windows PE"));
    }
}
