//! Additional WebAssembly framing only. No instruction decoding or validation.
//! A failure here must not erase previously observed host import indicators.
use super::{byte, section, start::Start, uleb};
use std::collections::BTreeSet;

#[derive(Debug, PartialEq)]
pub(super) struct Limits {
    initial: u32,
    maximum: Option<u32>,
    pub(super) shared: bool,
}

pub(super) fn limits(input: &mut &[u8]) -> Option<Limits> {
    let flag = byte(input)?;
    let initial = uleb(input)?;
    let maximum = match flag {
        0 => None,
        1 | 3 => Some(uleb(input)?),
        _ => return None,
    };
    if maximum.is_some_and(|n| n < initial) {
        return None;
    }
    Some(Limits {
        initial,
        maximum,
        shared: flag == 3,
    })
}

#[derive(Default, Debug, PartialEq)]
pub(super) struct Frames {
    last: u8,
    start: Start,
    pub(super) incomplete: bool,
    pub(super) imported_functions: u32,
    defined: u32,
    bodies: u32,
    exported_functions: u32,
    entry: bool,
    initialize: bool,
    memory: Option<Limits>,
    imported: bool,
    exported: bool,
}

impl Frames {
    pub(super) fn memory(&mut self, limits: Limits, imported: bool) -> Option<()> {
        // Only one 32-bit memory, with 64 KiB pages, is supported here.
        if self.memory.is_some()
            || limits.initial > 65536
            || limits.maximum.is_some_and(|n| n > 65536)
        {
            return None;
        }
        self.memory = Some(limits);
        self.imported = imported;
        Some(())
    }

    pub(super) fn observe(&mut self, id: u8, mut body: &[u8]) -> Option<()> {
        // Tags precede globals. Data count precedes code. Custom sections
        // may occur anywhere, including between two standard sections.
        let rank = match id {
            0 => return Some(()),
            1..=5 => id,
            13 => 6,
            6..=9 => id + 1,
            12 => 11,
            10 | 11 => id + 2,
            _ => return None,
        };
        if rank <= self.last {
            return None;
        }
        self.last = rank;
        match id {
            3 => {
                self.defined = uleb(&mut body)?;
                if self.defined > 65536 {
                    return None;
                }
                for _ in 0..self.defined {
                    uleb(&mut body)?;
                }
            }
            5 => match uleb(&mut body)? {
                0 => {}
                1 => self.memory(limits(&mut body)?, false)?,
                _ => return None,
            },
            7 => {
                if body.len() > 512 * 1024 {
                    return None;
                }
                let count = uleb(&mut body)?;
                if count > 4096 {
                    return None;
                }
                let mut seen = BTreeSet::new();
                for _ in 0..count {
                    let name = std::str::from_utf8(section(&mut body)?).ok()?;
                    if !seen.insert(name) {
                        return None;
                    }
                    let kind = byte(&mut body)?;
                    let index = uleb(&mut body)?;
                    match kind {
                        0 if index < self.imported_functions + self.defined => {
                            self.exported_functions += 1;
                            self.entry |= name == "_start";
                            self.initialize |= name == "_initialize";
                        }
                        2 if index == 0 && self.memory.is_some() => self.exported = true,
                        1 | 3 | 4 => {}
                        _ => return None,
                    }
                }
            }
            8 => {
                let index = uleb(&mut body)?;
                if index >= self.imported_functions + self.defined {
                    return None;
                }
                self.start.index = Some(index);
                if index < self.imported_functions {
                    self.start.analyze(self.imported_functions, &[]);
                }
            }
            10 => {
                self.bodies = uleb(&mut body)?;
                if self.bodies != self.defined {
                    return None;
                }
                let trace = self
                    .start
                    .index
                    .is_some_and(|i| i >= self.imported_functions);
                let mut functions = Vec::new();
                for _ in 0..self.bodies {
                    let mut code = section(&mut body)?;
                    // Bound the local-declaration vector and require the final end byte.
                    let groups = uleb(&mut code)?;
                    if groups > 4096 {
                        return None;
                    }
                    for _ in 0..groups {
                        uleb(&mut code)?;
                        if !matches!(byte(&mut code)?, 0x7b..=0x7f | 0x70 | 0x6f) {
                            return None;
                        }
                    }
                    if code.last() != Some(&0x0b) {
                        return None;
                    }
                    if trace {
                        functions.push(code);
                    }
                }
                if trace {
                    self.start.analyze(self.imported_functions, &functions);
                }
            }
            _ => return Some(()),
        }
        body.is_empty().then_some(())
    }

    pub(super) fn describe(&self, s: &mut String) {
        if self.incomplete || self.bodies != self.defined {
            s.push_str(" Additional WebAssembly framing incomplete or unsupported.");
            return;
        }
        s.push_str(&format!(
            " {} framed function bodies, {} function exports.",
            self.bodies, self.exported_functions
        ));
        self.start.describe(s);
        if self.entry {
            s.push_str(" Exports _start.");
        }
        if self.initialize {
            s.push_str(" Exports _initialize.");
        }
        if let Some(lim) = &self.memory {
            let origin = if self.imported { "Imported" } else { "Defined" };
            let maximum = lim
                .maximum
                .map_or_else(|| "unspecified".to_string(), |n| format!("{n} pages"));
            s.push_str(&format!(
                " {origin} memory starts at {} pages, maximum {maximum}.",
                lim.initial
            ));
            if lim.shared {
                s.push_str(" Shared memory.");
            }
            if self.exported {
                s.push_str(" Exports memory.");
            }
        }
    }
}
