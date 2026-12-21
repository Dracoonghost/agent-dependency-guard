//! Static references from a WebAssembly start function. This is deliberately
//! narrower than validation or execution. Never search raw bytes for opcodes.
use super::{byte, uleb};
use std::collections::BTreeSet;

#[derive(Default, Debug, PartialEq)]
pub(super) struct Start {
    pub(super) index: Option<u32>,
    defined: usize,
    imported: usize,
    indirect: bool,
    incomplete: bool,
    init: usize,
    fill: usize,
    atomic: usize,
}

impl Start {
    pub(super) fn analyze(&mut self, imported: u32, bodies: &[&[u8]]) {
        let Some(root) = self.index else {
            return;
        };
        let mut pending = vec![root];
        let mut seen = BTreeSet::from([root]);
        let mut budget = 512 * 1024usize;
        while let Some(index) = pending.pop() {
            if index < imported {
                self.imported += 1;
                continue;
            }
            let Some(&code) = bodies.get((index - imported) as usize) else {
                self.incomplete = true;
                break;
            };
            let Some(left) = budget.checked_sub(code.len()) else {
                self.incomplete = true;
                break;
            };
            budget = left;
            self.defined += 1;
            let mut target = |index: u32| {
                if index >= imported && (index - imported) as usize >= bodies.len() {
                    return None;
                }
                if seen.insert(index) {
                    if seen.len() > 1024 {
                        return None;
                    }
                    pending.push(index);
                }
                Some(())
            };
            if self.visit(code, &mut target).is_none() {
                self.incomplete = true;
                break;
            }
        }
    }

    fn visit(&mut self, mut code: &[u8], target: &mut impl FnMut(u32) -> Option<()>) -> Option<()> {
        let mut depth = 1usize;
        while !code.is_empty() {
            let op = byte(&mut code)?;
            match op {
                0x00 | 0x01 | 0x0f | 0x1a | 0x1b | 0x45..=0xc4 => {}
                0x02..=0x04 => {
                    // Only empty or single-result blocks. Other block types are unsupported.
                    if !matches!(byte(&mut code)?, 0x40 | 0x7b..=0x7f | 0x70 | 0x6f) || depth >= 256
                    {
                        return None;
                    }
                    depth += 1;
                }
                0x05 if depth > 1 => {}
                0x0b => {
                    depth = depth.checked_sub(1)?;
                    if depth == 0 {
                        return code.is_empty().then_some(());
                    }
                }
                0x0c | 0x0d => {
                    branch(&mut code, depth)?;
                }
                0x0e => {
                    let count = uleb(&mut code)?;
                    if count > 4096 {
                        return None;
                    }
                    for _ in 0..=count {
                        branch(&mut code, depth)?;
                    }
                }
                0x10 | 0x12 => target(uleb(&mut code)?)?,
                0x11 | 0x13 => {
                    uleb(&mut code)?;
                    uleb(&mut code)?;
                    self.indirect = true;
                }
                0x20..=0x26 => {
                    uleb(&mut code)?;
                }
                0x28..=0x3e => memarg(&mut code)?,
                0x3f | 0x40 => memory(&mut code)?,
                0x41 => signed(&mut code, 32)?,
                0x42 => signed(&mut code, 64)?,
                0x43 => code = code.get(4..)?,
                0x44 => code = code.get(8..)?,
                0xfc => match uleb(&mut code)? {
                    0..=7 => {}
                    8 => {
                        uleb(&mut code)?;
                        memory(&mut code)?;
                        self.init += 1;
                    }
                    9 => {
                        uleb(&mut code)?;
                    }
                    10 => {
                        memory(&mut code)?;
                        memory(&mut code)?;
                    }
                    11 => {
                        memory(&mut code)?;
                        self.fill += 1;
                    }
                    _ => return None,
                },
                0xfe => {
                    match uleb(&mut code)? {
                        0..=2 | 0x10..=0x4e => memarg(&mut code)?,
                        3 if byte(&mut code)? == 0 => {}
                        _ => return None,
                    }
                    self.atomic += 1;
                }
                _ => return None,
            }
        }
        None
    }

    pub(super) fn describe(&self, s: &mut String) {
        if self.index.is_none() {
            return;
        }
        if self.incomplete {
            s.push_str(" Start function analysis incomplete.");
            return;
        }
        s.push_str(&format!(
            " Static references from start cover {} defined and {} imported functions.",
            self.defined, self.imported
        ));
        if self.indirect {
            s.push_str(" Indirect call targets unresolved.");
        }
        if self.init + self.fill + self.atomic > 0 {
            s.push_str(&format!(
                " Memory initialization instructions: {}. Memory fills: {}. Atomic operations: {}.",
                self.init, self.fill, self.atomic
            ));
        }
    }
}

fn branch(code: &mut &[u8], depth: usize) -> Option<()> {
    ((uleb(code)? as usize) < depth).then_some(())
}
fn memory(code: &mut &[u8]) -> Option<()> {
    (uleb(code)? == 0).then_some(())
}
fn memarg(code: &mut &[u8]) -> Option<()> {
    // Decline multi-memory and extended addressing modes.
    if uleb(code)? > 4 {
        return None;
    }
    uleb(code)?;
    Some(())
}
fn signed(code: &mut &[u8], bits: usize) -> Option<()> {
    for pos in (0..bits).step_by(7) {
        let b = byte(code)?;
        if b < 128 {
            let remaining = bits - pos;
            if remaining < 7 {
                let sign = 1u8 << (remaining - 1);
                if b >= sign && b < 128 - sign {
                    return None;
                }
            }
            return Some(());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inspect(index: u32, imports: u32, bodies: &[&[u8]]) -> Start {
        let mut start = Start {
            index: Some(index),
            ..Start::default()
        };
        start.analyze(imports, bodies);
        start
    }

    #[test]
    fn start_references_include_imports_and_terminate_on_cycles() {
        let result = inspect(
            1,
            1,
            &[b"\x10\x02\x10\x02\x0b", b"\x10\x01\x10\x00\x0b", b"\xff"],
        );
        assert!(!result.incomplete);
        assert_eq!((result.defined, result.imported), (2, 1));
        let imp = inspect(0, 1, &[]);
        assert_eq!((imp.defined, imp.imported), (0, 1));
        let indirect = inspect(1, 1, &[b"\x11\0\0\x0b"]);
        assert!(indirect.indirect && !indirect.incomplete);
        assert_eq!(indirect.imported, 0);
    }

    #[test]
    fn immediates_are_never_scanned_as_instructions() {
        let s = inspect(
            1,
            1,
            &[b"\x41\x10\x1a\x44\x10\0\x10\0\xfc\x08\xfe\x01\x1a\x0b"],
        );
        assert!(!s.incomplete);
        assert_eq!((s.imported, s.init, s.atomic), (0, 0, 0));
        let code = b"\xfc\x08\0\0\xfc\x0b\0\xfe\x10\x02\0\x0b";
        let s = inspect(0, 0, &[code]);
        assert_eq!((s.init, s.fill, s.atomic), (1, 1, 1));
        for n in 0..code.len() {
            assert!(inspect(0, 0, &[&code[..n]]).incomplete);
        }
    }

    #[test]
    fn unsupported_start_or_budget_exhaustion_never_yields_zero_call_claim() {
        for code in [
            b"\x10\x7f\x0b".as_slice(),
            b"\x10\xff",
            b"\x0b\x0b",
            b"\x02\x40\x0b",
            b"\x41\x80\x80\x80\x80\x08\x0b",
            b"\x0e\x81\x20\x0b",
            b"\xfd\x10\0\x0b",
        ] {
            let mut summary = String::new();
            inspect(0, 0, &[code]).describe(&mut summary);
            assert_eq!(summary, " Start function analysis incomplete.");
        }
        let mut large = vec![1; 512 * 1024];
        large.push(11);
        assert!(inspect(0, 0, &[&large]).incomplete);
        let mut many = Vec::new();
        for index in 0..1024u32 {
            many.extend([16, 128 | (index as u8 & 127), (index >> 7) as u8]);
        }
        many.push(11);
        assert!(inspect(1024, 1024, &[&many]).incomplete);
    }
}
