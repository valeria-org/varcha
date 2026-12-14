//! Independent, pinned PowerPC assembly check for scalar classic and Power10.
//! Only emits test assembly source to llc. Nothing is executed or imported.
#![cfg(all(feature = "asm", feature = "format"))]
mod support;

use std::collections::BTreeSet;
use varcha_core::{
    Error, Instruction,
    Operand::{Mem, Reg, Target},
    Profile, State,
};
use varcha_power::*;

const PROFILES: [(Profile, &str); 4] = [
    (PPC32, "powerpc"),
    (PPC32.with_options(LITTLE_ENDIAN), "powerpcle"),
    (PPC64.with_options(POWER10), "powerpc64"),
    (PPC64.with_options(POWER10 | LITTLE_ENDIAN), "powerpc64le"),
];

// llvm-mc expects numeric register indices and displacements from the CIA.
// All source IPs here are zero. Parentheses distinguish a negative first
// operand from the prediction suffix. No alias substitution in this test.
fn source(i: &Instruction<'_>) -> String {
    let mut rendered = String::new();
    format_aliases(i, false, &mut rendered).unwrap();
    let Some((name, ops)) = rendered.split_once(' ') else {
        return rendered;
    };
    let mut ops = ops.to_string();
    let signed = |t: u64| {
        if i.profile.mode == 32 {
            t as i32 as i64
        } else {
            t as i64
        }
    };
    for arg in i.operands() {
        match *arg {
            Target(t) => ops = ops.replace(&format!("0x{t:x}"), &format!("({})", signed(t))),
            Mem(m) if m.target.is_some() => {
                let t = m.target.unwrap();
                ops = ops.replace(&format!("0x{t:x}(pc)"), &format!("{}(0)", signed(t)))
            }
            _ => {}
        }
    }
    format!("{name} {}", ops.replace(['r', 'f'], ""))
}

struct Cases {
    profile: Profile,
    samples: Vec<(String, Vec<u8>)>,
    selectors: BTreeSet<u32>,
    invalid: usize,
    manual: usize,
}
impl Cases {
    fn add(&mut self, prefix: Option<u32>, word: u32, valid: bool) {
        let p = self.profile;
        let pack = |v: u32| {
            if p.options & LITTLE_ENDIAN == 0 {
                v.to_be_bytes()
            } else {
                v.to_le_bytes()
            }
        };
        let mut bytes = Vec::with_capacity(8);
        if let Some(first) = prefix {
            bytes.extend(pack(first));
        }
        bytes.extend(pack(word));
        let result = decode(p, &bytes, 0, State::default(), true);
        if !valid {
            assert_eq!(
                result,
                Err(Error::Invalid),
                "unexpected {prefix:x?}:{word:x}"
            );
            self.invalid += 1;
            return;
        }
        let i = result.unwrap().0;
        assert!(i.available);
        let op = classic::Op::of(&i).unwrap();
        self.selectors.insert(i.code);
        let j = op.assemble(p, 0, i.operands()).unwrap();
        assert_eq!(
            (i.code, i.operands, i.modifiers, i.effects, i.flow),
            (j.code, j.operands, j.modifiers, j.effects, j.flow)
        );
        let mut out = [0; 8];
        let n = encode(&j, 0, &mut out).unwrap();
        assert_eq!(bytes, &out[..n]);
        if matches!(i.mnemonic, "plq" | "pstq") {
            // LLVM 23.1.5 has neither spelling. Check the physical fields
            // against Book I pp. 63-64 including each bit of d0 and d1.
            let prefix = prefix.unwrap();
            let [Reg(rt), Mem(m)] = i.operands() else {
                panic!()
            };
            assert_eq!(*rt, u16::try_from(word >> 21 & 31).unwrap());
            assert_eq!(m.width, 128);
            let d = ((((i64::from(prefix) << 16) | i64::from(word & 65535)) << 30) >> 30) as u64;
            if prefix & (1 << 20) != 0 {
                assert_eq!((m.base, m.target), (PC, Some(d)));
            } else {
                assert_eq!(
                    (m.base, m.displacement),
                    ((word >> 16 & 31) as u16, d as i64)
                );
            }
            self.manual += 1;
        } else {
            self.samples.push((source(&i), bytes));
        }
    }
}

fn cases(p: Profile) -> Cases {
    let mut c = Cases {
        profile: p,
        samples: vec![],
        selectors: BTreeSet::new(),
        invalid: 0,
        manual: 0,
    };
    // Keep pairs first to avoid implicit assembler padding.
    if p.mode == 64 {
        for (pt, ops) in [
            (0x0400_0000u32, &[41, 56, 57, 60, 61][..]),
            (
                0x0600_0000,
                &[14, 32, 34, 36, 38, 40, 42, 44, 48, 50, 52, 54][..],
            ),
        ] {
            for &op in ops {
                for (relative, base) in [(0, 0), (0, 31), (1, 0), (1, 3)] {
                    for d in [
                        -(1i64 << 33),
                        -65537,
                        -65536,
                        -1,
                        0,
                        1,
                        65535,
                        65536,
                        (1i64 << 33) - 1,
                    ] {
                        let prefix = pt | relative << 20 | ((d >> 16) as u32 & 0x3ffff);
                        let word = op << 26 | 30 << 21 | base << 16 | d as u32 & 65535;
                        c.add(Some(prefix), word, relative == 0 || base == 0);
                    }
                }
            }
        }
        for op in [56, 60] {
            for rt in 0..32 {
                for base in 0..32 {
                    c.add(
                        Some(0x0400_0000),
                        op << 26 | rt << 21 | base << 16,
                        rt % 2 == 0 && (op == 60 || rt != base),
                    );
                }
            }
        }
    }
    for op in [10, 11] {
        for wide in 0..=u32::from(p.mode == 64) {
            for cr in 0..8 {
                for val in [0, 0x7fff, 0x8000, 0xffff] {
                    c.add(
                        None,
                        op << 26 | cr << 23 | wide << 21 | 31 << 16 | val,
                        true,
                    );
                }
            }
        }
    }
    for suffix in 0..4 {
        for d in [0, 4, 0x1ff_fffc, 0x200_0000, 0x3ff_fffc] {
            c.add(None, 18 << 26 | d | suffix, true);
        }
        for bo in 0..32 {
            for bi in 0..32 {
                c.add(
                    None,
                    16 << 26
                        | bo << 21
                        | bi << 16
                        | [0, 0x7ffc, 0xfffc, 0x8000][bi as usize % 4]
                        | suffix,
                    true,
                );
            }
        }
    }
    for word in [0x4c00_0020, 0x4c00_0420] {
        for bo in 0..32 {
            for bi in 0..32 {
                for bh in 0..4 {
                    for lk in [0, 1] {
                        c.add(
                            None,
                            word | bo << 21 | bi << 16 | bh << 11 | lk,
                            word & 0x400 == 0 || bo & 4 != 0,
                        );
                    }
                }
            }
        }
    }
    c.add(None, 0x4c00_012c, true);
    for op in [20, 21, 23] {
        for rc in [0, 1] {
            for sh in 0..32 {
                for mb in 0..32 {
                    let me = (sh + mb) & 31;
                    c.add(
                        None,
                        op << 26 | 31 << 21 | 17 << 16 | sh << 11 | mb << 6 | me << 1 | rc,
                        true,
                    );
                }
            }
        }
    }
    for op in (32..=45).chain([58, 62]) {
        if op >= 58 && p.mode != 64 {
            continue;
        }
        let low = if op == 58 {
            2
        } else if op == 62 {
            1
        } else {
            0
        };
        for ds in 0..=low {
            let update = if op >= 58 { ds == 1 } else { op & 1 != 0 };
            let load = if op >= 58 { op == 58 } else { op & 4 == 0 };
            for ra in [0, 1, 31] {
                for d in [0, 0x7fff, 0x8000, 0xffff] {
                    let bits = if op >= 58 { d & !3 | ds } else { d };
                    c.add(
                        None,
                        op << 26 | 31 << 21 | ra << 16 | bits,
                        !(update && (ra == 0 || load && ra == 31)),
                    );
                }
            }
        }
    }
    c
}

#[test]
fn profiles_and_round_trips() {
    for (p, triple) in PROFILES {
        let c = cases(p);
        eprintln!(
            "{triple}: {} selectors, {} LLVM samples, {} manual, {} invalid",
            c.selectors.len(),
            c.samples.len(),
            c.manual,
            c.invalid
        );
        assert_eq!(
            (c.selectors.len(), c.samples.len(), c.manual, c.invalid),
            if p.mode == 64 {
                (76, 23_254, 1_062, 5_345)
            } else {
                (35, 22_737, 0, 4_140)
            }
        );
    }
}

#[test]
#[ignore = "uses PowerPC-enabled llc and llvm-objcopy from LLVM_BIN"]
fn llvm_classic() {
    for (p, triple) in PROFILES {
        let c = cases(p);
        let mut input = String::from("module asm \"");
        for (s, _) in &c.samples {
            input.push_str(s);
            input.push_str("\\0A");
        }
        input.push_str("\"\n");
        let object = support::llvm(
            "llc",
            &[
                &format!("-mtriple={triple}"),
                "-mcpu=pwr10",
                "-filetype=obj",
                "-o",
                "-",
            ],
            input.into_bytes(),
        );
        let bytes = support::llvm(
            "llvm-objcopy",
            &["-O", "binary", "--only-section=.text", "-", "-"],
            object,
        );
        let mut rest = bytes.as_slice();
        for (line, reference) in c.samples {
            let (assembled, next) = rest.split_at(reference.len());
            assert_eq!(assembled, reference, "{triple}: {line}");
            rest = next;
        }
        assert!(rest.is_empty());
    }
}
