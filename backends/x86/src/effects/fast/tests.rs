//! The fast rules must equal the general rules. `recipes` checks that every
//! fast form has a recipe whose name the general usage rules ignore.
//! `paths_agree` compares both paths on every fast form representative of
//! the dialect profiles with operand, prefix, count and stack variants.
// The representative comparison needs `encode`.
#![cfg_attr(not(feature = "encode"), allow(dead_code, unused_imports))]
extern crate std;
use super::*;
use crate::usage::{Usage, UsageSummary, visit_uses};
use std::collections::BTreeSet;
use std::vec::Vec;

/// String literals of the usage rules that a fast form name may equal, and
/// why that is harmless.
const ALLOWED_LITERALS: [&str; 7] = [
    // narrow() requires opcode 0x8E. system() runs for 0F 00..0F 3x only.
    // explicit_delta() runs after the fast path resolves the name.
    "mov", // explicit_delta() also names these operations
    "xchg", "inc", "dec", "lea", "add", "sub",
];

/// Usage literals whose special handling is mirrored directly in `usage::fast`
/// and `usage::packed` by opcode (and that are not stack-delta names).
const HANDLED_LITERALS: [&str; 1] = ["nop"];

fn literals() -> BTreeSet<&'static str> {
    let sources = [
        include_str!("../../usage.rs"),
        include_str!("../../usage/implicit.rs"),
        include_str!("../../usage/stack.rs"),
        include_str!("../../usage/vendor.rs"),
        include_str!("../../usage/masked.rs"),
        include_str!("../../usage/address.rs"),
    ];
    let mut out = BTreeSet::new();
    for text in sources {
        let mut parts = text.split('"');
        while let (Some(_), Some(lit)) = (parts.next(), parts.next()) {
            if !lit.is_empty() && lit.bytes().all(|b| b.is_ascii_alphanumeric()) {
                out.insert(lit);
            }
        }
    }
    out
}

fn mods_samples() -> Vec<u64> {
    let bits = [
        LOCK,
        ADDR_OVERRIDE,
        REL_IP_OVERRIDE,
        HINT_F2,
        HINT_F3,
        HINT_66,
        INVALID_LOCK,
        INVALID_ENCODING,
    ];
    let mut out = std::vec![0, MODIFIERS];
    for (k, &b) in bits.iter().enumerate() {
        out.push(b);
        out.push(b | bits[(k + 3) % bits.len()] | 0x6400);
    }
    for seg in [0x26u64, 0x2e, 0x36, 0x3e, 0x64, 0x65, 0x12] {
        out.push(seg << 8);
    }
    out
}

#[test]
fn recipes() {
    let literals = literals();
    let mods = mods_samples();
    let mut checked = 0;
    for op in 0..0x300u16 {
        if kind(op) == Kind::None {
            continue;
        }
        for g in 0..16u8 {
            for size in [1u8, 2, 4, 8, 16, 32, 64] {
                let mut i = Instruction::new(DEFAULT, 0, &[], 0, "x");
                i.code = forms::form_id(op, g, size, 0, 0);
                if recipe(&i) == Kind::None {
                    continue;
                }
                for addr in [16u8, 32, 64] {
                    for subop in 0..8u8 {
                        i.code = forms::form_id(op, g, size, subop, 0);
                        if recipe(&i) == Kind::None {
                            continue;
                        }
                        for &m in &mods {
                            let f = forms::form(op, g, size, addr, m, subop).unwrap_or_else(|e| {
                                panic!("{op:#x}/{g} size {size} addr {addr} {m:#x}: {e:?}")
                            });
                            assert!(
                                !literals.contains(f.name)
                                    || ALLOWED_LITERALS.contains(&f.name)
                                    || HANDLED_LITERALS.contains(&f.name),
                                "{op:#x}/{g}: {} is a usage literal",
                                f.name
                            );
                            let named = ALLOWED_LITERALS.contains(&f.name);
                            assert_eq!(
                                delta_name(op, g),
                                if named { f.name } else { "" },
                                "{op:#x}/{g}"
                            );
                            checked += 1;
                        }
                    }
                }
            }
        }
    }
    assert!(checked > 50_000, "{checked}");
}

fn general_usage(
    i: &Instruction<'_>,
    stack: u32,
    repeat: Option<u64>,
) -> (Result<UsageSummary>, Vec<Usage>) {
    let mut v = Vec::new();
    let r = visit_uses(i, stack, repeat, false, &mut |u| v.push(u));
    (r, v)
}

fn fast_usage(
    i: &Instruction<'_>,
    stack: u32,
    repeat: Option<u64>,
) -> (Result<UsageSummary>, Vec<Usage>) {
    let mut v = Vec::new();
    let r = match repeat {
        None => crate::usage_with_stack(i, stack, |u| v.push(u)),
        Some(n) => crate::usage_with_repeat(i, stack, n, |u| v.push(u)),
    };
    (r, v)
}

/// Compare every query of both paths on one instruction.
fn compare(i: &Instruction<'_>) -> usize {
    for cl in [
        None,
        Some(0),
        Some(1),
        Some(7),
        Some(8),
        Some(9),
        Some(17),
        Some(33),
    ] {
        assert_eq!(crate::analyze(i, cl), general(i, cl), "{i:?} cl {cl:?}");
    }
    let mode = i.profile.mode;
    let stacks: &[u32] = if mode == 64 { &[64] } else { &[16, 32] };
    let mut n = 0;
    for &stack in stacks {
        for repeat in [None, Some(0), Some(3)] {
            let fast = fast_usage(i, stack, repeat);
            let general = general_usage(i, stack, repeat);
            assert_eq!(fast, general, "{i:?} stack {stack} repeat {repeat:?}");
            n += 1;
        }
    }
    n
}

fn registers(bits: u16) -> Vec<u16> {
    if bits == 128 {
        return (0..16)
            .filter_map(|n| Register::xmm(n).ok().map(Register::id))
            .collect();
    }
    let mut out: Vec<u16> = (0..16)
        .filter_map(|n| Register::gpr(n, bits).ok().map(Register::id))
        .collect();
    if bits == 8 {
        out.extend((0..4).filter_map(|n| Register::high8(n).ok().map(Register::id)));
    }
    out
}

fn memories(m: Memory, mode: u32) -> Vec<Memory> {
    let mut out = std::vec![m];
    let bits = if mode == 16 { 16 } else { mode as u16 };
    for base in [0u8, 0, 3, 4, 5, 13] {
        for index in [0u8, 6, 1] {
            let Ok(b) = Register::gpr(base, bits) else {
                continue;
            };
            let mut x = m;
            x.base = if base == 0 && index == 1 { 0 } else { b.id() };
            x.index = if index == 0 {
                0
            } else {
                Register::gpr(index, bits).map_or(0, Register::id)
            };
            x.scale = if index == 0 { 1 } else { 4 };
            x.displacement = -8;
            out.push(x);
        }
    }
    let mut rip = m;
    rip.base = 0;
    rip.index = 0;
    rip.target = Some(0x1234);
    out.push(rip);
    // Word addressing pairs, given in both orders, and scale zero.
    for (b, x) in [(Register::BX, Register::SI), (Register::DI, Register::BP)] {
        let mut p = m;
        p.base = b.id();
        p.index = x.id();
        p.scale = 0;
        out.push(p);
    }
    let mut vsib = m;
    vsib.index = Register::xmm(3).unwrap().id();
    out.push(vsib);
    let mut far = m;
    far.target = Some(0x10_0000);
    far.base = Register::gpr(0, bits).map_or(0, Register::id);
    out.push(far);
    let mut tile = m;
    tile.base = Register::tmm(1).unwrap().id();
    out.push(tile);
    out
}

/// Variants of one representative: registers, memory, immediates, the
/// destination equal to the source, prefixes and availability.
pub(crate) fn variants(base: Instruction<'static>) -> Vec<Instruction<'static>> {
    let mut out = std::vec![base];
    let n = base.operands().len();
    for slot in 0..n {
        let current = out.clone();
        for i in current.iter().take(4) {
            match i.operands[slot] {
                Operand::Reg(id) => {
                    let bits = Register::from_id(id).map_or(64, Register::bits);
                    for r in registers(bits) {
                        let mut v = *i;
                        v.operands[slot] = Operand::Reg(r);
                        out.push(v);
                    }
                    let mut tmm = *i;
                    tmm.operands[slot] = Operand::Reg(Register::tmm(2).unwrap().id());
                    out.push(tmm);
                }
                Operand::Mem(m) => {
                    for x in memories(m, i.profile.mode) {
                        let mut v = *i;
                        v.operands[slot] = Operand::Mem(x);
                        out.push(v);
                    }
                    let mut w = *i;
                    if let Operand::Mem(m) = &mut w.operands[slot] {
                        m.width = 0;
                    }
                    out.push(w);
                }
                Operand::Imm(_) => {
                    for c in [0u64, 1, 7, 8, 9, 16, 17, 31, 32, 33, 63, 0x1_0000] {
                        let mut v = *i;
                        v.operands[slot] = Operand::Imm(c);
                        out.push(v);
                    }
                }
                _ => {}
            }
        }
    }
    if n < 5 {
        // A memory operand appended to any form, as an edit could leave.
        let mut extra = base;
        extra.operands[n] = Operand::Mem(Register::gpr(3, 32).unwrap().memory(4, 32));
        out.push(extra);
    }
    if n >= 2 {
        let mut same = base;
        same.operands[1] = same.operands[0];
        out.push(same);
    }
    let extra = [
        LOCK,
        ADDR_OVERRIDE,
        REL_IP_OVERRIDE,
        HINT_F2,
        HINT_F3,
        HINT_66,
        INVALID_LOCK,
        INVALID_ENCODING,
        0x2600,
        0x2e00,
        0x3600,
        0x3e00,
        0x6400,
        0x6500,
        0x1200,
        NDD,
    ];
    let current = out.clone();
    for i in current.iter().take(8) {
        for m in extra {
            let mut v = *i;
            v.modifiers |= m;
            out.push(v);
        }
        let mut gone = *i;
        gone.available = false;
        out.push(gone);
        let mut empty = *i;
        empty.mnemonic = "";
        out.push(empty);
        let mut flow = *i;
        flow.flow = if flow.flow == Flow::Conditional {
            Flow::Next
        } else {
            Flow::Conditional
        };
        out.push(flow);
    }
    out
}

#[cfg(feature = "encode")]
pub(crate) fn dialects(mode: u32) -> Vec<Profile> {
    let mut base = DEFAULT;
    base.mode = mode;
    let hi = |p: Profile, bits| p.with_extensions_1(p.extensions_1 | bits);
    let mut out = std::vec![
        base,
        hi(base, MPX),
        hi(base, HISTORICAL | OLD_FPU | MOV_TR),
        hi(
            base.with_options(base.options | AMD_BRANCHES | AMD_PREFETCH)
                .with_extensions(base.extensions | ALT_MOV_CR8 | SHORT_UD0),
            AMD_SEGMENT_LOAD,
        ),
    ];
    if mode == 16 {
        out.push(base.with_extensions_2(base.extensions_2 | EARLY_16));
    }
    if mode != 64 {
        out.push(hi(base, P5_REP));
    }
    out
}

#[cfg(feature = "encode")]
#[test]
fn paths_agree() {
    use crate::{OperandShape, forms as all_forms, representative};
    let mut compared = 0;
    let mut fast = 0;
    for mode in [16, 32, 64] {
        for p in dialects(mode) {
            for code in all_forms(p) {
                if forms::key(code) >= 0x300 || KINDS[forms::key(code) as usize] == Kind::None {
                    continue;
                }
                for shape in [OperandShape::Register, OperandShape::Memory] {
                    let Ok(r) = representative(p, code, shape) else {
                        continue;
                    };
                    fast += usize::from(recipe(&r) != Kind::None);
                    for v in variants(r) {
                        compared += compare(&v);
                    }
                }
            }
        }
    }
    std::eprintln!("{fast} fast representatives, {compared} usage comparisons");
    assert!(fast > 1500, "{fast}");
}
