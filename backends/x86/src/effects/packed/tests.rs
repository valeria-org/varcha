//! The packed queries must equal the expanded ones. `index_matches_kinds`
//! checks the rule index against `fast::select` and `fast::recipe` for
//! every opcode key, group, size and modifier sample. `packed_agrees`
//! packs every fast form representative and its variants and compares
//! `analyze_inst` and the usage visits with the queries on the expansion.
#![cfg_attr(not(feature = "encode"), allow(dead_code, unused_imports))]
extern crate std;
use super::*;
use crate::effects::fast::{self, Kind};
use crate::usage::{Usage, UsageSummary};
use std::vec::Vec;

#[test]
fn index_matches_kinds() {
    let mods = [
        0,
        LOCK,
        ADDR_OVERRIDE,
        HINT_F3 | 0x6400,
        NDD,
        EVEX,
        MODIFIERS,
    ];
    let mut fast_forms = 0;
    for op in 0..0x300u16 {
        for g in 0..16u8 {
            for tag in 0..16u8 {
                for &m in &mods {
                    let mut i = Instruction::new(DEFAULT, 0, &[], 0, "x");
                    i.code = forms::form_key(op, g) | u32::from(tag) << 14;
                    i.modifiers = m;
                    let e = select(i.code, m);
                    let k = fast::select(&i);
                    assert_eq!(e != 0, k != Kind::None, "{op:#x}/{g} tag {tag} {m:#x}");
                    let usage = k != Kind::None
                        && fast::recipe(&i) != Kind::None
                        && !(op == 0xff && matches!(g, 3 | 5));
                    assert_eq!(e & USAGE != 0, usage, "{op:#x}/{g} tag {tag} {m:#x}");
                    fast_forms += usize::from(e != 0);
                }
            }
        }
    }
    assert!(fast_forms > 10_000, "{fast_forms}");
}

fn visit(
    f: impl FnOnce(&mut dyn FnMut(Usage)) -> Result<UsageSummary>,
) -> (Result<UsageSummary>, Vec<Usage>) {
    let mut v = Vec::new();
    let r = f(&mut |u| v.push(u));
    (r, v)
}

/// Compare the packed queries with the expanded ones on one record.
fn compare(i: &Instruction<'_>) -> bool {
    let Ok(p) = Inst::from_instruction(i) else {
        return false;
    };
    let x = p.to_instruction(i.profile, &[]);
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
        assert_eq!(
            analyze_inst(&p, i.profile, cl),
            analyze(&x, cl),
            "{i:?} cl {cl:?}"
        );
    }
    let mode = i.profile.mode;
    let stacks: &[u32] = if mode == 64 { &[64, 32] } else { &[16, 32, 64] };
    assert_eq!(
        visit(|v| crate::usage_inst(&p, i.profile, v)),
        visit(|v| crate::usage(&x, v)),
        "{i:?}"
    );
    for &stack in stacks {
        assert_eq!(
            visit(|v| crate::usage_inst_with_stack(&p, i.profile, stack, v)),
            visit(|v| crate::usage_with_stack(&x, stack, v)),
            "{i:?} stack {stack}"
        );
    }
    true
}

#[cfg(feature = "encode")]
#[test]
fn packed_agrees() {
    use crate::{OperandShape, forms as all_forms, representative};
    let mut packed = 0;
    let mut fast_records = 0;
    for mode in [16, 32, 64] {
        for p in fast::tests::dialects(mode) {
            for code in all_forms(p) {
                let key = forms::key(code);
                let candidate = key < 0x300 && select(code, 0) != 0;
                for shape in [OperandShape::Register, OperandShape::Memory] {
                    let Ok(r) = representative(p, code, shape) else {
                        continue;
                    };
                    if !candidate {
                        // The general path: one comparison per form.
                        packed += usize::from(compare(&r));
                        continue;
                    }
                    for v in fast::tests::variants(r) {
                        if compare(&v) {
                            packed += 1;
                            fast_records += usize::from(select(v.code, v.modifiers) != 0);
                        }
                    }
                }
            }
        }
    }
    std::eprintln!("{packed} packed records, {fast_records} on the fast rules");
    assert!(fast_records > 50_000, "{fast_records}");
}
