//! AARCHMRS 2026-03_rel build 751. The SXTL/UXTL children require
//! immb = 000 and a one-hot immh. LLVM MC accepts both spellings.
#![cfg(all(feature = "asm", feature = "format"))]
use varcha_arm::*;
use varcha_core::{
    Instruction,
    Operand::Imm,
    State,
    printing::{Options, Printer, Role},
};

fn print(i: &Instruction<'_>, explicit: bool) -> String {
    let mut text = String::new();
    let mut slots = Vec::new();
    let options = Options {
        no_aliases: explicit,
        ..Options::default()
    };
    render(
        i,
        &mut Printer::new(
            &mut text,
            options,
            None,
            Some(&mut |token| {
                if matches!(token.role, Role::Register | Role::Immediate) {
                    slots.push((token.role, token.operand.unwrap()))
                }
            }),
        ),
    )
    .unwrap();
    let mut expected = vec![(Role::Register, 0), (Role::Register, 1)];
    if explicit || i.operands[2] != Imm(0) {
        expected.push((Role::Immediate, 2))
    }
    assert_eq!(slots, expected);
    text
}

fn cases() -> impl Iterator<Item = u32> {
    [0x0f00_a400u32, 0x2f00_a400, 0x4f00_a400, 0x6f00_a400]
        .into_iter()
        .flat_map(|base| {
            [8, 16, 32].into_iter().flat_map(move |width| {
                // Every pair of registers at zero shift, plus every nonzero
                // shift with one pair. This includes immb == 000 at shifts
                // 8, 16 and 24, where BitCount(immh) exceeds one.
                (0..1024)
                    .map(move |regs| base | width << 16 | regs)
                    .chain((1..width).map(move |shift| base | (width + shift) << 16 | 0x41))
            })
        })
}

#[test]
fn shift_alias_guard() {
    let mut aliases = 0;
    for word in cases() {
        let bytes = word.to_le_bytes();
        let i = decode(A64, &bytes, 0, State::default(), true).unwrap().0;
        let size = word >> 16 & 127;
        let upper = word & (1 << 30) != 0;
        let unsigned = word & (1 << 29) != 0;
        let (shift, wide, low, high) = match size {
            8..=15 => (size - 8, "8h", "8b", "16b"),
            16..=31 => (size - 16, "4s", "4h", "8h"),
            32..=63 => (size - 32, "2d", "2s", "4s"),
            _ => unreachable!(),
        };
        let narrow = if upper { high } else { low };
        let regs = format!("v{}.{wide}, v{}.{narrow}", word & 31, word >> 5 & 31);
        let suffix = if upper { "2" } else { "" };
        let sign = if unsigned { "u" } else { "s" };
        let base = format!("{sign}shll{suffix}");
        assert_eq!(i.mnemonic, base);
        assert_eq!(i.operands[2], Imm(shift.into()));
        let full = format!("{base} {regs}, #{shift}");
        assert_eq!(print(&i, true), full);
        if shift == 0 {
            aliases += 1;
            assert_eq!(print(&i, false), format!("{sign}xtl{suffix} {regs}"));
        } else {
            assert_eq!(print(&i, false), full);
        }
        let op = simd::Op::of(&i).unwrap();
        let checked = simd::assemble(A64, 0, op, i.operands()).unwrap();
        assert_eq!(checked.effects, i.effects);
        let mut out = [0; 4];
        encode(&checked, 0, &mut out).unwrap();
        assert_eq!(out, bytes);
    }
    assert_eq!(aliases, 12288);
    assert_eq!(cases().count(), 12500);
}

mod sve_mc;

#[test]
#[ignore = "uses llvm-mc to verify AdvSIMD widening aliases and explicit shifts"]
fn llvm_widening() {
    let words: Vec<_> = cases().collect();
    let attr = "-mattr=+neon";
    let mut assembly = String::new();
    let mut expected = Vec::new();
    for (&word, line) in words.iter().zip(sve_mc::decode_lines(&words, attr)) {
        let bytes = word.to_le_bytes();
        let i = decode(A64, &bytes, 0, State::default(), true).unwrap().0;
        let explicit = print(&i, true);
        assert_eq!(sve_mc::compact(&line.unwrap()), sve_mc::compact(&explicit));
        for spelling in [print(&i, false), explicit] {
            assembly.push_str(&spelling);
            assembly.push('\n');
            expected.push(word);
        }
    }
    assert_eq!(sve_mc::assemble(&assembly, false, attr), expected);
    assert_eq!(expected.len(), 25000);
}
