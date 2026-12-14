//! A64 literal loads bound to labels through the typed block assembler:
//! LDR to W, X, S, D and Q, LDRSW and PRFM. The literal field is a signed
//! 19-bit word offset, so a datum must be word aligned within 1 MiB. Layout
//! binds the label and reports out-of-range or unaligned data. It never
//! expands a literal load. The ignored test compares the bytes with LLVM MC
//! 21.1.0 objects extracted by llvm-objcopy.
#![cfg(all(feature = "arm", feature = "asm", feature = "alloc"))]
use varcha::arm::{A64, Assembler, FpView, simd::reg};
use varcha::{
    BranchPolicy, Error, Label, Operand,
    Operand::{Imm, Reg},
    Options, Record, Symbol,
};

/// Name, destination, LLVM spelling of the destination.
fn forms() -> Vec<(&'static str, Operand<'static>, &'static str)> {
    let fp = |view, n| reg(view, n).unwrap();
    vec![
        ("ldr", Reg(1), "w1"),
        ("ldr", Reg(32 + 2), "x2"),
        ("ldrsw", Reg(32 + 3), "x3"),
        ("ldr", fp(FpView::S, 4), "s4"),
        ("ldr", fp(FpView::D, 5), "d5"),
        ("ldr", fp(FpView::Q, 6), "q6"),
        ("prfm", Imm(0), "pldl1keep"),
        ("prfm", Imm(16), "pstl1keep"),
    ]
}

const BASE: u64 = 0x40_0000;

/// One load, `gap` bytes of padding, then the datum label.
fn layout(
    name: &str,
    rt: Operand<'_>,
    gap: usize,
    backward: bool,
    symbol: Option<u64>,
) -> Result<varcha::arm::Assembled, Error> {
    let padding = vec![0u8; gap];
    let mut asm = Assembler::new(A64).unwrap();
    let l = asm.label().unwrap();
    if backward {
        asm.bind(l).unwrap();
        asm.data(&padding).unwrap();
    }
    asm.literal(name, rt, l).map_err(|f| f.reason)?;
    if !backward {
        asm.data(&padding).unwrap();
        if symbol.is_none() {
            asm.bind(l).unwrap();
        }
    }
    let symbols = symbol.map(|address| [Symbol { label: l, address }]);
    let options = Options {
        branches: BranchPolicy::A64VeneerIp0,
        symbols: symbols.as_ref().map_or(&[], |s| &s[..]),
    };
    asm.assemble_with(BASE, options).map_err(|f| f.reason)
}

fn load_word(out: &varcha::arm::Assembled, backward: bool, gap: usize) -> u32 {
    let at = if backward { gap } else { 0 };
    u32::from_le_bytes(out.bytes[at..at + 4].try_into().unwrap())
}

#[test]
fn literal_loads_bind_labels_at_both_range_limits() {
    for (name, rt, text) in forms() {
        // Forward by 1 MiB - 4 and backward by 1 MiB reach the limits.
        for (gap, backward) in [(0, false), ((1 << 20) - 8, false), (1 << 20, true)] {
            let out =
                layout(name, rt, gap, backward, None).unwrap_or_else(|e| panic!("{text} {e:?}"));
            let w = load_word(&out, backward, gap);
            let delta = if backward {
                -(1i64 << 20)
            } else {
                gap as i64 + 4
            };
            assert_eq!(
                i64::from(((w as i32) << 8) >> 13) * 4,
                delta,
                "{text} {w:08x}"
            );
            let fixups: Vec<_> = out
                .records
                .iter()
                .filter_map(|r| match r {
                    Record::Fixup(f) => Some(*f),
                    _ => None,
                })
                .collect();
            assert_eq!(fixups.len(), 1, "{text}");
            assert_eq!(
                fixups[0].target,
                (BASE as i64 + if backward { 0 } else { delta }) as u64
            );
            assert!(fixups[0].label.is_some());
        }
        // One word further in either direction is out of range, and no
        // policy, including a veneer policy, expands a literal load.
        assert_eq!(
            layout(name, rt, (1 << 20) - 4, false, None).unwrap_err(),
            Error::Range,
            "{text}"
        );
        assert_eq!(
            layout(name, rt, (1 << 20) + 4, true, None).unwrap_err(),
            Error::Range,
            "{text}"
        );
        // A misaligned external datum is refused.
        assert_eq!(
            layout(name, rt, 0, false, Some(BASE + 6)).unwrap_err(),
            Error::Alignment,
            "{text}"
        );
        let far = layout(name, rt, 0, false, Some(BASE + 0x1234)).unwrap();
        assert_eq!(
            load_word(&far, false, 0) >> 5 & 0x7ffff,
            0x1234 / 4,
            "{text}"
        );
    }
}

#[test]
fn literal_requires_a_literal_form() {
    let mut asm = Assembler::new(A64).unwrap();
    let l = asm.label().unwrap();
    // STR and the unscaled loads have no PC-relative form.
    assert!(asm.literal("str", Reg(32), l).is_err());
    assert!(asm.literal("ldur", Reg(32), l).is_err());
    assert!(asm.literal("ldrsw", Reg(1), l).is_err());
    assert!(asm.is_empty());
    let _ = Label(0);
}

#[test]
#[ignore = "requires llvm-mc and llvm-objcopy 21.1.0"]
fn llvm_literal_loads() {
    use std::process::Command;
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("a64_literals");
    std::fs::create_dir_all(&dir).unwrap();
    for (name, rt, text) in forms() {
        for (gap, backward) in [
            (0usize, false),
            (4096, false),
            ((1 << 20) - 8, false),
            (1 << 20, true),
            (12, true),
        ] {
            let load = format!("{name} {text}, 1f");
            let source = if backward {
                format!("1:\n.space {gap}\n{}\n", load.replace("1f", "1b"))
            } else {
                format!("{load}\n.space {gap}\n1:\n")
            };
            let s = dir.join("t.s");
            let o = dir.join("t.o");
            let b = dir.join("t.bin");
            std::fs::write(&s, source).unwrap();
            let mc = Command::new("llvm-mc")
                .args(["-triple=aarch64", "-filetype=obj", "-o"])
                .arg(&o)
                .arg(&s)
                .status()
                .unwrap();
            assert!(mc.success(), "{load}");
            let copy = Command::new("llvm-objcopy")
                .args(["-O", "binary", "--only-section=.text"])
                .arg(&o)
                .arg(&b)
                .status()
                .unwrap();
            assert!(copy.success());
            let bytes = std::fs::read(&b).unwrap();
            let at = if backward { gap } else { 0 };
            let expected = u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
            let out = layout(name, rt, gap, backward, None).unwrap();
            assert_eq!(load_word(&out, backward, gap), expected, "{load} gap {gap}");
        }
    }
}
