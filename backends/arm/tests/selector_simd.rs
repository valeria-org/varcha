//! LLVM MC examples and a separate AARCHMRS reconstruction gate.
#![cfg(feature = "asm")]
use std::{collections::BTreeSet, process::Command};
use varcha_arm::{
    A64, FP16, FPRCVT, FpView, FpView::*, NO_ASIMD, NO_FP, PMULL, crypto, decode, encode, select,
    simd,
};
use varcha_core::{
    Error, Memory, Operand,
    Operand::{Imm, Mem, Reg},
    State,
};

fn r(view: FpView, index: u8) -> Operand<'static> {
    simd::reg(view, index).unwrap()
}

// LLVM MC 21.1.0, -triple=aarch64 -mattr=+all -show-encoding.
fn word(name: &str, args: &[Operand<'_>], expected: u32) {
    let p = A64.with_options(FP16 | PMULL);
    let made =
        select(p, 0x1000, name, args, None).unwrap_or_else(|e| panic!("{name} {args:?} {e:?}"));
    let mut raw = [0; 4];
    assert!(made.bytes.is_empty());
    assert_eq!(encode(&made, made.ip, &mut raw), Ok(4));
    assert_eq!(raw, expected.to_le_bytes(), "{name} {args:?}");
    let (mut original, _) = decode(p, &raw, 0x1000, State::default(), true).unwrap();
    original.bytes = &[];
    assert_eq!(made, original);
}

#[test]
fn copies_and_modified_immediates() {
    for (name, args, expected) in [
        ("mov", &[r(H, 1), r(V8H, 2), Imm(3)][..], 0x5e0e_0441),
        ("mov", &[Reg(1), r(V4S, 2), Imm(3)], 0x0e1c_3c41),
        ("mov", &[r(V4S, 1), Reg(2), Imm(2)], 0x4e14_1c41),
        ("mov", &[Reg(33), r(V2D, 2), Imm(1)], 0x4e18_3c41),
        ("mov", &[r(V8H, 1), r(V8H, 2), Imm(2), Imm(3)], 0x6e0a_3441),
        ("mov", &[r(V16B, 1), r(V16B, 2)], 0x4ea2_1c41),
        ("mvn", &[r(V16B, 1), r(V16B, 2)], 0x6e20_5841),
        ("dup", &[r(V4S, 1), r(V4S, 2), Imm(3)], 0x4e1c_0441),
        ("dup", &[r(V8B, 1), Reg(2)], 0x0e01_0c41),
        ("smov", &[Reg(33), r(V8H, 2), Imm(7)], 0x4e1e_2c41),
        ("umov", &[Reg(1), r(V16B, 2), Imm(15)], 0x0e1f_3c41),
        (
            "movi",
            &[r(V2D, 1), Imm(0xff00_00ff_0000_ffff)],
            0x6f04_e661,
        ),
        ("movi", &[r(D, 2), Imm(0xff00_00ff_0000_ffff)], 0x2f04_e662),
        ("movi", &[r(V16B, 1), Imm(0xab)], 0x4f05_e561),
        ("movi", &[r(V2S, 1), Imm(0x12)], 0x0f00_0641),
        ("movi", &[r(V4S, 1), Imm(0x12), Imm(24)], 0x4f00_6641),
        ("mvni", &[r(V8H, 1), Imm(0x2a), Imm(8)], 0x6f01_a541),
        ("orr", &[r(V4S, 1), Imm(1), Imm(8)], 0x4f00_3421),
        ("bic", &[r(V2S, 1), Imm(239)], 0x2f07_15e1),
        ("fmov", &[r(V2D, 1), Imm(1f64.to_bits())], 0x6f03_f601),
        ("fmov", &[r(V2D, 1), Reg(34), Imm(1)], 0x9eaf_0041),
    ] {
        word(name, args, expected)
    }
    let args = [r(V2S, 1), Imm(0x12), Imm(8)];
    assert_eq!(select(A64, 0, "movi", &args, None), Err(Error::Context));
    // One immediate above 255 is the shifted value. MSL shifts in ones.
    for (name, args, expected) in [
        ("movi", &[r(V2S, 1), Imm(0x1200)][..], 0x0f00_2641u32),
        ("movi", &[r(V2S, 1), Imm(0x12ff)], 0x0f00_c641),
        ("movi", &[r(V4S, 1), Imm(0x12_ffff)], 0x4f00_d641),
        ("mvni", &[r(V4S, 1), Imm(0x1200_0000)], 0x6f00_6641),
        ("mvni", &[r(V2S, 1), Imm(0x12ff)], 0x2f00_c641),
        ("movi", &[r(V8H, 1), Imm(0x1200)], 0x4f00_a641),
        ("orr", &[r(V4S, 1), Imm(0x1_0000)], 0x4f00_5421),
    ] {
        word(name, args, expected)
    }
    for (name, args) in [
        ("movi", &[r(V2S, 1), Imm(0x1201)][..]),
        ("movi", &[r(V8H, 1), Imm(0x12ff)]),
        ("orr", &[r(V4S, 1), Imm(0x1ff)]),
    ] {
        assert_eq!(
            select(A64, 0, name, args, None),
            Err(Error::Range),
            "{name}"
        );
    }
    for (code, expected) in [(0x0f00_0400, 0x0f00_2641u32), (0x0f00_c400, 0x0f00_c641)] {
        let i = simd::assemble(A64, 0, simd::Op::from_code(code), &args).unwrap();
        let mut out = [0; 4];
        assert_eq!(encode(&i, 0, &mut out), Ok(4));
        assert_eq!(out, expected.to_le_bytes());
    }
}

#[test]
fn arithmetic_and_permutations() {
    for (name, args, expected) in [
        ("add", &[Reg(1), Reg(2), Reg(3)][..], 0x0b03_0041),
        ("ADD", &[r(V16B, 1), r(V16B, 2), r(V16B, 3)], 0x4e23_8441),
        ("add", &[r(D, 1), r(D, 2), r(D, 3)], 0x5ee3_8441),
        ("fadd", &[r(S, 1), r(S, 2), r(S, 3)], 0x1e23_2841),
        ("fadd", &[r(V4S, 1), r(V4S, 2), r(V4S, 3)], 0x4e23_d441),
        ("FAdd", &[r(V8H, 1), r(V8H, 2), r(V8H, 3)], 0x4e43_1441),
        ("fmla", &[r(S, 1), r(S, 2), r(V4S, 3), Imm(3)], 0x5fa3_1841),
        ("fmul", &[r(D, 1), r(D, 2), r(V2D, 3), Imm(1)], 0x5fc3_9841),
        ("fcvtns", &[r(S, 1), r(S, 2)], 0x5e21_a841),
        ("shl", &[r(D, 1), r(D, 2), Imm(63)], 0x5f7f_5441),
        ("shl", &[r(V2D, 1), r(V2D, 2), Imm(63)], 0x4f7f_5441),
        ("shl", &[r(V16B, 1), r(V16B, 2), Imm(7)], 0x4f0f_5441),
        ("sxtl", &[r(V8H, 1), r(V8B, 2)], 0x0f08_a441),
        ("uxtl2", &[r(V2D, 1), r(V4S, 2)], 0x6f20_a441),
        ("uzp1", &[r(V4S, 1), r(V4S, 2), r(V4S, 3)], 0x4e83_1841),
        ("zip2", &[r(V2D, 1), r(V2D, 2), r(V2D, 3)], 0x4ec3_7841),
        ("trn1", &[r(V8B, 1), r(V8B, 2), r(V8B, 3)], 0x0e03_2841),
        (
            "ext",
            &[r(V16B, 1), r(V16B, 2), r(V16B, 3), Imm(15)],
            0x6e03_7841,
        ),
        (
            "tbl",
            &[r(V16B, 1), r(V16B, 30), Imm(3), r(V16B, 3)],
            0x4e03_43c1,
        ),
        ("cmhi", &[r(V16B, 1), r(V16B, 2), r(V16B, 3)], 0x6e23_3441),
        ("cmeq", &[r(V2S, 1), r(V2S, 2), Imm(0)], 0x0ea0_9841),
        ("cmlt", &[r(V2D, 1), r(V2D, 2), Imm(0)], 0x4ee0_a841),
        ("clz", &[r(V4S, 1), r(V4S, 2)], 0x6ea0_4841),
        ("addv", &[r(B, 1), r(V16B, 2)], 0x4e31_b841),
        ("addp", &[r(D, 1), r(V2D, 2)], 0x5ef1_b841),
        ("xtn", &[r(V4H, 1), r(V4S, 2)], 0x0e61_2841),
        (
            "ld1r",
            &[
                r(V4S, 1),
                Imm(1),
                Mem(Memory {
                    base: 34,
                    width: 32,
                    ..Default::default()
                }),
            ],
            0x4d40_c841,
        ),
    ] {
        word(name, args, expected)
    }
    for (name, offset, expected) in [
        ("and", 32, 0x8a03_0041),
        ("ands", 0, 0x6a03_0041),
        ("orr", 32, 0xaa03_0041),
        ("orn", 0, 0x2a23_0041),
        ("eor", 32, 0xca03_0041),
        ("eon", 0, 0x4a23_0041),
        ("bic", 32, 0x8a23_0041),
        ("bics", 0, 0x6a23_0041),
    ] {
        let [a, b, c] = [Reg(offset + 1), Reg(offset + 2), Reg(offset + 3)];
        word(name, &[a, b, c], expected);
        assert_eq!(
            select(A64, 0, name, &[a, b, c], None),
            select(A64, 0, name, &[a, b, c, Imm(0), Imm(0)], None)
        );
        assert_eq!(
            select(A64, 0, name, &[a, b, r(V8B, 3)], None),
            Err(Error::Operand)
        );
    }
}

#[test]
fn polynomial_multiply_by_width() {
    let p = A64.with_options(PMULL);
    for (name, narrow, wide, low, high) in [
        ("pmull", V8B, V1D, 0x0e23_e041, 0x0ee3_e041),
        ("pmull2", V16B, V2D, 0x4e23_e041, 0x4ee3_e041),
    ] {
        let short = [r(V8H, 1), r(narrow, 2), r(narrow, 3)];
        let long = [r(V1Q, 1), r(wide, 2), r(wide, 3)];
        word(name, &short, low);
        word(name, &long, high);
        let crypto = crypto::forms().find(|f| f.mnemonic() == name).unwrap();
        assert_eq!(
            select(p, 0, name, &long, None),
            crypto::assemble(p, 0, crypto, &long)
        );
        assert!(select(A64, 0, name, &short, None).is_ok());
        assert_eq!(select(A64, 0, name, &long, None), Err(Error::Profile));
        let other = if name == "pmull" { "pmull2" } else { "pmull" };
        assert_eq!(select(p, 0, other, &long, None), Err(Error::Operand));
        assert_eq!(select(p, 0, other, &short, None), Err(Error::Operand));
        assert_eq!(
            select(p, 0, "pmullx", &short, None),
            Err(Error::Unsupported)
        );
    }
}

#[test]
fn reject_invalid_operands_and_profiles() {
    let p = A64.with_options(NO_ASIMD);
    for (name, args) in [
        ("shl", &[Reg(0), Reg(1), Imm(1)][..]),
        ("shl", &[r(V4S, 0), Reg(1), Imm(1)]),
        ("movi", &[Reg(1), Imm(1)]),
        ("movi", &[r(V2S, 1), Reg(2)]),
        ("mov", &[r(V16B, 1), Reg(2)]),
        ("mov", &[r(V4S, 1), r(V4S, 2)]),
        ("ins", &[r(V4S, 1), r(V4S, 2), Imm(2)]),
        ("add", &[r(V4S, 1), r(V4S, 2), Reg(3)]),
        ("fadd", &[r(V4S, 1), r(V8H, 2), r(V4S, 3)]),
        (
            "ld1r",
            &[
                r(V4S, 1),
                Imm(1),
                Mem(Memory {
                    base: 34,
                    width: 32,
                    displacement: 4,
                    ..Default::default()
                }),
            ],
        ),
    ] {
        assert_eq!(
            select(A64, 0, name, args, None),
            Err(Error::Operand),
            "{name}"
        )
    }
    for (name, args) in [
        ("ins", &[r(V4S, 1), r(V4S, 2), Imm(4), Imm(0)][..]),
        ("shl", &[r(V16B, 1), r(V16B, 2), Imm(8)]),
        ("movi", &[r(V4S, 1), Imm(256), Imm(8)]),
        ("movi", &[r(V2D, 1), Imm(1)]),
        ("fmla", &[r(S, 1), r(S, 2), r(V4S, 3), Imm(4)]),
    ] {
        assert_eq!(
            select(A64, 0, name, args, None),
            Err(Error::Range),
            "{name}"
        )
    }
    let vector = [r(V4S, 1), r(V4S, 2), r(V4S, 3)];
    for disabled in [p, A64.with_options(NO_FP)] {
        assert_eq!(
            select(disabled, 0, "fadd", &vector, None),
            Err(Error::Profile)
        );
        assert_eq!(
            select(disabled, 0, "faddx", &vector, None),
            Err(Error::Unsupported)
        );
    }
    assert!(select(p, 0, "add", &[Reg(0), Reg(1), Reg(2)], None).is_ok());
    assert!(select(p, 0, "fadd", &[r(S, 1), r(S, 2), r(S, 3)], None).is_ok());
    assert_eq!(
        select(A64, 0, "fadd", &vector, Some(0)),
        Err(Error::Operand)
    );
    assert_eq!(
        select(A64, 0, "fadd", &[r(V8H, 1), r(V8H, 2), r(V8H, 3)], None),
        Err(Error::Profile)
    );
    let mixed = [r(S, 1), r(H, 2)];
    assert_eq!(select(A64, 0, "fcvtns", &mixed, None), Err(Error::Profile));
    assert!(select(A64.with_options(FPRCVT), 0, "fcvtns", &mixed, None).is_ok());
}

#[test]
#[ignore = "requires AARCHMRS, LLVM MC 21 and LLVM 23"]
fn llvm_arm23_advanced_simd_selection() {
    let data = Command::new("python")
        .args(["-I", "-B", "tests/a64_inventory/typed.py"])
        .arg(std::env::var_os("VARCHA_AARCHMRS").expect("VARCHA_AARCHMRS"))
        .arg(std::env::var_os("VARCHA_LLVM_ARM23").expect("VARCHA_LLVM_ARM23"))
        .output()
        .unwrap();
    assert!(
        data.status.success(),
        "{}",
        String::from_utf8_lossy(&data.stderr)
    );
    let p = A64
        .with_options(0xffff_1fff_fcff_ffc8)
        .with_extensions(0x7fff_c03f_ffff_ffff);
    let mut records = BTreeSet::new();
    let mut forms = BTreeSet::new();
    let mut totals = [0; 3];
    let input = String::from_utf8(data.stdout).unwrap();
    let hex = |s| u32::from_str_radix(s, 16).unwrap().to_le_bytes();
    for row in input.lines() {
        let mut fields = row.split_ascii_whitespace();
        let raw = hex(fields.next().unwrap());
        let canonical = fields.next().unwrap();
        let group = fields.next().unwrap();
        // Family membership comes only from the pinned Arm record name.
        if !group.contains("_asimd") && !group.contains("_asisd") {
            continue;
        }
        let (mut original, _) = decode(p, &raw, 0, State::default(), true).unwrap();
        assert!(original.available, "{row}");
        original.bytes = &[];
        let args = original.operands();
        let chosen = select(p, 0, original.mnemonic, args, None);
        if group.contains("_asisdlsep_") || group.contains("_asisdlsop_") {
            // Deliberately never infer post-index writeback from an address.
            assert_eq!(chosen, Err(Error::Operand), "{row}");
            let exact = simd::assemble(p, 0, simd::Op::from_code(original.code), args).unwrap();
            assert_eq!(exact, original);
            totals[2] += 1;
            continue;
        }
        let made = if chosen == Err(Error::Context) {
            assert!(matches!(original.mnemonic, "movi" | "mvni"));
            assert!(matches!(args, [_, Imm(_), Imm(8 | 16)]));
            let exact = |code| simd::assemble(p, 0, simd::Op::from_code(code), args).unwrap();
            let lsl = exact(original.code & !0xc000);
            let msl = exact(original.code | 0xc000);
            assert_ne!(lsl.code, msl.code);
            totals[1] += 1;
            if original.code == lsl.code { lsl } else { msl }
        } else {
            let i = chosen.unwrap_or_else(|e| panic!("{row} {e:?}"));
            forms.insert(i.code);
            records.insert(group);
            totals[0] += 1;
            i
        };
        let mut out = [0; 4];
        assert_eq!(made, original, "{row}");
        assert_eq!(encode(&made, 0, &mut out), Ok(4));
        assert_eq!(out, hex(canonical), "{row}");
    }
    assert_eq!(totals, [5815, 34, 1088]);
    assert_eq!((forms.len(), records.len()), (1501, 595));
}
