//! Predicated integer arithmetic. See SVE-PREDICATED.md for the source checks.
#![cfg(feature = "asm")]
use std::{collections::BTreeSet, process::Command};
use varcha_arm::{
    A64, CPA, SME, SME2, SVE, SVE2, decode, encode, ext,
    sve::{
        self, Policy, p,
        predicated::{
            self, Arithmetic,
            Shape::{self, *},
        },
        z,
    },
};
use varcha_core::{
    Error,
    Operand::{Imm, Signed},
    Profile, State,
};

const FULL: Profile = A64.with_options(SVE2 | CPA).with_extensions(ext::SVE2P3);

#[test]
fn discovery_and_profiles() {
    let mut ids = BTreeSet::new();
    let mut counts = [0; 5];
    for f in predicated::forms() {
        let code = f.code();
        assert!(ids.insert(code), "{code:08x}");
        let name = f.mnemonic().to_ascii_uppercase();
        assert_eq!(
            Arithmetic::select(&name, f.element_bits(), f.shape()),
            Some(f)
        );
        assert_eq!(Arithmetic::from_code(code), Some(f));
        assert_eq!(Arithmetic::from_code(code | 1), None);
        let i = f.example().unwrap();
        assert_eq!(Arithmetic::of(&i), Some(f));
        assert_eq!(i.mnemonic, f.mnemonic());
        assert_eq!(i.code, f.op().code());
        assert!(i.available);
        assert_eq!(f.assemble(i.profile, 0, i.operands()), Ok(i));
        assert_eq!(f.assemble(A64, 0, i.operands()), Err(Error::Profile));
        let raw = code.to_le_bytes();
        let (inactive, _) = decode(A64, &raw, 0, State::default(), true).unwrap();
        assert!(!inactive.available);
        assert_eq!(Arithmetic::of(&inactive), Some(f));
        counts[f.shape() as usize] += 1;
    }
    assert_eq!(counts, [242, 9, 36, 16, 6]);
    assert_eq!(ids.len(), 309);
}

#[test]
fn ties_and_shift_ranges() {
    for f in predicated::forms() {
        let i = f.example().unwrap();
        let mut args = [z(1).unwrap(), p(7).unwrap(), z(1).unwrap(), i.operands()[3]];
        if f.shape() == Immediate {
            let width = u64::from(f.element_bits());
            let left = matches!(f.mnemonic(), "lsl" | "sqshl" | "uqshl" | "sqshlu");
            for n in 0..=width + 1 {
                args[3] = Imm(n);
                let result = f.assemble(FULL, 0, &args);
                let valid = if left {
                    n < width
                } else {
                    (1..=width).contains(&n)
                };
                if valid {
                    assert_eq!(result.unwrap().operands(), &args);
                } else {
                    assert_eq!(result, Err(Error::Range), "{f:?} {n}");
                }
            }
            args[3] = Signed(1);
            assert_eq!(f.assemble(FULL, 0, &args), Err(Error::Operand));
        }
        args[3] = if f.shape() == Immediate {
            z(2).unwrap()
        } else {
            Imm(1)
        };
        assert_eq!(f.assemble(FULL, 0, &args), Err(Error::Operand));
        args[3] = i.operands()[3];
        args[2] = z(3).unwrap();
        let result = f.assemble(FULL, 0, &args);
        if f.tied() {
            assert_eq!(result, Err(Error::Operand));
            args[2] = args[0];
        } else {
            assert!(result.is_ok());
        }
        args[1] = p(15).unwrap();
        assert_eq!(
            f.assemble(FULL, 0, &args).is_ok(),
            f.policy() == Policy::Select
        );
    }
    for (name, width, shape) in [
        ("lsl", 64, Wide),
        ("add", 32, Immediate),
        ("sub", 128, Tied),
        ("sdiv", 16, Tied),
        ("mul", 32, Multiply),
        ("mla", 8, Tied),
        ("histcnt", 8, Independent),
        ("fadd", 32, Tied),
        ("splice", 8, Tied),
    ] {
        assert_eq!(Arithmetic::select(name, width, shape), None);
    }
    assert_eq!(Arithmetic::from_code(0x052c_8000), None);
}

#[test]
fn feature_alternatives() {
    for (name, bits, shape, ok, disabled) in [
        ("add", 8, Tied, A64.with_options(SME), A64),
        (
            "addp",
            8,
            Tied,
            A64.with_options(SME),
            A64.with_options(SVE),
        ),
        ("histcnt", 64, Independent, FULL, A64.with_options(SME2)),
        (
            "addpt",
            64,
            Tied,
            A64.with_options(SVE | CPA),
            A64.with_options(SVE2),
        ),
        (
            "subp",
            16,
            Tied,
            A64.with_options(SME2).with_extensions(ext::SME2P3),
            A64.with_options(SVE2).with_extensions(ext::SVE2P2),
        ),
    ] {
        let f = Arithmetic::select(name, bits, shape).unwrap();
        let i = f.example().unwrap();
        assert!(f.assemble(ok, 0, i.operands()).is_ok(), "{f:?}");
        assert_eq!(f.assemble(disabled, 0, i.operands()), Err(Error::Profile));
    }
}

// LLVM MC 21.1.0, -triple=aarch64 -mattr=+all -show-encoding.
// The pinned AARCHMRS probe words only exercise S and D shift immediates.
// This covers all 18 remaining IDs with Z1, P2/M, Z1 and a B or H shift.
fn small_immediates() -> BTreeSet<u32> {
    let mut ids = BTreeSet::new();
    for (name, b, h, left) in [
        ("asr", 0x0400_8901u32, 0x0400_8a01u32, false),
        ("asrd", 0x0404_8901, 0x0404_8a01, false),
        ("lsr", 0x0401_8901, 0x0401_8a01, false),
        ("lsl", 0x0403_89e1, 0x0403_8be1, true),
        ("sqshl", 0x0406_89e1, 0x0406_8be1, true),
        ("uqshl", 0x0407_89e1, 0x0407_8be1, true),
        ("sqshlu", 0x040f_89e1, 0x040f_8be1, true),
        ("srshr", 0x040c_8901, 0x040c_8a01, false),
        ("urshr", 0x040d_8901, 0x040d_8a01, false),
    ] {
        for (width, word) in [(8, b), (16, h)] {
            let f = Arithmetic::select(name, width, Immediate).unwrap();
            let amount = u64::from(width) - u64::from(left);
            let d = z(1).unwrap();
            let i = f
                .assemble(FULL, 0, &[d, p(2).unwrap(), d, Imm(amount)])
                .unwrap();
            let mut out = [0; 4];
            assert_eq!(encode(&i, 0, &mut out), Ok(4));
            assert_eq!(out, word.to_le_bytes());
            assert!(ids.insert(i.code));
        }
    }
    ids
}

#[test]
fn llvm_examples() {
    assert_eq!(small_immediates().len(), 18);
    // Operand order distinguishes MLA/MLS from MAD/MSB. Equal register
    // IDs can be entirely different forms for a narrow or D shift vector.
    for (name, width, shape, pg, expected) in [
        ("asr", 16, Tied, 2, 0x0450_8861u32),
        ("asr", 16, Wide, 2, 0x0458_8861),
        ("mla", 32, Multiply, 2, 0x0484_4861),
        ("mad", 32, Multiply, 2, 0x0483_c881),
        ("msb", 64, Multiply, 2, 0x04c3_e881),
        ("mls", 64, Multiply, 2, 0x04c4_6861),
        ("sel", 8, Independent, 14, 0x0524_f861),
        ("histcnt", 32, Independent, 2, 0x45a4_c861),
        ("clasta", 8, Tied, 2, 0x0528_8861),
        ("clastb", 64, Tied, 2, 0x05e9_8861),
        ("sub", 8, Tied, 2, 0x0401_0861),
        ("addp", 16, Tied, 2, 0x4451_a861),
    ] {
        let f = Arithmetic::select(name, width, shape).unwrap();
        let (n, m) = if matches!(shape, Tied | Wide) {
            (1, 3)
        } else {
            (3, 4)
        };
        let args = [z(1).unwrap(), p(pg).unwrap(), z(n).unwrap(), z(m).unwrap()];
        let i = f.assemble(FULL, 0, &args).unwrap();
        let mut out = [0; 4];
        assert_eq!(encode(&i, 0, &mut out), Ok(4));
        assert_eq!(out, expected.to_le_bytes());
    }
}

// AARCHMRS 2026-03 build 751. The Arm record suffix identifies the
// operand class. FP and BF16 forms use the separate sve::fp catalog.
fn record_shape(record: &str) -> Option<(&str, Shape)> {
    let (name, suffix) = record.split_once("_z_p_")?;
    if name.starts_with('f') || name.starts_with("bf") {
        return None;
    }
    let shape = match suffix {
        "zz_" if matches!(name, "histcnt" | "sel") => Independent,
        "zz_" => Tied,
        "zi_" => Immediate,
        "zw_" => Wide,
        "zzz_" => Multiply,
        _ => return None,
    };
    Some((name, shape))
}

fn check_record(name: &str, shape: Shape, word: u32) -> u32 {
    // Derive expected operands from the external word before decoding.
    let d = word as u8 & 31;
    let pg = (word >> 10) as u8 & if name == "sel" { 15 } else { 7 };
    let low = (word >> 5) as u8 & 31;
    let high = (word >> 16) as u8 & 31;
    let tied = matches!(shape, Tied | Wide | Immediate);
    let reversed = matches!(name, "mad" | "msb");
    let (n, m) = if tied {
        (d, low)
    } else if reversed {
        (high, low)
    } else {
        (low, high)
    };
    let policy = match name {
        "clasta" | "clastb" => Policy::Filter,
        "sel" => Policy::Select,
        "histcnt" => Policy::Zero,
        _ => Policy::Merge,
    };
    let (width, last, last_bits) = if shape == Immediate {
        let field = (((word >> 22) & 3) as u16) << 5 | u16::from(low);
        let width = 1u16 << field.ilog2();
        let amount = match name {
            "lsl" | "sqshl" | "sqshlu" | "uqshl" => field - width,
            _ => 2 * width - field,
        };
        (width, Imm(u64::from(amount)), 0)
    } else {
        let width = 8 << (word >> 22 & 3);
        (width, z(m).unwrap(), if shape == Wide { 64 } else { width })
    };
    let f = Arithmetic::select(name, width, shape).unwrap();
    assert_eq!((f.tied(), f.policy()), (tied, policy));
    let args = [z(d).unwrap(), p(pg).unwrap(), z(n).unwrap(), last];
    let made = f.assemble(FULL, 0, &args).unwrap();
    let mut out = [0; 4];
    assert_eq!(encode(&made, 0, &mut out), Ok(4));
    assert_eq!(out, word.to_le_bytes(), "{name} {word:08x}");
    let (mut original, _) = decode(FULL, &out, 0, State::default(), true).unwrap();
    assert_eq!(Arithmetic::of(&original), Some(f));
    original.bytes = &[];
    assert_eq!(made, original);
    let q = sve::info(&made).unwrap();
    assert_eq!(q.element_bits, [width, 0, width, last_bits]);
    assert_eq!((q.policy, q.predicate_read), (policy, 1 << pg));
    let reads = match shape {
        Immediate => 1 << d,
        Multiply => (1 << d) | (1 << n) | (1 << m),
        _ => (1 << n) | (1 << m),
    };
    assert_eq!((q.vector_read, q.vector_written), (reads, 1 << d));
    f.code()
}

#[test]
#[ignore = "requires AARCHMRS, LLVM MC 21 and LLVM 23"]
fn llvm_arm23_a64_profiles_predicated_integer() {
    let output = Command::new("python")
        .args(["-I", "-B", "tests/a64_inventory/typed.py"])
        .arg(std::env::var_os("VARCHA_AARCHMRS").expect("VARCHA_AARCHMRS"))
        .arg(std::env::var_os("VARCHA_LLVM_ARM23").expect("VARCHA_LLVM_ARM23"))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let input = String::from_utf8(output.stdout).unwrap();
    let mut ids = BTreeSet::new();
    let mut records = BTreeSet::new();
    let mut totals = [0; 5];
    let mut prior = 0;
    for line in input.lines() {
        let mut fields = line.split_ascii_whitespace();
        let word = u32::from_str_radix(fields.next().unwrap(), 16).unwrap();
        let record = fields.nth(1).unwrap();
        let Some((name, shape)) = record_shape(record) else {
            if matches!(word >> 24, 0x04 | 0x05 | 0x44 | 0x45) {
                let raw = word.to_le_bytes();
                let (i, _) = decode(FULL, &raw, 0, State::default(), true).unwrap();
                assert_eq!(Arithmetic::of(&i), None, "{record} {line}");
            }
            continue;
        };
        totals[shape as usize] += 1;
        prior += usize::from(matches!(name, "add" | "sel" | "addpt" | "subpt" | "subp"));
        records.insert(record);
        ids.insert(check_record(name, shape, word));
    }
    assert_eq!(totals, [748, 27, 81, 48, 19]);
    assert_eq!((prior, records.len(), ids.len()), (60, 82, 291));
    let small = small_immediates();
    assert!(ids.is_disjoint(&small));
    ids.extend(small);
    assert_eq!(ids, predicated::forms().map(|f| f.code()).collect());
}
