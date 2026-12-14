//! Discovery, assembly and register groups for multi-vector LD1/ST1
//! and LDNT1/STNT1. See SME-TRANSFER.md for independent sources.
#![cfg(feature = "asm")]
use std::{collections::BTreeSet, process::Command};
use varcha_arm::{
    A64, SME, SME2, SP, SVE2, XZR, decode, encode, ext, select,
    sme::{
        self, SM,
        transfer::{
            self,
            Address::{Index, Scaled},
            Transfer,
        },
    },
};
use varcha_core::{
    Error, Memory,
    Operand::{Mem, Reg},
    Profile, State,
};

const STREAM: Profile = A64.with_options(SME2);
const ORDINARY: Profile = A64.with_options(SVE2).with_extensions(ext::SVE2P1);

#[test]
fn catalog_and_profiles() {
    let mut ids = BTreeSet::new();
    for f in transfer::forms() {
        assert!(ids.insert(f.code()));
        assert_eq!(Transfer::from_code(f.code()), Some(f));
        assert_eq!(Transfer::from_code(f.code() | 32), None);
        let i = f.example().unwrap();
        assert_eq!(Transfer::of(&i), Some(f));
        assert_eq!(i.mnemonic, f.mnemonic());
        let index = (f.address() == Index).then_some(32);
        let m = f.memory(32, index, 0).unwrap();
        assert_eq!(f.build(STREAM, 0, 0, 8, m), Ok(i));
        assert_eq!(sme::assemble(STREAM, 0, f.op(), i.operands()), Ok(i));
        // A group size and a stride cannot be recovered from these operands.
        assert!(select(STREAM, 0, f.mnemonic(), i.operands(), None).is_err());
        let raw = f.code().to_le_bytes();
        for p in [A64, A64.with_options(SME), A64.with_options(SVE2)] {
            let (inactive, _) = decode(p, &raw, 0, State::default(), true).unwrap();
            assert!(!inactive.available);
            assert_eq!(Transfer::of(&inactive), Some(f));
            assert_eq!(f.build(p, 0, 0, 8, m), Err(Error::Profile));
        }
        let info = sme::info(&i).unwrap();
        assert_eq!((info.options, info.state_required), (SME2, SM));
        assert_eq!(info.transfer_bytes(384), None);
        for ext in [ext::SVE2P1, ext::SVE2P2, ext::SVE2P3] {
            let p = A64.with_options(SVE2).with_extensions(ext);
            let result = f.build(p, 0, 0, 8, m);
            if f.stride() == 1 {
                let v = sme::info(&result.unwrap()).unwrap();
                assert_eq!(
                    (v.options, v.extensions, v.state_required),
                    (SVE2, ext::SVE2P1, 0)
                );
                assert_eq!(v.transfer_bytes(384), Some(48 * u32::from(f.count())));
            } else {
                assert_eq!(result, Err(Error::Profile));
            }
        }
    }
    assert_eq!(ids.len(), 128);
}

#[test]
fn first_register_and_predicate_ranges() {
    for f in transfer::forms() {
        let index = (f.address() == Index).then_some(XZR);
        let m = f.memory(SP, index, 0).unwrap();
        for first in 0u8..32 {
            let legal = if f.stride() == 1 {
                first.is_multiple_of(f.count())
            } else {
                first % 16 < f.stride()
            };
            assert_eq!(f.build(STREAM, 0, first, 8, m).is_ok(), legal);
        }
        for pn in 0..=16 {
            let built = f.build(STREAM, 0, 0, pn, m);
            if (8..=15).contains(&pn) {
                let info = sme::info(&built.unwrap()).unwrap();
                assert_eq!(info.predicate_read, 1 << pn);
            } else {
                assert_eq!(built, Err(Error::Operand));
            }
        }
    }
}

#[test]
fn llvm_examples() {
    // LLVM MC 21.1.0, -triple=aarch64 -mattr=+all -show-encoding.
    // The first two inputs have identical operands and different lists.
    for (name, count, stride, first, pn, base, index, disp, expected) in [
        ("LD1B", 2, 1, 0, 9, 33, Some(34), 0, 0xa002_0420u32),
        ("ld1b", 2, 8, 0, 9, 33, Some(34), 0, 0xa102_0420),
        ("LDNT1H", 2, 8, 23, 15, SP, Some(XZR), 0, 0xa11f_3fff),
        ("stnt1d", 4, 1, 28, 15, SP, None, -32, 0xa068_fffd),
        ("stnt1d", 4, 4, 19, 15, SP, None, 28, 0xa167_fffb),
        ("st1w", 4, 1, 4, 10, 35, Some(62), 0, 0xa03e_c864),
        ("ld1w", 4, 4, 16, 8, 32, None, -4, 0xa14f_c010),
        ("st1h", 2, 1, 30, 11, 33, None, 14, 0xa067_2c3e),
    ] {
        let address = if index.is_some() { Index } else { Scaled };
        let f = Transfer::select(name, count, stride, address).unwrap();
        let m = f.memory(base, index, disp).unwrap();
        let i = f.build(STREAM, 0x1000, first, pn, m).unwrap();
        let mut bytes = [0; 4];
        assert_eq!(encode(&i, i.ip, &mut bytes), Ok(4));
        assert_eq!(bytes, expected.to_le_bytes());
        assert_eq!(
            sme::info(&i).unwrap().gpr_read,
            1 << (if base == SP { 31 } else { base - 32 })
                | index.filter(|&x| x != XZR).map_or(0, |x| 1 << (x - 32))
        );
    }
}

#[test]
fn malformed_roles_and_ranges() {
    for code in [
        0xa000_8002,
        0xa050_0001,
        0xa100_8004,
        0xa080_0000,
        0xc008_0000,
    ] {
        assert_eq!(Transfer::from_code(code), None);
    }
    for (name, count, stride) in [
        ("ld1", 2, 1),
        ("ld1q", 2, 1),
        ("ld1w", 3, 1),
        ("stnt1h", 2, 4),
        ("st1w", 4, 8),
        ("ld1b", 4, 0),
    ] {
        assert_eq!(Transfer::select(name, count, stride, Index), None);
    }
    let f = Transfer::select("ld1w", 4, 4, Index).unwrap();
    let m = f.memory(SP, Some(XZR), 0).unwrap();
    for (first, pn) in [(4, 8), (20, 8), (32, 8), (0, 7), (0, 16)] {
        assert_eq!(f.build(STREAM, 0, first, pn, m), Err(Error::Operand));
    }
    for (base, index, disp) in [
        (32, None, 0),
        (XZR, Some(32), 0),
        (0, Some(32), 0),
        (SP, Some(0), 0),
        (SP, Some(SP), 0),
        (SP, Some(XZR), 1),
    ] {
        assert_eq!(f.memory(base, index, disp), Err(Error::Operand));
    }
    for bad in [
        Memory { scale: 1, ..m },
        Memory { width: 128, ..m },
        Memory {
            target: Some(0),
            ..m
        },
    ] {
        assert_eq!(f.build(STREAM, 0, 0, 8, bad), Err(Error::Operand));
    }
    for count in [2, 4] {
        let f = Transfer::select("st1b", count, 1, Scaled).unwrap();
        assert_eq!(f.memory(SP, Some(XZR), 0), Err(Error::Operand));
        assert_eq!(f.memory(32, None, 1), Err(Error::Alignment));
        assert_eq!(f.memory(SP, None, -9 * i64::from(count)), Err(Error::Range));
        let m = f.memory(SP, None, 0).unwrap();
        assert_eq!(f.build(STREAM, 0, 1, 8, m), Err(Error::Operand));
        for n in -8..=7 {
            let disp = n * i64::from(count);
            let m = f.memory(SP, None, disp).unwrap();
            let i = f.build(STREAM, 0, 0, 8, m).unwrap();
            assert_eq!(
                sme::info(&i).unwrap().byte_offset(256, disp),
                Some(32 * disp)
            );
        }
        assert_eq!(f.memory(SP, None, 8 * i64::from(count)), Err(Error::Range));
    }
}

// Extract the arrangement from the Arm record name before using Varcha.
// Register and offset fields follow the scalar-index and signed imm4
// encodings for consecutive (mz) and strided (mzx) Z groups.
#[test]
#[ignore = "requires AARCHMRS, LLVM MC 21 and LLVM 23"]
fn llvm_arm23_a64_profiles_group_transfers() {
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
    let mut totals = [0; 2];
    for line in input.lines() {
        let mut fields = line.split_ascii_whitespace();
        let raw = fields.next().unwrap();
        let record = fields.nth(1).unwrap();
        let mut parts = record.split('_');
        let name = parts.next().unwrap();
        let bank = parts.next();
        if !(name.starts_with("ld") || name.starts_with("st"))
            || !matches!(bank, Some("mz" | "mzx"))
        {
            continue;
        }
        assert_eq!(parts.next(), Some("p"));
        let address = match parts.next() {
            Some("br") => Index,
            Some("bi") => Scaled,
            _ => panic!("{record}"),
        };
        let (count, stride) = match (bank, parts.next()) {
            (Some("mz"), Some("2")) => (2, 1),
            (Some("mz"), Some("4")) => (4, 1),
            (Some("mzx"), Some("2x8")) => (2, 8),
            (Some("mzx"), Some("4x4")) => (4, 4),
            _ => panic!("{record}"),
        };
        assert_eq!(parts.next(), None);
        let width = match name.as_bytes().last() {
            Some(b'b') => 8,
            Some(b'h') => 16,
            Some(b'w') => 32,
            Some(b'd') => 64,
            _ => panic!("{record}"),
        };
        let w = u32::from_str_radix(raw, 16).unwrap();
        let first = if stride == 1 {
            w as u8 & (32 - count)
        } else {
            w as u8 & (16 | (stride - 1))
        };
        let pn = 8 + (w >> 10 & 7) as u8;
        let rn = (w >> 5 & 31) as u16;
        let base = if rn == 31 { SP } else { rn + 32 };
        let index = (address == Index).then_some(32 + (w >> 16 & 31) as u16);
        let imm = i64::from(w >> 16 & 15);
        let displacement = if address == Scaled {
            ((imm ^ 8) - 8) * i64::from(count)
        } else {
            0
        };
        let m = Memory {
            width,
            base,
            index: index.unwrap_or(0),
            displacement,
            scale: if address == Index {
                (width / 8) as u8
            } else {
                0
            },
            target: None,
        };
        let f = Transfer::select(name, count, stride, address).unwrap();
        assert_eq!(f.element_bits(), width);
        assert_eq!(f.non_temporal(), name.contains("nt"));
        let store = name.starts_with("st");
        assert_eq!(f.store(), store);
        assert_eq!(f.memory(base, index, displacement), Ok(m));
        let i = f.build(STREAM, 0, first, pn, m).unwrap();
        assert_eq!(
            i.operands(),
            &[Reg(96 + first as u16), Reg(128 + pn as u16), Mem(m)]
        );
        let mut buf = [0; 4];
        assert_eq!(encode(&i, 0, &mut buf), Ok(4));
        assert_eq!(buf, w.to_le_bytes(), "{line}");
        let (mut original, _) = decode(STREAM, &buf, 0, State::default(), true).unwrap();
        assert_eq!(Transfer::of(&original), Some(f));
        original.bytes = &[];
        assert_eq!(i, original, "{line}");
        let q = sme::info(&i).unwrap();
        let registers = (0..count).fold(0, |mask, k| mask | 1 << (first + stride * k));
        assert_eq!(q.vector_read, if store { registers } else { 0 });
        assert_eq!(q.vector_written, if store { 0 } else { registers });
        assert_eq!(q.predicate_read, 1 << pn);
        assert_eq!((q.memory_vectors, q.memory_bits), (count, width));
        assert_eq!((q.registers[0], q.stride[0]), (count, stride));
        assert_eq!(q.non_temporal, name.contains("nt"));
        assert_eq!(
            q.gpr_read,
            1 << rn | index.filter(|&x| x != XZR).map_or(0, |x| 1 << (x - 32))
        );
        let ordinary = f.build(ORDINARY, 0, first, pn, m);
        if stride == 1 {
            let alt = ordinary.unwrap();
            assert_eq!(sme::info(&alt).unwrap().state_required, 0);
            assert_eq!(encode(&alt, 0, &mut buf), Ok(4));
            assert_eq!(buf, w.to_le_bytes());
        } else {
            assert_eq!(ordinary, Err(Error::Profile));
        }
        ids.insert(f.code());
        records.insert(record);
        totals[usize::from(stride != 1)] += 1;
    }
    assert_eq!(totals, [768, 768]);
    assert_eq!((records.len(), ids.len()), (128, 128));
}
