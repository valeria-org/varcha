use super::*;
use varcha_core::{
    Memory,
    Operand::{self, Imm, Mem, Reg, Target},
};

fn mem(width: u16, displacement: i64) -> Memory {
    Memory {
        base: 33,
        displacement,
        width,
        ..Memory::default()
    }
}

#[test]
fn integer_and_hint_catalog() {
    let mut counts = [0; 4];
    for op in load::forms() {
        let i = op.example().unwrap();
        let code = op.code();
        let indexed = i.modifiers & INDEXED != 0;
        // These modes require an explicit form. Each has the same operands
        // as a different choice with distinct address or writeback semantics.
        if i.modifiers & WRITEBACK != 0 {
            counts[1] += 1;
        } else if indexed && code & (1 << 15) != 0 {
            counts[2] += 1;
        } else if indexed && code >> 30 == 0 && code & (1 << 12) != 0 {
            counts[3] += 1;
        } else {
            counts[0] += 1;
            let name = i.mnemonic.to_ascii_uppercase();
            assert_eq!(
                select(i.profile, 0, &name, i.operands(), None),
                Ok(i),
                "{code:08x}"
            );
            assert_eq!(
                select(i.profile, 0, &name, i.operands(), Some(0)),
                Err(Error::Operand)
            );
            if op.extensions() != 0 {
                assert_eq!(
                    select(A64, 0, &name, i.operands(), None),
                    Err(Error::Profile)
                );
            }
        }
    }
    assert_eq!(counts, [109, 36, 56, 8]);
}

#[test]
fn demand_exact_memory_fields_and_role() {
    let w = Reg(0);
    let x = Reg(32);
    let q = Reg(FpView::Q.reg(0).unwrap());
    let v = Reg(FpView::V16B.reg(0).unwrap());
    let scalar = Mem(mem(64, 0));
    let vector = Mem(mem(128, 0));
    for (name, args, err) in [
        ("ldr", vec![x, Mem(mem(64, 32768))], Error::Range),
        ("ldr", vec![x, Mem(mem(64, -257))], Error::Range),
        ("ldr", vec![x, Mem(mem(64, 257))], Error::Alignment),
        ("ldur", vec![x, Mem(mem(64, 256))], Error::Range),
        ("ldp", vec![x, x, scalar], Error::Invalid),
        ("ldp", vec![q, q, vector], Error::Operand),
        ("stp", vec![q, x, vector], Error::Operand),
        ("stp", vec![x, Reg(33), Mem(mem(64, -7))], Error::Alignment),
        ("ldr", vec![x, Target(2)], Error::Alignment),
        ("ldr", vec![x, Target(1 << 20)], Error::Range),
        ("str", vec![x, Target(0)], Error::Operand),
        ("str", vec![q, Target(0)], Error::Operand),
        ("ldr", vec![v, vector], Error::Operand),
        ("ldtr", vec![q, vector], Error::Operand),
        ("ldrsw", vec![w, Mem(mem(32, 0))], Error::Operand),
        ("ldrb", vec![x, Mem(mem(8, 0))], Error::Operand),
        ("ldurb", vec![w, scalar], Error::Operand),
        ("prfm", vec![Imm(32), Mem(mem(0, 0))], Error::Range),
        ("prfm", vec![Imm(0), Mem(mem(0, -1))], Error::Range),
        ("ldr", vec![x, scalar, w], Error::Operand),
        ("ld", vec![x, scalar], Error::Unsupported),
        ("pr", vec![], Error::Unsupported),
        ("ldrß", vec![x, scalar], Error::Unsupported),
        ("", vec![], Error::Unsupported),
    ] {
        assert_eq!(
            select(A64, 0, name, &args, None),
            Err(err),
            "{name} {args:?}"
        );
    }
    for bad in [
        Memory {
            base: XZR,
            ..mem(64, 0)
        },
        Memory {
            base: 0,
            ..mem(64, 0)
        },
        Memory {
            index: 32,
            ..mem(64, 0)
        },
        Memory {
            index: 32,
            scale: 2,
            ..mem(64, 0)
        },
        Memory {
            index: 32,
            scale: 8,
            ..mem(64, 8)
        },
        Memory {
            target: Some(0),
            ..mem(64, 0)
        },
        Memory {
            base: PC,
            target: Some(0),
            ..mem(64, 1)
        },
        Memory {
            base: PC,
            ..mem(64, 0)
        },
        mem(32, 0),
    ] {
        assert_eq!(
            select(A64, 0, "ldr", &[x, Mem(bad)], None),
            Err(Error::Operand),
            "{bad:?}"
        );
    }
    let p = varcha_core::Profile {
        options: NO_FP,
        ..A64
    };
    assert_eq!(select(p, 0, "ldr", &[q, vector], None), Err(Error::Profile));
    let i = select(A64, u64::MAX - 3, "ldr", &[q, Target(4)], None).unwrap();
    assert_eq!(
        i.operands()[1],
        Mem(Memory {
            base: PC,
            target: Some(4),
            ..mem(128, 0)
        })
    );
    assert_eq!(select(A64, i.ip, "ldr", i.operands(), None), Ok(i));
}

#[test]
#[ignore = "Requires llvm-mc for A64 load/store assembly"]
fn llvm_load_selection() {
    // Request operands directly, without using the decoder, form catalog
    // or formatter to derive the assembly submitted to LLVM.
    let mut source = String::new();
    let mut expected = Vec::new();
    let mut check = |text: String, args: &[Operand<'_>]| {
        let name = text.split_once(' ').unwrap().0;
        let ip = 0x200000;
        let i =
            select(A64, ip, name, args, None).unwrap_or_else(|e| panic!("{text} {args:?}: {e:?}"));
        let mut bytes = [0; 4];
        assert_eq!(encode(&i, ip, &mut bytes), Ok(4));
        let (decoded, _) = decode(A64, &bytes, ip, State::default(), true).unwrap();
        assert_eq!(decoded, Instruction { bytes: &bytes, ..i });
        assert_eq!(
            select(A64, ip, decoded.mnemonic, decoded.operands(), None),
            Ok(i)
        );
        expected.push(u32::from_le_bytes(bytes));
        writeln!(source, "{text}").unwrap();
    };
    for (normal, unscaled, unprivileged, reg, rt, size) in [
        ("strb", "sturb", "sttrb", "w0", Reg(0), 0),
        ("ldrb", "ldurb", "ldtrb", "w0", Reg(0), 0),
        ("ldrsb", "ldursb", "ldtrsb", "w0", Reg(0), 0),
        ("ldrsb", "ldursb", "ldtrsb", "x0", Reg(32), 0),
        ("strh", "sturh", "sttrh", "w0", Reg(0), 1),
        ("ldrh", "ldurh", "ldtrh", "w0", Reg(0), 1),
        ("ldrsh", "ldursh", "ldtrsh", "w0", Reg(0), 1),
        ("ldrsh", "ldursh", "ldtrsh", "x0", Reg(32), 1),
        ("str", "stur", "sttr", "w0", Reg(0), 2),
        ("ldr", "ldur", "ldtr", "w0", Reg(0), 2),
        ("ldrsw", "ldursw", "ldtrsw", "x0", Reg(32), 2),
        ("str", "stur", "sttr", "x0", Reg(32), 3),
        ("ldr", "ldur", "ldtr", "x0", Reg(32), 3),
        ("prfm", "prfum", "", "#0", Imm(0), 3),
    ]
    .into_iter()
    .chain(
        ["b0", "h0", "s0", "d0", "q0"]
            .into_iter()
            .enumerate()
            .flat_map(|(size, reg)| {
                let rt = Reg(192 + 32 * size as u16);
                [
                    ("str", "stur", "", reg, rt, size),
                    ("ldr", "ldur", "", reg, rt, size),
                ]
            }),
    ) {
        let width = if normal == "prfm" { 0 } else { 8 << size };
        for name in [normal, unscaled, unprivileged]
            .into_iter()
            .filter(|s| !s.is_empty())
        {
            for d in [-256, -1, 0, 1, 7, 8, 255, 256, 4095 << size] {
                if (name != normal && d > 255) || (name == "prfm" && (d < 0 || d % 8 != 0)) {
                    continue;
                }
                check(
                    format!("{name} {reg}, [x1, #{d}]"),
                    &[rt, Mem(mem(width, d))],
                );
            }
        }
        for (index, rm) in [(0, "w0"), (34, "x2")] {
            for shift in [0, size].into_iter().take(if size == 0 { 1 } else { 2 }) {
                let ext = match (index, shift) {
                    (0, 0) => ", uxtw".to_string(),
                    (0, s) => format!(", uxtw #{s}"),
                    (_, 0) => String::new(),
                    (_, s) => format!(", lsl #{s}"),
                };
                let addr = Mem(Memory {
                    index,
                    scale: 1 << shift,
                    ..mem(width, 0)
                });
                check(format!("{normal} {reg}, [x1, {rm}{ext}]"), &[rt, addr]);
            }
        }
        if matches!(normal, "ldr" | "ldrsw" | "prfm") && size >= 2 {
            for offset in [-1048576, -4, 0, 4, 1048572] {
                check(
                    format!("{normal} {reg}, #{offset}"),
                    &[rt, Target((0x200000i64 + offset) as u64)],
                );
            }
        }
    }
    for (view, reg, size) in [
        ("w", 0, 2),
        ("x", 32, 3),
        ("s", 256, 2),
        ("d", 288, 3),
        ("q", 320, 4),
    ] {
        for name in ["ldp", "stp", "ldnp", "stnp", "ldpsw"] {
            if name == "ldpsw" && view != "x" {
                continue;
            }
            let shift = if name == "ldpsw" { 2 } else { size };
            for d in [-64 << shift, 0, 63 << shift] {
                let m = Memory {
                    base: SP,
                    ..mem(8 << shift, d)
                };
                check(
                    format!("{name} {view}0, {view}2, [sp, #{d}]"),
                    &[Reg(reg), Reg(reg + 2), Mem(m)],
                );
            }
        }
    }
    let result = llvm(source.clone(), false);
    assert!(
        result.status.success() && result.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let actual = encodings(&result.stdout);
    assert_eq!(actual.len(), expected.len());
    for ((line, got), want) in source.lines().zip(actual).zip(&expected) {
        assert_eq!(got, *want, "{line}");
    }
    assert_eq!(expected.len(), 652);
}
