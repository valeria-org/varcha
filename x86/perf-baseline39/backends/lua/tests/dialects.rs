use Dialect::*;
use varcha_core::{Error, Flow, Operand, State};
use varcha_lua::*;

#[test]
fn assigned_and_reserved_slots() {
    let mut total = 0;
    for (d, count) in DIALECTS.into_iter().zip([38, 40, 47, 83, 97, 104]) {
        let slots = 1 << d.opcode_bits();
        total += slots;
        for op in 0..slots {
            for order in [0, BIG_ENDIAN] {
                let p = d.profile().with_options(order | RAW_WORDS);
                for body in [0, 0xdead_beef, 0x7354_f0c9, 0x80ff_12f0, 0xffff_ffffu32] {
                    let w = body & !(slots - 1) | op;
                    let raw = if order == 0 {
                        w.to_le_bytes()
                    } else {
                        w.to_be_bytes()
                    };
                    let decoded = decode(p, &raw, 0, State::default(), true);
                    if op >= count {
                        assert_eq!(decoded, Err(Error::Invalid));
                        continue;
                    }
                    let (i, _) = decoded.unwrap();
                    assert_eq!(i.code, d.form_id(op as u8));
                    #[cfg(feature = "encode")]
                    {
                        let mut out = [0; 4];
                        assert_eq!(encode(&i, 0, &mut []), Err(Error::Capacity(4)));
                        assert_eq!(encode(&i, 0, &mut out), Ok(4), "{d:?} {} {w:x}", i.mnemonic);
                        assert_eq!(out, raw, "{d:?} {}", i.mnemonic);
                    }
                }
            }
        }
    }
    assert_eq!(total, 832);
}

#[test]
fn lua54_arithmetic_constants() {
    for opcode in 22..=31 {
        let bytes = [opcode | 0x80, 0, 8, 7];
        let (i, _) = decode(DEFAULT, &bytes, 0, State::default(), true).unwrap();
        assert_eq!(
            i.operands(),
            &[Operand::Reg(1), Operand::Reg(8), Operand::Index(7)]
        );
        assert_eq!(i.effects.reads, 0b110);
        assert_eq!(i.effects.writes, 1);
        assert_eq!(metamethod_companion(&i), Some(48));
        #[cfg(feature = "format")]
        if opcode == 22 {
            let mut s = String::new();
            format(&i, varcha_core::Syntax::Default, &mut s).unwrap();
            assert_eq!(s, "ADDK R1, R8, K7");
        }
    }
}
#[test]
fn jit_opcode_identity() {
    let input = [89, 3, 7, 0];
    let (a, _) = decode(Jit21.profile(), &input, 0, State::default(), true).unwrap();
    let (b, _) = decode(Jit21BitOps.profile(), &input, 0, State::default(), true).unwrap();
    assert_eq!((a.mnemonic, b.mnemonic), ("FUNCF", "BNOT"));
    assert_ne!(a.code, b.code);
    assert_eq!(b.operands(), &[Operand::Reg(3), Operand::Reg(7)]);
}

#[test]
fn logical_records_and_atomic_retry() {
    for (dialect, head, payload) in [
        (Lua51, 34u32, 34u32),
        (Lua52, 2, 39 | (555 << 6)),
        (Lua53, 43, 46 | (11 << 6)),
        (Lua54, 19, 82),
        (Lua54, 78 | 0x8000, 82 | (3 << 7)),
        (Lua54, 4, 82 | (256 << 7)),
    ] {
        let mut bytes = [0; 8];
        bytes[..4].copy_from_slice(&head.to_le_bytes());
        bytes[4..].copy_from_slice(&payload.to_le_bytes());
        let p = dialect.profile();
        for n in 0..8 {
            assert!(matches!(
                decode(p, &bytes[..n], 12, State::default(), false),
                Err(Error::NeedMore(_))
            ));
            assert_eq!(
                decode(p, &bytes[..n], 12, State::default(), true),
                Err(Error::Truncated)
            );
        }
        let (i, _) = decode(p, &bytes, 12, State::default(), true).unwrap();
        assert_eq!(i.bytes, &bytes);
        assert_eq!(i.advance, 8);
        if dialect == Lua51 {
            assert_eq!(i.operands[3], Operand::Imm(34));
        }
        if dialect == Lua54 && head == 4 {
            assert_eq!(i.operands[1], Operand::Index(256));
        }
        #[cfg(feature = "encode")]
        {
            let mut out = [0xbb; 8];
            assert_eq!(encode(&i, 12, &mut out[..7]), Err(Error::Capacity(8)));
            assert_eq!(out, [0xbb; 8]);
            assert_eq!(encode(&i, 12, &mut out), Ok(8));
            assert_eq!(out, bytes);
        }
    }
    assert_eq!(
        decode(
            DEFAULT,
            &[4, 0, 0, 0, 0, 0, 0, 0],
            0,
            State::default(),
            true
        ),
        Err(Error::Invalid)
    );
    assert_eq!(
        decode(DEFAULT, &[82, 0, 0, 0], 0, State::default(), true),
        Err(Error::Context)
    );
}

#[test]
fn branch_origins() {
    for (d, w, dest) in [
        (Lua54, 74u32 | (3 << 15), 0x114),
        (Lua54, 77 | (3 << 15), 0xf8),
        (Lua54, 75 | (3 << 15), 0x110),
        (Lua53, 30 | (0x1ffff << 14), 0x104),
        (Lua51, 22 | (0x1fffe << 14), 0x100),
        (Lua54, 56 | (0xffffff << 7), 0x104),
        (Jit21, 88 | (0x8002 << 16), 0x10c),
    ] {
        let bytes = w.to_le_bytes();
        let (i, _) = decode(d.profile(), &bytes, 0x100, State::default(), true).unwrap();
        assert!(matches!(i.flow, Flow::Branch | Flow::Conditional));
        assert!(i.operands().contains(&Operand::Target(dest)), "{i:?}");
        #[cfg(feature = "encode")]
        {
            let mut buf = [0; 4];
            assert_eq!(encode(&i, 0x101, &mut []), Err(Error::Alignment));
            assert_eq!(encode(&i, 0x104, &mut buf), Ok(4));
            let (moved, _) = decode(i.profile, &buf, 0x104, State::default(), true).unwrap();
            assert!(moved.operands().contains(&Operand::Target(dest)));
        }
    }
}

#[cfg(feature = "asm")]
#[test]
fn typed_edits() {
    let mut i = assemble(
        DEFAULT,
        16,
        &[Operand::Reg(2), Operand::Reg(3), Operand::Index(9)],
    )
    .unwrap();
    let mut buf = [0; 4];
    assert_eq!(encode(&i, 0, &mut buf), Ok(4));
    assert_eq!(buf, [16, 129, 3, 9]);
    i.operands[2] = Operand::Reg(9);
    assert_eq!(encode(&i, 0, &mut buf), Ok(4));
    assert_eq!(buf, [16, 1, 3, 9]);
    i.operands[2] = Operand::Reg(256);
    assert_eq!(encode(&i, 0, &mut []), Err(Error::Operand));
}

#[test]
#[ignore = "set VARCHA_LUA_REFERENCE to a directory of original pinned official headers"]
fn published_opcode_names() {
    use std::{fs, path::PathBuf};
    let root = PathBuf::from(std::env::var_os("VARCHA_LUA_REFERENCE").unwrap());
    for (version, d) in [
        ("5.1.5", Lua51),
        ("5.2.4", Lua52),
        ("5.3.6", Lua53),
        ("5.4.8", Lua54),
    ] {
        let src = fs::read_to_string(root.join(format!("lua-{version}/lopcodes.h"))).unwrap();
        let names = src
            .lines()
            .filter_map(|s| s.strip_prefix("OP_"))
            .map(|s| s.split([',', '/']).next().unwrap().trim());
        let mut n = 0;
        for (code, name) in names.enumerate() {
            assert_eq!(d.form(code as u8).unwrap().name, name, "{version} #{code}");
            n += 1;
        }
        assert!(n > 0 && d.form(n).is_none());
    }
    let src = fs::read_to_string(root.join("lj_bc.h")).unwrap();
    let defs = src
        .lines()
        .filter_map(|s| s.trim_start().strip_prefix("_("))
        .map(|s| s.split(',').next().unwrap());
    let mut n = 0;
    for (op, name) in defs.enumerate() {
        assert_eq!(Jit21BitOps.form(op as u8).unwrap().name, name);
        if !(89..=95).contains(&op) {
            assert_eq!(Jit21.form(n).unwrap().name, name);
            n += 1;
        }
    }
    assert_eq!(n, 97);
}

#[test]
#[ignore = "set VARCHA_LUA_FIXTURES to the fLUA pinned luac and LuaJIT fixture directory"]
fn compiler_listings() {
    use std::{fs, path::PathBuf};
    let root = PathBuf::from(std::env::var_os("VARCHA_LUA_FIXTURES").unwrap());
    // Known first prototype start and instruction count in each archived chunk.
    for (id, d, start, count) in [
        ("51", Lua51, 48, 19),
        ("52", Lua52, 33, 16),
        ("53", Lua53, 61, 16),
        ("54", Lua54, 50, 18),
        ("-luajit", Jit21BitOps, 28, 6),
    ] {
        let bytes = fs::read(root.join(format!("common{id}.luac"))).unwrap();
        let listing = fs::read_to_string(root.join(format!("common{id}.listing"))).unwrap();
        let names = listing
            .lines()
            .filter_map(|s| {
                let mut fields = s.split_whitespace();
                fields.next()?.parse::<u32>().ok()?;
                if !id.starts_with('-') {
                    fields.next()?;
                }
                fields.next()
            })
            .take(count)
            .collect::<Vec<_>>();
        assert_eq!(names.len(), count);
        for (n, name) in names.into_iter().enumerate() {
            let at = start + 4 * n;
            let (insn, _) = decode(
                d.profile().with_options(RAW_WORDS),
                &bytes[at..],
                at as u64,
                State::default(),
                true,
            )
            .unwrap();
            assert_eq!(insn.mnemonic, name, "{id} at {at}");
        }
    }
}

#[cfg(feature = "encode")]
#[test]
fn checked_rebuilds_metadata_before_branch_placement() {
    let target = Operand::Target(0x4000_0000);
    for d in DIALECTS {
        for options in [0, BIG_ENDIAN, RAW_WORDS, RAW_WORDS | BIG_ENDIAN] {
            let p = d.profile().with_options(options);
            let mut tested = false;
            for op in 0..=u8::MAX {
                let Some(f) = d.form(op) else { continue };
                if f.name != "JMP" {
                    continue;
                }
                let word = if options & BIG_ENDIAN != 0 {
                    u32::from(op).to_be_bytes()
                } else {
                    u32::from(op).to_le_bytes()
                };
                let (mut original, _) = decode(p, &word, 0, State::default(), true).unwrap();
                let slot = original
                    .operands()
                    .iter()
                    .position(|o| matches!(o, Operand::Target(_)))
                    .unwrap();
                original.operands[slot] = target;
                original.mnemonic = "";
                original.flow = Flow::Next;
                original.advance = 0;
                let branch = checked(&original).unwrap();
                assert_eq!(branch.bytes, word);
                assert_eq!(branch.advance, 4);
                assert_eq!(branch.mnemonic, "JMP");
                assert_eq!(branch.flow, Flow::Branch);
                assert_eq!(branch.operands[slot], target);
                let mut out = [0xcc; 4];
                assert_eq!(encode(&branch, 0, &mut out), Err(Error::Range));
                assert_eq!(out, [0xcc; 4]);
                assert_eq!(encode(&branch, 0x3fff_fffc, &mut out), Ok(4));
                assert_eq!(
                    decode(p, &out, 0x3fff_fffc, State::default(), true)
                        .unwrap()
                        .0
                        .operands,
                    branch.operands
                );
                original.operands[4] = Operand::Imm(0);
                assert_eq!(checked(&original), Err(Error::Operand));
                tested = true;
                break;
            }
            assert!(tested);
        }
    }
}

#[cfg(feature = "asm")]
#[test]
fn closure_bindings_stay_in_the_operand_and_never_become_source_bytes() {
    let bindings = [0, 0, 0, 0, 4, 0, 0, 0];
    let p = Lua51.profile();
    let mut i = assemble(
        p,
        36,
        &[
            Operand::Reg(0),
            Operand::Index(0),
            Operand::Bytes(&bindings),
        ],
    )
    .unwrap();
    assert!(i.bytes.is_empty());
    assert_eq!((i.advance, i.effects.reads), (12, 6));
    let mut dst = [0xcc; 11];
    assert_eq!(encode(&i, 0, &mut dst), Err(Error::Capacity(12)));
    assert_eq!(dst, [0xcc; 11]);
    i.operands[2] = Operand::Bytes(&[1, 0, 0, 0]);
    assert_eq!(checked(&i), Err(Error::Context));
    i.operands[2] = Operand::Bytes(&[]);
    assert_eq!(checked(&i), Err(Error::Operand));
}
