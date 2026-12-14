#![cfg(feature = "asm")]
//! Sources and revision are listed in SCALAR-SELECT.md.
use varcha_core::{Error, Instruction, Memory, Operand, Profile};
use varcha_x86::{Mnemonic::*, Modifiers as M, Register as R, *};

fn mode(mode: u32) -> Profile {
    Profile { mode, ..DEFAULT }
}
fn mem(width: u16, displacement: i64) -> Operand<'static> {
    Operand::Mem(Memory {
        width,
        displacement,
        scale: 1,
        ..Memory::default()
    })
}
fn encoded(i: &Instruction<'_>) -> Vec<u8> {
    let mut out = [0; 15];
    let len = encode(i, 0, &mut out).unwrap();
    out[..len].to_vec()
}

#[test]
fn legacy_register_names_and_byte_encodings() {
    for (n, r) in [R::AX, R::CX, R::DX, R::BX, R::SP, R::BP, R::SI, R::DI]
        .into_iter()
        .enumerate()
    {
        assert_eq!(R::gpr(n as u8, 16), Ok(r));
    }
    for (n, r) in [R::AL, R::CL, R::DL, R::BL, R::AH, R::CH, R::DH, R::BH]
        .into_iter()
        .enumerate()
    {
        for p in [mode(16), mode(32), DEFAULT] {
            let i = select(p, Mov, &[r.operand(), Operand::Imm(0x2a)], M::NONE).unwrap();
            assert_eq!(encoded(&i), [0xb0 + n as u8, 0x2a]);
            assert_eq!(
                decode_fields(p, &encoded(&i), 0, true)
                    .unwrap()
                    .0
                    .operands(),
                i.operands()
            );
        }
    }
    for (n, r) in [R::SPL, R::BPL, R::SIL, R::DIL].into_iter().enumerate() {
        assert_eq!(R::gpr(n as u8 + 4, 8), Ok(r));
        let args = [r.operand(), Operand::Imm(0x2a)];
        for p in [mode(16), mode(32)] {
            assert!(select(p, Mov, &args, M::NONE).is_err());
        }
        assert_eq!(
            encoded(&select(DEFAULT, Mov, &args, M::NONE).unwrap()),
            [0x40, 0xb4 + n as u8, 0x2a]
        );
    }
}

#[test]
fn long_mode_absolute_address_and_eip_relative_are_distinct() {
    for value in [0x8000_0000, 0xa55a_1234, 0xffff_ffff] {
        let args = [mem(32, value), R::ESI.operand()];
        let alt = select(DEFAULT, Add, &args, M::ADDRESS_OVERRIDE).unwrap();
        assert_eq!(select(DEFAULT, Add, &args, M::NONE), Ok(alt));
        let raw = encoded(&alt);
        assert_eq!(&raw[..4], &[0x67, 1, 0x34, 0x25]);
        assert_eq!(&raw[4..], &(value as u32).to_le_bytes());
        assert_eq!(
            decode_fields(DEFAULT, &raw, 0, true).unwrap().0.operands(),
            args
        );
        assert_eq!(from_code(DEFAULT, alt.code, 0, &args), Err(Error::Range));
        let signed = [mem(32, value - (1i64 << 32)), R::ESI.operand()];
        let native = select(DEFAULT, Add, &signed, M::NONE).unwrap();
        assert_eq!(encoded(&native), raw[1..]);
        assert_eq!(native.modifiers, 0);
    }
    let scaled = Operand::Mem(Memory {
        scale: 4,
        width: 32,
        displacement: 0xa55a_1234,
        ..Memory::default()
    });
    let mov = select(DEFAULT, Mov, &[R::EAX.operand(), scaled], M::NONE).unwrap();
    assert_eq!(encoded(&mov), [0x67, 0x8b, 4, 0xa5, 0x34, 0x12, 0x5a, 0xa5]);
    let abs = [mem(32, 0x1_0000_0000), R::ESI.operand()];
    assert_eq!(
        select(DEFAULT, Add, &abs, M::ADDRESS_OVERRIDE),
        Err(Error::Range)
    );
    let relative = Operand::Mem(Memory {
        target: Some(0x1234),
        width: 32,
        scale: 1,
        ..Memory::default()
    });
    let i = select(
        DEFAULT,
        Add,
        &[relative, R::ESI.operand()],
        M::ADDRESS_OVERRIDE | M::FS,
    )
    .unwrap();
    let raw = encoded(&i);
    assert_eq!(raw, [0x64, 0x67, 1, 0x35, 0x2c, 0x12, 0, 0]);
    let j = decode_fields(DEFAULT, &raw, 0, true).unwrap().0;
    assert_eq!(j.modifiers, ADDR_OVERRIDE | 0x6400);
    assert!(matches!(j.operands[0],Operand::Mem(m) if m.target==Some(0x1234)));
}

#[test]
fn absolute_legacy_modes() {
    // iced MemoryTest16:200 and MemoryTest32:58. The data width and
    // address width are independent in both directions.
    for (p, reg, addr, raw) in [
        (
            mode(16),
            R::SI,
            0xa55a_1234,
            &[0x67, 0x01, 0x35, 0x34, 0x12, 0x5a, 0xa5][..],
        ),
        (mode(32), R::ESI, 0xa55a, &[0x67, 0x01, 0x36, 0x5a, 0xa5]),
    ] {
        let args = [mem(reg.bits(), addr), reg.operand()];
        let i = select(p, Add, &args, M::ADDRESS_OVERRIDE).unwrap();
        assert_eq!(encoded(&i), raw);
        assert_eq!(i.modifiers, ADDR_OVERRIDE);
        let (j, f) = decode_fields(p, raw, 0, true).unwrap();
        assert_eq!(j.operands(), args);
        assert_eq!(j.bytes, raw);
        assert_eq!(
            f.displacement,
            Some(Span {
                offset: 3,
                len: (raw.len() - 3) as u8
            })
        );
        assert_eq!(from_code(p, j.code, j.modifiers, &args), Ok(i));
        assert_eq!(exact(&j, &args), Ok(i));
        let native = select(p, Add, &args, M::NONE).unwrap();
        if p.mode == 16 {
            assert_eq!(native, i)
        } else {
            assert_eq!(native.modifiers, 0)
        }
    }
    // MemoryTest16:254,318,382,446. Canonical encoding drops a redundant
    // SIB only if the physical scale is one, even with no index.
    for sib in [0x25, 0x65, 0xa5, 0xe5] {
        let raw = [0x67, 1, 0x34, sib, 0x34, 0x12, 0x5a, 0xa5];
        let (i, _) = decode_fields(mode(16), &raw, 0, true).unwrap();
        let canonical = if sib == 0x25 {
            &[0x67, 1, 0x35, 0x34, 0x12, 0x5a, 0xa5][..]
        } else {
            &raw
        };
        let j = select(i.profile, Add, i.operands(), M::NONE).unwrap();
        assert_eq!(encoded(&j), canonical);
        assert_eq!(encoded(&exact(&i, i.operands()).unwrap()), canonical);
        assert_eq!(i.bytes, raw);
    }
}

#[test]
fn accumulator_width_and_direction() {
    // iced DecoderTest16:1150,1165,1180,1195,1210,1225.
    let p = mode(16);
    for reg in [R::AL, R::AX, R::EAX] {
        for store in [false, true] {
            let mut args = [reg.operand(), mem(reg.bits(), 0x7856_3412)];
            if store {
                args.reverse();
            }
            let opcode = 0xa0 + u8::from(reg != R::AL) + 2 * u8::from(store);
            let mut raw = vec![0x67, opcode, 0x12, 0x34, 0x56, 0x78];
            if reg == R::EAX {
                raw.insert(0, 0x66);
            }
            let i = select(p, Mov, &args, M::NONE).unwrap();
            assert_eq!(encoded(&i), raw);
            assert_eq!(mov(p, args[0], args[1]), Ok(i));
            assert_eq!(mov_moffs(p, args[0], args[1], 32), Ok(i));
            assert_eq!(mov_moffs(p, args[0], args[1], 16), Err(Error::Range));
            let (j, _) = decode_fields(p, &raw, 0, true).unwrap();
            assert_eq!(j.operands(), args);
            assert_eq!(exact(&j, &args), Ok(i));
        }
    }
}

#[test]
fn explicit_width_and_range_are_checked() {
    let p = mode(16);
    let add = |p, w, a, flags| select(p, Add, &[mem(w, a), R::gpr(1, w).unwrap().operand()], flags);
    for (a, mods) in [
        (0xffff, 0),
        (0x1_0000, ADDR_OVERRIDE),
        (0xffff_ffff, ADDR_OVERRIDE),
    ] {
        assert_eq!(add(p, 16, a, M::NONE).unwrap().modifiers, mods);
        assert_eq!(add(p, 32, a, M::NONE).unwrap().modifiers, mods);
    }
    assert_eq!(add(p, 16, 0x1_0000_0000, M::NONE), Err(Error::Range));
    assert_eq!(
        add(mode(32), 32, 0x1_0000, M::ADDRESS_OVERRIDE),
        Err(Error::Range)
    );
    let native = add(p, 16, 0xffff, M::NONE).unwrap();
    let large = [mem(16, 0x1_0000), R::CX.operand()];
    assert_eq!(exact(&native, &large), Err(Error::Range));
    assert_eq!(from_code(p, native.code, 0, &large), Err(Error::Range));
    assert!(add(p.with_extensions_2(EARLY_JCC), 16, 0x1_0000, M::NONE).is_err());
    let prefixed = add(mode(32), 32, 0x1234, M::FS | M::ADDRESS_OVERRIDE).unwrap();
    assert_eq!(prefixed.modifiers, 0x6400 | ADDR_OVERRIDE);
    assert_eq!(encoded(&prefixed), [0x64, 0x67, 0x01, 0x0e, 0x34, 0x12]);
    let based = [Operand::Mem(R::BX.memory(0, 16)), R::AX.operand()];
    assert_eq!(
        select(p, Add, &based, M::ADDRESS_OVERRIDE),
        Err(Error::Operand)
    );
    assert_eq!(
        select(
            p,
            Add,
            &[R::AX.operand(), R::BX.operand()],
            M::ADDRESS_OVERRIDE
        ),
        Err(Error::Operand)
    );
    assert_eq!(
        encoded(&add(DEFAULT, 32, 0x1234, M::ADDRESS_OVERRIDE).unwrap()),
        [0x67, 1, 0x0c, 0x25, 0x34, 0x12, 0, 0]
    );
}
