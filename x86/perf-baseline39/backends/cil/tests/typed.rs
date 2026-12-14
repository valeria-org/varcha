#![cfg(feature = "asm")]
use std::collections::BTreeSet;
use varcha_cil::{DEFAULT, RAW_PREFIXES, STATIC_VIRTUAL, asm::*, decode, encode, switch_targets};
use varcha_core::{Error, Instruction, State};

fn roundtrip(i: Instruction<'_>) {
    let n = usize::try_from(i.advance).unwrap();
    let mut bytes = vec![0; n];
    assert_eq!(encode(&i, i.ip, &mut bytes), Ok(n), "{}", i.mnemonic);
    let decoded = decode(i.profile, &bytes, i.ip, State::default(), true)
        .unwrap()
        .0;
    assert_eq!(decoded.operands, i.operands);
    assert_eq!(decoded.code, i.code);
    assert_eq!(decoded.opcode_offset, i.opcode_offset);
}

#[test]
fn typed_forms_cover_ecma_identities() {
    let mut seen = BTreeSet::new();
    let mut record = |i: Instruction<'_>| {
        roundtrip(i);
        seen.insert(i.code);
    };
    use Simple::*;
    for op in [
        Nop,
        Break,
        Ldnull,
        Dup,
        Pop,
        Ret,
        LdindI1,
        LdindU1,
        LdindI2,
        LdindU2,
        LdindI4,
        LdindU4,
        LdindI8,
        LdindI,
        LdindR4,
        LdindR8,
        LdindRef,
        StindRef,
        StindI1,
        StindI2,
        StindI4,
        StindI8,
        StindR4,
        StindR8,
        Add,
        Sub,
        Mul,
        Div,
        DivUn,
        Rem,
        RemUn,
        And,
        Or,
        Xor,
        Shl,
        Shr,
        ShrUn,
        Neg,
        Not,
        ConvI1,
        ConvI2,
        ConvI4,
        ConvI8,
        ConvR4,
        ConvR8,
        ConvU4,
        ConvU8,
        ConvRUn,
        Throw,
        ConvOvfI1Un,
        ConvOvfI2Un,
        ConvOvfI4Un,
        ConvOvfI8Un,
        ConvOvfU1Un,
        ConvOvfU2Un,
        ConvOvfU4Un,
        ConvOvfU8Un,
        ConvOvfIUn,
        ConvOvfUUn,
        Ldlen,
        LdelemI1,
        LdelemU1,
        LdelemI2,
        LdelemU2,
        LdelemI4,
        LdelemU4,
        LdelemI8,
        LdelemI,
        LdelemR4,
        LdelemR8,
        LdelemRef,
        StelemI,
        StelemI1,
        StelemI2,
        StelemI4,
        StelemI8,
        StelemR4,
        StelemR8,
        StelemRef,
        ConvOvfI1,
        ConvOvfU1,
        ConvOvfI2,
        ConvOvfU2,
        ConvOvfI4,
        ConvOvfU4,
        ConvOvfI8,
        ConvOvfU8,
        Ckfinite,
        ConvU2,
        ConvU1,
        ConvI,
        ConvOvfI,
        ConvOvfU,
        AddOvf,
        AddOvfUn,
        MulOvf,
        MulOvfUn,
        SubOvf,
        SubOvfUn,
        Endfinally,
        StindI,
        ConvU,
        Arglist,
        Ceq,
        Cgt,
        CgtUn,
        Clt,
        CltUn,
        Localloc,
        Endfilter,
        Cpblk,
        Initblk,
        Rethrow,
        Refanytype,
    ] {
        let i = simple(DEFAULT, op).unwrap();
        assert_eq!(
            format!("{op:?}").to_lowercase(),
            i.mnemonic.replace('.', "")
        );
        record(i);
    }
    use Reference::*;
    for op in [
        Jmp, Call, Calli, Callvirt, Cpobj, Ldobj, Ldstr, Newobj, Castclass, Isinst, Unbox, Ldfld,
        Ldflda, Stfld, Ldsfld, Ldsflda, Stsfld, Stobj, Box, Newarr, Ldelema, Ldelem, Stelem,
        UnboxAny, Refanyval, Mkrefany, Ldtoken, Ldftn, Ldvirtftn, Initobj, Sizeof,
    ] {
        let tag = match op {
            Jmp | Call | Callvirt | Newobj | Ldftn | Ldvirtftn => 6,
            Ldfld | Ldflda | Stfld | Ldsfld | Ldsflda | Stsfld => 4,
            Calli => 0x11,
            Ldstr => 0x70,
            _ => 2,
        };
        let i = token(DEFAULT, op, tag << 24 | 1).unwrap();
        assert_eq!(
            format!("{op:?}").to_lowercase(),
            i.mnemonic.replace('.', "")
        );
        record(i);
        assert!(token(DEFAULT, op, 0).is_err());
    }
    use Variable::*;
    for op in [Ldarg, Ldarga, Starg, Ldloc, Ldloca, Stloc] {
        for slot in [0, 1, 2, 3, 4, 255, 256, u16::MAX] {
            let i = variable(DEFAULT, op, slot).unwrap();
            let base = format!("{op:?}").to_lowercase();
            let name = match slot {
                0..=3 if matches!(op, Ldarg | Ldloc | Stloc) => format!("{base}.{slot}"),
                0..=255 => format!("{base}.s"),
                _ => base,
            };
            assert_eq!(i.mnemonic, name);
            record(i);
        }
    }
    use Branch::*;
    for op in [
        Br, Brfalse, Brtrue, Beq, Bge, Bgt, Ble, Blt, BneUn, BgeUn, BgtUn, BleUn, BltUn, Leave,
    ] {
        for size in [BranchWidth::Short, BranchWidth::Long] {
            let i = branch(DEFAULT, op, size, 16).unwrap();
            assert_eq!(i.mnemonic.ends_with(".s"), size == BranchWidth::Short);
            assert_eq!(
                i.mnemonic.trim_end_matches(".s").replace('.', ""),
                format!("{op:?}").to_lowercase()
            );
            record(i);
        }
    }
    record(switch(DEFAULT, 0, &[23, 45], &mut [0; 8]).unwrap());
    for x in (-1..=8).chain([-129, -128, 127, 128, i32::MIN, i32::MAX]) {
        let i = constant(DEFAULT, Constant::I4(x)).unwrap();
        assert_eq!(
            i.advance,
            match x {
                -1..=8 => 1,
                -128..=127 => 2,
                _ => 5,
            }
        );
        record(i);
    }
    for value in [
        Constant::I8(i64::MIN),
        Constant::R4(0x7f801234),
        Constant::R8(0xfff0000000000001),
    ] {
        record(constant(DEFAULT, value).unwrap());
    }
    use Prefix::*;
    for op in [
        Unaligned(4),
        Volatile,
        Tail,
        Constrained(0x01000001),
        No(4),
        Readonly,
    ] {
        record(prefix(DEFAULT.with_options(RAW_PREFIXES), op).unwrap());
    }
    assert_eq!(seen.len(), 219);
}

#[test]
fn grouped_storage_and_no_masks() {
    use Prefix::*;
    let mut buf = [0xa5; 8];
    let load = simple(DEFAULT, Simple::LdindI4).unwrap();
    assert_eq!(
        prefixed(load, &[Volatile, Unaligned(2)], &mut buf[..4]),
        Err(Error::Capacity(5))
    );
    assert_eq!(
        prefixed(load, &[Volatile, Volatile], &mut buf),
        Err(Error::Invalid)
    );
    assert_eq!(prefixed(load, &[Unaligned(3)], &mut buf), Err(Error::Range));
    assert_eq!(prefixed(load, &[No(2)], &mut buf), Err(Error::Invalid));
    assert_eq!(buf, [0xa5; 8]);
    roundtrip(prefixed(load, &[Volatile, Unaligned(2)], &mut buf).unwrap());
    assert_eq!(buf, [0xfe, 0x13, 0xfe, 0x12, 2, 0xa5, 0xa5, 0xa5]);
    let call = token(DEFAULT, Reference::Callvirt, 0x06000001).unwrap();
    roundtrip(prefixed(call, &[No(4)], &mut buf).unwrap());
    assert_eq!(prefixed(call, &[No(3)], &mut buf), Err(Error::Invalid));
    roundtrip(prefixed(call, &[Tail, Constrained(0x02000001)], &mut buf).unwrap());
    let function = token(
        DEFAULT.with_options(STATIC_VIRTUAL),
        Reference::Ldftn,
        0x06000001,
    )
    .unwrap();
    roundtrip(prefixed(function, &[Constrained(0x02000001)], &mut buf).unwrap());
    let element = token(DEFAULT, Reference::Ldelema, 0x01000001).unwrap();
    roundtrip(prefixed(element, &[No(7), Readonly], &mut buf).unwrap());
}

#[test]
fn switch_end_is_the_base_even_across_wrap() {
    let ip = u64::MAX - 60;
    let targets: Vec<_> = (0..64).map(|k| ip.wrapping_add(k * 5)).collect();
    let mut buf = [0xaa; 256];
    assert_eq!(
        switch(DEFAULT, ip, &targets, &mut buf[..255]),
        Err(Error::Capacity(256))
    );
    assert_eq!(
        switch(DEFAULT, 0, &[1, 2, u32::MAX as u64], &mut buf),
        Err(Error::Range)
    );
    assert_eq!(buf, [0xaa; 256]);
    let i = switch(DEFAULT, ip, &targets, &mut buf).unwrap();
    assert_eq!(i.advance, 261);
    assert!(switch_targets(&i).unwrap().eq(targets.iter().copied()));
    roundtrip(i);
    let mut moved = [0; 261];
    encode(&i, 0, &mut moved).unwrap();
    let j = decode(DEFAULT, &moved, 0, State::default(), true)
        .unwrap()
        .0;
    assert!(switch_targets(&j).unwrap().eq(targets));
}

#[test]
fn grouped_edits_keep_the_old_span_and_effective_size_separate() {
    use Prefix::*;
    let bytes = [0x6f, 1, 0, 0, 6];
    let base = decode(DEFAULT, &bytes, 0x100, State::default(), true)
        .unwrap()
        .0;
    let group = [Tail, Constrained(0x02000001)];
    let mut buf = [0xaa; 8];
    assert_eq!(
        with_prefixes(&base, &group, &mut buf[..7]),
        Err(Error::Capacity(8))
    );
    assert_eq!(
        with_prefixes(&base, &[Tail, Tail], &mut buf),
        Err(Error::Invalid)
    );
    assert_eq!(buf, [0xaa; 8]);
    let edited = with_prefixes(&base, &group, &mut buf).unwrap();
    assert_eq!(edited.bytes, bytes);
    assert_eq!(
        (edited.ip, edited.advance, edited.opcode_offset),
        (0x100, 13, 8)
    );
    assert!(prefixes(&edited).unwrap().eq(group));
    roundtrip(edited);
    let clear = with_prefixes(&edited, &[], &mut []).unwrap();
    assert_eq!(clear.bytes, bytes);
    assert_eq!((clear.advance, clear.opcode_offset), (5, 0));
    assert_eq!(prefixes(&clear).unwrap().len(), 0);
    roundtrip(clear);
    assert_eq!(
        with_switch_targets(&clear, &[], &mut []),
        Err(Error::Operand)
    );
    for op in group {
        let raw = prefix(DEFAULT.with_options(RAW_PREFIXES), op).unwrap();
        assert!(prefixes(&raw).unwrap().eq([op]));
        assert_eq!(with_prefixes(&raw, &[], &mut []), Err(Error::Profile));
    }
}

#[test]
fn resize_switch_and_validate_current_operands() {
    let bytes = [0x45, 0, 0, 0, 0];
    let base = decode(DEFAULT, &bytes, 0x100, State::default(), true)
        .unwrap()
        .0;
    let mut buf = [0xa5; 256];
    let targets = [0x100; 64];
    assert_eq!(with_prefixes(&base, &[], &mut []), Err(Error::Operand));
    assert_eq!(
        with_switch_targets(&base, &targets, &mut buf[..255]),
        Err(Error::Capacity(256))
    );
    assert_eq!(
        with_switch_targets(&base, &[0x105, 1 << 35], &mut buf),
        Err(Error::Range)
    );
    let mut malformed = base;
    malformed.operands[0] = varcha_core::Operand::Bytes(&[0; 3]);
    assert!(with_switch_targets(&malformed, &targets, &mut buf).is_err());
    assert_eq!(buf, [0xa5; 256]);
    let edited = with_switch_targets(&base, &targets, &mut buf).unwrap();
    assert_eq!(edited.bytes, bytes);
    assert_eq!((edited.ip, edited.advance), (0x100, 261));
    assert!(switch_targets(&edited).unwrap().eq(targets));
    roundtrip(edited);
    let clear = with_switch_targets(&edited, &[], &mut []).unwrap();
    assert_eq!(clear.advance, 5);
    assert_eq!(clear.bytes, bytes);
    assert_eq!(switch_targets(&clear).unwrap().len(), 0);
}

#[test]
fn numeric_selectors_and_unplaced_branches() {
    assert_eq!(simple_code(DEFAULT, 0x02), Err(Error::Operand));
    assert_eq!(simple_code(DEFAULT, 0xfe01), simple(DEFAULT, Simple::Ceq));
    assert_eq!(token_code(DEFAULT, 0xfe16, 0x02000001), Err(Error::Operand));
    let far = branch(DEFAULT, Branch::Br, BranchWidth::Short, 0x20000).unwrap();
    assert_eq!(checked(&far).unwrap().advance, 2);
    assert!(prefixes(&far).unwrap().eq([]));
    assert_eq!(encode(&far, 0, &mut []), Err(Error::Range));
    assert_eq!(encode(&far, 0x1fffe, &mut []), Err(Error::Capacity(2)));
}

#[test]
fn empty_prefix_is_not_an_operand_or_a_switch_sentinel() {
    use varcha_core::Operand;
    let switch = switch(DEFAULT, 128, &[], &mut []).unwrap();
    assert_eq!(switch_targets(&switch).unwrap().len(), 0);
    assert_eq!(encode(&switch, 256, &mut []), Err(Error::Capacity(5)));
    for mut item in [
        simple_code(DEFAULT, 0).unwrap(),
        constant(DEFAULT, Constant::I4(128)).unwrap(),
        decode(DEFAULT, &[0x2a], 1024, State::default(), true)
            .unwrap()
            .0,
        switch,
    ] {
        let slot = item.operands().len();
        item.operands[slot] = Operand::Bytes(&[]);
        let mut dest = [0xcc; 16];
        assert_eq!(checked(&item), Err(Error::Operand));
        assert_eq!(encode(&item, 256, &mut []), Err(Error::Operand));
        assert_eq!(encode(&item, 256, &mut dest), Err(Error::Operand));
        assert_eq!(dest, [0xcc; 16]);
        assert!(matches!(prefixes(&item), Err(Error::Operand)));
        assert!(matches!(switch_targets(&item), Err(Error::Operand)));
    }
}
