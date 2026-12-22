//! LLVM MC 21.1, unified syntax and -triple=armv8a or -triple=thumbv8a.
//! PC-relative targets below are resolved for address 0x1000.
use varcha_arm::*;
#[cfg(feature = "encode")]
use varcha_core::Operand::Imm;
use varcha_core::{Error, Flow, Instruction, Profile, State};

fn bytes(p: Profile, word: u32) -> ([u8; 4], usize) {
    let len = if p.mode == 16 && word <= 65535 { 2 } else { 4 };
    let raw = if p.mode == 16 && len == 4 {
        word.rotate_left(16)
    } else {
        word
    };
    let mut b = raw.to_le_bytes();
    if p.options & BIG_ENDIAN != 0 {
        for part in b.chunks_mut(if p.mode == 16 { 2 } else { 4 }) {
            part.reverse()
        }
    }
    (b, len)
}
fn read(p: Profile, raw: &[u8]) -> Instruction<'_> {
    decode(p, raw, 0x1000, State::default(), true)
        .unwrap_or_else(|e| panic!("{raw:02x?} {e:?}"))
        .0
}

fn vectors(p: Profile, words: &[(u32, &str)]) {
    for &(w, _text) in words {
        for profile in [p, p.with_options(BIG_ENDIAN)] {
            let (raw, n) = bytes(profile, w);
            let i = read(profile, &raw[..n]);
            assert_eq!(i.bytes, &raw[..n]);
            for k in 0..n {
                assert!(matches!(
                    decode(profile, &raw[..k], 0x1000, State::default(), false),
                    Err(Error::NeedMore(_))
                ));
            }
            #[cfg(feature = "encode")]
            {
                let mut out = [0xcc; 4];
                assert_eq!(
                    encode(&i, i.ip, &mut out[..n - 1]),
                    Err(Error::Capacity(n)),
                    "{i:?}"
                );
                assert_eq!(out, [0xcc; 4]);
                assert_eq!(encode(&i, i.ip, &mut out), Ok(n));
                assert_eq!(&out[..n], i.bytes);
            }
            #[cfg(feature = "format")]
            {
                let mut text = String::new();
                format(&i, Default::default(), &mut text).unwrap();
                assert_eq!(text, _text, "{w:08x}");
            }
        }
    }
}

#[test]
fn arm_examples() {
    vectors(
        A32,
        &[
            (0xe0110392, "muls r1, r2, r3"),
            (0xe0214392, "mla r1, r2, r3, r4"),
            (0xe0614392, "mls r1, r2, r3, r4"),
            (0xe0421493, "umaal r1, r2, r3, r4"),
            (0xe0921493, "umulls r1, r2, r3, r4"),
            (0xe0e21493, "smlal r1, r2, r3, r4"),
            (0xe711f312, "sdiv r1, r2, r3"),
            (0xe731f312, "udiv r1, r2, r3"),
            (0xe16f1f12, "clz r1, r2"),
            (0xe6ff1f32, "rbit r1, r2"),
            (0xe6bf1f32, "rev r1, r2"),
            (0xe6bf1fb2, "rev16 r1, r2"),
            (0xe6ff1fb2, "revsh r1, r2"),
            (0xe7cb1292, "bfi r1, r2, #5, #7"),
            (0xe7cb129f, "bfc r1, #5, #7"),
            (0xe7a612d2, "sbfx r1, r2, #5, #7"),
            (0xe7e612d2, "ubfx r1, r2, #5, #7"),
            (0xe6af1472, "sxtb r1, r2, ror #8"),
            (0xe6b21873, "sxtah r1, r2, r3, ror #16"),
            (0xe6cf1072, "uxtb16 r1, r2"),
            (0xe6f21c73, "uxtah r1, r2, r3, ror #24"),
            (0xe11210f3, "ldrsh r1, [r2, -r3]"),
            (0xe16214be, "strh r1, [r2, #-78]!"),
            (0xe1c423d4, "ldrd r2, r3, [r4, #52]"),
            (0xe08420f5, "strd r2, r3, [r4], r5"),
            (0xa0921023, "addsge r1, r2, r3, lsr #32"),
            (0x11520063, "cmpne r2, r3, rrx"),
            (0x00121473, "andseq r1, r2, r3, ror r4"),
            (0xe1a01062, "rrx r1, r2"),
            (0xe1b01022, "lsrs r1, r2, #32"),
            (0xe0b21433, "adcs r1, r2, r3, lsr r4"),
            (0xe1d21453, "bics r1, r2, r3, asr r4"),
            (0xef000010, "svc #16"),
            (0xe1200177, "bkpt #23"),
            (0xe7121043, "ldr r1, [r2, -r3, asr #32]"),
            (0xe7e21063, "strb r1, [r2, r3, rrx]!"),
            (0xe6121100, "ldr r1, [r2], -r0, lsl #2"),
            (0xe92d4058, "push {r3, r4, r6, lr}"),
            (0x18bd8058, "popne {r3, r4, r6, pc}"),
            (0xe921002c, "stmdb r1!, {r2, r3, r5}"),
            (0xe9b40006, "ldmib r4!, {r1, r2}"),
            (0xe15f12f2, "ldrsh r1, 0xfe6"),
            (0xe1cf28d0, "ldrd r2, r3, 0x1088"),
            (0xe19210b0, "ldrh r1, [r2, r0]"),
            (0xe09210d3, "ldrsb r1, [r2], r3"),
            (0xe28f100c, "adr r1, 0x1014"),
            (0xe24f100c, "adr r1, 0xffc"),
        ],
    );
}

#[test]
fn thumb_examples() {
    vectors(
        THUMB,
        &[
            (0x07d1, "lsls r1, r2, #31"),
            (0x0811, "lsrs r1, r2, #32"),
            (0x1011, "asrs r1, r2, #32"),
            (0x18d1, "adds r1, r2, r3"),
            (0x1fd1, "subs r1, r2, #7"),
            (0x4251, "rsbs r1, r2, #0"),
            (0x4351, "muls r1, r2, r1"),
            (0xeb4271f3, "adc.w r1, r2, r3, ror #31"),
            (0xea4f61f2, "ror.w r1, r2, #27"),
            (0xea5f0132, "rrxs r1, r2"),
            (0xea620103, "orn r1, r2, r3"),
            (0xe92d4106, "push.w {r1, r2, r8, lr}"),
            (0xe8bd8106, "pop.w {r1, r2, r8, pc}"),
            (0xe921002c, "stmdb r1!, {r2, r3, r5}"),
            (0xca12, "ldm r2!, {r1, r4}"),
            (0xf8021023, "strb.w r1, [r2, r3, lsl #2]"),
            (0xf9b212bc, "ldrsh.w r1, [r2, #700]"),
            (0xf8121d03, "ldrb r1, [r2, #-3]!"),
            (0xf8221b04, "strh r1, [r2], #4"),
            (0xf8d2112c, "ldr.w r1, [r2, #300]"),
            (0xb989, "cbnz r1, 0x1026"),
            (0xb005, "add sp, #20"),
            (0xa90b, "add r1, sp, #44"),
            (0xb2d1, "uxtb r1, r2"),
            (0xbad1, "revsh r1, r2"),
            (0xf0408080, "bne.w 0x1104"),
            (0xf47faf38, "bne.w 0xe74"),
            (0xf85f1200, "ldr.w r1, 0xe04"),
            (0xca0c, "ldm r2, {r2, r3}"),
        ],
    );
}

#[test]
fn predicates_effects_and_context() {
    let effects = |w: u32| read(A32, &w.to_le_bytes()).effects;
    let e = effects(0x00121473);
    assert_eq!(
        (e.read, e.written, e.reads, e.writes),
        (ZF | CF, NF | ZF | CF, 22, 1)
    );
    assert_eq!(effects(0xe3b01102).set, CF);
    assert_eq!(effects(0xe3b01101).cleared, CF);
    assert_eq!(effects(0xe1a01062).read, CF);
    assert_eq!(effects(0xe7e21063).read, CF);
    assert_eq!(effects(0xe0421493).reads, 15);
    assert_eq!(effects(0xe0921493).writes, 3);
    assert_eq!(effects(0xe0921493).written, NF | ZF);
    assert_eq!(effects(0xe7cb129f).reads, 1);
    assert_eq!(effects(0xe7cb1292).reads, 3);
    assert_eq!(read(A32, &0x18bd8058u32.to_le_bytes()).flow, Flow::Return);
    let s = State { a: 0x0c, b: 0 };
    let b = 0x18d1u16.to_le_bytes();
    let (a, t) = decode(THUMB, &b, 0, s, true).unwrap();
    assert_eq!(
        (a.mnemonic, a.effects.read, a.effects.written),
        ("add", ZF, 0)
    );
    let wide = bytes(THUMB, 0xeb120103).0;
    let (b, next) = decode(THUMB, &wide, 2, t, true).unwrap();
    assert_eq!(
        (condition(&b), b.effects.written, next),
        (Some(1), NZCV, State::default())
    );
    for word in [0xb989, 0xe8bd8106, 0xf0408080, 0x0011] {
        let (raw, len) = bytes(THUMB, word);
        assert_eq!(decode(THUMB, &raw[..len], 0, s, true), Err(Error::Context));
    }
}

#[test]
#[cfg(feature = "asm")]
fn checked_data() {
    let form = A32Data {
        op: A32Op::And,
        set_flags: true,
        rd: Some(1),
        rn: Some(2),
        rhs: A32Rhs::ByRegister(3, Shift32::Ror, 4),
    };
    let i = form.assemble(A32, 0, Condition32::Eq).unwrap();
    let mut out = [0; 4];
    encode(&i, 0, &mut out).unwrap();
    assert_eq!(out, 0x00121473u32.to_le_bytes());
    let j = recondition(&i, Condition32::Ge).unwrap();
    assert_eq!(j.effects.read, CF | NF | VF);
    let mov = A32Data {
        op: A32Op::Mov,
        rn: None,
        rhs: A32Rhs::Immediate(0x80000000),
        ..form
    };
    let k = mov.assemble(A32, 0, Condition32::Al).unwrap();
    assert_eq!(k.effects.set, CF);
    assert_eq!(
        form.assemble(THUMB, 0, Condition32::Eq),
        Err(Error::Profile)
    );
    for rhs in [
        A32Rhs::Immediate(0x12345678),
        A32Rhs::Shifted(3, Shift32::Lsr, 0),
        A32Rhs::ByRegister(3, Shift32::Ror, 15),
        A32Rhs::Reg(16),
    ] {
        assert!(
            A32Data { rhs, ..form }
                .assemble(A32, 0, Condition32::Eq)
                .is_err()
        );
    }
}

#[test]
#[cfg(feature = "encode")]
fn targets_edits_and_rejection() {
    for (p, w) in [
        (A32, 0xe28f100c),
        (A32, 0xe15f12f2),
        (A32, 0xe1cf28d0),
        (THUMB, 0xf0408080),
        (THUMB, 0xf85f1200),
        (THUMB, 0xb989),
        (THUMB, 0xa011),
    ] {
        let (raw, n) = bytes(p, w);
        let i = read(p, &raw[..n]);
        let mut out = [0xcc; 4];
        encode(&i, 0x100c, &mut out).unwrap();
        let j = decode(p, &out[..n], 0x100c, State::default(), true)
            .unwrap()
            .0;
        assert_eq!(i.operands, j.operands);
        assert_eq!(encode(&i, 0x120034, &mut []), Err(Error::Range), "{i:?}");
    }
    for w in [
        0xe0922493u32,
        0xe7c11292,
        0xe1c413d4,
        0xe8b10002,
        0xe92d0000,
        0xe1b0ff12,
    ] {
        assert!(
            decode(A32, &w.to_le_bytes(), 0, State::default(), true).is_err(),
            "{w:08x}"
        );
    }
    let raw = 0xe7cb1292u32.to_le_bytes();
    let mut i = read(A32, &raw);
    i.operands[3] = Imm(27);
    let mut out = [0xcc; 4];
    encode(&i, i.ip, &mut out).unwrap();
    assert_eq!(out, 0xe7df1292u32.to_le_bytes());
    i.operands[3] = Imm(u32::MAX.into());
    assert_eq!(encode(&i, i.ip, &mut out), Err(Error::Range));
    assert_eq!(out, 0xe7df1292u32.to_le_bytes());
}

#[test]
fn pc_as_an_input_and_as_an_address() {
    for (p, w) in [
        (A32, 0xe00f_1082), // AND r1, pc, r2, LSL #1
        (A32, 0xe1a0_200f), // MOV r2, pc
        (A32, 0xe35f_0003), // CMP pc, #3
        (A32, 0xe79f_2004), // LDR r2, [pc, r4]
        (A32, 0xe18f_10b2), // STRH r1, [pc, r2]
        (THUMB, 0x44f7),    // ADD pc, lr
        (THUMB, 0x44fd),    // ADD sp, pc
        (THUMB, 0x46ff),    // MOV pc, pc
    ] {
        for profile in [p, p.with_options(BIG_ENDIAN)] {
            let (raw, n) = bytes(profile, w);
            let i = read(profile, &raw[..n]);
            assert_eq!(check_move(&i), Err(Error::Context), "{i:?}");
            assert_eq!(
                i.flow,
                if matches!(w, 0x44f7 | 0x46ff) {
                    Flow::Indirect
                } else {
                    Flow::Next
                }
            );
            #[cfg(feature = "encode")]
            {
                let mut out = [0xca; 4];
                assert_eq!(encode(&i, 0x1004, &mut out), Err(Error::Context));
                assert_eq!(out, [0xca; 4]);
                assert_eq!(encode(&i, 0x1000, &mut out), Ok(n));
                assert_eq!(&out[..n], &raw[..n]);
            }
        }
    }
    let raw = 0xe5cf_0004u32.to_le_bytes();
    let i = read(A32, &raw);
    let varcha_core::Operand::Mem(m) = i.operands[1] else {
        panic!()
    };
    assert_eq!(m.target, Some(0x100c));
    assert_eq!(check_move(&i), Ok(()));
    #[cfg(feature = "encode")]
    {
        let mut out = [0; 4];
        encode(&i, 0x1008, &mut out).unwrap();
        assert_eq!(u32::from_le_bytes(out), 0xe54f_0004);
        let mut group = [0xca; 4];
        let it = read(THUMB, &[8, 0xbf]);
        let mov = decode(THUMB, &[0x78, 0x46], 0x1002, State { a: 8, b: 0 }, true)
            .unwrap()
            .0;
        assert_eq!(
            encode_group(&[it, mov], 0x2000, &mut group),
            Err(Error::Context)
        );
        assert_eq!(group, [0xca; 4]);
    }
}

#[cfg(feature = "asm")]
#[test]
fn typed_pc_source() {
    let form = A32Data {
        op: A32Op::And,
        set_flags: false,
        rd: Some(1),
        rn: Some(15),
        rhs: A32Rhs::Shifted(2, Shift32::Lsl, 1),
    };
    let i = form.assemble(A32, 0x1000, Condition32::Al).unwrap();
    let mut out = [0; 4];
    encode(&i, 0x1000, &mut out).unwrap();
    assert_eq!(u32::from_le_bytes(out), 0xe00f_1082);
    for rhs in [
        A32Rhs::ByRegister(2, Shift32::Ror, 3),
        A32Rhs::ByRegister(15, Shift32::Lsl, 1),
    ] {
        assert!(
            A32Data { rhs, ..form }
                .assemble(A32, 0x1000, Condition32::Al)
                .is_err()
        );
    }
}

#[cfg(feature = "format")]
#[test]
fn a32_adr_wrapping_immediate_renders_explicit_add_sub() {
    let cases: [(u32, &str); 9] = [
        (0x228fc17b, "addhs r12, pc, #3221225502"),
        (0x728f7371, "addvc r7, pc, #3288334337"),
        (0x324fc28c, "sublo r12, pc, #140, #4"),
        (0x528f22bc, "addpl r2, pc, #188, #4"),
        (0xb28f82fd, "addlt r8, pc, #3489660943"),
        (0x728fc166, "addvc r12, pc, #2147483673"),
        (0x728f9367, "addvc r9, pc, #2617245697"),
        (0xd28f11d7, "addle r1, pc, #3221225525"),
        (0x228f41f3, "addhs r4, pc, #3221225532"),
    ];
    for (word, expected) in cases {
        let bytes = word.to_le_bytes();
        let (i, _) = decode(A32, &bytes, 0, State::default(), true).unwrap();
        let mut out = [0; 4];
        assert_eq!(encode(&i, 0, &mut out).unwrap(), 4);
        assert_eq!(out, bytes);
        let mut text = String::new();
        format(&i, varcha_core::Syntax::Default, &mut text).unwrap();
        assert_eq!(text, expected);
    }
}
