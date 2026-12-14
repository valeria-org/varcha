//! LLVM MC 21.1.0 examples and AArch32 operand, APSR and grouping rules.
use varcha_arm::{
    media::{GE, Op, Q},
    *,
};
use varcha_core::{
    Error, Flow,
    Operand::{Imm, Reg},
    Profile, State,
};

fn raw(p: Profile, word: u32) -> [u8; 4] {
    if p.options & BIG_ENDIAN != 0 {
        word.to_be_bytes()
    } else if p.mode == 16 {
        word.rotate_left(16).to_le_bytes()
    } else {
        word.to_le_bytes()
    }
}

#[test]
fn words_effects_and_truncation() {
    for (p, w, name, inputs, outputs, flags_in, flags_out) in [
        (A32, 0x11031052, "qadd", 6, 1, Q | ZF, Q),
        (A32, 0xe108bae9, "smlatt", 14, 1, Q, Q),
        (A32, 0xe6a61052, "ssat", 4, 1, Q, Q),
        (A32, 0xe7432534, "smlaldx", 15, 3, 0, 0),
        (A32, 0xe6121f13, "sadd16", 6, 1, 0, GE),
        (A32, 0xe6221f13, "qadd16", 6, 1, 0, 0),
        (A32, 0xe6321f13, "shadd16", 6, 1, 0, 0),
        (A32, 0xe6821fb3, "sel", 6, 1, GE, 0),
        (A32, 0xe7814312, "usada8", 14, 1, 0, 0),
        (A32, 0xe6821053, "pkhtb", 6, 1, 0, 0),
        (THUMB, 0xfa92f103, "sadd16", 6, 1, 0, GE),
        (THUMB, 0xf3220106, "ssat16", 4, 1, Q, Q),
        (THUMB, 0xfbc423d5, "smlaldx", 15, 3, 0, 0),
        (THUMB, 0xf36f21d7, "bfc", 1, 1, 0, 0),
        (THUMB, 0xfa12f103, "lsls", 6, 1, CF, NF | ZF | CF),
        (THUMB, 0xf30211c6, "ssat", 4, 1, Q, Q),
        (THUMB, 0xfb224803, "smlad", 14, 1, Q, Q),
        (THUMB, 0xfb22f803, "smuad", 6, 1, Q, Q),
        (THUMB, 0xfb42f803, "smusd", 6, 1, 0, 0),
        (THUMB, 0xfa95f3a5, "rbit", 2, 1, 0, 0),
        (THUMB, 0xf7f0a4d2, "udf", 0, 0, 0, 0),
        (THUMB, 0xfaa2f183, "sel", 6, 1, GE, 0),
        (THUMB, 0xfb724103, "usada8", 14, 1, 0, 0),
        (THUMB, 0xeac20123, "pkhtb", 6, 1, 0, 0),
    ] {
        for p in [p, p.with_options(BIG_ENDIAN)] {
            let bytes = raw(p, w);
            let i = decode(p, &bytes, 0, State::default(), true).unwrap().0;
            assert_eq!(Op::of(&i), Op::named(name), "{i:?}");
            assert_eq!((i.effects.reads, i.effects.writes), (inputs, outputs));
            assert_eq!((i.effects.read, i.effects.written), (flags_in, flags_out));
            assert_eq!(
                i.flow,
                if name == "udf" {
                    Flow::Trap
                } else {
                    Flow::Next
                }
            );
            for n in 0..4 {
                assert!(matches!(
                    decode(p, &bytes[..n], 0, State::default(), false),
                    Err(Error::NeedMore(_))
                ));
                assert!(matches!(
                    decode(p, &bytes[..n], 0, State::default(), true),
                    Err(Error::Truncated)
                ));
            }
            #[cfg(feature = "encode")]
            {
                let mut out = [0xa5; 4];
                assert_eq!(encode(&i, 0, &mut out[..3]), Err(Error::Capacity(4)));
                assert_eq!(out, [0xa5; 4]);
                assert_eq!(encode(&i, 0, &mut out), Ok(4));
                assert_eq!(out, bytes);
            }
        }
    }
}

#[test]
fn profile_and_invalid_encodings() {
    let m = THUMB.with_options(M_PROFILE);
    let rich = THUMB.with_options(M_PROFILE | MVE);
    for (p, w) in [
        (A32, 0xe612ff13),   // PC destination
        (A32, 0xe6121e13),   // reserved fixed field
        (A32, 0xe6121fb3),   // reserved parallel opcode
        (A32, 0xe7433534),   // RdLo == RdHi
        (A32, 0x17f000f0),   // UDF requires AL
        (THUMB, 0xfa95f3a4), // duplicated Rm does not match
        (THUMB, 0xf3220116), // SSAT16 reserved bit
        (THUMB, 0xf36271c0), // msb less than lsb
        (THUMB, 0xf34271c1), // lsb 31 + width 2
        (THUMB, 0xfbc433d5),
        (THUMB, 0xfb62f803), // SMMLS has no non-accumulating alias
        (m, 0xfa92fd03),     // SP on M-profile
        (rich, 0xfb72d103),
    ] {
        assert!(
            decode(p, &raw(p, w), 0, State::default(), true).is_err(),
            "{w:08x}"
        );
    }
    let bytes = raw(THUMB, 0xfa92fd03);
    assert_eq!(
        decode(THUMB, &bytes, 0, State::default(), true)
            .unwrap()
            .0
            .operands[0],
        Reg(13)
    );
    let bytes = raw(THUMB, 0xfa92f103);
    let dsp = THUMB.with_options(M_PROFILE | DSP);
    assert!(
        decode(dsp, &bytes, 0, State::default(), true)
            .unwrap()
            .0
            .available
    );
    for base in [A64, A32, THUMB] {
        assert_eq!(check_profile(base.with_options(DSP)), Err(Error::Profile));
    }
    let vpst = raw(THUMB, 0xfe710f4d);
    assert!(decode(dsp, &vpst, 0, State::default(), true).is_err());
    assert!(decode(rich, &vpst, 0, State::default(), true).is_ok());
    assert!(
        !decode(m, &bytes, 0, State::default(), true)
            .unwrap()
            .0
            .available
    );
    assert!(
        decode(rich, &bytes, 0, State::default(), true)
            .unwrap()
            .0
            .available
    );
    assert_eq!(
        decode(rich, &bytes, 0, State { a: 0, b: 8 }, true),
        Err(Error::Context)
    );
    let bytes = raw(THUMB, 0xf30211c6);
    let sat = decode(m, &bytes, 0, State::default(), true).unwrap().0;
    assert!(sat.available);
    assert_eq!(sat.operands, [Reg(1), Imm(7), Reg(2), Imm(0), Imm(7)]);
}

#[test]
#[cfg(feature = "asm")]
fn edits_conditions_and_groups() {
    use Condition32::*;
    use media::Args::*;
    let sat = Op::named("ssat").unwrap();
    let args = Saturate(1, 7, 2, Shift32::Asr, 32);
    let mut i = sat.assemble(A32, 0, Al, args).unwrap();
    assert_eq!(recondition(&i, Hi).unwrap().effects.read, Q | ZF | CF);
    assert_eq!(sat.assemble(THUMB, 0, Al, args), Err(Error::Range));
    assert_eq!(sat.assemble(A64, 0, Al, args), Err(Error::Profile));
    assert_eq!(
        sat.assemble(A32, 0, Al, Binary(1, 2, 3)),
        Err(Error::Operand)
    );
    for args in [
        Saturate(1, 0, 2, Shift32::Lsl, 0),
        Saturate(1, 33, 2, Shift32::Lsl, 0),
        Saturate(1, 7, 2, Shift32::Ror, 4),
        Saturate(1, 7, 2, Shift32::Asr, 0),
        Saturate(1, 7, 2, Shift32::Lsl, 32),
        Saturate(15, 7, 2, Shift32::Lsl, 0),
    ] {
        assert!(sat.assemble(A32, 0, Al, args).is_err());
    }
    let mut bytes = [0; 4];
    i.operands[1] = Imm(8);
    assert_eq!(encode(&i, 0, &mut bytes), Ok(4));
    assert_eq!(bytes, raw(A32, 0xe6a71052));
    for (slot, arg) in [
        (1, Imm(u64::MAX)),
        (2, Reg(15)),
        (2, Reg(33)),
        (3, Imm(1)),
        (4, Imm(0)),
    ] {
        let mut bad = i;
        bad.operands[slot] = arg;
        let mut out = [0xa5; 4];
        assert!(encode(&bad, 0, &mut out).is_err());
        assert_eq!(out, [0xa5; 4]);
    }
    for (name, args) in [
        ("pkhtb", Pack(0, 1, 2, 0)),
        ("pkhbt", Pack(0, 1, 2, 32)),
        ("bfi", Bitfield(1, Some(2), 31, 2)),
        ("bfc", Bitfield(1, None, 0, 0)),
        ("sxth", Extend(1, None, 2, 7)),
        ("smlald", Long(0, 0, 1, 2)),
        ("smlad", Accumulate(1, 2, 3, 15)),
        ("ssat16", Saturate16(0, 17, 1)),
    ] {
        for p in [A32, THUMB] {
            assert!(Op::named(name).unwrap().assemble(p, 0, Al, args).is_err());
        }
    }
    let (it, first) = decode(THUMB, &[0x0c, 0xbf], 0, State::default(), true).unwrap();
    let add = Op::named("sadd16")
        .unwrap()
        .in_it(THUMB, 2, first, Binary(1, 2, 3))
        .unwrap();
    assert_eq!(condition(&add), Some(0));
    assert_eq!(add.effects.read, ZF);
    assert_eq!(encode(&add, 2, &mut bytes), Ok(4));
    let second = decode(THUMB, &bytes, 2, first, true).unwrap().1;
    let select = Op::named("sel")
        .unwrap()
        .in_it(THUMB, 6, second, Binary(1, 2, 3))
        .unwrap();
    assert_eq!(condition(&select), Some(1));
    assert_eq!(select.effects.read, ZF | GE);
    let mut moved = [0; 10];
    assert_eq!(encode_group(&[it, add, select], 0x40, &mut moved), Ok(10));
    assert_eq!(
        moved,
        [12, 191, 0x92, 0xfa, 3, 0xf1, 0xa2, 0xfa, 0x83, 0xf1]
    );
    assert_eq!(encode(&select, 0x46, &mut bytes), Err(Error::Context));
}
