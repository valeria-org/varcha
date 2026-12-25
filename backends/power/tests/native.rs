use varcha_core::{Error, Flow, Instruction, Operand::*, Profile, State};
use varcha_power::*;
fn one(p: Profile, b: &[u8]) -> Instruction<'_> {
    let s = State::default();
    let i = decode(p, b, 0x1000, s, true).unwrap().0;
    for k in 0..b.len() {
        assert!(matches!(
            decode(p, &b[..k], 0x1000, s, false),
            Err(Error::NeedMore(_))
        ));
        assert_eq!(decode(p, &b[..k], 0x1000, s, true), Err(Error::Truncated));
    }
    #[cfg(feature = "encode")]
    {
        let mut buf = [0; 8];
        assert_eq!(encode(&i, i.ip, &mut []), Err(Error::Capacity(b.len())));
        let n = encode(&i, i.ip, &mut buf).unwrap();
        assert_eq!(&buf[..n], b);
    }
    i
}
#[test]
fn branch_registers_and_updates() {
    let i = one(PPC64, &[0x4e, 0x80, 0, 0x20]);
    assert_eq!(i.flow, Flow::Return);
    assert_eq!(i.modifiers, READ_LR);
    let i = one(PPC64, &[0x42, 0, 0, 8]);
    assert_eq!(i.modifiers, READ_CTR | WRITE_CTR);
    assert_eq!(i.operands[2], Target(0x1008));
    let i = one(PPC64, &[0x7c, 0x85, 0x30, 0x15]);
    assert_eq!(i.mnemonic, "addc.");
    assert_eq!(i.effects.written, CR0);
    assert_ne!(i.modifiers & WRITE_XER, 0);
    for w in [
        0x7c0802a6u32,
        0x7c6903a6,
        0xe8820008,
        0xf8620008,
        0xe8610001,
        0x4e800420,
        0x38600001,
        0x5464063e,
    ] {
        one(PPC64, &w.to_be_bytes());
        one(PPC64.with_options(LITTLE_ENDIAN), &w.to_le_bytes());
    }
}
#[test]
fn profile_collision() {
    let b = [0x48, 0, 0, 0];
    assert_eq!(one(PPC32, &b).mnemonic, "b");
    let i = one(PPC32.with_options(VLE), &b[..2]);
    assert_eq!(i.mnemonic, "se_li");
    assert_eq!(i.operands(), &[Reg(0), Imm(0)]);
    let p = PPC32.with_options(VLE);
    for b in [
        [0xe8, 2],
        [0xe9, 0x80],
        [0, 4],
        [0x44, 0],
        [0xc1, 0x13],
        [0x4f, 0xff],
    ] {
        one(p, &b);
    }
    assert_eq!(one(p, &[0x78, 0, 0, 9]).mnemonic, "e_bl");
    one(p, &[0x50, 0x61, 0, 0x10]);
    assert_eq!(
        decode(PPC64.with_options(VLE), &b, 0, State::default(), true),
        Err(Error::Profile)
    );
}
#[test]
fn prefix_is_indivisible() {
    let p = PPC64.with_options(POWER10);
    for b in [
        [6, 0, 0, 0, 0x38, 0x60, 0, 0],
        [4, 0, 0, 0, 0xe4, 0x61, 0, 64],
        [4, 3, 255, 255, 0xf4, 0x61, 255, 192],
        [6, 16, 0, 0, 0x80, 0x60, 0, 16],
    ] {
        let i = one(p, &b);
        assert_ne!(i.modifiers & PREFIXED, 0);
        let mut little = b;
        little[..4].reverse();
        little[4..].reverse();
        assert_eq!(
            one(PPC64.with_options(POWER10 | LITTLE_ENDIAN), &little).operands,
            i.operands
        );
        assert_eq!(
            decode(p, &b, 60, State::default(), true),
            Err(Error::Alignment)
        );
        assert_eq!(
            decode(PPC64, &b, 0, State::default(), true),
            Err(Error::Unsupported)
        );
    }
    let i = one(p, &[6, 16, 0, 0, 0x38, 0x60, 0, 4]);
    assert_eq!(i.operands[2], Target(0x1004));
    #[cfg(feature = "encode")]
    {
        let mut out = [0; 8];
        encode(&i, 0x2000, &mut out).unwrap();
        assert_eq!(
            decode(p, &out, 0x2000, State::default(), true)
                .unwrap()
                .0
                .operands,
            i.operands
        );
        assert_eq!(encode(&i, 60, &mut out), Err(Error::Alignment));
    }
}
#[cfg(feature = "asm")]
#[test]
fn typed_branch_edits() {
    for absolute in [false, true] {
        let mut i = branch(PPC64, 0x1000, 0x1010, absolute, true).unwrap();
        i.operands[0] = Target(0x1040);
        let mut out = [0; 4];
        encode(&i, 0x1020, &mut out).unwrap();
        assert_eq!(
            u32::from_be_bytes(out),
            if absolute { 0x48001043 } else { 0x48000021 }
        );
        i.operands[0] = Target(0x80000000);
        assert_eq!(encode(&i, i.ip, &mut []), Err(Error::Range))
    }
}
#[cfg(feature = "format")]
#[test]
fn alias_is_presentation_only() {
    let i = one(PPC64, &[0x38, 0x60, 0, 1]);
    let mut a = String::new();
    let mut b = String::new();
    format_aliases(&i, true, &mut a).unwrap();
    format_aliases(&i, false, &mut b).unwrap();
    assert_eq!(a, "li r3, 1");
    assert_eq!(b, "addi r3, 0, 1");
    assert_eq!(i.mnemonic, "addi")
}
#[cfg(feature = "encode")]
#[test]
fn supported_words_rebuild() {
    let mut x = 0x9ca5_cafe_u64;
    for p in [
        PPC32,
        PPC64,
        PPC64.with_options(POWER10 | LITTLE_ENDIAN),
        PPC32.with_options(VLE),
    ] {
        for _ in 0..40_000 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let bytes = x.to_be_bytes();
            if let Ok((i, _)) = decode(p, &bytes, 0, State::default(), true) {
                let mut out = [0; 8];
                if !i.available {
                    // Structurally retained fields never get ordinary effects.
                    if system::Op::of(&i).is_some() {
                        assert!(matches!(
                            i.mnemonic,
                            "mfspr" | "mtspr" | "dcbf" | "slbia" | "wait"
                        ));
                        assert!(system::info(&i).is_none());
                        assert_eq!(i.effects, Default::default());
                    } else {
                        assert_ne!(i.modifiers & ATOMIC_MEMORY, 0);
                        assert!(integer::atomic_info(&i).is_none());
                    }
                    assert_eq!(i.bytes, &bytes[..4]);
                    assert_eq!(encode(&i, 0, &mut out), Err(Error::Profile));
                    continue;
                }
                let n = encode(&i, 0, &mut out).unwrap_or_else(|e| panic!("{i:?} {e:?}"));
                assert_eq!(&out[..n], i.bytes, "{i:?}")
            }
        }
    }
}
