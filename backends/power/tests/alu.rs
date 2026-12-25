//! Canonical Power ISA layouts with independently assembled LLVM examples.
use varcha_core::{Error, Instruction, Operand::*, Profile, State};
use varcha_power::{
    integer::{
        self,
        alu::{self, *},
    },
    *,
};

const FULL: Profile = PPC64.with_options(POWER10);

fn one(p: Profile, bytes: &[u8]) -> Instruction<'_> {
    let i = decode(p, bytes, 0x1000, State::default(), true).unwrap().0;
    assert!(i.available);
    assert_eq!(i.advance, 4);
    let op = Op::of(&i).unwrap();
    assert_eq!(op.code(), i.code);
    assert_eq!(Op::select(i.mnemonic), Some(op));
    #[cfg(feature = "encode")]
    {
        let mut out = [0; 4];
        encode(&i, 0x1000, &mut out).unwrap();
        assert_eq!(out, bytes);
    }
    i
}

#[test]
fn arithmetic_and_status_fields() {
    for (word, name, read, write, upper) in [
        (
            0x7d34_0591u32,
            "subfzeo.",
            SO | CA,
            SO | CA | CA32 | OV | OV32,
            false,
        ),
        (
            0x7dcf_05d5,
            "addmeo.",
            SO | CA,
            SO | CA | CA32 | OV | OV32,
            false,
        ),
        (0x7c34_04d1, "nego.", SO, SO | OV | OV32, false),
        (0x7c64_2954, "addex", OV, OV | OV32, false),
        (0x7c64_2894, "addg6s", 0, 0, false),
        (0x7ce8_4817, "mulhwu.", SO, 0, true),
        (0x7d9e_af17, "divweuo.", SO, SO | OV | OV32, true),
        (0x7c22_1f53, "divdeo.", SO, SO | OV | OV32, false),
        (0x7d6c_6a16, "moduw", 0, 0, true),
        (0x7dae_7e12, "modsd", 0, 0, false),
        (0x7c00_0614, "addo", SO, SO | OV | OV32, false),
        (0x7c00_0630, "sraw", 0, CA | CA32, false),
        (0x7c00_0671, "srawi.", SO, CA | CA32, false),
        (0x3400_ffff, "addic.", SO, CA | CA32, false),
    ] {
        let b = word.to_be_bytes();
        let i = one(FULL, &b);
        assert_eq!(i.mnemonic, name);
        let x = info(&i).unwrap();
        assert_eq!((x.xer_read, x.xer_written), (read, write));
        assert_eq!(
            x.result_undefined,
            if upper { 0xffff_ffff_0000_0000 } else { 0 }
        );
        assert_eq!(x.record, name.ends_with('.'));
        assert_eq!(x.overflow_enabled, write & SO != 0);
        assert_eq!(i.modifiers & WRITE_XER != 0, write != 0);
        assert_eq!(i.modifiers & READ_XER != 0, read != 0);
        assert_eq!(i.effects.written, if x.record { CR0 } else { 0 });
        assert_eq!(
            i.effects.undefined,
            if upper && x.record { 0xe000_0000 } else { 0 }
        );
    }
    let bytes = 0x7d9e_af17u32.to_be_bytes();
    let x = one(PPC32, &bytes);
    let y = info(&x).unwrap();
    assert_eq!(y.xer_written, SO | OV);
    assert_eq!(y.result_undefined, 0);
    assert_eq!(x.effects.undefined, 0);
    assert!(y.may_be_undefined);
    let old = one(PPC64.with_options(POWER8), &bytes);
    assert_eq!(info(&old).unwrap().xer_written, SO | OV);
    assert_eq!(old.effects.undefined, 0xe000_0000);
}

#[test]
fn fields_and_profiles() {
    for (word, name, regs) in [
        (0x1085_31f0u32, "maddhd", &[4u16, 5, 6, 7][..]),
        (0x1109_52f1, "maddhdu", &[8, 9, 10, 11]),
        (0x118d_73f3, "maddld", &[12, 13, 14, 15]),
        (0x7c41_1938, "pdepd", &[1, 2, 3]),
        (0x7ca4_3178, "pextd", &[4, 5, 6]),
        (0x7d07_49b8, "cfuged", &[7, 8, 9]),
        (0x7c0a_41f8, "bpermd", &[10, 0, 8]),
        (0x7ea1_0234, "cdtbcd", &[1, 21]),
        (0x7ec2_0274, "cbcdtd", &[2, 22]),
        (0x7c41_0134, "prtyw", &[1, 2]),
        (0x7c83_0174, "prtyd", &[3, 4]),
    ] {
        let b = word.to_be_bytes();
        let i = one(FULL, &b);
        assert_eq!(i.mnemonic, name);
        assert_eq!(
            i.operands(),
            regs.iter().copied().map(Reg).collect::<Vec<_>>()
        );
        let access = integer::effects(&i).unwrap();
        assert_eq!(
            access.gpr_read,
            regs[1..].iter().fold(0, |bits, k| bits | 1 << k)
        );
        assert_eq!(access.gpr_written, 1 << regs[0]);
        assert_eq!(i.effects.reads, (1 << regs.len()) - 2);
        assert_eq!(info(&i).unwrap().may_be_undefined, name == "cbcdtd");
    }
    let disabled = [
        (0x7c41_1938u32, PPC64.with_options(POWER9)),
        (0x1085_31f0, PPC64.with_options(POWER8)),
        (0x7c64_2954, PPC64.with_options(POWER8)),
        (0x7c0a_41f8, PPC32),
        (0x7c83_0174, PPC32),
        (0x7d6c_6a16, PPC64),
    ];
    for (w, p) in disabled {
        assert_eq!(
            decode(p, &w.to_be_bytes(), 0, State::default(), true),
            Err(Error::Unsupported)
        );
    }
}

#[test]
fn reserved_operands_and_bits() {
    for (w, selector) in [
        (0x7c64_2b54u32, 1),
        (0x7c64_2d54, 2),
        (0x7c64_2f54, 3),
        (0x7f83_05e6, 3),
    ] {
        let b = w.to_be_bytes();
        let i = decode(FULL, &b, 0, State::default(), true).unwrap().0;
        assert!(!i.available);
        assert_eq!(i.operands().last(), Some(&Imm(selector)));
        assert_eq!(info(&i), Option::None);
        assert_eq!((i.effects.reads, i.effects.writes), (0, 0));
        #[cfg(feature = "encode")]
        assert_eq!(encode(&i, 0, &mut []), Err(Error::Profile));
    }
    for w in [
        0x7d34_0d91u32,
        0x7c34_0cd1,
        0x7f86_05e6,
        0x7f82_0de6,
        0x7d6c_6a17,
        0x7c64_2955,
        0x7c41_0934,
    ] {
        assert!(
            decode(FULL, &w.to_be_bytes(), 0, State::default(), true).is_err(),
            "{w:08x}"
        );
    }
}

#[cfg(feature = "asm")]
#[test]
fn typed_selection_and_edits() {
    let op = Op::select("ADDEO.").unwrap();
    let mut i = op.assemble(FULL, 4, &[Reg(31), Reg(1), Reg(0)]).unwrap();
    assert_eq!(i.code, 0x7c00_0515);
    assert_eq!(integer::effects(&i).unwrap().gpr_read, 3);
    i.operands[1] = Reg(2);
    let mut bytes = [0; 4];
    encode(&i, 0x8000, &mut bytes).unwrap();
    assert_eq!(bytes, 0x7fe2_0515u32.to_be_bytes());
    i.operands[2] = Reg(32);
    assert_eq!(encode(&i, 4, &mut []), Err(Error::Operand));
    assert!(op.assemble(FULL, 0, &[Reg(4), Reg(3)]).is_err());
    assert_eq!(Op::select("mulhwo."), Option::None);
    assert_eq!(Op::select("maddld."), Option::None);
    assert_eq!(Op::from_code(0x7c01_0515), Option::None);
    assert_eq!(
        Op::select("addex")
            .unwrap()
            .assemble(FULL, 0, &[Reg(3), Reg(4), Reg(5), Imm(1)]),
        Err(Error::Invalid)
    );
    assert_eq!(
        Op::select("darn")
            .unwrap()
            .assemble(FULL, 0, &[Reg(0), Imm(3)]),
        Err(Error::Invalid)
    );
}

#[test]
fn next_instruction_high_delta() {
    for (w, d) in [
        (0x4c20_8004u32, -32768i64),
        (0x4c5c_3005, 12345),
        (0x4c60_0004, 0),
    ] {
        let raw = w.to_be_bytes();
        let i = one(FULL, &raw);
        assert_eq!(i.modifiers, PC_RELATIVE);
        assert_eq!(
            i.operands[1],
            Target(0x1004u64.wrapping_add_signed(d << 16))
        );
        assert_eq!(i.effects.reads, 0);
        #[cfg(feature = "format")]
        {
            let mut s = String::new();
            format_aliases(&i, false, &mut s).unwrap();
            assert_eq!(s, format!("addpcis r{}, {d}", w >> 21 & 31));
        }
        #[cfg(feature = "encode")]
        {
            assert_eq!(encode(&i, 0x1004, &mut []), Err(Error::Alignment));
            let mut out = [0; 4];
            if d == -32768 {
                assert_eq!(encode(&i, 0x11000, &mut out), Err(Error::Range));
            } else {
                encode(&i, 0x11000, &mut out).unwrap();
                let moved = decode(FULL, &out, 0x11000, State::default(), true)
                    .unwrap()
                    .0;
                assert_eq!(moved.operands(), i.operands());
            }
        }
    }
    assert_eq!(alu::high_delta(u64::MAX - 3, 0), Ok(0));
}
