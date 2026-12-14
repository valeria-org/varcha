//! LLVM MC 21.1.0 examples and A64 instruction reference constraints.
#[cfg(not(feature = "wip-arm32"))]
include!("common/rejected_profiles.rs");

use varcha_arm::{
    atomic::{self, Form, Operation::*, Order::*, Size::*},
    *,
};
use varcha_core::{Error, Instruction, Operand::Mem, Profile, State};
#[cfg(feature = "encode")]
use varcha_core::{Memory, Operand::Reg};

const FULL: Profile = A64.with_options(LSE128 | LOR | LRCPC2);

fn inspect(word: u32, f: impl FnOnce(Instruction<'_>)) {
    let b = word.to_le_bytes();
    let (i, state) = decode(FULL, &b, 0x400, State::default(), true)
        .unwrap_or_else(|e| panic!("{word:08x} {e:?}"));
    assert_eq!(i.bytes, b);
    assert_eq!(state, State::default());
    f(i)
}

#[test]
fn llvm_examples_and_register_effects() {
    // Word, text, base operation, ordering, element size, count, operand masks.
    let samples = [
        (
            0x0803_7fe4,
            "stxrb w3, w4, [sp]",
            StoreExclusive,
            Relaxed,
            8,
            1,
            2,
            5,
        ),
        (
            0x085f_7c83,
            "ldxrb w3, [x4]",
            LoadExclusive,
            Relaxed,
            8,
            1,
            2,
            1,
        ),
        (
            0xc822_98e5,
            "stlxp w2, x5, x6, [x7]",
            StoreExclusive,
            Release,
            64,
            2,
            6,
            9,
        ),
        (
            0x887f_94c3,
            "ldaxp w3, w5, [x6]",
            LoadExclusive,
            Acquire,
            32,
            2,
            4,
            3,
        ),
        (0xc89f_ffe3, "stlr x3, [sp]", Store, Release, 64, 1, 1, 2),
        (0x08df_fc85, "ldarb w5, [x4]", Load, Acquire, 8, 1, 2, 1),
        (
            0xc8df_7c83,
            "ldlar x3, [x4]",
            Load,
            LimitedAcquire,
            64,
            1,
            2,
            1,
        ),
        (
            0x489f_7c85,
            "stllrh w5, [x4]",
            Store,
            LimitedRelease,
            16,
            1,
            1,
            2,
        ),
        (
            0x4864_fd06,
            "caspal x4, x5, x6, x7, [x8]",
            CompareSwap,
            AcqRel,
            64,
            2,
            31,
            19,
        ),
        (
            0x08e3_7fe5,
            "casab w3, w5, [sp]",
            CompareSwap,
            Acquire,
            8,
            1,
            7,
            5,
        ),
        (
            0xb8e3_00e5,
            "ldaddal w3, w5, [x7]",
            Add,
            AcqRel,
            32,
            1,
            5,
            6,
        ),
        (0x7863_03ff, "staddlh w3, [sp]", Add, Release, 16, 1, 5, 6),
        (
            0xf863_80ff,
            "swpl x3, xzr, [x7]",
            Swap,
            Release,
            64,
            1,
            5,
            6,
        ),
        (
            0x19e5_80e3,
            "swppal x3, x5, [x7]",
            Swap,
            AcqRel,
            64,
            2,
            7,
            7,
        ),
        (
            0x19be_13e3,
            "ldclrpa x3, x30, [sp]",
            Clear,
            Acquire,
            64,
            2,
            7,
            7,
        ),
        (
            0x1968_3007,
            "ldsetpl x7, x8, [x0]",
            Set,
            Release,
            64,
            2,
            7,
            7,
        ),
        (0xf8bf_c083, "ldapr x3, [x4]", Load, AcquirePc, 64, 1, 2, 1),
        (
            0x9981_3085,
            "ldapursw x5, [x4, #19]",
            LoadSignedDouble,
            AcquirePc,
            32,
            1,
            2,
            1,
        ),
        (
            0x59d0_03e2,
            "ldapursh w2, [sp, #-256]",
            LoadSignedWord,
            AcquirePc,
            16,
            1,
            2,
            1,
        ),
        (
            0xd918_53e3,
            "stlur x3, [sp, #-123]",
            StoreUnscaled,
            Release,
            64,
            1,
            1,
            2,
        ),
    ];
    for (word, text, operation, order, bits, count, read, write) in samples {
        inspect(word, |i| {
            assert!(i.available, "{text}");
            let m = atomic::info(&i).unwrap();
            assert_eq!(m.operation, operation);
            assert_eq!((m.order, m.effective_order), (order, order));
            assert_eq!(
                m.conditional_write,
                matches!(operation, CompareSwap | StoreExclusive)
            );
            assert_eq!((m.element_bits, m.elements), (bits, count));
            assert!(!m.constrained);
            assert_eq!((i.effects.reads, i.effects.writes), (read, write));
            assert_eq!((i.effects.read, i.effects.written), (0, 0));
            assert!(matches!(i.operands().last(), Some(Mem(mem)) if mem.width == u16::from(bits)));
            #[cfg(feature = "format")]
            {
                let mut out = String::new();
                format(&i, varcha_core::Syntax::Default, &mut out).unwrap();
                assert_eq!(out, text);
            }
        });
    }
}

#[test]
fn ordered_loads_keep_acquire_with_zero_destinations() {
    // LLVM MC 21.1.0, +lor,+rcpc3,+lse128, [x2]. Ordering follows
    // Arm 102105_M.a_03_en sections C6.2.182-198 and C6.2.209-211.
    for (order, words) in [
        (
            Acquire,
            &[
                0x08df_fc5f,
                0x48df_fc5f,
                0x88df_fc5f,
                0xc8df_fc5f, // LDAR
                0x085f_fc5f,
                0x485f_fc5f,
                0x885f_fc5f,
                0xc85f_fc5f, // LDAXR
                0x887f_845f,
                0xc87f_fc40, // LDAXP with WZR or XZR
            ][..],
        ),
        (
            LimitedAcquire,
            &[
                0x08df_7c5f,
                0x48df_7c5f,
                0x88df_7c5f,
                0xc8df_7c5f, // LDLAR
            ][..],
        ),
        (
            AcquirePc,
            &[
                0x38bf_c05f,
                0x78bf_c05f,
                0xb8bf_c05f,
                0xf8bf_c05f, // LDAPR
                0x1940_005f,
                0x5940_005f,
                0x9940_005f,
                0xd940_005f, // LDAPUR
                0x19c0_005f,
                0x1980_005f,
                0x59c0_005f,
                0x5980_005f,
                0x9980_005f, // signed
            ][..],
        ),
    ] {
        for &word in words {
            inspect(word, |i| {
                let meta = atomic::info(&i).unwrap();
                assert!(i.available && !meta.constrained);
                assert!(
                    i.operands()
                        .iter()
                        .any(|o| matches!(o, varcha_core::Operand::Reg(WZR | XZR)))
                );
                assert_eq!((meta.order, meta.effective_order), (order, order), "{i:?}");
            });
        }
    }
    for word in [0x887f_fc5f, 0xc87f_fc5f] {
        inspect(word, |i| {
            let meta = atomic::info(&i).unwrap();
            assert!(!i.available && meta.constrained);
            assert_eq!(meta.effective_order, Acquire);
        });
    }
}

#[test]
fn zero_destination_acquire_and_pair_rules() {
    for (word, order, effective) in [
        (0xc85f_fc1f, Acquire, Acquire),               // LDAXR XZR
        (0xc8df_ffff, Acquire, Acquire),               // LDAR XZR
        (0x88df_7c9f, LimitedAcquire, LimitedAcquire), // LDLAR WZR
        (0xf8bf_c3ff, AcquirePc, AcquirePc),           // LDAPR XZR
        (0x599f_b21f, AcquirePc, AcquirePc),           // LDAPURSH XZR
        (0xc8ff_fcc5, AcqRel, Release),                // CASAL compares against XZR
        (0xf8e3_03ff, AcqRel, Release),                // LDADDAL X3, XZR
        (0xf8bf_8106, Acquire, Acquire),               // SWPA XZR, X6 retains result
        (0xc87f_fc40, Acquire, Acquire),               // LDAXP X0, XZR
        (0x487e_fffe, AcqRel, AcqRel),                 // CASPAL X30, XZR, X30, XZR
    ] {
        inspect(word, |i| {
            let m = atomic::info(&i).unwrap();
            assert_eq!(
                (m.order, m.effective_order),
                (order, effective),
                "{word:08x}"
            );
            assert!(i.available);
        })
    }
}

#[test]
fn illegal_form_combinations_and_unallocated_words() {
    for (operation, order, size) in [
        (CompareSwap, AcquirePc, Word),
        (StoreExclusive, Acquire, Double),
        (LoadExclusive, Release, PairWord),
        (Load, Relaxed, Byte),
        (Store, Release, PairWord),
        (Swap, Relaxed, PairWord),
        (Add, Relaxed, PairDouble),
        (LoadSignedDouble, AcquirePc, Double),
        (LoadSignedWord, AcquirePc, Word),
    ] {
        assert_eq!(
            Form {
                operation,
                order,
                size
            }
            .code(),
            Err(Error::Operand)
        );
    }
    for word in [
        0x4865_fd06u32, // CASP odd first comparison register
        0x4864_fd07,    // CASP odd first replacement register
        0x4864_f906,    // CASP Rt2 is fixed 11111
        0x08e3_7be5,    // CAS Rt2 is fixed 11111
        0x19ff_80e3,    // SWPP with XZR in the second register
        0x19e5_80ff,    // SWPP with XZR in the first register
        0x1921_2002,    // no LDEORP
        0xd980_0000,    // no signed 64 to 64 LDAPUR
        0x99c0_0000,    // no signed 32 to 32 LDAPUR
    ] {
        assert!(
            decode(FULL, &word.to_le_bytes(), 0, State::default(), true).is_err(),
            "{word:08x}"
        );
    }
    for p in [A32, THUMB] {
        for option in [LSE, LSE128, LRCPC, LRCPC2, LOR] {
            assert_eq!(check_profile(p.with_options(option)), Err(Error::Profile));
        }
    }
    let bytes = 0x4864_fd06u32.to_le_bytes();
    for n in 0..4 {
        assert_eq!(
            decode(FULL, &bytes[..n], 0, State::default(), false).unwrap_err(),
            Error::NeedMore(4 - n)
        );
        assert_eq!(
            decode(FULL, &bytes[..n], 0, State::default(), true).unwrap_err(),
            Error::Truncated
        );
    }
    inspect(0xd503_201f, |i| assert!(atomic::info(&i).is_none()));
}

#[test]
fn constrained_overlaps_and_should_be_one_bits() {
    for word in [
        0xc800_7c40, // STXR status/data
        0xc802_7c40, // STXR status/base
        0xc825_1443, // STXP status/second source
        0xc87f_1445, // LDXP duplicate destination
        0x19e3_80e3, // SWPP duplicate register
    ] {
        inspect(word, |i| {
            assert!(atomic::info(&i).unwrap().constrained);
            assert_eq!(i.modifiers, 0);
            assert!(!i.available);
            #[cfg(feature = "encode")]
            assert_eq!(encode(&i, 0, &mut [0; 4]), Err(Error::Operand));
        })
    }
    // Duplicate store sources are legal. Status 31 does not overlap SP.
    for word in [0xc823_1445, 0xc81f_7fe0] {
        inspect(word, |i| {
            assert!(i.available && !atomic::info(&i).unwrap().constrained)
        })
    }
    for (word, canonical) in [(0xc840_0083, 0xc85f_7c83u32), (0xf8a2_c083, 0xf8bf_c083)] {
        inspect(word, |i| {
            assert_eq!(i.modifiers, ATOMIC_SBO);
            assert!(!i.available);
            assert!(atomic::info(&i).unwrap().constrained);
            assert_eq!(i.code, canonical & !0x3ff);
            #[cfg(feature = "encode")]
            {
                let mut out = [0; 4];
                assert_eq!(encode(&i, 0, &mut out), Err(Error::Operand));
                let mut repaired = i;
                repaired.modifiers = 0;
                assert_eq!(encode(&repaired, 0, &mut out), Ok(4));
                assert_eq!(out, canonical.to_le_bytes());
            }
        });
    }
}

#[cfg(feature = "encode")]
#[test]
fn edits_validate_registers_memory_and_pairs_before_commit() {
    inspect(0x59d0_03e2, |mut i| {
        let address = |base, displacement| {
            Mem(Memory {
                base,
                displacement,
                width: 16,
                ..Memory::default()
            })
        };
        let mut out = [0xab; 4];
        i.operands[0] = Reg(30);
        i.operands[1] = address(32 + 17, 255);
        assert_eq!(encode(&i, 0, &mut out), Ok(4));
        assert_eq!(out, 0x59cf_f23eu32.to_le_bytes());
        for (reg, mem) in [
            (30, address(XZR, 255)),
            (30, address(SP, 256)),
            (30, address(SP, -257)),
            (SP, address(SP, 0)),
            (XZR, address(SP, 0)),
        ] {
            i.operands[0] = Reg(reg);
            i.operands[1] = mem;
            assert!(encode(&i, 0, &mut out).is_err());
            assert_eq!(out, 0x59cf_f23eu32.to_le_bytes());
        }
    });
    inspect(0x4864_fd06, |i| {
        let mut out = [7; 4];
        for (slot, replacement) in [
            (0, Reg(35)),
            (1, Reg(39)),
            (2, Reg(63)),
            (3, Reg(7)),
            (4, Reg(45)),
        ] {
            let mut edit = i;
            edit.operands[slot] = replacement;
            assert!(encode(&edit, 0, &mut out).is_err());
            assert_eq!(out, [7; 4]);
        }
    });
}

#[cfg(feature = "asm")]
#[test]
fn construct_from_typed_fields() {
    let f = Form {
        operation: CompareSwap,
        order: Release,
        size: PairWord,
    };
    let mem = Mem(Memory {
        base: SP,
        width: 32,
        ..Memory::default()
    });
    let args = [Reg(4), Reg(5), Reg(2), Reg(3), mem];
    let i = atomic::assemble(FULL, 0, f, &args).unwrap();
    assert_eq!(atomic::form(&i), Some(f));
    let mut out = [0; 4];
    assert_eq!(encode(&i, 4, &mut out), Ok(4));
    assert_eq!(out, 0x0824_ffe2u32.to_le_bytes());
    assert_eq!(
        atomic::assemble(A64, 0, f, &args).unwrap_err(),
        Error::Profile
    );
    assert!(atomic::assemble(FULL, 0, f, &args[..4]).is_err());
    assert!(atomic::assemble(FULL, 2, f, &args).is_err());
    assert!(atomic::assemble(FULL, 0, f, &[Reg(0); 6]).is_err());
}

#[cfg(feature = "format")]
#[test]
fn store_alias_preserves_operand_numbers() {
    use varcha_core::printing::{Options, Printer, Role};
    inspect(0x7863_03ff, |i| {
        for (no_aliases, expected, slots) in [
            (false, "staddlh w3, [sp]", &[0, 2][..]),
            (true, "ldaddlh w3, wzr, [sp]", &[0, 1, 2][..]),
        ] {
            let mut out = String::new();
            let mut registers = Vec::new();
            let mut observe = |part: varcha_core::printing::Part| {
                if part.role == Role::Register {
                    registers.push(part.operand.unwrap());
                }
            };
            let options = Options {
                no_aliases,
                ..Options::default()
            };
            render(
                &i,
                &mut Printer::new(&mut out, options, None, Some(&mut observe)),
            )
            .unwrap();
            assert_eq!(out, expected);
            assert_eq!(registers, slots);
        }
    });
}
