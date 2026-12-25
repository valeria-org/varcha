use varcha_core::{Error, Instruction, Operand, Profile, State, Target};
use varcha_lua::pairs::{check, check_stream};
use varcha_lua::{BIG_ENDIAN, DEFAULT, Dialect, Dialect::*, RAW_WORDS, decode};

fn bytes(p: Profile, words: &[u32]) -> Vec<u8> {
    words
        .iter()
        .flat_map(|w| {
            if p.options & BIG_ENDIAN == 0 {
                w.to_le_bytes()
            } else {
                w.to_be_bytes()
            }
        })
        .collect()
}

fn first(p: Profile, stream: &[u8]) -> Instruction<'_> {
    decode(p, stream, 0, State::default(), true).unwrap().0
}

fn linked(d: Dialect, words: [u32; 2], private: bool) {
    for options in [0, BIG_ENDIAN, RAW_WORDS, BIG_ENDIAN | RAW_WORDS] {
        let p = d.profile().with_options(options);
        let b = bytes(p, &words);
        let a = first(p, &b);
        let z = first(p, &b[4..]);
        assert_eq!(check(p, None, Some(&a)), Ok(false));
        assert_eq!(check(p, Some(&a), Some(&z)), Ok(true), "{d:?} {words:x?}");
        assert_eq!(check(p, Some(&z), None), Ok(false));
        assert_eq!(check_stream(p, &b, u64::MAX - 2, &[8, 0, 0]), Ok(()));
        assert_eq!(check_stream(p, &b, 0, &[4]), Err(Error::Context));
        assert_eq!(check_stream(p, &b[..4], 0, &[]), Err(Error::Context));
        let orphan = if private { Err(Error::Context) } else { Ok(()) };
        assert_eq!(check_stream(p, &b[4..], 0, &[]), orphan);
    }
}

#[test]
fn arithmetic_companions_are_mutually_required() {
    // All three fallback types. Include SUB via ADDI, flipped SHLI,
    // a register pair with ignored k bits and a flipped constant.
    for words in [
        [0x0702_81a2, 0x0607_812e],
        [0x0002_0195, 0x07fe_012f],
        [0xff02_01a1, 0x10ff_812f],
        [0x0702_0198, 0x0807_8130],
        [0x0000_009d, 0x0d00_8030],
    ] {
        linked(Lua54, words, true);
    }
    let stream = [0x9d, 0, 0, 0, 0x30, 0x80, 0, 0x0d, 0xc8, 0, 0, 0];
    assert_eq!(check_stream(DEFAULT, &stream, 0, &[8]), Ok(()));
    assert_eq!(check_stream(DEFAULT, &stream, 0, &[4]), Err(Error::Context));
    for words in [
        [0x9d, 0, 0x0d00_8030],
        [0, 0x0d00_8030, 0xc8],
        [0x9d, 0x0c00_8030, 0xc8],
        [0x9d, 0x0d00_8030, 0x0d00_8030],
        [0x9d, 0x0d00_802f, 0xc8],
        [0x9d, 0x0d01_8030, 0xc8],
        [0x9d, 0x0d00_80b0, 0xc8],
    ] {
        assert_eq!(
            check_stream(DEFAULT, &bytes(DEFAULT, &words), 0, &[]),
            Err(Error::Context)
        );
    }
}

#[test]
fn edited_fields_override_source_bytes_and_mnemonic() {
    let b = bytes(DEFAULT, &[0x0002_0195, 0x07fe_012f]);
    let mut fast = first(DEFAULT, &b);
    let mut slow = first(DEFAULT, &b[4..]);
    slow.ip = 0xfe00;
    fast.mnemonic = "";
    slow.mnemonic = "MOVE";
    assert_eq!(check(DEFAULT, Some(&fast), Some(&slow)), Ok(true));
    fast.operands[1] = Operand::Reg(4);
    assert_eq!(
        check(DEFAULT, Some(&fast), Some(&slow)),
        Err(Error::Context)
    );
    slow.operands[0] = Operand::Reg(4);
    assert_eq!(check(DEFAULT, Some(&fast), Some(&slow)), Ok(true));
    slow.operands[1] = Operand::Signed(i64::MAX);
    assert_eq!(check(DEFAULT, Some(&fast), Some(&slow)), Err(Error::Range));
    slow.operands[1] = Operand::Imm(0);
    assert_eq!(
        check(DEFAULT, Some(&fast), Some(&slow)),
        Err(Error::Operand)
    );
}

#[test]
fn comparisons_consume_jumps_which_can_also_stand_alone() {
    for (d, tests, jump) in [
        (Lua51, 23..=27, 22),
        (Lua52, 24..=28, 23),
        (Lua53, 31..=35, 30),
        (Lua54, 57..=67, 56),
        (Jit21, 0..=15, 88),
        (Jit21BitOps, 0..=15, 88),
    ] {
        for test in tests {
            linked(d, [test, jump], false);
            let p = d.profile();
            assert_eq!(
                check_stream(p, &bytes(p, &[test, 18]), 0, &[]),
                Err(Error::Context)
            );
        }
    }
    linked(Lua51, [0x4021, 22], false);
    assert_eq!(
        check_stream(Lua51.profile(), &bytes(Lua51.profile(), &[33, 22]), 0, &[]),
        Err(Error::Context)
    );
}

#[test]
fn generic_iterator_step_requires_matching_branch_and_base() {
    for (d, call, tail) in [
        (Lua52, 0x40a2, 0x123), // R2 -> R4
        (Lua53, 0x40a9, 0x12a),
        (Lua54, 0x0100_014c, 0x14d), // R2 -> R2
        (Jit21, 0x0203_0345, 0x8000_0352),
        (Jit21BitOps, 0x0303_0346, 0x8000_0352),
        (Jit21, 0x0203_0345, 0x8000_0353),
        (Jit21, 0x0203_0345, 0x0354),
    ] {
        linked(d, [call, tail], true);
        let p = d.profile();
        for words in [[call, tail + 256], [call, 18], [18, tail]] {
            assert_eq!(
                check_stream(p, &bytes(p, &words), 0, &[]),
                Err(Error::Context)
            );
        }
    }
    for (d, words) in [
        (Lua54, [0x14c, 0x14d]),        // no results
        (Lua52, [0x7fa2, 0x23]),        // base + 2 overflows
        (Jit21, [0x0103_0345, 0x0352]), // B = 1
        (Jit21, [0x0202_0345, 0x0352]), // C != 3
        (Jit21, [0x0203_0245, 0x0252]), // no control slots
        (Jit21, [0x0403_0346, 0x0352]), // too many ITERN results
        (Jit21, [0x0203_0346, 0x0354]), // trace number in place of branch
    ] {
        assert_eq!(
            check_stream(d.profile(), &bytes(d.profile(), &words), 0, &[]),
            Err(Error::Context)
        );
    }
}

#[test]
fn single_word_skips_accept_more_than_boolean_loads() {
    for (d, skip) in [
        (Lua51, 0x4002),
        (Lua52, 0x4003),
        (Lua53, 0x4003),
        (Lua54, 6),
    ] {
        linked(d, [skip, 0], false);
        if d != Lua54 {
            assert_eq!(
                check_stream(d.profile(), &bytes(d.profile(), &[skip & 63]), 0, &[]),
                Ok(())
            );
        }
    }
    linked(Lua54, [6, 7], false);
    for options in [0, RAW_WORDS] {
        let p = DEFAULT.with_options(options);
        for words in [[6, 19, 82], [6, 0x9d, 0x0d00_8030], [6, 0x0100_014c, 0x14d]] {
            assert_eq!(
                check_stream(p, &bytes(p, &words), 0, &[]),
                Err(Error::Context)
            );
        }
    }
}

#[test]
fn single_record_and_raw_payloads_prevent_the_same_cuts() {
    for (d, words) in [
        (Lua52, [2, 39]),
        (Lua53, [2, 46]),
        (Lua54, [4, 82]),
        (Lua52, [36, 39]),
        (Lua53, [43, 46]),
        (Lua54, [0x804e, 82]),
        (Lua54, [19, 82]),
        (Lua54, [0x8013, 0xd2]),
    ] {
        for options in [0, BIG_ENDIAN, RAW_WORDS, RAW_WORDS | BIG_ENDIAN] {
            let p = d.profile().with_options(options);
            let b = bytes(p, &words);
            assert_eq!(check_stream(p, &b, 0, &[8, 0]), Ok(()));
            assert_eq!(check_stream(p, &b, 0, &[4]), Err(Error::Context));
            assert_eq!(check_stream(p, &b[4..], 0, &[]), Err(Error::Context));
            let (missing, wrong) = if options & RAW_WORDS == 0 {
                (Error::Truncated, Error::Invalid)
            } else {
                (Error::Context, Error::Context)
            };
            assert_eq!(check_stream(p, &b[..4], 0, &[]), Err(missing));
            assert_eq!(
                check_stream(p, &bytes(p, &[words[0], 0]), 0, &[]),
                Err(wrong)
            );
        }
    }
    let b = bytes(DEFAULT, &[78]);
    let mut list = first(DEFAULT, &b);
    list.operands[3] = Operand::Imm(1);
    assert_eq!(check(DEFAULT, None, Some(&list)), Err(Error::Context));
}

#[test]
fn lua51_setlist_data_can_look_like_another_setlist_or_an_invalid_opcode() {
    for options in [0, BIG_ENDIAN, RAW_WORDS, RAW_WORDS | BIG_ENDIAN] {
        let p = Lua51.profile().with_options(options);
        for data in [34, u32::MAX] {
            let b = bytes(p, &[34, data, 0]);
            assert_eq!(check_stream(p, &b, 0, &[0, 8]), Ok(()));
            assert_eq!(check_stream(p, &b, 0, &[4]), Err(Error::Context));
            if options & RAW_WORDS != 0 {
                assert_eq!(check(p, Some(&first(p, &b)), None), Err(Error::Context));
            }
        }
    }
}

#[test]
fn fragments_can_end_at_context_dependent_boundaries() {
    let p = DEFAULT;
    // CALL produces the open top, RETURN consumes it.
    let stream = bytes(p, &[0x0001_0044, 70]);
    for part in [&stream[..4], &stream[4..], &stream[..]] {
        assert_eq!(check_stream(p, part, 1, &[4]), Ok(()));
    }
    assert_eq!(check_stream(p, &[], 0, &[0]), Ok(()));
    assert_eq!(check(p, None, None), Ok(false));
    assert_eq!(check_stream(p, &stream, 0, &[9]), Err(Error::Range));
    assert_eq!(check_stream(p, &stream, 0, &[3]), Err(Error::Alignment));
    assert_eq!(check_stream(p, &stream[..6], 0, &[]), Err(Error::Truncated));
    assert_eq!(
        check_stream(Profile::new(Target::X86, 54), &[], 0, &[]),
        Err(Error::Unsupported)
    );
    let mut i = first(p, &stream);
    assert_eq!(check(Lua53.profile(), None, Some(&i)), Err(Error::Profile));
    i.code = Lua52.form_id(0);
    assert_eq!(check(p, None, Some(&i)), Err(Error::Invalid));
}

#[test]
#[cfg(feature = "asm")]
fn owned_records_and_known_closure_captures() {
    use varcha_lua::arithmetic::{Arithmetic, Input, Operation};
    use varcha_lua::assemble;
    let [a, b] = Arithmetic {
        operation: Operation::Sub,
        destination: 3,
        left: Input::Register(2),
        right: Input::Immediate(127),
    }
    .instructions(DEFAULT, 400)
    .unwrap();
    assert!(a.bytes.is_empty() && b.bytes.is_empty());
    assert_eq!(check(DEFAULT, Some(&a), Some(&b)), Ok(true));
    let p = Lua51.profile();
    let load = assemble(p, 2, &[Operand::Reg(0), Operand::Imm(0), Operand::Imm(1)]).unwrap();
    let closure = assemble(
        p,
        36,
        &[Operand::Reg(0), Operand::Index(0), Operand::Bytes(&[0; 4])],
    )
    .unwrap();
    assert_eq!(check(p, Some(&load), Some(&closure)), Err(Error::Context));
}

#[test]
#[ignore = "set VARCHA_LUA_FIXTURES to the pinned fLUA tests/fixtures"]
fn cuts_in_archived_listings() {
    use std::{fs, path::PathBuf};
    use varcha_lua::{chunk, jit};

    // Positions refer to the 1-based word *before* each forbidden cut
    // in the archived common*.listing files. Include all legal cuts too.
    let fixtures = PathBuf::from(std::env::var_os("VARCHA_LUA_FIXTURES").unwrap());
    let mut total = 0;
    let mut verify = |profile: Profile, code: &[u8], linked: &[usize]| {
        for raw in [0, RAW_WORDS] {
            let p = profile.with_options(profile.options | raw);
            for pc in 0..=code.len() / 4 {
                let expected = if linked.contains(&pc) {
                    Err(Error::Context)
                } else {
                    Ok(())
                };
                assert_eq!(
                    check_stream(p, code, 0, &[pc * 4]),
                    expected,
                    "{p:?} at {pc}"
                );
                total += 1;
            }
        }
    };
    for suffix in ["", "-stripped"] {
        for mode in 51..=54 {
            let data = fs::read(fixtures.join(format!("common{mode}{suffix}.luac"))).unwrap();
            let c = chunk::Chunk::parse(&data).unwrap();
            for n in 0..c.prototype_count() {
                let p = c.prototype(n).unwrap();
                let linked: &[usize] = match (mode, n) {
                    (54, 0) => &[4],
                    (54, 1) => &[3, 9, 19, 21, 23],
                    (54, 2) => &[2],
                    (_, 1) => &[16, 19],
                    _ => &[],
                };
                verify(p.profile(), p.code, linked);
            }
        }
        let data = fs::read(fixtures.join(format!("common-luajit{suffix}.luac"))).unwrap();
        for (n, p) in jit::Chunk::parse(&data).unwrap().prototypes().enumerate() {
            let p = p.unwrap();
            verify(p.profile, p.code, if n == 1 { &[16, 19] } else { &[] });
        }
    }
    assert_eq!(total, 1_060); // 500 words and 30 prototype ends, in two modes
}
