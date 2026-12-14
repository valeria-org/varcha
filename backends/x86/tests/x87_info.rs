//! Offline profile checks plus an optional comparison with the fork's x87
//! instruction information. The fixtures are only read by the ignored test.
use std::{collections::BTreeSet, env, fs, path::PathBuf};
use varcha_core::{Error, Profile, Target};
use varcha_x86::*;

#[test]
fn x87_feature_matrix() {
    let mut arity = [0; 3];
    let mut disabled = 0;
    for mode in [16, 32, 64] {
        let p = Profile::new(Target::X86, mode);
        for op in 0xd8..=0xdf {
            for mr in 0u8..=255 {
                // Zero padding completes any SIB and displacement.
                let raw = [op, mr, 0, 0, 0, 0, 0, 0];
                let Ok((base, fields)) = decode_fields(p, &raw, 0, true) else {
                    continue;
                };
                let mut gates = NO_X87;
                if matches!(op, 0xdb | 0xdd | 0xdf) && mr < 0xc0 && mr & 0x38 == 8 {
                    gates |= NO_SSE3; // FISTTP m16, m32 or m64
                }
                if matches!(
                    (op, mr),
                    (0xda | 0xdb, 0xc0..=0xdf) | (0xdb | 0xdf, 0xe8..=0xf7)
                ) {
                    gates |= NO_CMOV;
                }
                for mask in [
                    0,
                    NO_X87,
                    NO_SSE3,
                    NO_CMOV,
                    NO_X87 | NO_SSE3,
                    NO_SSE3 | NO_CMOV,
                    NO_X87 | NO_CMOV,
                    NO_X87 | NO_CMOV | NO_SSE3,
                ] {
                    let profile = p.with_options(mask);
                    let (i, spans) = decode_fields(profile, &raw, 0, true).unwrap();
                    arity[i.operands().len()] += 1;
                    let mut expected = base;
                    expected.profile = profile;
                    expected.available = mask & gates == 0
                        && !matches!((op, mr), (0xdb, 0xe5) | (0xdf, 0xe1 | 0xe2));
                    assert_eq!((i, spans), (expected, fields));
                    if !i.available {
                        disabled += 1;
                        #[cfg(feature = "encode")]
                        {
                            assert_eq!(encode(&i, 0, &mut []), Err(Error::Profile));
                            assert_eq!(
                                from_code(profile, i.code, i.modifiers, i.operands()),
                                Err(Error::Profile)
                            );
                        }
                        continue;
                    }
                    #[cfg(feature = "encode")]
                    {
                        let made = from_code(profile, i.code, i.modifiers, i.operands()).unwrap();
                        assert_eq!(made.effects, i.effects);
                        let copy = exact(&i, i.operands()).unwrap();
                        assert_eq!(copy.effects, i.effects);
                        let mut out = [0; 15];
                        let n = encode(&copy, 0, &mut out).unwrap();
                        let back = decode_fields(profile, &out[..n], 0, true).unwrap().0;
                        assert_eq!((back.code, back.operands), (i.code, i.operands));
                    }
                }
            }
        }
    }
    assert_eq!(arity, [864, 36_168, 7_680]);
    assert_eq!(disabled, 23_400);
    println!(
        "Checked {} x87 profile cases, {disabled} unavailable",
        arity.iter().sum::<usize>()
    );
}

#[test]
#[ignore = "Set VARCHA_ICED_FIXTURES to iced/src/UnitTests/Intel"]
fn iced_historical_strict_exceptions() {
    let root =
        PathBuf::from(env::var_os("VARCHA_ICED_FIXTURES").expect("set VARCHA_ICED_FIXTURES"));
    let mut matched = BTreeSet::new();
    for mode in [16, 32, 64] {
        let path = root.join(format!("Decoder/DecoderTest{mode}.txt"));
        let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("{} {e}", path.display()));
        for line in text.lines() {
            let Some((bytes, fields)) = line.split_once(", INVALID, INVALID, 0, ") else {
                continue;
            };
            let raw = match bytes {
                "DB E5" => [0xdb, 0xe5],
                "DF E1" => [0xdf, 0xe1],
                "DF E2" => [0xdf, 0xe2],
                _ => continue,
            };
            assert!(fields.contains("err=NoMoreBytes"), "{line}");
            let old = fields.contains("decopt=OldFpu");
            assert!(!old || mode == 64, "{line}");
            assert!(matched.insert((mode, raw, old)), "duplicate {line}");
            let profile =
                Profile::new(Target::X86, mode).with_extensions_hi(if old { OLD_FPU } else { 0 });
            let strict = profile.with_options(STRICT_ENCODING);
            // Both the ESC and its fixed ModRM are present. No third byte
            // changes legality or supplies a missing operand.
            let padded = [raw[0], raw[1], 0x90];
            for input in [&raw[..], &padded[..]] {
                for final_input in [false, true] {
                    let (i, _) = decode_fields(profile, input, 0, final_input).unwrap();
                    assert_eq!(i.bytes, raw);
                    assert!(!i.available);
                    assert_eq!(
                        decode_fields(strict, input, 0, final_input),
                        Err(Error::Invalid),
                        "{line}"
                    );
                }
            }
        }
    }
    assert_eq!(matched.len(), 12);
}

fn flags_mask(s: &str) -> u32 {
    s.bytes().fold(0, |mask, b| {
        mask | match b {
            b'c' => CF,
            b'p' => PF,
            b'a' => AF,
            b'z' => ZF,
            b's' => SF,
            b'o' => OF,
            b'0'..=b'3' => 0, // x87 status bits are separate from EFLAGS
            _ => panic!("unexpected flag in {s}"),
        }
    })
}

fn top(effect: X87StackEffect) -> (Option<i8>, bool) {
    use X87StackEffect::*;
    match effect {
        Unchanged => (Some(0), false),
        Push | DecrementTop => (Some(-1), false),
        ConditionalPush => (Some(-1), true),
        Pop | IncrementTop => (Some(1), false),
        PopTwice => (Some(2), false),
        Reset | Restore => (None, false),
    }
}

#[test]
#[ignore = "Set VARCHA_ICED_FIXTURES to iced/src/UnitTests/Intel"]
fn iced_x87_info() {
    let root = env::var_os("VARCHA_ICED_FIXTURES").expect("set VARCHA_ICED_FIXTURES");
    let path = PathBuf::from(root).join("InstructionInfo/InstructionInfoTest_64.txt");
    let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("{} {e}", path.display()));
    let mut rows = 0;
    for line in text.lines() {
        let mut columns = line.split(',').map(str::trim);
        let bytes = columns.next().unwrap();
        let Some((op, mr)) = bytes.split_once(' ') else {
            continue;
        };
        let Ok(op @ 0xd8..=0xdf) = u8::from_str_radix(op, 16) else {
            continue;
        };
        let Ok(mr) = u8::from_str_radix(mr, 16) else {
            continue;
        };
        let name = columns.next().unwrap().split('_').next().unwrap();
        let info = columns.nth(2).unwrap();
        let raw = [op, mr];
        let (i, _) = decode_fields(DEFAULT, &raw, 0, true).unwrap();
        assert!(i.mnemonic.eq_ignore_ascii_case(name), "{line}");
        let (mut n, mut reads, mut writes) = (0, 0, 0);
        let (mut read, mut written, mut cleared) = (0, 0, 0);
        let mut delta = Some(0);
        let mut conditional = false;
        for field in info.split_ascii_whitespace() {
            if let Some(value) = field.strip_prefix("fpu-inc=") {
                delta = Some(value.parse::<i8>().unwrap());
            } else if field == "fpu-writes-top" {
                delta = None;
            } else if field == "fpu-cond" {
                conditional = true;
            } else if let Some(value) = field.strip_prefix("fr=") {
                read |= flags_mask(value);
            } else if let Some(value) = field.strip_prefix("fw=") {
                written |= flags_mask(value);
            } else if let Some(value) = field.strip_prefix("fc=") {
                cleared |= flags_mask(value);
            } else if let Some(op) = field.strip_prefix("op") {
                let (index, access) = op.split_once('=').unwrap();
                let bit = 1u8 << index.parse::<u8>().unwrap();
                n += 1;
                // A conditional write preserves the old value when untaken.
                // Varcha includes that dependency in its static read mask.
                match access {
                    "r" | "cr" => reads |= bit,
                    "w" => writes |= bit,
                    "rw" | "cw" => {
                        reads |= bit;
                        writes |= bit;
                    }
                    "n" => {}
                    _ => panic!("unexpected access in {line}"),
                }
            }
        }
        let e = i.effects;
        assert_eq!(
            (i.operands().len(), e.reads, e.writes),
            (n, reads, writes),
            "{line}"
        );
        assert_eq!(
            (e.read, e.written, e.cleared),
            (read, written, cleared),
            "{line}"
        );
        assert_eq!(top(x87_stack(&i).unwrap()), (delta, conditional), "{line}");
        rows += 1;
    }
    assert_eq!(rows, 144);
    println!("Matched {rows} x87 instruction-info rows");
}
