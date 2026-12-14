use varcha_core::{Error, Profile};
use varcha_lua::arithmetic::{Arithmetic, Input, Input::*, Operation, Operation::*};
use varcha_lua::{BIG_ENDIAN, DEFAULT, Dialect, RAW_WORDS};

fn expression(operation: Operation, left: Input, right: Input) -> Arithmetic {
    Arithmetic {
        operation,
        destination: 3,
        left,
        right,
    }
}

fn bytes(p: Profile, fast: u32, slow: u32) -> Vec<u8> {
    [fast, slow]
        .into_iter()
        .flat_map(|w| {
            if p.options & BIG_ENDIAN != 0 {
                w.to_be_bytes()
            } else {
                w.to_le_bytes()
            }
        })
        .collect()
}

#[test]
fn field_order_signed_transforms_and_ignored_bits() {
    // Independent field examples. All fast paths write R3 and read R2.
    for opts in [0, BIG_ENDIAN, RAW_WORDS, BIG_ENDIAN | RAW_WORDS] {
        let p = DEFAULT.with_options(opts);
        for (fast, slow, logical) in [
            (
                0x0702_01a2,
                0x0607_012e,
                expression(Add, Register(2), Register(7)),
            ),
            (
                0x0702_0198,
                0x0807_8130,
                expression(Mul, Constant(7), Register(2)),
            ),
            (
                0x0002_0195,
                0x07fe_012f,
                expression(Sub, Register(2), Immediate(127)),
            ),
            (
                0x8002_01a0,
                0x107e_012f,
                expression(Shl, Register(2), Immediate(-1)),
            ),
            (
                0xff02_01a1,
                0x10ff_812f,
                expression(Shl, Immediate(128), Register(2)),
            ),
            (
                0x0002_01a0,
                0x1100_012f,
                expression(Shr, Register(2), Immediate(-127)),
            ),
        ] {
            let raw = bytes(p, fast, slow);
            assert_eq!(Arithmetic::decode(p, &raw, true), Ok(logical));
            for n in 0..8 {
                let needed = if n < 4 { 4 - n } else { 8 - n };
                assert_eq!(
                    Arithmetic::decode(p, &raw[..n], false),
                    Err(Error::NeedMore(needed))
                );
                assert_eq!(
                    Arithmetic::decode(p, &raw[..n], true),
                    Err(Error::Truncated)
                );
            }
            let ignored = bytes(
                p,
                fast | 0x8000,
                if slow & 127 == 46 {
                    slow | 0x8000
                } else {
                    slow
                },
            );
            assert_eq!(Arithmetic::decode(p, &ignored, false), Ok(logical));
            #[cfg(feature = "encode")]
            {
                let mut out = [0xaa; 8];
                assert_eq!(logical.encode(p, &mut out[..7]), Err(Error::Capacity(8)));
                assert_eq!(out, [0xaa; 8]);
                assert_eq!(logical.encode(p, &mut out), Ok(8));
                assert_eq!(out[..], raw);
                for at in [0, 4] {
                    let i = varcha_lua::decode(p, &ignored[at..], 0, Default::default(), true)
                        .unwrap()
                        .0;
                    assert_eq!(varcha_lua::encode(&i, 0, &mut out[at..]), Ok(4));
                }
                assert_eq!(out[..], ignored);
            }
            for bad in [
                slow ^ 128,
                slow ^ 65536,
                slow & 0x00ff_ffff,
                slow | 0xff00_0000,
                slow ^ 1,
            ] {
                assert_eq!(
                    Arithmetic::decode(p, &bytes(p, fast, bad), true),
                    Err(Error::Context)
                );
            }
            if matches!(logical.operation, Sub | Shl | Shr) {
                assert_eq!(
                    Arithmetic::decode(p, &bytes(p, fast, slow ^ 0x8000), true),
                    Err(Error::Context)
                );
            }
        }
    }
    for d in [
        Dialect::Lua51,
        Dialect::Lua52,
        Dialect::Lua53,
        Dialect::Jit21,
        Dialect::Jit21BitOps,
    ] {
        assert_eq!(
            Arithmetic::decode(d.profile(), &[], true),
            Err(Error::Profile)
        );
    }
    assert_eq!(
        Arithmetic::decode(DEFAULT, &[0; 4], false),
        Err(Error::Operand)
    );
}

#[test]
#[cfg(feature = "encode")]
fn source_order_and_all_immediate_values() {
    let mut count = 0;
    for p in [DEFAULT, DEFAULT.with_options(BIG_ENDIAN)] {
        let r = Register(42);
        let mut test = |expr: Arithmetic| {
            let mut out = [0; 8];
            assert_eq!(expr.encode(p, &mut out), Ok(8), "{expr:?}");
            assert_eq!(Arithmetic::decode(p, &out, true), Ok(expr));
            #[cfg(feature = "asm")]
            {
                use varcha_core::Flow;
                let mut encoded = [0; 8];
                let [a, b] = expr.instructions(p, u64::MAX - 3).unwrap();
                assert_eq!((a.advance, b.ip, b.advance), (4, 0, 4));
                assert_eq!((a.flow, b.flow), (Flow::Conditional, Flow::Call));
                assert_eq!((a.effects.reads, a.effects.writes), (6, 1));
                assert_eq!(b.effects.writes, 0);
                assert_eq!(b.effects.reads, if b.mnemonic == "MMBIN" { 7 } else { 15 });
                assert_eq!(varcha_lua::metamethod_companion(&a), Some(b.code as u8));
                assert_eq!(varcha_lua::encode(&a, 0, &mut encoded), Ok(4));
                assert_eq!(varcha_lua::encode(&b, 4, &mut encoded[4..]), Ok(4));
                assert_eq!(out, encoded);
            }
            count += 1;
        };
        for op in Operation::ALL {
            test(expression(op, r, Register(200)));
            if !matches!(op, Shl | Shr) {
                test(expression(op, r, Constant(255)))
            }
            if matches!(op, Add | Mul | Band | Bor | Bxor) {
                test(expression(op, Constant(255), r))
            }
        }
        for n in -127..=128 {
            let i = Immediate(n);
            for (op, left, right) in [(Add, r, i), (Add, i, r), (Shl, i, r), (Shr, r, i)] {
                test(expression(op, left, right));
            }
            if n != 128 {
                test(expression(Shl, r, i));
                test(expression(Sub, r, i));
            }
        }
        let mut out = [0xaa; 8];
        for expr in [
            expression(Sub, Constant(1), r),
            expression(Mul, r, Immediate(2)),
            expression(Band, Constant(1), Constant(2)),
            expression(Shr, r, Constant(2)),
            expression(Shr, Immediate(3), r),
            expression(Sub, Immediate(1), r),
        ] {
            assert_eq!(expr.encode(p, &mut out), Err(Error::Operand));
        }
        for op in [Add, Sub, Shr, Shl] {
            for n in [i16::MIN, -128, 129, i16::MAX] {
                assert_eq!(
                    expression(op, r, Immediate(n)).encode(p, &mut []),
                    Err(Error::Range)
                );
            }
        }
        for op in [Sub, Shl] {
            assert_eq!(
                expression(op, r, Immediate(128)).encode(p, &mut out),
                Err(Error::Range)
            );
        }
        assert_eq!(out, [0xaa; 8]);
    }
    assert_eq!(count, 3122);
}
