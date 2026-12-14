//! A64 barriers, high multiplies, and scalar compares have Should-Be
//! fields next to fixed opcode bits or register operands.
use varcha_arm::*;
use varcha_core::{
    Error, Instruction,
    Operand::{Imm, Reg},
    Profile, State, Summary,
};

const FULL: Profile = A64
    .with_options(FP16 | CPA)
    .with_extensions(ext::SB | ext::XS);

fn inspect(p: Profile, bytes: &[u8], available: bool, modifiers: u64) -> Instruction<'_> {
    let reader = CompactDecoder::new(p).unwrap();
    let state = State::default();
    let (i, next) = decode(p, bytes, 4, state, true).unwrap();
    let (view, successor) = reader.read(bytes, 4, state, false).unwrap();
    assert_eq!(
        (i.available, i.modifiers),
        (available, modifiers),
        "{bytes:02x?}"
    );
    assert_eq!(i.bytes, bytes);
    assert_eq!(next, successor);
    assert_eq!(view.expand(), i);
    assert_eq!(view.is_available(), available);
    assert_eq!(view.modifiers(), modifiers);
    assert_eq!(view.operands(), i.operands);
    assert_eq!(view.mnemonic(), i.mnemonic);
    assert_eq!(
        reader.scan(bytes, 4, state, 11, true),
        Ok((Summary::from_instruction(&i, 11), next))
    );
    #[cfg(feature = "encode")]
    {
        let mut out = [0xa5; 4];
        if available {
            assert_eq!(encode(&i, 4, &mut out), Ok(4));
            assert_eq!(out, bytes);
        } else {
            let error = if modifiers == 0 {
                Error::Profile
            } else {
                Error::Operand
            };
            for available in [false, true] {
                let forged = Instruction { available, ..i };
                assert_eq!(encode(&forged, 4, &mut out), Err(error), "{bytes:02x?}");
                assert_eq!(out, [0xa5; 4]);
            }
        }
    }
    i
}

fn unsupported(word: u32) {
    let bytes = word.to_le_bytes();
    let state = State::default();
    let reader = CompactDecoder::new(FULL).unwrap();
    assert_eq!(
        decode(FULL, &bytes, 4, state, true),
        Err(Error::Unsupported),
        "{word:08x}"
    );
    assert!(matches!(
        reader.read(&bytes, 4, state, true),
        Err(Error::Unsupported)
    ));
    assert_eq!(
        reader.scan(&bytes, 4, state, 17, true),
        Err(Error::Unsupported)
    );
}

#[test]
fn barrier_selectors() {
    for crm in 0..16u32 {
        for op in 0..8 {
            let w = 0xd503_301f | crm << 8 | op << 5;
            let bytes = w.to_le_bytes();
            if op == 7 {
                for p in [A64, FULL] {
                    let enabled = p.extensions & ext::SB != 0;
                    let flag = if crm == 0 { 0 } else { SYSTEM_SBZ };
                    let i = inspect(p, &bytes, crm == 0 && enabled, flag);
                    assert_eq!((i.mnemonic, i.code), ("sb", 0xd503_30ff));
                    assert!(i.operands().is_empty());
                    assert_eq!(system::Form::from_code(w).is_some(), crm == 0);
                    #[cfg(feature = "asm")]
                    {
                        let rebuilt = system::Form::of(&i).unwrap().assemble(p, 4, &[]);
                        if enabled {
                            let mut out = [0; 4];
                            assert_eq!(encode(&rebuilt.unwrap(), 4, &mut out), Ok(4));
                            assert_eq!(out, i.code.to_le_bytes());
                        } else {
                            assert_eq!(rebuilt, Err(Error::Profile));
                        }
                    }
                }
            } else if matches!(op, 2 | 4..=6) || op == 1 && crm & 3 == 2 {
                let i = inspect(FULL, &bytes, true, 0);
                assert_eq!(
                    i.mnemonic,
                    ["", "dsb", "clrex", "", "dsb", "dmb", "isb"][op as usize]
                );
            } else {
                unsupported(w);
            }
        }
    }
}

#[test]
fn multiply_high_no_accumulator() {
    for (code, name) in [(0x9b40_7c00u32, "smulh"), (0x9bc0_7c00, "umulh")] {
        for ra in 0..32 {
            let raw = code & !0x7c00 | ra << 10;
            assert_eq!(integer::Form::from_code(raw).is_some(), ra == 31);
            unsupported(raw | 0x8000);
            unsupported(raw & !(1 << 31));
            for d in 0..32 {
                let n = (d + 1) & 31;
                let m = (31 - d) & 31;
                let bits = d | n << 5 | m << 16;
                let bytes = (raw | bits).to_le_bytes();
                let flag = if ra == 31 { 0 } else { INTEGER_SBO };
                let i = inspect(A64, &bytes, ra == 31, flag);
                assert_eq!((i.mnemonic, i.code), (name, code));
                let reg = |k| Reg(32 + k as u16);
                assert_eq!(i.operands(), &[reg(d), reg(n), reg(m)]);
                assert_eq!((i.effects.reads, i.effects.writes), (6, 1));
                let info = scalar64::info(&i).unwrap();
                let register = |k| (1u32 << k) & 0x7fff_ffff;
                assert_eq!(info.x_read, register(n) | register(m));
                assert_eq!(info.x_written, register(d));
                #[cfg(feature = "asm")]
                {
                    let form = integer::Form::of(&i).unwrap();
                    let rebuilt = form.assemble(A64, 4, i.operands(), None).unwrap();
                    let mut out = [0; 4];
                    assert_eq!(encode(&rebuilt, 4, &mut out), Ok(4));
                    assert_eq!(u32::from_le_bytes(out), code | bits);
                }
            }
        }
    }
    // The accumulator is a real operand on adjacent long and CPA forms.
    for (base, name) in [
        (0x9b20_0000u32, "smaddl"),
        (0x9ba0_8000, "umsubl"),
        (0x9b60_0000, "maddpt"),
        (0x9b60_8000, "msubpt"),
    ] {
        for ra in 0..32 {
            let bytes = (base | ra << 10).to_le_bytes();
            let i = inspect(FULL, &bytes, true, 0);
            assert_eq!(i.mnemonic, name);
            assert_eq!(i.operands[3], Reg(32 + ra as u16));
        }
    }
}

#[test]
#[ignore = "Exhaustive register and Should-Be-One combinations for both multiply-high forms"]
fn all_multiply_high_words() {
    let reader = CompactDecoder::new(A64).unwrap();
    let state = State::default();
    let mut retained = 0;
    for code in [0x9b40_7c00u32, 0x9bc0_7c00] {
        for regs in 0..(1 << 15) {
            let base = code | (regs & 1023) | ((regs >> 10) << 16);
            let canonical = base.to_le_bytes();
            let template = decode(A64, &canonical, 4, state, true).unwrap().0;
            assert!(template.available);
            for ra in 0..32 {
                let bytes = (base & !0x7c00 | ra << 10).to_le_bytes();
                let mut expected = Instruction {
                    bytes: &bytes,
                    ..template
                };
                if ra != 31 {
                    expected.available = false;
                    expected.modifiers = INTEGER_SBO;
                    retained += 1;
                }
                assert_eq!(decode(A64, &bytes, 4, state, true), Ok((expected, state)));
                let (view, next) = reader.read(&bytes, 4, state, true).unwrap();
                assert_eq!(next, state);
                assert_eq!(view.expand(), expected);
                assert_eq!(
                    reader.scan(&bytes, 4, state, 11, true),
                    Ok((Summary::from_instruction(&expected, 11), state))
                );
            }
        }
    }
    assert_eq!(retained, 2_031_616);
}

#[test]
fn scalar_compare_register_and_zero() {
    for (ty, view) in [(0, FpView::S), (1, FpView::D), (3, FpView::H)] {
        for (code, name) in [(0x1e20_2000u32, "fcmp"), (0x1e20_2010, "fcmpe")] {
            for zero in [false, true] {
                let base = code | ty << 22 | u32::from(zero) << 3;
                for low in 1..8 {
                    unsupported(base | low);
                }
                unsupported(code | 2 << 22 | u32::from(zero) << 3);
                for n in 0..32 {
                    for m in 0..32 {
                        let canonical = base | n << 5 | if zero { 0 } else { m << 16 };
                        let bytes = (canonical | m << 16).to_le_bytes();
                        let sbz = zero && m != 0;
                        let reg = |k| Reg(view.reg(k as u8).unwrap());
                        let operands = [reg(n), if zero { Imm(0) } else { reg(m) }];
                        for p in [
                            A64,
                            FULL,
                            A64.with_options(NO_FP),
                            A64.with_options(NO_ASIMD),
                        ] {
                            let enabled =
                                p.options & NO_FP == 0 && (ty != 3 || p.options & FP16 != 0);
                            let i =
                                inspect(p, &bytes, enabled && !sbz, if sbz { FP_SBZ } else { 0 });
                            assert_eq!((i.mnemonic, i.code), (name, base));
                            assert_eq!(i.operands(), &operands);
                            assert_eq!(i.effects.written, NZCV);
                            let info = simd::scalar::info(&i).unwrap();
                            assert_eq!(
                                info.registers.vector_read,
                                1 << n | if zero { 0 } else { 1 << m }
                            );
                            let status = simd::scalar::status(&i).unwrap();
                            assert_eq!(status.available, i.available);
                            assert_eq!(status.feature, if ty == 3 { FP16 } else { 0 });
                            #[cfg(feature = "asm")]
                            {
                                let rebuilt =
                                    simd::scalar::assemble(p, 4, name, i.operands(), None);
                                if enabled {
                                    let mut out = [0; 4];
                                    assert_eq!(encode(&rebuilt.unwrap(), 4, &mut out), Ok(4));
                                    assert_eq!(u32::from_le_bytes(out), canonical);
                                } else {
                                    assert_eq!(rebuilt, Err(Error::Profile));
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

#[cfg(feature = "format")]
#[test]
#[ignore = "Requires LLVM MC 21.1.0, VARCHA_AARCHMRS and VARCHA_LLVM_ARM23 with llvm-objdump"]
fn llvm_arm23_a64_profiles_should_be() {
    let script =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/a64_inventory/should_be.py");
    let result = std::process::Command::new("python")
        .args(["-I", "-B"])
        .arg(script)
        .arg(std::env::var_os("VARCHA_AARCHMRS").expect("VARCHA_AARCHMRS"))
        .arg(std::env::var_os("VARCHA_LLVM_ARM23").expect("VARCHA_LLVM_ARM23"))
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let listing = String::from_utf8(result.stdout).unwrap();
    assert_eq!(listing.lines().count(), 13_072);
    for row in listing.lines() {
        let mut fields = row.splitn(3, ' ');
        let word = u32::from_str_radix(fields.next().unwrap(), 16).unwrap();
        let canonical = u32::from_str_radix(fields.next().unwrap(), 16).unwrap();
        let expected = fields.next().unwrap();
        let bytes = word.to_le_bytes();
        let i = decode(FULL, &bytes, 0, State::default(), true).unwrap().0;
        assert_eq!(i.available, word == canonical);
        let mut shown = String::new();
        format(&i, varcha_core::Syntax::Default, &mut shown).unwrap();
        assert_eq!(shown, expected, "{word:08x}");
    }
}
