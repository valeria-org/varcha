//! Exhaustive A64 PSTATE selector checks. Only the LLVM cross-check needs
//! external tools. The decode table here follows MSR (immediate) pseudocode.
use varcha_arm::*;
#[cfg(feature = "encode")]
use varcha_core::Error;
use varcha_core::{Operand::Imm, Profile, State, Summary};

const FULL: Profile = A64
    .with_options(FLAGM2 | MTE2 | SME2)
    .with_extensions(ext::MASK);

fn selectors() -> impl Iterator<Item = (u32, u32, u32, u32)> {
    (0..1024).map(|k| {
        let (op1, op2, crm) = (k >> 7, k >> 4 & 7, k & 15);
        (op1, op2, crm, 0xd500_401f | op1 << 16 | op2 << 5 | crm << 8)
    })
}

// MSR (immediate) pseudocode ends in UNDEFINED for selectors without a
// PSTATE field, and Arm's <pstatefield> grammar has no spelling for them.
// Keep the word structurally with availability clear on every profile.
type Read<'a> = varcha_core::Result<(varcha_core::Instruction<'a>, State)>;
fn unallocated(
    w: u32,
    full: Read<'_>,
    short: Read<'_>,
    scan: varcha_core::Result<(Summary, State)>,
) {
    let (i, next) = full.unwrap_or_else(|e| panic!("{w:08x}: {e:?}"));
    assert_eq!(short, Ok((i, next)), "{w:08x}");
    assert_eq!(scan, Ok((Summary::from_instruction(&i, 13), next)));
    assert_eq!((i.code, i.mnemonic), (system::UNALLOCATED_PSTATE, "msr"));
    assert!(!i.available && system::Form::of(&i).is_none(), "{w:08x}");
    assert_eq!((i.flow, i.modifiers), (varcha_core::Flow::Trap, 0));
    assert_eq!(i.effects, varcha_core::Effects::default());
    let (op1, crm, op2) = (w >> 16 & 7, w >> 8 & 15, w >> 5 & 7);
    let fields = [op1, crm, op2].map(|f| Imm(f.into()));
    assert_eq!(i.operands()[..3], fields);
    assert_eq!(i.operands()[3], varcha_core::Operand::Reg(XZR));
    assert_eq!(i.operands().len(), 4);
    #[cfg(feature = "format")]
    {
        let mut text = String::new();
        format(&i, varcha_core::Syntax::Default, &mut text).unwrap();
        assert_eq!(text, format!("msr s0_{op1}_c4_c{crm}_{op2}, xzr"));
    }
    #[cfg(feature = "encode")]
    {
        let mut out = [0xa5; 4];
        let mut changed = i;
        for available in [false, true] {
            changed.available = available;
            assert_eq!(
                encode(&changed, 4, &mut out),
                Err(Error::Invalid),
                "{w:08x}"
            );
            assert_eq!(out, [0xa5; 4]);
        }
    }
    #[cfg(feature = "asm")]
    assert_eq!(exact(&i), Err(Error::Profile));
}

#[test]
fn pstate_field_matrix() {
    let profiles = [
        A64,
        FULL,
        APPLE_M1_LLVM,
        A64.with_options(FLAGM),
        A64.with_options(FLAGM2),
        A64.with_options(MTE),
        A64.with_options(MTE2),
        A64.with_options(SME),
        A64.with_options(SME2),
        A64.with_extensions(ext::NMI),
        A64.with_extensions(ext::EBEP),
        A64.with_extensions(ext::UAO),
        A64.with_extensions(ext::PAN),
        A64.with_extensions(ext::SSBS),
        A64.with_extensions(ext::DIT),
    ];
    for p in profiles {
        let reader = CompactDecoder::new(p).unwrap();
        let state = State::default();
        let mut counts = [0; 5];
        for (a, b, m, w) in selectors() {
            let bytes = w.to_le_bytes();
            let full = decode(p, &bytes, 4, state, true);
            let short = reader.read(&bytes, 4, state, false);
            let scan = reader.scan(&bytes, 4, state, 13, true);
            let (field, enabled) = match (a, b, m) {
                (0, 0, _) => ("cfinv", p.options & (FLAGM | FLAGM2) != 0),
                (0, 1, _) => ("xaflag", p.options & FLAGM2 != 0),
                (0, 2, _) => ("axflag", p.options & FLAGM2 != 0),
                (0, 3, _) => ("uao", p.extensions & ext::UAO != 0),
                (0, 4, _) => ("pan", p.extensions & ext::PAN != 0),
                (0, 5, _) => ("spsel", true),
                (1, 0, 0..=1) => ("allint", p.extensions & ext::NMI != 0),
                (1, 0, 2..=3) => ("pm", p.extensions & ext::EBEP != 0),
                (3, 1, _) => ("ssbs", p.extensions & ext::SSBS != 0),
                (3, 2, _) => ("dit", p.extensions & ext::DIT != 0),
                (3, 3, 2..=7) => (
                    if m & 1 == 1 { "smstart" } else { "smstop" },
                    p.options & (SME | SME2) != 0,
                ),
                (3, 4, _) => ("tco", p.options & (MTE | MTE2) != 0),
                (3, 6, _) => ("daifset", true),
                (3, 7, _) => ("daifclr", true),
                _ => {
                    counts[0] += 1;
                    unallocated(w, full, short.map(|(v, s)| (v.expand(), s)), scan);
                    continue;
                }
            };
            let (i, next) = full.unwrap_or_else(|e| panic!("{w:08x}: {e:?}"));
            let (view, successor) = short.unwrap();
            assert_eq!(view.expand(), i);
            assert_eq!(next, successor);
            assert_eq!(i.bytes, bytes);
            assert_eq!(scan, Ok((Summary::from_instruction(&i, 13), next)));
            let flags = a == 0 && b < 3;
            let sbz = flags && m != 0;
            assert_eq!(i.available, enabled && !sbz, "{w:08x}");
            assert_eq!(i.modifiers & SYSTEM_SBZ != 0, sbz);
            if flags {
                counts[if sbz { 1 } else { 2 }] += 1;
                let form = integer::Form::of(&i).unwrap();
                assert_eq!((form.code(), form.mnemonic()), (w & !0xf00, field));
                assert_eq!(integer::Form::from_code(w).is_none(), sbz);
                assert_eq!(i.mnemonic, field);
                assert!(i.operands().is_empty());
                assert_eq!(
                    (i.effects.read, i.effects.written, i.effects.cleared),
                    [
                        (CF, CF, 0),
                        (ZF | CF, NZCV, 0),
                        (ZF | CF | VF, ZF | CF, NF | VF)
                    ][b as usize]
                );
            } else if (a, b) == (3, 3) {
                counts[3] += 1;
                assert_eq!(i.mnemonic, field);
                assert_eq!(i.operands(), &[Imm((m >> 1).into())]);
            } else {
                counts[4] += 1;
                let form = system::Form::of(&i).unwrap();
                assert_eq!(form.field_name(), Some(field));
                let value = if a == 1 { m & 1 } else { m };
                assert_eq!(
                    i.operands(),
                    &[Imm(form.field().unwrap().into()), Imm(value.into())]
                );
            }
            #[cfg(feature = "encode")]
            {
                let mut out = [0xa5; 4];
                if i.available {
                    assert_eq!(encode(&i, 4, &mut out), Ok(4));
                    assert_eq!(out, bytes);
                } else {
                    let err = if sbz { Error::Operand } else { Error::Profile };
                    let mut changed = i;
                    for available in [false, true] {
                        changed.available = available;
                        assert_eq!(encode(&changed, 4, &mut out), Err(err), "{w:08x}");
                        assert_eq!(out, [0xa5; 4]);
                    }
                }
            }
            #[cfg(feature = "asm")]
            {
                let rebuilt = if flags {
                    integer::Form::of(&i).unwrap().assemble(p, 4, &[], None)
                } else if (a, b) == (3, 3) {
                    sme::assemble(p, 4, sme::Op::of(&i).unwrap(), i.operands())
                } else {
                    system::Form::of(&i).unwrap().assemble(p, 4, i.operands())
                };
                if enabled {
                    let j = rebuilt.unwrap();
                    assert_eq!(j.effects, i.effects);
                    assert_eq!(j.modifiers & SYSTEM_SBZ, 0);
                    let mut raw = [0; 4];
                    assert_eq!(encode(&j, 4, &mut raw), Ok(4));
                    assert_eq!(u32::from_le_bytes(raw), if sbz { w & !0xf00 } else { w });
                } else {
                    assert_eq!(rebuilt, Err(Error::Profile));
                }
            }
        }
        assert_eq!(counts, [838, 45, 3, 6, 132]);
    }
}

#[cfg(feature = "format")]
#[test]
#[ignore = "Requires llvm-mc, VARCHA_AARCHMRS and VARCHA_LLVM_ARM23 with llvm-objdump alongside llc"]
fn llvm_arm23_a64_profiles_pstate() {
    let script =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/a64_inventory/pstate.py");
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
    assert_eq!(listing.lines().count(), 1024);
    for ((_, _, _, w), row) in selectors().zip(listing.lines()) {
        let (word, rest) = row.split_once(' ').unwrap();
        let (enabled, expected) = rest.split_once(' ').unwrap();
        assert_eq!(u32::from_str_radix(word, 16).unwrap(), w);
        let bytes = w.to_le_bytes();
        let actual = decode(FULL, &bytes, 0, State::default(), true);
        let apple = decode(APPLE_M1_LLVM, &bytes, 0, State::default(), true);
        assert_eq!(apple.unwrap().0.available, enabled == "1", "{w:08x}");
        let i = actual.unwrap().0;
        if expected.starts_with("msr s0_") {
            assert_eq!(enabled, "0");
            assert_eq!(i.code, system::UNALLOCATED_PSTATE, "{w:08x}");
        }
        let mut shown = String::new();
        format(&i, varcha_core::Syntax::Default, &mut shown).unwrap();
        assert_eq!(shown, expected, "{w:08x}");
    }
}

// LLVM MC 21.1.0 alone suffices for the unallocated selectors. It prints the
// generic S0_ spelling for exactly these 838 words, including the ten
// corroborated MSR_SI_pstate inventory witnesses, and re-encodes each word.
#[cfg(feature = "format")]
#[test]
#[ignore = "Requires llvm-mc 21.1.0 on PATH"]
fn llvm_mc21_unallocated_pstate_spelling() {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let input: String = selectors()
        .map(|(.., w)| {
            let b = w.to_le_bytes();
            format!(
                "[0x{:02x},0x{:02x},0x{:02x},0x{:02x}]\n",
                b[0], b[1], b[2], b[3]
            )
        })
        .collect();
    let mut child = Command::new("llvm-mc")
        .args([
            "--disassemble",
            "--show-encoding",
            "--triple=aarch64",
            "-mattr=+all",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let writer = std::thread::spawn(move || stdin.write_all(input.as_bytes()));
    let output = child.wait_with_output().unwrap();
    writer.join().unwrap().unwrap();
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    let lines: Vec<_> = text.lines().filter(|l| l.contains("encoding: [")).collect();
    assert_eq!(lines.len(), 1024);
    let mut generic = 0;
    for ((.., w), line) in selectors().zip(lines) {
        let (asm, encoding) = line.split_once("//").unwrap();
        let asm = asm.split_whitespace().collect::<Vec<_>>().join(" ");
        let asm = asm.to_ascii_lowercase();
        let b = w.to_le_bytes();
        let (i, _) = decode(FULL, &b, 0, State::default(), true).unwrap();
        if !asm.starts_with("msr s0_") {
            assert_ne!(i.code, system::UNALLOCATED_PSTATE, "{w:08x} {asm}");
            continue;
        }
        generic += 1;
        // The flag operations re-emit a zero CRm. Generic words keep all bits.
        let expected = format!(
            "encoding: [0x{:02x},0x{:02x},0x{:02x},0x{:02x}]",
            b[0], b[1], b[2], b[3]
        );
        assert_eq!(encoding.trim(), expected, "{w:08x}");
        assert_eq!(i.code, system::UNALLOCATED_PSTATE, "{w:08x} {asm}");
        let mut shown = String::new();
        format(&i, varcha_core::Syntax::Default, &mut shown).unwrap();
        assert_eq!(shown, asm, "{w:08x}");
    }
    assert_eq!(generic, 838);
}
