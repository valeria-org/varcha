use varcha_core::{Error, Instruction, Profile, Target};
use varcha_x86::{Register as R, *};
#[cfg(all(feature = "format", feature = "asm"))]
mod llvm;

fn parse(bytes: &[u8]) -> Instruction<'_> {
    decode_fields(DEFAULT, bytes, 0, true).unwrap().0
}

fn snapshot(i: &Instruction<'_>, count: Option<u64>) -> (UsageSummary, Vec<Usage>) {
    let mut uses = Vec::new();
    let mut visit = |item| uses.push(item);
    let summary = match count {
        Some(n) => usage_with_repeat(i, i.profile.mode, n, &mut visit),
        None => usage(i, &mut visit),
    }
    .unwrap();
    (summary, uses)
}

#[test]
fn known_repeat_counts_keep_only_possible_inputs() {
    // An address-size override selects ECX independently of the qword size.
    let i = parse(&[0x64, 0x67, 0xf3, 0x48, 0xa7]);
    let (skipped, events) = snapshot(&i, Some(1 << 32));
    assert_eq!(skipped.effects, Default::default());
    assert_eq!(skipped.unknown, UNKNOWN_CONDITION);
    assert_eq!(
        events,
        [Usage::Register(RegisterUse {
            register: R::ECX,
            access: Access::ReadConditionalWrite,
            zero_extends_to: Some(R::RCX),
            operand: None,
            role: UseRole::String,
        })]
    );
    let (active, events) = snapshot(&i, Some(1 + (1 << 32)));
    assert_eq!(active.unknown, 0);
    assert_eq!((active.effects.read, active.effects.written), (DF, STATUS));
    assert_eq!(active.effects.reads, 3);
    assert!(events.contains(&Usage::Register(RegisterUse {
        register: R::FS,
        role: UseRole::Segment,
        operand: Some(0),
        access: Access::Read,
        zero_extends_to: None,
    })));
    assert_eq!(
        events
            .iter()
            .filter(|e| matches!(e, Usage::Memory(m)
        if m.access == Access::Read && m.memory.width == 64 && m.address_bits == 32))
            .count(),
        2
    );
    // Comparing a second element is optional. Its first access is certain.
    assert_eq!(snapshot(&i, Some(2)), (active, events));
    let zero = snapshot(&parse(&[0xf2, 0xae]), Some(0));
    assert_eq!(zero.0.unknown, 0);
    assert_eq!(zero.0.effects, Default::default());
    assert!(matches!(zero.1.as_slice(), [Usage::Register(r)] if
        r.register == R::RCX && r.access == Access::Read && r.zero_extends_to.is_none()));
    for raw in [
        &[0xf0, 0xf3, 0xa4][..],
        &[0xf2, 0xa4],
        &[0xf3, 0x90],
        &[0x50],
    ] {
        let i = parse(raw);
        assert_eq!(snapshot(&i, None), snapshot(&i, Some(0)));
        assert_eq!(snapshot(&i, None), snapshot(&i, Some(1)));
    }
    let mut unavailable = parse(&[0xf3, 0xa5]);
    unavailable.available = false;
    assert_eq!(
        snapshot(&unavailable, None),
        snapshot(&unavailable, Some(0))
    );
    assert_eq!(
        usage_with_repeat(&i, 32, 0, |_| panic!()),
        Err(Error::Profile)
    );
}

#[cfg(feature = "asm")]
#[test]
fn known_counts_across_typed_and_decoded_string_forms() {
    for i in variants() {
        let mut bytes = [0; 15];
        let n = encode(&i, 0, &mut bytes).unwrap();
        let mut j = decode_fields(i.profile, &bytes[..n], 0, true).unwrap().0;
        j.mnemonic = "";
        let s = string_info(&i).unwrap();
        let mask = u64::MAX >> (64 - s.address_bits);
        for count in [0, 1, 2, mask.wrapping_add(1), u64::MAX] {
            let (summary, uses) = snapshot(&i, Some(count));
            assert_eq!(snapshot(&j, Some(count)), (summary, uses.clone()));
            let Some(counter) = s.counter else {
                assert_eq!(snapshot(&i, None), (summary, uses));
                continue;
            };
            let skipped = count & mask == 0;
            let upper = skipped && i.profile.mode == 64 && s.address_bits == 32;
            assert_eq!(summary.unknown, if upper { UNKNOWN_CONDITION } else { 0 });
            assert_eq!(summary.stack_delta, Some(0));
            let access = if upper {
                Access::ReadConditionalWrite
            } else if skipped {
                Access::Read
            } else {
                Access::ReadWrite
            };
            assert!(uses.contains(&Usage::Register(RegisterUse {
                register: counter,
                access,
                role: UseRole::String,
                operand: None,
                zero_extends_to: (counter == R::ECX && i.profile.mode == 64).then_some(R::RCX),
            })));
            if skipped {
                assert_eq!(summary.effects, Default::default());
                let indexes = match (upper, s.operation) {
                    (true, StringOp::Movs) => &[R::EDI, R::ESI][..],
                    (true, StringOp::Stos) => &[R::EDI][..],
                    _ => &[],
                };
                assert_eq!(uses.len(), 1 + indexes.len());
                for &index in indexes {
                    assert!(uses.iter().any(|e| matches!(e, Usage::Register(r) if
                        r.register == index && r.access == Access::ConditionalReadWrite &&
                        r.zero_extends_to == Some(if index == R::EDI { R::RDI } else { R::RSI }))));
                }
            } else {
                assert_eq!(summary.effects, i.effects);
                assert!(uses.iter().all(|e| matches!(
                    match e {
                        Usage::Register(r) => r.access,
                        Usage::Memory(m) => m.access,
                    },
                    Access::Read | Access::Write | Access::ReadWrite
                )));
            }
        }
    }
}

#[test]
fn repeat_checks_initial_count_before_access_and_new_zf_after_compare() {
    let cmps = parse(&[0x64, 0x67, 0xf2, 0xf3, 0x48, 0xa7]);
    let info = string_info(&cmps).unwrap();
    assert_eq!(
        info,
        StringInfo {
            operation: StringOp::Cmps,
            repeat: Repeat::Repe,
            element_bits: 64,
            address_bits: 32,
            source_index: Some(R::ESI),
            destination_index: Some(R::EDI),
            counter: Some(R::ECX),
            source_segment: Some(0x64),
        }
    );
    assert_eq!(info.step(DF), -8);
    assert_eq!(info.step(0), 8);
    assert_eq!(info.iterations(1 << 32), Some((0, 0)));
    assert_eq!(info.iterations(9), Some((1, 9)));
    assert_eq!(cmps.effects.read, DF);
    for cl in [None, Some(0), Some(1)] {
        assert_eq!(flags(&cmps, cl).may_preserve, STATUS);
        assert_eq!(flags(&cmps, cl).definitely_overwritten, 0);
    }
    assert_eq!(flags(&parse(&[0xae]), None).definitely_overwritten, STATUS);
    let scas = string_info(&parse(&[0xf3, 0xf2, 0xae])).unwrap();
    assert_eq!(scas.repeat, Repeat::Repne);
    assert_eq!(scas.source_segment, None);
    assert_eq!(scas.iterations(0), Some((0, 0)));
    assert_eq!(scas.iterations(u64::MAX), Some((1, u64::MAX)));
    let once = string_info(&parse(&[0x66, 0xad])).unwrap();
    assert_eq!(once.counter, None);
    assert_eq!(once.iterations(0), Some((1, 1)));
    assert_eq!(once.source_segment, Some(0x3e));
    assert_eq!(once.destination_index, None);
    let mov = string_info(&parse(&[0xf3, 0xa4])).unwrap();
    assert_eq!(mov.iterations(12), Some((12, 12)));
    let f2 = string_info(&parse(&[0xf2, 0xa4])).unwrap();
    assert_eq!(f2.repeat, Repeat::UnspecifiedF2);
    assert_eq!(f2.iterations(0), None);
    assert_eq!(f2.counter, None);
    assert_eq!(string_info(&parse(&[0x90])), None);
}

#[test]
fn redundant_segments_keep_the_last_effective_source() {
    let segments = [0x26, 0x2e, 0x36, 0x3e, 0x64, 0x65];
    for mode in [16, 32, 64] {
        let p = Profile::new(Target::X86, mode);
        for first in segments {
            for second in segments {
                let effective = if mode == 64 && first >= 0x64 && second < 0x64 {
                    first
                } else {
                    second
                };
                for op in [0x6e, 0xa4, 0xa6, 0xac] {
                    let bytes = [first, second, op];
                    let i = decode_fields(p, &bytes, 0, true).unwrap().0;
                    assert_eq!(i.bytes, bytes);
                    assert_eq!(string_info(&i).unwrap().source_segment, Some(effective));
                    #[cfg(feature = "encode")]
                    {
                        let mut out = [0; 2];
                        assert_eq!(encode(&i, 0, &mut out), Ok(2));
                        assert_eq!(out, [effective, op]);
                    }
                }
            }
        }
    }
    let i = parse(&[0x64, 0x48, 0x26, 0xa5]);
    assert_eq!(i.mnemonic, "movsd");
    assert_eq!(string_info(&i).unwrap().source_segment, Some(0x64));
}

#[test]
fn forbidden_lock_retains_length_and_repetition() {
    for op in [
        0x6c, 0x6d, 0x6e, 0x6f, 0xa4, 0xa5, 0xa6, 0xa7, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf,
    ] {
        let bytes = [0xf3, 0xf0, op, 0x90];
        let i = parse(&bytes);
        assert_eq!(i.bytes, &bytes[..3]);
        assert!(!i.available);
        assert_eq!(
            diagnostics(&i, None).unwrap().fault,
            Some(Exception::InvalidOpcode)
        );
        assert_eq!(string_info(&i).unwrap().counter, Some(R::RCX));
        let p = DEFAULT.with_options(DEFAULT.options | STRICT_ENCODING);
        assert_eq!(
            decode_fields(p, &bytes, 0, true).unwrap_err(),
            Error::Invalid
        );
    }
}

#[cfg(feature = "asm")]
fn variants() -> Vec<Instruction<'static>> {
    let mut cases = Vec::new();
    for mode in [16, 32, 64] {
        let p = Profile::new(Target::X86, mode);
        for (_, mnemonic) in mnemonics() {
            let Mnemonic::StringForm(kind, bits) = mnemonic else {
                continue;
            };
            if mode != 64 && bits == 64 {
                assert!(string(p, kind, bits, 0).is_err());
                continue;
            }
            for address in [Modifiers::NONE, Modifiers::ADDRESS_OVERRIDE] {
                for rep in [Modifiers::NONE, Modifiers::REP, Modifiers::REPNE] {
                    let i = select(p, mnemonic, &[], address | rep).unwrap();
                    assert_eq!(select(p, mnemonic, i.operands(), address | rep).unwrap(), i);
                    cases.push(i);
                }
            }
        }
    }
    assert_eq!(cases.len(), 408);
    cases
}

#[cfg(feature = "asm")]
#[test]
fn every_size_and_count_register_roundtrips_with_implicit_operands() {
    for i in variants() {
        let mut bytes = [0; 15];
        let n = encode(&i, 0, &mut bytes).unwrap();
        let (j, fields) = decode_fields(i.profile, &bytes[..n], 0, true).unwrap();
        let last = (n - 1) as u8;
        assert_eq!(
            fields,
            Fields {
                prefixes: Span {
                    offset: 0,
                    len: last
                },
                opcode: Span {
                    offset: last,
                    len: 1
                },
                ..Fields::default()
            }
        );
        assert_eq!(j.code, i.code);
        assert_eq!(j.effects, i.effects);
        assert_eq!(j.operands(), i.operands());
        assert_eq!(j.modifiers, i.modifiers);
        assert_eq!(string_info(&j), string_info(&i));
        assert!(decode_fields(i.profile, &bytes[..n - 1], 0, true).is_err());
        let mut wrong = j;
        wrong.operands.swap(0, 1);
        let mut out = [0x33; 15];
        assert_eq!(encode(&wrong, 0, &mut out), Err(Error::Operand));
        assert_eq!(out, [0x33; 15]);
    }
    assert!(string(DEFAULT, StringOp::Ins, 64, 0).is_err());
    assert!(string(DEFAULT, StringOp::Outs, 24, 0).is_err());
    let op = Mnemonic::named("movsb").unwrap();
    assert!(select(DEFAULT, op, &[], Modifiers::REP | Modifiers::REPNE).is_err());
    assert!(select(DEFAULT, op, &[], Modifiers::LOCK).is_err());
    assert!(select(DEFAULT, Mnemonic::Nop, &[], Modifiers::REP).is_err());
}

#[cfg(feature = "format")]
fn render_text(i: &Instruction<'_>, syntax: varcha_core::Syntax) -> String {
    let mut out = String::new();
    format(i, syntax, &mut out).unwrap();
    out
}
#[cfg(feature = "format")]
#[test]
fn only_si_side_can_be_overridden() {
    use varcha_core::Syntax::*;
    let i = parse(&[0x64, 0x67, 0xf3, 0xa5]);
    assert_eq!(
        render_text(&i, Intel),
        "rep movsd dword ptr es:[edi], dword ptr fs:[esi]"
    );
    assert_eq!(render_text(&i, Gas), "rep movsl %fs:(%esi), %es:(%edi)");
    assert_eq!(render_text(&i, Nasm), "a32 fs rep movsd");
    assert_eq!(
        render_text(&parse(&[0x64, 0xf3, 0xa6]), Intel),
        "repe cmpsb byte ptr fs:[rsi], byte ptr es:[rdi]"
    );
    assert_eq!(
        render_text(&parse(&[0x65, 0xf2, 0xaf]), Intel),
        "repne scasd eax, dword ptr es:[rdi]"
    );
}

#[cfg(all(feature = "format", feature = "asm"))]
#[test]
#[ignore = "Requires llvm-mc"]
fn llvm_string_assembly() {
    use varcha_core::Syntax::*;
    let mut cases = variants();
    cases.retain(|i| string_info(i).unwrap().repeat != Repeat::UnspecifiedF2);
    for syntax in [Intel, Gas] {
        let lines: Vec<_> = cases
            .iter()
            .map(|i| format!(".code{}\n{}", i.profile.mode, render_text(i, syntax)))
            .collect();
        for ((bytes, i), src) in llvm::assemble(&lines, syntax)
            .iter()
            .zip(&cases)
            .zip(&lines)
        {
            let (j, _) = decode_fields(i.profile, bytes, 0, true).unwrap();
            assert_eq!(j.bytes, bytes, "{src}");
            assert_eq!(j.code, i.code, "{src}");
            assert_eq!(j.operands(), i.operands(), "{src}");
            assert_eq!(j.modifiers, i.modifiers, "{src}");
        }
    }
    eprintln!("{} independent Intel and GAS assemblies", cases.len() * 2);
}

#[test]
#[ignore = "Set VARCHA_ICED_FIXTURES to iced/src/UnitTests/Intel"]
fn iced_string_accesses() {
    let root = std::path::PathBuf::from(std::env::var_os("VARCHA_ICED_FIXTURES").unwrap());
    for mode in [16, 32, 64] {
        let p = Profile::new(Target::X86, mode);
        let text = std::fs::read_to_string(
            root.join(format!("InstructionInfo/InstructionInfoTest_{mode}.txt")),
        )
        .unwrap();
        let mut total = 0;
        for line in text
            .lines()
            .filter(|s| !s.starts_with('#') && !s.trim().is_empty())
        {
            let fields: Vec<_> = line.split(',').map(str::trim).collect();
            if fields[2] != "Legacy"
                || !matches!(fields[3], "INTEL8086" | "INTEL186" | "INTEL386" | "X64")
                || !matches!(
                    fields[0].split_ascii_whitespace().last(),
                    Some(
                        "6C" | "6D"
                            | "6E"
                            | "6F"
                            | "A4"
                            | "A5"
                            | "A6"
                            | "A7"
                            | "AA"
                            | "AB"
                            | "AC"
                            | "AD"
                            | "AE"
                            | "AF"
                    )
                )
                || !fields[4].contains("fr=d")
            {
                continue;
            }
            let bytes: Vec<_> = fields[0]
                .split_ascii_whitespace()
                .map(|v| u8::from_str_radix(v, 16).unwrap())
                .collect();
            let (i, _) = decode_fields(p, &bytes, 0, true).unwrap();
            let s = string_info(&i).unwrap();
            assert_eq!(i.bytes, bytes);
            assert!(
                fields[1].to_ascii_lowercase().starts_with(i.mnemonic),
                "{line}"
            );
            assert_eq!(i.effects.read, DF);
            assert_eq!(
                i.effects.written,
                if fields[4].contains("fw=oszacp") {
                    STATUS
                } else {
                    0
                }
            );
            let conditional = s.repeat != Repeat::Once;
            let has = |attr: &str| fields[4].split_ascii_whitespace().any(|a| a == attr);
            for k in 0..2 {
                let read = i.effects.reads & (1 << k) != 0;
                let write = i.effects.writes & (1 << k) != 0;
                assert_ne!(read, write);
                let access = if read { "r" } else { "w" };
                assert!(
                    has(&format!(
                        "op{k}={}{}",
                        if conditional { "c" } else { "" },
                        access
                    )),
                    "{line}"
                );
            }
            if let Some(r) = s.counter {
                let name = match r {
                    R::CX => "cx",
                    R::ECX => "ecx",
                    R::RCX => "rcx",
                    _ => panic!(),
                };
                assert!(has(&format!("rcw={name}")), "{line}");
            }
            for r in [s.source_index, s.destination_index].into_iter().flatten() {
                let name = match r {
                    R::DI => "di",
                    R::SI => "si",
                    R::EDI => "edi",
                    R::ESI => "esi",
                    R::RDI => "rdi",
                    R::RSI => "rsi",
                    _ => panic!(),
                };
                let written = if mode == 64 {
                    match r {
                        R::EDI => "rdi",
                        R::ESI => "rsi",
                        _ => name,
                    }
                } else {
                    name
                };
                let c = if conditional { "c" } else { "" };
                assert!(
                    has(&format!("rw={name}"))
                        || has(&format!("{c}r={name}")) && has(&format!("{c}w={written}")),
                    "{line}"
                );
            }
            total += 1;
        }
        assert_eq!(total, if mode == 64 { 104 } else { 63 });
        eprintln!("{mode} bit: {total} instruction-info rows");
    }
}
