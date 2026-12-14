#![cfg(all(feature = "asm", feature = "format"))]
use std::{collections::BTreeSet, env, fs, path::PathBuf};
use varcha_core::{Error, Flow, Instruction, Operand, Profile, Syntax, Target};
use varcha_x86::{CyrixOp::*, Register as R, *};

fn profile(mode: u32, hi: u64) -> Profile {
    Profile::new(Target::X86, mode)
        .with_options(ALL_FEATURES | STRICT_ENCODING)
        .with_extensions(ALL_EXTENSIONS)
        .with_extensions_1(hi)
}

fn canonical(i: &Instruction<'_>) -> Vec<u8> {
    let mut buffer = [0; 15];
    let n = encode(i, 0x1234, &mut buffer).unwrap();
    let (fresh, _) = decode_fields(i.profile, &buffer[..n], 0x1234, true).unwrap();
    assert_eq!(fresh.bytes.len(), n);
    assert_eq!(fresh.code, i.code);
    assert_eq!(fresh.flow, i.flow);
    assert_eq!(fresh.effects, i.effects);
    assert_eq!(fresh.operands(), i.operands());
    buffer[..n].to_vec()
}

#[test]
fn all_modrm_combinations() {
    let mut counts = [0; 2];
    for mode in [16, 32] {
        let p = profile(mode, CYRIX);
        for byte in [
            0x36, 0x37, 0x78, 0x79, 0x7a, 0x7b, 0x7c, 0x7d, 0x50, 0x51, 0x52, 0x54, 0x55, 0x58,
            0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e,
        ] {
            for mr in 0..=255 {
                let raw = [0x0f, byte, mr, 0x56, 1, 2, 3, 4];
                let reg = (mr >> 3) & 7;
                let valid = match byte {
                    0x36 | 0x37 => reg == 0,
                    0x78 | 0x79 => reg < 6 && mr < 0xc0,
                    0x7a..=0x7d => reg == 0 && mr < 0xc0,
                    0x54 | 0x58 | 0x5a..=0x5c | 0x5e => mr < 0xc0,
                    _ => true,
                };
                let result = decode_fields(p, &raw, 0x1234, true);
                counts[usize::from(valid)] += 1;
                if !valid {
                    assert_eq!(result.unwrap_err(), Error::Invalid, "{raw:x?}");
                    let loose = p.with_options(ALL_FEATURES);
                    let (i, fields) = decode_fields(loose, &raw, 0x1234, true).unwrap();
                    assert_eq!(fields.modrm, Some(2));
                    assert!(!i.available && i.modifiers & INVALID_ENCODING != 0);
                    assert_eq!(encode(&i, i.ip, &mut []), Err(Error::Profile));
                    let short = &raw[..i.bytes.len() - 1];
                    assert_eq!(decode_fields(loose, short, 0, true), Err(Error::Truncated));
                    assert!(matches!(
                        decode_fields(loose, short, 0, false),
                        Err(Error::NeedMore(_))
                    ));
                    continue;
                }
                let (i, fields) = result.unwrap();
                assert!(i.available);
                assert_eq!(fields.modrm, Some(2));
                assert_eq!(fields.opcode.offset, 1);
                let op = cyrix_op(&i).unwrap();
                let args = i.operands();
                let built = op.build(p, args).unwrap();
                assert_eq!(built.code, i.code);
                assert_eq!(canonical(&built), canonical(&i));
                let short = &i.bytes[..i.bytes.len() - 1];
                assert_eq!(
                    decode_fields(p, short, 0, true).unwrap_err(),
                    Error::Truncated
                );
                assert!(matches!(
                    decode_fields(p, short, 0, false),
                    Err(Error::NeedMore(_))
                ));
            }
        }
    }
    assert_eq!(counts, [3968, 6272]);
}

#[test]
fn dialects_and_modern_collisions() {
    let p = profile(32, CYRIX);
    let both = profile(32, CYRIX_DMI | CYRIX);
    let get = |p, bytes: &'static [u8]| decode_fields(p, bytes, 0, true).unwrap().0;
    assert_eq!(cyrix_op(&get(p, &[15, 0x3a])), Some(Bb0Reset));
    let rdm = get(both, &[15, 0x3a, 0xcc]);
    assert_eq!(cyrix_op(&rdm), Some(Rdm));
    assert_eq!(rdm.bytes.len(), 2);
    assert_eq!(rdm.effects.written, STATUS | DF | IF | AC);
    assert!(matches!(Bb0Reset.build(both, &[]), Err(Error::Profile)));
    assert_eq!(get(p, &[15, 0x38, 0x80]).bytes.len(), 2);
    let early = profile(16, CYRIX_SMINT_0F7E);
    let smint = Mnemonic::named("smint").unwrap();
    assert_eq!(
        canonical(&select(early, smint, &[], Modifiers::NONE).unwrap()),
        [15, 0x7e]
    );
    assert_eq!(
        canonical(&select(p, smint, &[], Modifiers::NONE).unwrap()),
        [15, 0x38]
    );
    let pair = [R::mm(1).unwrap().operand(), R::mm(3).unwrap().operand()];
    let pmulhrw = Mnemonic::named("pmulhrw").unwrap();
    assert_eq!(
        canonical(&select(p, pmulhrw, &pair, Modifiers::NONE).unwrap()),
        [15, 0x59, 0xcb]
    );
    assert_eq!(
        canonical(&D3NowOp::Pmulhrw.build(p, &pair).unwrap()),
        [15, 15, 0xcb, 0xb7]
    );
    assert_eq!(
        decode_fields(profile(64, CYRIX), &[0x90], 0, true).unwrap_err(),
        Error::Profile
    );
    let standard = profile(32, 0);
    for (bytes, hi) in [
        (&[0x0f, 0x37][..], CYRIX_SHR),
        (&[0x0f, 0x58, 0xc0], CYRIX_EMMI),
        (&[0x0f, 0x7e, 0xc0], CYRIX_SMINT_0F7E),
        (&[0x0f, 0x38, 0xf0, 0x02], CYRIX_SMM),
        (&[0x66, 0x0f, 0x3a, 0x0f, 0xc1, 1], CYRIX_DDI),
    ] {
        let mut i = get(standard, bytes);
        assert_eq!(canonical(&i), bytes);
        i.profile = profile(32, hi);
        assert_eq!(encode(&i, 0, &mut [0; 15]), Err(Error::Profile));
    }
}

#[test]
fn feature_access_and_editing() {
    for (bytes, mask, disabled) in [
        (&[0x0f, 0x51, 0xca][..], CYRIX_EMMI, ALL_FEATURES & !MMX),
        (&[0xd9, 0xe6], CYRIX_FPU, NO_X87),
    ] {
        let (i, _) =
            decode_fields(profile(32, mask).with_options(disabled), bytes, 0, true).unwrap();
        assert!(!i.available);
        assert_eq!(cyrix_op(&i).unwrap().extensions_1(), mask);
        assert_eq!(encode(&i, 0, &mut []), Err(Error::Profile));
    }
    let p = profile(32, CYRIX);
    let raw = [0x64, 0x66, 0x67, 0x0f, 0x78, 0x48, 0xf0];
    let (i, fields) = decode_fields(p, &raw, 0, true).unwrap();
    assert_eq!(i.bytes, raw);
    assert_eq!(fields.opcode.offset, 4);
    assert_eq!(fields.modrm, Some(5));
    assert_eq!(canonical(&i), [0x64, 0x67, 15, 0x78, 0x48, 0xf0]);
    let changed = exact(&i, &[i.operands[0], R::GS.operand()]).unwrap();
    assert_eq!(canonical(&changed), [0x64, 0x67, 15, 0x78, 0x68, 0xf0]);
    assert!(exact(&i, &[R::EAX.operand(), R::GS.operand()]).is_err());
    assert!(exact(&i, &[i.operands[0], R::AX.operand()]).is_err());
    assert!(
        Rsldt
            .build(p, &[Operand::Mem(R::EAX.memory(0, 64))])
            .is_err()
    );
    assert!(Pmvzb.build(p, &[R::mm(2).unwrap().operand(); 2]).is_err());
    let lock = &[0xf0, 15, 0x36, 0];
    assert_eq!(decode_fields(p, lock, 0, true).unwrap_err(), Error::Invalid);
    let loose = p.with_options(ALL_FEATURES);
    let (illegal, _) = decode_fields(loose, lock, 0, true).unwrap();
    assert!(!illegal.available);
    assert_eq!(
        diagnostics(&illegal, None).unwrap().lock,
        LockUse::Forbidden
    );
    let (i, _) = decode_fields(p, &[0xd9, 0xe6], 0, true).unwrap();
    assert_eq!(x87_stack(&i), Some(X87StackEffect::Pop));
    let (unknown, _) = decode_fields(p, &[0xde, 0xd8], 0, true).unwrap();
    assert_eq!(cyrix_effects(&unknown), None);
    assert_eq!(x87_stack(&unknown), None);
    assert!(Mnemonic::named("undoc").is_err());
}

#[test]
fn memory_and_register_syntax() {
    let p = profile(32, CYRIX);
    for (raw, syntax, expected) in [
        (
            &[15, 0x78, 0x08][..],
            Syntax::Intel,
            "svdc tbyte ptr [eax], cs",
        ),
        (&[15, 0x79, 0x18], Syntax::Nasm, "rsdc ds, tword [eax]"),
        (&[15, 0x51, 0xcd], Syntax::Gas, "paddsiw %mm5, %mm1"),
        (&[15, 0x36, 0xc2], Syntax::Intel, "rdshr edx"),
        (&[15, 0x3c], Syntax::Intel, "cpu_write"),
        (
            &[15, 0x5e, 0x08],
            Syntax::Intel,
            "pmachriw mm1, qword ptr [eax]",
        ),
    ] {
        let i = decode_fields(p, raw, 0, true).unwrap().0;
        let mut s = String::new();
        format(&i, syntax, &mut s).unwrap();
        assert_eq!(s, expected);
    }
}

fn hex(text: &str) -> Vec<u8> {
    let text = text.replace(' ', "");
    (0..text.len())
        .step_by(2)
        .map(|pos| u8::from_str_radix(&text[pos..pos + 2], 16).unwrap())
        .collect()
}

fn item<'a>(tokens: &'a str, prefix: &str) -> Option<&'a str> {
    tokens
        .split_whitespace()
        .find_map(|value| value.strip_prefix(prefix))
}

fn fixture_profile(bits: u32, line: &str) -> Profile {
    let mut mask = 0;
    for opt in line.split_whitespace() {
        mask |= match opt {
            "decopt=Cyrix" => CYRIX,
            "decopt=Cyrix_DMI" => CYRIX_DMI,
            "decopt=Cyrix_SMINT_0F7E" => CYRIX_SMINT_0F7E,
            _ => 0,
        };
    }
    let p = profile(bits, mask);
    if line.contains("decopt=NoInvalidCheck") {
        p.with_options(ALL_FEATURES)
    } else {
        p
    }
}

fn compare_operand(operand: Operand<'_>, expected: &str) {
    let fields = expected.split(';').collect::<Vec<_>>();
    if fields[0] == "r" {
        let r = match fields[1] {
            "edx" => R::EDX,
            "cs" => R::CS,
            "ds" => R::DS,
            s => R::mm(s.strip_prefix("mm").unwrap().parse().unwrap()).unwrap(),
        };
        assert_eq!(operand, r.operand());
    } else {
        let Operand::Mem(m) = operand else {
            panic!("{expected}")
        };
        let pair = match (fields[2], fields[3]) {
            ("eax", "") => (R::EAX.id(), 0),
            ("bx", "si") => (R::gpr(3, 16).unwrap().id(), R::SI.id()),
            _ => panic!("{expected}"),
        };
        let width = match fields[7] {
            "UInt32" => 32,
            "SegmentDescSelector" => 80,
            s if s.starts_with("Packed64_") => 64,
            _ => panic!("{expected}"),
        };
        assert_eq!((m.base, m.index), pair);
        assert_eq!((m.scale, m.displacement, m.width), (1, 0, width));
    }
}

fn compare_info(i: &Instruction<'_>, tags: &str) {
    let mut reads = 0;
    let mut writes = 0;
    for (n, prefix) in ["op0=", "op1="].into_iter().enumerate() {
        if let Some(access) = item(tags, prefix) {
            reads |= u8::from(access.contains('r')) << n;
            writes |= u8::from(access.contains('w')) << n;
        }
    }
    assert_eq!(
        (i.effects.reads, i.effects.writes),
        (reads, writes),
        "{tags}"
    );
    let flow = match item(tags, "flow=") {
        Some("Interrupt") => Flow::Trap,
        Some("Return") => Flow::Return,
        None => Flow::Next,
        _ => panic!("{tags}"),
    };
    assert_eq!(i.flow, flow);
    let d = diagnostics(i, Some(3)).unwrap();
    assert_eq!(d.requires_ring0, tags.contains("priv"));
    let k = cyrix_op(i).unwrap();
    let Some(e) = cyrix_effects(i) else {
        assert_eq!(i.mnemonic, "undoc");
        return;
    };
    assert_eq!(e.conditional_write, tags.contains("op0=rcw"));
    if k.extensions_1() == CYRIX_EMMI {
        let (mut r, mut w) = (e.mm_read, e.mm_written);
        for (n, operand) in i.operands().iter().enumerate() {
            if let Operand::Reg(id) = operand {
                let bit = 1 << R::from_id(*id).unwrap().index();
                if reads & (1 << n) != 0 {
                    r |= bit;
                }
                if writes & (1 << n) != 0 {
                    w |= bit;
                }
            }
        }
        let (mut rr, mut rw) = (0, 0);
        for tag in tags.split_whitespace() {
            if let Some((access, reg)) = tag.split_once("=mm") {
                let bit = 1 << reg.parse::<u8>().unwrap();
                if access.contains('r') {
                    rr |= bit;
                }
                if access.contains('w') {
                    rw |= bit;
                }
            }
        }
        assert_eq!((r, w), (rr, rw), "{tags}");
    } else if k.extensions_1() == CYRIX_FPU {
        let status = |key| {
            item(tags, key)
                .unwrap_or("")
                .bytes()
                .fold(0, |v, c| v | 1 << (c - b'0'))
        };
        assert_eq!(e.c_written, status("fw="));
        assert_eq!(e.c_cleared, status("fc="));
        assert_eq!(e.c_undefined, status("fu="));
        assert_eq!(
            e.st0_read,
            tags.contains("r=st0") || tags.contains("rw=st0")
        );
        assert_eq!(e.st0_written, tags.contains("rw=st0"));
        assert_eq!(
            x87_stack(i) == Some(X87StackEffect::Pop),
            tags.contains("fpu-inc=1")
        );
    } else if k.extensions_1() == CYRIX_DDI {
        let read = item(tags, "r=").unwrap_or("");
        assert_eq!(
            e.gpr_read,
            u8::from(read.contains("eax")) | u8::from(read.contains("ebx")) << 3
        );
        assert_eq!(e.gpr_written, u8::from(tags.contains("w=eax")));
    } else if k == Rdm {
        assert_eq!(item(tags, "fw="), Some("acopszidA"));
        assert_eq!(i.effects.written, STATUS | DF | IF | AC);
    }
}

#[test]
#[ignore = "Requires VARCHA_ICED_FIXTURES at the pinned Intel fixture directory"]
fn cyrix_fork_inventory() {
    let root = PathBuf::from(env::var_os("VARCHA_ICED_FIXTURES").unwrap());
    let mut ids = BTreeSet::new();
    let mut counts = [0; 3];
    for bits in [16, 32] {
        for (info, path) in [
            (false, format!("Decoder/DecoderTest{bits}.txt")),
            (
                true,
                format!("InstructionInfo/InstructionInfoTest_{bits}.txt"),
            ),
        ] {
            let text = fs::read_to_string(root.join(path)).unwrap();
            for line in text
                .lines()
                .filter(|l| l.contains("decopt=Cyrix") && !l.starts_with("0F0F"))
            {
                let cols = line.split(',').map(str::trim).collect::<Vec<_>>();
                let raw = hex(cols[0]);
                let p = fixture_profile(bits, line);
                let decoded = decode_fields(p, &raw, 0, true);
                if cols[1] == "INVALID" {
                    let strict = p.with_options(p.options | STRICT_ENCODING);
                    assert_eq!(
                        decode_fields(strict, &raw, 0, true),
                        Err(Error::Invalid),
                        "{line}"
                    );
                    let loose = p.with_options(p.options & !STRICT_ENCODING);
                    let (i, _) = decode_fields(loose, &raw, 0, true).unwrap();
                    assert_eq!(i.bytes, raw);
                    assert!(!i.available && i.modifiers & INVALID_ENCODING != 0);
                    assert_eq!(encode(&i, 0, &mut []), Err(Error::Profile));
                    counts[0] += 1;
                    continue;
                }
                let (i, _) = decoded.unwrap_or_else(|e| panic!("{e} {line}"));
                assert!(i.available, "{line}");
                assert_eq!(i.bytes, raw);
                let k = cyrix_op(&i).unwrap();
                let pair = raw.strip_prefix(&[0x66]).unwrap_or(&raw);
                assert_eq!(CyrixOp::ALL[k as usize].1.to_be_bytes(), pair[..2]);
                if info {
                    compare_info(&i, cols[4]);
                    counts[2] += 1;
                    continue;
                }
                ids.insert(i.code);
                assert_eq!(i.mnemonic, cols[2].to_ascii_lowercase());
                assert_eq!(i.operands().len(), cols[3].parse::<usize>().unwrap());
                for (idx, &operand) in i.operands().iter().enumerate() {
                    compare_operand(operand, item(cols[4], &format!("op{idx}=")).unwrap());
                }
                let expected = item(cols[4], "enc=").map_or_else(|| raw.clone(), hex);
                assert_eq!(canonical(&i), expected, "{line}");
                let built = k.build(p, i.operands()).unwrap();
                assert_eq!(i.code, built.code);
                assert_eq!(canonical(&built), expected);
                assert_eq!(canonical(&exact(&i, i.operands()).unwrap()), expected);
                assert_eq!(
                    canonical(&from_code(p, i.code, i.modifiers, i.operands()).unwrap()),
                    expected
                );
                if i.mnemonic != "undoc" {
                    let op = Mnemonic::named(i.mnemonic).unwrap();
                    assert_eq!(
                        canonical(&select(p, op, i.operands(), Modifiers::NONE).unwrap()),
                        expected
                    );
                }
                counts[1] += 1;
            }
        }
    }
    assert_eq!(ids.len(), 40);
    assert_eq!(counts, [124, 140, 117]);
    println!("Cyrix matched {counts:?} invalid, valid and instruction-info records");
}
