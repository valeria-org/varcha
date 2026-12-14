//! Processor generations before CPUID. See GENERATIONS.md.
//!
//! Every form of the generic 16- and 32-bit profiles, and a set of dialect
//! forms, is built, encoded and decoded again under each admissible
//! generation ceiling. The structural decode is unchanged. Availability,
//! strict decoding and the encoder follow the form's generation. The
//! reviewed iced differences of GENERATIONS.psv still decode as recorded.
//! No instruction is executed.
#![cfg(feature = "encode")]
use std::collections::BTreeMap;
use std::sync::OnceLock;
use varcha_core::{Error, Instruction, Profile, State, Summary, Target};
use varcha_x86::*;

fn base(mode: u32) -> Profile {
    let mut p = DEFAULT;
    p.mode = mode;
    p
}

fn with_generation(p: Profile, g: Generation) -> Profile {
    p.with_extensions_2(p.extensions_2 | g.profile_bits())
}

/// The forms of the generic profile of a mode. The walk is slow in a
/// debug build, so the tests share one per mode. The comparison client
/// check_generations covers the union over every dialect.
fn all_forms(mode: u32) -> &'static [u32] {
    static WALKS: [OnceLock<Vec<u32>>; 2] = [OnceLock::new(), OnceLock::new()];
    WALKS[usize::from(mode == 32)].get_or_init(|| forms(base(mode)).collect())
}

// Forms of the generic profile per introducing generation, oldest first.
// GENERATIONS.md records these and the dialect union. The 32-bit counts
// move short branches, JECXZ and LOOP to the 80386, since they update EIP
// or count with ECX there.
const COUNTS_16: [usize; 7] = [368, 29, 22, 278, 12, 1, 3788];
const COUNTS_32: [usize; 7] = [348, 29, 22, 298, 12, 1, 3788];

#[test]
fn forms_per_generation() {
    for (mode, expected) in [(16, COUNTS_16), (32, COUNTS_32)] {
        let mut counts = [0; 7];
        let p = base(mode);
        for &code in all_forms(mode) {
            let g = form_generation(p, code).unwrap();
            counts[g as usize] += 1;
            // The query is about the form, not the profile's ceiling.
            for ceiling in Generation::ALL {
                let q = with_generation(p, ceiling);
                if check_profile(q).is_ok() {
                    assert_eq!(form_generation(q, code), Ok(g));
                }
            }
        }
        assert_eq!(counts, expected, "mode {mode}");
        let mut long = DEFAULT;
        long.mode = 64;
        assert_eq!(
            form_generation(long, forms(long).next().unwrap()),
            Ok(Generation::Feature)
        );
    }
}

fn admissible(p: Profile, g: Generation) -> bool {
    let early = p.extensions_2 & EARLY_16 != 0;
    let expected = g == Generation::Feature
        || (p.mode == 16 || g >= Generation::I80386) && (!early || g == Generation::I8086);
    assert_eq!(
        check_profile(with_generation(p, g)).is_ok(),
        expected,
        "{g:?}"
    );
    expected
}

/// Decode, strict decoding, the compact decoder, the summary and the
/// encoder, for one encoded representative under every ceiling.
fn check_representative(p: Profile, code: u32, bytes: &[u8], totals: &mut BTreeMap<&str, usize>) {
    let (base, _) = decode(p, bytes, 0, State::default(), true).unwrap();
    assert_eq!(base.code, code);
    let g = generation(&base).unwrap();
    let base_strict = decode(
        p.with_options(p.options | STRICT_ENCODING),
        bytes,
        0,
        State::default(),
        true,
    )
    .is_ok();
    for ceiling in Generation::ALL {
        if !admissible(p, ceiling) {
            continue;
        }
        let q = with_generation(p, ceiling);
        let (i, _) = decode(q, bytes, 0, State::default(), true).unwrap();
        assert_eq!(
            (i.code, i.mnemonic, i.operands(), i.modifiers, i.bytes),
            (
                base.code,
                base.mnemonic,
                base.operands(),
                base.modifiers,
                base.bytes
            ),
            "{ceiling:?} {bytes:02x?}"
        );
        assert_eq!(generation(&i), Some(g));
        let admitted = g <= ceiling;
        assert_eq!(
            i.available,
            base.available && admitted,
            "{ceiling:?} {bytes:02x?}"
        );
        let reader = CompactDecoder::new(q).unwrap();
        let compact = reader.decode(bytes, 0, true).unwrap();
        assert_eq!(compact.is_available(), i.available);
        assert_eq!(
            decode_summary(q, bytes, 0, 3, true),
            Ok(Summary::from_instruction(&i, 3))
        );
        let strict = q.with_options(q.options | STRICT_ENCODING);
        match decode(strict, bytes, 0, State::default(), true) {
            Ok((s, _)) => {
                assert!(admitted && base_strict);
                assert_eq!(s.available, i.available);
            }
            Err(e) => {
                assert!(!admitted || !base_strict, "{ceiling:?} {bytes:02x?}");
                if base_strict {
                    assert_eq!(e, Error::Invalid);
                    *totals.entry("strict rejections").or_default() += 1;
                }
            }
        }
        let mut out = [0; 16];
        match encode(&i, 0, &mut out) {
            Ok(n) => {
                assert!(admitted);
                // Early aliases re-encode to their canonical opcode.
                let (j, _) = decode(q, &out[..n], 0, State::default(), true).unwrap();
                assert_eq!((j.code, j.operands()), (i.code, i.operands()));
            }
            Err(e) => {
                assert!(!i.available, "{ceiling:?} {bytes:02x?} {e:?}");
                if base.available {
                    assert!(!admitted);
                    assert_eq!(e, Error::Profile);
                    *totals.entry("encoder refusals").or_default() += 1;
                }
            }
        }
        if !admitted {
            *totals.entry("unavailable").or_default() += 1;
        }
    }
}

#[test]
fn ceilings_mark_later_forms_unavailable() {
    for mode in [16, 32] {
        let mut totals = BTreeMap::new();
        let p = base(mode);
        for &code in all_forms(mode) {
            let mut last = Vec::new();
            for shape in [OperandShape::Register, OperandShape::Memory] {
                let Ok(rep) = representative(p, code, shape) else {
                    continue;
                };
                let mut buf = [0; 16];
                let n = encode(&rep, 0, &mut buf).unwrap();
                if buf[..n] == last[..] {
                    continue;
                }
                last = buf[..n].to_vec();
                check_representative(p, code, &buf[..n], &mut totals);
            }
        }
        assert!(totals["unavailable"] > 0, "mode {mode}");
        assert!(totals["strict rejections"] > 0 && totals["encoder refusals"] > 0);
    }
}

/// Forms that only a dialect profile recognizes, with their generations.
#[test]
fn dialect_forms_follow_their_generation() {
    let hi = |mode, bits| base(mode).with_extensions_hi(base(mode).extensions_hi | bits);
    let mut totals = BTreeMap::new();
    for mode in [16, 32] {
        let historical = hi(mode, HISTORICAL);
        let early = base(16).with_extensions_2(EARLY_16);
        let amd = base(mode).with_extensions(base(mode).extensions | ALT_MOV_CR8);
        for (p, bytes, g) in [
            (historical, &[0x0f, 0x04][..], Generation::I80286), // storeall
            (historical, &[0x0f, 0x05], Generation::I80286),     // loadall
            (historical, &[0x0f, 0x07], Generation::I80386),     // loadall
            (historical, &[0x0f, 0x10, 0xd1], Generation::I80386), // umov
            (historical, &[0x0f, 0xa6, 0xca], Generation::I80386), // xbts
            (historical, &[0x0f, 0x00, 0xf1], Generation::Feature), // jmpe
            (
                hi(mode, CMPXCHG486A),
                &[0x0f, 0xa6, 0xd1],
                Generation::I80486,
            ),
            (hi(mode, OLD_FPU), &[0xdb, 0xe5], Generation::I80286), // frstpm
            (hi(mode, OLD_FPU), &[0xdf, 0xe1], Generation::I80386), // fnstdw
            (hi(mode, MOV_TR), &[0x0f, 0x24, 0xf1], Generation::I80386),
            (hi(mode, CYRIX), &[0x0f, 0x36, 0xc1], Generation::Feature), // rdshr
            (
                hi(mode, MPX),
                &[0x66, 0x0f, 0x1a, 0xca],
                Generation::Feature,
            ),
            (
                hi(mode, FORCE_RESERVED_NOP),
                &[0x0f, 0x18, 0xd1],
                Generation::Feature,
            ),
            (hi(mode, NO_PAUSE), &[0xf3, 0x90], Generation::I8086),
            (
                hi(mode, NO_WBNOINVD),
                &[0xf3, 0x0f, 0x09],
                Generation::I80486,
            ),
            (amd, &[0xf0, 0x0f, 0x20, 0xc1], Generation::Feature), // mov ecx, cr8
            (early, &[0x0f], Generation::I8086),
            (early, &[0x66, 0x00], Generation::I8086), // jne
            (early, &[0xc0, 0x34, 0x12], Generation::I8086), // ret 1234h
        ] {
            if p.mode != mode {
                continue;
            }
            let (i, _) = decode(p, bytes, 0, State::default(), true).unwrap();
            assert_eq!(i.bytes, bytes);
            assert_eq!(generation(&i), Some(g), "{bytes:02x?}");
            check_representative(p, i.code, bytes, &mut totals);
        }
    }
}

#[test]
fn prefixes_and_segments_of_the_80386() {
    let p286 = with_generation(Profile::new(Target::X86, 16), Generation::I80286);
    let p386 = with_generation(Profile::new(Target::X86, 16), Generation::I80386);
    for (bytes, g) in [
        (&[0x01, 0xd8][..], Generation::I8086),     // add ax, bx
        (&[0x67, 0x01, 0x18], Generation::I80386),  // add [eax], bx
        (&[0x64, 0x01, 0x18], Generation::I80386),  // add fs:[bx+si], bx
        (&[0x26, 0x01, 0x18], Generation::I8086),   // add es:[bx+si], bx
        (&[0x66, 0xa4], Generation::I80386),        // movsb with a redundant 66
        (&[0x8c, 0xe0], Generation::I80386),        // mov ax, fs
        (&[0x8e, 0xd8], Generation::I8086),         // mov ds, ax
        (&[0x66, 0xeb, 0x00], Generation::I80386),  // jmp short with EIP
        (&[0x67, 0xe3, 0x00], Generation::I80386),  // jecxz
        (&[0xe3, 0x00], Generation::I8086),         // jcxz
        (&[0x0f, 0x00, 0xc0], Generation::I80286),  // sldt ax
        (&[0x63, 0xc0], Generation::I80286),        // arpl ax, ax
        (&[0xd9, 0xfe], Generation::I80386),        // fsin
        (&[0xdf, 0xe0], Generation::I80286),        // fnstsw ax
        (&[0xdd, 0x38], Generation::I8086),         // fnstsw [bx+si]
        (&[0x0f, 0x20, 0xc0], Generation::I80386),  // mov eax, cr0
        (&[0x0f, 0x20, 0xe0], Generation::Feature), // mov eax, cr4
        (&[0x0f, 0xa2], Generation::Cpuid),
        (&[0x0f, 0x31], Generation::Feature), // rdtsc
    ] {
        let (i, _) = decode_fields(p286, bytes, 0, true).unwrap();
        assert_eq!(generation(&i), Some(g), "{bytes:02x?}");
        assert_eq!(i.available, g <= Generation::I80286, "{bytes:02x?}");
        let (j, _) = decode_fields(p386, bytes, 0, true).unwrap();
        assert_eq!(j.available, g <= Generation::I80386, "{bytes:02x?}");
    }
    // In 32-bit code the mode itself needs the 80386.
    let p32 = with_generation(Profile::new(Target::X86, 32), Generation::I80386);
    let (i, _) = decode_fields(p32, &[0x8c, 0xe0], 0, true).unwrap();
    assert!(i.available);
    let (i, _) = decode_fields(p32, &[0x0f, 0xc8], 0, true).unwrap();
    assert_eq!(
        (generation(&i), i.available),
        (Some(Generation::I80486), false)
    );
}

#[test]
fn profiles_reject_impossible_combinations() {
    for g in Generation::ALL {
        let bits = g.profile_bits();
        assert_eq!(bits & !GENERATIONS, 0);
        assert_eq!(
            profile_generation(Profile::new(Target::X86, 16).with_extensions_2(bits)),
            g
        );
        let long = Profile::new(Target::X86, 64).with_extensions_2(bits);
        assert_eq!(check_profile(long).is_ok(), g == Generation::Feature);
        let p32 = Profile::new(Target::X86, 32).with_extensions_2(bits);
        assert_eq!(check_profile(p32).is_ok(), g >= Generation::I80386);
        let early = Profile::new(Target::X86, 16).with_extensions_2(bits | EARLY_JCC);
        assert_eq!(
            check_profile(early).is_ok(),
            matches!(g, Generation::I8086 | Generation::Feature)
        );
    }
    // Each bit needs every later one.
    for bit in [NO_80186, NO_80286, NO_80386, NO_80486, NO_CPUID] {
        let p = Profile::new(Target::X86, 16).with_extensions_2(bit);
        assert_eq!(check_profile(p), Err(Error::Profile));
    }
    assert_eq!(
        Generation::I80286.excluded_by() | Generation::I80286.profile_bits(),
        Generation::I80186.profile_bits()
    );
}

#[test]
fn models_select_their_generation() {
    assert_eq!(generation_model("intel-8087"), Err(Error::Profile));
    for (n, &m) in GENERATION_MODELS.iter().enumerate() {
        assert_eq!(generation_model(m.name), Ok(m));
        assert!(GENERATION_MODELS[..n].iter().all(|o| o.name != m.name));
        assert_eq!(m.profile(64), Err(Error::Profile));
        let p = m.profile(16).unwrap();
        assert_eq!(profile_generation(p), m.generation);
        assert_eq!(
            p.extensions_2 & EARLY_16 != 0,
            m.generation == Generation::I8086
        );
        assert_eq!(m.profile(32).is_ok(), m.generation >= Generation::I80386);
    }
    let model = |name| generation_model(name).unwrap().profile(16).unwrap();
    fn one(p: Profile, bytes: &[u8]) -> Instruction<'_> {
        decode_fields(p, bytes, 0, true).unwrap().0
    }
    // The 8086 keeps its own opcode assignments.
    let p8086 = model("intel-8088");
    let pop = one(p8086, &[0x0f]);
    assert_eq!((pop.mnemonic, pop.available), ("pop", true));
    let ret = one(p8086, &[0xc1]);
    assert_eq!((ret.mnemonic, ret.available), ("ret", true));
    assert!(one(p8086, &[0xd9, 0xe8]).available); // fld1 on the 8087
    assert!(!one(p8086, &[0xdf, 0xe0]).available); // fnstsw ax
    // 80186 additions, then the 80286 system forms.
    let p186 = model("intel-80188");
    assert!(one(p186, &[0x60]).available);
    assert!(one(p186, &[0xc1, 0xe0, 4]).available);
    let sldt = one(p186, &[0x0f, 0x00, 0xc0]);
    assert!(!sldt.available);
    assert_eq!(
        decode_fields(
            p186.with_options(p186.options | STRICT_ENCODING),
            &[0x0f, 0x00, 0xc0],
            0,
            true
        ),
        Err(Error::Invalid)
    );
    let mut out = [0; 8];
    let rebuilt = Instruction {
        available: true,
        ..sldt
    };
    assert_eq!(encode(&rebuilt, 0, &mut out), Err(Error::Profile));
    let p286 = model("intel-80286");
    assert!(one(p286, &[0x0f, 0x00, 0xc0]).available);
    assert!(!one(p286, &[0x66, 0x90]).available);
    assert_eq!(one(p286, &[0xf3, 0x90]).mnemonic, "nop");
    // The CPUID step.
    let p486 = model("intel-80486");
    assert!(one(p486, &[0x0f, 0xc8]).available);
    assert!(!one(p486, &[0x0f, 0xa2]).available);
    let late = model("intel-80486-cpuid");
    assert!(one(late, &[0x0f, 0xa2]).available);
    assert!(!one(late, &[0x0f, 0x31]).available);
    assert!(one(model("intel-80386"), &[0x0f, 0x24, 0xf0]).available); // mov eax, tr6
    // Checked construction refuses a later form.
    assert_eq!(x87(p286, X87Op::Fsin, &[]).map(|_| ()), Err(Error::Profile));
    assert!(x87(model("intel-80386"), X87Op::Fsin, &[]).is_ok());
    // The compact decoder agrees.
    assert_eq!(
        CompactDecoder::new(p286)
            .unwrap()
            .decode(&[0x0f, 0xb6, 0xc0], 0, true)
            .map(|c| c.is_available()),
        Ok(false)
    );
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// Each reviewed difference still decodes to the recorded generation.
#[test]
fn ledger_examples_decode_as_recorded() {
    let text = include_str!("../GENERATIONS.psv");
    let mut lines = text.lines();
    assert_eq!(
        lines.next(),
        Some("id|source|kind|counts|mode|profile|bytes|varcha|reference|reason|evidence")
    );
    let mut ids = std::collections::BTreeSet::new();
    for line in lines {
        let cells: Vec<_> = line.split('|').collect();
        assert_eq!(cells.len(), 11, "{line}");
        assert!(ids.insert(cells[0]), "{line}");
        assert!(!cells[9].is_empty() && !cells[10].is_empty(), "{line}");
        if cells[1] != "iced-generation" {
            continue;
        }
        let mut p = DEFAULT;
        p.mode = cells[4].parse().unwrap();
        if cells[5] == "amd" {
            p.extensions |= ALT_MOV_CR8;
        }
        let bytes = hex(cells[6]);
        let (i, _) = decode_fields(p, &bytes, 0, true).unwrap();
        let (name, generation_name) = cells[7].split_once(' ').unwrap();
        assert_eq!(i.mnemonic, name, "{line}");
        assert_eq!(generation(&i).unwrap().name(), generation_name, "{line}");
    }
}
