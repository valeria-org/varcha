//! External, non-shipping comparison. No fixture or random input is executed.
//! Rustc links two independent backends and two independent core crates.
use archived_core as old;
use archived_x86 as original;
use current_core as new;
use current_x86 as current;
use std::{env, fs, path::Path};

const SEED: u64 = 0x7661_7263_6861_2601;
const SAMPLES_PER_MODE: usize = 65536;
const IP: u64 = 0xfeed_beef_ffff_fff0;

fn error(e: old::Error) -> new::Error {
    use new::Error as N;
    use old::Error as O;
    match e {
        O::NeedMore(n) => N::NeedMore(n),
        O::Truncated => N::Truncated,
        O::Invalid => N::Invalid,
        O::Unsupported => N::Unsupported,
        O::Profile => N::Profile,
        O::Operand => N::Operand,
        O::Range => N::Range,
        O::Capacity(n) => N::Capacity(n),
        O::Scratch(n) => N::Scratch(n),
        O::Context => N::Context,
        O::Unbound => N::Unbound,
        O::Overlap => N::Overlap,
        O::Alignment => N::Alignment,
        O::Overflow => N::Overflow,
    }
}
fn flow(f: old::Flow) -> new::Flow {
    use new::Flow as N;
    use old::Flow as O;
    match f {
        O::Next => N::Next,
        O::Branch => N::Branch,
        O::Conditional => N::Conditional,
        O::Call => N::Call,
        O::Return => N::Return,
        O::Indirect => N::Indirect,
        O::Trap => N::Trap,
        O::Stop => N::Stop,
    }
}
fn operand(o: old::Operand<'_>) -> new::Operand<'_> {
    use new::Operand as N;
    use old::Operand as O;
    match o {
        O::None => N::None,
        O::Reg(x) => N::Reg(x),
        O::Imm(x) => N::Imm(x),
        O::Signed(x) => N::Signed(x),
        O::Target(x) => N::Target(x),
        O::Bytes(x) => N::Bytes(x),
        O::Index(x) => N::Index(x),
        O::Depth(x) => N::Depth(x),
        O::Mem(m) => {
            let old::Memory {
                base,
                index,
                scale,
                displacement,
                width,
                target,
            } = m;
            N::Mem(new::Memory {
                base,
                index,
                scale,
                displacement,
                width,
                target,
            })
        }
    }
}
fn instruction(i: old::Instruction<'_>) -> new::Instruction<'_> {
    let old::Instruction {
        profile,
        ip,
        bytes,
        advance,
        opcode_offset,
        code,
        mnemonic,
        operands,
        modifiers,
        flow: f,
        effects,
        available,
    } = i;
    assert_eq!(profile.target, old::Target::X86);
    let old::Effects {
        read,
        written,
        cleared,
        set,
        undefined,
        reads,
        writes,
        pop,
        push,
    } = effects;
    new::Instruction {
        profile: new::Profile::new(new::Target::X86, profile.mode)
            .with_options(profile.options)
            .with_extensions(profile.extensions)
            .with_extensions_hi(profile.extensions_hi)
            .with_extensions_2(profile.extensions_2),
        ip,
        bytes,
        advance,
        opcode_offset,
        code,
        mnemonic,
        operands: operands.map(operand),
        modifiers,
        flow: flow(f),
        available,
        effects: new::Effects {
            read,
            written,
            cleared,
            set,
            undefined,
            reads,
            writes,
            pop,
            push,
        },
    }
}
fn fields(f: original::Fields) -> current::Fields {
    let original::Fields {
        prefixes,
        opcode,
        modrm,
        sib,
        displacement,
        immediate,
        immediate2,
    } = f;
    let span = |original::Span { offset, len }| current::Span { offset, len };
    current::Fields {
        prefixes: span(prefixes),
        opcode: span(opcode),
        modrm,
        sib,
        displacement: displacement.map(span),
        immediate: immediate.map(span),
        immediate2: immediate2.map(span),
    }
}
#[derive(Default, Debug)]
struct Counts {
    cases: u64,
    ok: u64,
    unavailable: u64,
    invalid_lock: u64,
    more: u64,
    truncated: u64,
    invalid: u64,
    unsupported: u64,
    profile: u64,
    operand: u64,
    other: u64,
    curtailed: u64,
    nonfinal: u64,
    strict: u64,
    amd: u64,
}

#[derive(Copy, Clone, Debug)]
struct Site<'a> {
    label: &'a str,
    row: usize,
    mode: u32,
    bytes: &'a [u8],
    ip: u64,
}
impl Site<'_> {
    fn check(&self, out: &mut Counts, options: u64, n: usize, last: bool) {
        let (lo, hi, top) = match self.row % 11 {
            0 => (0, 0, 0),
            1 if self.mode == 16 => (
                original::ALL_EXTENSIONS,
                original::DEFAULT_EXTENSIONS_HI,
                original::EARLY_16,
            ),
            1 if self.mode == 64 => (
                original::ALL_EXTENSIONS,
                original::DEFAULT_EXTENSIONS_HI | original::KNC,
                0,
            ),
            _ => (
                original::ALL_EXTENSIONS,
                original::DEFAULT_EXTENSIONS_HI,
                if self.mode == 64 {
                    original::DEFAULT_EXTENSIONS_2
                } else {
                    0
                },
            ),
        };
        let p = old::Profile::new(old::Target::X86, self.mode)
            .with_options(options)
            .with_extensions(lo)
            .with_extensions_hi(hi)
            .with_extensions_2(top);
        let q = new::Profile::new(new::Target::X86, self.mode)
            .with_options(options)
            .with_extensions(lo)
            .with_extensions_hi(hi)
            .with_extensions_2(top);
        let data = &self.bytes[..n];
        let position = self.row.wrapping_mul(65537).wrapping_add(n);
        let state = old::State {
            a: self.ip,
            b: !(position as u64),
        };
        let current_state = new::State {
            a: state.a,
            b: state.b,
        };
        let full = original::decode_fields(p, data, self.ip, last);
        let original_state = original::decode(p, data, self.ip, state, last);
        let live = current::decode_fields(q, data, self.ip, last);
        let rich = current::decode(q, data, self.ip, current_state, last);
        let summary = current::decode_summary(q, data, self.ip, position, last);
        out.cases += 1;
        out.curtailed += u64::from(n < self.bytes.len());
        out.nonfinal += u64::from(!last);
        out.strict += u64::from(options & original::STRICT_ENCODING != 0);
        out.amd += u64::from(options & original::AMD_PREFETCH != 0);
        match full {
            Ok((i, spans)) => {
                out.ok += 1;
                out.unavailable += u64::from(!i.available);
                out.invalid_lock += u64::from(i.modifiers & original::INVALID_LOCK != 0);
                assert_eq!(
                    original_state,
                    Ok((i, state)),
                    "archived mismatch {self:?} n={n} last={last} {q:?}"
                );
                assert!(i.bytes.is_empty() || i.bytes.as_ptr() == data.as_ptr());
                let expected = instruction(i);
                assert_eq!(
                    live,
                    Ok((expected, fields(spans))),
                    "fields {self:?} n={n} last={last} {q:?}"
                );
                assert_eq!(
                    rich,
                    Ok((expected, current_state)),
                    "decode {self:?} n={n} last={last} {q:?}"
                );
                assert!(live.unwrap().0.bytes.as_ptr() == i.bytes.as_ptr());
                assert!(rich.unwrap().0.bytes.as_ptr() == i.bytes.as_ptr());
                let projected = new::Summary {
                    position,
                    ip: i.ip,
                    len: i.bytes.len(),
                    advance: i.advance,
                    code: i.code,
                    flow: flow(i.flow),
                    available: i.available,
                };
                assert_eq!(
                    summary,
                    Ok(projected),
                    "summary {self:?} n={n} last={last} {q:?}"
                );
            }
            Err(e) => {
                match e {
                    old::Error::NeedMore(_) => out.more += 1,
                    old::Error::Truncated => out.truncated += 1,
                    old::Error::Invalid => out.invalid += 1,
                    old::Error::Unsupported => out.unsupported += 1,
                    old::Error::Profile => out.profile += 1,
                    old::Error::Operand => out.operand += 1,
                    _ => {
                        out.other += 1;
                        eprintln!(
                            "{} row {} unexpected matching error {e:?}, {data:02x?}",
                            self.label, self.row
                        );
                    }
                }
                assert_eq!(
                    original_state,
                    Err(e),
                    "archived error {self:?} n={n} last={last} {q:?}"
                );
                let expected = error(e);
                assert_eq!(
                    live,
                    Err(expected),
                    "fields {self:?} n={n} last={last} {q:?}"
                );
                assert_eq!(
                    rich,
                    Err(expected),
                    "decode {self:?} n={n} last={last} {q:?}"
                );
                assert_eq!(
                    summary,
                    Err(expected),
                    "summary {self:?} n={n} last={last} {q:?}"
                );
            }
        }
    }
    fn all_cuts(&self, counts: &mut Counts, features: u64) {
        for end in 0..=self.bytes.len() {
            for last in [true, false] {
                self.check(counts, features, end, last);
            }
        }
    }
}
fn hex(s: &str) -> Vec<u8> {
    let clean: String = s.split_ascii_whitespace().collect();
    assert!(clean.is_ascii() && clean.len() % 2 == 0);
    (0..clean.len())
        .step_by(2)
        .map(|pos| u8::from_str_radix(&clean[pos..pos + 2], 16).unwrap())
        .collect()
}
fn num(s: &str) -> u64 {
    match s.strip_prefix("0x") {
        Some(body) => u64::from_str_radix(body, 16).unwrap(),
        None => s.parse().unwrap(),
    }
}
fn next(seed: &mut u64) -> u64 {
    *seed ^= *seed << 13;
    *seed ^= *seed >> 7;
    *seed ^= *seed << 17;
    *seed
}
fn main() {
    let path = env::args_os().nth(1).expect("iced Intel folder");
    let root = Path::new(&path);
    let all = original::ALL_FEATURES;
    let strict = original::STRICT_ENCODING;
    let amd = original::AMD_PREFETCH;
    assert_eq!(all, current::ALL_FEATURES);
    assert_eq!(original::ALL_OPTIONS, current::ALL_OPTIONS);
    assert_eq!(original::PROCESSORS.len(), current::PROCESSORS.len());
    let mut profiles = vec![
        all,
        all | strict,
        all | amd,
        all | strict | amd,
        0,
        strict,
        all & !original::APX,
        (all & !original::CET_SS)
            | original::NO_NCI_NDD_NF
            | original::NO_X87
            | original::NO_SSE3
            | original::NO_CMOV,
    ];
    for (old, new) in original::PROCESSORS.iter().zip(current::PROCESSORS) {
        assert_eq!((old.name, old.options), (new.name, new.options));
        profiles.push(old.options);
    }
    let mut counts = Counts::default();
    let mut totals = [0; 4];
    for (mode, default_ip) in [(16, 0x7ff0), (32, 0x7fff_fff0), (64, 0x7fff_ffff_ffff_fff0)] {
        let start = counts.cases;
        for (index, tag) in [
            "Decoder/DecoderTest",
            "Decoder/DecoderTestMisc",
            "Decoder/MemoryTest",
            "InstructionInfo/InstructionInfoTest_",
        ]
        .iter()
        .enumerate()
        {
            let name = format!("{tag}{mode}.txt");
            let input = fs::read_to_string(root.join(&name)).unwrap();
            for (row, line) in input.lines().enumerate() {
                let line = line.trim_start_matches('\u{feff}').trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                totals[index] += 1;
                let (s, attrs) = line.split_once(',').unwrap();
                let bytes = hex(s);
                let ip = attrs
                    .split_ascii_whitespace()
                    .find_map(|f| f.strip_prefix("ip="))
                    .map(num)
                    .unwrap_or(default_ip);
                let site = Site {
                    label: &name,
                    row: row + 1,
                    mode,
                    bytes: &bytes,
                    ip,
                };
                // Include every raw fixture, even those requesting an unsupported iced dialect.
                site.all_cuts(&mut counts, all);
                site.all_cuts(&mut counts, all | strict);
                site.all_cuts(&mut counts, all | amd);
                for &option in &profiles[3..] {
                    site.check(&mut counts, option, bytes.len(), true);
                }
                if attrs.contains("NoMPFX_0FBC") {
                    site.all_cuts(&mut counts, all & !original::BMI1);
                }
                if attrs.contains("NoMPFX_0FBD") {
                    site.all_cuts(&mut counts, all & !original::LZCNT);
                }
                let locked = [&[0xf0][..], &bytes].concat();
                let extra = Site {
                    label: "extra LOCK",
                    bytes: &locked,
                    ip: ip.wrapping_sub(1),
                    ..site
                };
                extra.check(&mut counts, all, locked.len(), true);
                extra.check(&mut counts, all | strict, locked.len(), true);
            }
        }
        println!("{mode}-bit fixture checks: {}", counts.cases - start);
    }
    assert_eq!(totals, [79436, 334, 21628, 12473]);
    println!("Rows {totals:?}, fixture outcomes: {counts:?}");
    let baseline = counts.cases;
    let mut seed = SEED;
    let mut cases = Vec::new();
    for h in [
        "f00f0d08",
        "f00f0dc8",
        "0f0d10",
        "0f0d18",
        "f00f1f00",
        "f0f20108",
        "f0f3480fc708",
        "f0f3820801",
        "f0f20fc708",
        "0fc7c8",
        "480fc7c8",
        "0f183d07000000",
        "66d6",
        "d500a13412000000000000",
        "d5b8c74c6c10",
        "62f47c1831ca",
        "f062f47c180108",
        "62f27d49a20488",
        "62f17c085808",
        "62f47c0801c8",
        "6666666666662e0f1f840000000000",
    ] {
        cases.push(hex(h));
    }
    for mode in [16, 32, 64] {
        for (row, bytes) in cases.iter().enumerate() {
            let site = Site {
                label: "focused",
                row,
                mode,
                bytes,
                ip: IP,
            };
            for &option in &profiles {
                site.all_cuts(&mut counts, option);
            }
        }
        for row in 0..SAMPLES_PER_MODE {
            let mut raw = [0u8; 32];
            for x in raw.chunks_exact_mut(8) {
                x.copy_from_slice(&next(&mut seed).to_le_bytes());
            }
            let ip = next(&mut seed);
            let len = (next(&mut seed) % 33) as usize;
            let lead: &[u8] = match row % 16 {
                0 => &[0xf0],
                1 => &[0x0f],
                2 => &[0x62, 0xf4],
                3 => &[0xc4, 0xe2],
                4 => &[0xd5],
                5 => &[0x0f, 0x0d],
                6 => &[0x66, 0xf0],
                7 => &[0x67, 0x62],
                _ => &[],
            };
            raw[..lead.len()].copy_from_slice(lead);
            let bytes = &raw[..len];
            let site = Site {
                label: "random",
                row,
                mode,
                bytes,
                ip,
            };
            let option = if row % 9 == 0 {
                next(&mut seed) & original::ALL_OPTIONS
            } else {
                profiles[row % profiles.len()]
            };
            for last in [true, false] {
                site.check(&mut counts, option, len, last);
            }
            if row % 4096 == 0 {
                site.check(&mut counts, 1 << 63, len, true);
                Site { mode: 24, ..site }.check(&mut counts, all, len, true);
            }
        }
    }
    println!(
        "Extra checks: {}, random samples: {}, seed {SEED:#x}",
        counts.cases - baseline,
        3 * SAMPLES_PER_MODE
    );
    println!("PASS {:?}, zero mismatches", counts);
}
