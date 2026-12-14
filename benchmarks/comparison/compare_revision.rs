//! External, non-shipping comparison. No fixture or random input is executed.
//! Rustc links two independent backends and two independent core crates.
#[cfg(packed_selectors)]
mod packed_selectors;
mod prefix_controls;
#[cfg(vector_matrix)]
mod vector_matrix;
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
    prefix_controls: u64,
    #[cfg(xabort_flow)]
    xabort_controls: u64,
    #[cfg(structural_jmpabs)]
    jmpabs_controls: u64,
    #[cfg(rex2_xstate)]
    xstate_controls: u64,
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

#[derive(Copy, Clone)]
struct Site<'a> {
    label: &'a str,
    row: usize,
    mode: u32,
    bytes: &'a [u8],
    ip: u64,
}
impl std::fmt::Debug for Site<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let bytes = &self.bytes[..self.bytes.len().min(16)];
        write!(
            f,
            "{} row {} mode {} ip {:#x} bytes {bytes:02x?}",
            self.label, self.row, self.mode, self.ip
        )
    }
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
        self.check_profile(out, p, n, last);
    }
    fn check_profile(&self, out: &mut Counts, p: old::Profile, n: usize, last: bool) -> usize {
        // Synthetic option-only profiles used to inherit the generic
        // AVX10 bit even when testing older, pre-convergence readers.
        // Compare both readers with the same legacy-only vector gates
        // there. For matched modern snapshots, exercise both paths.
        #[cfg(not(compare_avx10))]
        let p = if p.options & original::ALL_FEATURES == original::ALL_FEATURES {
            p
        } else {
            p.with_extensions_hi(p.extensions_hi & !original::AVX10)
        };
        let options = p.options;
        let q = new::Profile::new(new::Target::X86, self.mode)
            .with_options(options)
            .with_extensions(p.extensions)
            .with_extensions_hi(p.extensions_hi)
            .with_extensions_2(p.extensions_2);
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
        assert_eq!(
            original_state,
            full.map(|(i, _)| (i, state)),
            "archived state {self:?} n={n} last={last} {q:?}"
        );
        let mut scratch = [0; 15];
        let full = prefix_controls::expected(p, data, self.ip, last, full, &mut scratch, out);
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
                assert!(i.bytes.is_empty() || i.bytes.as_ptr() == data.as_ptr());
                let expected = instruction(i);
                #[cfg(xabort_flow)]
                let expected = if i.mnemonic == "xabort" {
                    // Only the archived C6 F8 ib record changes direction.
                    // Keep the entire old record intact for the replay check.
                    assert_eq!((i.code, i.flow), (23750, old::Flow::Next));
                    let [old::Operand::Imm(status)] = i.operands() else {
                        panic!("unexpected XABORT operand {i:?}");
                    };
                    assert!(
                        i.bytes
                            .ends_with(&[0xc6, 0xf8, u8::try_from(*status).unwrap()])
                    );
                    out.xabort_controls += 1;
                    new::Instruction {
                        flow: new::Flow::Conditional,
                        ..expected
                    }
                } else {
                    expected
                };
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
                    flow: expected.flow,
                    available: i.available,
                };
                assert_eq!(
                    summary,
                    Ok(projected),
                    "summary {self:?} n={n} last={last} {q:?}"
                );
                // The compact extended reader borrows only the recognized bytes.
                // Compare replay to the frozen decoder with the original context
                // for both finality states, including every successful truncation.
                for final_input in [true, false] {
                    if n == i.bytes.len() && last == final_input {
                        continue;
                    }
                    assert_eq!(
                        prefix_controls::expected(
                            p,
                            i.bytes,
                            self.ip,
                            final_input,
                            original::decode_fields(p, i.bytes, self.ip, final_input),
                            &mut [0; 15],
                            &mut Counts::default()
                        ),
                        Ok((i, spans)),
                        "archived replay {self:?} n={n} last={last} final={final_input} {q:?}"
                    );
                }
                #[cfg(compare_compact)]
                self.compact(q, data, last, position, Ok((expected, fields(spans))));
                i.bytes.len()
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
                #[cfg(compare_compact)]
                self.compact(q, data, last, position, Err(expected));
                0
            }
        }
    }

    #[cfg(compare_compact)]
    fn compact(
        &self,
        profile: new::Profile,
        data: &[u8],
        last: bool,
        position: usize,
        expected: new::Result<(new::Instruction<'_>, current::Fields)>,
    ) {
        let decoder = match current::CompactDecoder::new(profile) {
            Ok(decoder) => decoder,
            Err(error) => {
                assert_eq!(expected, Err(error), "compact profile {self:?} {profile:?}");
                return;
            }
        };
        assert_eq!(decoder.profile(), profile);
        let row = decoder.decode(data, self.ip, last);
        let at = decoder.summary_at(data, self.ip, position, last);
        let zero = decoder.summary(data, self.ip, last);
        let n = data.len();
        let projection = expected.map(|(i, _)| new::Summary::from_instruction(&i, position));
        assert_eq!(
            at, projection,
            "summary_at {self:?} n={n} last={last} {profile:?}"
        );
        assert_eq!(
            zero,
            projection.map(|s| new::Summary { position: 0, ..s }),
            "decoder summary {self:?} n={n} last={last} {profile:?}"
        );
        let (expected, fields) = match expected {
            Ok(success) => success,
            Err(error) => {
                assert_eq!(
                    row.err(),
                    Some(error),
                    "compact error {self:?} n={n} last={last} {profile:?}"
                );
                return;
            }
        };
        let row =
            row.unwrap_or_else(|e| panic!("compact {self:?} n={n} last={last} {profile:?} {e:?}"));
        assert_eq!(
            *row.profile(),
            expected.profile,
            "profile {self:?} {profile:?}"
        );
        assert_eq!(row.is_empty(), expected.bytes.is_empty());
        assert_eq!(
            row.opcode_offset(),
            expected.opcode_offset,
            "offset {self:?} {profile:?}"
        );
        assert_eq!(
            row.expand_fields(),
            (expected, fields),
            "combined expansion {self:?} {profile:?}"
        );
        for final_input in [true, false] {
            if n == expected.bytes.len() && last == final_input {
                continue;
            }
            assert_eq!(
                decoder.decode(expected.bytes, self.ip, final_input),
                Ok(row),
                "compact replay {self:?} n={n} last={last} final={final_input} {profile:?}"
            );
        }
        // Test the getters as well as expansion. They can use different
        // branches for packed values, eager fields and late reconstruction.
        assert_eq!(
            row.summary(position),
            projection.unwrap(),
            "compact summary {self:?} {profile:?}"
        );
        assert_eq!(row.code(), expected.code, "code {self:?} {profile:?}");
        assert_eq!(
            row.mnemonic(),
            expected.mnemonic,
            "mnemonic {self:?} {profile:?}"
        );
        assert_eq!(row.ip(), expected.ip, "ip {self:?} {profile:?}");
        assert_eq!(row.flow(), expected.flow, "flow {self:?} {profile:?}");
        assert_eq!(
            row.modifiers(),
            expected.modifiers,
            "modifiers {self:?} {profile:?}"
        );
        assert_eq!(
            row.is_available(),
            expected.available,
            "available {self:?} {profile:?}"
        );
        assert_eq!(
            row.len(),
            expected.bytes.len(),
            "length {self:?} {profile:?}"
        );
        assert_eq!(row.bytes(), expected.bytes, "bytes {self:?} {profile:?}");
        assert_eq!(
            row.bytes().as_ptr(),
            data.as_ptr(),
            "borrowed bytes {self:?} {profile:?}"
        );
        assert_eq!(
            row.operands(),
            expected.operands,
            "operands {self:?} {profile:?}"
        );
        assert_eq!(row.fields(), fields, "fields {self:?} {profile:?}");
        #[cfg(compare_operands_into)]
        {
            let mut out = [new::Operand::Imm(u64::MAX); 5];
            let f = row.operands_into(&mut out);
            assert_eq!(
                out, expected.operands,
                "reused operands {self:?} {profile:?}"
            );
            assert_eq!(f, fields, "reused fields {self:?} {profile:?}");
        }
        let expanded = row.expand();
        assert_eq!(
            expanded, expected,
            "compact expansion {self:?} n={n} last={last} {profile:?}"
        );
        assert_eq!(
            expanded.bytes.as_ptr(),
            data.as_ptr(),
            "expanded bytes {self:?} {profile:?}"
        );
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

/// A contiguous compiler stream with independent lengths, one byte each.
/// No adaptive resynchronization, skipping or filtering of failures.
fn stream(path: &Path, lengths: &Path) {
    let code = fs::read(path).unwrap();
    let widths = fs::read(lengths).unwrap();
    assert!(!widths.is_empty() && widths.iter().all(|n| (1..=15).contains(n)));
    assert_eq!(
        widths.iter().map(|n| usize::from(*n)).sum::<usize>(),
        code.len()
    );
    let name = path.display().to_string();
    let generic = original::DEFAULT;
    let strict = generic.with_options(generic.options | original::STRICT_ENCODING);
    let mut profiles = vec![generic, strict];
    for cpu in original::PROCESSORS {
        profiles.push(cpu.profile(64).unwrap());
    }
    let mut counts = Counts::default();
    let mut offset = 0;
    for (row, &width) in widths.iter().enumerate() {
        let n = usize::from(width);
        let bytes = &code[offset..];
        let site = Site {
            label: &name,
            row,
            mode: 64,
            bytes,
            ip: IP.wrapping_add(offset as u64),
        };
        // Full contiguous path for generic/strict and every named model.
        for &profile in &profiles {
            let got = site.check_profile(&mut counts, profile, bytes.len(), true);
            assert_eq!(
                got, n,
                "LLVM boundary {site:?} {profile:?} at offset {offset:#x}"
            );
        }
        // Every possible cut with both finality states for the default profile.
        for cut in 0..=n {
            for last in [true, false] {
                let got = site.check_profile(&mut counts, generic, cut, last);
                if cut == n {
                    assert_eq!(got, n, "isolated boundary {site:?} last={last}");
                } else {
                    assert_eq!(
                        got, 0,
                        "accepted a short prefix {site:?} n={cut} last={last}"
                    );
                }
            }
        }
        offset += n;
    }
    let expected = 2 * code.len() + (profiles.len() + 2) * widths.len();
    assert_eq!(counts.cases, expected as u64);
    assert_eq!(counts.ok, ((profiles.len() + 2) * widths.len()) as u64);
    println!(
        "Stream {name} {} bytes, {} LLVM boundaries, {} profiles, {counts:?}",
        code.len(),
        widths.len(),
        profiles.len()
    );
}

#[cfg(wide_matrix)]
fn matrix() {
    let mut counts = Counts::default();
    let mut row = 0usize;
    // Keep trailing data heterogeneous so addresses, immediates, field
    // positions and sign extension cannot all succeed with zero-filled data.
    let mut check = |label: &str, mode: u32, parts: &[&[u8]], flags: u64| {
        let mut bytes = [
            0xf3, 0x67, 0x42, 0x85, 0x18, 0x80, 0x7f, 0xff, 0x03, 0x83, 0x7e, 0x90, 0xfa, 0x11,
            0x0f, 0x0b,
        ];
        let mut n = 0;
        for part in parts {
            bytes[n..n + part.len()].copy_from_slice(part);
            n += part.len();
        }
        let site = Site {
            label,
            row,
            mode,
            bytes: &bytes,
            ip: IP.wrapping_add(row as u64 & 31),
        };
        let profile = old::Profile::new(old::Target::X86, mode)
            .with_options(flags)
            .with_extensions(original::ALL_EXTENSIONS)
            .with_extensions_hi(original::DEFAULT_EXTENSIONS_HI)
            .with_extensions_2(if mode == 64 {
                original::DEFAULT_EXTENSIONS_2
            } else {
                0
            });
        site.check_profile(&mut counts, profile, bytes.len(), true);
        site.check_profile(&mut counts, profile, n, false);
        row += 1;
    };
    let all = original::ALL_FEATURES;
    let strict = all | original::STRICT_ENCODING;
    for mode in [16, 32, 64] {
        for first in 0..=255 {
            for second in 0..=255 {
                for (prefix, settings) in [
                    (&[][..], all),
                    (&[0xf0][..], all),
                    (&[0xf0][..], strict),
                    (&[0x67, 0x66][..], all),
                ] {
                    check("two-byte", mode, &[prefix, &[first, second]], settings);
                }
            }
        }
        let a32 = if mode == 16 { &[0x67][..] } else { &[][..] };
        for op in [0x01, 0x33, 0x89, 0x8b, 0x8d, 0xc7, 0xf6, 0xff] {
            for mode_bits in [0, 0x40, 0x80] {
                for reg in 0..8 {
                    let mr = mode_bits | reg << 3 | 4;
                    for sib in 0..=255 {
                        check("SIB", mode, &[a32, &[op, mr, sib]], all);
                        if mode == 64 {
                            check("REX SIB", mode, &[&[0x4f, op, mr, sib]], strict);
                            check("a32 SIB", mode, &[&[0x67, 0x47, op, mr, sib]], all);
                        }
                    }
                }
            }
        }
    }
    for payload in 0..=255 {
        for op in 0..=255 {
            check("REX2 register", 64, &[&[0xd5, payload, op, 0xc1]], all);
            check(
                "REX2 memory",
                64,
                &[&[0xd5, payload, op, 0x44, 0x8d]],
                strict,
            );
            check(
                "without APX",
                64,
                &[&[0xd5, payload, op, 0xc1]],
                all & !original::APX,
            );
        }
    }
    // Redundant and mixed prefixes, non-final prefixes consuming all
    // 15 bytes, high-byte registers, and map transitions under LOCK.
    for a in [0xf0, 0xf2, 0xf3, 0x66, 0x67, 0x40, 0x48, 0x4f, 0x2e, 0x64] {
        for b in [0xf0, 0xf2, 0xf3, 0x66, 0x67, 0x40, 0x48, 0x4f, 0x2e, 0x64] {
            for opcode in 0..=255 {
                check("prefix pair", 64, &[&[a, b, opcode, 0xe5]], all);
                check("prefix order", 64, &[&[b, a, opcode, 0x04, 0x25]], strict);
                check("limit", 64, &[&[a; 13], &[b, opcode]], all);
            }
        }
    }
    // Every bare or single REX primary/0F opcode and following byte.
    // The following byte may be ModRM, an extension, an immediate or
    // the start of the next instruction. Test the same bytes with and
    // without trailing input to cover lookahead and replay.
    for rex in 0x3f..=0x4f {
        let prefix = [rex];
        let rex = &prefix[..usize::from(rex != 0x3f)];
        for map in [&[][..], &[0x0f][..]] {
            for op in 0..=255 {
                for mr in 0..=255 {
                    check("REX map", 64, &[rex, map, &[op, mr]], all);
                }
            }
        }
    }
    // Operand-size and mandatory prefixes, both as the only prefix and
    // followed by REX.B/X/R/W. All following selectors, including reserved ones.
    for prefix in [0x66, 0xf2, 0xf3] {
        for rex in [&[][..], &[0x40][..], &[0x47][..], &[0x48][..], &[0x4f][..]] {
            for map in [&[][..], &[0x0f][..]] {
                for op in 0..=255 {
                    for mr in 0..=255 {
                        check("mandatory map", 64, &[&[prefix], rex, map, &[op, mr]], all);
                    }
                }
            }
        }
    }
    // Both prefix orders with register and address tails. Include adjacent
    // unassigned selectors and HRESET's fixed ModRM in the same sweep.
    for mode in [16, 32, 64] {
        for repeat in [0xf2, 0xf3] {
            for pair in [[0x66, repeat], [repeat, 0x66]] {
                for op in [0x28, 0x6f, 0x70, 0x7f, 0xe6]
                    .into_iter()
                    .chain(0x51..=0x5f)
                {
                    for mr in 0..=255 {
                        check("SSE selectors", mode, &[&pair, &[0x0f, op, mr]], all);
                        check(
                            "LOCK selectors",
                            mode,
                            &[&[0xf0], &pair, &[0x0f, op, mr]],
                            strict,
                        );
                        if mode == 64 {
                            check("REX2 selectors", mode, &[&pair, &[0xd5, 0xd5, op, mr]], all);
                        }
                    }
                }
                for mr in 0..=255 {
                    check(
                        "HRESET selector",
                        mode,
                        &[&pair, &[0x0f, 0x3a, 0xf0, mr]],
                        all,
                    );
                }
            }
        }
    }
    // Real processor profiles in every mode, plus historical aliases,
    // modern extension selectors and stricter diagnostics. Adjacent bytes
    // exercise lookahead where an opcode also starts a multi-byte prefix.
    for mode in [16, 32, 64] {
        let p = old::Profile::new(old::Target::X86, mode)
            .with_options(all)
            .with_extensions(original::ALL_EXTENSIONS)
            .with_extensions_hi(original::DEFAULT_EXTENSIONS_HI);
        let mut profiles = vec![
            p,
            p.with_options(strict),
            p.with_options(all | original::NO_CMOV),
            p.with_options(0),
            p.with_extensions_hi(p.extensions_hi | original::FORCE_RESERVED_NOP),
            p.with_extensions_hi(p.extensions_hi | original::HISTORICAL),
            p.with_extensions_hi(p.extensions_hi | original::CMPXCHG486A),
        ];
        profiles.extend(
            original::PROCESSORS
                .iter()
                .map(|cpu| cpu.profile(mode).unwrap()),
        );
        if mode == 16 {
            profiles.push(p.with_extensions_2(original::EARLY_16));
        }
        if mode == 64 {
            profiles.push(p.with_extensions_hi(p.extensions_hi | original::KNC));
            profiles.push(original::DEFAULT);
        }
        for profile in profiles {
            for op in [
                0x0f, 0x40, 0x62, 0x66, 0x67, 0x8f, 0x9b, 0xc4, 0xc5, 0xd5, 0xf0, 0xf1, 0xf2, 0xf3,
            ] {
                for next in 0..=255 {
                    let bytes = [
                        op, next, 0x48, 0x0f, 0x44, 0x84, 0x25, 0xfe, 0xff, 0xff, 0xff, 0x90,
                    ];
                    let site = Site {
                        label: "profile lookahead",
                        row,
                        mode,
                        bytes: &bytes,
                        ip: u64::MAX - (row as u64 & 15),
                    };
                    for (n, last) in [
                        (bytes.len(), true),
                        (bytes.len(), false),
                        (2, false),
                        (1, true),
                    ] {
                        site.check_profile(&mut counts, profile, n, last);
                    }
                    row += 1;
                }
            }
        }
    }
    #[cfg(structural_jmpabs)]
    // 64 invalid-W payloads with and without APX, each complete and short.
    assert_eq!(counts.jmpabs_controls, 64 * 2 * 2);
    println!("Wide matrices {row} buffers, {counts:?}");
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
        assert_eq!(
            (old.extensions, old.extensions_hi),
            (new.extensions, new.extensions_hi)
        );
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
    #[cfg(xabort_flow)]
    assert!(
        counts.xabort_controls > 0,
        "missing archived XABORT controls"
    );
    #[cfg(structural_jmpabs)]
    // Seeded mode-64 rows 1588 and 6980, each final and non-final.
    assert_eq!(counts.jmpabs_controls, 4);
    #[cfg(rex2_xstate)]
    // Four pinned mode-64 samples, each final and non-final.
    assert_eq!(counts.xstate_controls, 8);
    println!("Legacy suite {counts:?}");
    #[cfg(packed_selectors)]
    packed_selectors::run();
    #[cfg(wide_matrix)]
    matrix();
    #[cfg(vector_matrix)]
    vector_matrix::run();
    #[cfg(all(compare_avx10, vector_matrix))]
    vector_matrix::convergence();
    let args = env::args_os().skip(2).collect::<Vec<_>>();
    assert_eq!(args.len() % 2, 0);
    for pair in args.chunks_exact(2) {
        stream(Path::new(&pair[0]), Path::new(&pair[1]));
    }
    #[cfg(compare_compact)]
    println!(
        "Record sizes (bytes) full {}, compact {}, decoder {}, summary {}",
        std::mem::size_of::<new::Instruction<'_>>(),
        std::mem::size_of::<current::CompactInstruction<'_>>(),
        std::mem::size_of::<current::CompactDecoder>(),
        std::mem::size_of::<new::Summary>()
    );
    println!(
        "PASS zero mismatches, compact={}, wide={}",
        cfg!(compare_compact),
        cfg!(wide_matrix)
    );
}
