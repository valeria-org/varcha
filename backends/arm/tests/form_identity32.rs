//! Append-only form-ID identity lock for A32 (`mode` 32) and T32/Thumb16
//! (`mode` 16) across A, R and M profiles.
//!
//! Set `VARCHA_LOCK_APPEND=1` to append newly introduced catalog/decoder forms
//! to `FORMS32.psv`. Existing rows must never change or be removed.
use std::collections::BTreeMap;
use varcha_arm::*;
use varcha_core::{Profile, State};

const LOCK: &str = include_str!("../FORMS32.psv");
const HEADER: &str = "mode|profile|form|word|mnemonic";

const A_OPTS: u64 = CRYPTO | CRC32 | FP16 | BF16 | JSCVT | RDM | DOTPROD | I8MM | FCMA | FHM;
const R_OPTS: u64 = CRYPTO | CRC32;
const M_OPTS: u64 = M_PROFILE | MVE | DSP | M_FP64 | FP16;
const M_EXT1: u64 = ext_1::MVE_FLOAT | ext_1::MAIN | ext_1::SECURITY | ext_1::PACBTI;
const C_EXT1: u64 = M_EXT1 | ext_1::CDE0;

fn profile_for(mode: u32, tag: &str) -> Profile {
    match (mode, tag) {
        (32, "a") => A32.with_options(A_OPTS),
        (32, "r") => A32_R.with_options(R_OPTS),
        (16, "a") => THUMB.with_options(A_OPTS),
        (16, "r") => THUMB_R.with_options(R_OPTS),
        (16, "m") => THUMB.with_options(M_OPTS).with_extensions_1(M_EXT1),
        (16, "c") => THUMB.with_options(M_OPTS).with_extensions_1(C_EXT1),
        (16, "b") => THUMB
            .with_options(M_PROFILE)
            .with_extensions_1(ext_1::BASELINE | ext_1::SECURITY),
        _ => panic!("unknown profile {mode}/{tag}"),
    }
}

#[cfg(feature = "asm")]
fn word_of(p: Profile, bytes: &[u8]) -> u32 {
    if bytes.len() == 2 {
        u16::from_le_bytes([bytes[0], bytes[1]]) as u32
    } else if p.mode == 16 {
        u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]).rotate_left(16)
    } else {
        u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
    }
}

fn bytes_of(p: Profile, word: u32) -> ([u8; 4], usize) {
    if p.mode == 16 && word <= 0xffff {
        let b = (word as u16).to_le_bytes();
        ([b[0], b[1], 0, 0], 2)
    } else if p.mode == 16 {
        (word.rotate_left(16).to_le_bytes(), 4)
    } else {
        (word.to_le_bytes(), 4)
    }
}

type Key = (u32, String, u32);
type Row = (u32, String);

fn parse_lock(text: &str) -> BTreeMap<Key, Row> {
    let mut lines = text.lines();
    let first = lines.next().unwrap_or_default();
    assert_eq!(first, HEADER);
    let mut out = BTreeMap::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let f: Vec<&str> = line.split('|').collect();
        assert_eq!(f.len(), 5, "bad row: {line}");
        let mode: u32 = f[0].parse().unwrap();
        let tag = f[1].to_string();
        let form = u32::from_str_radix(f[2], 16).unwrap();
        let word = u32::from_str_radix(f[3], 16).unwrap();
        let key = (mode, tag, form);
        assert!(
            out.insert(key, (word, f[4].to_string())).is_none(),
            "duplicate row: {line}"
        );
    }
    out
}

#[test]
fn locked_forms32_keep_their_meaning() {
    let lock = parse_lock(LOCK);
    for ((mode, tag, form), (word, mnemonic)) in &lock {
        let p = profile_for(*mode, tag);
        let (bytes, len) = bytes_of(p, *word);
        let (i, _) = decode(p, &bytes[..len], 0, State::default(), true)
            .unwrap_or_else(|e| panic!("{mode}/{tag} {form:08x} ({word:08x}) failed: {e:?}"));
        assert_eq!(
            (i.code, i.mnemonic),
            (*form, mnemonic.as_str()),
            "form {mode}/{tag} {form:08x} ({word:08x}) changed; FORMS32.psv is append-only"
        );
        // Also ensure CompactDecoder agrees.
        let cd = CompactDecoder::new(p).unwrap();
        let (v, _) = cd.read(&bytes[..len], 0, State::default(), true).unwrap();
        assert_eq!(
            (v.code(), v.mnemonic(), v.len()),
            (*form, mnemonic.as_str(), len)
        );
    }
}

#[cfg(feature = "asm")]
fn record(out: &mut BTreeMap<Key, Row>, p: Profile, tag: &str, ins: &varcha_core::Instruction<'_>) {
    let mut buf = [0u8; 4];
    let Ok(len) = encode(ins, ins.ip, &mut buf) else {
        return;
    };
    let (decoded, _) =
        decode(p, &buf[..len], ins.ip, predicate_state(ins), true).unwrap_or_else(|e| {
            panic!(
                "mode={} tag={tag} code={:08x} name={} ins_p={:?} p={:?} err={e:?}",
                p.mode, ins.code, ins.mnemonic, ins.profile, p
            )
        });
    // Skip state-dependent IT/VPT slots so every FORMS32 row stands alone at default state.
    if predicate_state(&decoded) != State::default() {
        return;
    }
    let key = (p.mode, tag.to_string(), decoded.code);
    let word = word_of(p, &buf[..len]);
    out.entry(key)
        .or_insert((word, decoded.mnemonic.to_string()));
}

#[cfg(feature = "asm")]
fn collect_catalog() -> BTreeMap<Key, Row> {
    use varcha_core::Operand::{Imm, Mem, Reg, Target as To};
    let mut out = BTreeMap::new();
    let profiles: [(u32, &str); 7] = [
        (32, "a"),
        (32, "r"),
        (16, "a"),
        (16, "r"),
        (16, "m"),
        (16, "c"),
        (16, "b"),
    ];

    for (mode, tag) in profiles {
        let p = profile_for(mode, tag);

        // 1. All 16-bit Thumb halfwords below 0xe800 (complete narrow decoder sweep).
        if mode == 16 {
            for hw in 0u16..0xe800 {
                let b = hw.to_le_bytes();
                if let Ok((i, _)) = decode(p, &b, 0, State::default(), true)
                    && i.available
                {
                    let key = (mode, tag.to_string(), i.code);
                    out.entry(key)
                        .or_insert((u32::from(hw), i.mnemonic.to_string()));
                }
            }
            for op in thumb16::forms(p) {
                if let Ok(i) = op.example(p) {
                    record(&mut out, p, tag, &i);
                }
            }
        }

        // 2. Branch32 forms.
        let branches: &[branch32::Op] = if mode == 32 {
            &branch32::Op::A32_FORMS
        } else {
            &branch32::Op::THUMB_FORMS
        };
        for &op in branches {
            let arg = match op {
                branch32::Op::Bx
                | branch32::Op::Blx
                | branch32::Op::Bxj
                | branch32::Op::BxjThumb => Reg(0),
                _ => To(0x10),
            };
            if let Ok((i, _)) = op.assemble(p, 0, Condition32::Al, State::default(), arg) {
                record(&mut out, p, tag, &i);
            }
        }

        // 3. Control32 forms.
        for op in control32::Op::all(p) {
            let samples: &[&[varcha_core::Operand<'static>]] = &[
                &[],
                &[Imm(0)],
                &[Imm(1)],
                &[Imm(2)],
                &[Imm(11)],
                &[Reg(0)],
                &[Reg(0), Reg(1)],
                &[Reg(0), Reg(1), Reg(2)],
                &[Reg(12), Reg(14), Reg(13)],
                &[Imm(0), Reg(1)],
            ];
            for args in samples {
                if let Ok(i) =
                    control32::assemble(p, 0, Condition32::Al, State::default(), op, args)
                {
                    record(&mut out, p, tag, &i);
                    break;
                }
            }
        }

        // 4. Coprocessor (CP14/CP15) forms.
        for op in coprocessor::Op::ALL {
            if let Ok(i) = op.example(p) {
                record(&mut out, p, tag, &i);
            }
        }

        // 5. Status (MRS/MSR) forms.
        for op in status::forms(p) {
            let samples: &[&[varcha_core::Operand<'static>]] =
                &[&[Reg(0)], &[Imm(0x8000_0000)], &[Reg(0), Imm(0)]];
            for args in samples {
                if let Ok(i) = status::assemble(p, 0, Condition32::Al, State::default(), op, args) {
                    record(&mut out, p, tag, &i);
                    break;
                }
            }
        }

        // 6. Media & DSP forms.
        for op in media::Op::all() {
            if let Ok(i) = op.from_operands(p, 0, 14, State::default(), &[Reg(1), Reg(2), Reg(3)]) {
                record(&mut out, p, tag, &i);
            } else if let Ok(i) = op.from_operands(p, 0, 14, State::default(), &[Reg(1), Reg(2)]) {
                record(&mut out, p, tag, &i);
            } else if let Ok(i) = op.from_operands(
                p,
                0,
                14,
                State::default(),
                &[Reg(1), Reg(2), Reg(3), Reg(4)],
            ) {
                record(&mut out, p, tag, &i);
            }
        }

        // 7. Atomic32 forms.
        for f in atomic::forms() {
            let mem = Mem(varcha_core::Memory {
                base: 4,
                width: u16::from(f.element_bits()) * u16::from(f.elements()),
                ..varcha_core::Memory::default()
            });
            let ops: &[&[varcha_core::Operand<'static>]] = &[
                &[Reg(1), mem],
                &[Reg(2), Reg(3), mem],
                &[Reg(1), Reg(2), mem],
                &[Reg(1), Reg(2), Reg(3), mem],
            ];
            for args in ops {
                if let Ok(i) = atomic::assemble(p, 0, f, args) {
                    record(&mut out, p, tag, &i);
                    break;
                }
            }
        }

        // 8. Crypto & CRC32 forms.
        for op in crypto::forms() {
            if op.code(p).is_none() {
                continue;
            }
            let samples: &[&[varcha_core::Operand<'static>]] = &[
                &[Reg(0), Reg(1), Reg(2)],
                &[crypto::q32(0).unwrap(), crypto::q32(1).unwrap()],
                &[
                    crypto::q32(0).unwrap(),
                    crypto::q32(1).unwrap(),
                    crypto::q32(2).unwrap(),
                ],
                &[crypto::q32(0).unwrap(), Reg(288 + 2), Reg(288 + 3)],
            ];
            for args in samples {
                if let Ok(i) = crypto::assemble(p, 0, op, args) {
                    record(&mut out, p, tag, &i);
                    break;
                }
            }
        }

        // 9. VFP forms.
        for op in vfp::forms() {
            if let Ok(i) = op.example(p)
                && i.available
            {
                record(&mut out, p, tag, &i);
            }
        }

        // 10. NEON forms (A/R profiles with ASIMD).
        if !matches!(tag, "m" | "c" | "b") {
            for op in neon::forms() {
                if let Ok(i) = op.example(p)
                    && i.available
                {
                    record(&mut out, p, tag, &i);
                }
            }
        }

        // 11. Wide Thumb immediates and shifted-register forms.
        if mode == 16 && !matches!(tag, "b" | "c") {
            for (op, _) in thumb_imm::FORMS {
                let args: &[&[varcha_core::Operand<'static>]] = &[
                    &[Reg(1), Reg(2), Imm(1)],
                    &[Reg(1), Imm(1)],
                    &[Reg(1), To(0x10)],
                ];
                for a in args {
                    if let Ok(i) = thumb_imm::assemble(p, 0, State::default(), op, a) {
                        record(&mut out, p, tag, &i);
                        break;
                    }
                }
            }
            for op in [
                thumb_shift::Op::And,
                thumb_shift::Op::Ands,
                thumb_shift::Op::Tst,
                thumb_shift::Op::Bic,
                thumb_shift::Op::Bics,
                thumb_shift::Op::Orr,
                thumb_shift::Op::Orrs,
                thumb_shift::Op::Mov,
                thumb_shift::Op::Movs,
                thumb_shift::Op::Orn,
                thumb_shift::Op::Orns,
                thumb_shift::Op::Mvn,
                thumb_shift::Op::Mvns,
                thumb_shift::Op::Eor,
                thumb_shift::Op::Eors,
                thumb_shift::Op::Teq,
                thumb_shift::Op::Add,
                thumb_shift::Op::Adds,
                thumb_shift::Op::Cmn,
                thumb_shift::Op::Adc,
                thumb_shift::Op::Adcs,
                thumb_shift::Op::Sbc,
                thumb_shift::Op::Sbcs,
                thumb_shift::Op::Sub,
                thumb_shift::Op::Subs,
                thumb_shift::Op::Cmp,
                thumb_shift::Op::Rsb,
                thumb_shift::Op::Rsbs,
            ] {
                let args = thumb_shift::Args {
                    rd: Some(1),
                    rn: Some(2),
                    rm: 3,
                    shift: Shift32::Lsl,
                    amount: 1,
                };
                if let Ok(i) = thumb_shift::assemble(
                    p,
                    0,
                    State::default(),
                    op,
                    &[Reg(1), Reg(2), Reg(3), Imm(0), Imm(1)],
                ) {
                    record(&mut out, p, tag, &i);
                } else if let Ok(i) = op.build(p, 0, State::default(), args) {
                    record(&mut out, p, tag, &i);
                } else if let Ok(i) = op.build(
                    p,
                    0,
                    State::default(),
                    thumb_shift::Args {
                        rd: None,
                        rn: Some(2),
                        rm: 3,
                        shift: Shift32::Lsl,
                        amount: 1,
                    },
                ) {
                    record(&mut out, p, tag, &i);
                } else if let Ok(i) = op.build(
                    p,
                    0,
                    State::default(),
                    thumb_shift::Args {
                        rd: Some(1),
                        rn: None,
                        rm: 3,
                        shift: Shift32::Lsl,
                        amount: 1,
                    },
                ) {
                    record(&mut out, p, tag, &i);
                }
            }
        }

        // 12. M-profile catalogs: loops, mcp, mstate, mve (tag "m") and cde (tag "c").
        if tag == "m" {
            for op in loops::forms() {
                if let Ok(i) = op.example() {
                    record(&mut out, p, tag, &i);
                }
            }
            for op in mcp::forms() {
                if let Ok(i) = op.example() {
                    record(&mut out, p, tag, &i);
                }
            }
            for op in mstate::forms() {
                if let Ok(i) = op.example() {
                    record(&mut out, p, tag, &i);
                }
            }
            for op in mve::forms() {
                if let Ok(i) = op.example() {
                    record(&mut out, p, tag, &i);
                }
            }
        }
        if tag == "c" {
            for op in cde::forms() {
                if let Ok(i) = op.example() {
                    record(&mut out, p, tag, &i);
                }
            }
        }

        // 13. Prefetch hints.
        for hint in [
            prefetch::Hint::Pld,
            prefetch::Hint::Pldw,
            prefetch::Hint::Pli,
        ] {
            let op = prefetch::Op {
                hint,
                address: prefetch::Address::Immediate {
                    base: 1,
                    displacement: 4,
                },
            };
            if let Ok(i) = op.assemble(p, 0) {
                record(&mut out, p, tag, &i);
            }
        }

        // 14. R-profile DMB/DSB/DFB barrier forms.
        if tag == "r" {
            for (kind, opt) in [
                (system::Barrier::DataMemory, 11),
                (system::Barrier::DataSynchronization, 15),
                (system::Barrier::DataSynchronization, 12),
            ] {
                if let Ok(i) = system::barrier(p, 0, kind, opt) {
                    record(&mut out, p, tag, &i);
                }
            }
        }

        // 15. Representative A32 data-processing forms.
        if mode == 32 {
            for op in [
                A32Op::And,
                A32Op::Eor,
                A32Op::Sub,
                A32Op::Rsb,
                A32Op::Add,
                A32Op::Adc,
                A32Op::Sbc,
                A32Op::Rsc,
                A32Op::Tst,
                A32Op::Teq,
                A32Op::Cmp,
                A32Op::Cmn,
                A32Op::Orr,
                A32Op::Mov,
                A32Op::Bic,
                A32Op::Mvn,
            ] {
                let (rd, rn, set_flags) = match op {
                    A32Op::Tst | A32Op::Teq | A32Op::Cmp | A32Op::Cmn => (None, Some(1), true),
                    A32Op::Mov | A32Op::Mvn => (Some(0), None, false),
                    _ => (Some(0), Some(1), false),
                };
                for rhs in [A32Rhs::Immediate(1), A32Rhs::Reg(2)] {
                    if let Ok(i) = (A32Data {
                        op,
                        set_flags,
                        rd,
                        rn,
                        rhs,
                    })
                    .assemble(p, 0, Condition32::Al)
                    {
                        record(&mut out, p, tag, &i);
                    }
                }
            }
        }
    }

    out
}

#[cfg(feature = "asm")]
#[test]
fn every_catalog_form32_is_locked() {
    let lock = parse_lock(LOCK);
    let catalog = collect_catalog();
    assert!(!catalog.is_empty());
    let missing: Vec<_> = catalog
        .iter()
        .filter(|(k, _)| !lock.contains_key(*k))
        .collect();
    if missing.is_empty() {
        return;
    }
    if std::env::var_os("VARCHA_LOCK_APPEND").is_some() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/FORMS32.psv");
        let mut text = std::fs::read_to_string(path).unwrap();
        for ((mode, tag, form), (word, mnemonic)) in &missing {
            text.push_str(&format!("{mode}|{tag}|{form:08x}|{word:08x}|{mnemonic}\n"));
        }
        std::fs::write(path, text).unwrap();
        return;
    }
    let ((mode, tag, form), _) = missing[0];
    panic!(
        "{} AArch32 catalog forms are not locked, first is {mode}/{tag} {form:08x}; set VARCHA_LOCK_APPEND=1",
        missing.len()
    );
}
