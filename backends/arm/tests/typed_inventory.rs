//! Byte-free assembly across all externally corroborated A64 records.
#![cfg(feature = "asm")]
use std::{collections::BTreeSet, process::Command};
use varcha_arm::*;
use varcha_core::{Error, Instruction, Result, State};

// Same non-Apple extension set as the SDK inventory, without disabling FP.
const FULL: varcha_core::Profile = A64
    .with_options(0xffff_1fff_fcff_ffc8)
    .with_extensions(0x7fff_c03f_ffff_ffff);

// Use only public constructors, no copy of an Instruction or original bytes.
fn rebuild(i: &Instruction<'_>) -> Result<Instruction<'static>> {
    let (p, a, c) = (i.profile, i.operands(), condition(i));
    if let Some(o) = sme::Op::of(i) {
        return sme::assemble(p, 0, o, a);
    }
    if let Some(o) = sve::Op::of(i) {
        return sve::assemble(p, 0, o, a);
    }
    if let Some(o) = system::Form::of(i) {
        return o.assemble(p, 0, a);
    }
    if let Some(o) = branch64::Form::of(i) {
        return o.assemble(p, 0, a, c);
    }
    if let Some(o) = system::Hint::of(i) {
        return o.assemble(p, 0);
    }
    if let Some(o) = pauth::Form::of(i) {
        return o.assemble(p, 0, a);
    }
    if let Some(o) = fpatomic::Form::of(i) {
        return fpatomic::assemble(p, 0, o, a);
    }
    if let Some(o) = lsui::Form::of(i) {
        return o.assemble(p, 0, a);
    }
    if let Some(o) = ordered::Form::of(i) {
        return o.assemble(p, 0, a);
    }
    if let Some(o) = rcw::Form::of(i) {
        return rcw::assemble(p, 0, o, a);
    }
    if let Some(o) = load::Op::of(i) {
        return o.assemble(p, 0, a);
    }
    if let Some(o) = mops::Form::of(i) {
        return o.assemble(p, 0, a);
    }
    if let Some(o) = mte::Op::of(i) {
        return o.assemble(p, 0, a);
    }
    if let Some(o) = integer::Form::of(i) {
        return o.assemble(p, 0, a, c);
    }
    if let Some(o) = atomic::form(i) {
        return atomic::assemble(p, 0, o, a);
    }
    if let Some(o) = crypto::operation(i) {
        return crypto::assemble(p, 0, o, a);
    }
    if simd::scalar::info(i).is_some() {
        return simd::scalar::assemble(p, 0, i.mnemonic, a, c);
    }
    simd::assemble(p, 0, simd::Op::from_code(i.code), a)
}

// Expected physical banks from the independent record ID and raw fields.
// Do not use the assembler's operands, code or slot masks as the oracle.
fn check_gpr_fields(name: &str, w: u32, i: &Instruction<'_>, j: &Instruction<'_>) -> bool {
    let bit = |n: u32| if n < 31 { 1u32 << n } else { 0 };
    let t = bit(w & 31);
    let next = bit((w & 31) + 1);
    let n = bit(w >> 5 & 31);
    let m = bit(w >> 16 & 31);
    let expected = match name {
        "MRS_RS_systemmove" | "SYSL_RC_systeminstrs" | "TCHANGEB_tc_imm" | "TCHANGEF_tc_imm" => {
            (0, 0, 0, t)
        }
        "WFET_only_systeminstrswithreg"
        | "WFIT_only_systeminstrswithreg"
        | "MSR_SR_systemmove"
        | "SYS_CR_systeminstrs" => (0, t, 0, 0),
        "MRRS_RS_systemmovepr" => (0, 0, 0, t | next),
        "MSRR_SR_systemmovepr" | "SYSP_CR_syspairinstrs" => (0, t | next, 0, 0),
        "TCHANGEF_tc_reg" | "TCHANGEB_tc_reg" => (0, n, 0, t),
        crc if crc.starts_with("CRC32") => {
            if w >> 31 == 0 {
                (n | m, 0, t, 0)
            } else {
                (n, m, t, 0)
            }
        }
        _ => return false,
    };
    let q = scalar64::info(i).unwrap_or_else(|| panic!("{name} {w:08x}"));
    assert_eq!(scalar64::info(j), Some(q));
    assert_eq!(q.effects, i.effects);
    assert_eq!(
        (q.w_read, q.x_read, q.w_written, q.x_written),
        expected,
        "{name} {w:08x}"
    );
    true
}

// Presence checks over independent words. Direction and implicit effects
// need the separate per-family oracles and execution tests.
fn inspect_effects(name: &str, i: &Instruction<'_>, counts: &mut [usize; 9]) {
    use varcha_core::Operand;
    let (mut registers, mut memory, mut ignored) = (false, false, false);
    for (k, operand) in i.operands().iter().enumerate() {
        match operand {
            Operand::Reg(id) => {
                registers = true;
                let unused = (i.effects.reads | i.effects.writes) & (1 << k) == 0;
                // Arm ConditionHolds always selects Vn for AL and NV.
                // Identify Vm from the reference record and raw cond field.
                if k == 2 && name.ends_with("_floatsel") && i.bytes[1] >> 4 >= 14 {
                    assert!(unused, "{i:?}");
                    counts[8] += 1;
                } else if unused {
                    assert!(matches!(*id, WZR | XZR), "{i:?}");
                    ignored = true;
                }
            }
            Operand::Mem(_) => memory = true,
            _ => {}
        }
    }
    if registers || memory {
        assert!(
            load::effects(i).is_some()
                || sve::info(i).is_some()
                || sme::info(i).is_some()
                || pauth::info(i).is_some()
                || mops::info(i).is_some()
                || mte::info(i).is_some()
                || (!memory && (scalar64::info(i).is_some() || simd::effects(i).is_some())),
            "{i:?}"
        );
    }
    let controls = simd::fp_controls(i);
    if let Some(c) = controls {
        assert!(c.available);
        counts[6] += 1;
        assert!(c.fpsr_may_set.is_some(), "{name} {i:?}");
    }
    // Arm's FP16 dot and matrix forms use different intermediates.
    let fp16 = match name {
        "FMMLA_asimd_FP16FP16" => Some(0x1d),
        "FDOT_asimdsame2_FP16FP32" | "FDOT_asimdelem_FP16FP32" | "FMMLA_asimd_FP16FP32" => {
            Some(0x9d)
        }
        _ => None,
    };
    if fp16.is_some() {
        assert_eq!(controls.unwrap().fpsr_may_set, fp16, "{name} {i:?}");
        counts[7] += 1;
    }
    let groups = [
        simd::fp_arithmetic(i).map(|f| f.status),
        simd::fp_bf16(i).map(|f| f.status),
        simd::fp_complex(i).map(|f| f.status),
    ];
    let mut matched = false;
    for (count, status) in counts[3..6].iter_mut().zip(groups) {
        let Some(status) = status else { continue };
        assert!(!matched, "{i:?}");
        matched = true;
        *count += 1;
        assert!(status.available);
        assert_eq!(controls, Some(status.into()));
        assert!(simd::scalar::status(i).is_none());
        assert!(simd::fp_conversion(i).is_none());
        assert!(simd::saturation(i).is_none());
    }
    counts[0] += usize::from(registers);
    counts[1] += usize::from(ignored);
    counts[2] += usize::from(memory);
}

// MSR (immediate) selectors without a PSTATE field decode structurally,
// unavailable on every profile. Neither the encoder nor `exact` emits them.
fn unallocated_pstate(decoder: &CompactDecoder, raw: &[u8; 4]) {
    let (i, _) = decode(FULL, raw, 0, State::default(), true).unwrap();
    let (view, _) = decoder.read(raw, 0, State::default(), true).unwrap();
    assert_eq!(view.expand(), i);
    assert_eq!(i.code, system::UNALLOCATED_PSTATE, "{raw:02x?}");
    assert!(!i.available && i.bytes == raw);
    let mut out = [0xa5; 4];
    for available in [false, true] {
        let request = Instruction { available, ..i };
        assert_eq!(encode(&request, 0, &mut out), Err(Error::Invalid));
        assert_eq!(out, [0xa5; 4]);
    }
    assert_eq!(exact(&i), Err(Error::Profile));
}

fn samples(script: &str) -> String {
    // The constructor audit can replay the recorded LLVM 23.1.5 spellings
    // in tests/a64_inventory/llvm23.psv. The overlap controls need llc.
    let llc = std::env::var_os("VARCHA_LLVM_ARM23")
        .or_else(|| script.ends_with("typed.py").then(|| "-".into()))
        .expect("VARCHA_LLVM_ARM23");
    let data = Command::new("python")
        .args(["-I", "-B", script])
        .arg(std::env::var_os("VARCHA_AARCHMRS").expect("VARCHA_AARCHMRS"))
        .arg(llc)
        .output()
        .unwrap();
    assert!(
        data.status.success(),
        "{}",
        String::from_utf8_lossy(&data.stderr)
    );
    String::from_utf8(data.stdout).unwrap()
}

#[test]
#[ignore = "requires AARCHMRS, LLVM MC 21 and LLVM 23"]
fn llvm_arm23_a64_profiles_overlap_controls() {
    let decoder = CompactDecoder::new(FULL).unwrap();
    let mut totals = [0; 3];
    let mut shared = [0; 3];
    let hex = |s| u32::from_str_radix(s, 16).unwrap().to_le_bytes();
    for row in samples("tests/a64_inventory/overlaps.py").lines() {
        let mut fields = row.split_ascii_whitespace();
        let raw = hex(fields.next().unwrap());
        let control = fields.next().unwrap();
        let reason = fields.next().unwrap();
        let in_both = usize::from(fields.next() == Some("1"));
        let check_error = |word: &[u8], e| {
            assert_eq!(
                decode(FULL, word, 0, State::default(), true),
                Err(e),
                "{row}"
            );
            assert_eq!(
                decoder.read(word, 0, State::default(), true).err(),
                Some(e),
                "{row}"
            );
        };
        if reason == "pstate" {
            assert_eq!(control, "-");
            unallocated_pstate(&decoder, &raw);
            totals[0] += 1;
            shared[0] += in_both;
            continue;
        }
        let fixed = hex(control);
        let mut code = None;
        for (bytes, constrained) in [(&raw, true), (&fixed, false)] {
            let (i, _) = decode(FULL, bytes, 0, State::default(), true).unwrap();
            let (view, _) = decoder.read(bytes, 0, State::default(), true).unwrap();
            assert_eq!(view.expand(), i, "{row}");
            assert_eq!(view.is_available(), !constrained);
            assert_eq!(i.bytes, bytes);
            assert_eq!(i.available, !constrained, "{row}");
            assert_eq!(*code.get_or_insert(i.code), i.code);
            let mut out = [0xa5; 4];
            let metadata = |x: &Instruction<'_>| {
                assert_eq!(load::effects(x).unwrap().constrained, constrained, "{row}");
                let result = load::resolve_address(x, Some(0x1000), None);
                if reason == "pauth" {
                    assert_eq!(result, Err(Error::Unsupported));
                } else if constrained {
                    assert_eq!(result, Err(Error::Profile), "{row}");
                } else {
                    assert!(result.is_ok(), "{row} {result:?}");
                }
            };
            metadata(&i);
            if constrained {
                let edited = Instruction {
                    available: true,
                    ..i
                };
                metadata(&edited);
                assert_eq!(exact(&i), Err(Error::Profile), "{row}");
                assert!(
                    matches!(
                        exact(&edited),
                        Err(Error::Invalid | Error::Operand | Error::Profile)
                    ),
                    "{row}"
                );
                for x in [&i, &edited] {
                    assert!(matches!(
                        encode(x, 0, &mut out),
                        Err(Error::Profile | Error::Operand | Error::Invalid)
                    ));
                    assert_eq!(out, [0xa5; 4]);
                }
                assert!(
                    matches!(rebuild(&i), Err(Error::Invalid | Error::Operand)),
                    "{row}"
                );
            } else {
                assert_eq!(encode(&i, 0, &mut out), Ok(4));
                assert_eq!(out, fixed);
                let j = rebuild(&i).unwrap();
                assert!(j.available && j.bytes.is_empty());
                assert_eq!(exact(&i), Ok(j), "{row}");
                assert_eq!(encode(&j, 0, &mut out), Ok(4));
                assert_eq!(out, fixed);
            }
        }
        totals[1] += 1;
        shared[1] += in_both;
        if reason == "atomic" {
            for shift in [0, 16] {
                let bad = (u32::from_le_bytes(raw) | (31 << shift)).to_le_bytes();
                check_error(&bad, Error::Invalid);
                totals[2] += 1;
                shared[2] += in_both;
            }
        }
    }
    // Count each constraint together with its one distinct legal control.
    assert_eq!(totals, [10, 363, 72]);
    assert_eq!(shared, [10, 176, 72]);
}

#[test]
#[ignore = "requires AARCHMRS and LLVM MC 21, optionally LLVM 23 instead of its recorded spellings"]
fn llvm_arm23_a64_profiles_typed_assembly() {
    let text = samples("tests/a64_inventory/typed.py");
    let mut records = BTreeSet::new();
    let mut forms = BTreeSet::new();
    let mut integer = BTreeSet::new();
    let mut branch = BTreeSet::new();
    let mut branch_cases = 0;
    let mut scalar_fp_forms = BTreeSet::new();
    let mut scalar_fp_cases = 0;
    let mut ambiguous = [0; 2];
    let mut counts = [0; 5];
    let mut effects = [0; 9];
    let mut scalar_transfers = 0;
    let mut rotations = [0; 2];
    let decoder = CompactDecoder::new(FULL).unwrap();
    let hex = |s| u32::from_str_radix(s, 16).unwrap().to_le_bytes();
    for row in text.lines() {
        let mut fields = row.split_ascii_whitespace();
        let raw = hex(fields.next().unwrap());
        let canonical = fields.next().unwrap();
        let name = fields.next().unwrap();
        let read = decode(FULL, &raw, 0, State::default(), true);
        if canonical == "-" {
            counts[0] += 1;
            unallocated_pstate(&decoder, &raw);
            continue;
        }
        let (i, _) = read.unwrap();
        assert_eq!(
            decoder
                .read(&raw, 0, State::default(), true)
                .unwrap()
                .0
                .expand(),
            i,
            "{row}"
        );
        // No source bytes, mnemonic, length, flow or effects to copy. The
        // new template defaults to available even for a constrained input.
        let mut template = Instruction::new(FULL, 0, &[], i.code, "");
        template.modifiers = i.modifiers;
        template.operands = i.operands;
        if !i.available {
            assert_eq!(exact(&i), Err(Error::Profile), "{row}");
            assert!(
                matches!(
                    exact(&template),
                    Err(Error::Invalid | Error::Operand | Error::Profile)
                ),
                "{row}"
            );
            counts[1] += 1;
            continue;
        }
        inspect_effects(name, &i, &mut effects);
        let mut out = [0; 4];
        assert_eq!(encode(&i, 0, &mut out), Ok(4));
        assert_eq!(out, raw, "original {row}");
        let j = rebuild(&i).unwrap_or_else(|e| panic!("{row} {i:?} {e:?}"));
        assert!(j.available && j.bytes.is_empty());
        assert_eq!(j.mnemonic, i.mnemonic, "{row}");
        assert_eq!(
            (j.code, j.modifiers, j.operands, j.effects, j.flow),
            (i.code, i.modifiers, i.operands, i.effects, i.flow),
            "{row}"
        );
        assert_eq!(encode(&j, 0, &mut out), Ok(4));
        assert_eq!(out, hex(canonical), "new {row}");

        // Both entry paths must agree with the independent typed constructor,
        // including recomputed metadata. Ignored rotation bits come from LLVM's
        // preferred encoding, even when the input still has its original bytes.
        let fresh = exact(&template).unwrap_or_else(|e| panic!("{row} {e:?}"));
        assert_eq!(fresh, j, "{row}");
        assert_eq!(exact(&i), Ok(fresh), "{row}");
        let mut rebuilt = [0xa5; 4];
        assert_eq!(encode(&fresh, 0, &mut rebuilt), Ok(4), "{row}");
        assert_eq!(rebuilt, out, "{row}");
        if rebuilt != raw {
            let sve = matches!(name, "and_z_zi_" | "orr_z_zi_" | "eor_z_zi_" | "dupm_z_i_");
            assert!(sve || name.ends_with("_log_imm"), "{row}");
            let delta = u32::from_le_bytes(raw) ^ u32::from_le_bytes(rebuilt);
            assert_eq!(delta, 1 << if sve { 16 } else { 21 }, "{row}");
            rotations[usize::from(sve)] += 1;
        }
        scalar_transfers += usize::from(check_gpr_fields(name, u32::from_le_bytes(raw), &i, &j));
        records.insert(name);
        forms.insert(i.code);
        if integer::Form::of(&i).is_some() {
            let selected = select(FULL, 0, i.mnemonic, i.operands(), condition(&i));
            if selected == Err(Error::Context) {
                // In 32-bit arithmetic the same two integer fields can
                // denote shift kind + amount or extend option + amount.
                assert!(matches!(i.code & !(0x6000_0000 | 0x0020_0000), 0x0b00_0000));
                let other = integer::Form::from_code(i.code ^ 0x0020_0000).unwrap();
                let alt = other.assemble(FULL, 0, i.operands(), None).unwrap();
                assert_eq!(alt.mnemonic, i.mnemonic);
                assert_ne!(alt.code, i.code);
                ambiguous[usize::from(i.code & 0x0020_0000 != 0)] += 1;
            } else {
                assert_eq!(selected, Ok(j), "{row}");
            }
            integer.insert(i.code);
            counts[4] += 1;
        }
        if simd::scalar::info(&i).is_some() {
            let selected = select(FULL, 0, i.mnemonic, i.operands(), condition(&i));
            assert_eq!(selected, Ok(j), "{row}");
            scalar_fp_forms.insert(i.code);
            scalar_fp_cases += 1;
        }
        if branch64::Form::of(&i).is_some() {
            let selected = select(FULL, 0, i.mnemonic, i.operands(), condition(&i));
            assert_eq!(selected, Ok(j), "{row}");
            branch.insert(i.code);
            branch_cases += 1;
        }
        counts[2 + usize::from(out != raw)] += 1;
    }
    assert_eq!((branch.len(), branch_cases, ambiguous), (51, 585, [8, 20]));
    assert_eq!((scalar_fp_forms.len(), scalar_fp_cases), (266, 3090));
    assert_eq!(scalar_transfers, 239);
    assert_eq!(rotations, [24, 12]);
    assert_eq!(counts, [10, 176, 46157, 36, 1750]);
    assert_eq!(effects, [45805, 16, 15664, 1540, 60, 18, 6079, 48, 3]);
    assert_eq!(
        (records.len(), forms.len(), integer.len()),
        (4349, 7058, 159)
    );
}
