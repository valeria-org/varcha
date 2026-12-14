//! Reviewed justification for every corroborated A64 inventory input that
//! decodes without being available on the broad profile. The ledger lists
//! 186 words: 176 CONSTRAINED UNPREDICTABLE register overlaps and ten
//! MSR (immediate) selectors without a PSTATE field (UNDEFINED).
//!
//! The class of each word is recomputed here from the Arm record name and
//! the raw register fields, without reading Varcha's operands. The decoder
//! must agree, keep the bytes for replay and refuse emission.
use varcha_arm::*;
use varcha_core::State;
#[cfg(feature = "encode")]
use varcha_core::{Error, Instruction};

// Same non-Apple extension set as the typed inventory.
const FULL: varcha_core::Profile = A64
    .with_options(0xffff_1fff_fcff_ffc8)
    .with_extensions(0x7fff_c03f_ffff_ffff);

const LEDGER: &str = include_str!("../UNAVAILABLE.psv");

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Class {
    Pstate,
    Atomic128,
    Exclusive,
    Pair,
    Writeback,
}

/// Arm's assigned `<pstatefield>` selectors, including the flag operations
/// whose CRm is Should-Be-Zero and the SVCR forms.
fn assigned_pstate(op1: u32, op2: u32, crm: u32) -> bool {
    match (op1, op2) {
        (0, 0..=5) | (3, 1 | 2 | 4 | 6 | 7) => true,
        // ALLINT uses CRm 000x and PM uses CRm 001x.
        (1, 0) => crm < 4,
        // SVCRSM, SVCRZA and SVCRSMZA: CRm = 0:field:imm with field nonzero.
        (3, 3) => crm & 8 == 0 && crm & 6 != 0,
        _ => false,
    }
}

/// Recompute the constraint from the record and fields. Returns the class
/// and the Arm constraint name used by the pseudocode.
fn classify(record: &str, w: u32) -> (Class, &'static str) {
    let (t, n) = (w & 31, w >> 5 & 31);
    if record == "MSR_SI_pstate" {
        assert_eq!(w & 0xfff8_f01f, 0xd500_401f, "{w:08x}");
        assert!(!assigned_pstate(w >> 16 & 7, w >> 5 & 7, w >> 8 & 15));
        return (Class::Pstate, "UNDEFINED");
    }
    if record.ends_with("_memop_128") {
        // LSE128 and THE pairs: Rt2 occupies bits 20:16.
        assert_eq!(t, w >> 16 & 31, "{record} {w:08x}");
        return (Class::Atomic128, "Unpredictable_LSE128OVERLAP");
    }
    if record.contains("_ldstexcl") {
        let s = w >> 16 & 31;
        let pair = record.contains("_ldstexclp");
        if s == t || pair && s == (w >> 10 & 31) {
            return (Class::Exclusive, "Unpredictable_DATAOVERLAP");
        }
        assert!(s == n && n != 31, "{record} {w:08x}");
        return (Class::Exclusive, "Unpredictable_BASEOVERLAP");
    }
    let load = record.starts_with("LD");
    if record.ends_with("_ldiappstilp") {
        let t2 = w >> 16 & 31;
        if load && t == t2 {
            return (Class::Pair, "Unpredictable_LDPOVERLAP");
        }
        // Only the LE, LS, SE and SS variants write back the base.
        let writeback = ["32LE_", "64LS_", "32SE_", "64SS_"]
            .iter()
            .any(|v| record.contains(v));
        assert!(
            writeback && n != 31 && (n == t || n == t2),
            "{record} {w:08x}"
        );
    } else {
        let writeback = ["_ldst_immpre", "_ldst_immpost", "_ldapstl_writeback"]
            .iter()
            .any(|v| record.ends_with(v));
        assert!(writeback && n == t && n != 31, "{record} {w:08x}");
    }
    let rule = if load {
        "Unpredictable_WBOVERLAPLD"
    } else {
        "Unpredictable_WBOVERLAPST"
    };
    (Class::Writeback, rule)
}

/// Change register fields until the overlap disappears, one field first and
/// then two. A legal neighbor with the same form ID shows that the register
/// constraint alone clears availability, not a missing feature.
fn control(w: u32) -> u32 {
    let raw = w.to_le_bytes();
    let (original, _) = decode(FULL, &raw, 0, State::default(), true).unwrap();
    let form = (original.code, original.modifiers);
    let legal = |c: u32| {
        decode(FULL, &c.to_le_bytes(), 0, State::default(), true)
            .is_ok_and(|(i, _)| i.available && (i.code, i.modifiers) == form)
    };
    let shifts = [0, 5, 10, 16];
    let bump = |w: u32, shift: u32, k: u32| w & !(31 << shift) | (((w >> shift) + k) & 31) << shift;
    for &a in &shifts {
        if let Some(c) = (1..32).map(|k| bump(w, a, k)).find(|&c| legal(c)) {
            return c;
        }
    }
    for (n, &a) in shifts.iter().enumerate() {
        for &b in &shifts[n + 1..] {
            for k in 1..32 {
                if let Some(c) = (1..32)
                    .map(|j| bump(bump(w, a, k), b, j))
                    .find(|&c| legal(c))
                {
                    return c;
                }
            }
        }
    }
    panic!("no legal neighbor for {w:08x}")
}

#[test]
fn every_unavailable_inventory_input_is_justified() {
    let decoder = CompactDecoder::new(FULL).unwrap();
    let mut counts = [0; 5];
    let mut seen = std::collections::BTreeSet::new();
    let mut lines = LEDGER.lines();
    assert_eq!(lines.next(), Some("word|record|class|constraint|llvm"));
    for row in lines {
        let [word, record, class, rule, llvm] = row.split('|').collect::<Vec<_>>()[..] else {
            panic!("{row}");
        };
        let w = u32::from_str_radix(word, 16).unwrap();
        assert!(seen.insert(w), "{row}");
        let (expected, constraint) = classify(record, w);
        assert_eq!(format!("{expected:?}").to_ascii_lowercase(), class, "{row}");
        assert_eq!(constraint, rule, "{row}");
        counts[expected as usize] += 1;

        let raw = w.to_le_bytes();
        let (i, _) = decode(FULL, &raw, 0, State::default(), true).unwrap();
        let (view, _) = decoder.read(&raw, 0, State::default(), true).unwrap();
        assert_eq!(view.expand(), i, "{row}");
        assert!(!i.available && i.bytes == raw, "{row}");
        #[cfg(feature = "format")]
        {
            let mut text = String::new();
            format(&i, varcha_core::Syntax::Default, &mut text).unwrap();
            assert_eq!(text, llvm, "{row}");
        }
        let _ = llvm;
        if expected == Class::Pstate {
            assert_eq!(i.code, system::UNALLOCATED_PSTATE, "{row}");
        } else {
            let effects = load::effects(&i).unwrap_or_else(|| panic!("{row}"));
            assert!(effects.constrained, "{row}");
            let legal = control(w);
            let fixed = legal.to_le_bytes();
            let (j, _) = decode(FULL, &fixed, 0, State::default(), true).unwrap();
            assert_eq!((j.code, j.modifiers), (i.code, i.modifiers), "{row}");
            assert!(!load::effects(&j).unwrap().constrained, "{row}");
            #[cfg(feature = "encode")]
            {
                let mut out = [0; 4];
                assert_eq!(encode(&j, 0, &mut out), Ok(4));
                assert_eq!(u32::from_le_bytes(out), legal, "{row}");
            }
        }
        #[cfg(feature = "encode")]
        for available in [false, true] {
            let mut out = [0xa5; 4];
            let request = Instruction { available, ..i };
            assert!(
                matches!(
                    encode(&request, 0, &mut out),
                    Err(Error::Profile | Error::Operand | Error::Invalid)
                ),
                "{row}"
            );
            assert_eq!(out, [0xa5; 4], "{row}");
        }
        #[cfg(feature = "asm")]
        assert_eq!(exact(&i), Err(Error::Profile), "{row}");
    }
    // Pstate, Atomic128, Exclusive, Pair, Writeback.
    assert_eq!(counts, [10, 36, 60, 12, 68]);
}

#[cfg(all(feature = "format", feature = "encode"))]
/// Run the offline inventory reproduction: AARCHMRS bit diagrams, LLVM MC
/// 21.1.0 and the recorded LLVM 23.1.5 spellings for 493 words. Set
/// `VARCHA_LLVM_ARM23` to an LLVM 23.1.5 `llc` to repeat the live check.
fn inventory() -> String {
    let script =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/a64_inventory/inventory.py");
    let mut command = std::process::Command::new("python");
    command
        .args(["-I", "-B"])
        .arg(script)
        .arg(std::env::var_os("VARCHA_AARCHMRS").expect("VARCHA_AARCHMRS"));
    if let Some(llc) = std::env::var_os("VARCHA_LLVM_ARM23") {
        command
            .arg("--llvm23-bin")
            .arg(std::path::Path::new(&llc).parent().unwrap());
    }
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

/// Every corroborated input decodes. Enabled inputs re-encode exactly and
/// match an LLVM spelling. The others are exactly the reviewed ledger.
#[cfg(all(feature = "format", feature = "encode"))]
#[test]
#[ignore = "requires VARCHA_AARCHMRS and llvm-mc 21.1.0"]
fn inventory_inputs_decode_encode_or_are_justified() {
    use varcha_core::printing::{Options, Printer};
    let ledger: std::collections::BTreeSet<u32> = LEDGER
        .lines()
        .skip(1)
        .map(|row| u32::from_str_radix(&row[..8], 16).unwrap())
        .collect();
    let spelling = |text: &str| {
        let head = text.split_whitespace().next().unwrap_or("");
        head.split('.').next().unwrap().to_ascii_lowercase()
    };
    let mut counts = [0usize; 3];
    let mut inactive = std::collections::BTreeSet::new();
    let data = inventory();
    for row in data.lines() {
        let [word, record, names] = row.split(' ').collect::<Vec<_>>()[..] else {
            panic!("{row}");
        };
        let w = u32::from_str_radix(word, 16).unwrap();
        let names: Vec<&str> = names.split(',').collect();
        let raw = w.to_le_bytes();
        let (i, _) =
            decode(FULL, &raw, 0, State::default(), true).unwrap_or_else(|e| panic!("{row} {e:?}"));
        assert_eq!(i.bytes, raw);
        if !i.available {
            inactive.insert(w);
            continue;
        }
        let mut out = [0; 4];
        assert_eq!(encode(&i, 0, &mut out), Ok(4), "{row}");
        assert_eq!(out, raw, "{row}");
        let mut preferred = String::new();
        format(&i, varcha_core::Syntax::Default, &mut preferred).unwrap();
        if names.contains(&spelling(&preferred).as_str()) {
            counts[0] += 1;
            continue;
        }
        let mut explicit = String::new();
        let options = Options {
            no_aliases: true,
            ..Options::default()
        };
        render(&i, &mut Printer::new(&mut explicit, options, None, None)).unwrap();
        assert!(
            names.contains(&spelling(&explicit).as_str()),
            "{row} {record} {preferred} {explicit}"
        );
        counts[1] += 1;
    }
    counts[2] = inactive.len();
    assert_eq!(inactive, ledger);
    assert_eq!(counts, [46180, 13, 186]);
}
