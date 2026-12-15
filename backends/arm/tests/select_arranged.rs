//! SVE and SME selection by name with an element arrangement.
#![cfg(feature = "asm")]
use std::collections::BTreeSet;
use std::option::Option::None;
use varcha_arm::sve::{Policy, p, z};
use varcha_arm::*;
use varcha_core::{Error, Instruction, Operand::*, Profile, State};

// The non-Apple extensions of the typed inventory.
const FULL: Profile = A64
    .with_options(0xffff_1fff_fcff_ffc8)
    .with_extensions(0x7fff_c03f_ffff_ffff);

const LEDGER: &str = include_str!("../EFFECTS.psv");

fn word(i: &Instruction<'_>) -> u32 {
    let mut out = [0; 4];
    encode(i, i.ip, &mut out).unwrap();
    u32::from_le_bytes(out)
}

fn scalable(i: &Instruction<'_>) -> bool {
    sve::Op::of(i).is_some() || sme::Op::of(i).is_some()
}

/// The index walk finds exactly the scalable forms of the exhaustive
/// effects ledger, which decoded every 32-bit word.
#[test]
fn index_lists_every_scalable_form() {
    let mut storage = Box::new(ScalableIndexStorage::empty());
    let index = storage.get_or_build().unwrap();
    let listed: BTreeSet<u32> = index.codes().iter().copied().collect();
    assert_eq!(listed.len(), index.codes().len(), "duplicate form IDs");
    let mut expected = BTreeSet::new();
    for row in LEDGER.lines().skip(1) {
        let f: Vec<&str> = row.split('|').collect();
        let code = u32::from_str_radix(f[0], 16).unwrap();
        let w = u32::from_str_radix(f[1], 16).unwrap();
        let bytes = w.to_le_bytes();
        let (i, _) = decode(FULL, &bytes, 0, State::default(), true).unwrap();
        assert_eq!(i.code, code, "{row}");
        if scalable(&i) {
            expected.insert(code);
        }
    }
    let missing: Vec<_> = expected
        .difference(&listed)
        .map(|c| format!("{c:08x}"))
        .collect();
    let extra: Vec<_> = listed
        .difference(&expected)
        .map(|c| format!("{c:08x}"))
        .collect();
    assert!(
        missing.is_empty() && extra.is_empty(),
        "missing {missing:?} extra {extra:?}"
    );
    assert_eq!(listed.len(), 3_932);
    // Sorted by name, and each name lookup returns only its own forms.
    let adds: Vec<u32> = index.named("ADD").collect();
    assert!(adds.len() > 4);
    for code in adds {
        let bytes = code.to_le_bytes();
        let (i, _) = decode(FULL, &bytes, 0, State::default(), true).unwrap();
        assert_eq!(i.mnemonic, "add");
    }
    assert_eq!(index.named("no-such-name").count(), 0);
    let mut short = [0u32; 8];
    assert!(matches!(ScalableIndex::build(&mut short), Err(Error::Scratch(n)) if n == 3_932));
}

#[test]
fn arrangement_selects_the_element_size() -> varcha_core::Result<()> {
    let mut storage = Box::new(ScalableIndexStorage::empty());
    let index = storage.get_or_build()?;
    let args = [z(0)?, z(1)?, z(2)?];
    // Without an arrangement the operands cannot name the lane size.
    assert!(select(FULL, 0, "add", &args, None).is_err());
    let mut seen = BTreeSet::new();
    for (bits, expected) in [
        (8, 0x0422_0020u32),
        (16, 0x0462_0020),
        (32, 0x04a2_0020),
        (64, 0x04e2_0020),
    ] {
        let i = index.select(FULL, 0, "add", &args, Arrangement::uniform(bits))?;
        assert_eq!(word(&i), expected, "{bits}");
        assert_eq!(
            i,
            select_arranged(FULL, 0, "ADD", &args, Arrangement::uniform(bits))?
        );
        let found = Arrangement::of(&i).unwrap();
        assert_eq!(found.element_bits(), [bits, bits, bits, 0, 0]);
        assert_eq!(found.shift(), Some(0));
        seen.insert(i.code);
    }
    assert_eq!(seen.len(), 4);
    // A widening dot product names both sizes.
    let dot = Arrangement::elements([32, 8, 8, 0, 0]);
    let i = index.select(FULL, 0, "sdot", &args, dot)?;
    assert_eq!(word(&i), 0x4482_0020); // sdot z0.s, z1.b, z2.b
    assert_eq!(
        index.select(FULL, 0, "sdot", &args, Arrangement::uniform(32)),
        Err(Error::Operand)
    );
    Ok(())
}

#[test]
fn predicate_qualifier_and_ambiguity() -> varcha_core::Result<()> {
    let mut storage = Box::new(ScalableIndexStorage::empty());
    let index = storage.get_or_build()?;
    // CPY Z0.S, P1/M or P1/Z, #5: both qualifiers fit the same operands.
    let args = [z(0)?, p(1)?, Signed(5)];
    let open = Arrangement::elements([32, 0, 0, 0, 0]);
    assert_eq!(
        index.select(FULL, 0, "cpy", &args, open),
        Err(Error::Context)
    );
    // The shifted form also takes 5, meaning 5 << 8.
    let merging = open.with_predicate(Policy::Merge);
    assert_eq!(
        index.select(FULL, 0, "cpy", &args, merging),
        Err(Error::Context)
    );
    let merge = index.select(FULL, 0, "cpy", &args, merging.with_shift(0))?;
    let zero = index.select(
        FULL,
        0,
        "cpy",
        &args,
        open.with_predicate(Policy::Zero).with_shift(0),
    )?;
    let shifted = index.select(FULL, 0, "cpy", &args, merging.with_shift(8))?;
    assert_eq!(word(&shifted), 0x0591_60a0); // mov z0.s, p1/m, #5, lsl #8
    assert_eq!((word(&merge), word(&zero)), (0x0591_40a0, 0x0591_00a0));
    assert_eq!(sve::info(&merge).unwrap().policy, Policy::Merge);
    assert_eq!(sve::info(&zero).unwrap().policy, Policy::Zero);
    // Errors: unknown names, unsupported shapes and disabled profiles.
    let add = [z(0)?, z(1)?, z(2)?];
    assert_eq!(
        index.select(FULL, 0, "frobnicate", &add, Arrangement::uniform(8)),
        Err(Error::Unsupported)
    );
    assert_eq!(
        index.select(FULL, 0, "add", &add, Arrangement::uniform(128)),
        Err(Error::Operand)
    );
    assert_eq!(
        index.select(A64, 0, "add", &add, Arrangement::uniform(32)),
        Err(Error::Profile)
    );
    Ok(())
}

#[test]
fn sme_tiles_carry_their_element_size() -> varcha_core::Result<()> {
    let mut storage = Box::new(ScalableIndexStorage::empty());
    let index = storage.get_or_build()?;
    // FMOPA ZA1.S, P0/M, P1/M, Z2.S, Z3.S from LLVM MC 21.1.0.
    let bytes = 0x8083_2041u32.to_le_bytes();
    let (i, _) = decode(FULL, &bytes, 0, State::default(), true)?;
    assert_eq!(i.mnemonic, "fmopa");
    let arrangement = Arrangement::of(&i).unwrap();
    let j = index.select(FULL, 0, "fmopa", i.operands(), arrangement)?;
    assert_eq!(j, exact(&i)?);
    Ok(())
}

/// The addressing a decoded transfer needs, as in select_addressing.rs.
fn addressing(i: &Instruction<'_>, w: u32) -> Addressing {
    if mops::Form::of(i).is_some() {
        Addressing::Plain
    } else if i.modifiers & POST_INDEX != 0 {
        Addressing::PostIndex
    } else if i.modifiers & WRITEBACK != 0 {
        Addressing::PreIndex
    } else if w & 0x3b20_0c00 == 0x3820_0800 && i.code != load::Op::RPRFM.code() {
        let extend = match w >> 13 & 7 {
            2 => load::Extend::Uxtw,
            3 => load::Extend::Lsl,
            6 => load::Extend::Sxtw,
            _ => load::Extend::Sxtx,
        };
        Addressing::Index(extend, w >> 12 & 1 != 0)
    } else {
        Addressing::Plain
    }
}

/// Every corroborated, enabled input reconstructs by name: fixed-width
/// inputs through `select_with`, and the SVE and SME inputs that need an
/// arrangement through the scalable index. Ambiguous requests return
/// `Context`.
#[test]
#[ignore = "requires VARCHA_AARCHMRS and llvm-mc 21, or VARCHA_A64_INVENTORY"]
fn inventory_selection_with_arrangement() {
    let script =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/a64_inventory/inventory.py");
    let mut command = std::process::Command::new("python");
    command.args(["-I", "-B"]).arg(script);
    // A saved inventory list must reproduce the order digest.
    if let Some(saved) = std::env::var_os("VARCHA_A64_INVENTORY") {
        command.arg("--saved").arg(saved);
    } else {
        command.arg(std::env::var_os("VARCHA_AARCHMRS").expect("VARCHA_AARCHMRS"));
    }
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let mut storage = Box::new(ScalableIndexStorage::empty());
    let index = storage.get_or_build().unwrap();
    // By name, ambiguous by name, by name with arrangement, ambiguous with
    // arrangement, scalable inputs that select_with already rebuilds.
    let mut counts = [0usize; 5];
    let mut ambiguous = std::collections::BTreeMap::<&str, usize>::new();
    // Form IDs with a by-name witness, and those with an ambiguous input.
    let mut named = BTreeSet::new();
    let mut unnamed = BTreeSet::new();
    let mut failures = Vec::new();
    // Ambiguous fixed-width requests by mnemonic, and those whose form the
    // documented alternative request names.
    let mut overlapping = std::collections::BTreeMap::<&str, usize>::new();
    let mut alternatives = std::collections::BTreeMap::<&str, usize>::new();
    for line in String::from_utf8(output.stdout).unwrap().lines() {
        let w = u32::from_str_radix(&line[..8], 16).unwrap();
        let bytes = w.to_le_bytes();
        let (i, _) = decode(FULL, &bytes, 0, State::default(), true).unwrap();
        if !i.available {
            continue;
        }
        let expected = exact(&i).unwrap();
        let mode = addressing(&i, w);
        let chosen = select_with(FULL, 0, i.mnemonic, i.operands(), condition(&i), mode);
        let scalable = scalable(&i);
        match chosen {
            Ok(j) => {
                assert_eq!(j, expected, "{line}");
                named.insert(i.code);
                counts[0] += 1;
                if scalable {
                    counts[4] += 1;
                }
                continue;
            }
            Err(Error::Context) if !scalable => {
                unnamed.insert(i.code);
                counts[1] += 1;
                *overlapping.entry(i.mnemonic).or_default() += 1;
                if let Some(args) = alternative(&i) {
                    let j = select(FULL, 0, i.mnemonic, &args, None).unwrap();
                    if j == expected {
                        named.insert(i.code);
                        *alternatives.entry(i.mnemonic).or_default() += 1;
                    }
                }
                continue;
            }
            Err(Error::Context) => {}
            Err(Error::Operand | Error::Unsupported) if scalable => {}
            Err(e) => panic!("{line} {e:?}"),
        }
        let arrangement = Arrangement::of(&i).unwrap();
        match index.select(FULL, 0, i.mnemonic, i.operands(), arrangement) {
            Ok(j) => {
                assert_eq!(j, expected, "{line}");
                named.insert(i.code);
                counts[2] += 1;
            }
            Err(Error::Context) => {
                counts[3] += 1;
                *ambiguous.entry(i.mnemonic).or_default() += 1;
            }
            Err(e) => failures.push(format!("{line} {e:?} {arrangement:?}")),
        }
    }
    eprintln!("counts {counts:?}");
    let without: Vec<_> = unnamed
        .difference(&named)
        .map(|c| format!("{c:08x}"))
        .collect();
    eprintln!(
        "{} form IDs by name, without a by-name witness {without:?}",
        named.len()
    );
    assert_eq!(counts, [22_931, 69, 23_193, 0, 1_243]);
    eprintln!("ambiguous {ambiguous:?}");
    eprintln!("overlapping {overlapping:?}, named by the alternative request {alternatives:?}");
    let overlapping: Vec<_> = overlapping.into_iter().collect();
    assert_eq!(overlapping, OVERLAPPING);
    let alternatives: Vec<_> = alternatives.into_iter().collect();
    assert_eq!(alternatives, [("dsb", 4), ("movi", 16), ("mvni", 16)]);
    assert_eq!(named.len(), 7_058);
    assert!(without.is_empty());
    assert!(
        failures.is_empty(),
        "{} failures: {:#?}",
        failures.len(),
        &failures[..failures.len().min(40)]
    );
}

/// Fixed-width requests by mnemonic that two forms accept. Each pair
/// differs only in a keyword that the typed operands do not carry: a W ADD
/// or SUB family register operand with kind 0 to 2 and amount 0 to 4 is
/// both an LSL, LSR or ASR shift and a UXTB, UXTH or UXTW extend, MOVI and
/// MVNI on 2S or 4S with shift 8 or 16 can shift in zeros (LSL) or ones
/// (MSL), and with FEAT_XS DSB option 2, 6, 10 or 14 is both an ordinary
/// barrier and the nXS barrier.
const OVERLAPPING: [(&str, usize); 7] = [
    ("add", 7),
    ("adds", 7),
    ("dsb", 7),
    ("movi", 17),
    ("mvni", 17),
    ("sub", 7),
    ("subs", 7),
];

/// The documented request that names an overlapping input's form: the full
/// shifted immediate of MOVI and MVNI, before MVNI's inversion, and the
/// immediate spelling #16, #20, #24 or #28 of DSB nXS. None for the shifted
/// and extended register forms, whose other operand values name each form.
fn alternative<'a>(i: &Instruction<'a>) -> Option<Vec<varcha_core::Operand<'a>>> {
    match (i.mnemonic, i.operands()) {
        ("movi" | "mvni", [d, Imm(byte), Imm(shift)]) => {
            let ones = if i.code & 0xc000 == 0xc000 {
                (1u64 << shift) - 1
            } else {
                0
            };
            let value = byte << shift | ones;
            (value > 255).then(|| vec![*d, Imm(value)])
        }
        ("dsb", [Imm(n)]) if i.code == 0xd503_323f => Some(vec![Imm(n + 14)]),
        _ => None,
    }
}

// The example in TYPED.md.
#[test]
fn documented_example() -> varcha_core::Result<()> {
    use varcha_arm::{A64, Arrangement, SVE2, ScalableIndexStorage, sve::z};
    let mut storage = Box::new(ScalableIndexStorage::empty());
    let index = storage.get_or_build()?;
    let args = [z(0)?, z(1)?, z(2)?];
    let dot = index.select(
        A64.with_options(SVE2),
        0,
        "sdot",
        &args,
        Arrangement::elements([32, 8, 8, 0, 0]),
    )?;
    assert_eq!(dot.code, 0x4480_0000); // sdot z0.s, z1.b, z2.b
    Ok(())
}

/// How a word rebuilds by name: through `select_with` with its addressing,
/// the documented alternative request, or the scalable index with its
/// arrangement. An error describes the failed attempts.
fn by_name(
    p: Profile,
    index: &ScalableIndex<'_>,
    w: u32,
) -> std::result::Result<&'static str, String> {
    let bytes = w.to_le_bytes();
    let (i, _) = decode(p, &bytes, 0, State::default(), true).unwrap();
    if !i.available {
        return Ok("unavailable");
    }
    let expected = exact(&i).unwrap();
    let named = |r: varcha_core::Result<Instruction<'static>>| match r {
        Ok(j) if j == expected => Ok(()),
        Ok(_) => Err("different".to_owned()),
        Err(e) => Err(format!("{e:?}")),
    };
    let plain = named(select_with(
        p,
        0,
        i.mnemonic,
        i.operands(),
        condition(&i),
        addressing(&i, w),
    ));
    let alternative = alternative(&i).map(|args| named(select(p, 0, i.mnemonic, &args, None)));
    let arranged =
        Arrangement::of(&i).map(|a| named(index.select(p, 0, i.mnemonic, i.operands(), a)));
    match (plain, alternative, arranged) {
        (Ok(()), ..) => Ok("name"),
        (_, Some(Ok(())), _) => Ok("alternative"),
        (_, _, Some(Ok(()))) => Ok("arrangement"),
        (e, a, r) => Err(format!("{e:?} {a:?} {r:?}")),
    }
}

/// Every form ID of the exhaustive effects ledger has a word that rebuilds
/// by name, on the broad profile with both Apple options. The representative,
/// the smallest available word, suffices except for twelve forms whose zero
/// fields make the request ambiguous. For those, a nonzero MOVI or MVNI byte,
/// an SXTB extend or a shift by 5 gives a word of the same form that names
/// it. The unallocated PSTATE form is never available, so it cannot be built.
#[test]
#[ignore = "walks the 7,648 ledger representatives; use --release"]
fn ledger_forms_by_name() {
    const APPLE: Profile = FULL.with_options(FULL.options | APPLE_M1_SYS | APPLE_AMX);
    let mut storage = Box::new(ScalableIndexStorage::empty());
    let index = storage.get_or_build().unwrap();
    let mut outcomes = std::collections::BTreeMap::<String, Vec<String>>::new();
    for line in LEDGER.lines().skip(1) {
        let f: Vec<&str> = line.split('|').collect();
        let w = u32::from_str_radix(f[1], 16).unwrap();
        let outcome = match by_name(APPLE, &index, w) {
            Ok(how) => how.to_owned(),
            Err(e) => {
                // A word of the same form with an unambiguous field.
                let other = match f[2] {
                    "movi" | "mvni" => w | 1 << 5,
                    "add" | "adds" | "sub" | "subs" if w >> 21 & 1 == 1 => w | 4 << 13,
                    "add" | "adds" | "sub" | "subs" => w | 5 << 10,
                    _ => w,
                };
                let bytes = other.to_le_bytes();
                let (j, _) = decode(APPLE, &bytes, 0, State::default(), true).unwrap();
                match by_name(APPLE, &index, other) {
                    Ok("name" | "alternative")
                        if other != w && j.code == u32::from_str_radix(f[0], 16).unwrap() =>
                    {
                        "another word".to_owned()
                    }
                    _ => e,
                }
            }
        };
        outcomes
            .entry(outcome)
            .or_default()
            .push(format!("{} {}", f[0], f[2]));
    }
    for (outcome, forms) in &outcomes {
        eprintln!(
            "{outcome}: {} {:?}",
            forms.len(),
            &forms[..forms.len().min(12)]
        );
    }
    let counts: Vec<_> = outcomes
        .iter()
        .map(|(k, v)| (k.as_str(), v.len()))
        .collect();
    assert_eq!(
        counts,
        [
            ("alternative", 1),
            ("another word", 12),
            ("arrangement", 3822),
            ("name", 3812),
            ("unavailable", 1)
        ]
    );
}
