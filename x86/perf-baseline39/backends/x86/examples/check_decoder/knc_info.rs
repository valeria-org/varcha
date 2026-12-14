//! Offline Knights Corner access checks against the pinned InstructionInfo rows.
use super::{field, fixture_flags, hex};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};
use varcha_core::{Effects, Flow, Operand};
use varcha_x86::{
    AF, CF, KNIGHTS_CORNER, OF, PF, SF, ZF, analyze, decode_fields, knc_form, mvex_options,
};

fn expected_effects(attrs: &str, operands: &[Operand<'_>]) -> Effects {
    let mut effects = Effects {
        read: fixture_flags(attrs, "fr="),
        written: fixture_flags(attrs, "fw="),
        cleared: fixture_flags(attrs, "fc="),
        set: fixture_flags(attrs, "fs="),
        undefined: fixture_flags(attrs, "fu="),
        ..Effects::default()
    };
    let count = attrs
        .split_ascii_whitespace()
        .filter(|s| s.starts_with("op"))
        .count();
    assert_eq!(operands.len(), count, "{attrs}");
    for (n, operand) in operands.iter().enumerate() {
        // A masked register write (rcw) preserves unselected lanes. A
        // conditional store (cw) does not read the previous memory contents.
        match field(attrs, &format!("op{n}=")).unwrap() {
            "r" => effects.reads |= 1 << n,
            "w" | "cw" => effects.writes |= 1 << n,
            "rw" | "rcw" => {
                effects.reads |= 1 << n;
                effects.writes |= 1 << n;
            }
            "nma" => assert!(matches!(operand, Operand::Mem(_)), "{attrs}"),
            "n" => {}
            other => panic!("unexpected access {other} in {attrs}"),
        }
        if matches!(operand, Operand::Mem(_)) {
            assert_eq!(
                effects.reads & (1 << n) != 0,
                field(attrs, "rm=").is_some(),
                "{attrs}"
            );
            assert_eq!(
                effects.writes & (1 << n) != 0,
                field(attrs, "wm=")
                    .or_else(|| field(attrs, "cwm="))
                    .is_some(),
                "{attrs}"
            );
        }
    }
    effects
}

pub(super) fn compare(root: &Path) {
    let path = root.join("../InstructionInfo/InstructionInfoTest_64.txt");
    let source = fs::read_to_string(path).unwrap();
    let mut rows = [0; 2];
    let mut forms = BTreeMap::new();
    let (mut masked, mut mask_writes, mut branches, mut undocumented) = (0, 0, 0, 0);
    let (mut count_flags, mut set_outputs) = (0, 0);
    for line in source
        .lines()
        .filter(|s| !s.starts_with('#') && s.contains("decopt=KNC"))
    {
        let row: Vec<_> = line.split(',').map(str::trim).collect();
        let [raw, name, enc, "KNC", attrs] = row[..] else {
            panic!("{line}")
        };
        let bytes = hex(raw);
        let (i, _) = decode_fields(KNIGHTS_CORNER, &bytes, 0, true)
            .unwrap_or_else(|e| panic!("{e:?} {line}"));
        let k = knc_form(&i).unwrap();
        assert!(i.available && i.bytes == bytes, "{line}");
        assert_eq!(enc, if k.is_mvex() { "MVEX" } else { "VEX" }, "{line}");
        let prefix = if k.is_mvex() { "MVEX_" } else { "VEX_KNC_" };
        let mnemonic = name
            .strip_prefix(prefix)
            .unwrap()
            .split('_')
            .next()
            .unwrap();
        assert!(mnemonic.eq_ignore_ascii_case(i.mnemonic), "{line}");
        assert_eq!(*forms.entry(name).or_insert(i.code), i.code, "{line}");
        rows[usize::from(k.is_mvex())] += 1;
        // Unpublished save/restore selectors carry no documented data effects.
        // Compare only the access metadata supplied by this fixture.
        let undoc = attrs.split_ascii_whitespace().any(|a| a == "save-restore");
        assert_eq!(undoc, i.mnemonic == "undoc", "{line}");
        undocumented += usize::from(undoc);
        let flow = match field(attrs, "flow=") {
            Some("ConditionalBranch") => Flow::Conditional,
            None => Flow::Next,
            _ => panic!("{line}"),
        };
        assert_eq!(i.flow, flow, "{line}");
        branches += usize::from(i.flow == Flow::Conditional);
        let iced = expected_effects(attrs, i.operands());
        let mut expected = iced;
        // Intel 327364-001, "Flags Affected" for Knights Corner LZCNT,
        // TZCNT and TZCNTI. The VEX forms clear these four status flags.
        if matches!(mnemonic, "Lzcnt" | "Tzcnt" | "Tzcnti") {
            assert!(!k.is_mvex());
            assert_eq!(iced.written, CF | ZF);
            assert_eq!((iced.undefined, iced.cleared), (PF | AF | SF | OF, 0));
            expected.undefined = 0;
            expected.cleared = PF | AF | SF | OF;
            count_flags += 1;
        }
        // Intel 327364-001, VPADDSETCD, VPSUBRSETBD and VPSUBSETBD,
        // pp. 435, 562, 565. The explicit k2 is written with the per-lane
        // carry/borrow. Only masked-off lanes need the old k2 value.
        if matches!(mnemonic, "Vpaddsetcd" | "Vpsubrsetbd" | "Vpsubsetbd") {
            assert!(k.is_mvex());
            assert_eq!((iced.reads, iced.writes), (0b111, 0b011));
            if bytes[3] & 7 == 0 {
                expected.reads = 0b101;
                set_outputs += 1;
            }
        }
        assert_eq!(i.effects, expected, "{line}");
        assert_eq!(analyze(&i, None), expected, "{line}");

        // The implicit mask has its own access direction, independent of
        // explicit K registers such as a mask result or a carry operand.
        let mut writes_mask = false;
        if k.is_mvex() {
            let mask = bytes[3] & 7;
            assert_eq!(mvex_options(&i).unwrap().mask, mask, "{line}");
            if mask != 0 {
                let key = format!("k{mask}");
                let tags = || {
                    attrs
                        .split_ascii_whitespace()
                        .filter_map(|s| s.split_once('='))
                };
                writes_mask = tags().any(|(access, name)| access == "rw" && name == key);
                assert!(
                    writes_mask || tags().any(|(access, name)| access == "r" && name == key),
                    "{line}"
                );
                masked += 1;
            }
        }
        assert_eq!(k.writes_mask(), writes_mask, "{line}");
        mask_writes += usize::from(writes_mask);
    }
    assert_eq!(rows, [54, 637]);
    assert_eq!(forms.len(), 255);
    assert_eq!(forms.values().collect::<BTreeSet<_>>().len(), forms.len());
    assert_eq!((count_flags, set_outputs), (6, 6));
    assert_eq!(
        (masked, mask_writes, branches, undocumented),
        (299, 16, 4, 131)
    );
    println!(
        "64: KNC effects checked {} VEX and {} MVEX rows across {} forms, {masked} implicit masks, {mask_writes} mask outputs, {branches} branches, {undocumented} undocumented encodings",
        rows[0],
        rows[1],
        forms.len()
    );
    println!(
        "  {} direct matches, {count_flags} Intel count-flag differences, {set_outputs} Intel unmasked carry/borrow differences",
        rows.iter().sum::<usize>() - count_flags - set_outputs
    );
}
