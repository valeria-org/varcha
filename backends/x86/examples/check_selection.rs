//! Offline selector census using iced examples and the optional report of
//! tools/check_xed_inventory.py. The references supply all input bytes.
#[cfg(feature = "asm")]
#[path = "check_decoder/fixture.rs"]
#[allow(dead_code)]
mod fixture;
#[cfg(feature = "asm")]
#[path = "check_selection/groups.rs"]
mod groups;
#[cfg(feature = "asm")]
#[path = "check_selection/qualified.rs"]
mod qualified;
#[cfg(feature = "asm")]
#[path = "check_selection/rebuild.rs"]
mod rebuild;
#[cfg(not(feature = "asm"))]
fn main() {
    eprintln!("enable asm");
}
#[cfg(feature = "asm")]
fn main() {
    use fixture::{fixture_profile, hex};
    use std::{
        collections::{BTreeMap, BTreeSet},
        env, fs,
        path::PathBuf,
    };
    use varcha_core::{Instruction, Operand};
    use varcha_x86::{Mnemonic::*, *};

    // Compare the two name catalogs separately from checked selection.
    // Known spellings alone cannot prove that a given form can be built.
    let scalar: BTreeMap<_, _> = mnemonics().collect();
    let vector: BTreeSet<_> = VectorCandidate::all()
        .map(VectorCandidate::mnemonic)
        .collect();
    let overlap = scalar.keys().filter(|s| vector.contains(**s)).count();
    assert_eq!((scalar.len(), vector.len(), overlap), (791, 1344, 45));

    #[derive(Default, Debug)]
    struct Inventory {
        rows: usize,
        names: BTreeSet<&'static str>,
        missing: BTreeMap<&'static str, usize>,
        knc: usize,
        aliases: usize,
        checked: usize,
        unavailable: usize,
        same: usize,
        arpl_width: usize,
        selected: BTreeSet<&'static str>,
    }
    fn logical(arg: Operand<'_>, arpl: bool) -> Operand<'_> {
        match arg {
            Operand::Reg(id @ 65..=96) if arpl => Operand::Reg(id - 32),
            Operand::Mem(mut m) if m.target.is_some() => {
                m.displacement = 0;
                Operand::Mem(m)
            }
            _ => arg,
        }
    }
    impl Inventory {
        fn report(&self, source: &str) {
            println!(
                "{source} rows={} names={} KNC={} aliases={} qualified-names={:?}, selected={} names={} unavailable={} exact={} alternate={} ARPL-width={}",
                self.rows,
                self.names.len(),
                self.knc,
                self.aliases,
                self.missing,
                self.checked,
                self.selected.len(),
                self.unavailable,
                self.same,
                self.checked - self.same,
                self.arpl_width
            );
        }

        fn check(&mut self, i: &Instruction<'_>, op: Mnemonic) {
            let mut flags = Modifiers::NONE;
            if i.modifiers & SEGMENT_MASK != 0
                && i.operands().iter().any(|o| matches!(o, Operand::Mem(_)))
            {
                flags = match (i.modifiers & SEGMENT_MASK) >> 8 {
                    0x26 => Modifiers::ES,
                    0x2e => Modifiers::CS,
                    0x36 => Modifiers::SS,
                    0x3e => Modifiers::DS,
                    0x64 => Modifiers::FS,
                    0x65 => Modifiers::GS,
                    _ => unreachable!(),
                };
            }
            if !i.available {
                self.unavailable += 1;
                return;
            }
            let chosen =
                select(i.profile, op, i.operands(), flags).unwrap_or_else(|e| panic!("{e} {i:?}"));
            let mut out = [0; 15];
            let n = encode(&chosen, i.ip, &mut out).unwrap();
            let wire = &out[..n];
            let j = decode_fields(i.profile, wire, i.ip, true).unwrap().0;
            assert_eq!(j.bytes, wire);
            assert!(j.available);
            assert_eq!((j.code, j.modifiers), (chosen.code, chosen.modifiers));
            assert_eq!(
                (i.mnemonic, i.flow, i.effects, x87_stack(i)),
                (j.mnemonic, j.flow, j.effects, x87_stack(&j)),
                "{i:?} {j:?}"
            );
            let normalized = |&x| logical(x, op == Arpl);
            assert!(
                i.operands()
                    .iter()
                    .map(normalized)
                    .eq(j.operands().iter().map(normalized)),
                "{i:?} {j:?}"
            );
            assert_eq!(i.modifiers, j.modifiers, "{i:?} {j:?}");
            self.arpl_width += usize::from(op == Arpl && i.operands() != j.operands());
            self.same += usize::from(i.bytes == wire);
            self.checked += 1;
            self.selected.insert(i.mnemonic);
        }
    }
    let mut args = env::args_os().skip(1);
    let iced = PathBuf::from(args.next().expect("iced/src/UnitTests/Intel/Decoder"));
    let xed = args.next().map(PathBuf::from);
    let mut groups_iced = groups::Groups::default();
    let mut groups_xed = groups::Groups::default();
    let mut qualified_iced = qualified::Qualified::default();
    let mut qualified_xed = qualified::Qualified::default();
    let mut invalid = 0;
    let mut excluded = BTreeMap::new();
    let mut rebuild_iced = rebuild::Rebuild::default();
    let mut rebuild_xed = rebuild::Rebuild::default();
    let mut from_iced = Inventory::default();
    let mut from_xed = Inventory::default();
    let added = |op| {
        matches!(
            op,
            X87(_)
                | Aad
                | Aam
                | Arpl
                | Cli
                | Cpuid
                | Hlt
                | Hreset
                | Int
                | Int3
                | Lds
                | Les
                | Lfence
                | Mfence
                | Movnti
                | Rdtsc
                | Sfence
                | Sti
        )
    };
    for mode in [16, 32, 64] {
        for stem in ["DecoderTest", "DecoderTestMisc"] {
            let path = iced.join(format!("{stem}{mode}.txt"));
            for line in fs::read_to_string(path)
                .unwrap()
                .lines()
                .map(str::trim)
                .filter(|s| !s.is_empty() && !s.starts_with('#'))
            {
                let row: Vec<_> = line.split(',').map(str::trim).collect();
                if row[1] == "INVALID" {
                    invalid += 1;
                    continue;
                }
                let p = fixture_profile(mode, row[4]).expect("unrecognized profile");
                let bytes = hex(row[0]);
                let i = decode_fields(p, &bytes, 4096, true).unwrap().0;
                assert_eq!(i.bytes, bytes, "{line}");
                groups_iced.iced(&row, p, &bytes);
                qualified_iced.iced(&row, p, &bytes);
                rebuild_iced.check(&scalar, &i);
                let counts = &mut from_iced;
                let name = i.mnemonic;
                counts.names.insert(name);
                counts.rows += 1;
                if knc_form(&i).is_some() {
                    counts.knc += 1;
                } else if let Some(op) = scalar.get(name) {
                    if added(*op) {
                        counts.check(&i, *op);
                    }
                } else if !vector.contains(name) {
                    if let Ok(op) = Mnemonic::named(name) {
                        counts.aliases += 1;
                        if op == Loadall {
                            counts.check(&i, op);
                        }
                    } else {
                        *counts.missing.entry(name).or_default() += 1;
                    }
                }
            }
        }
    }
    from_iced.report("iced");
    println!("iced groups={groups_iced:?}");
    assert_eq!(
        groups_iced,
        groups::Groups {
            modes: [61, 61, 72],
            alu82: 74,
            sal: 90,
            test: 30,
            exact: 174,
            ..Default::default()
        }
    );
    println!(
        "iced INVALID={invalid}, excluded={:?}, qualified={qualified_iced:?}",
        rebuild_iced.excluded
    );
    assert_eq!(invalid, 3743);
    assert_eq!(rebuild_iced.excluded, [5906, 54781, 317]);
    assert_eq!(
        qualified_iced,
        qualified::Qualified {
            modes: [65, 65, 247],
            forced: 268,
            native: 93,
            cyrix: 16,
            exact: 350,
            repeats: 28,
        }
    );
    assert_eq!(
        from_iced.rows,
        rebuild_iced.excluded.iter().sum::<usize>()
            + rebuild_iced.totals().0.iter().sum::<usize>()
            + qualified_iced.modes.iter().sum::<usize>()
    );
    println!("iced scalar {:?}", rebuild_iced.totals());
    assert_eq!(
        rebuild_iced.totals(),
        ([3355, 3355, 7936], 616, 9348, 0, 28, 217)
    );
    assert_eq!(
        (
            from_iced.rows,
            from_iced.names.len(),
            from_iced.knc,
            from_iced.aliases
        ),
        (76027, 1875, 5906, 94)
    );
    assert_eq!(
        from_iced.missing,
        BTreeMap::from([("reservednop", 361), ("undoc", 16)])
    );
    assert_eq!(
        (
            from_iced.checked,
            from_iced.selected.len(),
            from_iced.unavailable,
            from_iced.same,
            from_iced.arpl_width
        ),
        (1206, 113, 0, 505, 4)
    );
    if let Some(path) = xed {
        let listing = fs::read_to_string(path).unwrap();
        let mut vendor_differences = BTreeSet::new();
        let mut lines = listing.lines();
        assert_eq!(lines.next().unwrap().split('\t').nth(8), Some("result"));
        for line in lines {
            let row: Vec<_> = line.split('\t').collect();
            if !matches!(row[8], "exact" | "canonical") {
                if matches!(row[8], "no-pause-rexb" | "rmpquery" | "rmpquery-mode") {
                    assert!(vendor_differences.insert((row[0], row[3])));
                    rebuild::vendor_difference(&row);
                }
                // EVEX.b on the register form of VCVTTBF162IBS and
                // VCVTTBF162IUBS (reserved-bf16-sae in DIFFERENCES.psv).
                let reserved = matches!(row[3], "62f57f1868d3" | "62f57f186ad3");
                assert_eq!(
                    row[8] == "structural",
                    reserved || row[2] == "REP_MONTMUL",
                    "{line}"
                );
                let key = if reserved {
                    "reserved-bf16-sae"
                } else {
                    row[8]
                };
                *excluded.entry(key).or_insert(0) += 1;
                continue;
            }
            let name = row[10];
            let bytes = hex(row[3]);
            let i = decode_fields(rebuild::profile(&row), &bytes, 4096, true)
                .unwrap()
                .0;
            assert_eq!(i.bytes, bytes);
            assert_eq!(i.mnemonic, name);
            groups_xed.xed(&row, i.profile, &bytes);
            qualified_xed.xed(&row, i.profile, &bytes);
            rebuild_xed.check(&scalar, &i);
            let counts = &mut from_xed;
            counts.rows += 1;
            let name = if let Some((&name, &op)) = scalar.get_key_value(name) {
                if added(op) {
                    assert_eq!(row[7], "default");
                    counts.check(&i, op);
                }
                name
            } else if let Some(name) = vector.get(name) {
                *name
            } else if name == "sal" && Mnemonic::named(name) == Ok(Shl) {
                counts.aliases += 1;
                "sal"
            } else {
                assert_eq!(name, "reservednop");
                *counts.missing.entry("reservednop").or_default() += 1;
                "reservednop"
            };
            counts.names.insert(name);
        }
        from_xed.report("XED");
        println!("XED groups={groups_xed:?}");
        assert_eq!(
            groups_xed,
            groups::Groups {
                modes: [140, 142, 1021],
                alu82: 74,
                sal: 332,
                test: 37,
                explicit_one: 160,
                apx: 840,
                evex_only: 240,
                sal_evex_only: 30,
                exact: 1115,
            }
        );
        println!(
            "XED other={excluded:?}, excluded={:?}, qualified={qualified_xed:?}",
            rebuild_xed.excluded
        );
        assert_eq!(
            excluded,
            BTreeMap::from([
                ("no-pause-rexb", 1),
                ("reserved-bf16-sae", 6),
                ("rmpquery", 2),
                ("rmpquery-mode", 2),
                ("structural", 4)
            ])
        );
        assert_eq!(rebuild_xed.excluded, [0, 93521, 0]);
        assert_eq!(
            qualified_xed,
            qualified::Qualified {
                modes: [147, 179, 449],
                forced: 746,
                native: 29,
                cyrix: 0,
                exact: 707,
                repeats: 246,
            }
        );
        assert_eq!(
            from_xed.rows,
            rebuild_xed.excluded.iter().sum::<usize>()
                + rebuild_xed.totals().0.iter().sum::<usize>()
                + qualified_xed.modes.iter().sum::<usize>()
        );
        println!("XED scalar {:?}", rebuild_xed.totals());
        assert_eq!(
            rebuild_xed.totals(),
            ([5737, 9782, 20032], 645, 27198, 176, 34, 1007)
        );
        assert_eq!(
            (from_xed.rows, from_xed.names.len(), from_xed.aliases),
            (129847, 1988, 332)
        );
        assert_eq!(from_xed.missing, BTreeMap::from([("reservednop", 775)]));
        assert_eq!(
            (
                from_xed.checked,
                from_xed.selected.len(),
                from_xed.unavailable,
                from_xed.same,
                from_xed.arpl_width
            ),
            (1800, 109, 0, 1076, 10)
        );
    }
}
