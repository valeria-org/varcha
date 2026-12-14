//! Offline selector census using iced examples and the optional report of
//! tools/check_xed_inventory.py. The references supply all input bytes.
#[cfg(feature = "asm")]
#[path = "check_decoder/fixture.rs"]
#[allow(dead_code)]
mod fixture;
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
    use varcha_core::{Instruction, Operand, Profile};
    use varcha_x86::{Mnemonic::*, *};

    // Compare the two name catalogs separately from checked selection.
    // Known spellings alone cannot prove that a given form can be built.
    let scalar: BTreeMap<_, _> = mnemonics().collect();
    let vector: BTreeSet<_> = VectorCandidate::all()
        .map(VectorCandidate::mnemonic)
        .collect();
    let overlap = scalar.keys().filter(|s| vector.contains(**s)).count();
    assert_eq!((scalar.len(), vector.len(), overlap), (764, 1344, 45));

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
                "{source} rows={} names={} KNC={} aliases={} unresolved={:?}, selected={} names={} unavailable={} exact={} alternate={} ARPL-width={}",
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
                    continue;
                }
                let p = fixture_profile(mode, row[4]).expect("unrecognized profile");
                let bytes = hex(row[0]);
                let i = decode_fields(p, &bytes, 4096, true).unwrap().0;
                assert_eq!(i.bytes, bytes, "{line}");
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
        let mut lines = listing.lines();
        assert_eq!(lines.next().unwrap().split('\t').nth(8), Some("result"));
        for line in lines {
            let row: Vec<_> = line.split('\t').collect();
            if !matches!(row[8], "exact" | "canonical") {
                continue;
            }
            let name = row[10];
            let counts = &mut from_xed;
            counts.rows += 1;
            let name = if let Some((&name, &op)) = scalar.get_key_value(name) {
                if added(op) {
                    assert_eq!(row[7], "default");
                    let p = Profile {
                        mode: row[0].parse().unwrap(),
                        ..DEFAULT
                    };
                    let bytes = hex(row[3]);
                    let i = decode_fields(p, &bytes, 4096, true).unwrap().0;
                    assert_eq!(i.bytes, bytes);
                    assert_eq!(i.mnemonic, name);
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
        assert_eq!(
            (from_xed.rows, from_xed.names.len(), from_xed.aliases),
            (129853, 1988, 332)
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
