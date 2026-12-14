//! Inventory each Power ISA 3.1C-rc3 Appendix E, Table E.1 row against
//! every named classic profile. Reads an external plain-text extraction.
//! Only witnesses with matching names, lengths and availability count.
use std::collections::{BTreeMap, BTreeSet};
use varcha_core::{Profile, State};
use varcha_power::*;

const PROFILES: [(&str, Profile); 7] = [
    ("ppc32", PPC32),
    ("ppc32-vmx", PPC32.with_options(VMX)),
    ("ppc64", PPC64),
    ("ppc64-vsx", PPC64.with_options(VSX)),
    ("power8", PPC64.with_options(POWER8)),
    ("power9", PPC64.with_options(POWER9)),
    ("power10", PPC64.with_options(POWER10)),
];

#[derive(Default, Debug, Clone, Copy)]
struct Diagram {
    ones: u32,
    variable: u32,
}
impl Diagram {
    fn parse(row: &str) -> Option<Diagram> {
        let mut words = row.split_ascii_whitespace();
        let mut fields = Self::default();
        for len in [6, 5, 5, 5, 5, 6] {
            let word = words.next()?;
            if word.len() != len {
                return None;
            }
            for b in word.bytes() {
                if !b"01./?".contains(&b) {
                    return None;
                }
                fields.ones = fields.ones << 1 | u32::from(b == b'1');
                fields.variable = fields.variable << 1 | u32::from(matches!(b, b'.' | b'?'));
            }
        }
        Some(fields)
    }
    fn apply(self, sample: u32) -> u32 {
        self.ones | (self.variable & sample)
    }
}

struct Row<'a> {
    book: &'a str,
    name: &'a str,
    version: &'a str,
    category: &'a str,
    prefix: Option<Diagram>,
    word: Diagram,
}
impl Row<'_> {
    fn matches(&self, name: &str) -> bool {
        let Some((base, suffix)) = self.name.split_once('[') else {
            return match self.name {
                "cmpi" => matches!(name, "cmpwi" | "cmpdi"),
                "cmpli" => matches!(name, "cmplwi" | "cmpldi"),
                _ => name == self.name,
            };
        };
        let Some(tail) = name.strip_prefix(base) else {
            return false;
        };
        tail.is_empty()
            || match suffix {
                ".]" => tail == ".",
                "l][a]" => matches!(tail, "l" | "a" | "la"),
                "l]" => tail == "l",
                "o]" => tail == "o",
                "x]" => tail == "x",
                _ => panic!("unrecognized alternative {}", self.name),
            }
    }

    fn witness(&self, p: Profile) -> (Option<u64>, &'static str) {
        let pack = |w: u32| {
            if p.options & LITTLE_ENDIAN != 0 {
                w.to_le_bytes()
            } else {
                w.to_be_bytes()
            }
        };
        let mut reason = "miss";
        // Apply independent register and immediate samples only to dotted
        // fields of the supplied diagram. A sample need not be legal.
        // Include distinct even registers, zero fields, SPR/LR, TB, FXM
        // and a legal accumulator/source combination.
        for val in [
            0x0143_3000,
            0x0000_0000,
            0x0080_1000,
            0x0148_0000,
            0x014c_4000,
            0x0148_0100,
            0x0158_0000,
            0x0284_0000,
            0x0010_8000,
            0x0204_6000,
            0x0210_1000,
            0x0186_4000,
            0x02a5_9800,
            0x03ff_ffff,
        ] {
            let word = self.word.apply(val);
            let mut raw = [0; 8];
            let (len, value) = if let Some(prefix) = self.prefix {
                let first = prefix.apply(0);
                raw[..4].copy_from_slice(&pack(first));
                raw[4..].copy_from_slice(&pack(word));
                (8, u64::from(first) << 32 | u64::from(word))
            } else {
                raw[..4].copy_from_slice(&pack(word));
                (4, u64::from(word))
            };
            let Ok((i, _)) = decode(p, &raw[..len], 0, State::default(), true) else {
                continue;
            };
            if !self.matches(i.mnemonic) {
                reason = "other-name";
                continue;
            }
            if !i.available {
                reason = "disabled";
                continue;
            }
            assert_eq!(i.advance, len as u64);
            assert_eq!(i.bytes, &raw[..len]);
            #[cfg(feature = "encode")]
            {
                let mut out = [0; 8];
                assert_eq!(encode(&i, 0, &mut out), Ok(len), "{i:?}");
                assert_eq!(&out[..len], &raw[..len], "{i:?}");
            }
            return (Some(value), "match");
        }
        (None, reason)
    }
}

fn table(text: &str) -> Vec<Row<'_>> {
    let source = text
        .split_once("Table E.1: Power ISA Instruction Set Sorted by Opcode")
        .unwrap()
        .1
        .split_once("Table F.1:")
        .unwrap()
        .0;
    let mut lines = source.lines();
    let mut rows = vec![];
    let mut names = BTreeSet::new();
    while let Some(line) = lines.next() {
        let Some(bits) = Diagram::parse(line) else {
            continue;
        };
        let mut fields: Vec<_> = line.split_ascii_whitespace().skip(6).collect();
        let (prefix, word) = if bits.ones >> 26 == 1 {
            let suffix = Diagram::parse(lines.next().unwrap()).unwrap();
            assert!(fields.is_empty());
            fields.extend(lines.next().unwrap().split_ascii_whitespace());
            (Some(bits), suffix)
        } else {
            // MFSPR and MTSPR are marked with both Book I and III.
            if fields.len() == 1 {
                assert_eq!(lines.next(), Some("III"));
                fields[0] = "I+III";
                fields.extend(lines.next().unwrap().split_ascii_whitespace());
            }
            (None, bits)
        };
        let k = fields
            .iter()
            .enumerate()
            .skip(3)
            .find(|(_, s)| {
                s.starts_with("v2.") || s.starts_with("v3.") || matches!(**s, "P1" | "P2" | "PPC")
            })
            .unwrap_or_else(|| panic!("{line}"))
            .0;
        let name = fields[k - 1];
        assert!(names.insert(name), "{name}");
        let category = if k > 3 { fields[2] } else { "-" };
        rows.push(Row {
            book: fields[0],
            name,
            version: fields[k],
            category,
            prefix,
            word,
        });
    }
    assert_eq!(rows.len(), 1184);
    assert_eq!(rows.iter().filter(|r| r.prefix.is_some()).count(), 64);
    rows
}

// Compare the complete bit allocation of each ALU form. The reference
// combines the Rc alternatives, whereas the catalog gives each its own ID.
fn check_alu(rows: &[Row<'_>]) {
    let mut matched = BTreeSet::new();
    let mut count = 0;
    for op in integer::alu::forms() {
        let i = op.example().unwrap();
        let encoding = integer::encoding(&i).unwrap();
        let identified = rows
            .iter()
            .filter(|r| r.matches(i.mnemonic))
            .collect::<Vec<_>>();
        let [row] = identified[..] else {
            panic!("no unique match for {}", i.mnemonic);
        };
        assert!(row.prefix.is_none());
        matched.insert(row.name);
        let rc = u32::from(row.name.ends_with("[.]"));
        let value = if rc != 0 && i.mnemonic.ends_with('.') {
            1
        } else {
            0
        };
        assert_eq!(encoding.fixed_bits, row.word.ones | value, "{}", i.mnemonic);
        assert_eq!(
            encoding.fixed_mask,
            !row.word.variable | rc,
            "{}",
            i.mnemonic
        );
        // The edition groups cover optional facilities as well as mandatory
        // ones. The compliancy column is not an address-width selector.
        let introduced = match row.version {
            "P1" | "P2" | "PPC" | "v2.00" | "v2.02" | "v2.03" | "v2.05" | "v2.06" => 0,
            "v2.07" => 8,
            "v3.0" | "v3.0B" => 9,
            "v3.1" => 10,
            other => panic!("{}: {other}", i.mnemonic),
        };
        for (edition, flags) in [(0, 0), (8, POWER8), (9, POWER9), (10, POWER10)] {
            if edition == introduced {
                assert_eq!(i.profile.options, flags, "{}", i.mnemonic);
            }
            let p = PPC64.with_options(flags);
            let b = encoding.fixed_bits.to_be_bytes();
            let actual = decode(p, &b, 0, State::default(), true);
            if edition >= introduced {
                let inst = actual.unwrap().0;
                assert!(inst.available);
                assert_eq!((inst.code, inst.mnemonic), (i.code, i.mnemonic));
            } else {
                assert_eq!(
                    actual,
                    Err(varcha_core::Error::Unsupported),
                    "{}",
                    i.mnemonic
                );
            }
        }
        count += 1;
    }
    assert_eq!(count, 180);
    assert_eq!(matched.len(), 110);
    eprintln!("ALU: {} table rows, {count} selectors", matched.len());
}

// Compare all supported Book I additions in the decimal, quad and
// control catalog. Explicit RO, EX, Rc and LK bits each get their own ID.
fn check_extended(rows: &[Row<'_>]) {
    let mut matched = BTreeSet::new();
    let mut counts = [0usize; 3];
    for op in extended::forms() {
        let i = op.example().unwrap();
        let identified = rows
            .iter()
            .filter(|r| r.matches(i.mnemonic))
            .collect::<Vec<_>>();
        let [row] = identified[..] else {
            panic!("no unique match for {}", i.mnemonic);
        };
        assert_eq!(row.book, "I");
        counts[op.family() as usize - 1] += 1;
        matched.insert(row.name);
        let encoding = op.encoding();
        if let Some(prefix) = row.prefix {
            assert_eq!(prefix.ones, i.code);
            assert_eq!(prefix.variable, 0);
        }
        let mut variable = row.word.variable;
        if matches!(row.name, "dtstsfi" | "dtstsfiq") {
            // E.1 marks bit 10 reserved. Book I, p.213 explicitly shows
            // UIM at bits 10–15. LLVM also accepts every value up to 63.
            assert_eq!(variable & (0x3f << 16), 0x1f << 16);
            variable |= 1 << 21;
        }
        let mut expected = row.word.ones;
        if let Some((name, _)) = row.name.split_once('[') {
            variable &= !1;
            expected |= u32::from(name != i.mnemonic);
        }
        assert_eq!(encoding.fixed_bits, expected, "{}", i.mnemonic);
        assert_eq!(encoding.fixed_mask, !variable, "{}", i.mnemonic);
        let introduced = match row.version {
            "P1" | "PPC" | "v2.05" | "v2.06" => 0,
            "v2.07" => 8,
            "v3.0" => 9,
            "v3.1" | "v3.1B" => 10,
            other => panic!("{}: {other}", i.mnemonic),
        };
        for (edition, flags) in [(0, 0), (8, POWER8), (9, POWER9), (10, POWER10)] {
            let p = PPC64.with_options(flags);
            let value = i.code
                | if matches!(i.mnemonic, "hashst" | "hashchk") {
                    1 << 16
                } else {
                    0
                };
            let mut raw = [0; 8];
            raw[..4].copy_from_slice(&value.to_be_bytes());
            let actual = decode(p, &raw, 0, State::default(), true);
            if edition >= introduced {
                let inst = actual.unwrap().0;
                assert!(inst.available);
                assert_eq!((inst.code, inst.mnemonic), (i.code, i.mnemonic));
            } else {
                assert_eq!(
                    actual,
                    Err(varcha_core::Error::Unsupported),
                    "{}",
                    i.mnemonic
                );
            }
        }
    }
    assert_eq!(counts, [92, 50, 14]);
    assert_eq!(matched.len(), 106);
    eprintln!("Extended: 106 table rows, 92 decimal, 50 binary quad and 14 control selectors");
}

// Compare the allocation of every system selector against E.1, then
// check the profile gates using the lowest preset's legal example.
fn check_system(rows: &[Row<'_>]) {
    let mut counts = [0; 3];
    for op in system::forms() {
        let i = op.example().unwrap();
        let row = rows.iter().find(|r| r.name == i.mnemonic).unwrap();
        counts[match row.book {
            "II" => 0,
            "III" => 1,
            "I+III" => 2,
            other => panic!("{other}"),
        }] += 1;
        let mut diagram = row.word;
        match row.name {
            "slbmfee" | "slbmfev" => {
                // Book III p.1169 and its engineering note include L.
                assert_eq!(diagram.variable & (1 << 16), 0);
                diagram.variable |= 1 << 16;
            }
            "paste." => {
                // Mandatory record bit in Book II p.1008.
                assert_eq!(diagram.variable & 1, 1);
                diagram.variable &= !1;
                diagram.ones |= 1;
            }
            _ => {}
        }
        let e = op.encoding();
        assert_eq!(
            (e.fixed_bits, e.fixed_mask),
            (diagram.ones, !diagram.variable),
            "{}",
            row.name
        );
        let flags = match row.version {
            "P1" | "PPC" | "v2.00" | "v2.02" | "v2.03" | "v2.05" => 0,
            "v2.07" => POWER8,
            "v3.0" | "v3.0B" | "v3.0C" => POWER9,
            "v3.1B" => POWER10,
            other => panic!("{} {other}", row.name),
        };
        assert_eq!(i.profile.options, flags, "{}", row.name);
        for (_, base) in PROFILES {
            let order = match base.options {
                POWER10 => 10,
                POWER9 => 9,
                POWER8 => 8,
                _ => 0,
            };
            let level = match flags {
                POWER10 => 10,
                POWER9 => 9,
                POWER8 => 8,
                _ => 0,
            };
            let expected = order >= level && i.profile.mode <= base.mode;
            assert_eq!(
                row.witness(base).0.is_some(),
                expected,
                "{} {base:?}",
                row.name
            );
        }
    }
    assert_eq!(counts, [11, 29, 2]);
    eprintln!("System: 11 Book II, 29 Book III, two shared SPR selectors");
}

// Table 5.1 is separate from the opcode inventory and requires its own
// extraction of the four pages in Book III. Skip page headers and notes.
fn check_spr(text: &str) {
    use system::Privilege::*;
    let privilege = |s: &str| {
        Some(match s {
            "-" => return None,
            "no" | "no4" | "no6" => Problem,
            "yes" | "yes4" | "yes5" | "yes7" => Supervisor,
            "hypv" | "hypv2" | "hypv2,3" | "hypv3" => Hypervisor,
            "ultv" => Ultravisor,
            "hyp/ult13" | "hypv14" => HypervisorOrUltravisor,
            _ => panic!("unrecognized privilege {s}"),
        })
    };
    let mut found = BTreeSet::new();
    let mut access = [0, 0];
    for line in text.lines() {
        let f: Vec<_> = line.split_ascii_whitespace().collect();
        if f.len() < 7 || f[1].len() != 5 || f[2].len() != 5 {
            continue;
        }
        let Ok(upper) = u16::from_str_radix(f[1], 2) else {
            continue;
        };
        let lower = u16::from_str_radix(&f[2].replace('x', "0"), 2).unwrap();
        let mut numeric = upper * 32 + lower;
        if f[0] == "815" {
            // The printed binary column says 814. The decimal value,
            // Book I and the GNU mftar/mttar entries agree on 815.
            assert_eq!(numeric, 814);
            numeric = 815;
        }
        let group = f[0] == "272-275";
        assert_eq!(
            f[0].split('-').next().unwrap().parse::<u16>().unwrap(),
            numeric
        );
        let offset = usize::from(group);
        let read = privilege(f[5 + offset]);
        let write = privilege(f[4 + offset]);
        let width = match f[6 + offset] {
            "na" => 0,
            n => n.parse().unwrap(),
        };
        for n in numeric..numeric + if group { 4 } else { 1 } {
            assert!(found.insert(n));
            let path = system::Spr::from_number(n).unwrap();
            assert_eq!(
                (path.read, path.write, path.bits),
                (read, write, width),
                "{line}"
            );
            access[0] += usize::from(read.is_some());
            access[1] += usize::from(write.is_some());
        }
    }
    assert_eq!(found, system::sprs().map(|s| s.number).collect());
    assert_eq!((found.len(), access), (124, [119, 108]));
    eprintln!("Table 5.1: 124 paths, 119 read and 108 write selectors");
}

// An independent domain cut, before looking up any implemented selectors.
// This book uses one diagram for both width choices, R values and optional
// mnemonic suffixes. Keep the table denominator distinct from form IDs.
fn classic_row(r: &Row<'_>) -> bool {
    if r.prefix.is_some() {
        return "paddi plbz plhz plha plwz plwa pld plq pstb psth pstw pstd pstq plfs plfd pstfs pstfd"
            .split_ascii_whitespace()
            .any(|s| r.name == s);
    }
    match r.word.ones >> 26 {
        10 | 11 | 16 | 18 | 20 | 21 | 23 | 32..=45 | 58 => true,
        62 => r.name != "stq",
        19 => matches!(r.name, "isync" | "bclr[l]" | "bcctr[l]"),
        _ => false,
    }
}

fn check_classic(rows: &[Row<'_>]) {
    let domain: Vec<_> = rows.iter().filter(|r| classic_row(r)).collect();
    assert_eq!(domain.iter().filter(|r| r.prefix.is_none()).count(), 29);
    assert_eq!(domain.len(), 46);
    let mut keys = BTreeSet::new();
    let mut count = [0; 3];
    for r in domain {
        let selectors: &[(&str, u32)] = match r.name {
            "cmpi" => &[("cmpwi", 0), ("cmpdi", 1 << 21)],
            "cmpli" => &[("cmplwi", 0), ("cmpldi", 1 << 21)],
            "b[l][a]" => &[("b", 0), ("bl", 1), ("ba", 2), ("bla", 3)],
            "bc[l][a]" => &[("bc", 0), ("bcl", 1), ("bca", 2), ("bcla", 3)],
            "bclr[l]" => &[("bclr", 0), ("bclrl", 1)],
            "bcctr[l]" => &[("bcctr", 0), ("bcctrl", 1)],
            "rlwimi[.]" => &[("rlwimi", 0), ("rlwimi.", 1)],
            "rlwinm[.]" => &[("rlwinm", 0), ("rlwinm.", 1)],
            "rlwnm[.]" => &[("rlwnm", 0), ("rlwnm.", 1)],
            name => &[(name, 0)],
        };
        let suffix_bits = selectors.iter().fold(0, |mask, (_, bits)| mask | bits);
        assert_eq!(r.word.variable & suffix_bits, suffix_bits);
        for &(name, bits) in selectors {
            for relative in 0..=u32::from(r.prefix.is_some()) {
                let f = classic::Op::select(name, relative != 0).unwrap();
                assert!(keys.insert(f.code()), "{name}");
                let i = f.example().unwrap();
                assert_eq!(i.mnemonic, name);
                assert_eq!(classic::Op::of(&i), Some(f));
                let e = f.encoding();
                assert_eq!(e.fixed_bits, r.word.ones | bits, "{name}");
                assert_eq!(e.fixed_mask, !r.word.variable | suffix_bits, "{name}");
                if let Some(prefix) = r.prefix {
                    assert_eq!(r.version, "v3.1");
                    assert_eq!(prefix.variable & (1 << 20), 1 << 20);
                    assert_eq!(e.prefix_fixed_bits, prefix.ones | relative << 20, "{name}");
                    assert_eq!(e.prefix_fixed_mask, !prefix.variable | 1 << 20, "{name}");
                    assert_eq!(f.minimum(), PPC64.with_options(POWER10));
                    count[2] += 1;
                } else if matches!(
                    name,
                    "cmpdi" | "cmpldi" | "ld" | "ldu" | "lwa" | "std" | "stdu"
                ) {
                    assert_eq!(f.minimum(), PPC64);
                    count[1] += 1;
                } else {
                    assert_eq!(f.minimum(), PPC32);
                    count[0] += 1;
                }
            }
        }
    }
    assert_eq!(count, [35, 7, 34]);
    assert_eq!(keys, classic::forms().map(classic::Op::code).collect());
    eprintln!(
        "Classic: 29 unprefixed rows, 35 PPC32 / 42 PPC64 identities. 17 scalar prefixed rows, 34 identities."
    );
}

// Account for *every* E.1 row exactly once. Ownership here is by decoded
// family, so PLQ/PSTQ and the older ALU overlaps do not change totals.
// Earlier profiles are measured against the same fixed edition as POWER10.
fn ownership(row: &Row<'_>, sample: u64, p: Profile) -> usize {
    let big = p.with_options(p.options & !LITTLE_ENDIAN);
    let bytes = sample.to_be_bytes();
    let raw = if row.prefix.is_some() {
        &bytes[..]
    } else {
        &bytes[4..]
    };
    let i = decode(big, raw, 0, State::default(), true).unwrap().0;
    let classic = classic::Op::of(&i).is_some();
    assert_eq!(classic, classic_row(row), "{}", row.name);
    let extended = extended::Op::of(&i).is_some();
    let mma = mma::info(&i).is_some();
    let categories = [
        integer::encoding(&i).is_some(),
        classic && row.prefix.is_none(),
        classic && row.prefix.is_some(),
        fp::effects(&i).is_some() && !extended && !classic,
        vector::required(&i).is_some() && !mma,
        mma,
        extended,
        system::Op::of(&i).is_some(),
    ];
    assert_eq!(
        categories.iter().filter(|&&b| b).count(),
        1,
        "{}: {categories:?}",
        row.name
    );
    categories.into_iter().position(|v| v).unwrap()
}

// R is a selector on the 8LS/MLS forms only. For each table row take
// legal operand bits from the bounded witness search, then check every R
// choice on both byte orders, including reconstructed PC-relative targets.
fn check_pairs(rows: &[Row<'_>]) {
    use varcha_core::Error;
    for endian in [0, LITTLE_ENDIAN] {
        let p = PPC64.with_options(POWER10 | endian);
        let pack = |v: u32| {
            if endian == 0 {
                v.to_be_bytes()
            } else {
                v.to_le_bytes()
            }
        };
        let mut keys = BTreeSet::new();
        let mut counts = [0; 4];
        for row in rows.iter().filter(|r| r.prefix.is_some()) {
            let prefix = row.prefix.unwrap();
            let witness = row.witness(p).0.unwrap();
            let has_r = matches!(prefix.ones >> 24, 4 | 6);
            if has_r {
                assert_ne!(prefix.variable & (1 << 20), 0);
            }
            for relative in [false, true] {
                if relative && !has_r {
                    continue;
                }
                let first = (witness >> 32) as u32 | u32::from(relative) << 20;
                let suffix = if relative {
                    witness as u32 & !0x001f_0000
                } else {
                    witness as u32
                };
                let raw = [pack(first), pack(suffix)].concat();
                let i = decode(p, &raw, 0, State::default(), true).unwrap().0;
                assert_eq!(i.advance, 8);
                assert!(i.available && row.matches(i.mnemonic));
                assert!(keys.insert(i.code), "{} {:x}", i.mnemonic, i.code);
                assert_ne!(i.modifiers & PREFIXED, 0);
                assert_eq!(i.modifiers & PC_RELATIVE != 0, relative);
                let family = if classic_row(row) {
                    0
                } else if row.name.starts_with("pmx") {
                    2
                } else if row.name == "pnop" {
                    3
                } else {
                    1
                };
                counts[family] += 1;
                for cut in 4..8 {
                    assert_eq!(
                        decode(p, &raw[..cut], 0, State::default(), true),
                        Err(Error::Truncated)
                    );
                    assert!(matches!(
                        decode(p, &raw[..cut], 0, State::default(), false),
                        Err(Error::NeedMore(_))
                    ));
                }
                assert_eq!(
                    decode(p, &raw, 60, State::default(), true),
                    Err(Error::Alignment)
                );
                assert_eq!(
                    decode(
                        PPC64.with_options(POWER9 | endian),
                        &raw,
                        0,
                        State::default(),
                        true
                    ),
                    Err(Error::Unsupported)
                );
                #[cfg(feature = "asm")]
                {
                    let j = match family {
                        0 => classic::Op::of(&i).unwrap().assemble(p, 0, i.operands()),
                        3 => extended::Op::of(&i).unwrap().assemble(p, 0, i.operands()),
                        _ => vector::assemble(
                            p,
                            0,
                            vector::Op::from_code(i.code).unwrap(),
                            i.operands(),
                        ),
                    }
                    .unwrap();
                    assert_eq!(
                        (i.code, i.operands, i.modifiers, i.effects),
                        (j.code, j.operands, j.modifiers, j.effects)
                    );
                    let mut out = [0; 8];
                    assert_eq!(encode(&j, 0, &mut out), Ok(8));
                    assert_eq!(out.as_slice(), raw);
                    assert_eq!(encode(&j, 60, &mut out), Err(Error::Alignment));
                    assert_eq!(encode(&j, 64, &mut out), Ok(8));
                    let k = decode(p, &out, 64, State::default(), true).unwrap().0;
                    assert_eq!(
                        (i.code, i.operands, i.modifiers, i.effects),
                        (k.code, k.operands, k.modifiers, k.effects)
                    );
                }
            }
        }
        assert_eq!(counts, [34, 25, 29, 1]);
        assert_eq!(keys.len(), 89);
    }
    eprintln!("POWER10: 64 prefixed rows, 89 selectors checked in both orders");
}
fn main() {
    let path = std::env::args_os()
        .nth(1)
        .expect("Pass the Power ISA Appendix E text");
    let source = std::fs::read_to_string(path)
        .unwrap()
        .replace('ﬃ', "ffi")
        .replace('ﬁ', "fi")
        .replace('ﬀ', "ff");
    let rows = table(&source);
    check_classic(&rows);
    check_pairs(&rows);
    check_alu(&rows);
    check_extended(&rows);
    check_system(&rows);
    let mut args = std::env::args_os().skip(2);
    if args.any(|a| a == "--spr") {
        let path = args.next().expect("Pass the Table 5.1 text after --spr");
        check_spr(&std::fs::read_to_string(path).unwrap());
    }
    let details = std::env::args().skip(2).any(|s| s == "--details");
    if details {
        println!("profile\tbook\tcategory\tversion\trow\tstatus\twitness");
    }
    // Integer incl. ALU, classic, scalar prefix, FP, vector, MMA,
    // extended, system. Totals are measured reach across this edition.
    let groups = [
        [123, 24, 0, 86, 0, 0, 53, 12],
        [123, 24, 0, 86, 156, 0, 53, 12],
        [164, 29, 0, 86, 0, 0, 55, 23],
        [164, 29, 0, 86, 292, 0, 55, 23],
        [166, 29, 0, 86, 386, 0, 59, 28],
        [187, 29, 0, 86, 509, 0, 92, 40],
        [199, 29, 17, 86, 644, 61, 106, 42],
    ];
    for (((profile, base), expected), be) in PROFILES
        .into_iter()
        .zip([298, 454, 357, 649, 754, 943, 1184])
        .zip(groups)
    {
        for little in [false, true] {
            let p = base.with_options(base.options | if little { LITTLE_ENDIAN } else { 0 });
            let order = if little { "le" } else { "be" };
            let mut counts = BTreeMap::new();
            let mut missing = Vec::new();
            let mut families = [0; 8];
            let mut prefixed = [0; 8];
            for row in &rows {
                let (sample, status) = row.witness(p);
                *counts.entry(status).or_insert(0usize) += 1;
                if let Some(value) = sample {
                    let k = ownership(row, value, p);
                    families[k] += 1;
                    if row.prefix.is_some() {
                        prefixed[k] += 1;
                    }
                } else {
                    missing.push(row.name);
                }
                if details {
                    let raw = sample.map_or("-".to_owned(), |v| {
                        if row.prefix.is_some() {
                            format!("{v:016x}")
                        } else {
                            format!("{v:08x}")
                        }
                    });
                    println!(
                        "{profile}-{order}\t{}\t{}\t{}\t{}\t{status}\t{raw}",
                        row.book, row.category, row.version, row.name
                    );
                }
            }
            let mut buckets = be;
            if little {
                buckets[0] -= 6;
            }
            assert_eq!(families, buckets, "{profile}-{order}");
            assert_eq!(
                prefixed,
                if profile == "power10" {
                    [0, 0, 17, 0, 17, 29, 1, 0]
                } else {
                    [0; 8]
                }
            );
            eprintln!("{profile}-{order} {counts:?} {families:?} prefix {prefixed:?}");
            assert_eq!(counts["match"], expected - if little { 6 } else { 0 });
            assert_eq!(
                counts["match"] + counts.get("miss").copied().unwrap_or(0),
                rows.len()
            );
            if profile == "power10" {
                if little {
                    missing.sort_unstable();
                    assert_eq!(missing, ["lmw", "lswi", "lswx", "stmw", "stswi", "stswx"]);
                } else {
                    assert!(missing.is_empty());
                }
            }
        }
    }
}
