//! Append-only form-ID identity lock for `varcha-power`.
//!
//! `FORMS.psv` locks every decoded form across `classic`, `alu`, `integer`,
//! `fp`, `extended`, `system`, `vector`, `mma`, and `vle` keyed by
//! `domain|code|mnemonic`. Set `VARCHA_LOCK_APPEND=1` to append newly added
//! forms without altering or removing published entries.

use std::collections::BTreeSet;
use varcha_core::{Profile, State};
use varcha_power::*;

const LOCK: &str = include_str!("../FORMS.psv");
const HEADER: &str = "domain|code|mnemonic";

fn parse_lock(text: &str) -> BTreeSet<(String, u32, String)> {
    let mut lines = text.lines();
    let header = lines.next().unwrap_or_default();
    assert_eq!(header, HEADER, "unexpected FORMS.psv header: {header}");
    let mut out = BTreeSet::new();
    for line in lines {
        let mut cols = line.split('|');
        let domain = cols.next().expect("domain");
        let code_str = cols.next().expect("code");
        let mnemonic = cols.next().expect("mnemonic");
        assert!(cols.next().is_none(), "extra column in line: {line}");
        let hex = code_str.strip_prefix("0x").expect("0x prefix");
        let code = u32::from_str_radix(hex, 16).expect("hex code");
        assert!(
            out.insert((domain.to_owned(), code, mnemonic.to_owned())),
            "duplicate lock entry: {line}"
        );
    }
    out
}

fn insert_form(out: &mut BTreeSet<(String, u32, String)>, domain: &str, code: u32, mnemonic: &str) {
    out.insert((domain.to_owned(), code, mnemonic.to_owned()));
}

fn sweep_integer(out: &mut BTreeSet<(String, u32, String)>, p: Profile) {
    for op in [19u32, 30, 31, 46, 47, 56, 62] {
        let count = match op {
            19 | 31 => 2048,
            30 => 32,
            62 => 4,
            _ => 1,
        };
        for low in 0..count {
            for high in [0u32, 0x0143_3000, 0x0158_0000, 0x014c_4000, 0x0210_1000] {
                let wire = (op << 26 | high | low).to_be_bytes();
                if let Ok((i, _)) = decode(p, &wire, 0, State::default(), true)
                    && integer::encoding(&i).is_some()
                    && integer::alu::Op::of(&i).is_none()
                {
                    insert_form(out, "integer", i.code, i.mnemonic);
                }
            }
        }
    }
}

fn sweep_fp(out: &mut BTreeSet<(String, u32, String)>, p: Profile) {
    // Indexed FP storage on primary 31.
    for xo in 0..1024u32 {
        let wire = (31 << 26 | xo << 1 | 1 << 16).to_be_bytes();
        if let Ok((i, _)) = decode(p, &wire, 0, State::default(), true)
            && fp::effects(&i).is_some()
        {
            insert_form(out, "fp", i.code, i.mnemonic);
        }
    }
    // Displaced FP storage (including pairs).
    for op in [48u32, 49, 50, 51, 52, 53, 54, 55, 57, 61] {
        for low in 0..4u32 {
            let wire = (op << 26 | 1 << 16 | low).to_be_bytes();
            if let Ok((i, _)) = decode(p, &wire, 0, State::default(), true)
                && fp::effects(&i).is_some()
            {
                insert_form(out, "fp", i.code, i.mnemonic);
            }
        }
    }
    // Scalar binary FP compute on primaries 59 and 63.
    for op in [59u32, 63] {
        for k in 0..2048u32 {
            let subs: &[u32] = if op == 63 && (k >> 1) & 1023 == 583 {
                &[0, 1, 20, 21, 22, 23, 24]
            } else {
                &[0]
            };
            for &sub in subs {
                let wire = (op << 26 | sub << 16 | k).to_be_bytes();
                if let Ok((i, _)) = decode(p, &wire, 0, State::default(), true)
                    && extended::info(&i).is_none()
                    && fp::effects(&i).is_some()
                {
                    insert_form(out, "fp", i.code, i.mnemonic);
                }
            }
        }
    }
    // POWER10 prefixed scalar FP storage.
    if p.options & POWER10 != 0 {
        for pfx in [0x0600_0000u32, 0x0610_0000] {
            for op in [48u32, 50, 52, 54] {
                let mut raw = [0u8; 8];
                raw[..4].copy_from_slice(&pfx.to_be_bytes());
                raw[4..].copy_from_slice(&(op << 26).to_be_bytes());
                if let Ok((i, _)) = decode(p, &raw, 0, State::default(), true)
                    && fp::effects(&i).is_some()
                {
                    insert_form(out, "fp", i.code, i.mnemonic);
                }
            }
        }
    }
}

fn sweep_vector_and_mma(out: &mut BTreeSet<(String, u32, String)>, p: Profile) {
    for primary in [4u32, 6, 31, 57, 60, 61] {
        let selectors = match primary {
            4 | 60 => 32,
            _ => 1,
        };
        let suffixes = match primary {
            4 | 31 | 60 => 2048,
            _ => 16,
        };
        for a in 0..selectors {
            for low in 0..suffixes {
                let mut word = primary << 26 | a << 16 | low;
                if primary == 60 && a == 31 && low & !1 == 0x2d0 {
                    word |= 1 << 11;
                }
                let b = word.to_be_bytes();
                if let Ok((i, _)) = decode(p, &b, 0, State::default(), true)
                    && mma::info(&i).is_none()
                    && vector::encoding(&i).is_some()
                {
                    insert_form(out, "vector", i.code, i.mnemonic);
                }
            }
        }
    }
    if p.options & POWER10 != 0 {
        // POWER10 8LS and 8RR prefixed vector forms.
        for prefix in [0x0400_0000u32, 0x0410_0000, 0x0500_0000] {
            for op in 0u32..64 {
                for sub in 0..4u32 {
                    let suffix = op << 26 | sub << if op == 32 { 17 } else { 4 };
                    let mut b = [0u8; 8];
                    b[..4].copy_from_slice(&prefix.to_be_bytes());
                    b[4..].copy_from_slice(&suffix.to_be_bytes());
                    if let Ok((i, _)) = decode(p, &b, 0, State::default(), true)
                        && mma::info(&i).is_none()
                        && vector::encoding(&i).is_some()
                    {
                        insert_form(out, "vector", i.code, i.mnemonic);
                    }
                }
            }
        }
        // MMA transfers (3) and GER unprefixed (29) + prefixed masked (29).
        for sel in [0u32, 1, 3] {
            let b = (0x7c00_0162 | sel << 16).to_be_bytes();
            let (i, _) = decode(p, &b, 0, State::default(), true).unwrap();
            assert!(mma::info(&i).is_some());
            insert_form(out, "mma", i.code, i.mnemonic);
        }
        for masked in [false, true] {
            for xo in 0..256u32 {
                let sfx = 59u32 << 26 | xo << 3 | 6;
                let mut b = [0u8; 8];
                let slice = if masked {
                    b[..4].copy_from_slice(&0x0790_0000u32.to_be_bytes());
                    b[4..].copy_from_slice(&sfx.to_be_bytes());
                    &b[..]
                } else {
                    b[..4].copy_from_slice(&sfx.to_be_bytes());
                    &b[..4]
                };
                if let Ok((i, _)) = decode(p, slice, 0, State::default(), true)
                    && mma::info(&i).is_some()
                {
                    insert_form(out, "mma", i.code, i.mnemonic);
                }
            }
        }
    }
}

fn sweep_vle(out: &mut BTreeSet<(String, u32, String)>) {
    let p = PPC32.with_options(VLE);
    // All 64 short (16-bit) VLE forms.
    for h in 0..=u16::MAX {
        let b = h.to_be_bytes();
        if let Ok((i, _)) = decode(p, &b, 0, State::default(), true) {
            insert_form(out, "vle", i.code, i.mnemonic);
        }
    }
    // All 83 long (32-bit) VLE forms.
    let mut words = Vec::new();
    for code in [
        0x1800_0000u32,
        0x1800_0100,
        0x1800_0200,
        0x1800_0300,
        0x1800_0400,
        0x1800_0500,
        0x1800_0600,
        0x1800_0800,
        0x1800_0900,
    ] {
        // rt = 2, ra = 1 satisfies both update (ra != 0, ra != rt) and e_lmw (ra < rt).
        words.push(code | 2 << 21 | 1 << 16);
    }
    for grp in [0u32, 1, 4, 5, 6, 7] {
        for store in [0u32, 0x100] {
            words.push(0x1800_1000 | grp << 21 | store);
        }
    }
    for sub in 0u32..16 {
        words.push(0x1800_8000 | sub << 11);
        if sub == 5 {
            words.push(0x1880_a800);
        }
    }
    for primary in [7u32, 12, 13, 14, 20, 21, 22, 23] {
        words.push(primary << 26);
    }
    words.push(0x7000_0000);
    for sub in 0u32..16 {
        words.push(0x7000_8000 | sub << 11);
    }
    words.push(0x7400_0000);
    words.push(0x7400_0001);
    for code in [vle::E_B, vle::E_BL, vle::E_BC, vle::E_BCL] {
        words.push(code);
    }
    for xo in 0..2048u32 {
        words.push(31 << 26 | xo);
    }
    for w in words {
        let b = w.to_be_bytes();
        if let Ok((i, _)) = decode(p, &b, 0, State::default(), true) {
            insert_form(out, "vle", i.code, i.mnemonic);
        }
    }
}

fn collect_all() -> BTreeSet<(String, u32, String)> {
    let mut out = BTreeSet::new();
    for op in classic::forms() {
        let i = op.example().unwrap();
        insert_form(&mut out, "classic", i.code, i.mnemonic);
    }
    for op in integer::alu::forms() {
        let i = op.example().unwrap();
        insert_form(&mut out, "alu", i.code, i.mnemonic);
    }
    for p in [PPC32, PPC64.with_options(POWER10)] {
        sweep_integer(&mut out, p);
        sweep_fp(&mut out, p);
    }
    for op in extended::forms() {
        let i = op.example().unwrap();
        insert_form(&mut out, "extended", i.code, i.mnemonic);
    }
    for op in system::forms() {
        let i = op.example().unwrap();
        insert_form(&mut out, "system", i.code, i.mnemonic);
    }
    for opt in [VMX, VSX, POWER8, POWER9, POWER10] {
        sweep_vector_and_mma(&mut out, PPC64.with_options(opt));
    }
    sweep_vle(&mut out);
    out
}

#[test]
fn form_identity_lock() {
    let discovered = collect_all();
    assert!(
        discovered.iter().filter(|(d, _, _)| d == "vle").count() == 147,
        "expected 147 VLE forms"
    );
    assert!(
        discovered.iter().filter(|(d, _, _)| d == "mma").count() == 61,
        "expected 61 MMA forms"
    );
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/FORMS.psv");
    let lock = if std::env::var_os("VARCHA_LOCK_APPEND").is_some()
        && !std::path::Path::new(path).exists()
    {
        let mut text = String::from(HEADER);
        text.push('\n');
        for (domain, code, mnemonic) in &discovered {
            text.push_str(&format!("{domain}|0x{code:08x}|{mnemonic}\n"));
        }
        std::fs::write(path, &text).unwrap();
        discovered.clone()
    } else {
        parse_lock(LOCK)
    };

    for entry in &lock {
        assert!(
            discovered.contains(entry),
            "locked form disappeared or changed: {}|0x{:08x}|{}",
            entry.0,
            entry.1,
            entry.2
        );
    }

    let missing: Vec<_> = discovered.difference(&lock).cloned().collect();
    if !missing.is_empty() {
        if std::env::var_os("VARCHA_LOCK_APPEND").is_some() {
            let mut text = std::fs::read_to_string(path).unwrap();
            for (domain, code, mnemonic) in &missing {
                text.push_str(&format!("{domain}|0x{code:08x}|{mnemonic}\n"));
            }
            std::fs::write(path, text).unwrap();
        } else {
            let (d, c, m) = &missing[0];
            panic!(
                "{} forms are not locked (first: {d}|0x{c:08x}|{m}); set VARCHA_LOCK_APPEND=1",
                missing.len()
            );
        }
    }
}
