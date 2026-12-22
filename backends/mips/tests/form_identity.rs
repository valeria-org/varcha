//! Append-only form-ID identity lock for `varcha-mips`.
//!
//! `FORMS.psv` locks every discovered `(domain, code, mnemonic)` triple across
//! standard MIPS32/64 (pre-R6 and R6), microMIPS32/64 (pre-R6 and R6), and
//! MIPS16e/MIPS16e2/MT with a representative wire-byte witness. Set
//! `VARCHA_LOCK_APPEND=1` to append newly discovered forms.

use std::collections::BTreeMap;
use varcha_core::{Profile, State};
use varcha_mips::*;

const LOCK: &str = include_str!("../FORMS.psv");
const HEADER: &str = "domain|code|mnemonic|bytes";
const IP: u64 = 0x1000;

fn domains() -> [(&'static str, Profile); 10] {
    let std_pre = FP64 | PAIRED_SINGLE | UFR | EVA | COP2 | LLB | XPA | TLBINV;
    let std_r6 = R6 | FRE | EVA | COP2;
    [
        ("mips32", MIPS32.with_options(std_pre)),
        ("mips64", MIPS64.with_options(std_pre)),
        ("mips32r6", MIPS32.with_options(std_r6)),
        ("mips64r6", MIPS64.with_options(std_r6)),
        ("micro32", MIPS32.with_options(MICROMIPS | std_pre)),
        ("micro64", MIPS64.with_options(MICROMIPS | std_pre)),
        ("micro32r6", MIPS32.with_options(MICROMIPS | std_r6)),
        ("micro64r6", MIPS64.with_options(MICROMIPS | std_r6)),
        ("mips16e", MIPS32.with_options(MIPS16)),
        ("mips16e2", MIPS32E2_MT),
    ]
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn decode_hex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2), "odd hex length: {text}");
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn record(
    found: &mut BTreeMap<(String, u32, String), Vec<u8>>,
    domain: &str,
    p: Profile,
    bytes: &[u8],
) {
    if let Ok((inst, _)) = decode(p, bytes, IP, State::default(), true) {
        let key = (domain.to_owned(), inst.code, inst.mnemonic.to_owned());
        found.entry(key).or_insert_with(|| inst.bytes.to_vec());
    }
}

fn sweep_standard(found: &mut BTreeMap<(String, u32, String), Vec<u8>>, domain: &str, p: Profile) {
    let try_word = |found: &mut BTreeMap<_, _>, w: u32| {
        let b = w.to_le_bytes();
        record(found, domain, p, &b);
    };
    let rs_set = [0u32, 1, 2, 4, 16, 20];
    let rt_set = [
        0u32, 1, 2, 3, 4, 6, 8, 9, 10, 11, 13, 16, 17, 18, 19, 23, 30, 31,
    ];
    let sa_set = [0u32, 1, 2, 3, 4, 5, 8, 16, 24];

    // Primary opcodes (loads, stores, branches, ALU imm, J/JAL/JALX, compact branches, COP1 mem).
    for op in 0u32..64 {
        let base = op << 26;
        for &rs in &[0u32, 1, 2, 4, 6] {
            for &rt in &[0u32, 1, 2, 3, 4, 6, 16, 17, 18, 19] {
                try_word(found, base | rs << 21 | rt << 16 | 4);
                try_word(found, base | rs << 21 | rt << 16 | (2 << 11) | 4);
            }
        }
    }

    // SPECIAL (op 0): all funct 0..64 across representative rs/sa/rt combinations.
    for funct in 0u32..64 {
        for &rs in &rs_set {
            for &sa in &sa_set {
                try_word(found, rs << 21 | (4 << 16) | (2 << 11) | sa << 6 | funct);
            }
        }
        try_word(found, (4 << 21) | (2 << 16) | (2 << 11) | funct);
        try_word(found, (4 << 21) | (2 << 16) | funct);
        try_word(found, (4 << 21) | (1 << 16) | (2 << 11) | funct);
        try_word(found, (4 << 21) | (2 << 11) | (16 << 6) | funct);
        try_word(found, (4 << 21) | (16 << 6) | funct);
        try_word(found, (4 << 21) | funct);
        try_word(found, (2 << 11) | funct);
        try_word(found, (4 << 21) | (2 << 11) | funct);
        try_word(found, (4 << 6) | funct);
    }

    // REGIMM (op 1): all rt 0..32 with rs = 0, 4.
    for rt in 0u32..32 {
        try_word(found, (1 << 26) | rt << 16 | 4);
        try_word(found, (1 << 26) | (4 << 21) | rt << 16 | 4);
    }

    // SPECIAL2 (op 28) & SPECIAL3 (op 31): all low 7-bit functs and shift/sa variations.
    for funct in 0u32..64 {
        try_word(
            found,
            (28 << 26) | (4 << 21) | (2 << 16) | (2 << 11) | funct,
        );
        try_word(found, (28 << 26) | (4 << 21) | (2 << 16) | funct);
        for &sa in &[0u32, 2, 5, 8, 9, 16, 24] {
            try_word(
                found,
                (31 << 26) | (4 << 21) | (2 << 16) | (2 << 11) | sa << 6 | funct,
            );
            try_word(found, (31 << 26) | (2 << 16) | (2 << 11) | sa << 6 | funct);
        }
        // Bit 6 set for R6 paired reservations & EVA.
        try_word(
            found,
            (31 << 26) | (4 << 21) | (2 << 16) | (3 << 11) | (1 << 6) | funct,
        );
        try_word(
            found,
            (31 << 26) | (4 << 21) | (2 << 16) | (3 << 11) | funct,
        );
        // ext/ins/dext*/dins*: size >= 1
        try_word(
            found,
            (31 << 26) | (4 << 21) | (2 << 16) | (5 << 11) | (2 << 6) | funct,
        );
    }

    // COP0 (op 16) & COP2 (op 18).
    for group in 0u32..32 {
        try_word(found, (16 << 26) | group << 21 | (4 << 16) | (12 << 11));
        try_word(found, (16 << 26) | group << 21 | (4 << 16) | 0x6000);
        try_word(found, (16 << 26) | group << 21 | (4 << 16) | 0x6020);
        try_word(found, (16 << 26) | group << 21 | (4 << 16) | 0x0004);
        try_word(found, (16 << 26) | group << 21 | (4 << 16) | 0x0024);
        try_word(found, (18 << 26) | group << 21 | (4 << 16) | (4 << 11));
        try_word(found, (18 << 26) | group << 21 | (1 << 16) | 4);
        try_word(found, (18 << 26) | group << 21 | (2 << 16) | 4);
        try_word(found, (18 << 26) | group << 21 | (3 << 16) | 4);
    }
    for w in [
        0x4200_0001u32,
        0x4200_0002,
        0x4200_0003,
        0x4200_0004,
        0x4200_0006,
        0x4200_0008,
        0x4200_0018,
        0x4200_001f,
        0x4200_0020,
        0x4200_0058,
    ] {
        try_word(found, w);
    }

    // COP1 (op 17): transfers, branches, ops, conversions, compares, paired-single.
    for fmt in [0u32, 1, 2, 3, 4, 5, 6, 7, 8, 9, 13, 16, 17, 20, 21, 22] {
        let head = (17 << 26) | fmt << 21;
        for &ft in &rt_set {
            try_word(found, head | ft << 16 | (4 << 11) | 4);
        }
        for funct in 0u32..64 {
            try_word(found, head | (4 << 11) | (2 << 6) | funct);
            try_word(found, head | (6 << 16) | (4 << 11) | (2 << 6) | funct);
            try_word(found, head | (1 << 16) | (4 << 11) | (2 << 6) | funct);
            try_word(found, head | (4 << 11) | funct);
        }
    }
    // CFC1/CTC1 control selectors.
    for ctl in [0u32, 1, 4, 5, 6, 25, 26, 28, 31] {
        try_word(found, (17 << 26) | (2 << 21) | (4 << 16) | ctl << 11);
        try_word(found, (17 << 26) | (6 << 21) | ctl << 11);
    }

    // COP1X (op 19).
    for funct in 0u32..64 {
        try_word(
            found,
            (19 << 26) | (4 << 21) | (6 << 16) | (4 << 11) | (2 << 6) | funct,
        );
        try_word(found, (19 << 26) | (4 << 21) | (6 << 16) | (2 << 6) | funct);
        try_word(
            found,
            (19 << 26) | (4 << 21) | (6 << 16) | (4 << 11) | funct,
        );
    }

    // PCREL (op 59).
    for rt in [0u32, 8, 16, 24, 30, 31] {
        try_word(found, (59 << 26) | (4 << 21) | rt << 16 | 4);
    }
}

fn sweep_micro(found: &mut BTreeMap<(String, u32, String), Vec<u8>>, domain: &str, p: Profile) {
    let try_h = |found: &mut BTreeMap<_, _>, h: u16| {
        record(found, domain, p, &h.to_le_bytes());
    };
    let try_w = |found: &mut BTreeMap<_, _>, w: u32| {
        let lo = (w >> 16) as u16;
        if micro::length(lo) == 2 {
            return;
        }
        let mut b = [0u8; 4];
        b[..2].copy_from_slice(&lo.to_le_bytes());
        b[2..].copy_from_slice(&(w as u16).to_le_bytes());
        record(found, domain, p, &b);
    };

    // Sweep all 16-bit narrow halfwords.
    for h in 0u32..=0xffff {
        if micro::length(h as u16) == 2 {
            try_h(found, h as u16);
        }
    }

    // Major opcodes for 32-bit microMIPS words.
    for op in 0u32..64 {
        let base = op << 26;
        for &rt in &[
            0u32, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 16, 17, 19, 20, 21,
        ] {
            for &rs in &[0u32, 2, 4, 6] {
                try_w(found, base | rt << 21 | rs << 16 | 4);
            }
        }
    }

    // POOL32A (op 0) and POOL32S (op 22): low 11-bit functs and extensions.
    for op in [0u32, 22] {
        let base = op << 26;
        for low in 0u32..2048 {
            try_w(found, base | (4 << 21) | (2 << 16) | (6 << 11) | low);
            try_w(found, base | (2 << 16) | (6 << 11) | low);
            try_w(found, base | (1 << 21) | (2 << 16) | (6 << 11) | low);
        }
        for ext in [
            0x0f3cu32, 0x1f3c, 0x4f3c, 0x5f3c, 0x2b3c, 0x3b3c, 0x7b3c, 0x4b3c, 0x5b3c, 0x0b3c,
            0xfb3c, 0x0d7c, 0x1d7c, 0x2d7c, 0x3d7c, 0x8b3c, 0x9b3c, 0xab3c, 0xbb3c, 0xcb3c, 0xdb3c,
            0xeb3c, 0xfb3c, 0x8b7c, 0x6b7c, 0x6b3c, 0x4d3c, 0x5d3c, 0x6d3c, 0x7d3c, 0x8d3c, 0x9d3c,
            0xcd3c, 0xdd3c, 0xe17c, 0xf17c, 0xdb7c, 0x937c, 0x477c, 0x577c, 0x197c, 0x397c, 0x037c,
            0x137c, 0x237c, 0x337c, 0x437c, 0x537c, 0xe37c, 0xf37c, 0x1f37c, 0x00fc, 0x02fc,
            0x00f4, 0x02f4, 0x003c, 0x023c, 0x043c, 0x083c, 0x0a3c, 0x0c3c, 0x01c0, 0x0002, 0x0007,
            0x000f, 0x001f, 0x003f, 0x0100, 0x001c,
        ] {
            if ext > 0xffff {
                try_w(found, base | ext);
            } else {
                try_w(found, base | ext);
                try_w(found, base | (4 << 21) | ext);
                try_w(found, base | (4 << 21) | (2 << 16) | ext);
                try_w(found, base | (2 << 16) | ext);
            }
        }
        // Bitfield ins/ext/dext*/dins* valid slice widths.
        for f in [0x0cu32, 0x2c, 0x04, 0x14, 0x24, 0x34] {
            try_w(
                found,
                base | (4 << 21) | (2 << 16) | (5 << 11) | (2 << 6) | f,
            );
            try_w(
                found,
                base | (4 << 21) | (2 << 16) | (10 << 11) | (2 << 6) | f,
            );
        }
    }

    // POOL32B (op 8) and POOL32C (op 24).
    for sub in 0u32..16 {
        try_w(found, (8 << 26) | (1 << 21) | (4 << 16) | sub << 12 | 4);
        try_w(found, (8 << 26) | (16 << 21) | (4 << 16) | sub << 12 | 4);
        try_w(found, (24 << 26) | (4 << 21) | (2 << 16) | sub << 12 | 4);
    }
    for sub in [
        0x1000u32, 0x2000, 0x3000, 0x5000, 0x6000, 0x6200, 0x6400, 0x6600, 0x6800, 0x6a00, 0x6c00,
        0x6e00, 0x7000, 0x9000, 0xa000, 0xa200, 0xa400, 0xa600, 0xa800, 0xaa00, 0xac00, 0xae00,
        0xb000, 0xd000, 0xf000,
    ] {
        try_w(found, (24 << 26) | (4 << 21) | (2 << 16) | sub);
    }

    // POOL32F (op 21) arithmetic, R6 cmp/ops, fused, paired-single, indexed, and extensions.
    for low in [
        0x030u32, 0x070, 0x0b0, 0x0f0, 0x130, 0x170, 0x1b0, 0x1f0, 0x230, 0x270, 0x2b0, 0x019,
        0x020, 0x060, 0x220, 0x260, 0x420, 0x460, 0x038, 0x078, 0x0b8, 0x1b8, 0x1f8, 0x238, 0x278,
        0x2b8, 0x3b8, 0x3f8, 0x138, 0x178, 0x238, 0x278, 0x003, 0x023, 0x00b, 0x02b, 0x203, 0x223,
        0x20b, 0x22b, 0x048, 0x088, 0x0c8, 0x108, 0x148, 0x188, 0x1a0, 0x080, 0x0c0, 0x100, 0x140,
        0x180, 1, 2, 9, 10, 17, 18, 33, 34, 41, 42, 49, 50,
    ] {
        try_w(found, (21 << 26) | (4 << 21) | (2 << 16) | (6 << 11) | low);
    }
    for fmt in 0u32..3 {
        for pred in 0u32..16 {
            try_w(
                found,
                (21 << 26) | (4 << 21) | (2 << 16) | 0x3c | (fmt << 10) | (pred << 6),
            );
        }
    }
    for k in [5u32, 21] {
        for pred in 0u32..32 {
            try_w(
                found,
                (21 << 26) | (4 << 21) | (2 << 16) | (6 << 11) | k | (pred << 6),
            );
        }
    }
    for ext in [
        0x203bu32, 0x243b, 0x103b, 0x303b, 0x283b, 0x2c3b, 0x183b, 0x383b, 0x017b, 0x097b, 0x013b,
        0x093b, 0x413b, 0x493b, 0x023b, 0x0a3b, 0x123b, 0x423b, 0x4a3b, 0x523b, 0x033b, 0x0b3b,
        0x133b, 0x1b3b, 0x233b, 0x2b3b, 0x333b, 0x3b3b, 0x433b, 0x4b3b, 0x533b, 0x5b3b, 0x633b,
        0x6b3b, 0x733b, 0x7b3b, 0x007b, 0x037b, 0x0b7b, 0x207b, 0x237b, 0x2b7b, 0x407b, 0x437b,
        0x4b7b, 0x137b, 0x337b, 0x537b, 0x1b7b, 0x3b7b, 0x5b7b, 0x213b, 0x293b,
    ] {
        try_w(found, (21 << 26) | (4 << 21) | (2 << 16) | ext);
    }
    // CFC1/CTC1 control selectors.
    for ctl in [0u32, 1, 4, 5, 6, 25, 26, 28, 31] {
        try_w(found, (21 << 26) | (4 << 21) | (ctl << 16) | 0x103b);
        try_w(found, (21 << 26) | (ctl << 16) | 0x183b);
    }

    // POOL32I FP branches and R6 PCREL.
    for rt in [8u32, 9, 28, 29] {
        try_w(found, (16 << 26) | rt << 21 | (2 << 16) | 4);
    }
    for rt in [0u32, 8, 16, 24, 30, 31] {
        try_w(found, (30 << 26) | (4 << 21) | rt << 16 | 4);
    }
    // Compact branch register relations (rs == 0, rs == rt, rs < rt, rs > rt).
    for op in [29u32, 31, 48, 53, 56, 61] {
        try_w(found, op << 26 | (2 << 21) | 4);
        try_w(found, op << 26 | (2 << 21) | (2 << 16) | 4);
        try_w(found, op << 26 | (4 << 21) | (2 << 16) | 4);
        try_w(found, op << 26 | (2 << 21) | (4 << 16) | 4);
    }
}

fn sweep_mips16(found: &mut BTreeMap<(String, u32, String), Vec<u8>>, domain: &str, p: Profile) {
    // All 16-bit halfwords.
    for h in 0u32..=0xffff {
        if mips16::length(h as u16) == 2 {
            record(found, domain, p, &(h as u16).to_le_bytes());
        }
    }
    // JAL / JALX (4-byte).
    for h in [0x1800u16, 0x1c00] {
        let b = [h.to_le_bytes()[0], h.to_le_bytes()[1], 0x04, 0x00];
        record(found, domain, p, &b);
    }
    // EXTEND + all short halfwords.
    for tail in 0u32..=0xffff {
        if mips16::length(tail as u16) == 2 {
            let ext = 0xf000u16.to_le_bytes();
            let lo = (tail as u16).to_le_bytes();
            record(found, domain, p, &[ext[0], ext[1], lo[0], lo[1]]);
        }
    }
    // Explicit MIPS16e2 templates (includes nonzero variable fields).
    if p.options & MIPS16E2 != 0 {
        for &form in mips16::e2::Form::ALL {
            if let Ok(inst) = form.example(p, IP) {
                #[cfg(feature = "encode")]
                {
                    let mut out = [0u8; 4];
                    if let Ok(n) = encode(&inst, IP, &mut out) {
                        record(found, domain, p, &out[..n]);
                    }
                }
                #[cfg(not(feature = "encode"))]
                {
                    let mut out = [0u8; 4];
                    let hi = (form.code() >> 16) as u16;
                    let lo = form.code() as u16;
                    out[..2].copy_from_slice(&hi.to_le_bytes());
                    out[2..].copy_from_slice(&lo.to_le_bytes());
                    record(found, domain, p, &out);
                }
            }
        }
    }
}

fn collect_all() -> BTreeMap<(String, u32, String), Vec<u8>> {
    let mut found = BTreeMap::new();
    for (domain, p) in domains() {
        if p.options & MIPS16 != 0 {
            sweep_mips16(&mut found, domain, p);
        } else if p.options & MICROMIPS != 0 {
            sweep_micro(&mut found, domain, p);
        } else {
            sweep_standard(&mut found, domain, p);
        }
    }
    found
}

fn parse_lock(text: &str) -> BTreeMap<(String, u32, String), Vec<u8>> {
    let mut lines = text.lines();
    let first = lines.next().unwrap_or_default();
    assert_eq!(first, HEADER, "unexpected FORMS.psv header: {first}");
    let mut out = BTreeMap::new();
    for line in lines {
        let cols: Vec<&str> = line.split('|').collect();
        assert_eq!(cols.len(), 4, "bad FORMS.psv row: {line}");
        let domain = cols[0].to_owned();
        let code: u32 = cols[1].parse().unwrap();
        let mnemonic = cols[2].to_owned();
        let bytes = decode_hex(cols[3]);
        assert!(
            out.insert((domain, code, mnemonic), bytes).is_none(),
            "duplicate FORMS.psv key: {line}"
        );
    }
    out
}

#[test]
fn form_identity_lock() {
    let profile_map: BTreeMap<&'static str, Profile> = domains().into_iter().collect();
    let locked = parse_lock(LOCK);
    let found = collect_all();

    // Every locked entry must still decode to its exact (code, mnemonic).
    for ((domain, code, mnemonic), bytes) in &locked {
        let p = *profile_map
            .get(domain.as_str())
            .unwrap_or_else(|| panic!("unknown domain in FORMS.psv: {domain}"));
        let (inst, _) = decode(p, bytes, IP, State::default(), true)
            .unwrap_or_else(|e| panic!("locked {domain}|{code}|{mnemonic} failed: {e:?}"));
        assert_eq!(
            inst.code, *code,
            "code drift for {domain}|{code}|{mnemonic}"
        );
        assert_eq!(
            inst.mnemonic,
            mnemonic.as_str(),
            "mnemonic drift for {domain}|{code}|{mnemonic}"
        );
    }

    let missing: Vec<_> = found.keys().filter(|k| !locked.contains_key(*k)).collect();
    if !missing.is_empty() {
        if std::env::var_os("VARCHA_LOCK_APPEND").is_some() {
            let mut merged = locked.clone();
            for k in missing {
                merged.insert(k.clone(), found[k].clone());
            }
            let mut text = String::from(HEADER);
            text.push('\n');
            for ((domain, code, mnemonic), bytes) in merged {
                text.push_str(&format!(
                    "{domain}|{code}|{mnemonic}|{}\n",
                    encode_hex(&bytes)
                ));
            }
            let path = concat!(env!("CARGO_MANIFEST_DIR"), "/FORMS.psv");
            std::fs::write(path, text).unwrap();
            return;
        }
        panic!(
            "{} unlocked MIPS forms found (first: {:?}); re-run with VARCHA_LOCK_APPEND=1",
            missing.len(),
            missing[0]
        );
    }
    assert!(!locked.is_empty(), "FORMS.psv must not be empty");
}
