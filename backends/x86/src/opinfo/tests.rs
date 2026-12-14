//! Every form of every dialect in every mode: build each operand shape,
//! encode it, decode it and require the same instruction.
extern crate std;
use super::*;
use std::collections::{BTreeMap, BTreeSet};
use std::string::String;
use std::vec::Vec;
use std::{format, println};

fn dialects(mode: u32) -> Vec<(&'static str, Profile)> {
    let mut base = DEFAULT;
    base.mode = mode;
    let hi = |p: Profile, bits| p.with_extensions_hi(p.extensions_hi | bits);
    let mut out = std::vec![
        ("default", base),
        ("mpx", hi(base, MPX)),
        ("reserved-nop", hi(base, FORCE_RESERVED_NOP)),
        ("historical", hi(base, HISTORICAL | OLD_FPU | MOV_TR)),
        (
            "amd",
            hi(
                base.with_options(base.options | AMD_BRANCHES | AMD_PREFETCH)
                    .with_extensions(base.extensions | ALT_MOV_CR8 | SHORT_UD0),
                AMD_SEGMENT_LOAD,
            ),
        ),
        ("no-hints", hi(base, NO_PAUSE | NO_WBNOINVD)),
    ];
    if mode != 64 {
        out.push(("cyrix", hi(base, CYRIX | CYRIX_DMI | CYRIX_SMINT_0F7E)));
        out.push(("p5", hi(base, P5_REP)));
    }
    if mode == 16 {
        out.push((
            "early",
            base.with_extensions_2(base.extensions_2 | EARLY_16),
        ));
    }
    if mode == 64 {
        out.push(("knc", KNIGHTS_CORNER));
    }
    // Early 486 CMPXCHG; HISTORICAL selects XBTS for the same opcodes.
    out.push(("cmpxchg486a", hi(base, CMPXCHG486A)));
    out
}

fn scan(mode: u8) -> Vec<(Form, u64)> {
    let mut out = Vec::new();
    for op in 0..0x1000u16 {
        for g in 0..16u8 {
            for tag in 0..16u8 {
                if forms::size_tag(forms::from_size_tag(tag)) != tag {
                    continue;
                }
                for subop in 0..8u8 {
                    candidates(op, g, tag, subop, mode, &mut |f, mods| out.push((f, mods)));
                }
            }
        }
    }
    out
}

fn same(a: &Instruction<'_>, b: &Instruction<'_>) -> bool {
    a.code == b.code
        && a.modifiers == b.modifiers
        && a.mnemonic == b.mnemonic
        && a.operands() == b.operands()
}

// Canonical: no prefix byte can be dropped without changing the decoded
// instruction, and a three-byte VEX is used only when C5 cannot express it.
fn canonical(
    i: &Instruction<'_>,
    bytes: &[u8],
    fields: Fields,
) -> core::result::Result<(), String> {
    let end = usize::from(fields.prefixes.offset + fields.prefixes.len);
    for at in 0..end {
        let b = bytes[at];
        let legacy = matches!(
            b,
            0x26 | 0x2e | 0x36 | 0x3e | 0x64 | 0x65 | 0x66 | 0x67 | 0xf0 | 0xf2 | 0xf3
        );
        let rex = i.profile.mode == 64 && (0x40..=0x4f).contains(&b);
        if !legacy && !rex {
            break;
        }
        let mut shorter = bytes.to_vec();
        shorter.remove(at);
        if let Ok((d, _)) = decode_fields(i.profile, &shorter, 0, true)
            && d.bytes.len() == shorter.len()
            && d.available
            && same(&d, i)
        {
            return Err(format!("{bytes:02x?} keeps a redundant {b:02x}"));
        }
        if rex {
            break;
        }
    }
    if let Some(at) = bytes.iter().position(|b| *b == 0xc4)
        && at < end
        && bytes[at + 1] & 0x7f == 0x61
        && bytes[at + 2] & 0x80 == 0
        && (i.profile.mode == 64 || bytes[at + 1] & 0x80 != 0)
    {
        return Err(format!("{bytes:02x?} could use a two-byte VEX prefix"));
    }
    Ok(())
}

fn round_trip(i: &Instruction<'_>) -> core::result::Result<(), String> {
    let mut out = [0u8; 15];
    let n = encode(i, 0, &mut out).map_err(|e| format!("encode {e:?}"))?;
    let bytes = &out[..n];
    let (d, fields) = decode_fields(i.profile, bytes, 0, true)
        .map_err(|e| format!("decode {e:?} {bytes:02x?}"))?;
    let mut copy = [0u8; 15];
    let fresh = encode_fields(i, 0, &mut copy).map_err(|e| {
        format!(
            "fields {e:?} {bytes:02x?} {} {} {:?}",
            d.code,
            d.mnemonic,
            d.operands()
        )
    })?;
    if fresh != (n, fields) || copy[..n] != *bytes {
        return Err(format!("encode_fields differs for {bytes:02x?}"));
    }
    if d.bytes.len() != n || !d.available || !same(&d, i) {
        return Err(format!(
            "{bytes:02x?} decodes as {} {:#x} {:?}, built {} {:#x} {:?}",
            d.mnemonic,
            d.modifiers,
            d.operands(),
            i.mnemonic,
            i.modifiers,
            i.operands()
        ));
    }
    // KNC owns its own VEX dialect, so only check the modern prefixes.
    if i.profile.extensions_hi & KNC == 0 {
        canonical(i, bytes, fields)?;
    }
    Ok(())
}

#[test]
fn every_form_round_trips() {
    let mut failures = Vec::new();
    let mut summary = BTreeMap::new();
    for mode in [16u32, 32, 64] {
        let candidates = scan(mode as u8);
        let mut union = BTreeSet::new();
        let mut shapes = [0usize; 2];
        for (name, p) in dialects(mode) {
            let mut members = Vec::new();
            for &(f, mods) in &candidates {
                if !recognized(f, p, mods) {
                    continue;
                }
                let built = [OperandShape::Register, OperandShape::Memory]
                    .map(|shape| build(p, f, mods, shape).map(|i| (shape, i)));
                if built.iter().all(Option::is_none) {
                    continue;
                }
                let code = f.id(mods);
                members.push(code);
                for (k, (shape, i)) in built
                    .into_iter()
                    .enumerate()
                    .filter_map(|(k, b)| Some((k, b?)))
                {
                    if union.insert((code, k)) {
                        shapes[k] += 1;
                    }
                    if let Err(e) = round_trip(&i) {
                        failures.push(format!("{mode} {name} {code} {} {shape:?}: {e}", f.name));
                    }
                }
            }
            if name == "default" {
                let listed: Vec<u32> = forms(p).collect();
                assert_eq!(listed, members, "{mode}");
            }
            summary.insert((mode, name), members.len());
        }
        let codes: BTreeSet<u32> = union.iter().map(|(c, _)| *c).collect();
        summary.insert((mode, "union"), codes.len());
        summary.insert((mode, "register shapes"), shapes[0]);
        summary.insert((mode, "memory shapes"), shapes[1]);
    }
    println!("{summary:#?}");
    assert!(failures.is_empty(), "{failures:#?}");
}
