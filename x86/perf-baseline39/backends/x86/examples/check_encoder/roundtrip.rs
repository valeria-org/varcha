use varcha_core::{Error, Instruction, Operand};
use varcha_x86::*;

/// Empty for declined inputs. A repaired input is always labeled separately.
pub(super) struct Report {
    pub kind: &'static str,
    pub output: Vec<u8>,
    pub knc: bool,
}

fn spans(f: Fields) -> [Span; 3] {
    [
        f.immediate.unwrap_or_default(),
        f.immediate2.unwrap_or_default(),
        f.displacement.unwrap_or_default(),
    ]
}

pub(super) fn offsets(i: &Instruction<'_>, f: Fields, co: Option<&str>, label: &str) -> bool {
    let physical = spans(f);
    if let Some(co) = co {
        let expected: Vec<u8> = co.split(';').map(|s| s.parse().unwrap()).collect();
        let actual: Vec<_> = physical
            .into_iter()
            .flat_map(|x| [x.offset, x.len])
            .collect();
        assert_eq!(actual, expected, "{label}");
        return false;
    }
    if physical == [Span::default(); 3] {
        return false;
    }
    // An /is4 register field is a physical byte even in rows where the
    // oracle does not declare any logical immediate or displacement.
    assert!(matches!(i.bytes.first(), Some(0xc4 | 0x8f)), "{label}");
    assert_eq!(i.operands().len(), 4, "{label}");
    assert!(
        i.operands()
            .iter()
            .all(|op| matches!(op, Operand::Reg(_) | Operand::Mem(_)))
    );
    assert_eq!(
        physical,
        [
            Span {
                offset: i.bytes.len() as u8 - 1,
                len: 1
            },
            Span::default(),
            Span::default()
        ],
        "{label}"
    );
    true
}

// Prefix and map lengths can change. Every physical constant must keep
// both its original size and its distance from the end of the instruction.
pub(super) fn constant_tail(
    (i, a): (&Instruction<'_>, Fields),
    (j, b): (&Instruction<'_>, Fields),
    label: &str,
) {
    for (x, y) in spans(a).into_iter().zip(spans(b)) {
        assert_eq!(x.len, y.len, "{label}");
        if x.len != 0 {
            assert!(
                x.offset + x.len <= i.bytes.len() as u8 && y.offset + y.len <= j.bytes.len() as u8,
                "{label}"
            );
            assert_eq!(
                i.bytes.len() - x.offset as usize,
                j.bytes.len() - y.offset as usize,
                "{label}"
            );
        }
    }
}

// For IP-relative operands the absolute target is the logical value.
// Recompute the displacement from that target, even on equal-length rows.
fn operands<'a>(i: &Instruction<'a>) -> [Operand<'a>; 5] {
    let mut args = i.operands;
    for op in &mut args {
        if let Operand::Mem(m) = op
            && m.target.is_some()
        {
            m.displacement = 0;
        }
    }
    args
}

fn equivalent(i: &Instruction<'_>, j: &Instruction<'_>, label: &str) {
    assert_eq!(
        (i.code, i.mnemonic, i.flow, i.effects),
        (j.code, j.mnemonic, j.flow, j.effects),
        "{label}"
    );
    assert_eq!(operands(i), operands(j), "{label}");
}

// Use the public checked constructor with no borrowed input, placement,
// stored length, effects or raw prefixes. Exercise the capacity probe,
// atomic writes, ordinary encode, offset query and a second decoding.
fn emit(i: &Instruction<'_>, reference: &Instruction<'_>, rf: Fields, label: &str) -> Vec<u8> {
    let args = operands(i);
    let built = from_code(i.profile, i.code, i.modifiers, &args[..i.operands().len()])
        .unwrap_or_else(|e| panic!("{label} construct {e:?}"));
    assert!(built.available && built.bytes.is_empty());
    assert_eq!(built.modifiers, i.modifiers);
    equivalent(i, &built, label);
    let mut bytes = [0xaa; 15];
    let len = encode(&built, i.ip, &mut bytes).unwrap_or_else(|e| panic!("{label} encode {e:?}"));
    let mut copy = [0xaa; 15];
    assert_eq!(
        encode(&built, i.ip, &mut copy[..len - 1]),
        Err(Error::Capacity(len)),
        "{label}"
    );
    assert_eq!(copy, [0xaa; 15]);
    let (fresh, fields) = decode_fields(i.profile, &bytes[..len], i.ip, true).unwrap();
    assert_eq!(
        encode_fields(&built, i.ip, &mut copy),
        Ok((len, fields)),
        "{label}"
    );
    assert_eq!(copy, bytes);
    assert!(fresh.available);
    assert_eq!(fresh.bytes, &bytes[..len]);
    equivalent(i, &fresh, label);
    constant_tail((reference, rf), (&fresh, fields), label);
    assert_eq!(
        fresh.modifiers,
        if reference.modifiers != i.modifiers && mvex_options(i).is_some() {
            reference.modifiers
        } else {
            i.modifiers
        },
        "{label}"
    );
    bytes[..len].to_vec()
}

pub(super) fn checked(
    i: &Instruction<'_>,
    j: &Instruction<'_>,
    fields: Fields,
    label: &str,
) -> Report {
    equivalent(i, j, label);
    assert!(j.available);
    let output = emit(i, j, fields, label);
    let expected = j.bytes;
    let knc = i.modifiers != j.modifiers && mvex_options(i).is_some();
    let kind = if output == expected {
        if knc {
            // The raw SSS bits may include an ignored selector. The effective
            // control, mask and eviction flag must still be identical.
            assert_eq!(mvex_options(i), mvex_options(j), "{label}");
            assert_eq!((i.modifiers ^ j.modifiers) & !(7 << 40), 0, "{label}");
        } else {
            assert_eq!(i.modifiers, j.modifiers, "{label}");
        }
        "equal"
    } else if i.modifiers == ADDR_OVERRIDE {
        assert_eq!(i.profile.mode, 64);
        assert!(matches!(i.operands(), [Operand::Reg(_), Operand::Reg(_)]));
        assert_eq!(j.modifiers, 0);
        assert_eq!(output.strip_prefix(&[0x67]), Some(expected), "{label}");
        "address-override"
    } else {
        assert_eq!(i.modifiers, j.modifiers);
        let &[0x62, p0, p1, p2, op, mr] = expected else {
            panic!("{label} {output:02x?}");
        };
        assert!(p0 & 15 == 1 && mr >= 0xc0 && p2 & 0x10 != 0);
        let ll = match (i.mnemonic, op, p1 & 0x87) {
            ("vcvtdq2pd", 0xe6, 6) | ("vcvtudq2pd", 0x7a, 6) => 0x40,
            ("vcvtsi2sd", 0x2a, 7) | ("vcvtusi2sd", 0x7b, 7) => 0,
            _ => panic!("{label} {output:02x?}"),
        };
        assert_eq!(output, [0x62, p0, p1, (p2 & !0x70) | ll, op, mr], "{label}");
        "ignored-rc"
    };
    Report { kind, output, knc }
}

pub(super) fn refused(i: &Instruction<'_>, label: &str) {
    assert!(!i.available, "{label}");
    let strict = i.profile.with_options(i.profile.options | STRICT_ENCODING);
    assert!(
        matches!(
            decode_fields(strict, i.bytes, i.ip, true),
            Err(Error::Invalid)
        ),
        "{label}"
    );
    assert_eq!(
        diagnostics(i, None).unwrap().fault,
        Some(Exception::InvalidOpcode),
        "{label}"
    );
    let args = operands(i);
    let result = from_code(i.profile, i.code, i.modifiers, &args[..i.operands().len()]);
    assert!(
        matches!(
            result,
            Err(Error::Profile | Error::Operand | Error::Invalid)
        ),
        "{label}"
    );
    let mut detached = *i;
    detached.bytes = &[];
    detached.advance = 0;
    detached.opcode_offset = 0;
    let mut out = [0xaa; 15];
    assert!(
        matches!(
            encode(&detached, i.ip, &mut out),
            Err(Error::Profile | Error::Operand | Error::Invalid)
        ),
        "{label}"
    );
    assert_eq!(out, [0xaa; 15]);
}

pub(super) fn unchecked(
    i: &Instruction<'_>,
    j: &Instruction<'_>,
    fields: Fields,
    label: &str,
) -> Report {
    // Never edit these records as part of normal encoding. Compare a
    // separately stated projection of the NoInvalidCheck input where
    // the oracle's output actually becomes a valid instruction.
    let mut projected = *i;
    let kind = if j.available {
        let modifiers = &mut projected.modifiers;
        if *modifiers & INVALID_ENCODING != 0 {
            *modifiers &= !INVALID_ENCODING;
            match i.bytes[0] {
                0x62 => "project-evex",
                0xc4 => "project-amx",
                0x66 if i.mnemonic == "ptwrite" => "project-ptwrite",
                _ => panic!("{label}"),
            }
        } else if mpx_op(i).is_some() {
            for arg in &mut projected.operands {
                if let Operand::Reg(id) = arg {
                    let r = Register::from_id(*id).unwrap();
                    if r.is_bnd() {
                        *id = Register::bnd(r.index() & 7).unwrap().id();
                    }
                }
            }
            "project-bnd"
        } else if mvex_options(i).is_some() {
            *modifiers &= !(7 << 40);
            "project-mvex"
        } else {
            assert_eq!(i.mnemonic, "mov");
            assert!(i.bytes.starts_with(&[0xf0, 0x44, 0x0f]));
            *modifiers &= !(INVALID_LOCK | LOCK);
            "project-cr8"
        }
    } else {
        refused(j, label);
        if i.modifiers != j.modifiers {
            assert_eq!(i.mnemonic, "mov");
            assert!(i.bytes.starts_with(&[0xf0, 0x44, 0x0f]));
            projected.modifiers &= !(INVALID_LOCK | LOCK);
        }
        match i.mnemonic {
            _ if i.modifiers & INVALID_LOCK != 0 => "invalid-lock",
            _ if mpx_op(i).is_some() => "invalid-mpx",
            _ if mvex_options(i).is_some() => "invalid-mvex",
            _ if i.bytes[0] == 0x62 => "invalid-evex",
            _ if i.bytes[0] == 0xc4 => "invalid-amx",
            "mov" => "invalid-register",
            "montmul" => "invalid-montmul",
            _ => panic!("{label}"),
        }
    };
    if !j.available && i.bytes != j.bytes {
        invalid_bytes(i, j, label);
    }
    equivalent(&projected, j, label);
    assert_eq!(projected.modifiers, j.modifiers, "{label}");
    let output = if j.available {
        let bytes = emit(&projected, j, fields, label);
        assert_eq!(bytes, j.bytes, "{label}");
        bytes
    } else {
        Vec::new()
    };
    Report {
        kind,
        output,
        knc: false,
    }
}

// The oracle rewrites 130 unavailable rows to different, still unavailable
// encodings. Validate the specific discarded bits, in addition to the logical
// operand and constant-offset checks. No unchecked encoding API is exposed.
fn invalid_bytes(i: &Instruction<'_>, j: &Instruction<'_>, label: &str) {
    match i.mnemonic {
        "mov" => {
            let rex = match i.bytes {
                [0xf0, 0x0f, ..] | [0xf0, 0x44, 0x0f, ..] => 0x44,
                [0x4f, 0x0f, ..] | [0x66, 0x4f, 0x0f, ..] => 0x45,
                _ => panic!("{label}"),
            };
            assert_eq!(
                j.bytes.strip_prefix(&[rex]),
                Some(&i.bytes[i.bytes.len() - 3..])
            );
        }
        "montmul" => {
            let expected: &[u8] = if i.profile.mode == 32 {
                &[0x67, 0xf3, 15, 0xa6, 0xc0]
            } else {
                &[0xf3, 15, 0xa6, 0xc0]
            };
            assert_eq!(j.bytes, expected);
        }
        _ if mpx_op(i).is_some() => {
            // 67 is redundant for MPX in long mode, so removing it adds
            // one to the encoded displacement at the unchanged target.
            assert_eq!(i.bytes[0], 0x67);
            let n = j.bytes.len() - 4;
            assert_eq!(&i.bytes[1..=n], &j.bytes[..n]);
            let old = u32::from_le_bytes(i.bytes[n + 1..].try_into().unwrap());
            assert_eq!(j.bytes[n..], old.wrapping_add(1).to_le_bytes());
        }
        _ if mvex_options(i).is_some() => {
            assert_eq!(i.bytes[..3], j.bytes[..3]);
            assert_eq!(i.bytes[3] ^ 0x80, j.bytes[3]);
            assert_eq!(i.bytes[4..], j.bytes[4..]);
        }
        _ => panic!("{label}"),
    }
}
