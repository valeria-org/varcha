//! Physical fields must describe the encoded bytes even when no operand
//! values are projected. Derive expected spans from Intel address forms.
use varcha_core::{Operand, Profile};
use varcha_x86::{CompactDecoder, DEFAULT, Fields, Span, decode_fields};

fn span(offset: u8, len: u8) -> Span {
    Span { offset, len }
}

fn check(d: &CompactDecoder, code: &[u8], expected: Fields) {
    // Following bytes cannot introduce a field in a shorter instruction.
    let mut buffer = [0x93; 18];
    buffer[..code.len()].copy_from_slice(code);
    let ip = u64::MAX - 3;
    let v = d.decode(&buffer, ip, false).unwrap();
    assert_eq!(v.bytes(), code, "length {code:02x?}");
    assert_eq!(v.fields(), expected, "fields {code:02x?}");
    let mut slots = [Operand::None; 5];
    assert_eq!(v.operands_into(&mut slots), expected, "slots {code:02x?}");
    assert_eq!(v.expand_fields().1, expected, "expand {code:02x?}");
    assert_eq!(
        decode_fields(d.profile(), code, ip, true).unwrap().1,
        expected,
        "direct {code:02x?}"
    );
}

fn addresses(d: &CompactDecoder, head: &[u8], prefixes: u8, bits: u32, tail: u8) {
    for mr in 0..=u8::MAX {
        let mode = mr >> 6;
        let rm = mr & 7;
        let sib = bits != 16 && mode < 3 && rm == 4;
        for &index in if sib {
            &[0, 5, 0x24, 0x25, 0xe7][..]
        } else {
            &[0][..]
        } {
            let disp = match mode {
                3 => 0,
                2 if bits == 16 => 2,
                2 => 4,
                1 => 1,
                _ if bits == 16 => {
                    if rm == 6 {
                        2
                    } else {
                        0
                    }
                }
                _ if rm == 5 || sib && index & 7 == 5 => 4,
                _ => 0,
            };
            let at = head.len() as u8;
            let address = at + 1 + u8::from(sib);
            let imm = address + disp;
            let mut raw = [0x81; 15];
            raw[..head.len()].copy_from_slice(head);
            raw[head.len()] = mr;
            if sib {
                raw[head.len() + 1] = index;
            }
            check(
                d,
                &raw[..usize::from(imm + tail)],
                Fields {
                    prefixes: span(0, prefixes),
                    opcode: span(at - 1, 1),
                    modrm: Some(at),
                    sib: sib.then_some(at + 1),
                    displacement: (disp != 0).then_some(span(address, disp)),
                    immediate: (tail != 0).then_some(span(imm, tail)),
                    immediate2: None,
                },
            );
        }
    }
}

#[test]
fn scalar_modrm_with_independent_address_and_operand_widths() {
    for (mode, other) in [(16, 32), (32, 16), (64, 32)] {
        let d = CompactDecoder::new(Profile { mode, ..DEFAULT }).unwrap();
        for (addr, bits) in [(false, mode), (true, other)] {
            for word in [false, true] {
                let mut raw = Vec::new();
                if addr {
                    raw.push(0x67)
                }
                if word {
                    raw.push(0x66)
                }
                let n = raw.len() as u8;
                let width = if (mode == 16) ^ word { 2 } else { 4 };
                for (op, tail) in [(0x89, 0), (0x83, 1), (0x81, width)] {
                    raw.push(op);
                    addresses(&d, &raw, n, bits, tail);
                    raw.pop();
                }
            }
        }
        addresses(&d, &[0x0f, 0xaf], 0, mode, 0);
    }
}

#[test]
fn vector_prefixes_and_compressed_displacement_before_imm8() {
    let d = CompactDecoder::new(DEFAULT).unwrap();
    addresses(&d, &[0x66, 0x4f, 0x0f, 0x70], 2, 64, 1);
    addresses(&d, &[0xc5, 0xf9, 0x70], 2, 64, 1);
    addresses(&d, &[0xc4, 0x01, 0x7d, 0x70], 3, 64, 1);
    addresses(&d, &[0x62, 0xf1, 0x7d, 0x48, 0x70], 4, 64, 1);
    addresses(&d, &[0x62, 0xf1, 0x7c, 0x48, 0x58], 4, 64, 0);
    check(
        &d,
        &[0xc5, 0xf8, 0x77],
        Fields {
            prefixes: span(0, 2),
            opcode: span(2, 1),
            ..Fields::default()
        },
    );
}

#[test]
fn wide_literal_relative_and_second_immediate() {
    let d = CompactDecoder::new(DEFAULT).unwrap();
    check(
        &d,
        &[0x48, 0xb8, 0, 1, 2, 3, 4, 5, 6, 7],
        Fields {
            prefixes: span(0, 1),
            opcode: span(1, 1),
            immediate: Some(span(2, 8)),
            ..Fields::default()
        },
    );
    for mode in [16, 32, 64] {
        let d = CompactDecoder::new(Profile { mode, ..DEFAULT }).unwrap();
        let width = if mode == 16 { 2 } else { 4 };
        check(
            &d,
            &[0x0f, 0x84, 0x44, 0x33, 0x22, 0x11][..2 + usize::from(width)],
            Fields {
                opcode: span(1, 1),
                immediate: Some(span(2, width)),
                ..Fields::default()
            },
        );
        check(
            &d,
            &[0xc8, 0x34, 0x12, 4],
            Fields {
                opcode: span(0, 1),
                immediate: Some(span(1, 2)),
                immediate2: Some(span(3, 1)),
                ..Fields::default()
            },
        );
    }
}
