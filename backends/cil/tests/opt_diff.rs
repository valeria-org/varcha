#![cfg(feature = "format")]
use std::collections::BTreeMap;
use std::fmt::{self, Write};
use varcha_cil::*;
use varcha_core::printing::Printer;
use varcha_core::{Flow, Profile, State, Syntax, Target};

const LOCK: &str = include_str!("../FORMS.psv");

struct CountWriter {
    text: String,
    calls: usize,
}

impl CountWriter {
    fn new() -> Self {
        Self {
            text: String::new(),
            calls: 0,
        }
    }
}

impl Write for CountWriter {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.calls += 1;
        self.text.push_str(s);
        Ok(())
    }
}

fn decode_hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn parse_lock() -> BTreeMap<(u32, u32), (Vec<u8>, &'static str)> {
    let mut lines = LOCK.lines();
    assert_eq!(lines.next().unwrap(), "profile|form|bytes|mnemonic");
    let mut out = BTreeMap::new();
    for line in lines {
        let cols: Vec<&str> = line.split('|').collect();
        let mode: u32 = cols[0].parse().unwrap();
        let form = u32::from_str_radix(cols[1], 16).unwrap();
        out.insert((mode, form), (decode_hex(cols[2]), cols[3]));
    }
    out
}

fn render_ref(i: &varcha_core::Instruction<'_>) -> String {
    let mut out = String::new();
    render(i, &mut Printer::plain(&mut out, Syntax::Default)).unwrap();
    out
}

fn check_sample(p: Profile, bytes: &[u8], ip: u64) {
    let (i, _) = decode(p, bytes, ip, State::default(), true).unwrap();
    let expected = render_ref(&i);
    let mut w = CountWriter::new();
    format(&i, Syntax::Default, &mut w).unwrap();
    assert_eq!(w.text, expected, "format mismatch for {p:?} {bytes:02x?}");
    if expected.len() <= 192 {
        assert_eq!(w.calls, 1, "expected 1 write_str for {p:?} {bytes:02x?}");
    }
    if i.code != 0x45 {
        let dec = CompactDecoder::new(p).unwrap();
        let inst = dec.decode_inst(bytes, ip, true).unwrap();
        let mut wi = CountWriter::new();
        format_inst(&inst, &mut wi).unwrap();
        assert_eq!(
            wi.text, expected,
            "format_inst mismatch for {p:?} {bytes:02x?}"
        );
        if expected.len() <= 192 {
            assert_eq!(
                wi.calls, 1,
                "expected 1 write_str in format_inst for {p:?} {bytes:02x?}"
            );
        }
    }
}

#[test]
fn locked_forms_format_and_decode_differential() {
    let lock = parse_lock();
    assert_eq!(lock.len(), 414);
    for ((mode, form), (bytes, _mnem)) in &lock {
        let raw_p = Profile::new(Target::Cil, *mode).with_options(RAW_PREFIXES);
        check_sample(raw_p, bytes, 0x1000);
        if !matches!(*form, 0xfe12..=0xfe14 | 0xfe16 | 0xfe19 | 0xfe1e) {
            let grouped_p = Profile::new(Target::Cil, *mode);
            check_sample(grouped_p, bytes, 0x1000);
        }
    }
}

#[test]
fn grouped_prefixes_and_switch_differential() {
    let samples: &[(&[u8], Profile)] = &[
        (&[0xfe, 0x12, 0x01, 0x48], DEFAULT),
        (
            &[0xfe, 0x13, 0xfe, 0x12, 0x04, 0x7b, 0x01, 0x00, 0x00, 0x04],
            DEFAULT,
        ),
        (&[0xfe, 0x14, 0x28, 0x02, 0x00, 0x00, 0x06], DEFAULT),
        (
            &[
                0xfe, 0x16, 0x03, 0x00, 0x00, 0x02, 0x6f, 0x04, 0x00, 0x00, 0x06,
            ],
            DEFAULT,
        ),
        (&[0xfe, 0x19, 0x05, 0x8f, 0x01, 0x00, 0x00, 0x02], DEFAULT),
        (&[0xfe, 0x1e, 0x8f, 0x01, 0x00, 0x00, 0x02], DEFAULT),
        (
            &[
                0xfe, 0x16, 0x03, 0x00, 0x00, 0x02, 0x28, 0x04, 0x00, 0x00, 0x06,
            ],
            DEFAULT.with_options(STATIC_VIRTUAL),
        ),
        (
            &[
                0x45, 0x02, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0xfc, 0xff, 0xff, 0xff,
            ],
            DEFAULT,
        ),
    ];
    for &(bytes, p) in samples {
        check_sample(p, bytes, 0x10);
    }
    // Check long switch (> 192 bytes formatted) flushes StackBuf cleanly.
    let mut sw = vec![0x45, 32, 0, 0, 0];
    for k in 0i32..32 {
        sw.extend((k * 4).to_le_bytes());
    }
    let (i, _) = decode(DEFAULT, &sw, 0x100, State::default(), true).unwrap();
    let mut out = String::new();
    format(&i, Syntax::Default, &mut out).unwrap();
    assert!(out.len() > 192);
    assert_eq!(out, render_ref(&i));
}

#[test]
fn single_byte_tables_match_reference() {
    for code in 0u32..=0xff {
        let Some(mnem) = name_for(DEFAULT, code) else {
            continue;
        };
        let i = instruction(code, varcha_core::Operand::None).unwrap();
        assert_eq!(i.mnemonic, mnem);
        let expected_flow = match code {
            0x2b | 0x38 | 0xdd | 0xde => Flow::Branch,
            0x2c..=0x37 | 0x39..=0x45 => Flow::Conditional,
            0x27 => Flow::Indirect,
            0x28 | 0x29 | 0x6f | 0x73 => Flow::Call,
            0x2a | 0xdc => Flow::Return,
            0x7a => Flow::Trap,
            _ => Flow::Next,
        };
        assert_eq!(i.flow, expected_flow, "flow mismatch for {code:#x}");
        #[cfg(feature = "info")]
        {
            let expected_pair = match code {
                0x00 | 1 | 0x27 | 0x2b | 0x38 | 0xdc => (Some(0), Some(0)),
                0x02..=0x09 | 0xe | 0xf | 0x11 | 0x12 | 0x14..=0x23 | 0x72 | 0x7e | 0x7f | 0xd0 => {
                    (Some(0), Some(1))
                }
                0x0a..=0x0d
                | 0x10
                | 0x13
                | 0x26
                | 0x2c
                | 0x2d
                | 0x39
                | 0x3a
                | 0x45
                | 0x7a
                | 0x80 => (Some(1), Some(0)),
                0x25 => (Some(1), Some(2)),
                0x2e..=0x37 | 0x3b..=0x44 | 0x51..=0x57 | 0x70 | 0x7d | 0x81 | 0xdf => {
                    (Some(2), Some(0))
                }
                0x46..=0x50
                | 0x65..=0x6e
                | 0x71
                | 0x74..=0x76
                | 0x79
                | 0x7b
                | 0x7c
                | 0x82..=0x8e
                | 0xa5
                | 0xb3..=0xba
                | 0xc2
                | 0xc3
                | 0xc6
                | 0xd1..=0xd5
                | 0xe0 => (Some(1), Some(1)),
                0x58..=0x64 | 0x8f..=0x9a | 0xa3 | 0xd6..=0xdb => (Some(2), Some(1)),
                0x9b..=0xa2 | 0xa4 => (Some(3), Some(0)),
                0x2a | 0xdd | 0xde => (None, Some(0)),
                0x73 => (None, Some(1)),
                _ => (None, None),
            };
            assert_eq!(
                (i.effects.pop, i.effects.push),
                expected_pair,
                "stack effect mismatch for {code:#x}"
            );
        }
    }
}
