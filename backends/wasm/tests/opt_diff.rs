#![cfg(feature = "format")]
use std::collections::BTreeMap;
use std::fmt::{self, Write};
use varcha_core::printing::Printer;
use varcha_core::{Error, Operand, Profile, State, Syntax};
use varcha_wasm::*;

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

fn assert_matches_decode(p: Profile, bytes: &[u8], ip: u64, final_input: bool) {
    let dec = CompactDecoder::new(p).unwrap();
    let full_res = decode(p, bytes, ip, State::default(), final_input);
    let scan_res = dec.scan(bytes, ip, State::default(), 7, final_input);
    let read_res = dec.read(bytes, ip, State::default(), final_input);
    let inst_res = dec.decode_inst(bytes, ip, final_input);
    match full_res {
        Ok((i, next)) => {
            let (sum, s_next) = scan_res.unwrap();
            assert_eq!(s_next, next);
            assert_eq!(sum.position, 7);
            assert_eq!(sum.ip, i.ip);
            assert_eq!(sum.len, i.bytes.len());
            assert_eq!(sum.advance, i.advance);
            assert_eq!(sum.code, i.code);
            assert_eq!(sum.flow, i.flow);
            assert_eq!(sum.available, i.available);

            let (ci, r_next) = read_res.unwrap();
            assert_eq!(r_next, next);
            assert_eq!(ci.bytes(), i.bytes);
            assert_eq!(ci.ip(), i.ip);
            assert_eq!(ci.len(), i.bytes.len());
            assert_eq!(ci.advance(), i.advance);
            assert_eq!(ci.code(), i.code);
            assert_eq!(ci.flow(), i.flow);
            assert_eq!(ci.is_available(), i.available);
            assert_eq!(ci.mnemonic(), i.mnemonic);
            assert_eq!(ci.operands(), i.operands);

            let expected_inst = Inst::from_instruction(&i);
            match (&inst_res, &expected_inst) {
                (Ok(fast), Ok(ref_inst)) => {
                    assert_eq!(
                        fast.to_bits(),
                        ref_inst.to_bits(),
                        "bits mismatch for {p:?} {bytes:02x?}"
                    );
                    let mut w_inst = CountWriter::new();
                    format_inst(fast, &mut w_inst).unwrap();
                    let expected_text = render_ref(&i);
                    assert_eq!(
                        w_inst.text, expected_text,
                        "format_inst mismatch for {p:?} {bytes:02x?}"
                    );
                    assert_eq!(
                        w_inst.calls, 1,
                        "expected 1 write_str in format_inst for {bytes:02x?}"
                    );
                }
                (Err(e1), Err(e2)) => {
                    assert_eq!(e1, e2, "inst err mismatch for {p:?} {bytes:02x?}")
                }
                (a, b) => panic!("inst result mismatch for {p:?} {bytes:02x?}: {a:?} vs {b:?}"),
            }

            let mut w_fmt = CountWriter::new();
            format(&i, Syntax::Default, &mut w_fmt).unwrap();
            let expected_text = render_ref(&i);
            assert_eq!(
                w_fmt.text, expected_text,
                "format mismatch for {p:?} {bytes:02x?}"
            );
            if expected_text.len() <= 192 {
                assert_eq!(
                    w_fmt.calls, 1,
                    "expected 1 write_str in format for {bytes:02x?}"
                );
            }
        }
        Err(e) => {
            assert_eq!(
                scan_res.unwrap_err(),
                e,
                "scan err mismatch for {p:?} {bytes:02x?} final={final_input}"
            );
            assert_eq!(
                read_res.unwrap_err(),
                e,
                "read err mismatch for {p:?} {bytes:02x?} final={final_input}"
            );
            assert_eq!(
                inst_res.unwrap_err(),
                e,
                "inst err mismatch for {p:?} {bytes:02x?} final={final_input}"
            );
        }
    }
}

#[test]
fn locked_forms_differential_and_single_write() {
    let lock = parse_lock();
    assert_eq!(lock.len(), 566);
    let profiles = [
        MVP,
        DEFAULT,
        DEFAULT.with_options(opt::EXCEPTIONS),
        DEFAULT.with_options(opt::FUNCTION_REFERENCES),
        DEFAULT.with_options(opt::FUNCTION_REFERENCES | opt::GC),
        DEFAULT.with_options(opt::MASK),
    ];
    for ((_mode, _form), (bytes, _mnem)) in &lock {
        for p in profiles {
            assert_matches_decode(p, bytes, 0x100, true);
            for cut in 0..bytes.len() {
                assert_matches_decode(p, &bytes[..cut], 0x100, false);
                assert_matches_decode(p, &bytes[..cut], 0x100, true);
            }
        }
    }
}

#[test]
fn edge_cases_and_invalid_inputs_differential() {
    let full = DEFAULT.with_options(opt::MASK);
    let exc_only = DEFAULT.with_options(opt::EXCEPTIONS);
    let fref = DEFAULT.with_options(opt::FUNCTION_REFERENCES);
    let gc = DEFAULT.with_options(opt::FUNCTION_REFERENCES | opt::GC);
    let cases: &[&[u8]] = &[
        // All single-byte invalid/reserved edge inputs and special cases.
        &[0x06],
        &[0x07],
        &[0x09],
        &[0xc5],
        &[0xff],
        // Block/loop/if with signed, multi-byte positive index, ref types, invalid negative overlong.
        &[0x02, 0x40],
        &[0x02, 0x7f],
        &[0x03, 0x6c],
        &[0x04, 0x69],
        &[0x02, 0x80, 0x00],
        &[0x02, 0xc0, 0x7f],
        &[0x02, 0x63, 0x69],
        &[0x02, 0x64, 0x70],
        &[0x02, 0x63, 0x01],
        &[0x02, 0x63, 0x80, 0x00],
        // try_table variants.
        &[0x1f, 0x40, 0x00],
        &[0x1f, 0x63, 0x69, 0x02, 0x00, 0x01, 0x00, 0x03, 0x02],
        &[0x1f, 0x40, 0x01, 0x04, 0x00],
        // br_table variants.
        &[0x0e, 0x00, 0x00],
        &[0x0e, 0x03, 0x01, 0x02, 0x03, 0x04],
        &[0x0e, 0x01, 0x80],
        // call_indirect / return_call_indirect reserved byte checks.
        &[0x11, 0x00, 0x00],
        &[0x11, 0x00, 0x01],
        &[0x13, 0x00, 0x02],
        // select typed vectors (0, 1, 2, ref, invalid).
        &[0x1c, 0x00],
        &[0x1c, 0x01, 0x7f],
        &[0x1c, 0x01, 0x63, 0x70],
        &[0x1c, 0x01, 0x63, 0x69],
        &[0x1c, 0x02, 0x7f, 0x7e],
        &[0x1c, 0x01, 0x55],
        // memarg alignment / multi-memory / memory64 / overlong padding (> 27 B).
        &[0x28, 0x02, 0x00],
        &[0x28, 0x42, 0x01, 0x00],
        &[0x28, 0x80, 0x01, 0x00],
        &[0x28, 0x00, 0x80, 0x80, 0x80, 0x80, 0x10],
        &[0x28, 0x00, 0x80, 0x80, 0x80, 0x80, 0x00],
        &[0x3f, 0x00],
        &[0x3f, 0x01],
        &[0x40, 0x02],
        // ref.null heap types.
        &[0xd0, 0x70],
        &[0xd0, 0x6f],
        &[0xd0, 0x6e],
        &[0xd0, 0x69],
        &[0xd0, 0x74],
        &[0xd0, 0x73],
        &[0xd0, 0x72],
        &[0xd0, 0x00],
        &[0xd0, 0x80, 0x00],
        &[0xd0, 0xc0, 0x7f],
        &[0xd0, 0x7f],
        // i32/i64/f32/f64 consts.
        &[0x41, 0x7f],
        &[0x41, 0x80, 0x80, 0x80, 0x80, 0x78],
        &[0x41, 0x80, 0x80, 0x80, 0x80, 0x08],
        &[
            0x42, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00,
        ],
        &[
            0x42, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01,
        ],
        &[0x43, 0x00, 0x00, 0x80, 0x3f],
        &[0x44, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf0, 0x3f],
        // 0xfc reserved/out-of-range.
        &[0xfc, 0x08, 0x00, 0x01],
        &[0xfc, 0x0a, 0x01, 0x00],
        &[0xfc, 0x0b, 0x01],
        &[0xfc, 0x12],
        // 0xfd lane/shuffle/align/padded > 27 B.
        &[0xfd, 0x15, 0x10],
        &[
            0xfd, 0x0d, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 32,
        ],
        &[0xfd, 0x00, 0x05, 0x00],
        &[0xfd, 0x54, 0x00, 0x00, 0x10],
        &[
            0xfd, 0x80, 0x80, 0x80, 0x80, 0x54, 0x40, 0x80, 0x80, 0x80, 0x80, 0x00, 0x80, 0x80,
            0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00, 0x00,
        ],
        // Wait: padded valid > 27 bytes.
        &[
            0xfd, 0x80, 0x80, 0x80, 0x80, 0x00, 0xc4, 0x80, 0x80, 0x80, 0x00, 0x80, 0x80, 0x80,
            0x80, 0x00, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00, 0x00, 0x00,
        ],
        // 0xfe alignment / fence byte.
        &[0xfe, 0x03, 0x00],
        &[0xfe, 0x03, 0x01],
        &[0xfe, 0x10, 0x01, 0x00],
        &[0xfe, 0x10, 0x02, 0x00],
        &[0xfe, 0x10, 0x42, 0x01, 0x00],
        // 0xfb GC branch flags & unknown sub.
        &[0xfb, 0x18, 0x04, 0x00, 0x6e, 0x6d],
        &[0xfb, 0x18, 0x03, 0x00, 0x6e, 0x6d],
        &[0xfb, 0x1f],
    ];
    for p in [MVP, DEFAULT, exc_only, fref, gc, full] {
        for &bytes in cases {
            assert_matches_decode(p, bytes, 0x20, true);
            assert_matches_decode(p, bytes, 0x20, false);
        }
    }
    // Check long br_table (> 192 bytes formatted) flushes StackBuf accurately.
    let mut br = vec![0x0e, 80];
    br.extend(0u8..80);
    br.push(0);
    let (i, _) = decode(DEFAULT, &br, 0, State::default(), true).unwrap();
    let mut out = String::new();
    format(&i, Syntax::Default, &mut out).unwrap();
    assert!(out.len() > 192);
    assert_eq!(out, render_ref(&i));
    assert_eq!(
        CompactDecoder::new(DEFAULT)
            .unwrap()
            .decode_inst(&br, 0, true),
        Err(Error::Unsupported)
    );
    // Check ref-block Inst format_inst.
    let (ri, _) = decode(gc, &[0x02, 0x63, 0x6e], 0, State::default(), true).unwrap();
    let inst = CompactDecoder::new(gc)
        .unwrap()
        .decode_inst(&[0x02, 0x63, 0x6e], 0, true)
        .unwrap();
    let mut s = String::new();
    format_inst(&inst, &mut s).unwrap();
    assert_eq!(s, render_ref(&ri));
    let _ = Operand::None;
}

#[test]
fn single_byte_tables_match_reference() {
    let profiles = [
        MVP,
        DEFAULT,
        DEFAULT.with_options(opt::EXCEPTIONS),
        DEFAULT.with_options(opt::TAIL_CALL),
        DEFAULT.with_options(opt::FUNCTION_REFERENCES),
        DEFAULT.with_options(opt::FUNCTION_REFERENCES | opt::TAIL_CALL),
        DEFAULT.with_options(opt::FUNCTION_REFERENCES | opt::GC),
        DEFAULT.with_options(opt::MASK),
    ];
    for c in 0u32..=0xff {
        let m = name(c);
        if m.is_none() {
            continue;
        }
        for p in profiles {
            let i = instruction(p, c, &[]).unwrap();
            let expected_avail = if p.mode == 1 {
                !matches!(c, 8 | 10 | 0x12..=0x15 | 0x1c | 0x1f | 0x25 | 0x26 | 0xc0..)
            } else {
                match c {
                    8 | 10 | 0x1f => p.options & opt::EXCEPTIONS != 0,
                    0xd3 => p.options & opt::GC != 0,
                    0x12 | 0x13 => p.options & opt::TAIL_CALL != 0,
                    0x14 | 0xd4..=0xd6 => p.options & opt::FUNCTION_REFERENCES != 0,
                    0x15 => {
                        p.options & (opt::FUNCTION_REFERENCES | opt::TAIL_CALL)
                            == opt::FUNCTION_REFERENCES | opt::TAIL_CALL
                    }
                    _ => true,
                }
            };
            assert_eq!(
                i.available, expected_avail,
                "avail mismatch for {c:#x} {p:?}"
            );
        }
    }
}
