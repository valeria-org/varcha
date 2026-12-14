//! Development-only runner for compare_revision.py --references.
//! Build a single process containing both revisions and the pinned engines.
//! Check the exact input and physical constants before enabling the clock.
#[path = "fast-vector/masks.rs"]
mod masks;

use archived_x86 as original;
use current_x86 as current;
use std::{collections::BTreeSet, env, fs, hint::black_box, time::Instant};
use yaxpeax_arch::{Decoder as _, Reader, U8Reader};
use yaxpeax_x86::long_mode::InstDecoder;

#[derive(Clone, Copy, Debug)]
enum Engine {
    Archived,
    Full,
    Compact,
    Expand,
    Summary,
    Iced,
    Yaxpeax,
}
use Engine::*;
const ENGINES: [Engine; 7] = [Archived, Full, Compact, Expand, Summary, Iced, Yaxpeax];

impl Engine {
    // All engines get exactly [start,end), with no lookahead padding or
    // external lengths available to the decoder. Consume every boundary.
    #[inline]
    fn walk<const EXPOSE: bool>(self, code: &[u8], mut emit: impl FnMut(usize, u32)) {
        let mut at = 0;
        match self {
            Archived => {
                while at < code.len() {
                    let (i, _) =
                        original::decode_fields(original::DEFAULT, &code[at..], at as u64, true)
                            .unwrap();
                    assert!(i.available);
                    at += i.bytes.len();
                    if EXPOSE {
                        black_box(&i);
                    }
                    emit(at, i.code);
                }
            }
            Full => {
                while at < code.len() {
                    let (i, _) =
                        current::decode_fields(current::DEFAULT, &code[at..], at as u64, true)
                            .unwrap();
                    assert!(i.available);
                    at += i.bytes.len();
                    if EXPOSE {
                        black_box(&i);
                    }
                    emit(at, i.code);
                }
            }
            Compact => {
                let d = current::CompactDecoder::new(current::DEFAULT).unwrap();
                while at < code.len() {
                    let i = d.decode(&code[at..], at as u64, true).unwrap();
                    assert!(i.is_available());
                    at += i.len();
                    if EXPOSE {
                        black_box(&i);
                    }
                    emit(at, i.code());
                }
            }
            Expand => {
                let d = current::CompactDecoder::new(current::DEFAULT).unwrap();
                while at < code.len() {
                    let i = d.decode(&code[at..], at as u64, true).unwrap().expand();
                    assert!(i.available);
                    at += i.bytes.len();
                    if EXPOSE {
                        black_box(&i);
                    }
                    emit(at, i.code);
                }
            }
            Summary => {
                let d = current::CompactDecoder::new(current::DEFAULT).unwrap();
                while at < code.len() {
                    let i = d.summary_at(&code[at..], at as u64, at, true).unwrap();
                    assert!(i.available);
                    at += i.len;
                    if EXPOSE {
                        black_box(&i);
                    }
                    emit(at, i.code);
                }
            }
            Iced => {
                let mut d = iced::Decoder::new(64, code, iced::DecoderOptions::NONE);
                while d.can_decode() {
                    let i = d.decode();
                    assert!(!i.is_invalid());
                    if EXPOSE {
                        black_box(&i);
                    }
                    emit(d.position(), i.code() as u32);
                }
            }
            Yaxpeax => {
                let d = InstDecoder::default();
                let mut reader = U8Reader::new(code);
                while at < code.len() {
                    let i = d.decode(&mut reader).unwrap();
                    at = Reader::<u64, u8>::total_offset(&mut reader) as usize;
                    if EXPOSE {
                        black_box(&i);
                    }
                    emit(at, i.opcode() as u32);
                }
            }
        }
    }

    fn sample<const EXPOSE: bool>(self, stream: &Stream, passes: usize) -> f64 {
        let mut sum = 0u64;
        let mut n = 0;
        let start = Instant::now();
        for _ in 0..passes {
            self.walk::<EXPOSE>(black_box(&stream.code), |end, id| {
                sum = sum.wrapping_add(end as u64 ^ u64::from(id));
                n += 1;
            });
        }
        black_box(sum);
        let ns = start.elapsed().as_nanos();
        assert_eq!(n, passes * stream.widths.len());
        ns as f64 / n as f64
    }
}

struct Stream {
    name: String,
    code: Vec<u8>,
    widths: Vec<u8>,
}

impl Stream {
    fn check(&self, engines: &[Engine]) -> [usize; 3] {
        let name = &self.name;
        let code = &self.code;
        assert!(!self.widths.is_empty() && self.widths.iter().all(|n| (1..=15).contains(n)));
        assert_eq!(
            self.widths.iter().map(|n| usize::from(*n)).sum::<usize>(),
            code.len()
        );
        for &engine in engines {
            let mut start = 0;
            let mut widths = self.widths.iter();
            engine.walk::<true>(code, |end, _| {
                let expected = usize::from(*widths.next().expect("too many records"));
                assert_eq!(end, start + expected, "{name} {engine:?} at {start:#x}");
                start = end;
            });
            assert_eq!(start, code.len());
            assert!(widths.next().is_none());
        }
        // Physical offsets are independent of syntax, form IDs and branch
        // target conventions. A missing field is distinct from offset zero.
        let mut ice = iced::Decoder::new(64, code, iced::DecoderOptions::NONE);
        let compact = current::CompactDecoder::new(current::DEFAULT).unwrap();
        let mut forms = BTreeSet::new();
        let mut locks = 0;
        let mut constants = [0; 3];
        for &width in &self.widths {
            let at = ice.position();
            let bytes = &code[at..at + usize::from(width)];
            let ice_i = ice.decode();
            assert!(!ice_i.is_invalid() && ice_i.len() == bytes.len());
            forms.insert(ice_i.code() as u32);
            locks += usize::from(ice_i.has_lock_prefix());
            let c = ice.get_constant_offsets(&ice_i);
            let span = |offset, size| (size != 0).then_some((offset, size));
            let expected = [
                span(c.displacement_offset(), c.displacement_size()),
                span(c.immediate_offset(), c.immediate_size()),
                span(c.immediate_offset2(), c.immediate_size2()),
            ];
            for (counter, value) in constants.iter_mut().zip(expected) {
                *counter += usize::from(value.is_some());
            }
            let (_, a) =
                original::decode_fields(original::DEFAULT, bytes, at as u64, true).unwrap();
            let (i, b) = current::decode_fields(current::DEFAULT, bytes, at as u64, true).unwrap();
            let view = compact.decode(bytes, at as u64, true).unwrap();
            assert_eq!(
                view.expand_fields(),
                (i, b),
                "{name} at {at:#x} {bytes:02x?}"
            );
            assert_eq!(view.fields(), b, "{name} at {at:#x} {bytes:02x?}");
            let archived = [a.displacement, a.immediate, a.immediate2]
                .map(|s| s.map(|s| (usize::from(s.offset), usize::from(s.len))));
            let current = [b.displacement, b.immediate, b.immediate2]
                .map(|s| s.map(|s| (usize::from(s.offset), usize::from(s.len))));
            assert_eq!(
                archived, expected,
                "archived spans {name} at {at:#x} {bytes:02x?}"
            );
            assert_eq!(
                current, expected,
                "current spans {name} at {at:#x} {bytes:02x?}"
            );
        }
        println!(
            "Checked {name}, {} bytes, {} instructions, {} iced codes, {locks} LOCK, [disp, imm1, imm2] {constants:?}",
            code.len(),
            self.widths.len(),
            forms.len()
        );
        constants
    }

    fn time(&self, cycles: usize, engines: &[Engine]) {
        // Each cycle visits every engine in every position under both
        // consumers. Reverse lane order on alternate rotations.
        let passes = 131_072usize.div_ceil(self.widths.len());
        let mut samples: [[Vec<f64>; ENGINES.len()]; 2] = Default::default();
        for round in 0..cycles * engines.len() {
            for lane in 0..2 {
                let mode = (round + lane) % 2;
                for i in 0..engines.len() {
                    let idx = (round + i) % engines.len();
                    let ns = if mode == 0 {
                        engines[idx].sample::<false>(self, passes)
                    } else {
                        engines[idx].sample::<true>(self, passes)
                    };
                    samples[mode][idx].push(ns);
                }
            }
        }
        for (mode, rows) in ["id", "record"].into_iter().zip(samples) {
            for (engine, mut row) in engines.iter().zip(rows) {
                let n = row.len();
                // Retain order for drift and outlier checks. Keep all I/O
                // outside the timing loops, including these raw samples.
                println!("Samples {:?} {mode} {engine:?} {row:?}", self.name);
                row.sort_by(f64::total_cmp);
                let median = (row[(n - 1) / 2] + row[n / 2]) * 0.5;
                println!(
                    "Time {:?} {mode} {engine:?} {passes} passes, {n} samples, ns/insn min {:.2}, median {median:.2}, max {:.2}",
                    self.name,
                    row[0],
                    row[n - 1]
                );
            }
        }
    }
}

// Short hand-counted control, kept outside of all timed streams. Includes
// a second immediate, IP-relative memory before a trailing immediate,
// a signed displacement, a 15-byte NOP and both VEX and EVEX.
fn controls() {
    let instructions: &[&[u8]] = &[
        &[0xc8, 0x34, 0x12, 0x05],                                     // enter
        &[0x48, 0x83, 0x05, 0xfe, 0xff, 0xff, 0xff, 0x80],             // add
        &[0xf0, 0xff, 0x4f, 0x08],                                     // lock dec
        &[0x48, 0xb8, 0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe], // movabs
        &[
            0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x2e, 0x0f, 0x1f, 0x84, 0, 0, 0, 0, 0,
        ],
        &[0x48, 0x8b, 0x04, 0x6d, 0x44, 0x33, 0x22, 0x11], // SIB, no base
        &[0xc5, 0xf8, 0x58, 0xc3],
        &[0x62, 0xf1, 0x7c, 0x48, 0x58, 0xc1],
    ];
    let control = Stream {
        name: "fixed control".into(),
        code: instructions.concat(),
        widths: instructions.iter().map(|b| b.len() as u8).collect(),
    };
    assert_eq!(control.check(&ENGINES), [4, 3, 1]);
}

fn main() {
    controls();
    let cycles: usize = env::args_os()
        .nth(1)
        .unwrap()
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    let args: Vec<_> = env::args_os().skip(2).collect();
    let masks = args.first().is_some_and(|s| s == "--cpp512-mask-controls");
    let args = &args[usize::from(masks)..];
    assert!(!args.is_empty() && args.len().is_multiple_of(2));
    let streams: Vec<_> = args
        .chunks_exact(2)
        .map(|p| Stream {
            name: p[0].to_string_lossy().into_owned(),
            code: fs::read(&p[0]).unwrap(),
            widths: fs::read(&p[1]).unwrap(),
        })
        .collect();
    let control =
        |stream: &Stream| masks && std::path::Path::new(&stream.name).ends_with("cpp512.bin");
    assert_eq!(
        streams.iter().filter(|s| control(s)).count(),
        usize::from(masks)
    );
    let engines = |s: &Stream| {
        if control(s) {
            assert!(matches!(ENGINES.last(), Some(Yaxpeax)));
            &ENGINES[..ENGINES.len() - 1]
        } else {
            &ENGINES[..]
        }
    };
    for stream in &streams {
        if control(stream) {
            masks::check(&stream.code, &stream.widths);
        }
        stream.check(engines(stream));
    }
    if cycles > 0 {
        for stream in &streams {
            stream.time(cycles, engines(stream));
        }
    }
}
