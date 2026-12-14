//! Development only. Compare validated compact byte spans without executing input.
use archived_x86 as old;
use current_x86 as new;
use std::{env, fs, hint::black_box, path::Path, time::Instant};

macro_rules! readers {
    ($module:ident, $engine:ident) => {
        mod $module {
            use super::*;
            use $engine::{CompactDecoder, CompactInstruction};

            #[inline(never)]
            pub(super) fn decode(d: &CompactDecoder, data: &[u8]) -> u64 {
                let mut at = 0;
                let mut sum = 0u64;
                while at < data.len() {
                    let i = d.decode(&data[at..], at as u64, true).unwrap();
                    black_box(&i.fields());
                    at += i.len();
                    sum = sum.wrapping_add(at as u64 ^ u64::from(i.code()));
                }
                sum
            }

            #[inline(never)]
            pub(super) fn retained(views: &[CompactInstruction<'_>]) -> u64 {
                let mut sum = 0u64;
                for i in views {
                    black_box(&i.fields());
                    sum = sum.wrapping_add((i.ip() + i.len() as u64) ^ u64::from(i.code()));
                }
                sum
            }
        }
    };
}
readers!(before, old);
readers!(after, new);

macro_rules! spans {
    ($f:expr) => {{
        let f = $f;
        (
            (f.prefixes.offset, f.prefixes.len),
            (f.opcode.offset, f.opcode.len),
            f.modrm,
            f.sib,
            [f.displacement, f.immediate, f.immediate2]
                .map(|s| s.map(|x| (usize::from(x.offset), usize::from(x.len)))),
        )
    }};
}

struct Case {
    name: String,
    mode: u32,
    data: Vec<u8>,
    count: usize,
    sum: u64,
}

impl Case {
    fn check(path: &Path, mode: u32, lengths: Option<&Path>) -> Self {
        let data = fs::read(path).unwrap();
        let widths = lengths.map(|s| fs::read(s).unwrap());
        let name = path.file_stem().unwrap().to_str().unwrap().to_owned();
        assert!(!data.is_empty());
        let old_p = archived_core::Profile {
            mode,
            ..old::DEFAULT
        };
        let new_p = current_core::Profile {
            mode,
            ..new::DEFAULT
        };
        let a = old::CompactDecoder::new(old_p).unwrap();
        let b = new::CompactDecoder::new(new_p).unwrap();
        let mut ice = iced::Decoder::new(mode, &data, iced::DecoderOptions::NONE);
        let mut count = 0;
        let mut sum = 0u64;
        while ice.can_decode() {
            let at = ice.position();
            let x = ice.decode();
            assert!(!x.is_invalid(), "{name} at {at:#x}");
            let end = ice.position();
            if let Some(widths) = &widths {
                assert_eq!(end - at, usize::from(widths[count]), "{name} at {at:#x}");
            }
            let source = &data[at..];
            let av = a.decode(source, at as u64, true).unwrap();
            let bv = b.decode(source, at as u64, true).unwrap();
            assert!(av.is_available() && bv.is_available());
            assert_eq!(av.bytes(), &data[at..end]);
            assert_eq!(bv.bytes(), av.bytes());
            assert_eq!(av.code(), bv.code());
            let af = av.fields();
            let bf = bv.fields();
            assert_eq!(
                af,
                old::decode_fields(old_p, source, at as u64, true)
                    .unwrap()
                    .1
            );
            assert_eq!(
                bf,
                new::decode_fields(new_p, source, at as u64, true)
                    .unwrap()
                    .1
            );
            assert_eq!(spans!(af), spans!(bf), "{name} at {at:#x}");
            let o = ice.get_constant_offsets(&x);
            let field = |start, width| (width != 0).then_some((start, width));
            assert_eq!(
                spans!(bf).4,
                [
                    field(o.displacement_offset(), o.displacement_size()),
                    field(o.immediate_offset(), o.immediate_size()),
                    field(o.immediate_offset2(), o.immediate_size2()),
                ],
                "{name} at {at:#x}"
            );
            sum = sum.wrapping_add(end as u64 ^ u64::from(av.code()));
            count += 1;
        }
        assert_eq!(ice.position(), data.len());
        if let Some(widths) = &widths {
            assert_eq!(widths.len(), count);
        }
        Self {
            name,
            mode,
            data,
            count,
            sum,
        }
    }

    fn measure(&self, rounds: usize, minimum: usize) {
        let Self {
            name,
            mode,
            data,
            count,
            sum,
        } = self;
        let a = old::CompactDecoder::new(archived_core::Profile {
            mode: *mode,
            ..old::DEFAULT
        })
        .unwrap();
        let b = new::CompactDecoder::new(current_core::Profile {
            mode: *mode,
            ..new::DEFAULT
        })
        .unwrap();
        let mut first = Vec::with_capacity(*count);
        let mut second = Vec::with_capacity(*count);
        let mut at = 0;
        while at < data.len() {
            let x = a.decode(&data[at..], at as u64, true).unwrap();
            let y = b.decode(&data[at..], at as u64, true).unwrap();
            assert_eq!(x.len(), y.len());
            at += x.len();
            first.push(x);
            second.push(y);
        }
        assert_eq!(first.len(), *count);
        let passes = minimum.div_ceil(*count);
        let mut samples = Vec::new();
        // One verification pass, then rotate each entry through every slot.
        for r in 0..=rounds {
            for slot in 0..4 {
                let lane = (r + slot) % 4;
                let start = Instant::now();
                macro_rules! time {
                    ($expr:expr) => {
                        for _ in 0..if r == 0 { 1 } else { passes } {
                            assert_eq!($expr, *sum);
                        }
                    };
                }
                match lane {
                    0 => time!(before::decode(black_box(&a), black_box(data))),
                    1 => time!(after::decode(black_box(&b), black_box(data))),
                    2 => time!(before::retained(black_box(&first))),
                    _ => time!(after::retained(black_box(&second))),
                }
                let ns = start.elapsed().as_nanos();
                if r != 0 {
                    samples.push((lane, r - 1, slot, ns));
                }
            }
        }
        for (lane, r, slot, ns) in samples {
            let stage = if lane < 2 { "decode" } else { "retained" };
            let revision = if lane % 2 == 0 { "before" } else { "after" };
            println!("{name},{mode},{stage},{revision},{r},{slot},{count},{sum},{passes},{ns}");
        }
    }
}

fn main() {
    let args: Vec<_> = env::args().skip(1).collect();
    let rounds: usize = args[0].parse().unwrap();
    let minimum: usize = args[1].parse().unwrap();
    assert!(rounds.is_multiple_of(4) && minimum > 0 && args.len() >= 5);
    let mut cases = Vec::new();
    if args[2] != "-" {
        let folder = Path::new(&args[2]);
        for mode in [16, 32] {
            for kind in ["address", "arithmetic", "branch", "compiler", "floating"] {
                let path = folder.join(format!("{kind}{mode}.bin"));
                let widths = path.with_extension("widths");
                let fixture = matches!(kind, "address" | "arithmetic" | "branch");
                cases.push(Case::check(
                    &path,
                    mode,
                    fixture.then_some(widths.as_path()),
                ));
            }
        }
    }
    let (pairs, remainder) = args[3..].as_chunks::<2>();
    assert!(remainder.is_empty());
    for pair in pairs {
        cases.push(Case::check(
            Path::new(&pair[0]),
            64,
            Some(Path::new(&pair[1])),
        ));
    }
    println!("stream,mode,stage,revision,round,slot,count,checksum,passes,elapsed_ns");
    for case in cases {
        case.measure(rounds, minimum);
    }
}
