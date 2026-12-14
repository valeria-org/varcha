//! Paired x86 expansion and stream output consumers. Each view is
//! retained across multiple passes in the two expansion measurements.
use std::{env, fs, hint::black_box, path::Path, time::Instant};

#[derive(Clone, Copy, Debug)]
enum Stage {
    Raw,
    RawFields,
    Full,
    Reuse,
    Expand,
    ExpandFields,
    Compact,
}
use Stage::*;

fn contribution(pos: usize, code: u32, available: bool) -> u64 {
    (pos as u64 ^ u64::from(code)) + u64::from(available)
}

struct Input {
    name: String,
    profile: &'static str,
    bytes: Vec<u8>,
    widths: Vec<u8>,
}

type Counts = (usize, u64);
macro_rules! revision {
    ($name:ident, $lib:ident) => {
        mod $name {
            use super::*;
            use $lib::{Decoder, Instruction, Profile, State, x86 as x};

            fn profile(input: &Input) -> Profile {
                match input.profile {
                    "default" => x::DEFAULT,
                    id => x::processor(id).unwrap().profile(64).unwrap(),
                }
            }

            // Complete record equality, cursor commits and overwrite of a
            // previously occupied slot are checked outside the timed region.
            pub fn verify(input: &Input) -> Counts {
                let p = profile(input);
                let mut stream = Decoder::new(p, &input.bytes).unwrap();
                let mut reuse = stream.clone();
                let mut slot = Instruction::new(p, u64::MAX, &[0], u32::MAX, "previous");
                let reader = x::CompactDecoder::new(p).unwrap();
                let mut sum = 0u64;
                let mut pos = 0;
                for &width in &input.widths {
                    let bytes = &input.bytes[pos..];
                    let ip = pos as u64;
                    let origin = stream.checkpoint();
                    let (i, f) = x::decode_fields(p, bytes, ip, true).unwrap();
                    let state = State { a: ip, b: !ip };
                    assert_eq!(x::decode(p, bytes, ip, state, true), Ok((i, state)));
                    assert_eq!(i.bytes.len(), width as usize);
                    let compact = reader.decode(bytes, ip, true).unwrap();
                    assert_eq!(compact.expand(), i);
                    assert_eq!(compact.expand_fields(), (i, f));
                    let full = stream.try_decode().unwrap().unwrap();
                    assert_eq!(full.origin(), origin);
                    assert_eq!(full.edit(), i);
                    assert!(reuse.decode_into(&mut slot).unwrap());
                    assert_eq!(reuse.checkpoint(), stream.checkpoint());
                    assert_eq!(slot, i);
                    assert_eq!(slot.bytes.as_ptr(), bytes.as_ptr());
                    pos += width as usize;
                    sum = sum.wrapping_add(contribution(pos, i.code, i.available));
                }
                let last = slot;
                assert_eq!(reuse.decode_into(&mut slot), Ok(false));
                assert_eq!(last, slot);
                assert!(stream.try_decode().unwrap().is_none());
                assert_eq!(pos, input.bytes.len());
                (input.widths.len(), sum)
            }

            #[inline(never)]
            fn pass(
                stage: Stage,
                decoder: &x::CompactDecoder,
                data: &[u8],
                views: &[x::CompactInstruction<'_>],
            ) -> Counts {
                let mut pos = 0;
                let mut sum = 0u64;
                let mut n = 0;
                let p = decoder.profile();
                macro_rules! consume {
                    ($value:expr, $len:expr, $code:expr, $available:expr) => {{
                        black_box(&$value);
                        n += 1;
                        pos += $len;
                        sum = sum.wrapping_add(contribution(pos, $code, $available));
                    }};
                }
                match stage {
                    Raw => {
                        while pos < data.len() {
                            let (i, _) =
                                x::decode(p, &data[pos..], pos as u64, State::default(), true)
                                    .unwrap();
                            consume!(i, i.bytes.len(), i.code, i.available);
                        }
                    }
                    RawFields => {
                        while pos < data.len() {
                            let pair = x::decode_fields(p, &data[pos..], pos as u64, true).unwrap();
                            consume!(pair, pair.0.bytes.len(), pair.0.code, pair.0.available);
                        }
                    }
                    Full => {
                        let mut stream = Decoder::new(p, data).unwrap();
                        while let Some(i) = stream.try_decode().unwrap() {
                            consume!(i, i.bytes.len(), i.code, i.available);
                        }
                    }
                    Reuse => {
                        let mut stream = Decoder::new(p, data).unwrap();
                        let mut slot = Instruction::new(p, 0, &[], 0, "");
                        while stream.decode_into(&mut slot).unwrap() {
                            consume!(slot, slot.bytes.len(), slot.code, slot.available);
                        }
                    }
                    Expand => {
                        for view in views {
                            let i = view.expand();
                            consume!(i, i.bytes.len(), i.code, i.available);
                        }
                    }
                    ExpandFields => {
                        for view in views {
                            let pair = view.expand_fields();
                            consume!(pair, pair.0.bytes.len(), pair.0.code, pair.0.available);
                        }
                    }
                    Compact => {
                        while pos < data.len() {
                            let i = decoder.decode(&data[pos..], pos as u64, true).unwrap();
                            consume!(i, i.len(), i.code(), i.is_available());
                        }
                    }
                }
                (n, sum)
            }

            pub fn run(
                input: &Input,
                expected: Counts,
                stage: Stage,
                round: usize,
                minimum: usize,
            ) {
                let decoder = x::CompactDecoder::new(profile(input)).unwrap();
                let mut views = Vec::new();
                if matches!(stage, Expand | ExpandFields) {
                    let mut pos = 0;
                    while pos < input.bytes.len() {
                        let view = decoder
                            .decode(&input.bytes[pos..], pos as u64, true)
                            .unwrap();
                        pos += view.len();
                        views.push(view);
                    }
                }
                let data = &input.bytes;
                assert_eq!(pass(stage, &decoder, data, &views), expected);
                let (n, sum) = expected;
                let passes = minimum.div_ceil(n);
                let mut check = 0u64;
                let start = Instant::now();
                for _ in 0..passes {
                    let result = black_box(pass(
                        stage,
                        black_box(&decoder),
                        black_box(data),
                        black_box(&views),
                    ));
                    check = check.wrapping_add(result.1);
                }
                let ns = start.elapsed().as_nanos();
                assert_eq!(check, sum.wrapping_mul(passes as u64));
                let name = stringify!($name);
                let value = ns as f64 / (n * passes) as f64;
                println!(
                    "{},{},{stage:?},{name},{round},{n},{sum},{passes},{ns},{value:.4}",
                    input.name, input.profile
                );
            }
        }
    };
}

revision!(before, archived_stream);
revision!(after, current_stream);

fn main() {
    let args: Vec<_> = env::args().skip(1).collect();
    assert!(args.len() >= 4 && args.len().is_multiple_of(2));
    let rounds: usize = args[0].parse().unwrap();
    let minimum: usize = args[1].parse().unwrap();
    let mut inputs = Vec::new();
    for pair in args[2..].chunks_exact(2) {
        let name = Path::new(&pair[0]).file_stem().unwrap().to_str().unwrap();
        let data = fs::read(&pair[0]).unwrap();
        let widths = fs::read(&pair[1]).unwrap();
        assert!(!data.is_empty() && widths.iter().all(|w| (1..=15).contains(w)));
        for profile in ["default", "intel-i9-13900-p", "amd-ryzen-9-3900x"] {
            let input = Input {
                name: name.to_string(),
                profile,
                bytes: data.clone(),
                widths: widths.clone(),
            };
            let expected = before::verify(&input);
            assert_eq!(after::verify(&input), expected);
            if profile == "default" || name == "backend" {
                inputs.push((input, expected));
            }
        }
    }
    println!(
        "stream,profile,stage,revision,round,instructions,checksum,passes,elapsed_ns,ns_per_instruction"
    );
    let stages = [Raw, RawFields, Full, Reuse, Expand, ExpandFields, Compact];
    for round in 0..rounds {
        for j in 0..inputs.len() {
            let (input, expected) = &inputs[(j + round) % inputs.len()];
            for k in 0..stages.len() {
                let stage = stages[(k + round) % stages.len()];
                let mut sides = [before::run, after::run];
                if matches!(round % 4, 1 | 2) {
                    sides.reverse();
                }
                for side in sides {
                    side(input, *expected, stage, round, minimum);
                }
            }
        }
    }
}
