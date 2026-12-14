//! End-to-end deferred x86 projections. The same loop is instantiated for
//! both backend snapshots. No boundary hints enter the timed code.
use std::{env, fs, hint::black_box, path::Path, time::Instant};

#[derive(Clone, Copy, Debug)]
enum Stage {
    Summary,
    Compact,
    Mnemonic,
    Operands,
    Fields,
    Expand,
    ExpandFields,
    Direct,
}
use Stage::*;
const STAGES: [Stage; 8] = [
    Summary,
    Compact,
    Mnemonic,
    Operands,
    Fields,
    Expand,
    ExpandFields,
    Direct,
];

#[derive(Debug)]
struct Input {
    name: String,
    data: Vec<u8>,
    counts: (usize, u64),
}

macro_rules! revision {
    ($name:ident,$lib:ident,$core:ident) => {
        mod $name {
            use super::*;
            use $core::State;
            use $lib as x;

            pub fn verify(data: &[u8], widths: &[u8], profile: &str) -> (usize, u64) {
                let p = if profile == "default" {
                    x::DEFAULT
                } else {
                    x::processor(profile).unwrap().profile(64).unwrap()
                };
                let d = x::CompactDecoder::new(p).unwrap();
                let mut pos = 0;
                let mut sum = 0u64;
                for &width in widths {
                    let bytes = &data[pos..];
                    let ip = pos as u64;
                    let v = d.decode(bytes, ip, true).unwrap();
                    let (i, f) = x::decode_fields(p, bytes, ip, true).unwrap();
                    assert_eq!(v.len(), width as usize);
                    assert_eq!(v.expand(), i);
                    assert_eq!(v.expand_fields(), (i, f));
                    assert_eq!(v.mnemonic(), i.mnemonic);
                    assert_eq!(v.operands(), i.operands);
                    assert_eq!(v.fields(), f);
                    assert_eq!(v.summary(pos), d.summary_at(bytes, ip, pos, true).unwrap());
                    assert_eq!(
                        x::decode(p, bytes, ip, State::default(), true),
                        Ok((i, State::default()))
                    );
                    pos += v.len();
                    sum =
                        sum.wrapping_add((pos as u64 ^ u64::from(i.code)) + u64::from(i.available));
                }
                assert_eq!(pos, data.len());
                (widths.len(), sum)
            }

            #[inline(never)]
            fn pass(stage: Stage, d: &x::CompactDecoder, data: &[u8]) -> (usize, u64) {
                let mut pos = 0;
                let mut n = 0;
                let mut sum = 0u64;
                macro_rules! advance {
                    ($len:expr,$code:expr,$available:expr) => {
                        pos += $len;
                        n += 1;
                        sum = sum
                            .wrapping_add((pos as u64 ^ u64::from($code)) + u64::from($available));
                    };
                }
                macro_rules! project {
                    ($view:ident,$expression:expr) => {
                        while pos < data.len() {
                            let $view = d.decode(&data[pos..], pos as u64, true).unwrap();
                            black_box(&$expression);
                            advance!($view.len(), $view.code(), $view.is_available());
                        }
                    };
                }
                match stage {
                    Summary => {
                        while pos < data.len() {
                            let s = d.summary_at(&data[pos..], pos as u64, pos, true).unwrap();
                            black_box(&s);
                            advance!(s.len, s.code, s.available);
                        }
                    }
                    Compact => project!(v, v),
                    Mnemonic => project!(v, v.mnemonic()),
                    Operands => project!(v, v.operands()),
                    Fields => project!(v, v.fields()),
                    Expand => project!(v, v.expand()),
                    ExpandFields => project!(v, v.expand_fields()),
                    Direct => {
                        while pos < data.len() {
                            let (i, _) = x::decode(
                                x::DEFAULT,
                                &data[pos..],
                                pos as u64,
                                State::default(),
                                true,
                            )
                            .unwrap();
                            black_box(&i);
                            advance!(i.bytes.len(), i.code, i.available);
                        }
                    }
                }
                (n, sum)
            }

            pub fn measure(input: &Input, stage: Stage, round: usize, slot: usize, minimum: usize) {
                let d = x::CompactDecoder::new(x::DEFAULT).unwrap();
                let data = black_box(&input.data);
                let (count, sum) = input.counts;
                let passes = minimum.div_ceil(count);
                if passes == 0 {
                    assert_eq!(pass(stage, &d, data), input.counts);
                    return;
                }
                let begin = Instant::now();
                for _ in 0..passes {
                    let result = pass(stage, black_box(&d), black_box(data));
                    assert_eq!(result, (count, sum));
                }
                let ns = begin.elapsed().as_nanos();
                let engine = stringify!($name);
                let nspi = ns as f64 / (count * passes) as f64;
                println!(
                    "{},{stage:?},{engine},{round},{slot},{count},{sum},{passes},{ns},{nspi:.4}",
                    input.name
                );
            }
        }
    };
}

revision!(before, archived_x86, archived_core);
revision!(after, current_x86, current_core);

fn main() {
    let args: Vec<_> = env::args().skip(1).collect();
    let rounds: usize = args[0].parse().unwrap();
    let minimum: usize = args[1].parse().unwrap();
    assert!(
        args.len() >= 4
            && args.len().is_multiple_of(2)
            && rounds.is_multiple_of(STAGES.len())
            && minimum > 0
    );
    let mut cases = Vec::new();
    for pair in args[2..].chunks_exact(2) {
        let data = fs::read(&pair[0]).unwrap();
        let widths = fs::read(&pair[1]).unwrap();
        assert!(!data.is_empty() && widths.iter().all(|w| (1..=15).contains(w)));
        let name = Path::new(&pair[0])
            .file_stem()
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        let counts = before::verify(&data, &widths, "default");
        assert_eq!(after::verify(&data, &widths, "default"), counts);
        for profile in ["intel-i9-13900-p", "amd-ryzen-9-3900x"] {
            assert_eq!(
                before::verify(&data, &widths, profile),
                after::verify(&data, &widths, profile)
            );
        }
        let input = Input { name, data, counts };
        for stage in STAGES {
            before::measure(&input, stage, 0, 0, 0);
            after::measure(&input, stage, 0, 0, 0);
        }
        cases.push(input);
    }
    println!(
        "stream,stage,revision,round,slot,count,checksum,passes,elapsed_ns,ns_per_instruction"
    );
    for round in 0..rounds {
        for j in 0..cases.len() {
            let input = &cases[(round + j) % cases.len()];
            for slot in 0..STAGES.len() {
                let stage = STAGES[(round + slot) % STAGES.len()];
                let mut run = [before::measure, after::measure];
                if round % 2 == 1 {
                    run.reverse();
                }
                for call in run {
                    call(input, stage, round, slot, minimum);
                }
            }
        }
    }
}
