//! Measure compact reads followed by an operand request. The runner first
//! verifies all outputs and widths, then drops the boundary information.
use std::{env, fs, hint::black_box, path::Path, time::Instant};

type Counts = (usize, u64);

fn contribution(end: usize, code: u32, available: bool) -> u64 {
    (end as u64 ^ u64::from(code)) + u64::from(available)
}

macro_rules! value {
    ($rev:ident,$backend:ident) => {
        mod $rev {
            use super::*;
            use $backend as x;
            #[inline(never)]
            pub fn pass<const BOTH: bool>(data: &[u8]) -> Counts {
                let reader = x::CompactDecoder::new(x::DEFAULT).unwrap();
                let (mut pos, mut n, mut sum) = (0, 0, 0u64);
                while pos < data.len() {
                    let v = reader.decode(&data[pos..], pos as u64, true).unwrap();
                    let operands = v.operands();
                    if BOTH {
                        let fields = v.fields();
                        black_box(&fields);
                    }
                    black_box(&operands);
                    pos += v.len();
                    sum = sum.wrapping_add(contribution(pos, v.code(), v.is_available()));
                    n += 1;
                }
                (n, sum)
            }
        }
    };
}
value!(before, archived_x86);
value!(after, current_x86);

#[inline(never)]
fn reuse<const BOTH: bool>(data: &[u8]) -> Counts {
    use current_x86 as x;
    let reader = x::CompactDecoder::new(x::DEFAULT).unwrap();
    let mut operands = [current_core::Operand::None; 5];
    let (mut pos, mut n, mut sum) = (0, 0, 0u64);
    while pos < data.len() {
        let v = reader.decode(&data[pos..], pos as u64, true).unwrap();
        let fields = v.operands_into(&mut operands);
        if BOTH {
            black_box(&fields);
        }
        black_box(&operands);
        pos += v.len();
        sum = sum.wrapping_add(contribution(pos, v.code(), v.is_available()));
        n += 1;
    }
    (n, sum)
}

fn verify(data: &[u8], widths: &[u8]) -> Counts {
    use current_x86 as x;
    let reader = x::CompactDecoder::new(x::DEFAULT).unwrap();
    let mut slots = [current_core::Operand::Imm(u64::MAX); 5];
    let mut pos = 0;
    let mut sum = 0u64;
    assert!(!data.is_empty());
    for &width in widths {
        let v = reader.decode(&data[pos..], pos as u64, true).unwrap();
        let old =
            archived_x86::decode_fields(archived_x86::DEFAULT, &data[pos..], pos as u64, true)
                .unwrap()
                .0;
        assert_eq!(v.len(), width as usize);
        assert_eq!(old.bytes, v.bytes());
        assert_eq!(v.code(), old.code);
        assert_eq!(v.is_available(), old.available);
        let fields = v.operands_into(&mut slots);
        assert_eq!(slots, v.operands());
        assert_eq!(fields, v.fields());
        let (i, f) = v.expand_fields();
        assert_eq!((slots, fields), (i.operands, f));
        pos += v.len();
        sum = sum.wrapping_add(contribution(pos, v.code(), v.is_available()));
    }
    assert_eq!(pos, data.len());
    (widths.len(), sum)
}

type Stage = (&'static str, fn(&[u8]) -> Counts);
const STAGES: [Stage; 6] = [
    ("before_operands", before::pass::<false>),
    ("after_operands", after::pass::<false>),
    ("into_operands", reuse::<false>),
    ("before_both", before::pass::<true>),
    ("after_both", after::pass::<true>),
    ("into_both", reuse::<true>),
];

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
        let name = Path::new(&pair[0]).file_stem().unwrap().to_str().unwrap();
        let expected = verify(&data, &widths);
        for (_, pass) in STAGES {
            assert_eq!(pass(&data), expected);
        }
        cases.push((name, data, expected));
    }
    println!("stream,stage,round,slot,count,checksum,passes,elapsed_ns,ns_per_instruction");
    for round in 0..rounds {
        for j in 0..cases.len() {
            let (name, data, expected) = &cases[(round + j) % cases.len()];
            let (count, sum) = *expected;
            let passes = minimum.div_ceil(count);
            for slot in 0..STAGES.len() {
                let (stage, pass) = STAGES[(round + slot) % STAGES.len()];
                let start = Instant::now();
                for _ in 0..passes {
                    assert_eq!(pass(black_box(data)), *expected);
                }
                let ns = start.elapsed().as_nanos();
                let nspi = ns as f64 / (count * passes) as f64;
                println!("{name},{stage},{round},{slot},{count},{sum},{passes},{ns},{nspi:.4}");
            }
        }
    }
}
