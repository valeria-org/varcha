//! Paired A64 operations over verified streams. Build inputs outside timing.
use super::*;
use current::CompactInstruction;
use varcha_core::{Operand, Syntax};

struct Prepared<'a> {
    compact: Vec<CompactInstruction<'a>>,
    full: Vec<Instruction<'a>>,
    branches: Vec<Instruction<'static>>,
}

#[derive(Clone, Copy, Debug)]
enum Stage {
    Operands,
    Mnemonic,
    Effects,
    ArchivedFormat,
    Format,
    ArchivedEncode,
    Encode,
    ArchivedBuild,
    Build,
    ArchivedMove,
    Move,
}
use Stage::*;
const STAGES: [Stage; 11] = [
    Operands,
    Mnemonic,
    Effects,
    ArchivedFormat,
    Format,
    ArchivedEncode,
    Encode,
    ArchivedBuild,
    Build,
    ArchivedMove,
    Move,
];

impl Stage {
    fn sample(self, p: &Prepared<'_>, passes: usize) -> f64 {
        let mut text = String::with_capacity(128);
        let mut dst = [0u8; 4];
        let start = Instant::now();
        for _ in 0..passes {
            match self {
                Operands => {
                    for i in black_box(&p.compact) {
                        black_box(i.operands());
                    }
                }
                Mnemonic => {
                    for i in black_box(&p.compact) {
                        black_box(i.mnemonic());
                    }
                }
                Effects => {
                    for i in black_box(&p.compact) {
                        black_box(i.expand().effects);
                    }
                }
                ArchivedFormat => {
                    for i in black_box(&p.full) {
                        text.clear();
                        archived::format(i, Syntax::Default, &mut text).unwrap();
                        black_box(&text);
                    }
                }
                Format => {
                    for i in black_box(&p.full) {
                        text.clear();
                        current::format(i, Syntax::Default, &mut text).unwrap();
                        black_box(&text);
                    }
                }
                ArchivedEncode => {
                    for i in black_box(&p.full) {
                        archived::encode(i, i.ip, &mut dst).unwrap();
                        black_box(dst);
                    }
                }
                Encode => {
                    for i in black_box(&p.full) {
                        current::encode(i, i.ip, &mut dst).unwrap();
                        black_box(dst);
                    }
                }
                ArchivedBuild => {
                    for i in black_box(&p.compact) {
                        black_box(
                            archived::branch(A64, i.ip(), i.ip() + 16, i.ip() & 4 != 0).unwrap(),
                        );
                    }
                }
                Build => {
                    for i in black_box(&p.compact) {
                        black_box(
                            current::branch(A64, i.ip(), i.ip() + 16, i.ip() & 4 != 0).unwrap(),
                        );
                    }
                }
                ArchivedMove => {
                    for i in black_box(&p.branches) {
                        archived::encode(i, i.ip + 4096, &mut dst).unwrap();
                        black_box(dst);
                    }
                }
                Move => {
                    for i in black_box(&p.branches) {
                        current::encode(i, i.ip + 4096, &mut dst).unwrap();
                        black_box(dst);
                    }
                }
            }
        }
        start.elapsed().as_nanos() as f64 / (passes * p.full.len()) as f64
    }
}

pub(super) fn time(stream: &Stream, cycles: usize) {
    let d = CompactDecoder::new(A64).unwrap();
    let mut p = Prepared {
        compact: Vec::new(),
        full: Vec::new(),
        branches: Vec::new(),
    };
    for (row, b) in stream.bytes.chunks_exact(4).enumerate() {
        let ip = (row * 4) as u64;
        let (i, _) = d.read(b, ip, State::default(), true).unwrap();
        p.compact.push(i);
        p.full.push(i.expand());
        let target = ip + 16;
        let branch = current::branch(A64, ip, target, ip & 4 != 0).unwrap();
        assert_eq!(archived::branch(A64, ip, target, ip & 4 != 0), Ok(branch));
        let mut dst = [0; 4];
        let mut old = [0; 4];
        assert_eq!(current::encode(&branch, ip + 4096, &mut dst), Ok(4));
        assert_eq!(archived::encode(&branch, ip + 4096, &mut old), Ok(4));
        assert_eq!(dst, old);
        let (moved, _) = current::decode(A64, &dst, ip + 4096, State::default(), true).unwrap();
        assert_eq!(moved.operands(), &[Operand::Target(target)]);
        p.branches.push(branch);
    }
    let passes = 131_072usize.div_ceil(p.full.len());
    let mut samples: [Vec<f64>; STAGES.len()] = Default::default();
    for round in 0..cycles * STAGES.len() {
        for step in 0..STAGES.len() {
            let idx = (round + step) % STAGES.len();
            samples[idx].push(STAGES[idx].sample(&p, passes));
        }
    }
    for (stage, mut row) in STAGES.into_iter().zip(samples) {
        row.sort_by(f64::total_cmp);
        let n = row.len();
        let median = (row[(n - 1) / 2] + row[n / 2]) * 0.5;
        println!(
            "{},stage,{stage:?},{passes},{n},{:.2},{median:.2},{:.2}",
            stream.name,
            row[0],
            row[n - 1]
        );
    }
}
