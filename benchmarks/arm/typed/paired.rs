//! Same benchmark body compiled against two revisions and linked into one host process.
use archived::{Label, Mapping, Statement};
use std::mem::size_of;
use std::{env, hint::black_box, time::Instant};

type Input = (u8, u32, u32, u8);
const INPUTS: [Input; 4] = [
    (0, 0, 1, 0),
    (5, 4095, 4095, 31),
    (16, 37, 99, 9),
    (28, 128, 8, 17),
];
const BASE: u64 = 0x1000;
const REG: u8 = 0;
const IMM: u8 = 1;
const BRANCH: u8 = 2;
const MIXED: u8 = 3;
const GENERIC: u8 = 4;
const END: u8 = 5;
const LAYOUT: u8 = 6;

mod old {
    use archived as api;
    include!("kernel.rs");
}
mod new {
    use current as api;
    include!("kernel.rs");
}

#[derive(Clone, Copy)]
struct Work {
    slots: [Statement<'static>; 18],
    map: [Mapping; 18],
    out: [u8; 64],
}
impl Default for Work {
    fn default() -> Self {
        Self {
            slots: [Statement::Data(&[]); 18],
            map: [Mapping::default(); 18],
            out: [0xcc; 64],
        }
    }
}

type Run = fn(&mut Work, Input) -> usize;
struct Task {
    name: &'static str,
    mode: u8,
    words: usize,
    slots: usize,
    offset: usize,
    run: [Run; 2],
}
const fn task<const M: u8>(name: &'static str, words: usize, slots: usize, offset: usize) -> Task {
    Task {
        name,
        mode: M,
        words,
        slots,
        offset,
        run: [old::run::<M>, new::run::<M>],
    }
}
const TASKS: [Task; 7] = [
    task::<REG>("registers", 6, 6, 0),
    task::<IMM>("immediates", 6, 6, 24),
    task::<BRANCH>("test_bits", 4, 6, 48),
    task::<MIXED>("mixed", 16, 18, 0),
    task::<GENERIC>("generic", 6, 6, 0),
    task::<END>("mixed_layout", 16, 18, 0),
    task::<LAYOUT>("layout", 16, 18, 0),
];

fn same_statements(left: &[Statement], right: &[Statement]) {
    assert_eq!(left.len(), right.len());
    for (l, r) in left.iter().zip(right) {
        use Statement::*;
        match (l, r) {
            (Instruction(a), Instruction(b)) => assert_eq!(a, b),
            (Reference(a, i, x), Reference(b, j, y)) => assert_eq!((a, i, x), (b, j, y)),
            (Bind(a), Bind(b)) => assert_eq!(a, b),
            _ => panic!("different statements: {l:?} / {r:?}"),
        }
    }
}

impl Task {
    fn prepared(&self, side: usize, input: Input) -> Work {
        let mut w = Work::default();
        if self.mode == LAYOUT {
            assert_eq!(TASKS[MIXED as usize].run[side](&mut w, input), 18);
        }
        w
    }
    // Preserve all writes through black_box. Check each instruction's form
    // and binding, or every output byte for the two layout tasks.
    fn token(&self, w: &Work, n: usize) -> u64 {
        let mut h = n as u64;
        if self.mode == END || self.mode == LAYOUT {
            for b in w.out[..n].chunks_exact(8) {
                h = h.rotate_left(11) ^ u64::from_le_bytes(b.try_into().unwrap());
            }
        } else {
            for slot in &w.slots[..n] {
                let t = match slot {
                    Statement::Instruction(i) => u64::from(i.code),
                    Statement::Reference(i, k, l) => {
                        u64::from(i.code) | ((*k as u64) << 32) | (u64::from(l.0) << 40)
                    }
                    Statement::Bind(l) => !u64::from(l.0),
                    _ => panic!("unexpected statement"),
                };
                h = h.rotate_left(11) ^ t;
            }
        }
        h
    }

    fn check(&self, input: Input, bytes: &[u8]) -> u64 {
        let mut pair = [self.prepared(0, input), self.prepared(1, input)];
        let mut sig = [0; 2];
        for (side, w) in pair.iter_mut().enumerate() {
            let count = self.run[side](w, input);
            sig[side] = self.token(w, count);
            if self.mode == END || self.mode == LAYOUT {
                assert_eq!(count, bytes.len());
            } else {
                assert_eq!(count, self.slots);
                let emit = if side == 0 { old::emit } else { new::emit };
                assert_eq!(emit(w, count), bytes.len());
            }
            assert_eq!(&w.out[..bytes.len()], bytes, "LLVM {} {input:?}", self.name);
            assert!(w.out[bytes.len()..].iter().all(|&b| b == 0xcc));
            let (mut offset, mut refs, mut binds) = (0, 0, 0);
            for (index, (s, m)) in w.slots[..self.slots].iter().zip(&w.map).enumerate() {
                let (len, label) = match s {
                    Statement::Bind(l) => {
                        assert_eq!(l.0, binds);
                        assert_eq!(offset, bytes.len() - 16 + 16 * binds as usize);
                        binds += 1;
                        (0, Some(*l))
                    }
                    Statement::Reference(i, k, l) => {
                        assert_eq!((*k, *l), (2, Label(1 - refs % 2)));
                        assert!(i.bytes.is_empty());
                        refs += 1;
                        (4, None)
                    }
                    Statement::Instruction(i) => {
                        assert!(i.bytes.is_empty());
                        (4, None)
                    }
                    _ => unreachable!(),
                };
                assert_eq!(
                    (m.block, m.index, m.offset, m.ip, m.len, m.label, m.source),
                    (0, index, offset, BASE + offset as u64, len, label, None)
                );
                offset += len;
            }
            assert_eq!(offset, bytes.len());
            assert_eq!(
                (refs, binds),
                if self.slots == self.words {
                    (0, 0)
                } else {
                    (4, 2)
                }
            );
            if self.mode == GENERIC {
                let mut typed = Work::default();
                let n = TASKS[REG as usize].run[side](&mut typed, input);
                same_statements(&typed.slots[..n], &w.slots[..self.slots]);
            }
        }
        same_statements(&pair[0].slots[..self.slots], &pair[1].slots[..self.slots]);
        assert_eq!(pair[0].map, pair[1].map);
        assert_eq!(sig[0], sig[1]);
        sig[0]
    }

    fn measure(&self, side: usize, cycles: u64) -> (u128, u64) {
        let run = black_box(self.run[side]);
        let mut work = INPUTS.map(|input| self.prepared(side, input));
        let mut total = 0u64;
        let start = Instant::now();
        for _ in 0..cycles {
            for (w, input) in work.iter_mut().zip(INPUTS) {
                let n = run(w, black_box(input));
                total = total.wrapping_add(self.token(black_box(&*w), n));
            }
        }
        (start.elapsed().as_nanos(), total)
    }
}

fn check(verbose: bool) -> [u64; 7] {
    let errors = old::errors();
    assert_eq!(errors, new::errors());
    if verbose {
        println!(
            "sizes,{},{},{},{},{},{}",
            size_of::<archived::Instruction>(),
            size_of::<Statement>(),
            size_of::<Mapping>(),
            size_of::<archived::arm::Assembler>(),
            size_of::<current::arm::Assembler>(),
            size_of::<Work>()
        );
        println!("errors,{errors:?}");
    }
    let bytes: Vec<u8> = include_str!("fixtures.psv")
        .lines()
        .map(|s| s.split_once('|').unwrap().0)
        .filter(|s| *s != "-")
        .flat_map(|s| u32::from_str_radix(s, 16).unwrap().to_be_bytes())
        .collect();
    assert_eq!(bytes.len(), INPUTS.len() * 64);
    TASKS.map(|task| {
        let mut hash = 0u64;
        for (input, block) in INPUTS.into_iter().zip(bytes.chunks_exact(64)) {
            let at = task.offset;
            hash = hash.wrapping_add(task.check(input, &block[at..at + 4 * task.words]));
        }
        if verbose {
            println!(
                "check,{},{},{},{hash:016x}",
                task.name, task.words, task.slots
            );
        }
        hash
    })
}
fn main() {
    let args: Vec<_> = env::args().skip(1).collect();
    if args == ["check"] {
        check(true);
        return;
    }
    assert_eq!(args.len(), 3);
    assert_eq!(args[0], "time");
    let rounds = args[1].parse::<usize>().unwrap();
    let cycles = args[2].parse::<u64>().unwrap();
    assert!(rounds > 0 && rounds % 2 == 0 && cycles > 0);
    let sums = check(false);
    for task in &TASKS {
        for side in 0..2 {
            black_box(task.measure(side, cycles.min(32)));
        }
    }
    let mut rows = Vec::with_capacity(rounds * 2 * TASKS.len());
    for round in 0..rounds {
        for q in 0..TASKS.len() {
            let k = (q + round) % TASKS.len();
            let task = &TASKS[k];
            let first = (round + k) % 2;
            for side in [first, 1 - first] {
                let (raw, sum) = task.measure(side, cycles);
                assert_eq!(sum, sums[k].wrapping_mul(cycles));
                rows.push((round, k, side, raw, sum));
            }
        }
    }
    println!("round,task,version,cycles,blocks,instructions,statements,bytes,ns,checksum");
    for (round, k, side, ns, sum) in rows {
        let t = &TASKS[k];
        let version = ["before", "after"][side];
        let blocks = cycles * INPUTS.len() as u64;
        let instructions = blocks * t.words as u64;
        let statements = blocks * t.slots as u64;
        let emitted = if t.mode == END || t.mode == LAYOUT {
            instructions * 4
        } else {
            0
        };
        println!(
            "{},{},{version},{cycles},{blocks},{instructions},{statements},{emitted},{ns},{sum:016x}",
            round + 1,
            t.name
        );
    }
}
