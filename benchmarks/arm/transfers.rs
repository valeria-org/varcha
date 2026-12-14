//! A64 register-offset decision sweep and paired lazy materialization.
//! The archived and current backends share only the public core types.
use super::*;

pub(super) fn check() {
    let mut regular = Counts::default();
    let mut range = Counts::default();
    let mut adjacent = Counts::default();
    let word = |counts: &mut Counts, p, w: u32| {
        compare(
            counts,
            p,
            &w.to_le_bytes(),
            u64::MAX - 3,
            State::default(),
            true,
        )
    };
    for key in 0..16u32 {
        let class = 0x3820_0000 | (key >> 2) << 30 | (key & 3) << 22;
        for high in 0..512 {
            let fixed = class | high << 12;
            // Deliberately include options with bit 14 clear and both
            // reserved size/opc selectors. Vary all Rm, Rn and Rt bits.
            for low in 0..1024 {
                let w = fixed | 0x800 | low;
                word(&mut regular, A64, w);
                if key == 14 && high & 4 != 0 && low & 24 == 24 {
                    word(&mut range, A64.with_extensions(current::ext::RPRFM), w);
                }
            }
            // Neighbouring atomic, pointer-authenticated and special
            // transfers must still reach the ordered extension dispatch.
            for tag in [0, 0x400, 0xc00] {
                for low in [0, 0x20, 0x3f8, 0x3ff] {
                    let w = fixed | tag | low;
                    word(&mut adjacent, A64, w);
                    word(
                        &mut adjacent,
                        A64.with_options(current::PAUTH | current::LSE),
                        w,
                    );
                }
            }
        }
    }
    assert_eq!((regular.cases, regular.ok), (8_388_608, 3_670_016));
    assert_eq!((range.cases, range.ok), (65_536, 65_536));
    assert_eq!(adjacent.cases, 196_608);
    println!("register-offset {regular:?}, RPRFM enabled {range:?}, adjacent {adjacent:?}");
}

#[cfg(not(decode_only))]
fn sample<T, R>(rows: &[T], passes: usize, get: impl Fn(&T) -> R) -> f64 {
    let start = Instant::now();
    for _ in 0..passes {
        for row in black_box(rows) {
            black_box(get(row));
        }
    }
    start.elapsed().as_nanos() as f64 / (passes * rows.len()) as f64
}

#[cfg(not(decode_only))]
pub(super) fn time(stream: &Stream, cycles: usize) {
    let old = archived::CompactDecoder::new(A64).unwrap();
    let new = current::CompactDecoder::new(A64).unwrap();
    for group in ["all", "transfer", "indexed"] {
        let mut before = Vec::new();
        let mut after = Vec::new();
        for (row, b) in stream.bytes.chunks_exact(4).enumerate() {
            let ip = (row * 4) as u64;
            let source = old.read(b, ip, State::default(), true).unwrap().0;
            let full = source.expand();
            if group != "all" && archived::load::Op::of(&full).is_none() {
                continue;
            }
            if group == "indexed" && full.modifiers & archived::INDEXED == 0 {
                continue;
            }
            let view = new.read(b, ip, State::default(), true).unwrap().0;
            assert_eq!(source.operands(), full.operands);
            assert_eq!(view.operands(), full.operands);
            assert_eq!(view.expand(), full);
            before.push(source);
            after.push(view);
        }
        if before.is_empty() {
            continue;
        }
        let passes = 131_072usize.div_ceil(before.len());
        let mut samples: [Vec<f64>; 4] = Default::default();
        for round in 0..cycles * samples.len() {
            for step in 0..samples.len() {
                let idx = (round + step) % samples.len();
                samples[idx].push(match idx {
                    0 => sample(&before, passes, |v| v.operands()),
                    1 => sample(&after, passes, |v| v.operands()),
                    2 => sample(&before, passes, |v| v.expand().effects),
                    _ => sample(&after, passes, |v| v.expand().effects),
                });
            }
        }
        for (stage, mut row) in ["ArchivedOperands", "Operands", "ArchivedEffects", "Effects"]
            .into_iter()
            .zip(samples)
        {
            row.sort_by(f64::total_cmp);
            let n = row.len();
            let med = (row[(n - 1) / 2] + row[n / 2]) * 0.5;
            println!(
                "{}-{group}-{},lazy,{stage},{passes},{n},{:.2},{med:.2},{:.2}",
                stream.name,
                before.len(),
                row[0],
                row[n - 1]
            );
        }
    }
}
