//! Retaining compact records with a reused buffer, then querying them.
use std::{env, fs, hint::black_box, path::Path, time::Instant};
use varcha_core::State;

macro_rules! measure {
    ($lib:ident, $bytes:expr, $round:expr, $stream:expr, $slot:expr, $buf:expr, $dec:expr) => {{
        let input = black_box($bytes);
        let count = input.len() / 4;
        let passes = 131072usize.div_ceil(count);
        let views = &mut $buf;
        let d = &$dec;
        let begin = Instant::now();
        for _ in 0..passes {
            views.clear();
            let mut at = 0;
            while at < input.len() {
                let (v, _) = d
                    .read(&input[at..], at as u64, State::default(), true)
                    .unwrap();
                at += v.len();
                views.push(v);
            }
            black_box(views.as_slice());
        }
        let fill = begin.elapsed().as_nanos();
        assert_eq!(count, views.len());
        let mut sum = 0u64;
        let begin = Instant::now();
        for _ in 0..passes {
            for v in black_box(views.as_slice()) {
                sum = sum.rotate_left(5)
                    ^ v.ip()
                    ^ v.modifiers()
                    ^ u64::from(v.code())
                    ^ u64::from(v.is_available());
            }
        }
        let visit = begin.elapsed().as_nanos();
        let size = size_of::<$lib::CompactInstruction<'_>>();
        if $round != 0 {
            println!(
                "{},{},{},{},{passes},{count},{size},{fill},{visit},{sum}",
                $stream,
                $round,
                $slot,
                stringify!($lib)
            );
        }
        sum
    }};
}

fn main() {
    let dir = env::args_os().nth(1).unwrap();
    let a = archived::CompactDecoder::new(archived::A64).unwrap();
    let b = current::CompactDecoder::new(current::A64).unwrap();
    println!("stream,round,slot,engine,passes,count,bytes,fill_ns,visit_ns,checksum");
    for name in env::args().skip(2) {
        let data = fs::read(Path::new(&dir).join(format!("{name}.bin"))).unwrap();
        let count = data.len() / 4;
        assert!(count > 0 && data.len() == count * 4);
        let mut old = Vec::with_capacity(count);
        let mut new = Vec::with_capacity(count);
        let mut control = None;
        for r in 0..=32 {
            for slot in 0..2 {
                let sum = if (r + slot) % 2 == 0 {
                    measure!(archived, &data, r, name, slot, old, a)
                } else {
                    measure!(current, &data, r, name, slot, new, b)
                };
                assert_eq!(*control.get_or_insert(sum), sum);
            }
        }
        assert_eq!((old.capacity(), new.capacity()), (count, count));
    }
}
