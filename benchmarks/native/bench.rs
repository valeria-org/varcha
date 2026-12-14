//! Paired costs of typed and runtime compact visitors and reused batch storage.
use std::{env, fs, hint::black_box, path::Path, time::Instant};
use varcha::*;

const METHODS: [&str; 5] = ["expanded", "typed", "native", "typed_batch", "native_batch"];

fn digest(sum: u64, code: u32, len: usize) -> u64 {
    sum.rotate_left(7) ^ (u64::from(code) << 6) ^ len as u64
}

#[inline(never)]
fn typed<D: CompactReader>(d: &D, bytes: &[u8]) -> u64 {
    let mut at = Checkpoint::default();
    let mut sum = 0;
    visit_compact(d, bytes, &mut at, true, usize::MAX, |_, v| {
        black_box(&v);
        let s = v.summary(0);
        sum = digest(sum, s.code, s.len);
        Ok(())
    })
    .unwrap();
    sum
}

#[inline(never)]
fn native(d: &NativeDecoder, bytes: &[u8]) -> u64 {
    let mut at = Checkpoint::default();
    let mut sum = 0;
    d.visit(bytes, &mut at, true, usize::MAX, |_, v| {
        black_box(&v);
        sum = digest(sum, v.code(), v.len());
        Ok(())
    })
    .unwrap();
    sum
}

#[inline(never)]
fn expanded(profile: Profile, bytes: &[u8]) -> u64 {
    let mut sum = 0;
    visit(
        profile,
        bytes,
        &mut Checkpoint::default(),
        true,
        usize::MAX,
        |i| {
            black_box(&i);
            sum = digest(sum, i.code, i.bytes.len());
            Ok(())
        },
    )
    .unwrap();
    sum
}

#[inline(never)]
fn batch<D: CompactReader>(d: &D, bytes: &[u8]) -> u64 {
    let mut stream = CompactStream::new(d, bytes);
    let mut slots = [None; 64];
    let mut sum = 0;
    loop {
        let n = stream.batch(&mut slots).unwrap();
        for v in black_box(&slots[..n]) {
            let s = v.unwrap().summary(0);
            sum = digest(sum, s.code, s.len);
        }
        if n < slots.len() {
            return sum;
        }
    }
}

fn compare<D: CompactReader>(name: &str, d: D, bytes: &[u8], widths: &[u8], rounds: usize) {
    let p = d.profile();
    let runtime = NativeDecoder::new(p).unwrap();
    let mut typed_stream = CompactStream::new(&d, bytes);
    let mut reference = Decoder::new(p, bytes).unwrap();
    let mut expected = 0;
    let mut at = Checkpoint::default();
    let mut index = 0;
    runtime
        .visit(bytes, &mut at, true, usize::MAX, |origin, v| {
            assert_eq!(origin, reference.checkpoint());
            assert_eq!(origin, typed_stream.checkpoint());
            let item = reference.try_decode()?.unwrap();
            assert_eq!(v.len(), usize::from(widths[index]));
            assert_eq!(v.expand(), *item);
            assert_eq!(typed_stream.try_decode()?.unwrap().expand(), *item);
            assert_eq!(v.modifiers(), item.modifiers);
            assert_eq!(v.opcode_offset(), item.opcode_offset);
            assert_eq!(v.operands(), item.operands);
            expected = digest(expected, item.code, item.bytes.len());
            index += 1;
            Ok(())
        })
        .unwrap();
    assert_eq!(at.position, bytes.len());
    assert_eq!(index, widths.len());
    let passes = 131072usize.div_ceil(index);
    for r in 0..=rounds {
        for slot in 0..METHODS.len() {
            let idx = (r + slot) % METHODS.len();
            let start = Instant::now();
            let mut checksum = 0u64;
            for _ in 0..passes {
                let b = black_box(bytes);
                let result = match idx {
                    0 => expanded(p, b),
                    1 => typed(&d, b),
                    2 => native(&runtime, b),
                    3 => batch(&d, b),
                    _ => batch(&runtime, b),
                };
                checksum = checksum.wrapping_add(result);
            }
            let ns = start.elapsed().as_nanos();
            assert_eq!(checksum, expected.wrapping_mul(passes as u64));
            if r > 0 {
                println!(
                    "{name},{r},{slot},{},{index},{passes},{ns},{checksum}",
                    METHODS[idx]
                );
            }
        }
    }
}

fn main() {
    let args: Vec<_> = env::args_os().collect();
    let x86 = Path::new(&args[1]);
    let arm = Path::new(&args[2]);
    let rounds = args[3].to_str().unwrap().parse::<usize>().unwrap();
    eprintln!(
        "native decoder {} native view {} optional slot {}",
        size_of::<NativeDecoder>(),
        size_of::<NativeView>(),
        size_of::<Option<NativeView>>()
    );
    println!("stream,round,slot,method,count,passes,ns,checksum");
    for (name, mode) in [
        ("compiler16", 16),
        ("compiler32", 32),
        ("backend", 64),
        ("holdout", 64),
        ("cpp", 64),
    ] {
        let bytes = fs::read(x86.join(format!("{name}.bin"))).unwrap();
        let widths = if mode == 64 {
            fs::read(x86.join(format!("{name}.widths"))).unwrap()
        } else {
            Decoder::new(
                Profile {
                    mode,
                    ..x86::DEFAULT
                },
                &bytes,
            )
            .unwrap()
            .map(|r| r.unwrap().bytes.len() as u8)
            .collect()
        };
        compare(
            name,
            x86::CompactDecoder::new(Profile {
                mode,
                ..x86::DEFAULT
            })
            .unwrap(),
            &bytes,
            &widths,
            rounds,
        );
    }
    for name in ["isolated", "simd"] {
        let bytes = fs::read(arm.join(format!("{name}.bin"))).unwrap();
        compare(
            name,
            arm::CompactDecoder::new(arm::A64).unwrap(),
            &bytes,
            &vec![4; bytes.len() / 4],
            rounds,
        );
    }
}
