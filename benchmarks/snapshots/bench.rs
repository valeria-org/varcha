//! Compile this file against each facade revision with targets and alloc.
use std::{hint::black_box, time::Instant};
use varcha::*;

fn run<D: CompactReader>(name: &str, reader: D, data: &[u8], n: usize) {
    let profile = reader.profile();
    let input = data.repeat(128);
    let list: Vec<_> = Decoder::new(profile, &input)
        .unwrap()
        .collect::<std::result::Result<_, _>>()
        .unwrap();
    let count = list.len();
    let mut retained = Vec::with_capacity(count);
    let mut time = 0;
    for _ in 0..n {
        retained.clear();
        let start = Instant::now();
        for entry in black_box(&list) {
            retained.push(entry.snapshot());
        }
        black_box(&retained);
        time += start.elapsed().as_nanos();
    }
    let report = |key: &str, ns: u128| {
        println!("{name},{key},{count},{n},{ns},{}", size_of::<Snapshot>());
    };
    report("save", time);
    for (saved, original) in retained.iter().zip(&list) {
        let restored = saved.view().unwrap();
        assert_eq!(restored.origin(), original.origin());
        assert_eq!(restored.edit(), original.edit());
    }
    let start = Instant::now();
    for _ in 0..n {
        for entry in black_box(&retained) {
            black_box(entry.view().unwrap());
        }
    }
    report("restore", start.elapsed().as_nanos());
    let start = Instant::now();
    for _ in 0..n {
        let mut d = Decoder::new(profile, black_box(&input)).unwrap();
        while let Some(i) = d.try_decode().unwrap() {
            black_box(i.snapshot());
        }
    }
    report("decode-save-drop", start.elapsed().as_nanos());
    #[cfg(inline_snapshot)]
    {
        let mut d = CompactStream::new(&reader, &input);
        for snapshot in &retained {
            assert_eq!(d.try_snapshot().unwrap(), Some(*snapshot));
        }
        assert_eq!(d.try_snapshot().unwrap(), None);
        let start = Instant::now();
        for _ in 0..n {
            let mut d = CompactStream::new(&reader, black_box(&input));
            while let Some(s) = d.try_snapshot().unwrap() {
                black_box(s);
            }
        }
        report("scan-save-drop", start.elapsed().as_nanos());
    }
}

fn main() {
    let n = std::env::args().nth(1).unwrap().parse().unwrap();
    run(
        "amd64",
        x86::CompactDecoder::new(x86::DEFAULT).unwrap(),
        &[
            0x55, 0x48, 0x89, 0xe5, 0x48, 0x8b, 0x07, 0x48, 0x01, 0xd0, 0x74, 0x01, 0x90, 0x5d,
            0xc3,
        ],
        n,
    );
    run(
        "a64",
        arm::CompactDecoder::new(arm::A64).unwrap(),
        &[
            0xfd, 0x7b, 0xbf, 0xa9, 0xfd, 3, 0, 0x91, 0x00, 0x00, 0x40, 0xf9, 0, 0, 1, 0x8b, 0x40,
            0, 0, 0xb4, 0x1f, 0x20, 3, 0xd5, 0xfd, 0x7b, 0xc1, 0xa8, 0xc0, 3, 0x5f, 0xd6,
        ],
        n,
    );
}
