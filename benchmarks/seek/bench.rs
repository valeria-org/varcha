use std::{hint::black_box, time::Instant};
use varcha::*;
fn main() {
    let passes = std::env::args().nth(1).unwrap().parse::<usize>().unwrap();
    let x86 = [
        0x55, 0x48, 0x89, 0xe5, 0x48, 0x8b, 0x07, 0x48, 0x01, 0xd0, 0x74, 0x01, 0x90, 0x5d, 0xc3,
    ];
    let a64 = [
        0xfd, 0x7b, 0xbf, 0xa9, 0xfd, 3, 0, 0x91, 0x00, 0x00, 0x40, 0xf9, 0, 0, 1, 0x8b, 0x40, 0,
        0, 0xb4, 0x1f, 0x20, 3, 0xd5, 0xfd, 0x7b, 0xc1, 0xa8, 0xc0, 3, 0x5f, 0xd6,
    ];
    for (name, p, body) in [
        ("amd64", x86::DEFAULT, &x86[..]),
        ("a64", arm::A64, &a64[..]),
    ] {
        let bytes = body.repeat(128);
        let mut d = Decoder::with_ip(p, &bytes, 0x4000).unwrap();
        assert_eq!(d.by_ref().map(|x| x.unwrap().bytes.len()).count(), 1024);
        let expected = d.checkpoint();
        let start = Instant::now();
        for _ in 0..passes {
            d.seek(black_box(bytes.len())).unwrap();
            assert_eq!(black_box(d.checkpoint()), expected);
        }
        println!(
            "{name},{passes},{},{}",
            start.elapsed().as_nanos(),
            size_of::<Decoder>()
        );
    }
}
