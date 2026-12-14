//! Common work is to visit every boundary and consume a form ID.
//! An independent boundary check runs before timing, including the final offset.
use std::{hint::black_box, time::Instant};
use varcha::{Profile, Target};
#[cfg(feature = "yaxpeax")]
mod three_way;
type Visit = fn(&[u8], &mut dyn FnMut(usize, u32));
fn ice(b: &[u8], put: &mut dyn FnMut(usize, u32)) {
    let mut d = iced::Decoder::new(64, b, iced::DecoderOptions::NONE);
    while d.can_decode() {
        let i = d.decode();
        assert!(!i.is_invalid());
        put(d.position(), i.code() as u32)
    }
}
fn a64(b: &[u8], put: &mut dyn FnMut(usize, u32)) {
    let mut d = arm::Decoder::new(b, 0, arm::DecoderOptions::NONE);
    while d.can_decode() {
        let i = d.decode();
        assert!(!i.is_invalid());
        put(d.position(), i.code() as u32)
    }
}
fn il(b: &[u8], put: &mut dyn FnMut(usize, u32)) {
    let mut d = cil::Decoder::new(b, 0, cil::DecoderOptions::ECMA335);
    while d.can_decode() {
        let i = d.decode();
        assert!(!i.is_invalid());
        put(d.position(), i.code().value() as u32)
    }
}
fn m32(b: &[u8], put: &mut dyn FnMut(usize, u32)) {
    let mut d = mips::Decoder::new(b, 0, mips::DecoderOptions::NONE);
    while d.can_decode() {
        let i = d.decode();
        assert!(!i.is_invalid());
        put(d.position(), i.code().value() as u32)
    }
}
fn p64(b: &[u8], put: &mut dyn FnMut(usize, u32)) {
    let mut d = power::Decoder::new(64, b, 0, power::DecoderOptions::NONE);
    while d.can_decode() {
        let i = d.decode();
        assert!(!i.is_invalid());
        put(d.position(), i.code().value() as u32)
    }
}
fn l51(b: &[u8], put: &mut dyn FnMut(usize, u32)) {
    let mut d = lua::Decoder::new(lua::Version::Lua51, b, 0, lua::DecoderOptions::NONE);
    while d.can_decode() {
        let i = d.decode();
        assert!(!i.is_invalid());
        put(d.position(), i.code() as u32)
    }
}
fn current(p: Profile, b: &[u8], put: &mut dyn FnMut(usize, u32)) {
    let mut d = varcha::Decoder::new(p, b).unwrap();
    while let Some(i) = d.try_decode().unwrap() {
        put(d.position(), i.code)
    }
}
type Pass<'a> = dyn Fn(&mut dyn FnMut(usize, u32)) + 'a;
fn sample(f: &Pass<'_>, n: usize) -> f64 {
    let mut sum = 0u64;
    let mut total = 0;
    let start = Instant::now();
    for _ in 0..32 {
        f(&mut |end, code| {
            sum = sum.wrapping_add(code as u64 ^ end as u64);
            total += 1;
        });
    }
    black_box(sum);
    let elapsed = start.elapsed().as_nanos();
    assert_eq!(total, n * 32);
    elapsed as f64 / total as f64
}
fn compare(name: &str, p: Profile, engine: Visit, b: &[u8]) {
    #[cfg(feature = "yaxpeax")]
    if p == varcha::x86::DEFAULT {
        return three_way::compare(name, b);
    }
    let a = |put: &mut dyn FnMut(usize, u32)| current(p, black_box(b), put);
    let r = |put: &mut dyn FnMut(usize, u32)| engine(black_box(b), put);
    let mut offsets = vec![];
    a(&mut |end, _| offsets.push(end));
    let n = offsets.len();
    let mut seen = 0;
    r(&mut |end, _| {
        assert_eq!(offsets[seen], end);
        seen += 1
    });
    assert_eq!(seen, n);
    assert_eq!(offsets.last(), Some(&b.len()));
    let mut ours = [0.0; 9];
    let mut reference = [0.0; 9];
    for k in 0..9 {
        if k % 2 == 0 {
            ours[k] = sample(&a, n);
            reference[k] = sample(&r, n)
        } else {
            reference[k] = sample(&r, n);
            ours[k] = sample(&a, n)
        }
    }
    ours.sort_by(f64::total_cmp);
    reference.sort_by(f64::total_cmp);
    let hash = b.iter().fold(0xcbf29ce484222325u64, |h, x| {
        (h ^ *x as u64).wrapping_mul(0x100000001b3)
    });
    println!(
        "{name},{hash:016x},{},{n},{:.2},{:.2}",
        b.len(),
        ours[4],
        reference[4]
    );
}
fn main() {
    #[cfg(feature = "yaxpeax")]
    println!("{}", three_way::HEADER);
    #[cfg(not(feature = "yaxpeax"))]
    println!("reference,fnv64,bytes,instructions,varcha_ns,reference_ns");
    let rows: [(&str, Profile, Visit, &[u8]); 6] = [
        (
            "iced-x86",
            varcha::x86::DEFAULT,
            ice,
            &[
                0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x20, 0x31, 0xc0, 0x48, 0x8b, 0x44, 0x24,
                0x08, 0x48, 1, 0xd8, 0x75, 0xf5, 0x48, 0x83, 0xc4, 0x20, 0x5d, 0xc3,
            ],
        ),
        (
            "fARM64",
            varcha::arm::DEFAULT,
            a64,
            &[
                0x20, 4, 0, 0x91, 0x20, 0, 2, 0x8b, 0x40, 0, 0, 0x54, 0x1f, 0x20, 3, 0xd5, 0xc0, 3,
                0x5f, 0xd6,
            ],
        ),
        (
            "fNET",
            varcha::cil::DEFAULT,
            il,
            &[2, 3, 0x58, 0x0a, 6, 0x1f, 4, 0x5a, 0x2a],
        ),
        (
            "fMIPS",
            varcha::mips::DEFAULT,
            m32,
            &[
                0x21, 0x40, 0x09, 0x01, 1, 0, 8, 0x25, 0, 0, 0, 0, 8, 0, 0xe0, 3, 0, 0, 0, 0,
            ],
        ),
        (
            "fPPC",
            varcha::power::DEFAULT,
            p64,
            &[
                0x38, 0x60, 0, 1, 0x38, 0x63, 0, 2, 0x60, 0, 0, 0, 0x4e, 0x80, 0, 0x20,
            ],
        ),
        (
            "fLUA",
            Profile::new(Target::Lua, 51),
            l51,
            &[0, 0, 0x80, 0, 1, 0, 0, 0, 12, 0, 0, 0, 30, 0, 0x80, 0],
        ),
    ];
    for (name, p, reference, b) in rows {
        if cfg!(feature = "yaxpeax") && p.target != Target::X86 {
            continue;
        }
        compare(name, p, reference, &b.repeat(4096))
    }
    #[cfg(feature = "yaxpeax")]
    if std::env::args().skip(1).any(|s| s == "--mixed") {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/benchmarks/x86-mixed.bin");
        let bytes = std::fs::read(path).expect("run python benchmarks/mixed/build.py first");
        three_way::compare("rust-x86-mixed", &bytes);
    }
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let xdata =
        std::fs::read_to_string(root.join("iced/src/UnitTests/Intel/Decoder/MemoryTest64.txt"))
            .unwrap();
    let mut add = Vec::new();
    let mut count = 0;
    for row in xdata.lines().filter(|l| l.contains(", Add_rm32_r32,")) {
        count += 1;
        let start = add.len();
        let hex = row.split(',').next().unwrap().replace(' ', "");
        for pair in hex.as_bytes().as_chunks::<2>().0 {
            add.push(u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap());
        }
        let bytes = &add[start..];
        let (i, _) = varcha::x86::decode_fields(varcha::x86::DEFAULT, bytes, 0, true).unwrap();
        assert_eq!(i.bytes.len(), bytes.len());
    }
    assert_eq!(count, 6098);
    compare("iced-x86-addresses", varcha::x86::DEFAULT, ice, &add);
    // Keep an explicit denominator and reject a changed sample. Every EVEX
    // input in scope is already classified by the independent fixture check.
    let mut evex = Vec::new();
    let mut evex38 = Vec::new();
    let mut covered38 = 0;
    let mut evex3a = Vec::new();
    let mut covered3a = 0;
    let mut evex5 = Vec::new();
    let mut evex6 = Vec::new();
    let mut covered56 = [0; 2];
    let mut x87 = Vec::new();
    let mut x87_count = 0;
    let mut hints = Vec::new();
    let mut hint_counts = [0; 2];
    let mut eligible = 0;
    let mut covered = 0;
    for file in ["DecoderTest64.txt", "DecoderTestMisc64.txt"] {
        let fixtures =
            std::fs::read_to_string(root.join("iced/src/UnitTests/Intel/Decoder").join(file))
                .unwrap();
        for line in fixtures
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.starts_with('#'))
        {
            let columns: Vec<_> = line.split(',').map(str::trim).collect();
            if columns[1] == "INVALID" || columns[4].contains("decopt=") {
                continue;
            }
            let hex = columns[0].replace(' ', "");
            let bytes: Vec<_> = hex
                .as_bytes()
                .as_chunks::<2>()
                .0
                .iter()
                .map(|b| u8::from_str_radix(std::str::from_utf8(b).unwrap(), 16).unwrap())
                .collect();
            // Select legacy ESC and WAIT rows by the actual opcode after
            // prefixes, independently of Varcha's current recognition.
            let start = bytes.iter().copied().position(|b| {
                !matches!(
                    b,
                    0x66 | 0x67
                        | 0x26
                        | 0x2e
                        | 0x36
                        | 0x3e
                        | 0x64
                        | 0x65
                        | 0xf0
                        | 0xf2
                        | 0xf3
                        | 0x40..=0x4f
                )
            });
            let opcode = start.map(|index| bytes[index]);
            let hle = columns[4]
                .split_ascii_whitespace()
                .any(|tag| matches!(tag, "xacquire" | "xrelease"));
            let hint = start.is_some_and(|n| matches!(&bytes[n..], [0x0f, 0x0d | 0x18..=0x1f, ..]));
            if hle || hint {
                let (i, _) = varcha::x86::decode_fields(varcha::x86::DEFAULT, &bytes, 0, true)
                    .unwrap_or_else(|e| panic!("{file} {line}: {e:?}"));
                assert_eq!(i.bytes.len(), bytes.len());
                assert_eq!(varcha::x86::hle(&i).is_some(), hle);
                assert_eq!(varcha::x86::hint_status(&i).is_some(), hint);
                hints.extend_from_slice(&bytes);
                hint_counts[usize::from(hle)] += 1;
            }
            if matches!(opcode, Some(0xd8..=0xdf | 0x9b)) {
                let (i, _) =
                    varcha::x86::decode_fields(varcha::x86::DEFAULT, &bytes, 0, true).unwrap();
                assert_eq!(i.bytes.len(), bytes.len());
                x87.extend_from_slice(&bytes);
                x87_count += 1;
            }
            if !columns[1].starts_with("EVEX_") {
                continue;
            }
            eligible += 1;
            let (i, _) = varcha::x86::decode_fields(varcha::x86::DEFAULT, &bytes, 0, true).unwrap();
            assert_eq!(i.bytes.len(), bytes.len());
            // Select by encoded prefix, independently of Varcha form IDs.
            // Include the known rounding disagreements in the boundary test.
            let start = bytes.iter().position(|&b| b == 0x62).unwrap();
            match bytes[start + 1] & 7 {
                1 => {
                    evex.extend_from_slice(&bytes);
                    covered += 1;
                }
                2 => {
                    evex38.extend_from_slice(&bytes);
                    covered38 += 1;
                }
                3 => {
                    evex3a.extend_from_slice(&bytes);
                    covered3a += 1;
                }
                5 => {
                    evex5.extend_from_slice(&bytes);
                    covered56[0] += 1;
                }
                6 => {
                    evex6.extend_from_slice(&bytes);
                    covered56[1] += 1;
                }
                other => panic!("unclassified EVEX map {other}"),
            }
        }
    }
    assert_eq!((eligible, covered, covered38), (13957, 4665, 5867));
    assert_eq!(covered3a, 1555);
    assert_eq!(covered56, [922, 948]);
    compare("iced-x86-evex", varcha::x86::DEFAULT, ice, &evex);
    compare("iced-x86-evex38", varcha::x86::DEFAULT, ice, &evex38);
    compare("iced-x86-evex3a", varcha::x86::DEFAULT, ice, &evex3a);
    compare("iced-x86-evex5", varcha::x86::DEFAULT, ice, &evex5);
    compare("iced-x86-evex6", varcha::x86::DEFAULT, ice, &evex6);
    assert_eq!(x87_count, 514);
    compare("iced-x86-x87", varcha::x86::DEFAULT, ice, &x87);
    assert_eq!(hint_counts, [113, 265]);
    compare(
        "iced-x86-hints",
        varcha::x86::DEFAULT,
        ice,
        &hints.repeat(32),
    );
    // Measure real method instruction streams without including metadata I/O.
    if cfg!(feature = "yaxpeax") {
        return;
    }
    let mut methods = Vec::new();
    for dir in ["", "framework2", "framework4", "net5", "net8", "net9"] {
        let corpus = std::fs::read(
            root.join("fNET/tests/data")
                .join(dir)
                .join("runtime-corpus.bin"),
        )
        .unwrap();
        let mut bytes = &corpus[4..];
        while !bytes.is_empty() {
            let size = u32::from_le_bytes(bytes[4..8].try_into().unwrap()) as usize;
            methods.extend_from_slice(&bytes[8..8 + size]);
            bytes = &bytes[8 + size..];
            let records = u32::from_le_bytes(bytes[..4].try_into().unwrap());
            bytes = &bytes[4..];
            for _ in 0..records {
                let extra = if bytes[8..10] == [0x45, 0] {
                    u64::from_le_bytes(bytes[10..18].try_into().unwrap()) as usize * 4
                } else {
                    0
                };
                bytes = &bytes[18 + extra..];
            }
        }
    }
    let raw = varcha::cil::DEFAULT.with_options(varcha::cil::RAW_PREFIXES);
    assert_eq!(varcha::Decoder::new(raw, &methods).unwrap().count(), 66130);
    compare("fNET-methods", raw, il, &methods);
    for (name, p, reference, words, be) in [
        (
            "fARM64-fp",
            varcha::arm::DEFAULT,
            a64 as Visit,
            [0x1e232841u32, 0x1e6638a4, 0x1e691907, 0x1f020c20],
            false,
        ),
        (
            "fMIPS-fp",
            varcha::mips::DEFAULT,
            m32,
            [0x46051840, 0x46262080, 0x46241432, 0x4603083e],
            false,
        ),
        (
            "fPPC-fp",
            varcha::power::DEFAULT,
            p64,
            [0xffe0282a, 0xefc1a82b, 0xffb50829, 0xfd2604b2],
            true,
        ),
    ] {
        let bytes: Vec<_> = words
            .into_iter()
            .flat_map(|w| if be { w.to_be_bytes() } else { w.to_le_bytes() })
            .collect();
        compare(name, p, reference, &bytes.repeat(4096));
    }
}
