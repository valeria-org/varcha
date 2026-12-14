//! Control data and black-box placement are identical in each paired comparison.
mod verify;

use current::{CompactDecoder, CompactInstruction};
use std::hint::black_box;
use std::time::Instant;
use varcha_core::{Instruction, Operand, State, Summary, Syntax};

// Each kernel produces the same digest of boundaries and IDs. Make the measured
// output separately observable, including all fields of retained records.
type Kernel = fn(&[u8], &CompactDecoder, &mut String) -> u64;

macro_rules! full {
    ($name:ident, $engine:ident, $item:ident, $text:ident, $consume:block) => {
        fn $name(bytes: &[u8], decoder: &CompactDecoder, $text: &mut String) -> u64 {
            let profile = decoder.profile();
            let mut pos = 0;
            let mut checksum = 0u64;
            while pos < bytes.len() {
                let ($item, _) = $engine::decode(profile, &bytes[pos..], pos as u64, State::default(), true).unwrap();
                $consume
                pos += $item.bytes.len();
                checksum += u64::from($item.code) + pos as u64;
            }
            checksum
        }
    };
}

macro_rules! kernels {
    ($engine:ident, $raw:ident, $record:ident, $summary:ident, $payload:ident, $effects:ident, $format:ident, $encode:ident) => {
        full!($raw, $engine, i, _text, {});
        full!($record, $engine, i, _text, {
            black_box(&i);
        });
        full!($summary, $engine, i, _text, {
            black_box(&Summary::from_instruction(&i, i.ip as usize));
        });
        full!($payload, $engine, i, _text, {
            let data = match i.operands[0] {
                Operand::Bytes(data) => Some(data),
                _ => None,
            };
            black_box(data);
        });
        full!($effects, $engine, i, _text, {
            black_box(&i.effects);
        });
        full!($format, $engine, i, text, {
            text.clear();
            $engine::format(&i, Syntax::Default, text).unwrap();
            black_box(text.as_str());
        });
        full!($encode, $engine, i, _text, {
            let mut buf = [0; 33];
            let _ = black_box($engine::encode(&i, i.ip, &mut buf));
            black_box(&buf);
        });
    };
}

kernels!(
    archived,
    old_raw,
    old_record,
    old_summary,
    old_payload,
    old_effects,
    old_format,
    old_encode
);
kernels!(
    current,
    new_raw,
    new_record,
    new_summary,
    new_payload,
    new_effects,
    new_format,
    new_encode
);

macro_rules! compact {
    ($name:ident, $item:ident, $consume:block) => {
        fn $name(bytes: &[u8], decoder: &CompactDecoder, _: &mut String) -> u64 {
            let mut pos = 0;
            let mut checksum = 0u64;
            while pos < bytes.len() {
                let $item = decoder.decode(&bytes[pos..], pos as u64, true).unwrap();
                $consume
                pos += $item.len();
                checksum += u64::from($item.code()) + pos as u64;
            }
            checksum
        }
    };
}

compact!(raw, i, {});
compact!(record, i, {
    black_box(&i);
});
compact!(expand, i, {
    black_box(&i.expand());
});
compact!(payload, i, {
    black_box(i.payload());
});
compact!(effects, i, {
    black_box(&i.effects());
});

fn summary(bytes: &[u8], decoder: &CompactDecoder, _: &mut String) -> u64 {
    let mut pos = 0;
    let mut checksum = 0u64;
    while pos < bytes.len() {
        let row = decoder
            .summary_at(&bytes[pos..], pos as u64, pos, true)
            .unwrap();
        black_box(&row);
        pos += row.len;
        checksum += u64::from(row.code) + pos as u64;
    }
    checksum
}

fn count(bytes: &[u8]) -> usize {
    let mut n = 0;
    let mut pos = 0;
    while pos < bytes.len() {
        n += 1;
        let byte = bytes[pos];
        pos += if (0x60..=0x7f).contains(&byte) {
            usize::from(byte - 0x5e)
        } else {
            1
        };
    }
    n
}

fn measure(label: &str, data: &[Vec<u8>], cycles: usize) {
    let kernels: [(&str, Kernel); 20] = [
        ("raw_old", old_raw),
        ("raw_new", new_raw),
        ("raw_compact", raw),
        ("record_old", old_record),
        ("record_new", new_record),
        ("record_compact", record),
        ("summary_old", old_summary),
        ("summary_new", new_summary),
        ("summary_compact", summary),
        ("payload_old", old_payload),
        ("payload_new", new_payload),
        ("payload_compact", payload),
        ("effects_old", old_effects),
        ("effects_new", new_effects),
        ("effects_compact", effects),
        ("format_old", old_format),
        ("format_new", new_format),
        ("encode_old", old_encode),
        ("encode_new", new_encode),
        ("expand_compact", expand),
    ];
    let decoder = CompactDecoder::new(current::DEFAULT).unwrap();
    let mut text = String::with_capacity(96);
    let instructions: usize = data.iter().map(|d| count(d)).sum();
    let reps = 40_000usize.div_ceil(instructions);
    let mut run = |kernel: Kernel| {
        let mut digest = 0u64;
        for _ in 0..reps {
            for bytes in data {
                digest =
                    digest.wrapping_add(kernel(black_box(bytes), black_box(&decoder), &mut text));
            }
        }
        black_box(digest)
    };
    let digest = run(old_raw);
    for (_, kernel) in kernels {
        assert_eq!(run(kernel), digest);
    }
    for cycle in 0..cycles {
        for step in 0..kernels.len() {
            let offset = if cycle % 2 == 0 {
                step
            } else {
                kernels.len() - 1 - step
            };
            let (name, kernel) = kernels[(offset + cycle / 2 * 7) % kernels.len()];
            let start = Instant::now();
            let checksum = run(kernel);
            let ns = start.elapsed().as_nanos();
            assert_eq!(checksum, digest);
            println!("{label},{cycle},{name},{instructions},{reps},{ns},{digest}");
        }
    }
}

fn main() {
    let mut args = std::env::args_os().skip(1);
    let command = args.next().unwrap();
    let contracts: Vec<_> = args.map(|path| std::fs::read(path).unwrap()).collect();
    if command == "verify" {
        println!(
            "record={} compact={} decoder={} summary={}",
            size_of::<Instruction>(),
            size_of::<CompactInstruction>(),
            size_of::<CompactDecoder>(),
            size_of::<Summary>()
        );
        verify::verify(&contracts);
        return;
    }
    let cycles = command.to_str().unwrap().parse().unwrap();
    println!("stream,cycle,kernel,instructions,repetitions,ns,digest");
    measure("contracts", &contracts, cycles);
    let mut all = Vec::new();
    for byte in 0..=u8::MAX {
        all.push(byte);
        if (0x60..=0x7f).contains(&byte) {
            all.extend(0..byte - 0x5f);
        }
    }
    measure("opcode_grid", &[all.repeat(64)], cycles);
    let short: Vec<_> = (0x60..=0x7f)
        .flat_map(|byte| {
            (0..byte - 0x5f).map(move |n| {
                let mut v = vec![byte];
                v.extend(0..n);
                v
            })
        })
        .collect();
    measure("short_push", &short, cycles);
}
