//! Repeat the independent preset corpus at every byte boundary. The CSV
//! supplies profile names and bytes only. No expected result is taken from
//! a different Varcha reader or hard-coded from this test's output.
#![cfg(feature = "targets")]

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader};
use varcha::*;

#[derive(Default, Debug)]
struct Counts {
    inputs: usize,
    splits: usize,
    retry: usize,
    unavailable: usize,
    errors: usize,
    shorter: usize,
}

fn check(name: &str, decoder: &NativeDecoder, bytes: &[u8], counts: &mut Counts) {
    let p = decoder.profile();
    let start = Checkpoint {
        position: 37,
        ip: p.next_ip(u64::MAX - 3, 0),
        state: State::default(),
    };
    let whole = step(p, bytes, start.ip, start.state, true);
    counts.inputs += 1;
    match whole {
        Ok((i, _)) => {
            counts.unavailable += usize::from(!i.available);
            counts.shorter += usize::from(i.bytes.len() < bytes.len());
        }
        Err(_) => counts.errors += 1,
    }
    for cut in 0..=bytes.len() {
        let input = &bytes[..cut];
        counts.splits += 1;
        for last in [false, true] {
            let mut cursor = start;
            let mut decoded = None;
            let result = visit(p, input, &mut cursor, last, 1, |i| {
                assert_eq!(i.origin(), start);
                assert!(decoded.replace(*i).is_none());
                Ok(())
            });
            let expected = decoded.map(|i| Summary::from_instruction(&i, start.position));
            let mut brief = None;
            let mut scanned = start;
            let scan = visit_summaries(p, input, &mut scanned, last, 1, |s| {
                assert!(brief.replace(s).is_none());
                Ok(())
            });
            assert_eq!(
                (scan, scanned, brief),
                (result, cursor, expected),
                "{name} {bytes:02x?} cut {cut} last {last}"
            );
            let mut retained = None;
            let mut compact = start;
            let read = decoder.visit(input, &mut compact, last, 1, |at, v| {
                assert_eq!(at, start);
                let full = decoded.unwrap();
                assert_eq!(v.opcode_offset(), full.opcode_offset);
                assert_eq!(v.modifiers(), full.modifiers);
                assert_eq!(v.mnemonic(), full.mnemonic);
                assert_eq!(v.operands(), full.operands);
                assert_eq!(v.expand(), full);
                assert_eq!(v.summary(at.position), expected.unwrap());
                assert!(retained.replace(v.snapshot(at)?).is_none());
                Ok(())
            });
            assert_eq!(
                (read, compact),
                (result, cursor),
                "{name} {bytes:02x?} cut {cut} last {last}"
            );
            match result {
                Ok(1) => {
                    let i = decoded.unwrap();
                    assert_eq!(
                        retained.unwrap().view().as_deref(),
                        Ok(&i),
                        "{name} {bytes:02x?} cut {cut} last {last}"
                    );
                    assert_eq!(cursor.position, start.position + i.bytes.len());
                    assert_eq!(cursor.ip, p.next_ip(start.ip, i.advance));
                    assert_eq!(i.bytes, &bytes[..i.bytes.len()]);
                    if !last || cut == bytes.len() {
                        assert_eq!(
                            whole,
                            Ok((i, cursor.state)),
                            "{name} {bytes:02x?} cut {cut} last {last}"
                        );
                    }
                }
                Ok(n) => assert!(last && input.is_empty() && n == 0 && cursor == start),
                Err(err) => {
                    assert!(decoded.is_none() && retained.is_none());
                    assert_eq!(cursor, start);
                    if let Error::NeedMore(n) = err {
                        assert!(!last && n > 0);
                        counts.retry += 1;
                        if let Ok((i, _)) = whole
                            && cut < i.bytes.len()
                        {
                            assert!(
                                n <= i.bytes.len() - cut,
                                "{name} {bytes:02x?} cut {cut} need {n}"
                            );
                        }
                    } else if cut == bytes.len() || !last {
                        assert_eq!(whole, Err(err), "{name} {bytes:02x?} cut {cut} last {last}");
                    }
                }
            }
        }
    }
}

#[test]
fn preset_stream_controls() {
    for target in [Target::X86, Target::Arm] {
        let cases: &[&[u8]] = if target == Target::X86 {
            &[
                &[0x90],
                &[0xe8],
                &[0x9b, 0xdb, 0xe3],
                &[0x0f, 0xff],
                &[0xf0, 0x0f, 0x0d, 0x08],
                &[0x66; 16],
                &[0xe9, 1, 2, 3, 4],
            ]
        } else {
            &[
                &[0x1f, 0x20, 3, 0xd5],
                &[0x00, 0x00, 0x00, 0x14],
                &[0xff; 4],
                &[0x1f, 0x20, 3],
            ]
        };
        for &(name, p) in presets(target) {
            let d = NativeDecoder::new(p).unwrap();
            let mut counts = Counts::default();
            for bytes in cases {
                check(name, &d, bytes, &mut counts);
            }
            assert!(counts.retry > 0 && counts.errors > 0, "{name} {counts:?}");
        }
    }
}

// Input bytes are shared with the general x86 ISA preset of each width.
type Processors = BTreeMap<u32, Vec<(&'static str, NativeDecoder, Counts)>>;

fn processors() -> Processors {
    let mut result = BTreeMap::new();
    for &cpu in x86::PROCESSORS {
        for mode in [16, 32, 64] {
            let reader = NativeDecoder::new(cpu.profile(mode).unwrap()).unwrap();
            result
                .entry(mode)
                .or_insert_with(Vec::new)
                .push((cpu.name, reader, Counts::default()));
        }
    }
    result
}

fn verify_processors(cpus: Processors) {
    let mut expected = BTreeMap::new();
    for line in include_str!("../../../coverage/x86-processors.csv")
        .lines()
        .skip(1)
    {
        let row: Vec<_> = line.split(',').collect();
        expected.insert(row[0], row);
    }
    let mut totals = Counts::default();
    for (mode, group) in cpus {
        for (name, _, counts) in group {
            let id = format!("{name}/{mode}");
            let row = expected.remove(id.as_str()).unwrap();
            let number = |n: usize| row[n].parse::<usize>().unwrap();
            assert_eq!(counts.inputs, number(9), "{name}");
            assert_eq!(counts.errors, number(13), "{name}");
            assert_eq!(counts.shorter, number(12), "{name}");
            assert_eq!(counts.unavailable, number(11), "{name}");
            println!("{id} {counts:?}");
            totals.inputs += counts.inputs;
            totals.splits += counts.splits;
            totals.retry += counts.retry;
        }
    }
    assert!(expected.is_empty());
    assert_eq!(
        (totals.inputs, totals.splits, totals.retry),
        (1_165_356, 8_554_185, 7_388_513)
    );
}

#[test]
#[ignore = "requires --details from tools/check_preset_identity.py"]
fn independent_preset_streams() {
    let path = std::env::var_os("VARCHA_PRESET_INPUTS").expect("VARCHA_PRESET_INPUTS");
    let file = std::fs::File::open(path).unwrap();
    let mut cpus = processors();
    let mut groups = BTreeMap::new();
    for target in [Target::X86, Target::Arm] {
        for &(name, p) in presets(target) {
            groups.insert(name, (NativeDecoder::new(p).unwrap(), Counts::default()));
        }
    }
    let mut rows = BufReader::new(file).lines();
    assert!(rows.next().unwrap().unwrap().starts_with("preset,input,"));
    for line in rows {
        let line = line.unwrap();
        let mut fields = line.split(',');
        let name = fields.next().unwrap();
        let hx = fields.next().unwrap();
        assert!(!hx.is_empty() && hx.len() <= 30 && hx.len().is_multiple_of(2));
        let mut bytes = [0; 15];
        for (index, slot) in bytes.iter_mut().take(hx.len() / 2).enumerate() {
            *slot = u8::from_str_radix(&hx[2 * index..2 * index + 2], 16).unwrap();
        }
        let (decoder, counts) = groups.get_mut(name).unwrap();
        let input = &bytes[..hx.len() / 2];
        check(name, decoder, input, counts);
        if matches!(name, "x86-16" | "x86-32" | "x86-64") {
            for (cpu, reader, totals) in cpus.get_mut(&decoder.profile().mode).unwrap() {
                check(cpu, reader, input, totals);
            }
        }
    }
    let mut sets = [Counts::default(), Counts::default()];
    for line in include_str!("../../../coverage/native-presets.csv")
        .lines()
        .skip(1)
    {
        let mut cols = line.split(',');
        let name = cols.next().unwrap();
        let (reader, counts) = groups.remove(name).unwrap();
        if counts.inputs != 0 {
            assert_eq!(
                counts.inputs,
                cols.nth(8).unwrap().parse::<usize>().unwrap(),
                "{name}"
            );
            println!("{name} {counts:?}");
            let totals = &mut sets[usize::from(reader.profile().target == Target::Arm)];
            totals.inputs += counts.inputs;
            totals.splits += counts.splits;
            totals.retry += counts.retry;
        }
    }
    assert!(groups.is_empty() && sets.iter().any(|c| c.inputs > 0));
    if sets[0].inputs > 0 {
        verify_processors(cpus);
    }
    // Require every preset of each supplied target and review changes to
    // incomplete reads even when every final instruction is unchanged.
    let reviewed = [
        (224_375, 1_654_318, 1_182_667),
        (556_548, 2_782_740, 2_226_192),
    ];
    for (counts, expected) in sets.iter().zip(reviewed) {
        if counts.inputs > 0 {
            assert_eq!((counts.inputs, counts.splits, counts.retry), expected);
        }
    }
}
