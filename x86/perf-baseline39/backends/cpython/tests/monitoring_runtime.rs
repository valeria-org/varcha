//! Optional exact-version oracle. Monitoring is set on fresh compiler output.
//! No function in the inspected code objects is called.
use std::process::Command;
use varcha_core::{Operand, State};
use varcha_cpython::{metadata::validate_code_object, *};

fn bytes(s: &str) -> Vec<u8> {
    if s == "-" {
        return Vec::new();
    }
    assert!(s.len().is_multiple_of(2));
    (0..s.len())
        .step_by(2)
        .map(|p| u8::from_str_radix(&s[p..p + 2], 16).unwrap())
        .collect()
}

#[test]
#[ignore = "set VARCHA_PYTHON312 to CPython 3.12.10"]
fn py312_monitoring_compiler_snapshots() {
    const P: varcha_core::Profile = PY312_MONITORED;
    let path =
        std::env::var_os("VARCHA_PYTHON312").expect("point VARCHA_PYTHON312 at CPython 3.12.10");
    let output = Command::new(path)
        .args(["-I", "-B", "-c", include_str!("monitoring_312.py")])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8(output.stdout).unwrap();
    let (mut slots, mut named, mut effects, mut objects, mut groups) = (0, 0, 0, 0, 0);
    let (mut words, mut hidden, mut prefixes) = (0, 0, 0);
    let mut seen = [false; 18];
    let (mut raw, mut resolved, mut baseline) = (Vec::new(), Vec::new(), Vec::new());
    let mut mask = 0u32;
    let mut next = 0;
    let mut expected = 0;
    for line in text.lines() {
        let row: Vec<_> = line.split_ascii_whitespace().collect();
        let number = |field: usize| row[field].parse::<usize>().unwrap();
        match row[0] {
            "slot" => {
                let code = row[1].parse::<u8>().unwrap();
                assert_eq!(slots, usize::from(code));
                slots += 1;
                if row[2] == "-" {
                    assert_eq!(name_for(P, code), None);
                    continue;
                }
                named += 1;
                assert_eq!(name_for(P, code), Some(row[2]));
                assert_eq!(baseline_opcode(P, code), row[3].parse().ok());
                if row[3] == "-" {
                    assert_eq!(cache_layout(P, code), None);
                } else {
                    assert_eq!(cache_words_for(P, code), number(4));
                    assert_eq!(
                        cache_layout(P, code)
                            .unwrap()
                            .iter()
                            .map(|f| f.words as usize)
                            .sum::<usize>(),
                        number(4)
                    );
                }
            }
            "effect" => {
                let (pop, push) = stack_io_for(
                    P,
                    row[1].parse().unwrap(),
                    row[2].parse().unwrap(),
                    Some(row[3] == "1"),
                )
                .unwrap();
                assert_eq!(
                    i32::from(push) - i32::from(pop),
                    row[4].parse::<i32>().unwrap(),
                    "{line}"
                );
                effects += 1;
            }
            "object" => {
                assert_eq!(next, raw.len());
                next = 0;
                mask = row[1].parse().unwrap();
                raw = bytes(row[2]);
                baseline = bytes(row[3]);
                let exceptions = bytes(row[5]);
                let positions = bytes(row[6]);
                resolved.resize(raw.len(), 0);
                assert_eq!(
                    resolve_monitoring(P, &raw, &baseline, 0, &mut resolved),
                    Ok(raw.len())
                );
                let mut out = vec![0xff; raw.len()];
                assert_eq!(deoptimize_stream(P, &resolved, 0, &mut out), Ok(raw.len()));
                assert_eq!(out, baseline);
                expected += validate_code_object(
                    P,
                    &resolved,
                    Some(&exceptions),
                    Some(&positions),
                    row[4].parse().unwrap(),
                    &mut vec![0; raw.len().div_ceil(8)],
                )
                .unwrap();
                if mask & 96 == 0 {
                    assert_eq!(raw, resolved);
                }
                objects += 1;
                words += raw.len() / 2;
            }
            "group" => {
                let (start, offset, end) = (number(1), number(2), number(3));
                assert_eq!(start, next);
                next = end;
                let (i, _) =
                    decode(P, &resolved[start..], start as u64, State::default(), true).unwrap();
                assert_eq!(i.code as u8, resolved[offset]);
                assert_eq!(start + i.opcode_offset, offset);
                assert_eq!(start + i.advance as usize, end);
                assert_eq!(
                    baseline_opcode(P, i.code as u8),
                    Some(row[4].parse().unwrap())
                );
                let target = match i.operands[0] {
                    Operand::Target(address) => Some(address),
                    _ => None,
                };
                assert_eq!(target, row[5].parse().ok());
                for n in (start..=offset).step_by(2) {
                    let op = raw[n];
                    if let Some(event) = monitoring_event(P, op, raw[n + 1]) {
                        assert_ne!(event as u32 & mask, 0);
                        if mask == event as u32 {
                            seen[usize::from(op - 237)] = true;
                        }
                    }
                    if matches!(op, 253 | 254) {
                        hidden += 1;
                        prefixes += usize::from(n < offset);
                        assert_eq!(resolved[n], baseline[n]);
                    } else {
                        assert_eq!(resolved[n], op);
                    }
                }
                assert_eq!(&resolved[offset + 1..end], &raw[offset + 1..end]);
                let plain = decode(
                    PY312,
                    &baseline[start..],
                    start as u64,
                    State::default(),
                    true,
                )
                .unwrap()
                .0;
                let restored = deoptimize(&i).unwrap();
                assert_eq!(restored.code, plain.code);
                assert_eq!(restored.operands, plain.operands);
                assert_eq!(i.effects, plain.effects);
                assert_eq!(i.flow, plain.flow);
                groups += 1;
            }
            other => panic!("unexpected oracle record: {other}"),
        }
    }
    assert_eq!(next, raw.len());
    assert_eq!(seen, [true; 18]);
    assert_eq!(expected, groups);
    assert_eq!(
        (slots, named, effects, objects, groups),
        (256, 193, 320, 48, 7716)
    );
    assert_eq!((words, hidden, prefixes), (8436, 1629, 80));
}
