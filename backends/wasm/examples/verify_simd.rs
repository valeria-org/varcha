//! Compare descriptors to independent listings, without copying any reference code into the build.
use std::{env, fs};
use varcha_wasm::simd::{Shape, Value, operator};

fn check_decoder(text: &str) {
    let (_, simd) = text.split_once("| 0xfd ->").expect("wg-3.0 SIMD prefix");
    let (simd, _) = simd.split_once("| n -> illegal").expect("decoder fallback");
    let mut seen = [false; 0x114];
    for arm in simd.split("\n    | ").skip(1) {
        let Some((number, body)) = arm.split_once("l ->") else {
            continue;
        };
        let sub = u32::from_str_radix(number.strip_prefix("0x").unwrap(), 16).unwrap();
        let symbol = body
            .rsplit(" in ")
            .next()
            .unwrap()
            .split_whitespace()
            .next()
            .unwrap();
        let op = operator(sub).unwrap_or_else(|| panic!("missing {sub:#x}"));
        assert_eq!(symbol, op.name.replace('.', "_"), "wg-3.0 {sub:#x}");
        assert_eq!(
            body.contains("memop s"),
            matches!(op.shape, Shape::Memory { .. })
        );
        assert_eq!(
            body.contains("laneidx s"),
            matches!(
                op.shape,
                Shape::Lane(_) | Shape::Shuffle | Shape::Memory { lanes: Some(_), .. }
            )
        );
        assert!(!seen[sub as usize]);
        seen[sub as usize] = true;
    }
    check_coverage(seen);
}

fn check_signature(text: &str) {
    fn ty(v: Value) -> &'static str {
        match v {
            Value::Address | Value::I32 => "I32",
            Value::I64 => "I64",
            Value::F32 => "F32",
            Value::F64 => "F64",
            Value::V128 => "V128",
        }
    }
    let mut seen = [false; 0x114];
    for row in text.lines().filter_map(|s| s.strip_prefix("WABT_OPCODE(")) {
        let cols: Vec<_> = row.split(',').map(str::trim).collect();
        if cols[5] != "0xfd" {
            continue;
        }
        let sub = u32::from_str_radix(cols[6].strip_prefix("0x").unwrap(), 16).unwrap();
        let op = operator(sub).unwrap_or_else(|| panic!("missing {sub:#x}"));
        assert_eq!(op.name, cols[8].trim_matches('"'), "WABT {sub:#x}");
        assert_eq!(op.result.map_or("___", ty), cols[0], "{} result", op.name);
        for index in 0..3 {
            assert_eq!(
                op.inputs.get(index).copied().map_or("___", ty),
                cols[1 + index],
                "{} operand {index}",
                op.name
            );
        }
        let bytes = match op.shape {
            Shape::Memory { max_align, .. } => 1u32 << max_align,
            _ => 0,
        };
        assert_eq!(bytes, cols[4].parse::<u32>().unwrap(), "{} memory", op.name);
        assert!(!seen[sub as usize]);
        seen[sub as usize] = true;
    }
    check_coverage(seen);
}

fn check_coverage(seen: [bool; 0x114]) {
    for (sub, listed) in seen.into_iter().enumerate() {
        assert_eq!(listed, operator(sub as u32).is_some(), "slot {sub:#x}");
    }
    assert_eq!(seen.into_iter().filter(|v| *v).count(), 256);
}

fn main() {
    let mut args = env::args_os().skip(1);
    let decoder = fs::read_to_string(args.next().expect("path to wg-3.0 decode.ml")).unwrap();
    let opcodes = fs::read_to_string(args.next().expect("path to WABT 1.0.39 opcode.def")).unwrap();
    check_decoder(&decoder.replace("\r\n", "\n"));
    check_signature(&opcodes);
    println!("Verified 236 fixed and 20 relaxed operators and 20 reserved slots.");
}
