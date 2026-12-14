//! Independent comparison with the WABT 1.0.39 opcode definitions.
//! This reference file is read only by this example, never by the library.
use std::{env, fs};
use varcha_wasm::{
    atomic::{self, Value},
    name,
};

fn ty(v: Value) -> &'static str {
    match v {
        // WABT lists the default memory32 signature.
        Value::Address | Value::I32 => "I32",
        Value::I64 => "I64",
        _ => panic!("unexpected atomic operand {v:?}"),
    }
}

fn main() {
    let path = env::args_os()
        .nth(1)
        .expect("path to WABT 1.0.39 opcode.def");
    let source = fs::read_to_string(path).unwrap();
    let mut slots = [false; 256];
    let mut tails = 0;
    for row in source
        .lines()
        .filter_map(|line| line.strip_prefix("WABT_OPCODE("))
    {
        let cols: Vec<_> = row.split(',').map(str::trim).collect();
        let mnemonic = cols[8].trim_matches('"');
        if cols[5] == "0" && matches!(cols[6], "0x12" | "0x13") {
            let code = u32::from_str_radix(&cols[6][2..], 16).unwrap();
            assert_eq!(name(code), Some(mnemonic));
            tails += 1;
        }
        if cols[5] != "0xfe" {
            continue;
        }
        let sub = u32::from_str_radix(cols[6].strip_prefix("0x").unwrap(), 16).unwrap();
        let op = atomic::operator(sub).unwrap_or_else(|| panic!("missing {sub:#x}"));
        assert_eq!(op.name, mnemonic, "subopcode {sub:#x}");
        assert_eq!(op.result.map_or("___", ty), cols[0], "{mnemonic} result");
        for k in 0..3 {
            assert_eq!(
                op.inputs.get(k).copied().map_or("___", ty),
                cols[k + 1],
                "{mnemonic} input {k}"
            );
        }
        let width = cols[4].parse::<u32>().unwrap();
        assert_eq!(
            op.align.map_or(0, |align| 1u32 << align),
            width,
            "{mnemonic} width"
        );
        assert_eq!(op.inputs.first() == Some(&Value::Address), width != 0);
        assert!(!slots[sub as usize]);
        slots[sub as usize] = true;
    }
    for (sub, listed) in slots.into_iter().enumerate() {
        assert_eq!(
            atomic::operator(sub as u32).is_some(),
            listed,
            "subopcode {sub:#x}"
        );
    }
    assert_eq!(slots.into_iter().filter(|x| *x).count(), 67);
    assert_eq!(tails, 2);
    println!(
        "Verified all 67 atomic signatures, access widths and names, plus direct and indirect tail-call names."
    );
}
