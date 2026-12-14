//! External comparison of Intel assembly, machine code and Varcha's Intel output.
#![cfg(all(feature = "encode", feature = "format"))]

mod llvm;
use varcha_core::Syntax;
use varcha_x86::{DEFAULT, decode_fields, encode, format};

fn stack(lines: &mut Vec<String>) {
    let registers = [
        "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12",
        "r13", "r14", "r15", "r16", "r17", "r18", "r19", "r20", "r21", "r22", "r23", "r24", "r25",
        "r26", "r27", "r28", "r29", "r30", "r31",
    ];
    for a in registers {
        lines.push(format!("pushp {a}"));
        lines.push(format!("popp {a}"));
        // Intel APX rev. 7 §3.1.3.1.1 excludes these operands even on LLVM
        // versions that accept RSP or identical POP2 destinations.
        if a == "rsp" {
            continue;
        }
        for b in registers {
            if b == "rsp" {
                continue;
            }
            for hint in ["", "p"] {
                lines.push(format!("push2{hint} {a}, {b}"));
                if a != b {
                    lines.push(format!("pop2{hint} {a}, {b}"));
                }
            }
        }
    }
}

fn conditional(lines: &mut Vec<String>) {
    let conditions = [
        "o", "no", "b", "ae", "e", "ne", "be", "a", "s", "ns", "t", "f", "l", "ge", "le", "g",
    ];
    let sizes = [("byte", "b"), ("word", "w"), ("dword", "d"), ("qword", "")];
    for (cc, suffix) in conditions.iter().enumerate() {
        for mask in 0..16 {
            let dfv = ["of", "sf", "zf", "cf"]
                .into_iter()
                .enumerate()
                .filter_map(|(bit, name)| (mask & (8 >> bit) != 0).then_some(name))
                .collect::<Vec<_>>()
                .join(",");
            for (width, (size, end)) in sizes.iter().enumerate() {
                // Rotate through r8..r31 in both register and SIB fields.
                let reg = |offset: usize| 8 + (cc * 13 + mask * 5 + width + offset) % 24;
                let a = format!("r{}{end}", reg(0));
                let b = format!("r{}{end}", reg(11));
                let mem = format!("{size} ptr [r{} + r{}*4 - 44]", reg(7), reg(19));
                for op in ["ccmp", "ctest"] {
                    let text = format!("{op}{suffix} {{dfv={dfv}}}");
                    lines.push(format!("{text} {a}, {b}"));
                    lines.push(format!("{text} {mem}, {b}"));
                    lines.push(format!("{text} {a}, -7"));
                    lines.push(format!("{text} {mem}, 121"));
                    if op == "ccmp" {
                        lines.push(format!("{text} {a}, {mem}"));
                    }
                }
            }
        }
    }
}

#[test]
#[ignore = "Requires llvm-mc with x86 APX support on PATH"]
fn llvm_apx_inventory() {
    let mut lines = Vec::new();
    stack(&mut lines);
    assert_eq!(lines.len(), 3_846);
    conditional(&mut lines);
    assert_eq!(lines.len(), 3_846 + 16 * 16 * 4 * 9);
    let expected = llvm::assemble(&lines, Syntax::Intel);
    let mut printed = Vec::with_capacity(lines.len());
    for (src, bytes) in lines.iter().zip(&expected) {
        let (i, _) = decode_fields(DEFAULT, bytes, 0, true)
            .unwrap_or_else(|e| panic!("decode {src} {bytes:02x?} failed with {e:?}"));
        assert_eq!(i.bytes, bytes, "{src}");
        let mut out = [0; 15];
        let n =
            encode(&i, 0, &mut out).unwrap_or_else(|e| panic!("encode {src} failed with {e:?}"));
        assert_eq!(&out[..n], bytes, "{src}");
        let mut text = String::new();
        format(&i, Syntax::Intel, &mut text).unwrap();
        printed.push(text);
    }
    let reassembled = llvm::assemble(&printed, Syntax::Intel);
    for (n, actual) in reassembled.iter().enumerate() {
        assert_eq!(
            actual, &expected[n],
            "{} printed as {}",
            lines[n], printed[n]
        );
    }
    println!(
        "LLVM matched {} APX encodings and Intel renderings",
        lines.len()
    );
}
