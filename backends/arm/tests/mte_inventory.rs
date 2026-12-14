//! LLVM MC assembly-first oracle for the 25 standalone MTE encodings.
//! The source corpus does not consult the backend's selectors or builders.
//! Tests only inspect bytes and never execute any examples.
#![cfg(all(feature = "asm", feature = "format"))]
use std::{
    collections::BTreeSet,
    fmt::Write as _,
    io::Write as _,
    process::{Command, Stdio},
};
use varcha_arm::{mte::Op, *};
use varcha_core::{
    Error, Instruction, State,
    printing::{Options, Printer},
};

fn sources() -> Vec<String> {
    // Use SP and XZR at every legal position. Include base/data overlap.
    let regs = [
        ("x0", "x1", "x2"),
        ("x11", "x11", "x11"),
        ("x30", "x29", "x28"),
        ("xzr", "sp", "xzr"),
        ("x0", "sp", "x0"),
        ("x6", "x7", "x7"),
    ];
    let sp = |s| if s == "xzr" { "sp" } else { s };
    let mut out = Vec::new();
    for op in ["addg", "subg"] {
        for offset in 0..64 {
            for tag in 0..16 {
                let (d, n, _) = regs[(offset + tag) % regs.len()];
                out.push(format!("{op} {}, {n}, #{}, #{tag}", sp(d), offset * 16));
            }
        }
    }
    for (d, n, m) in regs {
        out.push(format!("irg {}, {n}, {m}", sp(d)));
        out.push(format!("gmi {d}, {n}, {m}"));
        out.push(format!("subp {d}, {n}, {}", sp(m)));
        out.push(format!("subps {d}, {n}, {}", sp(m)));
        for op in ["ldgm", "stgm", "stzgm"] {
            out.push(format!("{op} {d}, [{n}]"));
        }
    }
    for k in 0..512 {
        let (r, n, _) = regs[k % regs.len()];
        let bytes = (k as i32 - 256) * 16;
        out.push(format!("ldg {r}, [{n}, #{bytes}]"));
        for op in ["stg", "stzg", "st2g", "stz2g"] {
            for addr in [
                format!("[{n}, #{bytes}]"),
                format!("[{n}, #{bytes}]!"),
                format!("[{n}], #{bytes}"),
            ] {
                out.push(format!("{op} {}, {addr}", sp(r)));
            }
        }
    }
    for k in 0..128 {
        let (a, n, b) = regs[k % regs.len()];
        let bytes = (k as i32 - 64) * 16;
        for addr in [
            format!("[{n}, #{bytes}]"),
            format!("[{n}, #{bytes}]!"),
            format!("[{n}], #{bytes}"),
        ] {
            out.push(format!("stgp {a}, {b}, {addr}"));
        }
    }
    assert_eq!(out.len(), 9130);
    out
}

fn raw_text(bytes: &[u8; 4], source: &mut String) {
    for byte in bytes {
        write!(source, "0x{byte:02x} ").unwrap();
    }
    source.push('\n');
}

fn llvm(triple: &str, src: String, disasm: bool) -> (Vec<([u8; 4], String)>, String, bool) {
    let mut cmd = Command::new("llvm-mc");
    cmd.args(["--triple", triple, "--show-encoding", "-mattr=+mte"]);
    if disasm {
        cmd.arg("--disassemble");
    }
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let writer = std::thread::spawn(move || stdin.write_all(src.as_bytes()));
    let output = child.wait_with_output().unwrap();
    writer.join().unwrap().unwrap();
    let rows = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .filter_map(|line| {
            let (asm, encoding) = line.split_once("// encoding: [")?;
            let data = encoding
                .split_once(']')?
                .0
                .split(',')
                .map(|s| u8::from_str_radix(&s[2..], 16).unwrap())
                .collect::<Vec<_>>();
            let name = asm.split_whitespace().collect::<Vec<_>>().join(" ");
            Some((data.try_into().unwrap(), name))
        })
        .collect();
    (
        rows,
        String::from_utf8(output.stderr).unwrap(),
        output.status.success(),
    )
}

fn accepted(triple: &str, src: String, disasm: bool) -> Vec<([u8; 4], String)> {
    let (rows, notes, ok) = llvm(triple, src, disasm);
    assert!(
        ok && notes.is_empty(),
        "{}",
        notes.chars().take(640).collect::<String>()
    );
    rows
}

// The input text predates assembly. Derive the expected displacement, update
// and data span without reading the decoder's operands, IDs or effect masks.
fn check_address(text: &str, i: &Instruction<'_>) -> bool {
    let Some((_, address)) = text.split_once('[') else {
        assert_eq!(mte::resolve_address(i, 0, None), Err(Error::Unsupported));
        return false;
    };
    let reg = address.split([',', ']']).next().unwrap();
    let base_id = if reg == "sp" {
        SP
    } else {
        32 + reg[1..].parse::<u16>().unwrap()
    };
    let name = text.split_whitespace().next().unwrap();
    let disp = address.split_once('#').map_or(0, |(_, suffix)| {
        suffix.trim_end_matches([']', '!']).parse::<i64>().unwrap()
    });
    let pre = address.ends_with('!');
    let post = address.contains("],");
    let (granules, written_bytes, bs) = match name {
        "ldg" | "stg" => (1, 0, None),
        "stzg" | "stgp" => (1, 16, None),
        "st2g" => (2, 0, None),
        "stz2g" => (2, 32, None),
        "ldgm" | "stgm" => (16, 0, Some(6)),
        "stzgm" => (128, 2048, Some(9)),
        _ => panic!("{text}"),
    };
    let base = 0x40f0u64;
    let adjusted = base.wrapping_add_signed(disp);
    let first = if bs.is_some() {
        0x4000
    } else if post {
        base
    } else {
        adjusted
    };
    let expected = mte::ResolvedAddress {
        address: first,
        granules,
        written_bytes,
        writeback: (pre || post).then_some((base_id, adjusted)),
    };
    assert_eq!(mte::resolve_address(i, base, bs), Ok(expected), "{text}");
    true
}

#[test]
#[ignore = "requires llvm-mc 21 on PATH"]
fn llvm_mte_assembly_and_disassembly() {
    let inputs = sources();
    let source = inputs.join("\n") + "\n";
    let oracle = accepted("aarch64", source.clone(), false);
    assert_eq!(oracle.len(), 9130);
    // A64 instruction bytes stay little-endian for a big-endian data ABI.
    let big = accepted("aarch64_be", source, false);
    let mut keys = BTreeSet::new();
    let mut raw = String::new();
    let mut printed = String::new();
    let mut explicit = String::new();
    let p = A64.with_options(MTE2);
    let mut transfers = 0;
    for (input, ((bytes, assembly), be)) in inputs.iter().zip(oracle.iter().zip(&big)) {
        assert_eq!((*bytes, assembly), (be.0, &be.1));
        raw_text(bytes, &mut raw);
        let (i, _) = decode(p, bytes, 0, State::default(), true)
            .unwrap_or_else(|e| panic!("{assembly} {e:?}"));
        assert!(i.available);
        let op = Op::of(&i).unwrap();
        keys.insert(i.code);
        transfers += usize::from(check_address(input, &i));
        let rebuilt = op.assemble(p, 0, i.operands()).unwrap();
        assert_eq!(i, Instruction { bytes, ..rebuilt });
        let mut out = [0; 4];
        encode(&rebuilt, 0x2000, &mut out).unwrap();
        assert_eq!(&out, bytes);
        let mut text = String::new();
        format(&i, Default::default(), &mut text).unwrap();
        // Arm prefers CMPP. LLVM 21 accepts it but emits SUBPS with XZR.
        if let Some(args) = assembly.strip_prefix("subps xzr, ") {
            assert_eq!(text, format!("cmpp {args}"));
        } else {
            assert_eq!(&text, assembly, "{bytes:02x?}");
        }
        writeln!(printed, "{text}").unwrap();
        render(
            &i,
            &mut Printer::new(
                &mut explicit,
                Options {
                    no_aliases: true,
                    ..Default::default()
                },
                None,
                None,
            ),
        )
        .unwrap();
        explicit.push('\n');
    }
    assert_eq!(transfers, 7058);
    assert_eq!(big.len(), oracle.len());
    assert_eq!(keys.len(), 25);
    // LLVM 21's disassembler flags STGP writeback overlap in the shared
    // pair decoder. Its assembler accepts these, and Arm's STGP operation
    // reads both data inputs before updating the base. Account for each
    // diagnostic separately and compare every returned byte and operand.
    let (disassembled, notes, ok) = llvm("aarch64", raw, true);
    assert!(ok && !notes.contains("error:"));
    let expected_warnings: Vec<_> = oracle
        .iter()
        .enumerate()
        .filter_map(|(index, (bytes, name))| {
            let word = u32::from_le_bytes(*bytes);
            let base = word >> 5 & 31;
            (name.starts_with("stgp ")
                && word & (1 << 23) != 0
                && base != 31
                && (word & 31 == base || word >> 10 & 31 == base))
                .then_some(index + 1)
        })
        .collect();
    let warnings: Vec<usize> = notes
        .lines()
        .filter(|l| l.contains("warning:"))
        .map(|l| {
            assert!(
                l.ends_with("warning: potentially undefined instruction encoding"),
                "{l}"
            );
            l.split(':').nth(1).unwrap().parse().unwrap()
        })
        .collect();
    assert_eq!(expected_warnings.len(), 86);
    assert_eq!(warnings, expected_warnings);
    for stage in [
        disassembled,
        accepted("aarch64", printed, false),
        accepted("aarch64", explicit, false),
    ] {
        assert_eq!(stage.len(), oracle.len());
        for (result, expected) in stage.iter().zip(&oracle) {
            assert_eq!(result, expected);
        }
    }
    eprintln!(
        "{} independent source rows, {} forms",
        oracle.len(),
        keys.len()
    );
}

#[test]
#[ignore = "requires llvm-mc 21 on PATH"]
fn llvm_mte_reserved_and_constrained() {
    let mut invalid = String::new();
    for base in [0xd920_0020, 0xd9a0_0020, 0xd9e0_0020] {
        for imm in 1..512u32 {
            let bytes = (base | imm << 12).to_le_bytes();
            raw_text(&bytes, &mut invalid);
            assert_eq!(
                decode(A64.with_options(MTE2), &bytes, 0, State::default(), true),
                Err(Error::Invalid)
            );
        }
    }
    let (rows, notes, _) = llvm("aarch64", invalid, true);
    assert!(rows.is_empty());
    assert_eq!(
        notes
            .matches("warning: invalid instruction encoding")
            .count(),
        1533
    );

    let mut dubious = String::new();
    let mut canonical = Vec::new();
    for base in [0x9182_0420u32, 0xd182_0420] {
        for bits in 1..=3 {
            let bytes = (base | bits << 14).to_le_bytes();
            raw_text(&bytes, &mut dubious);
            let p = A64.with_options(MTE);
            let (i, _) = decode(p, &bytes, 0, State::default(), true).unwrap();
            assert!(mte::info(&i).unwrap().constrained);
            let mut out = [0; 4];
            let fresh = Op::of(&i).unwrap().assemble(p, 0, i.operands()).unwrap();
            encode(&fresh, 0, &mut out).unwrap();
            canonical.push(out);
        }
    }
    let (rows, notes, _) = llvm("aarch64", dubious, true);
    assert_eq!(
        notes
            .matches("warning: potentially undefined instruction encoding")
            .count(),
        6
    );
    assert_eq!(
        rows.iter().map(|(bytes, _)| *bytes).collect::<Vec<_>>(),
        canonical
    );

    let rejected = [
        "irg xzr,x0",
        "stg xzr,[x1]",
        "ldg sp,[x0]",
        "ldgm x1,[sp,#16]",
        "subps sp,sp,sp",
        "gmi sp,x0,xzr",
        "stgp sp,xzr,[sp]",
        "addg sp,sp,#15,#1",
        "stzgm sp,[sp]",
        "subg x1,x2,#16,#16",
    ];
    let (rows, notes, ok) = llvm("aarch64", rejected.join("\n") + "\n", false);
    assert!(!ok && rows.is_empty());
    assert_eq!(notes.matches("error:").count(), rejected.len());
}
