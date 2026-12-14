//! Subprocess helpers shared by independent SVE comparisons. Only
//! submit assembly text and byte literals to the LLVM tools.
use std::fmt::Write as _;
use std::io::Write;
use std::process::{Command, Output, Stdio};

fn run(command: &mut Command, input: String) -> Output {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let writer = std::thread::spawn(move || stdin.write_all(input.as_bytes()));
    let output = child.wait_with_output().unwrap();
    writer.join().unwrap().unwrap();
    output
}

pub fn decode_lines(words: &[u32], attr: &str) -> Vec<Option<String>> {
    let mut input = String::new();
    for word in words {
        let [a, b, c, d] = word.to_le_bytes();
        writeln!(input, "0x{a:02x} 0x{b:02x} 0x{c:02x} 0x{d:02x}").unwrap();
    }
    let out = run(
        Command::new("llvm-mc").args(["--triple=aarch64", attr, "--disassemble"]),
        input,
    );
    assert!(out.status.success());
    let mut rejected = vec![false; words.len()];
    for line in String::from_utf8_lossy(&out.stderr)
        .lines()
        .filter(|s| s.contains("warning: invalid instruction"))
    {
        let line = line.split(':').nth(1).unwrap().parse::<usize>().unwrap() - 1;
        assert!(!rejected[line]);
        rejected[line] = true;
    }
    let data = String::from_utf8(out.stdout).unwrap();
    let mut lines = data
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with('.'));
    let result = rejected
        .into_iter()
        .map(|bad| (!bad).then(|| lines.next().unwrap().to_owned()))
        .collect();
    assert_eq!(lines.next(), None);
    result
}

pub fn compact(s: &str) -> String {
    s.split_whitespace().collect()
}

pub fn assemble(input: &str, llc: bool, attr: &str) -> Vec<u32> {
    let output = if llc {
        let program =
            std::env::var_os("VARCHA_LLVM_ARM23").expect("point VARCHA_LLVM_ARM23 at llc");
        let ir = input
            .lines()
            .map(|line| format!("module asm \"{line}\"\n"))
            .collect();
        run(
            Command::new(program).args([
                "-mtriple=aarch64",
                attr,
                "--show-mc-encoding",
                "-o",
                "-",
                "-",
            ]),
            ir,
        )
    } else {
        run(
            Command::new("llvm-mc").args(["--triple=aarch64", attr, "--show-encoding"]),
            input.to_owned(),
        )
    };
    assert!(
        output.status.success() && output.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
            .lines()
            .take(6)
            .collect::<Vec<_>>()
            .join("\n")
    );
    let words: Vec<_> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .filter_map(|line| {
            let (_, b) = line.split_once("// encoding: [")?;
            let data: Vec<_> = b
                .split_once(']')
                .unwrap()
                .0
                .split(',')
                .map(|s| u8::from_str_radix(s.trim().trim_start_matches("0x"), 16).unwrap())
                .collect();
            Some(u32::from_le_bytes(data.try_into().unwrap()))
        })
        .collect();
    assert_eq!(words.len(), input.lines().count());
    words
}
