use std::{
    io::Write,
    process::{Command, Stdio},
};
use varcha_core::Syntax;

pub fn assemble(lines: &[String], syntax: Syntax) -> Vec<Vec<u8>> {
    let mut child = Command::new("llvm-mc")
        .args(["-triple=x86_64", "-show-encoding"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let directive = if syntax == Syntax::Intel {
        ".intel_syntax noprefix"
    } else {
        ".att_syntax"
    };
    let source = format!("{directive}\n{}\n", lines.join("\n"));
    let writer = std::thread::spawn(move || stdin.write_all(source.as_bytes()));
    let output = child.wait_with_output().unwrap();
    writer.join().unwrap().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let encodings = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .filter_map(|s| s.split_once("encoding: ["))
        .map(|(_, body)| {
            body.split_once(']')
                .unwrap()
                .0
                .split(',')
                .map(|x| u8::from_str_radix(x.trim().trim_start_matches("0x"), 16).unwrap())
                .collect::<Vec<_>>()
        })
        .collect::<Vec<_>>();
    assert_eq!(encodings.len(), lines.len());
    encodings
}
