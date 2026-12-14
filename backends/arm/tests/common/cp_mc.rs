use std::io::Write;
use std::process::{Command, Stdio};

pub fn mc(input: String, be: bool, dis: bool, cde: bool) -> String {
    let mut child = Command::new("llvm-mc")
        .args([
            if be {
                "-triple=thumbebv8.1m.main"
            } else {
                "-triple=thumbv8.1m.main"
            },
            if cde {
                "-mattr=+mve,+cdecp0,+cdecp1,+cdecp2,+cdecp3,+cdecp4,+cdecp5,+cdecp6,+cdecp7"
            } else {
                "-mattr=+mve"
            },
            if dis {
                "-disassemble"
            } else {
                "-show-encoding"
            },
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let feed = std::thread::spawn(move || stdin.write_all(input.as_bytes()));
    let output = child.wait_with_output().unwrap();
    feed.join().unwrap().unwrap();
    assert!(
        output.status.success() && output.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&output.stderr[..output.stderr.len().min(900)])
    );
    String::from_utf8(output.stdout).unwrap()
}

pub fn assemble(lines: &[String], be: bool, cde: bool) -> Vec<[u8; 4]> {
    let mut words = Vec::new();
    for line in mc(lines.join("\n") + "\n", be, false, cde).lines() {
        let Some((_, enc)) = line.split_once("encoding: [") else {
            continue;
        };
        let raw: Vec<_> = enc
            .split(']')
            .next()
            .unwrap()
            .split(',')
            .map(|s| u8::from_str_radix(s.trim().trim_start_matches("0x"), 16).unwrap())
            .collect();
        words.push(raw.try_into().unwrap());
    }
    assert_eq!(lines.len(), words.len());
    words
}
