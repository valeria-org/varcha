//! Optional reference tools, restricted to tests.
use std::{
    io::Write,
    path::PathBuf,
    process::{Command, Stdio},
};

pub fn llvm(tool: &str, args: &[&str], input: Vec<u8>) -> Vec<u8> {
    let bin = std::env::var_os("LLVM_BIN")
        .map(PathBuf::from)
        .unwrap_or_default();
    let mut child = Command::new(bin.join(tool))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let writer = std::thread::spawn(move || stdin.write_all(&input));
    let out = child.wait_with_output().unwrap();
    writer.join().unwrap().unwrap();
    assert!(
        out.status.success() && out.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&out.stderr[..out.stderr.len().min(1600)])
    );
    out.stdout
}
