//! Optional reference tools, restricted to tests.
use std::{
    io::Write,
    path::PathBuf,
    process::{Command, Stdio},
};

pub fn llvm(tool: &str, args: &[&str], input: Vec<u8>) -> Vec<u8> {
    // The Rust toolchain's LLVM_BIN can contain llc and llvm-objcopy
    // without llvm-mc. Resolve MC separately, using PATH by default.
    let key = if tool == "llvm-mc" {
        "LLVM_MC_BIN"
    } else {
        "LLVM_BIN"
    };
    let bin = std::env::var_os(key).map(PathBuf::from).unwrap_or_default();
    let mut child = Command::new(bin.join(tool))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("cannot start {} ({key}): {e}", bin.join(tool).display()));
    let mut stdin = child.stdin.take().unwrap();
    let writer = std::thread::spawn(move || stdin.write_all(&input));
    let out = child.wait_with_output().unwrap();
    writer.join().unwrap().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr[..out.stderr.len().min(2048)])
    );
    out.stdout
}
