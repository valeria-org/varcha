use std::io::Write;
use std::process::{Command, Stdio};
use varcha_arm::*;
use varcha_core::Profile;
pub fn profiles() -> [(Profile, &'static str); 6] {
    [
        (A32, "armv8a"),
        (A32.with_options(BIG_ENDIAN), "armebv8a"),
        (THUMB, "thumbv8a"),
        (THUMB.with_options(BIG_ENDIAN), "thumbebv8a"),
        (THUMB.with_options(M_PROFILE), "thumbv8m.main-none-eabi"),
        (
            THUMB.with_options(M_PROFILE | BIG_ENDIAN),
            "thumbebv8m.main-none-eabi",
        ),
    ]
}

pub fn llvm(input: String, triple: &str, mode: &str) -> String {
    let mut child = Command::new("llvm-mc")
        .args(["-triple", triple, mode])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let writer = std::thread::spawn(move || stdin.write_all(input.as_bytes()));
    let output = child.wait_with_output().unwrap();
    writer.join().unwrap().unwrap();
    assert!(
        output.status.success() && output.stderr.is_empty(),
        "{triple} {}",
        String::from_utf8_lossy(&output.stderr[..output.stderr.len().min(1200)])
    );
    String::from_utf8(output.stdout).unwrap()
}
