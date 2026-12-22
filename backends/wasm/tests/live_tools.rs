//! Differential checks against live `wat2wasm` and `node` tools.
//!
//! Skips gracefully when either executable is absent from `PATH`.
//! No fixture module is instantiated or executed; `node` runs only
//! `WebAssembly.validate` and `new WebAssembly.Module`.
use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use varcha_core::{Operand, Profile, State};
use varcha_wasm::{module::Module, *};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn tool_available(name: &str) -> bool {
    Command::new(name)
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn assemble_wat(wat: &str, flags: &[&str]) -> Vec<u8> {
    let id = COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = std::env::temp_dir();
    let wat_path = dir.join(format!("varcha_wasm_{pid}_{id}.wat"));
    let wasm_path = dir.join(format!("varcha_wasm_{pid}_{id}.wasm"));
    std::fs::write(&wat_path, wat).unwrap();
    let output = Command::new("wat2wasm")
        .args(flags)
        .arg(&wat_path)
        .arg("-o")
        .arg(&wasm_path)
        .output()
        .unwrap();
    let _ = std::fs::remove_file(&wat_path);
    assert!(
        output.status.success(),
        "wat2wasm {:?} failed: {}",
        flags,
        String::from_utf8_lossy(&output.stderr)
    );
    let bytes = std::fs::read(&wasm_path).unwrap();
    let _ = std::fs::remove_file(&wasm_path);
    bytes
}

fn node_validate_all(modules: &[(&str, Vec<u8>, bool)]) {
    let script = r#"
const rows = require('node:fs').readFileSync(0, 'utf8').trim().split('\n');
let bad = 0;
for (const row of rows) {
    const [label, expected, hex] = row.split(' ');
    const bytes = Buffer.from(hex, 'hex');
    const ok = WebAssembly.validate(bytes);
    if (ok !== (expected === 'true')) {
        console.error(`validate mismatch ${label}: got ${ok}, expected ${expected}`);
        bad++;
        continue;
    }
    if (ok) {
        new WebAssembly.Module(bytes);
    }
}
if (bad) process.exit(1);
"#;
    let mut child = Command::new("node")
        .args(["-e", script])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = std::io::BufWriter::new(child.stdin.take().unwrap());
        for (label, bytes, expected) in modules {
            write!(stdin, "{label} {expected} ").unwrap();
            for b in bytes {
                write!(stdin, "{b:02x}").unwrap();
            }
            writeln!(stdin).unwrap();
        }
        stdin.flush().unwrap();
    }
    assert!(child.wait().unwrap().success());
}

fn check_module_records(label: &str, profile: Profile, bytes: &[u8]) -> Option<Vec<u8>> {
    let m = Module::parse(bytes, profile)
        .unwrap_or_else(|e| panic!("{label}: Module::parse failed: {e:?}"));
    let need = m.validation_scratch(0).unwrap();
    let mut scratch = vec![0u8; need];
    m.validate(&mut scratch)
        .unwrap_or_else(|d| panic!("{label}: Module::validate failed: {d}"));
    let dec = CompactDecoder::new(profile).unwrap();
    let mut last_reencoded = None;
    for body in m.bodies() {
        let mut pos = 0usize;
        let expr = body.expression;
        let mut rebuilt = Vec::new();
        while pos < expr.len() {
            let (full, _) = decode(profile, &expr[pos..], pos as u64, State::default(), true)
                .unwrap_or_else(|e| panic!("{label}: decode @{pos} failed: {e:?}"));
            let (compact, _) = dec
                .read(&expr[pos..], pos as u64, State::default(), true)
                .unwrap();
            let (summary, _) = dec
                .scan(&expr[pos..], pos as u64, State::default(), pos, true)
                .unwrap();
            assert!(full.available, "{label}: unavailable op {}", full.mnemonic);
            assert_eq!(compact.expand(), full);
            assert_eq!(summary.len, full.bytes.len());
            assert_eq!(summary.code, full.code);
            let multi_select =
                full.code == 0x1c && matches!(full.operands[0], Operand::Bytes(b) if b.len() != 1);
            if matches!(full.code, 0x0e | 0x1f) || multi_select {
                rebuilt.extend_from_slice(full.bytes);
            } else {
                let inst = dec.decode_inst(&expr[pos..], pos as u64, true).unwrap();
                assert_eq!(Inst::from_bits(inst.to_bits()), Some(inst));
                assert_eq!(inst.to_instruction(profile, full.bytes), full);
                #[cfg(feature = "info")]
                assert_eq!(effects_inst(&inst), full.effects);
                #[cfg(feature = "format")]
                {
                    let mut a = String::new();
                    let mut b = String::new();
                    format(&full, varcha_core::Syntax::Default, &mut a).unwrap();
                    format_inst(&inst, &mut b).unwrap();
                    assert_eq!(a, b);
                }
                #[cfg(feature = "encode")]
                {
                    let mut tmp = [0u8; 32];
                    let n = encode_inst(&inst, pos as u64, &mut tmp).unwrap();
                    rebuilt.extend_from_slice(&tmp[..n]);
                }
                #[cfg(not(feature = "encode"))]
                rebuilt.extend_from_slice(full.bytes);
            }
            pos += full.bytes.len();
        }
        #[cfg(feature = "encode")]
        if body.index == 0 {
            let mut work = vec![0u8; m.validation_scratch(rebuilt.len()).unwrap()];
            let mut out = vec![0u8; bytes.len() + rebuilt.len() + 16];
            let n = m
                .replace_checked(0, &rebuilt, &mut work, &mut out)
                .unwrap_or_else(|d| panic!("{label}: replace_checked failed: {d}"));
            out.truncate(n);
            last_reencoded = Some(out);
        }
    }
    let _ = &mut last_reencoded;
    last_reencoded
}

#[test]
fn wat2wasm_and_node_differential() {
    if !tool_available("wat2wasm") || !tool_available("node") {
        eprintln!("skipping live_tools test: wat2wasm or node not available");
        return;
    }

    let cases: &[(&str, Profile, &[&str], &str)] = &[
        (
            "mvp",
            MVP,
            &[],
            r#"(module
                (memory 1 2)
                (global $g (mut i32) (i32.const 10))
                (func $add (param i32 i32) (result i32)
                    local.get 0
                    local.get 1
                    i32.add)
                (func (export "f") (param i32) (result i32)
                    (local i64 f32 f64)
                    i32.const 0
                    local.get 0
                    i32.store offset=4 align=4
                    i32.const 0
                    i32.load offset=4 align=4
                    global.get $g
                    call $add
                    local.get 0
                    block (result i32)
                        i32.const 1
                        i32.const 0
                        br_table 0 0
                    end
                    i32.add
                    i32.add)
            )"#,
        ),
        (
            "core2_simd",
            DEFAULT,
            &[],
            r#"(module
                (memory 1 1)
                (table 2 funcref)
                (func (export "s") (param v128 v128) (result i32)
                    (local v128)
                    local.get 0
                    v128.const i8x16 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15
                    i8x16.shuffle 0 16 1 17 2 18 3 19 4 20 5 21 6 22 7 23
                    local.get 1
                    i32x4.add
                    local.set 2
                    i32.const 0
                    local.get 2
                    v128.load32_lane offset=4 align=4 2
                    i32x4.extract_lane 2
                    i32.extend8_s)
                (func (result funcref)
                    ref.null func
                    ref.is_null
                    drop
                    ref.null func)
                (func (param i32 i32 i32) (result i32)
                    local.get 0
                    local.get 1
                    local.get 2
                    select (result i32))
            )"#,
        ),
        (
            "relaxed_simd",
            DEFAULT.with_options(RELAXED_SIMD),
            &["--enable-relaxed-simd"],
            r#"(module
                (func (export "r") (param v128 v128 v128) (result v128)
                    local.get 0
                    local.get 1
                    local.get 2
                    f32x4.relaxed_madd
                    local.get 0
                    i8x16.relaxed_swizzle)
            )"#,
        ),
        (
            "threads",
            DEFAULT.with_options(THREADS),
            &["--enable-threads"],
            r#"(module
                (memory 1 2 shared)
                (func (export "a") (param i32 i32) (result i32)
                    atomic.fence
                    local.get 0
                    local.get 1
                    i32.atomic.rmw.add offset=4 align=4
                    local.get 0
                    i32.const 1
                    memory.atomic.notify offset=0
                    i32.add)
            )"#,
        ),
        (
            "tail_call",
            DEFAULT.with_options(TAIL_CALL),
            &["--enable-tail-call"],
            r#"(module
                (type $t (func (param i32) (result i32)))
                (table 1 funcref)
                (elem (i32.const 0) $id)
                (func $id (type $t) local.get 0)
                (func (export "tc") (param i32) (result i32)
                    local.get 0
                    return_call $id)
                (func (export "tci") (param i32) (result i32)
                    local.get 0
                    i32.const 0
                    return_call_indirect (type $t))
            )"#,
        ),
        (
            "extended_const",
            DEFAULT.with_options(EXTENDED_CONST),
            &["--enable-extended-const"],
            r#"(module
                (import "e" "a" (global $a i32))
                (global $b i32 (i32.mul (i32.add (global.get $a) (i32.const 3)) (i32.const 5)))
                (func (export "g") (result i32) global.get $b)
            )"#,
        ),
    ];

    let mut to_node: Vec<(&str, Vec<u8>, bool)> = Vec::new();
    let mut reencoded_owned: Vec<(String, Vec<u8>)> = Vec::new();
    for &(label, profile, flags, wat) in cases {
        let wasm = assemble_wat(wat, flags);
        let reencoded = check_module_records(label, profile, &wasm);
        to_node.push((label, wasm, true));
        if let Some(re) = reencoded {
            reencoded_owned.push((format!("{label}_reencoded"), re));
        }
    }

    // Core 3.0 function-references and GC binary modules (WABT 1.0.36 predates
    // the final text syntax, while Node 22.22.1 validates both natively).
    let binary_cases: &[(&str, Profile, &[u8])] = &[
        (
            "function_references",
            DEFAULT.with_options(FUNCTION_REFERENCES),
            &[
                0, 97, 115, 109, 1, 0, 0, 0, // type section: type 0 = (i32) -> (i32)
                1, 6, 1, 0x60, 1, 0x7f, 1, 0x7f, // function section: func 0 has type 0
                3, 2, 1, 0, // element section: declarative funcref [0]
                9, 5, 1, 3, 0, 1, 0,
                // code section: call_ref 0 after ref.func 0; ref.as_non_null
                10, 11, 1, 9, 0, 0x20, 0, 0xd2, 0, 0xd4, 0x14, 0, 0x0b,
            ],
        ),
        (
            "gc",
            DEFAULT.with_options(FUNCTION_REFERENCES | GC),
            &[
                0, 97, 115, 109, 1, 0, 0, 0,
                // type section: type 0 = struct { i32, mut i32 }; type 1 = (i32) -> (i32)
                1, 12, 2, 0x5f, 2, 0x7f, 0, 0x7f, 1, 0x60, 1, 0x7f, 1, 0x7f,
                // function section: func 0 has type 1
                3, 2, 1, 1,
                // code section: struct.new 0, struct.get 0 0, ref.i31, i31.get_s
                10, 19, 1, 17, 0, 0x20, 0, 0x20, 0, 0xfb, 0, 0, 0xfb, 2, 0, 0, 0xfb, 28, 0xfb, 29,
                0x0b,
            ],
        ),
    ];
    for &(label, profile, wasm) in binary_cases {
        let reencoded = check_module_records(label, profile, wasm);
        to_node.push((label, wasm.to_vec(), true));
        if let Some(re) = reencoded {
            reencoded_owned.push((format!("{label}_reencoded"), re));
        }
    }
    for (label, bytes) in &reencoded_owned {
        to_node.push((label.as_str(), bytes.clone(), true));
    }

    // One negative module rejected by both varcha-wasm and Node.
    let invalid =
        b"\0asm\x01\0\0\0\x01\x05\x01\x60\0\x01\x7f\x03\x02\x01\0\x0a\x06\x01\x04\0\x42\x00\x0b";
    let bad = Module::parse(invalid, MVP).unwrap();
    let mut scratch = vec![0u8; bad.validation_scratch(0).unwrap()];
    assert!(bad.validate(&mut scratch).is_err());
    to_node.push(("invalid_i64_as_i32", invalid.to_vec(), false));

    node_validate_all(&to_node);
}
