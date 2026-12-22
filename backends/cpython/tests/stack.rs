//! Tests for `metadata::analyze_stack` and live stdlib CPython validation.
use std::path::Path;
use std::process::Command;
use varcha_core::Error;
use varcha_cpython::{PY311, PY312, metadata::*, pyc};

fn run_stack(
    profile: varcha_core::Profile,
    code: &[u8],
    exceptions: Option<&[u8]>,
    stacksize: u32,
) -> varcha_core::Result<(u32, usize, usize)> {
    let needed = stack_scratch(code.len())?;
    let mut scratch = vec![0u8; needed];
    let map = analyze_stack(profile, code, exceptions, stacksize, &mut scratch)?;
    Ok((map.max_stack, map.reachable, map.total))
}

#[test]
fn stack_heights_branches_handlers_and_generators() {
    // LOAD_CONST 0, POP_JUMP_IF_FALSE -> 8, LOAD_CONST 1, RETURN_VALUE, LOAD_CONST 2, RETURN_VALUE
    let code = [100, 0, 114, 2, 100, 1, 83, 0, 100, 2, 83, 0];
    let needed = stack_scratch(code.len()).unwrap();
    let mut scratch = vec![0u8; needed];
    assert_eq!(
        analyze_stack(PY312, &code, Some(&[]), 1, &mut scratch[..needed - 1]).unwrap_err(),
        Error::Scratch(needed)
    );
    let map = analyze_stack(PY312, &code, Some(&[]), 1, &mut scratch).unwrap();
    assert_eq!((map.max_stack, map.reachable, map.total), (1, 6, 6));
    assert_eq!(map.height(0), Some(0));
    assert_eq!(map.height(2), Some(1));
    assert_eq!(map.height(4), Some(0));
    assert_eq!(map.height(6), Some(1));
    assert_eq!(map.height(8), Some(0));
    assert_eq!(map.height(10), Some(1));
    assert_eq!(map.height(1), None);
    assert_eq!(map.height(12), None);

    // Generator entry: RETURN_GENERATOR resumes into POP_TOP with depth 1.
    let generator = [75, 0, 1, 0, 151, 0, 121, 0];
    assert_eq!(run_stack(PY312, &generator, Some(&[]), 1), Ok((1, 4, 4)));
    assert_eq!(
        run_stack(PY312, &generator, Some(&[]), 0),
        Err(Error::Range)
    );

    // Exception handler seed: depth=0, lasti=true -> handler enters at height 2.
    let eh = [0x80, 1, 2, 1]; // [0, 2) -> target 4, depth 0, lasti
    let ex_code = [9, 0, 121, 0, 173, 3, 119, 1];
    assert_eq!(run_stack(PY312, &ex_code, Some(&eh), 2), Ok((2, 4, 4)));
    assert_eq!(run_stack(PY312, &ex_code, Some(&eh), 1), Err(Error::Range));

    // 3.11 FOR_ITER has edge-dependent pop/push: fallthrough +1, taken -1.
    let loop311 = [100, 0, 68, 0, 93, 2, 1, 0, 140, 3, 100, 0, 83, 0];
    assert_eq!(run_stack(PY311, &loop311, Some(&[]), 2), Ok((2, 7, 7)));

    // Empty code object with empty exception table is valid.
    assert_eq!(run_stack(PY312, &[], Some(&[]), 0), Ok((0, 0, 0)));
    assert_eq!(run_stack(PY312, &[], None, 0), Err(Error::Context));
}

#[test]
fn stack_rejects_underflow_overflow_and_bad_targets() {
    // Underflow on POP_TOP at entry.
    assert_eq!(
        run_stack(PY312, &[1, 0, 121, 0], Some(&[]), 4),
        Err(Error::Invalid)
    );
    // Exceeds co_stacksize.
    assert_eq!(
        run_stack(PY312, &[100, 0, 100, 1, 1, 0, 83, 0], Some(&[]), 1),
        Err(Error::Range)
    );
    // Inconsistent join height (height 2 from fallthrough vs height 0 from jump).
    assert_eq!(
        run_stack(
            PY312,
            &[100, 0, 114, 2, 100, 1, 100, 2, 83, 0],
            Some(&[]),
            2
        ),
        Err(Error::Invalid)
    );
    // Jump into EXTENDED_ARG operand word.
    assert_eq!(
        run_stack(PY312, &[110, 0, 144, 0, 121, 0], Some(&[]), 2),
        Ok((0, 2, 2))
    );
    assert_eq!(
        run_stack(PY312, &[110, 1, 144, 0, 121, 0], Some(&[]), 2),
        Err(Error::Invalid)
    );
    // Jump into inline CACHE word of BINARY_OP (122).
    assert_eq!(
        run_stack(PY312, &[110, 1, 122, 0, 0, 0, 121, 0], Some(&[]), 2),
        Err(Error::Invalid)
    );
    // Jump past end of code.
    assert_eq!(
        run_stack(PY312, &[110, 5, 121, 0], Some(&[]), 2),
        Err(Error::Range)
    );
    // Odd code length.
    assert_eq!(run_stack(PY312, &[9], Some(&[]), 1), Err(Error::Alignment));
}

fn collect_pyc_files(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_pyc_files(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("pyc") {
            out.push(path);
        }
    }
}

fn sweep_live_stack(python: &str, expected_profile: varcha_core::Profile) {
    if !Path::new(python).exists() {
        return;
    }
    let output = Command::new(python)
        .args([
            "-I",
            "-B",
            "-c",
            "import os; print(os.path.dirname(os.__file__))",
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
    let stdlib_dir = String::from_utf8(output.stdout).unwrap();
    let mut files = Vec::new();
    collect_pyc_files(Path::new(stdlib_dir.trim()), &mut files);
    files.sort();

    let mut refs = vec![pyc::RefEntry::default(); 8192];
    let mut scratch = Vec::new();
    let mut pyc_count = 0usize;
    let mut code_count = 0usize;
    let mut max_observed = 0u32;

    for path in files {
        let bytes = std::fs::read(&path).unwrap();
        let parsed = loop {
            match pyc::parse(&bytes, &mut refs) {
                Ok(p) => break p,
                Err(Error::Scratch(n)) => {
                    refs.resize(n.max(refs.len() * 2), pyc::RefEntry::default())
                }
                Err(e) => panic!("pyc parse failed for {}: {e:?}", path.display()),
            }
        };
        assert_eq!(parsed.header().profile, expected_profile);
        parsed
            .visit_codes(|co| {
                let need = stack_scratch(co.code.len())?;
                if scratch.len() < need {
                    scratch.resize(need, 0);
                }
                let map = analyze_stack(
                    co.profile,
                    co.code,
                    Some(co.exceptiontable),
                    co.stacksize,
                    &mut scratch,
                )
                .unwrap_or_else(|e| {
                    panic!(
                        "analyze_stack failed in {} ({}, stacksize={}, code_len={}): {e:?}",
                        path.display(),
                        co.qualname,
                        co.stacksize,
                        co.code.len()
                    )
                });
                assert!(map.max_stack <= co.stacksize);
                max_observed = max_observed.max(map.max_stack);
                code_count += 1;
                Ok(())
            })
            .unwrap();
        pyc_count += 1;
    }
    eprintln!(
        "live stack sweep {:?}: files={pyc_count} code_objects={code_count} max_stack={max_observed}",
        expected_profile
    );
    assert!(code_count > 1000);
}

#[test]
fn live_stdlib_stack_311() {
    sweep_live_stack(
        "/home/claude/.local/share/uv/python/cpython-3.11-linux-x86_64-gnu/bin/python3.11",
        PY311,
    );
}

#[test]
fn live_stdlib_stack_312() {
    sweep_live_stack(
        "/home/claude/.local/share/uv/python/cpython-3.12-linux-x86_64-gnu/bin/python3.12",
        PY312,
    );
}
