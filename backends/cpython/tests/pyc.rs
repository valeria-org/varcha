//! Zero-heap PEP 552 `.pyc` header and marshal v4 reader tests.
use std::path::Path;
use std::process::Command;
use varcha_core::Error;
use varcha_cpython::{PY311, PY312, pyc::*};

fn make_pyc(magic: [u8; 4], flags: u32, tail: [u8; 8], body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + body.len());
    out.extend_from_slice(&magic);
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&tail);
    out.extend_from_slice(body);
    out
}

#[test]
fn pep552_headers_timestamp_hash_and_errors() {
    let ts = make_pyc(MAGIC_PY311_BYTES, 0, [1, 2, 3, 4, 5, 6, 7, 8], &[]);
    let h = parse_header(&ts).unwrap();
    assert_eq!(h.profile, PY311);
    assert_eq!(h.magic, MAGIC_PY311_BYTES);
    assert_eq!(h.flags, 0);
    assert_eq!(
        h.validation,
        PycValidation::Timestamp {
            mtime: 0x0403_0201,
            source_size: 0x0807_0605,
        }
    );

    let hash_bytes = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80];
    let hs = make_pyc(MAGIC_PY312_BYTES, 3, hash_bytes, &[]);
    let h2 = parse_header(&hs).unwrap();
    assert_eq!(h2.profile, PY312);
    assert_eq!(
        h2.validation,
        PycValidation::Hash {
            check_source: true,
            source_hash: hash_bytes,
        }
    );

    let unchecked = make_pyc(MAGIC_PY312_BYTES, 1, hash_bytes, &[]);
    assert_eq!(
        parse_header(&unchecked).unwrap().validation,
        PycValidation::Hash {
            check_source: false,
            source_hash: hash_bytes,
        }
    );

    assert_eq!(parse_header(&ts[..15]), Err(Error::Truncated));
    assert_eq!(
        parse_header(&make_pyc([0, 0, 0x0d, 0x0a], 0, [0; 8], &[])),
        Err(Error::Unsupported)
    );
    assert_eq!(
        parse_header(&make_pyc(MAGIC_PY311_BYTES, 2, [0; 8], &[])),
        Err(Error::Invalid)
    );
    assert_eq!(
        parse_header(&make_pyc(MAGIC_PY312_BYTES, 4, [0; 8], &[])),
        Err(Error::Invalid)
    );
}

#[test]
fn synthetic_code_object_with_refs_and_nested_code() {
    // Build a minimal marshal v4 payload containing a root code object whose
    // co_consts holds a nested code object sharing filename via FLAG_REF / TYPE_REF.
    let mut m = Vec::new();
    // Root code object
    m.push(b'c');
    for v in [1u32, 0, 0, 2, 0] {
        m.extend_from_slice(&v.to_le_bytes());
    }
    // co_code: RETURN_CONST 0 (3.12)
    m.push(b's');
    m.extend_from_slice(&2u32.to_le_bytes());
    m.extend_from_slice(&[121, 0]);
    // Nested code object inside co_consts tuple of length 1
    m.extend_from_slice(&[b')', 1, b'c']);
    for v in [2u32, 1, 1, 3, 0x40] {
        m.extend_from_slice(&v.to_le_bytes());
    }
    // nested co_code: LOAD_FAST 0, RETURN_VALUE
    m.push(b's');
    m.extend_from_slice(&4u32.to_le_bytes());
    m.extend_from_slice(&[124, 0, 83, 0]);
    m.extend_from_slice(&[b')', 1, b'N']); // nested co_consts
    m.extend_from_slice(&[b')', 0]); // nested co_names
    m.extend_from_slice(&[b')', 2, b'z', 1, b'x', b'z', 1, b'y']); // nested localsplusnames
    m.push(b's');
    m.extend_from_slice(&2u32.to_le_bytes());
    m.extend_from_slice(&[CO_FAST_LOCAL, CO_FAST_LOCAL | 0x40]); // nlocals = 2
    // filename with FLAG_REF (slot 0)
    m.extend_from_slice(&[b'z' | 0x80, 6]);
    m.extend_from_slice(b"mod.py");
    m.extend_from_slice(&[b'z', 5]);
    m.extend_from_slice(b"inner");
    m.extend_from_slice(&[b'z', 5]);
    m.extend_from_slice(b"inner");
    m.extend_from_slice(&10u32.to_le_bytes()); // firstlineno
    m.push(b's');
    m.extend_from_slice(&0u32.to_le_bytes()); // linetable
    m.push(b's');
    m.extend_from_slice(&0u32.to_le_bytes()); // exceptiontable

    // Root remaining fields
    m.extend_from_slice(&[b')', 0]); // names
    m.extend_from_slice(&[b')', 1, b'z', 1, b'a']); // localsplusnames
    m.push(b's');
    m.extend_from_slice(&1u32.to_le_bytes());
    m.push(CO_FAST_LOCAL); // nlocals = 1
    // filename via TYPE_REF slot 0
    m.push(b'r');
    m.extend_from_slice(&0u32.to_le_bytes());
    m.extend_from_slice(&[b'z', 8]);
    m.extend_from_slice(b"<module>");
    m.extend_from_slice(&[b'z', 8]);
    m.extend_from_slice(b"<module>");
    m.extend_from_slice(&1u32.to_le_bytes()); // firstlineno
    m.push(b's');
    m.extend_from_slice(&0u32.to_le_bytes()); // linetable
    m.push(b's');
    m.extend_from_slice(&0u32.to_le_bytes()); // exceptiontable

    let raw = make_pyc(MAGIC_PY312_BYTES, 0, [0; 8], &m);
    let mut empty = [];
    assert_eq!(parse(&raw, &mut empty).unwrap_err(), Error::Scratch(1));

    let mut refs = [RefEntry::default(); 4];
    let parsed = parse(&raw, &mut refs).unwrap();
    assert_eq!(parsed.ref_count(), 1);
    let root = parsed.root().unwrap();
    assert_eq!(root.profile, PY312);
    assert_eq!(root.name, "<module>");
    assert_eq!(root.qualname, "<module>");
    assert_eq!(root.filename, "mod.py");
    assert_eq!(root.firstlineno, 1);
    assert_eq!(
        (
            root.argcount,
            root.posonlyargcount,
            root.kwonlyargcount,
            root.nlocals,
            root.stacksize
        ),
        (1, 0, 0, 1, 2)
    );
    assert_eq!(root.code, &[121, 0]);

    let mut visited = Vec::new();
    let count = parsed
        .visit_codes(|co| {
            visited.push(co);
            Ok(())
        })
        .unwrap();
    assert_eq!(count, 2);
    assert_eq!(visited[1].name, "inner");
    assert_eq!(visited[1].filename, "mod.py");
    assert_eq!(
        (
            visited[1].argcount,
            visited[1].posonlyargcount,
            visited[1].kwonlyargcount,
            visited[1].nlocals,
            visited[1].stacksize,
            visited[1].flags,
            visited[1].firstlineno,
        ),
        (2, 1, 1, 2, 3, 0x40, 10)
    );
    assert_eq!(visited[1].code, &[124, 0, 83, 0]);
}

#[test]
fn rejects_malformed_marshal_and_trailing_bytes() {
    let mut refs = [RefEntry::default(); 8];
    assert_eq!(
        parse(&make_pyc(MAGIC_PY311_BYTES, 0, [0; 8], b"N"), &mut refs).unwrap_err(),
        Error::Invalid
    );
    assert_eq!(
        parse(
            &make_pyc(MAGIC_PY311_BYTES, 0, [0; 8], &[b'r', 0, 0, 0, 0]),
            &mut refs
        )
        .unwrap_err(),
        Error::Invalid
    );
    assert_eq!(
        parse(&make_pyc(MAGIC_PY311_BYTES, 0, [0; 8], b"c"), &mut refs).unwrap_err(),
        Error::Truncated
    );
    assert_eq!(
        parse(
            &make_pyc(MAGIC_PY311_BYTES, 0, [0; 8], &[b'c' | 0x80, 0]),
            &mut refs
        )
        .unwrap_err(),
        Error::Truncated
    );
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

fn sweep_live_stdlib(python: &str, expected_profile: varcha_core::Profile) {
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
    assert!(
        !files.is_empty(),
        "expected stdlib .pyc files in {stdlib_dir}"
    );

    let mut refs = vec![RefEntry::default(); 8192];
    let mut pyc_count = 0usize;
    let mut code_count = 0usize;
    let mut inst_count = 0usize;
    let dec = varcha_cpython::CompactDecoder::new(expected_profile).unwrap();

    for path in files {
        let bytes = std::fs::read(&path).unwrap();
        let header = parse_header(&bytes).unwrap();
        assert_eq!(header.profile, expected_profile, "{}", path.display());
        let parsed = loop {
            match parse(&bytes, &mut refs) {
                Ok(p) => break p,
                Err(Error::Scratch(n)) => refs.resize(n.max(refs.len() * 2), RefEntry::default()),
                Err(e) => panic!("failed to parse {}: {e:?}", path.display()),
            }
        };
        let root = parsed.root().unwrap();
        assert_eq!(root.profile, expected_profile);
        let visited = parsed
            .visit_codes(|co| {
                code_count += 1;
                let mut ip = 0usize;
                while ip < co.code.len() {
                    let (ci, _) = dec.read(&co.code[ip..], ip as u64, Default::default(), true)?;
                    let inst = ci.try_inst()?;
                    assert_eq!(inst.advance(), ci.len() as u64);
                    inst_count += 1;
                    ip += ci.len();
                }
                assert_eq!(ip, co.code.len());
                Ok(())
            })
            .unwrap_or_else(|e| panic!("failed decoding {}: {e:?}", path.display()));
        assert!(visited >= 1);
        pyc_count += 1;
    }
    eprintln!(
        "live pyc sweep {:?}: files={pyc_count} code_objects={code_count} instructions={inst_count}",
        expected_profile
    );
    assert!(code_count > 1000);
}

#[test]
fn live_stdlib_pyc_311() {
    sweep_live_stdlib(
        "/home/claude/.local/share/uv/python/cpython-3.11-linux-x86_64-gnu/bin/python3.11",
        PY311,
    );
}

#[test]
fn live_stdlib_pyc_312() {
    sweep_live_stdlib(
        "/home/claude/.local/share/uv/python/cpython-3.12-linux-x86_64-gnu/bin/python3.12",
        PY312,
    );
}
