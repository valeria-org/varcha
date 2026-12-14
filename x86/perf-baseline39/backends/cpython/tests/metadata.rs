use varcha_core::{Error, Result};
use varcha_cpython::metadata::*;

#[test]
fn handlers_and_absent_tables() {
    // CPython 3.11.9, try returning x[0], except IndexError returning None.
    let bytes = [0x82, 7, 10, 0, 0x8a, 10, 24, 3, 0x97, 1, 24, 3];
    let entries = exceptions(Some(&bytes), 54)
        .unwrap()
        .collect::<Result<Vec<_>>>()
        .unwrap();
    assert_eq!(entries.len(), 3);
    assert_eq!(
        entries[0],
        ExceptionEntry {
            start: 4,
            end: 18,
            target: 20,
            depth: 0,
            lasti: false
        }
    );
    assert_eq!(
        entries[1],
        ExceptionEntry {
            start: 20,
            end: 40,
            target: 48,
            depth: 1,
            lasti: true
        }
    );
    assert_eq!(entries[2].start, 46);
    assert!(matches!(exceptions(None, 54), Err(Error::Context)));
    assert!(matches!(locations(None, 54, 1), Err(Error::Context)));
    assert_eq!(exceptions(Some(&[]), 54).unwrap().count(), 0);
    assert_eq!(locations(Some(&[]), 54, 1).unwrap().count(), 0);
    #[cfg(feature = "encode")]
    {
        let mut out = [0xaa; 12];
        assert_eq!(
            encode_exceptions(&entries, 54, &mut out[..11]),
            Err(Error::Capacity(12))
        );
        assert_eq!(out, [0xaa; 12]);
        assert_eq!(encode_exceptions(&entries, 54, &mut out), Ok(12));
        assert_eq!(out, bytes);
    }
}

#[test]
fn malformed_tables_end_iteration() {
    for (bytes, error) in [
        (&[0, 1, 1, 0][..], Error::Invalid),
        (&[0x80, 1, 0x81, 0], Error::Invalid),
        (&[0xc0, 1, 1, 1, 0], Error::Invalid),
        (&[0xc1, 64, 64, 64, 64, 0], Error::Range),
        (&[0x80, 1, 1, 65], Error::Truncated),
        (&[0x80, 0, 1, 0], Error::Range),
        (&[0x80, 1, 4, 0], Error::Range),
    ] {
        let mut it = exceptions(Some(bytes), 8).unwrap();
        assert_eq!(it.next(), Some(Err(error)));
        assert_eq!(it.next(), None);
    }
    let bytes = [0x80, 2, 2, 0, 0x81, 2, 2, 0];
    assert_eq!(
        exceptions(Some(&bytes), 8).unwrap().nth(1),
        Some(Err(Error::Overlap))
    );
    for (bytes, error) in [
        (&[1][..], Error::Invalid),
        (&[0x80, 0x80], Error::Invalid),
        (&[0xf0, 0], Error::Truncated),
        (&[0xe8, 1], Error::Invalid),
        (&[0xe8, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f], Error::Range),
        (&[0xe8, 7], Error::Range),
        (&[0xf8], Error::Truncated),
        (&[0xff], Error::Range),
    ] {
        let mut it = locations(Some(bytes), 4, 2).unwrap();
        assert_eq!(it.next(), Some(Err(error)));
        assert_eq!(it.next(), None);
    }
}

#[cfg(feature = "encode")]
#[test]
fn multi_group_integers_and_large_size_queries() {
    let mut bytes = [0; 80];
    let length = 0x7fff_fffe;
    let e = ExceptionEntry {
        start: 0x2000_0000,
        end: length,
        target: length - 2,
        depth: (1 << 29) - 1,
        lasti: true,
    };
    let n = encode_exceptions(&[e], length, &mut bytes).unwrap();
    assert_eq!(n, 20);
    assert_eq!(
        exceptions(Some(&bytes[..n]), length).unwrap().next(),
        Some(Ok(e))
    );
    let large = Location {
        start: 0,
        end: length,
        position: None,
    };
    assert_eq!(
        encode_locations(&[large], length, 1, &mut []),
        Err(Error::Capacity(1 << 27))
    );
    let long = Location {
        start: 0,
        end: 2,
        position: Some(SourcePosition {
            line: 0,
            end_line: 600,
            column: Some(4400),
            end_column: Some(42),
        }),
    };
    let n = encode_locations(&[long], 2, 9000, &mut bytes).unwrap();
    assert_eq!(
        locations(Some(&bytes[..n]), 2, 9000).unwrap().next(),
        Some(Ok(long))
    );
}

#[test]
fn missing_positions_keep_the_previous_line() {
    let bytes = [0x80, 0x25, 0xf8, 0xe8, 3, 0xd8, 5, 6];
    let runs = locations(Some(&bytes), 8, 10)
        .unwrap()
        .collect::<Result<Vec<_>>>()
        .unwrap();
    assert_eq!(
        runs[0].position,
        Some(SourcePosition {
            line: 10,
            end_line: 10,
            column: Some(2),
            end_column: Some(7)
        })
    );
    assert_eq!(runs[1].position, None);
    assert_eq!(
        runs[2].position,
        Some(SourcePosition {
            line: 9,
            end_line: 9,
            column: None,
            end_column: None
        })
    );
    assert_eq!(runs[3].position.unwrap().line, 10);
    #[cfg(feature = "encode")]
    {
        let mut out = [0; 8];
        assert_eq!(encode_locations(&runs, 8, 10, &mut out), Ok(8));
        assert_eq!(out, bytes);
    }
}

#[cfg(feature = "relocate")]
#[test]
fn map_boundaries_and_validate_before_writing() {
    let bytes = Some(&[0x81, 2, 4, 3][..]);
    let mut out = [0xaa; 10];
    assert_eq!(
        remap_exceptions(bytes, 10, 10, |p| (p != 8).then_some(p), &mut out),
        Err(Error::Context)
    );
    assert_eq!(
        remap_exceptions(bytes, 10, 10, |p| Some(p + 1), &mut out),
        Err(Error::Alignment)
    );
    assert_eq!(
        remap_exceptions(bytes, 10, 10, |_| Some(0), &mut out),
        Err(Error::Range)
    );
    assert_eq!(
        remap_locations(Some(&[0xf8]), 2, 4, 1, |p| Some(p + 2), &mut out),
        Err(Error::Range)
    );
    assert_eq!(out, [0xaa; 10]);
    let n = remap_exceptions(bytes, 10, 10000, |p| Some(p + 9000), &mut out).unwrap();
    assert_eq!(n, 8);
    assert_eq!(
        exceptions(Some(&out[..n]), 10000).unwrap().next(),
        Some(Ok(ExceptionEntry {
            start: 9002,
            end: 9006,
            target: 9008,
            depth: 1,
            lasti: true
        }))
    );
    let map = |p| Some(p * 32);
    let locations_in = Some(&[0x80, 1][..]);
    assert_eq!(
        remap_locations(locations_in, 2, 64, 10, map, &mut out[..7]),
        Err(Error::Capacity(8))
    );
    assert_eq!(
        remap_locations(locations_in, 2, 64, 10, map, &mut out),
        Ok(8)
    );
    assert_eq!(&out[..8], &[0x87, 1, 0x87, 1, 0x87, 1, 0x87, 1]);
}

#[cfg(feature = "relocate")]
#[test]
#[ignore = "independent check requires an installed CPython 3.11.9"]
fn runtime_tables() {
    check_runtime_tables("python".into(), "3,11,9");
}

#[cfg(feature = "relocate")]
#[test]
#[ignore = "set VARCHA_PYTHON312 to CPython 3.12.10"]
fn py312_runtime_tables() {
    let exe = std::env::var_os("VARCHA_PYTHON312")
        .expect("set VARCHA_PYTHON312 to the CPython 3.12.10 executable");
    check_runtime_tables(exe, "3,12,10");
}

#[cfg(feature = "relocate")]
fn check_runtime_tables(exe: std::ffi::OsString, version: &str) {
    use std::process::Command;
    // Use CPython to check both identity and nontrivial remapping, without running any rewritten code.
    const SCRIPT: &str = r#"
import dis, sys
assert sys.implementation.name == "cpython" and sys.version_info[:3] == (VERSION)
def nested(x):
    with x:
        try:
            return x.f(
                x[0], x[1], x[2]
            )
        except (IndexError, ValueError):
            return None
        finally:
            x.close()
def gen(xs):
    for x in xs:
        yield from x
source='try:\n' + '    v = v + 1\n'*110 + 'except Exception:\n    pass\n' + '\n'*100 + 'v = ' + ' '*160 + '42'
samples = [nested.__code__, gen.__code__, compile(source,'large','exec')]
def handlers(c):
    return [(e.start,e.end,e.target,e.depth,e.lasti) for e in dis.Bytecode(c).exception_entries]
if len(sys.argv)==1:
    for c in samples:
        print(len(c.co_code), c.co_firstlineno, c.co_exceptiontable.hex() or '-', c.co_linetable.hex())
else:
    c = samples[int(sys.argv[1])]
    new = c.replace(co_code=b'\x09\x00'*len(c.co_code),
                    co_exceptiontable=bytes.fromhex(sys.argv[2]),
                    co_linetable=bytes.fromhex(sys.argv[3]))
    assert handlers(new) == [(a*2,b*2,t*2,d,l) for a,b,t,d,l in handlers(c)]
    assert list(new.co_positions()) == [p for p in c.co_positions() for _ in range(2)]
"#;
    fn unhex(s: &str) -> Vec<u8> {
        if s == "-" {
            return vec![];
        }
        s.as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
            .collect()
    }
    fn hex(bytes: &[u8]) -> String {
        use std::fmt::Write;
        let mut text = String::new();
        for b in bytes {
            write!(text, "{b:02x}").unwrap();
        }
        text
    }
    let script = SCRIPT.replace("VERSION", version);
    for ranges in [true, false] {
        let python = |args: &[String]| {
            let mut cmd = Command::new(&exe);
            cmd.args(["-I", "-B"]);
            if !ranges {
                cmd.args(["-X", "no_debug_ranges"]);
            }
            let output = cmd.args(["-c", &script]).args(args).output().unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            String::from_utf8(output.stdout).unwrap()
        };
        let fixtures = python(&[]);
        assert_eq!(fixtures.lines().count(), 3);
        for (index, line) in fixtures.lines().enumerate() {
            let mut parts = line.split_whitespace();
            let len = parts.next().unwrap().parse::<u64>().unwrap();
            let first = parts.next().unwrap().parse().unwrap();
            let eh = unhex(parts.next().unwrap());
            let lines = unhex(parts.next().unwrap());
            let mut buf = vec![0; 4 * (eh.len() + lines.len())];
            let n = remap_exceptions(Some(&eh), len, len, Some, &mut buf).unwrap();
            assert_eq!(&buf[..n], eh);
            let n = remap_locations(Some(&lines), len, len, first, Some, &mut buf).unwrap();
            assert_eq!(&buf[..n], lines);
            let map = |p| Some(2 * p);
            let n = remap_exceptions(Some(&eh), len, 2 * len, map, &mut buf).unwrap();
            let moved = hex(&buf[..n]);
            let n = remap_locations(Some(&lines), len, 2 * len, first, map, &mut buf).unwrap();
            python(&[index.to_string(), moved, hex(&buf[..n])]);
        }
    }
}
