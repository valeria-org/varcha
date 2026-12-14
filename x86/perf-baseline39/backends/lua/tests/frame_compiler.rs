//! Static frame and constant checks against pinned and freshly compiled chunks.
//! No input or edited chunk is executed.
#![cfg(feature = "relocate")]

use std::{
    env, fs,
    path::{Path, PathBuf},
    process::Command,
};
use varcha_core::Error;
use varcha_lua::{
    RAW_WORDS,
    chunk::{Chunk, DebugPolicy},
    decode,
};

const SOURCE: &str = r#"local function pipeline(receiver, f, ...)
    local a,b,c = ...
    local e,y,z
    local joined=a..b..c
    local t={a,b,c,joined}
    t.key=receiver.key
    exported = t.key
    local q=imported
    local r,s=f(a,b,c)
    local value=receiver:method(a,b,c)
    local wide=receiver:a_method_name_that_is_definitely_longer_than_forty_bytes()
    return value, joined, r, s, q, wide, ...
end
local function forward(f,...) return f(...) end
return pipeline,forward"#;

#[test]
#[ignore = "set VARCHA_LUA_FIXTURES and optionally VARCHA_LUAC_DIR"]
fn compiler_frame_spans() {
    let fixtures = PathBuf::from(env::var_os("VARCHA_LUA_FIXTURES").unwrap());
    for suffix in ["", "-stripped"] {
        let bytes = fs::read(fixtures.join(format!("common54{suffix}.luac"))).unwrap();
        let chunk = Chunk::parse(&bytes).unwrap();
        let p = chunk.prototype(0).unwrap();
        assert_eq!(p.stack_size, 7);
        let mut scratch = vec![0; p.code.len() + 4];
        for (invalid, valid, error) in [
            ([8, 0, 7, 0], [8, 0, 6, 0], Error::Range), // LOADNIL
            ([0x14, 3, 0, 0], [0x94, 2, 0, 0], Error::Range), // SELF
            ([0x44, 0, 255, 1], [0x44, 0, 7, 1], Error::Range), // CALL
            ([0x0e, 0, 0, 3], [0x0e, 0, 0, 2], Error::Context), // GETFIELD
        ] {
            let mut mutated = bytes.clone();
            mutated[p.code_offset + 4..p.code_offset + 8].copy_from_slice(&invalid);
            assert_eq!(Chunk::parse(&mutated).err(), Some(error));
            assert_eq!(p.splice(4..4, &invalid, &mut scratch), Err(error));
            let bad = [&p.code[..4], &invalid, &p.code[4..]].concat();
            let mut out = vec![0xa5; bytes.len() + 8];
            assert_eq!(
                chunk.rewrite(0, &bad, DebugPolicy::DropLocations, &mut out),
                Err(error)
            );
            assert!(out.iter().all(|&b| b == 0xa5));
            let moved = p.splice(4..4, &valid, &mut scratch).unwrap();
            let n = chunk
                .rewrite(0, moved, DebugPolicy::DropLocations, &mut out)
                .unwrap();
            let fresh = Chunk::parse(&out[..n]).unwrap().prototype(0).unwrap();
            assert_eq!(&fresh.code[4..8], &valid);
        }
    }

    let Some(root) = env::var_os("VARCHA_LUAC_DIR") else {
        eprintln!("Matched pinned frame checks. Set VARCHA_LUAC_DIR for live frame checks.");
        return;
    };
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"));
    let input = dir.join("frames.lua");
    let output = dir.join("frames.luac");
    fs::write(&input, SOURCE).unwrap();
    let mut total = 0;
    for version in ["5.1.5", "5.2.4", "5.3.6", "5.4.8"] {
        let compiler = Path::new(&root).join(format!("luac-{version}{}", env::consts::EXE_SUFFIX));
        let banner = Command::new(&compiler).arg("-v").output().unwrap();
        assert!(banner.status.success());
        assert!(
            String::from_utf8_lossy(&[banner.stdout, banner.stderr].concat()).contains(version)
        );
        for strip in [false, true] {
            let mut command = Command::new(&compiler);
            if strip {
                command.arg("-s");
            }
            let result = command
                .args(["-l", "-o"])
                .arg(&output)
                .arg(&input)
                .output()
                .unwrap();
            assert!(
                result.status.success(),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
            let listing = String::from_utf8_lossy(&result.stdout);
            let mut slots = listing
                .lines()
                .filter(|l| l.contains(" slots,"))
                .map(|l| l.split_whitespace().nth(2).unwrap().parse::<u8>().unwrap());
            let mut rows = listing.lines().filter_map(|line| {
                let mut fields = line.split_whitespace();
                let pc = fields.next()?.parse::<usize>().ok()?;
                if !fields.next()?.starts_with('[') {
                    return None;
                }
                Some((pc, fields.next()?))
            });
            let bytes = fs::read(&output).unwrap();
            let chunk = Chunk::parse(&bytes).unwrap();
            assert_eq!(chunk.prototype_count(), 3);
            let raw = chunk
                .profile()
                .with_options(chunk.profile().options | RAW_WORDS);
            for index in 0..chunk.prototype_count() {
                let p = chunk.prototype(index).unwrap();
                assert_eq!(slots.next(), Some(p.stack_size));
                for (n, word) in p.code.as_chunks::<4>().0.iter().enumerate() {
                    let i = decode(raw, word, (n * 4) as u64, Default::default(), true)
                        .unwrap()
                        .0;
                    assert_eq!(rows.next(), Some((n + 1, i.mnemonic)));
                    total += 1;
                }
                let mut scratch = vec![0; p.code.len()];
                let moved = p.splice(0..p.code.len(), p.code, &mut scratch).unwrap();
                let mut out = vec![0; bytes.len()];
                let n = chunk
                    .rewrite(index, moved, DebugPolicy::Preserve, &mut out)
                    .unwrap();
                assert_eq!(&out[..n], bytes);
            }
            assert_eq!(slots.next(), None);
            assert_eq!(rows.next(), None);
        }
    }
    assert_eq!(total, 400);
    println!("{total} words, 24 frames and byte-exact splices matched fresh luac output");
}
