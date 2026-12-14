//! Whole-file compiler comparisons. Only compile and list, never run Lua code.
#![cfg(feature = "relocate")]

use std::{env, fs, path::Path, process::Command};
use varcha_core::Error;
use varcha_lua::chunk::Chunk;

fn compile(compiler: &Path, source: &str) -> Vec<u8> {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"));
    // Keep the source name constant. It is embedded in the binary chunk.
    let input = dir.join("locations.lua");
    let output = dir.join("locations.luac");
    fs::write(&input, source).unwrap();
    let result = Command::new(compiler)
        .arg("-o")
        .arg(&output)
        .arg(input)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    fs::read(output).unwrap()
}

fn compare(compiler: &Path, bytes: &[u8], expected: &[u8]) {
    assert_eq!(bytes, expected, "{compiler:?}");
    let file = Path::new(env!("CARGO_TARGET_TMPDIR")).join("locations-edited.luac");
    fs::write(&file, bytes).unwrap();
    let result = Command::new(compiler)
        .args(["-p", "-l", "-l"])
        .arg(file)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(String::from_utf8_lossy(&result.stdout).contains("locals ("));
}

fn source(gap: usize, assigns: usize, name: &str) -> String {
    // Preserve the line numbers of the original statements on both sides.
    let space = "\n".repeat(gap);
    let body = "b=a ".repeat(assigns);
    format!(
        "local function change(a,b)\n a=b\n{space}{body}\n local {name}=a\n a=b\n return {name}\nend\nreturn change\n"
    )
}

fn resize(compiler: &Path, gap: usize) {
    let original = compile(compiler, &source(gap, 1, "c"));
    let chunk = Chunk::parse(&original).unwrap();
    let p = chunk.prototype(1).unwrap();
    let movement = &p.code[4..8];
    let line = 3 + gap;
    assert_eq!(p.line(4), Ok(Some(line)));
    let mut scratch = vec![0; 2048];
    for copies in [0, 122, 123, 125, 126, 127, 128, 257] {
        let expected = compile(compiler, &source(gap, copies, "c"));
        let mut out = vec![0; expected.len()];
        let n = chunk
            .splice_with_debug(
                1,
                4..8,
                &movement.repeat(copies),
                &vec![line; copies],
                &mut scratch,
                &mut out,
            )
            .unwrap();
        compare(compiler, &out[..n], &expected);
        let changed = Chunk::parse(&out[..n]).unwrap();
        let local = changed.prototype(1).unwrap().locals().nth(2).unwrap();
        assert_eq!(local.start, 8 + 4 * copies);
        let mut back = vec![0; original.len()];
        let n = changed
            .splice_with_debug(
                1,
                4..4 + 4 * copies,
                movement,
                &[line],
                &mut scratch,
                &mut back,
            )
            .unwrap();
        compare(compiler, &back[..n], &original);
    }
}

fn rename(compiler: &Path) {
    let bytes = compile(compiler, &source(0, 1, "c"));
    let chunk = Chunk::parse(&bytes).unwrap();
    let p = chunk.prototype(1).unwrap();
    let lines = [2, 3, 4, 5, 6, 7];
    // Cross both Lua 5.4's variable count and Lua 5.3's short-string limit.
    for length in [126, 127, 253, 254] {
        let name = "c".repeat(length);
        let mut locals = p.locals().collect::<Vec<_>>();
        locals[2].name = Some(name.as_bytes());
        let expected = compile(compiler, &source(0, 1, &name));
        let mut out = vec![0; expected.len()];
        let n = chunk
            .rewrite_with_debug(1, p.code, &lines, &locals, &mut out)
            .unwrap();
        compare(compiler, &out[..n], &expected);
    }
}

fn groups(compiler: &Path) {
    const SOURCE: &str = "local function group(a,b)\n local f,t\n f=function() return b end t={} b=a\n return f,t,b\nend\nreturn group\n";
    let original = compile(compiler, SOURCE);
    let reference = compile(compiler, &SOURCE.replace("b=a", "b=a b=a"));
    let chunk = Chunk::parse(&original).unwrap();
    let p = chunk.prototype(1).unwrap();
    let start = p.word_lines().position(|l| l == Ok(Some(3))).unwrap() * 4;
    let end = p.word_lines().position(|l| l == Ok(Some(4))).unwrap() * 4;
    let group = &p.code[start..end];
    let mut extra = group.to_vec();
    extra.extend(&p.code[end - 4..end]);
    let mut out = vec![0xaa; reference.len()];
    let mut scratch = [0; 128];
    // Inline capture bindings in Lua 5.1 and NEWTABLE's EXTRAARG in 5.4
    // require a line for every physical word, with no mid-group splice.
    let mut grouped = 0;
    for ins in p.instructions() {
        let ins = ins.unwrap();
        if ins.bytes.len() > 4 {
            grouped += 1;
            let cut = ins.ip as usize + 4;
            assert_eq!(p.line(cut), Ok(Some(3)));
            assert_eq!(
                chunk.splice_with_debug(1, cut..cut, &[], &[], &mut scratch, &mut out),
                Err(Error::Context)
            );
            assert!(out.iter().all(|&b| b == 0xaa));
        }
    }
    assert_eq!(
        grouped,
        usize::from(matches!(chunk.profile().mode, 51 | 54))
    );
    let n = chunk
        .splice_with_debug(
            1,
            start..end,
            &extra,
            &vec![3; extra.len() / 4],
            &mut scratch,
            &mut out,
        )
        .unwrap();
    compare(compiler, &out[..n], &reference);
    let changed = Chunk::parse(&out[..n]).unwrap();
    let mut back = vec![0; original.len()];
    let n = changed
        .splice_with_debug(
            1,
            start..end + 4,
            group,
            &vec![3; group.len() / 4],
            &mut scratch,
            &mut back,
        )
        .unwrap();
    compare(compiler, &back[..n], &original);
}

#[test]
#[ignore = "set VARCHA_LUAC_DIR to the four pinned compiler binaries"]
fn compiler_debug_locations() {
    let root = env::var_os("VARCHA_LUAC_DIR").expect("VARCHA_LUAC_DIR is required");
    for version in ["5.1.5", "5.2.4", "5.3.6", "5.4.8"] {
        let compiler = Path::new(&root).join(format!("luac-{version}{}", env::consts::EXE_SUFFIX));
        let result = Command::new(&compiler).arg("-v").output().unwrap();
        assert!(result.status.success());
        assert!(
            String::from_utf8_lossy(&[result.stdout, result.stderr].concat()).contains(version)
        );
        resize(&compiler, 0);
        resize(&compiler, 127);
        rename(&compiler);
        groups(&compiler);
        println!(
            "luac {version}: 32 resizes, 4 local names and 2 group edits matched full debug files"
        );
    }
}
