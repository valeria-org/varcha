//! PUC Lua source and compiler checks. Inputs and edits are never executed.
#![cfg(feature = "relocate")]

use std::{
    env, fs,
    path::{Path, PathBuf},
    process::Command,
};
use varcha_core::Error;
use varcha_lua::{
    arithmetic::{Arithmetic, Input::*, Operation::*},
    chunk::{Chunk, DebugPolicy, ForKind, Prototype},
};

const SOURCE: &str = r#"local function arithmetic(a,b)
    return a+b,a-b,a*b,a%b,a^b,a/b,a//b,a&b,a|b,a~b,a<<b,a>>b,
           a+1000,a-1000,a*1000,a%1000,a^1000,a/1000,a//1000,a&1000,a|1000,a~1000,
           1000+a,1000*a,1000&a,1000|a,1000~a,
           a+128,128+a,a-127,a>>128,a<<127,128<<a,
           a+(-127),a-(-127),a>>(-127),a<<(-127),(-127)<<a,
           a+4.25,a-128,a+(-128)
end
local function numeric(n) for i=1,n do n=n+1 end return n end
local function generic(t) for k,v in pairs(t) do t[k]=v end return t end
return arithmetic,numeric,generic"#;

const LOOPS: &str = r#"local function numeric(n,m) for i=1,n do n=m end return n end
local function generic(t) for k,v in pairs(t) do t[k]=v end return t end
local function nested(t,n) for k,v in pairs(t) do for i=1,n do t[i]=v end end return t end
return numeric,generic,nested"#;

#[test]
#[ignore = "set VARCHA_LUA_FIXTURES and optionally VARCHA_LUAC_DIR"]
fn compiler_pairs() {
    let fixtures = PathBuf::from(env::var_os("VARCHA_LUA_FIXTURES").unwrap());
    for suffix in ["", "-stripped"] {
        let pc = |n: usize| (n - 1) * 4;
        for mode in 51..=53 {
            let bytes = fs::read(fixtures.join(format!("common{mode}{suffix}.luac"))).unwrap();
            let p = Chunk::parse(&bytes).unwrap().prototype(1).unwrap();
            let base = if mode == 51 { 3 } else { 2 };
            let n = p.for_loop(pc(6)).unwrap();
            assert_eq!(n, p.for_loop(pc(8)).unwrap());
            assert_eq!((n.body, n.step, n.exit), (pc(7), pc(8), pc(9)));
            assert_eq!(n.registers(), base..base + 4);
            let g = p.for_loop(pc(12)).unwrap();
            assert_eq!(p.for_loop(pc(19)), Ok(g));
            assert_eq!(p.for_loop(pc(20)), Ok(g));
            assert!(p.for_loop(pc(17)).is_err()); // another JMP to the same step
            assert_eq!((g.body, g.step, g.exit), (pc(13), pc(19), pc(21)));
            assert_eq!(g.registers(), base..base + 6);
            assert_eq!(p.arithmetic(0), Err(Error::Profile));
        }
        let bytes = fs::read(fixtures.join(format!("common54{suffix}.luac"))).unwrap();
        let p = Chunk::parse(&bytes).unwrap().prototype(1).unwrap();
        // All offsets from common54.listing. PC 1 is the first word.
        let numeric = p.for_loop(pc(8)).unwrap();
        assert_eq!(
            (numeric.body, numeric.step, numeric.exit),
            (pc(9), pc(11), pc(12))
        );
        assert_eq!(numeric.registers(), 2..6);
        let generic = p.for_loop(pc(24)).unwrap();
        assert_eq!(generic.kind, ForKind::Generic { results: 2 });
        assert_eq!(
            (generic.prep, generic.body, generic.step, generic.exit),
            (pc(15), pc(16), pc(23), pc(25))
        );
        assert_eq!(generic.registers(), 2..9);
        for (at, b) in [(3, 0), (9, 5), (21, 7)] {
            assert_eq!(
                p.arithmetic(pc(at)),
                Ok(Arithmetic {
                    operation: Add,
                    destination: 1,
                    left: Register(1),
                    right: Register(b)
                })
            );
        }
    }

    let Some(root) = env::var_os("VARCHA_LUAC_DIR") else {
        eprintln!(
            "Matched pinned listings. Set VARCHA_LUAC_DIR for live arithmetic and loop comparisons."
        );
        return;
    };
    for version in ["5.1.5", "5.2.4", "5.3.6", "5.4.8"] {
        let compiler = Path::new(&root).join(format!("luac-{version}{}", env::consts::EXE_SUFFIX));
        let banner = Command::new(&compiler).arg("-v").output().unwrap();
        assert!(banner.status.success());
        assert!(
            String::from_utf8_lossy(&[banner.stdout, banner.stderr].concat()).contains(version)
        );
        for strip in [false, true] {
            compare_loops(&compiler, strip);
            if version == "5.4.8" {
                compare(&compiler, strip);
            }
        }
    }
    println!("82 arithmetic pairs, 66 loop edits and 6 pair edits matched fresh luac output");
}

fn compile(compiler: &Path, source: &str, strip: bool) -> (Vec<u8>, String) {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"));
    let input = dir.join("pairs.lua");
    let output = dir.join("pairs.luac");
    fs::write(&input, source).unwrap();
    let mut command = Command::new(compiler);
    if strip {
        command.arg("-s");
    }
    let result = command
        .args(["-l", "-o"])
        .arg(&output)
        .arg(input)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    (
        fs::read(output).unwrap(),
        String::from_utf8_lossy(&result.stdout).into_owned(),
    )
}

fn check_pairs(p: Prototype<'_>, listing: &str) {
    let mut names = listing.lines().filter_map(|line| {
        let (fields, comment) = line.split_once("; ")?;
        fields
            .contains("MMBIN")
            .then(|| comment.split_whitespace().next().unwrap())
    });
    let r = Register(0);
    let k = Constant(0);
    let mut expected = Vec::new();
    for op in [
        Add, Sub, Mul, Mod, Pow, Div, IDiv, Band, Bor, Bxor, Shl, Shr,
    ] {
        expected.push((op, r, Register(1)));
    }
    for op in [Add, Sub, Mul, Mod, Pow, Div, IDiv, Band, Bor, Bxor] {
        expected.push((op, r, k));
    }
    for op in [Add, Mul, Band, Bor, Bxor] {
        expected.push((op, k, r));
    }
    expected.extend([
        (Add, r, Immediate(128)),
        (Add, Immediate(128), r),
        (Sub, r, Immediate(127)),
        (Shr, r, Immediate(128)),
        (Shl, r, Immediate(127)),
        (Shl, Immediate(128), r),
        (Add, r, Immediate(-127)),
        (Sub, r, Immediate(-127)),
        (Shr, r, Immediate(-127)),
        (Shl, r, Immediate(-127)),
        (Shl, Immediate(-127), r),
        (Add, r, Constant(1)),
        (Sub, r, Constant(2)),
        (Add, r, Constant(3)),
    ]);
    assert_eq!(expected.len(), 41);
    let mut seen = std::collections::BTreeSet::new();
    let mut scratch = vec![0; p.code.len() + 4];
    for (n, (operation, left, right)) in expected.into_iter().enumerate() {
        let offset = n * 8;
        let value = p.arithmetic(offset).unwrap();
        assert_eq!(
            value,
            Arithmetic {
                operation,
                left,
                right,
                destination: 2 + n as u8
            }
        );
        assert_eq!(names.next(), Some(operation.metamethod()));
        seen.insert(p.instruction(offset).unwrap().code as u8);
        let mut bytes = [0; 8];
        value.encode(p.profile(), &mut bytes).unwrap();
        assert_eq!(bytes, p.code[offset..offset + 8]);
        #[cfg(feature = "asm")]
        for item in value.instructions(p.profile(), offset as u64).unwrap() {
            let mut word = [0; 4];
            let at = item.ip as usize;
            assert_eq!(varcha_lua::encode(&item, item.ip, &mut word), Ok(4));
            assert_eq!(word, p.code[at..at + 4]);
        }
        let cut = offset + 4;
        assert_eq!(
            p.splice(cut..cut, &[0; 4], &mut scratch),
            Err(Error::Context)
        );
    }
    assert_eq!(
        seen.into_iter().collect::<Vec<_>>(),
        (21..=45).collect::<Vec<_>>()
    );
    assert_eq!(names.next(), Some("__add")); // numeric loop body
    assert!(names.next().is_none());
}

fn compare_loops(compiler: &Path, strip: bool) {
    let (bytes, _) = compile(compiler, LOOPS, strip);
    let chunk = Chunk::parse(&bytes).unwrap();
    let numeric = chunk.prototype(1).unwrap();
    let generic = chunk.prototype(2).unwrap();
    let nested = chunk.prototype(3).unwrap();
    let assign = &numeric.code[16..20];
    let table = &generic.code[16..20];
    let inner = &nested.code[32..36];
    for (index, from, to, cut, insert) in [
        (1, "do n=m", "do n=m n=m", 16..16, assign),
        (1, "do n=m", "do", 16..20, &[]),
        (1, "end return n", "end n=m return n", 24..24, assign),
        (2, "do t[k]=v", "do t[k]=v t[k]=v", 16..16, table),
        (2, "do t[k]=v", "do", 16..20, &[]),
        (3, "do t[i]=v", "do t[i]=v t[i]=v", 32..32, inner),
        (3, "do t[i]=v", "do", 32..36, &[]),
    ] {
        let (reference, _) = compile(compiler, &LOOPS.replacen(from, to, 1), strip);
        check_edit(compiler, &bytes, &reference, index, cut, insert, strip);
    }
}

fn check_edit(
    compiler: &Path,
    bytes: &[u8],
    reference: &[u8],
    index: usize,
    cut: core::ops::Range<usize>,
    insert: &[u8],
    strip: bool,
) {
    let chunk = Chunk::parse(bytes).unwrap();
    let original = chunk.prototype(index).unwrap();
    let mut scratch = [0; 100];
    let body = original.splice(cut.clone(), insert, &mut scratch).unwrap();
    let expected = Chunk::parse(reference).unwrap().prototype(index).unwrap();
    assert_eq!(body, expected.code, "{compiler:?} function {index}");
    let mut out = vec![0; bytes.len() + 32];
    let len = chunk
        .rewrite(index, body, DebugPolicy::DropLocations, &mut out)
        .unwrap();
    let changed = Chunk::parse(&out[..len]).unwrap().prototype(index).unwrap();
    assert_eq!(changed.code, expected.code);
    if strip {
        assert_eq!(&out[..len], reference);
    }
    // Each loop and the inserted statements share one source line.
    // Check all compiler records, including control variables and local PCs.
    let lines = vec![original.first_line; if strip { 0 } else { insert.len() / 4 }];
    let len = chunk
        .splice_with_debug(index, cut.clone(), insert, &lines, &mut scratch, &mut out)
        .unwrap();
    assert_eq!(&out[..len], reference, "{compiler:?} function {index}");
    // Reinsert into empty bodies too. Their loop variables initially have
    // equal start and end PCs and become active again on the restored words.
    let inverse = cut.start..cut.start + insert.len();
    let lines = vec![original.first_line; if strip { 0 } else { cut.len() / 4 }];
    let mut back = vec![0; bytes.len()];
    let n = Chunk::parse(&out[..len])
        .unwrap()
        .splice_with_debug(
            index,
            inverse,
            &original.code[cut],
            &lines,
            &mut scratch,
            &mut back,
        )
        .unwrap();
    assert_eq!(&back[..n], bytes);
    let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join("edited-pairs.luac");
    fs::write(&path, &out[..len]).unwrap();
    let listing = Command::new(compiler)
        .args(["-p", "-l"])
        .arg(path)
        .output()
        .unwrap();
    assert!(
        listing.status.success(),
        "{}",
        String::from_utf8_lossy(&listing.stderr)
    );
}

fn compare(compiler: &Path, strip: bool) {
    let (bytes, listing) = compile(compiler, SOURCE, strip);
    let chunk = Chunk::parse(&bytes).unwrap();
    let p = chunk.prototype(1).unwrap();
    check_pairs(p, &listing);

    // Keep source locations stable across same-length edits. Compare the
    // entire rewritten chunk with a fresh compilation at the same path.
    for (n, from, to, operation, left, right) in [
        (0, "a+b", "b-a", Sub, Register(1), Register(0)),
        (22, "1000+a", "a-1000", Sub, Register(0), Constant(0)),
        (29, "a-127", "127+a", Add, Immediate(127), Register(0)),
    ] {
        let (expected, _) = compile(compiler, &SOURCE.replacen(from, to, 1), strip);
        let at = n * 8;
        let changed = Arithmetic {
            operation,
            left,
            right,
            ..p.arithmetic(at).unwrap()
        };
        let mut pair = [0; 8];
        changed.encode(p.profile(), &mut pair).unwrap();
        let mut scratch = vec![0; p.code.len()];
        let body = p.splice(at..at + 8, &pair, &mut scratch).unwrap();
        let mut out = vec![0; bytes.len()];
        let len = chunk
            .rewrite(1, body, DebugPolicy::Preserve, &mut out)
            .unwrap();
        assert_eq!(&out[..len], expected, "{from} -> {to}");
    }

    let mut add_two = [0; 8];
    Arithmetic {
        operation: Add,
        left: Register(0),
        right: Immediate(2),
        destination: 0,
    }
    .encode(p.profile(), &mut add_two)
    .unwrap();
    let generic = chunk.prototype(3).unwrap();
    let table = &generic.code[16..20];
    // Insert at the start of either body, remove the entire body, and
    // insert at the numeric exit. These changes test each loop anchor.
    for (index, from, to, cut, insert) in [
        (2, "do n=n+1", "do n=n+2 n=n+1", 16..16, &add_two[..]),
        (2, "do n=n+1", "do", 16..24, &[]),
        (
            2,
            "end return n",
            "end n=n+2 return n",
            28..28,
            &add_two[..],
        ),
        (3, "do t[k]=v", "do t[k]=v t[k]=v", 16..16, table),
        (3, "do t[k]=v", "do", 16..20, &[]),
    ] {
        let (reference, _) = compile(compiler, &SOURCE.replacen(from, to, 1), strip);
        check_edit(compiler, &bytes, &reference, index, cut, insert, strip);
    }
}
