//! Fresh compiler output from both LuaJIT reference trees. The loader
//! disassembles each rewritten dump and never executes the function.
#![cfg(feature = "relocate")]

use std::{
    env, fs,
    path::{Path, PathBuf},
    process::Command,
};
use varcha_lua::jit::{Chunk, DebugInfo, FR2, ForKind};

struct Compiler {
    src: PathBuf,
    dir: PathBuf,
    frame: &'static str,
    bitops: bool,
}

impl Compiler {
    fn run(&self, flags: &str, paths: &[&str]) -> String {
        let exe = self.src.join(format!("luajit{}", env::consts::EXE_SUFFIX));
        let result = Command::new(exe)
            .current_dir(&self.dir)
            .env("LUA_PATH", self.src.join("?.lua"))
            .arg(format!("-b{}{flags}", self.frame))
            .args(paths)
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        String::from_utf8(result.stdout).unwrap()
    }

    fn compile(&self, source: &str) -> Vec<u8> {
        // A fixed source name avoids changing the global dump header.
        fs::write(self.dir.join("loop.lua"), source).unwrap();
        self.run("g", &["loop.lua", "loop.luac"]);
        fs::read(self.dir.join("loop.luac")).unwrap()
    }

    fn compare(&self, changed: &[u8], reference: &[u8], setup: &str) {
        assert_eq!(changed, reference, "{setup} {}", self.frame);
        fs::write(self.dir.join("changed.luac"), changed).unwrap();
        let listing = self.run("l", &["changed.luac"]);
        assert!(listing.contains(setup) && listing.contains("capture"));
    }

    fn compare_loop(&self, header: &str, gap: usize, kind: ForKind) -> usize {
        let setup = match kind {
            ForKind::Numeric => "FORI",
            ForKind::Generic {
                specialized: true, ..
            } => "ISNEXT",
            ForKind::Generic {
                specialized: false, ..
            } => "JMP",
        };
        let init = if self.bitops { "~n" } else { "n" };
        let space = "\n".repeat(gap);
        let source = |copies: usize, name: &str, extra: &str| {
            let body = format!("t[i]={name} ").repeat(copies);
            format!(
                "local capture\nlocal function loop(t,n)\n local {name}={init}\n{space} for {header} do {body}end{extra}\n return t,capture\nend\nreturn loop\n"
            )
        };
        let original = self.compile(&source(1, "z", ""));
        let c = Chunk::parse(&original).unwrap();
        let p = c.prototype(0).unwrap();
        assert_eq!(c.profile.mode, if self.bitops { 211 } else { 210 });
        assert_eq!(c.flags & FR2 != 0, self.frame == "X");
        assert_eq!(
            p.upvalues().next().unwrap().unwrap().name,
            Some(&b"capture"[..])
        );
        assert_eq!(p.first_line, 2);
        assert_eq!(p.line_span, 4 + gap);
        let info = p.for_loop(16).unwrap();
        assert_eq!(info.kind, kind);
        assert_eq!((info.prep, info.body, info.step), (16, 20, 24));
        assert_eq!(p.for_loop(info.step), Ok(info));
        assert_eq!(p.for_loop(info.exit - 4), Ok(info));
        assert_eq!(info.registers(), 3..u16::from(p.max_stack));
        let word = &p.code[info.body..info.step];
        let line = gap + 4;
        let mut scratch = vec![0; 2048];
        let mut out = vec![0; 4096];
        let mut count = 0;
        for copies in [0, 2, 127, 253] {
            let reference = self.compile(&source(copies, "z", ""));
            let n = c
                .splice_with_debug(
                    0,
                    info.body..info.step,
                    &word.repeat(copies),
                    &vec![line; copies],
                    &mut scratch,
                    &mut out,
                )
                .unwrap();
            self.compare(&out[..n], &reference, setup);
            let changed = Chunk::parse(&out[..n]).unwrap();
            let mut back = vec![0; original.len()];
            let len = changed
                .splice_with_debug(
                    0,
                    info.body..info.body + 4 * copies,
                    word,
                    &[line],
                    &mut scratch,
                    &mut back,
                )
                .unwrap();
            self.compare(&back[..len], &original, setup);
            count += 2;
        }
        let twice = self.compile(&source(2, "z", ""));
        for at in [info.body, info.step] {
            let n = c
                .splice_with_debug(0, at..at, word, &[line], &mut scratch, &mut out)
                .unwrap();
            self.compare(&out[..n], &twice, setup);
            count += 1;
        }
        let after = self.compile(&source(1, "z", &format!(" z={init}")));
        let n = c
            .splice_with_debug(
                0,
                info.exit..info.exit,
                &p.code[..4],
                &[line],
                &mut scratch,
                &mut out,
            )
            .unwrap();
        self.compare(&out[..n], &after, setup);
        count += 1;
        // Recreate all records from explicit native PCs and names, including
        // the compiler's compact internal names. Grow the debug ULEB lengths.
        let name = "z".repeat(256);
        let renamed = self.compile(&source(1, &name, ""));
        let mut locals = p.debug_locals().collect::<Result<Vec<_>, _>>().unwrap();
        assert_eq!(locals[0].start_pc, 0);
        assert_eq!(locals[1].start_pc, 0);
        assert_eq!(locals[2].name, b"z");
        assert!(locals[3..6].iter().all(|l| l.special));
        locals[2].name = name.as_bytes();
        let lines = p
            .word_lines()
            .map(|n| n.unwrap().unwrap())
            .collect::<Vec<_>>();
        let debug = DebugInfo {
            first_line: p.first_line,
            line_span: p.line_span,
            lines: &lines,
            upvalue_names: &[b"capture"],
            locals: &locals,
        };
        let n = c.rewrite_with_debug(0, p.code, debug, &mut out).unwrap();
        self.compare(&out[..n], &renamed, setup);
        count + 1
    }
}

#[test]
#[ignore = "set VARCHA_LUAJIT_DIR to a directory with both pinned compiler trees"]
fn both_compilers_debug_rewrite() {
    let root = PathBuf::from(env::var_os("VARCHA_LUAJIT_DIR").expect("VARCHA_LUAJIT_DIR"));
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("jit-debug");
    fs::create_dir_all(&dir).unwrap();
    let mut total = 0;
    for (tree, bitops) in [("classic", false), ("reference", true)] {
        for frame in ["W", "X"] {
            let compiler = Compiler {
                src: std::path::absolute(root.join(tree).join("src")).unwrap(),
                dir: dir.clone(),
                frame,
                bitops,
            };
            total += compiler.compare_loop("i=1,n", 0, ForKind::Numeric);
            total += compiler.compare_loop(
                "i,v in pairs(t)",
                256,
                ForKind::Generic {
                    results: 2,
                    specialized: true,
                },
            );
            total += compiler.compare_loop(
                "i,v in ipairs(t)",
                65536,
                ForKind::Generic {
                    results: 2,
                    specialized: false,
                },
            );
        }
    }
    assert_eq!(total, 144);
    println!("{total} LuaJIT complete debug dumps matched across both compilers and frame layouts");
}
