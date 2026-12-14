//! Optional independent comparisons against the pinned LuaJIT tools and dumps.
use std::{env, fs, path::PathBuf};
use varcha_core::Operand;
use varcha_lua::jit::{Chunk, GcConstant, Number};

fn listing(bytes: &[u8], text: &str) -> usize {
    let c = Chunk::parse(bytes).unwrap();
    let mut protos = text.split("-- BYTECODE -- ").skip(1);
    let mut count = 0;
    for record in c.prototypes() {
        let p = record.unwrap();
        let mut lines = protos
            .next()
            .unwrap()
            .lines()
            .skip(1)
            .filter(|l| !l.trim().is_empty());
        for item in p.instructions() {
            let ins = item.unwrap();
            let line = lines.next().unwrap();
            let mut fields = line
                .split(';')
                .next()
                .unwrap()
                .split_whitespace()
                .filter(|s| *s != "=>");
            let mut number = || fields.next().unwrap().parse::<i64>().unwrap();
            assert_eq!(number(), (ins.ip / 4 + 1) as i64);
            assert_eq!(fields.next().unwrap(), ins.mnemonic, "{line}");
            for arg in ins.operands() {
                let v = match *arg {
                    Operand::Reg(r) => i64::from(r),
                    Operand::Index(k) => i64::from(k),
                    Operand::Imm(v) => v as i64,
                    Operand::Signed(v) => v,
                    Operand::Target(ip) => (ip / 4 + 1) as i64,
                    _ => unreachable!(),
                };
                assert_eq!(fields.next().unwrap().parse::<i64>().unwrap(), v, "{line}");
            }
            assert!(fields.next().is_none(), "{line}");
            #[cfg(feature = "encode")]
            {
                let mut out = [0; 4];
                assert_eq!(varcha_lua::encode(&ins, ins.ip, &mut out), Ok(4));
                assert_eq!(ins.bytes, out);
            }
            count += 1;
        }
        assert!(lines.next().is_none());
    }
    assert!(protos.next().is_none());
    count
}

#[test]
#[ignore = "set VARCHA_LUA_FIXTURES to the pinned fLUA tests/fixtures"]
fn existing_dumps() {
    let dir = PathBuf::from(env::var_os("VARCHA_LUA_FIXTURES").expect("VARCHA_LUA_FIXTURES"));
    let data = |name| fs::read(dir.join(name)).unwrap();
    let common = data("common-luajit.luac");
    let stripped = data("common-luajit-stripped.luac");
    let text = fs::read_to_string(dir.join("common-luajit.listing")).unwrap();
    assert_eq!(listing(&common, &text), 41);
    assert_eq!(listing(&stripped, &text), 41);
    let c = Chunk::parse(&common).unwrap();
    assert_eq!(c.name, Some(&b"@common.lua"[..]));
    assert_eq!(c.profile.mode, 210);
    assert_eq!(c.prototype_count, 3);
    let root = c.root().unwrap();
    let parent = root.resolve_child(3).unwrap();
    let inner = parent.resolve_child(3).unwrap();
    assert_eq!((root.index, parent.index, inner.index), (2, 1, 0));
    assert_eq!(parent.parent().unwrap(), Some(2));
    assert_eq!(
        inner.upvalues().next().unwrap().unwrap().name,
        Some(&b"total"[..])
    );
    assert_eq!(inner.line(0).unwrap(), Some(10));
    assert_eq!(
        parent.locals().nth(2).unwrap().unwrap().name,
        Some(&b"(for index)"[..])
    );
    let numbers = data("numbers-luajit.luac");
    let p = Chunk::parse(&numbers).unwrap().root().unwrap();
    assert!(p.numbers().any(|n| n.unwrap() == Number::Float(1.25)));
    assert!(
        p.gc_constants()
            .any(|n| matches!(n.unwrap().1, GcConstant::String(s) if s.len()>300))
    );
    let ffi = data("ffi-luajit.luac");
    let p = Chunk::parse(&ffi).unwrap().prototype(0).unwrap();
    let pool: Vec<_> = p.gc_constants().map(|n| n.unwrap().1).collect();
    assert!(pool.contains(&GcConstant::Signed(123456789012345)));
    assert!(pool.contains(&GcConstant::Unsigned(123456789012345)));
    assert!(pool.contains(&GcConstant::Complex(0.0, 2.5)));
    assert!(
        pool.iter()
            .any(|n| matches!(n,GcConstant::Table(t) if t.array_count==4 && t.hash_count==2))
    );
    let bitops = data("bitops-luajit.luac");
    let p = Chunk::parse(&bitops).unwrap().prototype(0).unwrap();
    assert_eq!(p.profile.mode, 211);
    assert_eq!(p.instruction(0).unwrap().mnemonic, "BNOT");
}

#[cfg(feature = "relocate")]
mod live {
    use super::*;
    use std::process::Command;
    use varcha_lua::jit::{DebugPolicy, FR2, STRIP};

    // No loaded function is invoked. LuaJIT lists the bytecode and reports the
    // loader's interpretation of the function metadata and source positions.
    const INSPECT: &str = r#"
local u = require("jit.util")
local f = assert(loadfile(os.getenv("DUMP"),os.getenv("MODE")))
local function visit(p)
  local t = u.funcinfo(p)
  for n=1,t.gcconsts do
    local child = u.funck(p, -n)
    if type(child) == "proto" then visit(child) end
  end
  print(t.params,t.stackslots,t.upvalues,t.gcconsts,t.nconsts,t.linedefined,t.lastlinedefined,t.isvararg and 1 or 0)
  for n=1,t.upvalues do print("uv:" .. (u.funcuvname(p,n-1) or "")) end
  for pc=1,t.bytecodes-1 do
    local line=u.funcinfo(p,pc).currentline
    print(line, string.format("%08x",u.funcbc(p,pc)%4294967296))
  end
end
visit(f)
print("LISTING")
require("jit.bc").dump(f,io.stdout,true)
"#;
    const SOURCE: &str = r#"
local x, y = 10, "a\0b"
local function a(n,...)
    if n == nil then return ... end
    local t = {n, x, ...}
    local function g(i) x = x + i; return y, x end
    for i=1,n do x = x + i end
    for k,v in pairs(t) do if v then x = v or k end end
    for i,v in ipairs(t) do t[i] = v+2.25 end
    local function h(f, ...) return f(1, g(...)) end
    return h(g, ...)
end
local function b(p, q)
    repeat p = p - 1 until p <= 0
    while q < 0 do q = q + 1 end
    return {true, "table", [12]=3.5, data = "yes"}, 123456789012345LL,
            123456789012345ULL, 2.5i, -987654321, 1.23456789012345
end
return a(b(4,5))
"#;
    const BITS: &str = r#"
local function bitops(a,b)
    return ~a, a & b, a | b, a ~ b, a << b, a >> b, a ~>> b
end
return bitops(1, 2)
"#;

    fn inspect(bytes: &[u8], output: &str) -> usize {
        let (meta, instructions) = output.split_once("LISTING").unwrap();
        let mut lines = meta.lines();
        for record in Chunk::parse(bytes).unwrap().prototypes() {
            let p = record.unwrap();
            let stats: Vec<usize> = lines
                .next()
                .unwrap()
                .split_whitespace()
                .map(|n| n.parse().unwrap())
                .collect();
            assert_eq!(
                stats,
                [
                    usize::from(p.num_params),
                    usize::from(p.max_stack),
                    p.upvalue_count,
                    p.num_gc,
                    p.num_numbers,
                    p.first_line,
                    p.first_line + p.line_span,
                    usize::from(p.flags & 2 != 0)
                ]
            );
            for uv in p.upvalues() {
                let name = lines.next().unwrap().strip_prefix("uv:").unwrap();
                if p.has_debug() {
                    assert_eq!(name.as_bytes(), uv.unwrap().name.unwrap());
                }
            }
            for item in p.instructions() {
                let i = item.unwrap();
                let mut parts = lines.next().unwrap().split_whitespace();
                let line = parts.next().unwrap().parse::<usize>().unwrap();
                assert_eq!(line, p.line(i.ip as usize).unwrap().unwrap_or(0));
                let word = u32::from_str_radix(parts.next().unwrap(), 16).unwrap();
                assert_eq!(word.to_le_bytes(), i.bytes);
            }
        }
        assert_eq!(lines.next(), None);
        listing(bytes, instructions)
    }

    #[test]
    #[ignore = "set VARCHA_LUAJIT_DIR to a directory with both pinned compiler trees"]
    fn both_compilers() {
        let dir = PathBuf::from(env::var_os("VARCHA_LUAJIT_DIR").expect("VARCHA_LUAJIT_DIR"));
        let dump = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("live-{}.luac", std::process::id()));
        let mut totals = (0, 0, 0, 0);
        for tree in ["classic", "reference"] {
            let src = dir.join(tree).join("src");
            let binary = src.join(format!("luajit{}", env::consts::EXE_SUFFIX));
            let run = |args: &[&str], mode: &str| {
                let output = Command::new(&binary)
                    .env("LUA_PATH", src.join("?.lua"))
                    .env("DUMP", &dump)
                    .env("MODE", mode)
                    .args(args)
                    .output()
                    .unwrap_or_else(|e| panic!("{binary:?}: {e}"));
                assert!(
                    output.status.success(),
                    "{tree}: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
                String::from_utf8(output.stdout).unwrap()
            };
            for source in [SOURCE, BITS] {
                if tree == "classic" && source == BITS {
                    continue;
                }
                for frame in ["W", "X"] {
                    for debug in ["s", "g"] {
                        let mode = format!("b{frame}");
                        run(
                            &[
                                &format!("-b{frame}{debug}e"),
                                source,
                                dump.to_str().unwrap(),
                            ],
                            &mode,
                        );
                        let bytes = fs::read(&dump).unwrap();
                        let c = Chunk::parse(&bytes)
                            .unwrap_or_else(|e| panic!("{tree} {frame} {debug}: {e:?}"));
                        assert_eq!(c.profile.mode, if source == BITS { 211 } else { 210 });
                        assert_eq!(c.flags & FR2 != 0, frame == "X");
                        assert_eq!(c.flags & STRIP != 0, debug == "s");
                        totals.0 += 1;
                        totals.1 += inspect(&bytes, &run(&["-e", INSPECT], &mode));
                        for record in c.prototypes() {
                            let p = record.unwrap();
                            let mut out = vec![0; bytes.len() + 16];
                            let mut scratch = vec![0; p.code.len() + 4];
                            // Cross forward and backward references in real loops.
                            let at = p
                                .instructions()
                                .find_map(|i| {
                                    let i = i.unwrap();
                                    match i.mnemonic {
                                        "FORI" => Some(i.ip as usize + 8),
                                        "LOOP" => Some(i.ip as usize + 4),
                                        _ => None,
                                    }
                                })
                                .unwrap_or(0);
                            let code = p.splice(at..at, &[18, 0, 0, 0], &mut scratch).unwrap();
                            let n = c
                                .rewrite(p.index, code, DebugPolicy::DropLocations, &mut out)
                                .unwrap();
                            fs::write(&dump, &out[..n]).unwrap();
                            totals.2 += 1;
                            totals.3 += inspect(&out[..n], &run(&["-e", INSPECT], &mode));
                        }
                    }
                }
            }
        }
        fs::remove_file(dump).unwrap();
        println!(
            "{} originals / {} words, {} edits / {} words",
            totals.0, totals.1, totals.2, totals.3
        );
    }
}
