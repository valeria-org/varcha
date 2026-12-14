//! Independent compiler output. Never execute the input or the replacement.
use std::{fs, path::PathBuf};
use varcha_core::{Error, Operand, State};
use varcha_lua::chunk::{Capture, Chunk, Constant};
use varcha_lua::{RAW_WORDS, decode};

fn binding(in_stack: bool, index: u8) -> Capture {
    Capture {
        in_stack,
        index,
        kind: 0,
    }
}

#[test]
#[ignore = "set VARCHA_LUA_FIXTURES to the fLUA compiler fixture directory"]
fn older_compiler_chunks() {
    let dir = PathBuf::from(std::env::var_os("VARCHA_LUA_FIXTURES").unwrap());
    let (mut physical, mut logical, mut jumps, mut captures) = (0, 0, 0, 0);
    for version in 51..=53 {
        let bytes = fs::read(dir.join(format!("common{version}.luac"))).unwrap();
        let packed = fs::read(dir.join(format!("common{version}-stripped.luac"))).unwrap();
        let listing = fs::read_to_string(dir.join(format!("common{version}.listing"))).unwrap();
        let mut rows = listing.lines().filter_map(|line| {
            let mut fields = line.split_whitespace();
            let pc = fields.next()?.parse::<usize>().ok()?;
            let source = fields
                .next()?
                .strip_prefix('[')?
                .strip_suffix(']')?
                .parse::<usize>()
                .ok()?;
            let jump = line
                .split_once("; to ")
                .map(|(_, n)| n.trim().parse::<u64>().unwrap());
            Some((pc, source, fields.next()?, jump))
        });
        let chunk = Chunk::parse(&bytes).unwrap();
        let stripped = Chunk::parse(&packed).unwrap();
        assert_eq!(chunk.profile().mode, version);
        assert!(varcha_lua::chunk54::Chunk::parse(&bytes).is_err());
        assert_eq!(chunk.prototype_count(), 3);
        assert_eq!(stripped.prototype_count(), 3);
        let frames = if version == 51 {
            [(19, 7, 8, 0, 4), (28, 10, 5, 3, 13), (7, 5, 0, 2, 1)]
        } else {
            [(16, 7, 8, 1, 4), (26, 9, 5, 4, 12), (7, 5, 0, 2, 1)]
        };
        for (index, (words, slots, constants, upvalues, locals)) in frames.into_iter().enumerate() {
            let p = chunk.prototype(index).unwrap();
            let s = stripped.prototype(index).unwrap();
            assert_eq!(p.parent, index.checked_sub(1));
            assert_eq!(p.source, Some(&b"@common.lua"[..]));
            assert_eq!(s.source, None);
            assert_eq!(p.code, s.code);
            assert_eq!(p.code.len(), words * 4);
            assert_eq!(p.stack_size, slots);
            assert_eq!(p.constants().count(), constants);
            assert_eq!(p.upvalue_count, upvalues);
            assert_eq!(p.upvalue_names().count(), upvalues);
            assert_eq!(p.locals().count(), locals);
            assert_eq!(s.local_count + s.named_upvalues, 0);
            let function = listing.split("locals (").nth(index + 1).unwrap();
            let (names, captures_listing) = function.split_once("upvalues (").unwrap();
            for (record, line) in p.locals().zip(names.lines().skip(1)) {
                let columns = line.trim().split('\t').collect::<Vec<_>>();
                assert_eq!(record.name, Some(columns[1].as_bytes()));
                assert_eq!(record.start, (columns[2].parse::<usize>().unwrap() - 1) * 4);
                assert_eq!(record.end, (columns[3].parse::<usize>().unwrap() - 1) * 4);
            }
            for (name, line) in p.upvalue_names().zip(captures_listing.lines().skip(1)) {
                assert_eq!(
                    name,
                    Some(line.trim().split('\t').nth(1).unwrap().as_bytes())
                );
            }
            if index != 0 {
                let parent = chunk.prototype(index - 1).unwrap();
                assert_eq!(parent.child(0).unwrap().index, index);
                assert_eq!(parent.child(0).unwrap().code_offset, p.code_offset);
                let (pc, expected) = match (index, version) {
                    (1, 51) => (
                        9,
                        vec![binding(true, 0), binding(true, 2), binding(true, 1)],
                    ),
                    (1, _) => (
                        9,
                        vec![
                            binding(true, 0),
                            binding(false, 0),
                            binding(true, 2),
                            binding(true, 1),
                        ],
                    ),
                    (2, 51) => (20, vec![binding(true, 2), binding(false, 2)]),
                    _ => (20, vec![binding(true, 1), binding(false, 3)]),
                };
                assert_eq!(p.upvalue_count, expected.len());
                for (slot, source) in expected.into_iter().enumerate() {
                    assert_eq!(parent.closure_capture(pc * 4, slot), Ok(source));
                    if version == 51 {
                        assert_eq!(p.capture(slot), Err(Error::Context));
                        assert_eq!(parent.instruction((pc + slot + 1) * 4), Err(Error::Context));
                    } else {
                        assert_eq!(p.capture(slot), Ok(source));
                    }
                    captures += 1;
                }
            }
            for word in 0..words {
                let (pc, line, name, jump) = rows.next().unwrap();
                assert_eq!(pc, word + 1);
                let ip = word * 4;
                assert_eq!(p.line(ip), Ok(Some(line)));
                assert_eq!(s.line(ip), Ok(None));
                let (i, _) = decode(
                    chunk.profile().with_options(RAW_WORDS),
                    &p.code[ip..],
                    ip as u64,
                    State::default(),
                    true,
                )
                .unwrap();
                assert_eq!(i.mnemonic, name);
                let target = i.operands().iter().find_map(|op| match op {
                    Operand::Target(ip) => Some(ip / 4 + 1),
                    _ => None,
                });
                assert_eq!(target, jump);
                physical += 1;
                jumps += usize::from(jump.is_some());
            }
            let mut end = 0;
            for instr in p.instructions() {
                let i = instr.unwrap();
                assert_eq!(i.ip, end as u64);
                assert_eq!(i, p.instruction(end).unwrap());
                assert_eq!(i.bytes, s.instruction(end).unwrap().bytes);
                assert_eq!(i.advance as usize, i.bytes.len());
                #[cfg(feature = "encode")]
                {
                    let mut out = [0; 32];
                    let n = varcha_lua::encode(&i, i.ip, &mut out).unwrap();
                    assert_eq!(&out[..n], i.bytes);
                }
                end += i.bytes.len();
                logical += 1;
            }
            assert_eq!(end, p.code.len());
            #[cfg(feature = "encode")]
            {
                use varcha_lua::chunk::DebugPolicy::*;
                let mut out = vec![0; bytes.len() + 4];
                let n = chunk.rewrite(index, p.code, Preserve, &mut out).unwrap();
                assert_eq!(&out[..n], bytes);
                let extended = [p.code, &p.code[p.code.len() - 4..]].concat();
                assert_eq!(
                    chunk.rewrite(index, &extended, Preserve, &mut out),
                    Err(Error::Context)
                );
                let n = chunk
                    .rewrite(index, &extended, DropLocations, &mut out)
                    .unwrap();
                let edited = Chunk::parse(&out[..n]).unwrap();
                for k in 0..3 {
                    let before = chunk.prototype(k).unwrap();
                    let after = edited.prototype(k).unwrap();
                    assert_eq!(before.source, after.source);
                    assert_eq!(before.upvalues, after.upvalues);
                    assert!(before.upvalue_names().eq(after.upvalue_names()));
                    if k == index {
                        assert_eq!(after.code, extended);
                        assert_eq!(after.line(0), Ok(None));
                        assert_eq!(after.local_count, 0);
                    } else {
                        assert_eq!(before.code, after.code);
                        assert_eq!(before.line(0), after.line(0));
                        assert!(before.locals().eq(after.locals()));
                    }
                }
                let n = stripped
                    .rewrite(index, &extended, Preserve, &mut out)
                    .unwrap();
                assert_eq!(
                    Chunk::parse(&out[..n])
                        .unwrap()
                        .prototype(index)
                        .unwrap()
                        .code,
                    extended
                );
            }
        }
        assert!(rows.next().is_none());
        let values = fs::read(dir.join(format!("numbers{version}.luac"))).unwrap();
        let p = Chunk::parse(&values).unwrap().prototype(0).unwrap();
        let constants = p.constants().collect::<Vec<_>>();
        let numeral = |n: i64| {
            if version == 53 {
                Constant::Integer(n)
            } else {
                Constant::Number(n as f64)
            }
        };
        assert_eq!(
            constants,
            [
                numeral(123),
                numeral(-123),
                Constant::Number(1.25),
                Constant::Number(0.0),
                Constant::String(b"short"),
                Constant::String(&[b'.'; 321])
            ]
        );
        let Constant::Number(zero) = constants[3] else {
            panic!()
        };
        assert_eq!(zero.is_sign_negative(), version != 53);
    }
    assert_eq!((physical, logical, jumps, captures), (152, 147, 15, 17));
    #[cfg(feature = "relocate")]
    if let Some(directory) = std::env::var_os("VARCHA_LUAC_DIR") {
        live_listing(PathBuf::from(directory));
    } else {
        eprintln!(
            "Checked pinned fixtures only. Set VARCHA_LUAC_DIR to also check fresh compiler listings."
        );
    }
}

/// Optional second oracle. Compile source with each reference executable, edit
/// each nested function separately and have the same compiler list the result.
#[cfg(feature = "relocate")]
fn live_listing(directory: PathBuf) {
    use std::{env::consts::EXE_SUFFIX, path::Path, process::Command};
    use varcha_lua::chunk::DebugPolicy;
    let temp = Path::new(env!("CARGO_TARGET_TMPDIR"));
    let source = temp.join("input.lua");
    let compiled = temp.join("input.luac");
    let edited = temp.join("changed.luac");
    fs::write(
        &source,
        r#"
        local base = 41
        local function outer(n, ...)
            local total = base
            for i = 1, n do
                if i % 2 == 0 then total = total + i end
            end
            local function inner(v) return total + base + v end
            return inner(inner(...))
        end
        local function sibling(o)
            local t = { 1, 2, 3, o() }
            for k, v in pairs(t) do o[k] = v end
            return o
        end
        return outer, sibling
    "#,
    )
    .unwrap();
    let mut cases = 0;
    for release in ["5.1.5", "5.2.4", "5.3.6", "5.4.8"] {
        let exe = directory.join(format!("luac-{release}{EXE_SUFFIX}"));
        let output = Command::new(&exe)
            .arg("-v")
            .output()
            .expect("installed Lua compiler");
        assert!(output.status.success());
        let banner = [output.stdout, output.stderr].concat();
        assert!(String::from_utf8_lossy(&banner).contains(release));
        for stripped in [false, true] {
            let mut command = Command::new(&exe);
            if stripped {
                command.arg("-s");
            }
            let result = command
                .arg("-o")
                .arg(&compiled)
                .arg(&source)
                .output()
                .unwrap();
            assert!(
                result.status.success(),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
            let original = fs::read(&compiled).unwrap();
            let chunk = Chunk::parse(&original).unwrap();
            assert_eq!(chunk.prototype_count(), 4);
            let root = chunk.prototype(0).unwrap();
            assert_eq!(root.child(1).unwrap().index, 3);
            assert!(root.children().map(|p| p.unwrap().index).eq([1, 3]));
            if release == "5.1.5" {
                let closures = root
                    .instructions()
                    .map(Result::unwrap)
                    .filter(|i| i.mnemonic == "CLOSURE")
                    .collect::<Vec<_>>();
                assert_eq!(closures.len(), 2);
                let reordered = [
                    closures[1].bytes,
                    closures[0].bytes,
                    closures[0].bytes,
                    &root.code[root.code.len() - 4..],
                ]
                .concat();
                root.check_code(&reordered).unwrap();
            }
            for n in 0..4 {
                let p = chunk.prototype(n).unwrap();
                let mut scratch = vec![0; p.code.len() + 4];
                // Locate real open-result chains by source and mnemonic sequence,
                // independently of the field extraction in the structural checker.
                let chain: &[&str] = match n {
                    1 => &["VARARG", "CALL", "TAILCALL", "RETURN"],
                    3 => &["CALL", "SETLIST"],
                    _ => &[],
                };
                if !chain.is_empty() {
                    let ops = p.instructions().map(Result::unwrap).collect::<Vec<_>>();
                    let group = ops
                        .windows(chain.len())
                        .find(|window| window.iter().map(|i| i.mnemonic).eq(chain.iter().copied()))
                        .unwrap();
                    for consumer in &group[1..] {
                        let at = consumer.ip as usize;
                        assert_eq!(
                            p.splice(at..at, &[0; 4], &mut scratch),
                            Err(Error::Context),
                            "{release} function {n} cut before {}",
                            consumer.mnemonic
                        );
                    }
                }
                let end = p.code.len() - 4;
                let moved = p.splice(end..end, &[0; 4], &mut scratch).unwrap();
                let mut bytes = vec![0; original.len() + 4];
                let policy = if stripped {
                    DebugPolicy::Preserve
                } else {
                    DebugPolicy::DropLocations
                };
                let len = chunk.rewrite(n, moved, policy, &mut bytes).unwrap();
                let changed = Chunk::parse(&bytes[..len]).unwrap();
                fs::write(&edited, &bytes[..len]).unwrap();
                // Listing and parsing only. No interpreter invocation.
                let listed = Command::new(&exe)
                    .args(["-l", "-p"])
                    .arg(&edited)
                    .output()
                    .unwrap();
                assert!(
                    listed.status.success(),
                    "{}",
                    String::from_utf8_lossy(&listed.stderr)
                );
                let listing = String::from_utf8_lossy(&listed.stdout);
                let mut names = listing.lines().filter_map(|line| {
                    let mut row = line.split_whitespace();
                    row.next()?.parse::<usize>().ok()?;
                    row.next()?.strip_prefix('[')?;
                    row.next()
                });
                let raw = changed
                    .profile()
                    .with_options(changed.profile().options | RAW_WORDS);
                for i in 0..4 {
                    let child = changed.prototype(i).unwrap();
                    for word in child.code.as_chunks::<4>().0 {
                        let decoded = decode(raw, word, 0, State::default(), true).unwrap().0;
                        assert_eq!(
                            names.next(),
                            Some(decoded.mnemonic),
                            "{release} function {i}"
                        );
                    }
                }
                assert!(names.next().is_none());
                cases += 1;
            }
        }
    }
    assert_eq!(cases, 32);
    eprintln!("{cases} changed Lua chunks accepted and listed by reference compilers");
}
