//! Optional independent binary corpus check. Inputs are pinned core
//! scripts converted by WABT or wasm-tools. No module is instantiated or executed.
use std::{env, fs, path::PathBuf, process::Command};
use varcha_wasm::{
    DEFAULT, EXCEPTIONS, EXTENDED_CONST, FUNCTION_REFERENCES, GC, MEMORY64, MULTI_MEMORY, MVP,
    RELAXED_SIMD, TAIL_CALL, THREADS, module::Module,
};

// The original script assertions supply the validation expectations.
// Compare the additional Core 3 suites with Node as a second reference.
const READ_CASES: &str = r#"
const fs = require("node:fs");
const path = require("node:path");
const [dir, mode] = process.argv.slice(1);
let nodeChecks=0, nodeLimit=0;
// Permit only V8's known implementation limits on exact, valid modules.
const limits = new Set([
  "table.json:9:module_definition:0061736d010000000408017000ffffffff0f",
  "memory64-memory64.json:8:module_definition:0061736d010000000509010480808080808040",
  "memory64-memory64.json:9:module:0061736d01000000050a01050080808080808040",
  "memory64-table64.json:9:module_definition:0061736d01000000040d017004ffffffffffffffffff01"
]);
for (const file of fs.readdirSync(dir).filter(f => f.endsWith(".json"))) {
  const commands = JSON.parse(fs.readFileSync(path.join(dir, file))).commands;
  for (const cmd of commands) {
    if (!cmd.filename || cmd.module_type === "text") continue;
    const valid = ["module", "module_definition", "assert_unlinkable", "assert_uninstantiable"];
    if (!valid.includes(cmd.type) && !["assert_invalid", "assert_malformed"].includes(cmd.type))
      throw new Error("unrecognized test " + cmd.type);
    if (["extended-const", "core3-non-gc", "gc", "core3-full", "core3-all"].includes(mode)) {
      const bytes = fs.readFileSync(path.join(dir, cmd.filename));
      if (WebAssembly.validate(bytes) === valid.includes(cmd.type)) nodeChecks++;
      else if (limits.has([file,cmd.line,cmd.type,bytes.toString("hex")].join(":")))
        nodeLimit++;
      else throw new Error("Node validation diverged at " + file + " line " + cmd.line);
    }
    console.log(cmd.filename, cmd.type, cmd.line);
  }
}
if (nodeChecks) console.error("Node validation matched", nodeChecks, "cases, implementation limits", nodeLimit);
"#;

// Rebuild the five operators in every valid binary from the pinned text
// converter. Compare with its original bytes, including the immediate.
#[cfg(feature = "asm")]
fn verify_references(profile: varcha_core::Profile, module: &Module<'_>, counts: &mut [usize; 5]) {
    use varcha_core::{Operand, State};
    use varcha_wasm::{
        decode, encode,
        reference::{Operator, assemble},
    };
    for body in module.bodies() {
        let mut b = body.expression;
        while !b.is_empty() {
            let i = decode(profile, b, 0, State::default(), true).unwrap().0;
            b = &b[i.bytes.len()..];
            let (n, op) = match (i.code, i.operands()) {
                (0x14, [Operand::Index(t)]) => (0, Operator::Call(*t)),
                (0x15, [Operand::Index(t)]) => (1, Operator::ReturnCall(*t)),
                (0xd4, []) => (2, Operator::AsNonNull),
                (0xd5, [Operand::Depth(d)]) => (3, Operator::BrOnNull(*d)),
                (0xd6, [Operand::Depth(d)]) => (4, Operator::BrOnNonNull(*d)),
                (0x14 | 0x15 | 0xd4..=0xd6, _) => panic!("invalid immediate for {}", i.mnemonic),
                _ => continue,
            };
            counts[n] += 1;
            let made = assemble(profile, op).unwrap();
            let mut out = [0; 6];
            let len = encode(&made, 0, &mut out).unwrap();
            assert_eq!(i.bytes, &out[..len]);
        }
    }
}

// Compare the typed constructors with the independent converter, including
// both nullability variants of each test and cast and the unprefixed ref.eq.
#[cfg(feature = "asm")]
fn verify_gc(profile: varcha_core::Profile, module: &Module<'_>, counts: &mut [usize; 32]) {
    use varcha_wasm::{decode, encode, gc, reference};
    for body in module.bodies() {
        let mut b = body.expression;
        while !b.is_empty() {
            let i = decode(profile, b, 0, Default::default(), true).unwrap().0;
            b = &b[i.bytes.len()..];
            let made = match i.code {
                0xfb00..=0xfb1e => {
                    let sub = i.code & 255;
                    counts[sub as usize] += 1;
                    let arg = gc::operator(sub).unwrap().immediate(i.operands()).unwrap();
                    gc::assemble(profile, sub, arg).unwrap()
                }
                0xd3 => {
                    counts[31] += 1;
                    reference::assemble(profile, reference::Operator::Eq).unwrap()
                }
                _ => continue,
            };
            let mut out = [0; 18];
            let len = encode(&made, 0, &mut out).unwrap();
            assert_eq!(i.bytes, &out[..len]);
        }
    }
}

fn main() {
    let mut args = env::args_os().skip(1);
    let suite = PathBuf::from(
        args.next()
            .expect("test/core directory or proposal subdirectory"),
    );
    let tool = args
        .next()
        .expect("path to WABT 1.0.39 wast2json or wasm-tools 1.240.0");
    let out = PathBuf::from(args.next().expect("new directory for compiler outputs"));
    let mode = args.next().unwrap_or_else(|| "mvp".into());
    let mode = mode.to_str().unwrap();
    let (profile, options): (_, &[&str]) = match mode {
        "mvp" => (
            MVP,
            &[
                "--disable-saturating-float-to-int",
                "--disable-sign-extension",
                "--disable-simd",
                "--disable-multi-value",
                "--disable-bulk-memory",
                "--disable-reference-types",
            ],
        ),
        "core2" | "simd" => (DEFAULT, &[]),
        "threads" => (DEFAULT.with_options(THREADS), &["--enable-threads"]),
        "tail-call" => (DEFAULT.with_options(TAIL_CALL), &["--enable-tail-call"]),
        "function-references" => (
            DEFAULT.with_options(FUNCTION_REFERENCES | TAIL_CALL | EXCEPTIONS),
            &[],
        ),
        "extended-const" => (
            DEFAULT.with_options(EXTENDED_CONST | FUNCTION_REFERENCES | MULTI_MEMORY),
            &[],
        ),
        "core3-non-gc" => (
            DEFAULT.with_options(
                EXTENDED_CONST | FUNCTION_REFERENCES | MULTI_MEMORY | EXCEPTIONS | TAIL_CALL,
            ),
            &[],
        ),
        "core3-all" => (
            DEFAULT.with_options(
                GC | EXTENDED_CONST
                    | FUNCTION_REFERENCES
                    | EXCEPTIONS
                    | TAIL_CALL
                    | RELAXED_SIMD
                    | MULTI_MEMORY
                    | MEMORY64,
            ),
            &[],
        ),
        "gc" | "core3-full" => (
            DEFAULT.with_options(
                GC | EXTENDED_CONST | FUNCTION_REFERENCES | MULTI_MEMORY | EXCEPTIONS | TAIL_CALL,
            ),
            &[],
        ),
        "exceptions" => (
            DEFAULT.with_options(EXCEPTIONS | TAIL_CALL),
            &["--enable-exceptions", "--enable-tail-call"],
        ),
        "relaxed-simd" => (
            DEFAULT.with_options(RELAXED_SIMD),
            &["--enable-relaxed-simd"],
        ),
        "memory64" => (
            DEFAULT.with_options(MEMORY64 | MULTI_MEMORY),
            &["--enable-memory64", "--enable-multi-memory"],
        ),
        "multi-memory" | "simd3" => (
            DEFAULT.with_options(MULTI_MEMORY),
            &["--enable-multi-memory"],
        ),
        _ => panic!("unknown suite {mode}"),
    };
    fs::create_dir(&out).expect("provide a new directory");
    let version = Command::new(&tool).arg("--version").output().unwrap();
    let references = mode == "function-references";
    let constants = mode == "extended-const";
    let core3 = mode == "core3-non-gc";
    let gc = matches!(mode, "gc" | "core3-full" | "core3-all");
    if references || constants || core3 || gc {
        assert!(String::from_utf8_lossy(&version.stdout).starts_with("wasm-tools 1.240.0 "));
    } else {
        assert_eq!(String::from_utf8_lossy(&version.stdout).trim(), "1.0.39");
    }
    let mut files = 0;
    let mut paths: Vec<_> = fs::read_dir(&suite)
        .unwrap()
        .map(|file| file.unwrap().path())
        .collect();
    if references {
        paths.push(suite.join("exceptions/try_table.wast"));
    }
    if gc {
        if mode == "gc" {
            paths.retain(|p| {
                matches!(
                    p.file_stem().and_then(|n| n.to_str()),
                    Some("ref_null" | "type-canon" | "type-equivalence" | "type-rec")
                )
            });
        }
        let dirs: &[&str] = if mode == "core3-all" {
            &[
                "gc",
                "exceptions",
                "bulk-memory",
                "memory64",
                "multi-memory",
                "relaxed-simd",
                "simd",
            ]
        } else {
            &["gc", "exceptions"]
        };
        for dir in dirs {
            paths.extend(
                fs::read_dir(suite.join(dir))
                    .unwrap()
                    .map(|f| f.unwrap().path()),
            );
        }
    }
    for path in paths {
        if path.extension().is_none_or(|v| v != "wast") {
            continue;
        }
        let name = path.file_stem().unwrap();
        // The threads directory also contains execution-only thread scripts.
        // return_call_ref depends on typed function references.
        if mode == "threads" && name != "atomic"
            || constants && !matches!(name.to_str(), Some("global"|"data"|"elem"|"func_ptrs"))
            // These four complete scripts require GC heap types, explicit
            // recursive groups or subtyping declarations.
            || core3 && matches!(name.to_str(),Some("ref_null"|"type-canon"|"type-equivalence"|"type-rec"))
            || references
                && !matches!(
                    name.to_str(),
                    Some(
                        "call_ref"
                            | "return_call_ref"
                            | "br_on_null"
                            | "br_on_non_null"
                            | "ref_as_non_null"
                            | "ref_func"
                            | "local_init"
                            | "table"
                            | "select"
                            | "try_table"
                    )
                )
            || mode == "tail-call"
                && !matches!(name.to_str(), Some("return_call" | "return_call_indirect"))
        {
            continue;
        }
        let mut input = path.clone();
        if mode == "exceptions" && (name == "tag" || name == "try_table") {
            // WABT 1.0.39 cannot parse the trailing recursive type group
            // and indexed function reference tests. Keep all earlier cases
            // verbatim, including invalid tags and catch signatures.
            let source = fs::read_to_string(&path).unwrap().replace("\r\n", "\n");
            let mark = if name == "tag" {
                ";; Link-time typing"
            } else {
                "(module\n  (type $t (func))"
            };
            let (prefix, _) = source
                .split_once(mark)
                .expect("wg-3.0 exception suite boundary");
            input = out.join(path.file_name().unwrap());
            fs::write(&input, prefix).unwrap();
        }
        if mode == "mvp"
            && matches!(
                name.to_str(),
                Some("conversions" | "f32" | "f64" | "float_exprs" | "float_misc")
            )
        {
            // Modern WABT dropped these two runtime-only assertion names.
            // No module declarations, binary strings or validation assertions change.
            let source = fs::read_to_string(&path)
                .unwrap()
                .replace("(assert_return_arithmetic_nan ", "(assert_return ")
                .replace("(assert_return_canonical_nan ", "(assert_return ");
            input = out.join(path.file_name().unwrap());
            fs::write(&input, source).unwrap();
        }
        if mode == "memory64" && matches!(name.to_str(), Some("memory64" | "table64")) {
            // WABT 1.0.39 lacks the script directive for a non-instantiated
            // definition. This check already treats every module that way.
            let source = fs::read_to_string(&path)
                .unwrap()
                .replace("(module definition ", "(module ");
            input = out.join(path.file_name().unwrap());
            fs::write(&input, source).unwrap();
        }
        if mode == "core3-all" && path.parent() != Some(&suite) {
            // Root and memory64 both contain memory_grow.wast. Give the
            // converter unique stems for all non-root scripts and binaries.
            let dir = path
                .parent()
                .unwrap()
                .file_name()
                .unwrap()
                .to_str()
                .unwrap();
            input = out.join(format!("{dir}-{}.wast", name.to_str().unwrap()));
            fs::copy(&path, &input).unwrap();
        }
        let manifest = out.join(input.file_stem().unwrap()).with_extension("json");
        let mut convert = Command::new(&tool);
        if references || constants || core3 || gc {
            convert.args(["json-from-wast", "--wasm-dir"]).arg(&out);
        } else {
            convert.arg("--no-check");
        }
        let status = convert
            .args(options)
            .arg(input)
            .arg("-o")
            .arg(manifest)
            .status()
            .unwrap();
        assert!(status.success(), "failed to convert {}", path.display());
        files += 1;
    }
    let cases = Command::new("node")
        .args(["-e", READ_CASES])
        .arg(&out)
        .arg(mode)
        .output()
        .unwrap();
    assert!(
        cases.status.success(),
        "{}",
        String::from_utf8_lossy(&cases.stderr)
    );
    if constants || core3 || gc {
        print!("{}", String::from_utf8_lossy(&cases.stderr));
    }
    let mut counts = [0; 3];
    let mut errors = 0;
    #[cfg(feature = "asm")]
    let mut reference_ops = [0; 5];
    #[cfg(feature = "asm")]
    let mut gc_ops = [0; 32];
    #[cfg(feature = "encode")]
    let mut rewritten = 0;
    for line in String::from_utf8(cases.stdout).unwrap().lines() {
        let mut fields = line.split_whitespace();
        let file = fields.next().unwrap();
        let category = match fields.next().unwrap() {
            "assert_invalid" => 1,
            "assert_malformed" => 2,
            _ => 0,
        };
        let bytes = fs::read(out.join(file)).unwrap();
        let result = Module::parse(&bytes, profile).and_then(|module| {
            let size = module.validation_scratch(0).expect("scratch upper bound");
            let mut work = vec![0; size];
            let result = module.validate(&mut work).map_err(|d| d.error);
            #[cfg(feature = "asm")]
            if references && category == 0 && result.is_ok() {
                verify_references(profile, &module, &mut reference_ops);
            }
            #[cfg(feature = "asm")]
            if gc && category == 0 && result.is_ok() {
                verify_gc(profile, &module, &mut gc_ops);
            }
            assert!(
                !matches!(result, Err(varcha_core::Error::Scratch(_))),
                "{line}"
            );
            #[cfg(feature = "encode")]
            if result.is_ok()
                && category == 0
                && let Some(old) = module.bodies().next()
            {
                let mut expression = vec![1]; // insert a nop
                expression.extend(old.expression);
                work.resize(module.validation_scratch(expression.len()).unwrap(), 0);
                let mut out = vec![0; bytes.len() + 3];
                let n = module
                    .replace_checked(old.index, &expression, &mut work, &mut out)
                    .unwrap_or_else(|e| panic!("{line}: {e}"));
                let edited = Module::parse(&out[..n], profile).unwrap();
                edited.validate(&mut work).unwrap();
                assert_eq!(edited.body(0).unwrap().expression, expression);
                assert!(
                    module
                        .bodies()
                        .skip(1)
                        .map(|b| b.bytes)
                        .eq(edited.bodies().skip(1).map(|b| b.bytes))
                );
                assert!(
                    module
                        .sections()
                        .filter(|s| s.id != 10)
                        .map(|s| s.bytes)
                        .eq(edited.sections().filter(|s| s.id != 10).map(|s| s.bytes))
                );
                rewritten += 1;
            }
            result
        });
        if result.is_ok() != (category == 0) {
            errors += 1;
            eprintln!("{line}: got {result:?}");
        }
        counts[category] += 1;
    }
    println!(
        "{files} scripts, {} valid, {} invalid, {} malformed, {errors} mismatches",
        counts[0], counts[1], counts[2]
    );
    let expected = match mode {
        "mvp" => (73, [877, 989, 661], 644),
        "core2" => (90, [1243, 1477, 719], 936),
        "simd" => (58, [473, 669, 0], 470),
        "simd3" => (59, [474, 669, 0], 471),
        "relaxed-simd" => (7, [8, 0, 0], 8),
        "memory64" => (25, [308, 373, 1], 219),
        "multi-memory" => (41, [120, 2, 2], 54),
        "threads" => (1, [5, 93, 0], 5),
        "tail-call" => (2, [6, 27, 0], 6),
        "exceptions" => (4, [8, 14, 0], 6),
        "function-references" => (10, [48, 80, 0], 32),
        "extended-const" => (4, [145, 93, 4], 87),
        "core3-non-gc" => (93, [1246, 1295, 707], 849),
        "gc" => (25, [150, 91, 1], 108),
        "core3-full" => (118, [1396, 1386, 708], 957),
        "core3-all" => (258, [2476, 2703, 711], 1878),
        _ => unreachable!(),
    };
    assert_eq!(files, expected.0);
    assert_eq!(counts, expected.1);
    assert_eq!(errors, 0);
    #[cfg(feature = "asm")]
    if references {
        println!("rebuilt reference operators {reference_ops:?}");
        assert_eq!(reference_ops, [24, 29, 7, 7, 8]);
    }
    #[cfg(feature = "asm")]
    if gc {
        println!("rebuilt GC operators {gc_ops:?}");
        assert_eq!(
            gc_ops,
            [
                2, 45, 10, 12, 10, 5, 2, 19, 2, 21, 9, 14, 1, 13, 5, 6, 2, 5, 15, 2, 71, 50, 38,
                26, 55, 66, 8, 6, 18, 2, 14, 1,
            ]
        );
    }
    #[cfg(feature = "encode")]
    {
        println!("{rewritten} modules with code edited and revalidated");
        assert_eq!(rewritten, expected.2);
    }
}
