//! SVE floating-point selectors excluding the separate unary groups.
//! No generation of instruction tables. The external tools see synthetic
//! words and assembly text only. Neither the object nor the text is run.
#![cfg(all(feature = "asm", feature = "format"))]
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use varcha_arm::{sve::fp::Form, *};
use varcha_core::{Operand, Profile, State};

const FULL: Profile = A64
    .with_options(
        SVE2 | BF16
            | F32MM
            | F64MM
            | SVE_B16B16
            | SVE_BFSCALE
            | FP8
            | FP8DOT2
            | FP8DOT4
            | FP8FMA
            | F8F16MM
            | F8F32MM
            | FAMINMAX,
    )
    .with_extensions(ext::SVE2P3 | ext::F16MM | ext::SVE_B16MM | ext::SVE_F16F32MM);

fn words() -> impl Iterator<Item = u32> {
    (0x6400_0000..0x6600_0000u32)
        .step_by(1024)
        .filter(|&w| w & 0xff20_e000 != 0x6500_a000 && w & 0xff38_8000 != 0x6418_8000)
        .flat_map(|w| [0, 16, 0x21, 0x31, 0x3ef, 0x3ff].map(|r| w | r))
}

fn inventory() -> BTreeMap<u32, [u32; 2]> {
    let mut keys = BTreeMap::new();
    for w in words() {
        let bytes = w.to_le_bytes();
        let Ok((i, _)) = decode(FULL, &bytes, 0, State::default(), true) else {
            continue;
        };
        assert!(i.available, "{w:08x}");
        keys.entry(i.code).or_insert([w; 2])[1] = w;
    }
    keys
}
#[test]
fn catalogue() {
    let keys = inventory();
    let mut forms = BTreeSet::new();
    let mut names = BTreeSet::new();
    for f in sve::fp::forms() {
        assert!(forms.insert(f.code()));
        let d = f.describe();
        names.insert(d.mnemonic);
        for w in keys[&f.code()] {
            let bytes = w.to_le_bytes();
            let i = decode(FULL, &bytes, 0, State::default(), true).unwrap().0;
            assert_eq!(Form::of(&i), Some(f));
            assert_eq!(i.mnemonic, d.mnemonic);
            let meta = sve::info(&i).unwrap();
            assert_eq!(meta.policy, d.policy);
            assert_eq!(meta.feature, d.feature);
            assert_eq!(meta.extensions, d.extensions);
            let values = i
                .operands()
                .iter()
                .map(|operand| match operand {
                    Operand::Reg(id) => u64::from(id & 31),
                    Operand::Imm(v) => *v,
                    _ => panic!("{i:?}"),
                })
                .collect::<Vec<_>>();
            for (options, extensions) in [
                (d.feature, d.extensions),
                (d.streaming_feature, d.streaming_extensions),
            ] {
                if options == 0 {
                    continue;
                }
                let p = A64.with_options(options).with_extensions(extensions);
                let b = f
                    .assemble(p, 4096, &values)
                    .unwrap_or_else(|e| panic!("{w:08x} {d:?} {values:?} {e:?}"));
                assert_eq!(b.operands, i.operands);
                assert_eq!(b.effects, i.effects);
                assert_eq!(sve::info(&b), Some(meta));
                let mut out = [0; 4];
                encode(&b, 8192, &mut out).unwrap();
                assert_eq!(out, bytes);
            }
            assert!(f.assemble(A64, 0, &values).is_err());
        }
    }
    println!(
        "{} cases, {} keys, {} catalog forms, {} mnemonics",
        words().count(),
        keys.len(),
        forms.len(),
        names.len()
    );
    assert_eq!(
        (words().count(), forms.len(), names.len()),
        (184320, 330, 105)
    );
    assert_eq!(
        keys.keys()
            .copied()
            .collect::<BTreeSet<_>>()
            .symmetric_difference(&forms)
            .collect::<Vec<_>>(),
        Vec::<&u32>::new()
    );
}
fn run(tool: &Path, args: &[&str], input: Vec<u8>) -> Vec<u8> {
    let mut child = Command::new(tool)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let writer = std::thread::spawn(move || stdin.write_all(&input));
    let out = child.wait_with_output().unwrap();
    writer.join().unwrap().unwrap();
    assert!(
        out.status.success() && out.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&out.stderr[..out.stderr.len().min(1200)])
    );
    out.stdout
}
fn dump(
    compiler: &Path,
    dump: &Path,
    ir: bool,
    words: impl Iterator<Item = u32>,
    features: &str,
) -> String {
    let mut lines = String::new();
    for w in words {
        if ir {
            writeln!(lines, "module asm \".inst 0x{w:08x}\"").unwrap();
        } else {
            writeln!(lines, ".inst 0x{w:08x}").unwrap();
        }
    }
    let obj = run(
        compiler,
        if ir {
            &[
                "-mtriple=aarch64-unknown-linux-gnu",
                "-filetype=obj",
                "-o",
                "-",
            ]
        } else {
            &["-triple=aarch64", "-filetype=obj", "-o", "-"]
        },
        lines.into_bytes(),
    );
    String::from_utf8(run(
        dump,
        &[
            "-d",
            "-z",
            &format!("--mattr={features}"),
            "--no-print-imm-hex",
            "-",
        ],
        obj,
    ))
    .unwrap()
}
fn compare(compiler: &Path, disassembler: &Path, version: &str, ir: bool) {
    for exe in [compiler, disassembler] {
        assert!(
            String::from_utf8(run(exe, &["--version"], vec![]))
                .unwrap()
                .contains(version)
        );
    }
    let out = dump(compiler, disassembler, ir, words(), "+all");
    let mut rows = out.lines().filter_map(|line| {
        let (addr, line) = line.split_once(':')?;
        let addr = u32::from_str_radix(addr.trim(), 16).ok()?;
        let (w, text) = line.trim().split_once(char::is_whitespace)?;
        Some((addr, u32::from_str_radix(w, 16).unwrap(), text.trim()))
    });
    let mut valid = BTreeMap::<u32, [u32; 3]>::new();
    let mut mismatch = BTreeMap::<u32, (usize, String)>::new();
    let profile = if ir {
        FULL
    } else {
        // LLVM 21 knows the SVE F16-to-F32 product. The non-widening
        // F16 and BF16 forms and the SVE2.3 group require LLVM 23.
        FULL.with_extensions(ext::SVE2P2 | ext::SVE_F16F32MM)
    };
    let mut count = 0;
    for (n, w) in words().enumerate() {
        let (offset, observed, line) = rows.next().unwrap();
        assert_eq!((offset, observed), (n as u32 * 4, w));
        let raw = w.to_le_bytes();
        let decoded = decode(profile, &raw, 0, State::default(), true)
            .ok()
            .map(|r| r.0);
        let mut ours = String::new();
        if let Some(i) = decoded.as_ref().filter(|i| i.available) {
            format(i, Default::default(), &mut ours).unwrap();
            let form = Form::of(i).unwrap();
            let mut out = [0; 4];
            let built = sve::assemble(profile, 4096, form.op(), i.operands()).unwrap();
            assert_eq!(built.effects, i.effects);
            assert_eq!(sve::info(&built), sve::info(i));
            assert_eq!(check_move(&built), Ok(()));
            assert_eq!(encode(&built, 8192, &mut out), Ok(4));
            assert_eq!(out, raw);
            let samples = valid.entry(i.code).or_insert([w; 3]);
            if w & 0x3ff == 0x21 || w & 0x3ff == 0x31 {
                samples[1] = w;
            }
            samples[2] = w;
            count += 1;
        } else {
            ours.push_str("<unknown>");
        }
        if ours.split_whitespace().collect::<String>()
            != line.split_whitespace().collect::<String>()
        {
            let code = decoded.as_ref().map_or(w & !0x1f03ef, |i| i.code);
            mismatch
                .entry(code)
                .or_insert_with(|| (0, format!("{w:08x} Varcha {ours} LLVM {line}")))
                .0 += 1;
        }
    }
    assert!(rows.next().is_none());
    for (n, msg) in mismatch.values().take(30) {
        println!("{n} {msg}");
    }
    println!(
        "{version} {} decisions, {count} valid, {} forms",
        words().count(),
        valid.len()
    );
    assert!(mismatch.is_empty(), "{} mismatched classes", mismatch.len());
    assert_eq!(
        (count, valid.len()),
        if ir { (105152, 330) } else { (104684, 310) }
    );
    let rebuilt = valid.into_values().flatten().collect::<BTreeSet<_>>();
    let mut text = String::new();
    for w in &rebuilt {
        let bytes = w.to_le_bytes();
        let i = decode(profile, &bytes, 0, State::default(), true)
            .unwrap()
            .0;
        let mut line = String::new();
        format(&i, Default::default(), &mut line).unwrap();
        if ir {
            writeln!(text, "module asm \"{line}\"").unwrap();
        } else {
            writeln!(text, "{line}").unwrap();
        }
    }
    let assembly = String::from_utf8(run(
        compiler,
        if ir {
            &[
                "-mtriple=aarch64-unknown-linux-gnu",
                "-mattr=+all",
                "-filetype=asm",
                "--show-mc-encoding",
                "-o",
                "-",
            ]
        } else {
            &["-triple=aarch64", "-mattr=+all", "--show-encoding"]
        },
        text.into_bytes(),
    ))
    .unwrap();
    let mut encoded =
        assembly
            .lines()
            .filter_map(|l| l.split_once("encoding: ["))
            .map(|(_, x)| {
                let mut bytes =
                    x.split_once(']').unwrap().0.split(',').map(|b| {
                        u8::from_str_radix(b.trim().trim_start_matches("0x"), 16).unwrap()
                    });
                u32::from_le_bytes(core::array::from_fn(|_| bytes.next().unwrap()))
            });
    println!("{} reassembled", rebuilt.len());
    assert_eq!(rebuilt.len(), if ir { 956 } else { 902 });
    for w in rebuilt {
        assert_eq!(encoded.next(), Some(w), "{w:08x}");
    }
    assert!(encoded.next().is_none());
}
#[test]
#[ignore = "LLVM 21.1.0"]
fn llvm_sve_fp_decisions() {
    compare(
        "llvm-mc".as_ref(),
        "llvm-objdump".as_ref(),
        "LLVM version 21.1.0",
        false,
    );
}
#[test]
#[ignore = "VARCHA_LLVM_ARM23 names LLVM 23.1.5 llc, with llvm-objdump alongside"]
fn llvm_arm23_sve_fp_decisions() {
    let llc = PathBuf::from(std::env::var_os("VARCHA_LLVM_ARM23").expect("VARCHA_LLVM_ARM23"));
    let dump = llc.with_file_name(format!("llvm-objdump{}", std::env::consts::EXE_SUFFIX));
    compare(&llc, &dump, "LLVM version 23.1.5", true);
}

/// LLVM implies BF16 from SME and FP8 from products. Varcha keeps those
/// masks explicit. Conversely the SSVE and BFSCALE hierarchies need to
/// be given to this LLVM revision separately.
#[test]
#[ignore = "LLVM 21.1.0"]
fn llvm_sve_fp_profiles() {
    let compiler = Path::new("llvm-mc");
    let disassembler = Path::new("llvm-objdump");
    for exe in [compiler, disassembler] {
        assert!(
            String::from_utf8(run(exe, &["--version"], vec![]))
                .unwrap()
                .contains("LLVM version 21.1.0")
        );
    }
    let ssve = SME2 | BF16 | FP8;
    let profiles = [
        ("+sve", SVE, 0),
        ("+sve2", SVE2, 0),
        ("+sme", SME | BF16, 0),
        ("+sme2", SME2 | BF16, 0),
        ("+sme2p1", SME2 | BF16, ext::SME2P1),
        ("+sme2p2", SME2 | BF16, ext::SME2P2),
        ("+sve2p1", SVE2, ext::SVE2P1),
        ("+sve2p2", SVE2, ext::SVE2P2),
        ("+sve2,+fp8", SVE2 | FP8, 0),
        ("+sve2,+fp8dot2", SVE2 | FP8 | FP8DOT2, 0),
        ("+sve2,+fp8dot4", SVE2 | FP8 | FP8DOT4, 0),
        ("+sve2,+fp8fma", SVE2 | FP8 | FP8FMA, 0),
        (
            "+ssve-fp8dot2,+ssve-fp8dot4,+ssve-fp8fma",
            ssve,
            ext::SSVE_FP8DOT2,
        ),
        ("+ssve-fp8dot4,+ssve-fp8fma", ssve, ext::SSVE_FP8DOT4),
        ("+ssve-fp8fma", ssve, ext::SSVE_FP8FMA),
        ("+sve2,+sve-b16b16", SVE2 | SVE_B16B16, 0),
        ("+sve2,+sve-bfscale,+sve-b16b16", SVE2 | SVE_BFSCALE, 0),
        ("+sve2,+faminmax", SVE2 | FAMINMAX, 0),
        ("+sve2,+f8f16mm", SVE2 | FP8 | F8F16MM, 0),
        ("+sve2,+f8f32mm", SVE2 | FP8 | F8F32MM, 0),
        (
            "+sve-f16f32mm,+sve2p1",
            SVE2,
            ext::SVE_F16F32MM | ext::SVE2P1,
        ),
    ];
    let keys = inventory();
    let mut accepted = 0;
    for (flags, options, extensions) in profiles {
        let p = A64.with_options(options).with_extensions(extensions);
        let out = dump(compiler, disassembler, false, keys.keys().copied(), flags);
        let mut lines = out.lines().filter_map(|line| {
            let (addr, line) = line.split_once(':')?;
            u32::from_str_radix(addr.trim(), 16).ok()?;
            let (w, text) = line.trim().split_once(char::is_whitespace)?;
            Some((u32::from_str_radix(w, 16).unwrap(), text.trim()))
        });
        for &w in keys.keys() {
            let (observed, line) = lines.next().unwrap();
            assert_eq!(observed, w);
            let raw = w.to_le_bytes();
            let i = decode(p, &raw, 0, State::default(), true).unwrap().0;
            assert_eq!(i.available, line != "<unknown>", "{flags} {w:08x} {line}");
            accepted += usize::from(i.available);
        }
        assert!(lines.next().is_none());
    }
    println!(
        "{} profiles, {} decisions, {accepted} valid",
        profiles.len(),
        profiles.len() * keys.len()
    );
    assert_eq!((profiles.len() * keys.len(), accepted), (6930, 4870));
}
