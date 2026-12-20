//! Optional offline comparison against pinned Mono snapshots. Only this
//! example uses Git to verify source revisions. No method is executed.
use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    io::Write,
    path::Path,
    process::{Command, Stdio},
};
use varcha_cil::*;
use varcha_core::{Error, Flow, Operand, Profile, State};

fn pinned(path: &Path, ids: &[&str]) -> String {
    let source = fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("{}: {e}", path.display()))
        .replace("\r\n", "\n");
    let mut child = Command::new("git")
        .args(["hash-object", "--stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("Git is required for the optional snapshot check");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(source.as_bytes())
        .unwrap();
    let result = child.wait_with_output().unwrap();
    assert!(result.status.success());
    let actual = String::from_utf8(result.stdout).unwrap();
    let actual = actual.trim();
    assert!(
        ids.contains(&actual),
        "{}: got {actual}, expected one of {ids:?}",
        path.display()
    );
    source
}

fn arity(s: &str) -> Option<u16> {
    match s {
        "VarPop" | "VarPush" => None,
        "Pop0" | "Push0" => Some(0),
        _ => Some(s.split('+').count().try_into().unwrap()),
    }
}

fn verify(p: Profile, text: &str, expected: usize, names: &mut BTreeSet<String>) {
    let mut listed = BTreeMap::new();
    for row in text.lines() {
        let (name, operand, pop, push, low, flow) = if row.starts_with("OPDEF(CEE_MONO_") {
            let fields: Vec<_> = row
                .strip_suffix(')')
                .unwrap()
                .split(',')
                .map(str::trim)
                .collect();
            assert_eq!(fields[7], "0xF0");
            (
                fields[1].trim_matches('"'),
                fields[4],
                fields[2],
                fields[3],
                fields[8],
                fields[9],
            )
        } else if row.starts_with("832e31227b921b383aec433d7ca161f322fa7249\t") {
            // The local research checkout preserves the June 2018 table in a TSV.
            let fields: Vec<_> = row.split('\t').collect();
            assert_eq!(fields[6], "0xF0");
            (
                fields[2], fields[3], fields[4], fields[5], fields[7], fields[8],
            )
        } else {
            continue;
        };
        let sub = u8::from_str_radix(low.strip_prefix("0x").unwrap(), 16).unwrap();
        let width = match operand {
            "InlineNone" => 0,
            "ShortInlineI" => 1,
            "InlineI" | "InlineType" | "InlineSig" => 4,
            _ => panic!("unrecognized operand {operand}"),
        };
        // Apply only the documented JIT-based differences. Preserve assertions
        // about the declarations themselves so changes cannot go unnoticed.
        let mut counts = arity(pop).zip(arity(push));
        let desc = mono::operator(p, sub).unwrap();
        assert_eq!(desc.declared_stack(), counts, "{name}");
        let declared_flow = match flow {
            "NEXT" => Flow::Next,
            "RETURN" => Flow::Return,
            "ERROR" => Flow::Trap,
            "CALL" => Flow::Call,
            _ => panic!("unrecognized flow {flow}"),
        };
        assert_eq!(desc.declared_flow(), declared_flow, "{name}");
        let flow = match (name, flow) {
            ("mono_dyn_call", "NEXT") => {
                assert_eq!(counts, Some((0, 1)));
                counts = Some((2, 0));
                Flow::Call
            }
            ("mono_icall", "NEXT") | (_, "CALL") => Flow::Call,
            ("mono_ldnativeobj", "RETURN") | (_, "NEXT") => Flow::Next,
            (_, "RETURN") => Flow::Return,
            (_, "ERROR") => Flow::Trap,
            _ => panic!("unrecognized flow {flow}"),
        };
        assert!(listed.insert(sub, (name, width, counts, flow)).is_none());
        names.insert(name.to_owned());
    }
    assert_eq!(listed.len(), expected, "mode {}", p.mode);
    for sub in 0..=255 {
        let wire = [0xf0, sub, 0xfd, 0x23, 0xa5, 0x81, 0x2a];
        let result = decode(p, &wire, 0, State::default(), true);
        let Some(&(name, width, counts, flow)) = listed.get(&sub) else {
            assert!(
                matches!(result, Err(Error::Unsupported | Error::Invalid)),
                "mode {} sub {sub:x}",
                p.mode
            );
            assert!(mono::operator(p, sub).is_none());
            continue;
        };
        let (i, _) = result.unwrap();
        let len = width + 2;
        assert_eq!(
            (i.mnemonic, i.code, i.bytes, i.advance, i.flow),
            (
                name,
                0xf000 + u32::from(sub),
                &wire[..len],
                len as u64,
                flow
            )
        );
        let operand = match width {
            0 => Operand::None,
            1 => Operand::Imm(0xfd),
            4 => Operand::Index(0x81a523fd),
            _ => unreachable!(),
        };
        assert_eq!(i.operands[0], operand, "{name}");
        let desc = mono::operator(p, sub).unwrap();
        assert_eq!(desc.stack, counts, "{name}");
        #[cfg(feature = "info")]
        {
            assert_eq!(i.effects.pop, counts.map(|a| a.0), "{name}");
            assert_eq!(i.effects.push, counts.map(|a| a.1), "{name}");
        }
        for split in 1..len {
            assert_eq!(
                decode(p, &wire[..split], 0, State::default(), true),
                Err(Error::Truncated)
            );
            assert!(matches!(
                decode(p, &wire[..split], 0, State::default(), false),
                Err(Error::NeedMore(_))
            ));
        }
        #[cfg(feature = "encode")]
        {
            let mut out = [0; 6];
            assert_eq!(encode(&i, 0, &mut out), Ok(len));
            assert_eq!(&out[..len], &wire[..len]);
            #[cfg(feature = "asm")]
            {
                use mono::Argument;
                let arg = match width {
                    0 => Argument::None,
                    1 => Argument::Conversion(0xfd),
                    4 => Argument::Index(0x81a523fd),
                    _ => unreachable!(),
                };
                let emitted = mono::assemble(p, desc.operation, arg).unwrap();
                out.fill(0);
                assert_eq!(encode(&emitted, 0, &mut out), Ok(len));
                assert_eq!(&out[..len], &wire[..len]);
            }
        }
    }
    println!("{}: {expected} assigned, {} holes", p.mode, 256 - expected);
}

fn main() {
    let dir = env::args_os().nth(1).expect("path to fNET/research");
    let mut names = BTreeSet::new();
    for (p, candidates, assigned) in [
        (
            MONO_JUL_2002,
            &[(
                "mono-july2002-opcode.def",
                &["de1d7893ef12fb12e359c52f532c6e046fbe78c0"][..],
            )][..],
            7,
        ),
        (
            MONO_MAR_2004,
            &[(
                "mono-march2004-opcode.def",
                &["8ff91f89bb7fa56e9caa51ebb3840e665acb47ad"][..],
            )][..],
            12,
        ),
        (
            MONO_MAY_2004,
            &[(
                "mono-may2004-opcode.def",
                &["0c933fa75ccf23ad62b766aaa0d31299fbf55d3f"][..],
            )][..],
            15,
        ),
        (
            MONO_JUN_2018,
            &[
                (
                    "mono-opcode-history-audit.tsv",
                    &["6b76a425625a981de375b49146f8663f893b13f9"][..],
                ),
                (
                    "mono-june2018-opcode.def",
                    &["ecf7e26c4090198c4176a3d4dd277ccb42a0ab57"][..],
                ),
            ][..],
            31,
        ),
        (
            MONO_SEP_2018,
            &[(
                "mono-legacy-getter-opcode.def",
                // Exact upstream blob at mono/mono 2cee7211 is 99e7be81...;
                // ff5973b4... differs solely by one extra trailing newline.
                &[
                    "99e7be8195aeb5ff1878522120069c9a652919ed",
                    "ff5973b4d93925255390ed7a5c755f06ef22bc76",
                ][..],
            )][..],
            30,
        ),
        (
            MONO_RUNTIME,
            &[(
                "mono-opcode.def",
                &["049c0500b66bd198161b03eeb07273ede99b6cd2"][..],
            )][..],
            35,
        ),
    ] {
        let (file, blobs) = candidates
            .iter()
            .find(|(file, _)| Path::new(&dir).join(file).exists())
            .unwrap_or(&candidates[0]);
        let source = pinned(&Path::new(&dir).join(file), blobs);
        verify(p, &source, assigned, &mut names);
    }
    assert_eq!(names.len(), 43);
    println!("43 distinct Mono identities. Six snapshots and 1,536 private slots.");
}
