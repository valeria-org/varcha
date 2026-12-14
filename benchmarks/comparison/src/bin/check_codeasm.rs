//! Optional, read-only differential test of the public iced code_asm fixtures.
//! Input is parsed as text, never compiled, imported as Rust or executed.
use iced::{Decoder, DecoderOptions as D};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use varcha::{Error, Instruction, Operand, Profile, Result, x86::*};

#[path = "codeasm/input.rs"]
mod input;
#[path = "codeasm/oracle.rs"]
mod oracle;
#[path = "codeasm/requests.rs"]
mod requests;
use input::profile;
use oracle::{check_layout, check_zero, expected_code, manual};
use requests::Request;

struct Row<'a> {
    mode: u32,
    method: &'a str,
    args: &'a str,
    expected: &'a str,
    flags: &'a str,
}

impl Row<'_> {
    fn check(
        &self,
        index: &VectorIndex<'_>,
        code: Option<iced::Code>,
        requests: bool,
    ) -> (&'static str, String) {
        let mut request = Request::new(self.mode, self.method);
        if self.method == "zero_bytes" {
            assert_eq!(code, Some(iced::Code::Zero_bytes));
            check_zero(self.mode);
            if requests {
                request.api = "empty";
                request.write(self.method, &[], 0, Ok(None));
            }
            return ("empty", "-".to_owned());
        }
        let mut args = self.operands();
        let mut result = self.build(&mut request, index, &args, 0);
        let mut status = "direct";
        if result.is_err()
            && let Some(code) = code
        {
            let info = code.op_code();
            let bits = (if self.args.contains("_bcst(") {
                info.broadcast_memory_size()
            } else {
                info.memory_size()
            })
            .size() as u16
                * 8;
            for a in &mut args {
                if let Operand::Mem(m) = a
                    && bits != 0
                    && m.width != bits
                {
                    status = if m.width == 0 { "ptr" } else { "width" };
                    m.width = bits;
                }
            }
            result = self.build(&mut request, index, &args, 0);
            let vl = if matches!(result, Err(Error::Context)) && self.args.contains("_bcst(") {
                status = "vl";
                128 << info.l()
            } else {
                0
            };
            if vl != 0 {
                result = self.build(&mut request, index, &args, vl)
            }
            if result.is_err() && args.contains(&Operand::Signed(-5)) {
                for (n, a) in args.iter_mut().enumerate() {
                    if *a == Operand::Signed(-5) {
                        assert_eq!(info.op_kind(n as u32), iced::OpCodeOperandKind::imm8);
                        *a = Operand::Imm(0xfb);
                    }
                }
                status = "imm";
                result = self.build(&mut request, index, &args, vl);
            }
        }
        let ip = if self.flags.contains("BRANCH_U64") {
            0x31d0
        } else {
            0
        };
        if requests {
            request.write(
                self.method,
                &args,
                ip,
                result.as_ref().map(Some).map_err(|e| *e),
            );
        }
        let Ok(i) = result else {
            let err = result.unwrap_err();
            return (
                if self.expected.is_empty() {
                    "negative"
                } else if self.method == "mov" && self.args.contains("tr1") && err == Error::Profile
                {
                    "reserved"
                } else if self.method == "montmul" && self.mode != 32 && err == Error::Invalid {
                    "unavailable"
                } else {
                    "failure"
                },
                format!("{err:?}"),
            );
        };
        let mut bytes = [0; 15];
        let n = match encode(&i, ip, &mut bytes) {
            Ok(n) => n,
            Err(e) => return ("encode", format!("{e:?}")),
        };
        let (p, options) = profile(self.mode, self.flags);
        let decoded = Decoder::with_ip(self.mode, &bytes[..n], ip, options).decode();
        let actual = format!("{:?}", decoded.code());
        if self.expected.is_empty() {
            return ("accepted", actual);
        }
        if decoded.is_invalid() || decoded.len() != n {
            return ("invalid", actual);
        }
        let expected = expected_code(self.expected);
        if self.flags.contains("FWAIT") {
            let prefix = select(p, Mnemonic::named("wait").unwrap(), &[], Modifiers::NONE).unwrap();
            assert_eq!(encode(&prefix, ip, &mut bytes), Ok(1));
            assert_eq!(
                Decoder::new(self.mode, &bytes[..1], options)
                    .decode()
                    .code(),
                iced::Code::Wait
            );
            assert_eq!(actual, format!("Fn{}", &expected[1..]));
            status = "wait";
        } else if expected.is_empty() {
            if !self
                .method
                .eq_ignore_ascii_case(&format!("{:?}", decoded.mnemonic()))
            {
                return ("different", actual);
            }
        } else if expected != actual {
            match self.method {
                "sal" if actual == expected.replacen("Sal_", "Shl_", 1) => status = "sal",
                "arpl" if actual.starts_with("Arpl_") => status = "arpl",
                "vmovq" if actual == expected.replace("xmmm64", "rm64") => status = "vmovq",
                _ => return ("different", actual),
            }
        }
        if !self.matches(&decoded) {
            return ("operands", actual);
        }
        if self.flags.contains("BRANCH") && self.method != "jmpe" {
            check_layout(&i, self.args == "lbl", options, decoded.code());
        }
        (status, actual)
    }
}
fn classify(public: &BTreeSet<&str>, index: &VectorIndex<'_>) {
    let canonical = mnemonics()
        .map(|(s, _)| s)
        .chain(VectorCandidate::all().map(|c| c.mnemonic()))
        .collect::<BTreeSet<_>>();
    let mut groups = BTreeMap::new();
    for &method in public {
        let category = if canonical.contains(method) {
            "canonical"
        } else if let Ok(op) = index.named(method) {
            if op.implicit_immediate().is_some() {
                "control"
            } else {
                "length"
            }
        } else if method.ends_with('_')
            || method
                .rsplit_once('_')
                .is_some_and(|(_, end)| matches!(end, "1" | "2" | "3" | "4"))
        {
            "rust"
        } else if method.starts_with('f') {
            "wait"
        } else if ["j", "cmov", "set", "cmp", "loop"]
            .iter()
            .any(|p| method.starts_with(p))
        {
            "condition"
        } else if matches!(method, "loadall" | "sal") {
            "existing alias"
        } else if method == "zero_bytes" {
            "empty"
        } else if matches!(method, "pushfd" | "pushfq" | "popfd" | "popfq") {
            "flags"
        } else if matches!(
            method,
            "pmulhrw_cyrix"
                | "smint_0f7e"
                | "ccs_hash"
                | "ccs_encrypt"
                | "xsha512_alt"
                | "xstore_alt"
        ) {
            "vendor"
        } else {
            panic!("unclassified {method}")
        };
        *groups.entry(category).or_insert(0) += 1;
    }
    eprintln!("{} public names {groups:?}", public.len());
    assert_eq!(
        groups,
        BTreeMap::from([
            ("canonical", 1767),
            ("control", 356),
            ("length", 40),
            ("condition", 58),
            ("rust", 35),
            ("wait", 11),
            ("flags", 4),
            ("vendor", 6),
            ("existing alias", 2),
            ("empty", 1)
        ])
    );
}

fn run(folder: &Path, report: bool, requests: bool) {
    if requests {
        Request::header()
    }
    let mut storage = vec![0; VectorCandidate::all().count()];
    let index = VectorIndex::build(&mut storage).unwrap();
    let defs = std::fs::read_to_string(folder.join("fn_asm_pub.rs")).unwrap();
    let public = defs
        .lines()
        .filter_map(|line| {
            line.trim()
                .strip_prefix("pub fn ")
                .map(|s| s.split(['(', '<']).next().unwrap())
        })
        .collect::<BTreeSet<_>>();
    assert_eq!(public.len(), 2280);
    classify(&public, &index);
    let mut seen = BTreeSet::new();
    let codes = iced::Code::values()
        .map(|c| (format!("{c:?}"), c))
        .collect::<BTreeMap<_, _>>();
    let mut branches = [0; 4];
    let mut negatives = BTreeMap::new();
    if report {
        println!("outcome\tmode\tfile\tline\tmethod\targuments\tactual\texpected\toptions");
    }
    for mode in [16, 32, 64] {
        let cases = std::fs::read_to_string(folder.join(format!("tests/instr{mode}.rs"))).unwrap();
        let mut counts = BTreeMap::new();
        let mut lines = cases.lines().enumerate();
        while let Some((lineno, line)) = lines.next() {
            let line = line.trim();
            let negative = line.starts_with("test_invalid_instr(");
            if !negative && !line.starts_with("test_instr(") {
                continue;
            }
            let declared: u32 = line
                .split_once('(')
                .unwrap()
                .1
                .split_once(',')
                .unwrap()
                .0
                .parse()
                .unwrap();
            assert!(
                declared == mode
                    || mode == 64 && declared == 32 && negative && line.contains("a.bnd")
            );
            let (method, tail) = line.split_once("a.").unwrap().1.split_once('(').unwrap();
            let args = tail
                .split_once(if negative { ").is_err()" } else { ").unwrap()" })
                .unwrap()
                .0;
            let (expected, flags) = if negative {
                ("", line.rsplit_once(", ").unwrap().1)
            } else {
                (
                    lines.next().unwrap().1.trim(),
                    lines.next().unwrap().1.trim(),
                )
            };
            let row = Row {
                mode: declared,
                method,
                args,
                expected,
                flags,
            };
            assert!(public.contains(method), "{method}");
            if !negative {
                seen.insert(method.to_owned());
            }
            let code_name = expected_code(expected);
            let code = (!code_name.is_empty()).then(|| codes[code_name]);
            let (status, got) = row.check(&index, code, requests);
            if report {
                println!(
                    "{status}\t{declared}\tinstr{mode}.rs\t{}\t{method}\t{args}\t{got}\t{code_name}\t{flags}",
                    lineno + 1
                );
            }
            if negative {
                *negatives.entry(declared).or_insert(0) += 1;
                assert_eq!(status, "negative", "{line}: {got}");
                assert!(
                    matches!(got.as_str(), "Operand" | "Invalid"),
                    "{line}: {got}"
                );
            }
            if flags.contains("BRANCH") {
                branches[usize::from(args != "lbl") + 2 * usize::from(method == "jmpe")] += 1;
            }
            *counts.entry(status).or_insert(0usize) += 1;
        }
        eprintln!("instr{mode}.rs {counts:?}");
        let mut want = BTreeMap::from([("empty", 1), ("vl", 23)]);
        if mode == 64 {
            want.extend([
                ("direct", 10932),
                ("width", 809),
                ("ptr", 361),
                ("imm", 20),
                ("negative", 190),
                ("wait", 10),
                ("sal", 56),
                ("unavailable", 1),
                ("vmovq", 2),
            ]);
        } else {
            want.extend([
                ("direct", if mode == 16 { 10247 } else { 10237 }),
                ("width", if mode == 16 { 780 } else { 791 }),
                ("ptr", 309),
                ("imm", 24),
                ("negative", 187),
                ("wait", 12),
                ("sal", 42),
                ("arpl", 2),
                ("reserved", 2),
            ]);
            if mode == 16 {
                want.insert("unavailable", 1);
            }
        }
        assert_eq!(counts, want, "inspect --details for unexpected outcomes");
    }
    assert_eq!(branches, [209, 207, 2, 2]);
    assert_eq!(negatives, BTreeMap::from([(16, 187), (32, 191), (64, 186)]));
    eprintln!("negative cases by declared mode {negatives:?}");
    assert!(!seen.contains("xbegin"));
    manual(folder, report, requests);
    seen.insert("xbegin".to_owned());
    assert_eq!(public, seen.iter().map(String::as_str).collect());
    eprintln!(
        "35,101 positive rows, 564 negative rows, six additional XBEGIN cases. All 2,280 methods accounted for."
    );
}

fn main() {
    let mut args = std::env::args().skip(1);
    let folder = args
        .next()
        .expect("pass path to iced/src/rust/iced-x86/src/code_asm");
    let (details, requests) = match args.next().as_deref() {
        None => (false, false),
        Some("--details") => (true, false),
        Some("--requests") => (false, true),
        _ => panic!("pass --details or --requests"),
    };
    assert!(args.next().is_none());
    run(Path::new(&folder), details, requests);
}
