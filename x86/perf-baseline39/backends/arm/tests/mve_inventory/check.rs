use std::io::Write;
use std::process::{Command, Stdio};
use varcha_arm::*;
use varcha_core::{Profile, State, Syntax};
pub(super) const P: Profile = THUMB
    .with_options(M_PROFILE | MVE | M_FP | FP16)
    .with_extensions_hi(mve::FLOAT);

fn llvm(input: String, dis: bool, big: bool, fp: bool) -> String {
    let (listing, err) = invoke(input, dis, big, fp);
    assert!(err.is_empty(), "{}", &err[..err.len().min(900)]);
    listing
}

fn invoke(input: String, dis: bool, big: bool, fp: bool) -> (String, String) {
    let mut child = Command::new("llvm-mc")
        .args([
            if big {
                "-triple=thumbebv8.1m.main"
            } else {
                "-triple=thumbv8.1m.main"
            },
            if fp { "-mattr=+mve.fp" } else { "-mattr=+mve" },
            if dis {
                "-disassemble"
            } else {
                "-show-encoding"
            },
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let task = std::thread::spawn(move || stdin.write_all(input.as_bytes()));
    let out = child.wait_with_output().unwrap();
    task.join().unwrap().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr[..out.stderr.len().min(900)])
    );
    (
        String::from_utf8(out.stdout).unwrap(),
        String::from_utf8(out.stderr).unwrap(),
    )
}

pub(super) fn run(words: &[u32], fp: bool) {
    use std::fmt::Write as _;
    let p = if fp {
        P
    } else {
        THUMB.with_options(M_PROFILE | MVE)
    };
    let mut bytes = String::new();
    let mut listing = String::new();
    let mut state = State::default();
    for (j, &w) in words.iter().enumerate() {
        let raw = w.rotate_left(16).to_le_bytes();
        let ip = (j * 4) as u64;
        let (i, after) =
            decode(p, &raw, ip, state, true).unwrap_or_else(|e| panic!("{w:08x} {e:?}"));
        let op = mve::Op::of(&i).unwrap_or_else(|| panic!("{w:08x} {i:?}"));
        let (made, next) = op
            .assemble(p, ip, state, i.operands())
            .unwrap_or_else(|e| panic!("{w:08x} {e:?}"));
        assert_eq!((next, made.effects), (after, i.effects));
        assert_eq!(mve::info(&made), mve::info(&i));
        let mut out = [0; 4];
        encode(&i, ip, &mut out).unwrap();
        assert_eq!(out, raw);
        // Typed memory has only one zero. The original signed zero must
        // still format and encode exactly, even after changing byte order.
        let canonical = if w & 0xee80_0e7f == 0xec00_0e00
            && i.operands()
                .iter()
                .any(|a| matches!(a, varcha_core::Operand::Mem(_)))
        {
            w | 1 << 23
        } else {
            w
        };
        encode(&made, ip, &mut out).unwrap();
        assert_eq!(out, canonical.rotate_left(16).to_le_bytes(), "{w:08x}");
        let be = p.with_options(p.options | BIG_ENDIAN);
        let (big, n) = op.assemble(be, ip, state, i.operands()).unwrap();
        assert_eq!(n, next);
        encode(&big, ip, &mut out).unwrap();
        assert_eq!(out, canonical.to_be_bytes());
        format(&i, Syntax::Default, &mut listing).unwrap();
        listing.push('\n');
        for byte in raw {
            write!(&mut bytes, "0x{byte:02x} ").unwrap()
        }
        bytes.push('\n');
        state = next;
    }
    assert_eq!(state, State::default());
    let (reference, warnings) = invoke(bytes, true, false, fp);
    let mut warnings = warnings.lines();
    let normalized = |s: &str| s.split_ascii_whitespace().collect::<String>();
    let mut rows = reference
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.trim().starts_with('.'));
    for (j, (s, &w)) in listing.lines().zip(words).enumerate() {
        let t = rows.next().unwrap();
        // DDI 0553B.v C2.4.45 permits ZR as Rn for LO. LLVM 21
        // sometimes discards bit 15, warns and prints the A-profile RRX.
        // Compare that exact discrepancy. Still assemble CSEL both ways.
        if w & 0xffff_f0f0 == 0xea5f_8030 && t.trim_start().starts_with("rrxs") {
            let reg = |n: u32| match n & 15 {
                14 => "lr".to_owned(),
                15 => "pc".to_owned(),
                k => format!("r{k}"),
            };
            assert_eq!(normalized(t), format!("rrxs{},{}", reg(w >> 8), reg(w)));
            assert_eq!(
                warnings.next().unwrap(),
                format!(
                    "<stdin>:{}:1: warning: potentially undefined instruction encoding",
                    j + 1
                )
            );
            assert_eq!(
                warnings.next().unwrap().trim(),
                w.rotate_left(16)
                    .to_le_bytes()
                    .map(|b| format!("0x{b:02x}"))
                    .join(" ")
            );
            assert_eq!(warnings.next(), Some("^"));
            continue;
        }
        assert_eq!(normalized(s), normalized(t), "{w:08x}");
    }
    assert!(rows.next().is_none());
    assert!(warnings.next().is_none());
    for big in [false, true] {
        // LLVM 21 prints post-index #-0 but rejects that spelling as an
        // assembly operand. Reassemble its canonical, positive zero above.
        let text = llvm(listing.replace("], #-0\n", "], #0\n"), false, big, fp);
        let mut rows = text
            .lines()
            .filter_map(|s| s.split_once("encoding: [").map(|(_, x)| x));
        for &w in words {
            let w = if w & 0xefa0_0e7f == 0xec20_0e00 {
                w | 1 << 23
            } else {
                w
            };
            let b = if big {
                w.to_be_bytes()
            } else {
                w.rotate_left(16).to_le_bytes()
            };
            let line = rows.next().unwrap();
            let x: Vec<_> = line
                .split(']')
                .next()
                .unwrap()
                .split(',')
                .map(|s| u8::from_str_radix(s.trim().trim_start_matches("0x"), 16).unwrap())
                .collect();
            assert_eq!(x, b, "{w:08x}");
        }
        assert!(rows.next().is_none());
    }
}
