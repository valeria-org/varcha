use super::*;
use std::fmt::Write;
use std::fs;
use std::process::Command;

#[path = "../support/mod.rs"]
mod support;

fn obj(asm: String) -> Vec<u8> {
    support::llvm(
        "llvm-mc",
        &[
            "-triple=aarch64",
            "-mattr=+cmpbr,+hbc",
            "-filetype=obj",
            "-o",
            "-",
        ],
        asm.into_bytes(),
    )
}
fn text(elf: Vec<u8>) -> Vec<u8> {
    support::llvm(
        "llvm-objcopy",
        &["-O", "binary", "--only-section=.text", "-", "-"],
        elf,
    )
}

#[test]
#[ignore = "uses llvm-mc and llvm-objcopy for the A64 branch and address sequences"]
fn llvm_a64_veneer_matrix() {
    // All direct branch forms, every condition, test bit and immediate CMPBR
    // value. Guard text is independent of the product decoder and printer.
    let mut cases = Vec::new();
    cases.push((B, String::new(), false));
    cases.push((BL, String::new(), false));
    let inverse = [
        "ne", "eq", "lo", "hs", "pl", "mi", "vc", "vs", "ls", "hi", "lt", "ge", "le", "gt",
    ];
    for (name, base) in [("b", 0x5400_0000), ("bc", 0x5400_0010)] {
        for cc in 0..16 {
            let guard = inverse
                .get(cc as usize)
                .map(|name2| format!("{name}.{name2} "))
                .unwrap_or_default();
            cases.push((base | cc, guard, false));
        }
    }
    for (nz, suffix) in [(0, "nz"), (1, "z")] {
        for (wide, reg) in [(0, "w"), (1, "x")] {
            cases.push((
                0x3400_0010 | wide << 31 | nz << 24,
                format!("cb{suffix} {reg}16, "),
                false,
            ));
        }
        for bit in 0..64 {
            let reg = if bit < 32 { "w" } else { "x" };
            cases.push((
                0x3600_0011 | (bit & 32) << 26 | (bit & 31) << 19 | nz << 24,
                format!("tb{suffix} {reg}17, #{bit}, "),
                false,
            ));
        }
    }
    for (base, op, reg) in [
        (0x7400_0000, "cb", "w"),
        (0xf400_0000, "cb", "x"),
        (0x7400_8000, "cbb", "w"),
        (0x7400_c000, "cbh", "w"),
    ] {
        for (c, inverse) in [
            (0, "le"),
            (1, "lt"),
            (2, "ls"),
            (3, "lo"),
            (6, "ne"),
            (7, "eq"),
        ] {
            cases.push((
                base | c << 21 | 2 << 16 | 1,
                format!("{op}{inverse} {reg}1, {reg}2, "),
                false,
            ));
        }
    }
    for (base, reg) in [(0x7500_0000, "w"), (0xf500_0000, "x")] {
        for (c, cond, inverse) in [
            (0, "gt", "le"),
            (1, "lt", "ge"),
            (2, "hi", "ls"),
            (3, "lo", "hs"),
            (6, "eq", "ne"),
            (7, "ne", "eq"),
        ] {
            for n in 0..64 {
                let skip = matches!((c, n), (0 | 2, 63) | (1 | 3, 0));
                let op = if skip { cond } else { inverse };
                cases.push((
                    base | c << 21 | n << 15 | 1,
                    format!("cb{op} {reg}1, #{n}, "),
                    skip,
                ));
            }
        }
    }
    assert_eq!(cases.len(), 958);
    let ip = BASE + 0xffc;
    let mut words = 0;
    for (policy, r) in [(A64VeneerIp0, 16), (A64VeneerIp1, 17)] {
        for (target, body) in [(PAGE, 12), (WIDE, 20)] {
            let mut source = String::new();
            let mut actual = Vec::new();
            for (word, guard, skip) in &cases {
                let mut at = ip;
                if !guard.is_empty() {
                    if *skip {
                        writeln!(source, "{guard}#8\nb #{}", body + 4).unwrap();
                        at += 8;
                    } else {
                        writeln!(source, "{guard}#{}", body + 4).unwrap();
                        at += 4;
                    }
                }
                if target == PAGE {
                    let delta = (PAGE & !4095) - (at & !4095);
                    writeln!(source, "adrp x{r}, #{delta}\nadd x{r}, x{r}, #564").unwrap();
                } else {
                    writeln!(source,"movz x{r}, #0xde00\nmovk x{r}, #0x9abc, lsl #16\nmovk x{r}, #0x5678, lsl #32\nmovk x{r}, #0x1234, lsl #48").unwrap();
                }
                writeln!(source, "{} x{r}", if *word == BL { "blr" } else { "br" }).unwrap();
                actual.extend(run(*word, ip, target, policy).unwrap().0);
            }
            words += source.lines().count();
            let expected = text(obj(source.clone()));
            assert_eq!(actual.len(), expected.len());
            assert_eq!(actual.len(), source.lines().count() * 4);
            for ((line, got), want) in source.lines().zip(actual.chunks(4)).zip(expected.chunks(4))
            {
                assert_eq!(got, want, "{line}");
            }
        }
    }
    assert_eq!(words, 19168);
}

// LLD consumes a named ELF input. All outputs are read only as bytes.
fn link(asm: &str, target: u64, pie: bool) -> Vec<u8> {
    let path = std::env::current_exe()
        .unwrap()
        .with_extension(format!("{}.o", std::process::id()));
    fs::write(&path, obj(format!(".text\n.global entry\nentry:\n{asm}\n"))).unwrap();
    let linked = Command::new(std::env::var_os("VARCHA_LLD").unwrap())
        .args(["--no-relax", "-Ttext=0x200000", "-e", "entry", "-o", "-"])
        .args(pie.then_some("--pie"))
        .arg(format!("--defsym=sym={target:#x}"))
        .arg(&path)
        .output();
    fs::remove_file(&path).unwrap();
    let linked = linked.unwrap();
    assert!(
        linked.status.success(),
        "{}",
        String::from_utf8_lossy(&linked.stderr)
    );
    text(linked.stdout)
}

#[test]
#[ignore = "uses LLVM MC, llvm-objcopy and optional VARCHA_LLD for ELF examples"]
fn llvm_a64_linked_veneers() {
    let direct = text(obj(
        "adrp x16, #266342400\nadd x16, x16, #564\nbr x16".to_string()
    ));
    assert_eq!(direct, run(B, BASE, PAGE, A64VeneerIp0).unwrap().0);
    if std::env::var_os("VARCHA_LLD").is_none() {
        return;
    }
    for (word, entry, branch) in [(B, "b", "br"), (BL, "bl", "blr")] {
        // LLD uses an out-of-line PIC thunk shared by B and BL.
        // Our inline call uses BLR so its continuation follows the veneer.
        let pic = link(&format!("{entry} sym"), PAGE, true);
        assert_eq!(pic.len(), 16);
        assert_eq!(&pic[..4], &(word | 1).to_le_bytes());
        assert_eq!(&pic[4..], direct.as_slice());
        for (policy, r) in [(A64VeneerIp0, 16), (A64VeneerIp1, 17)] {
            let page = link(
                &format!("adrp x{r},sym\nadd x{r},x{r},:lo12:sym\n{branch} x{r}"),
                PAGE,
                false,
            );
            assert_eq!(page, run(word, BASE, PAGE, policy).unwrap().0);
            let wide = link(
                &format!(
                    "movz x{r},:abs_g0_nc:sym\nmovk x{r},:abs_g1_nc:sym\nmovk x{r},:abs_g2_nc:sym\nmovk x{r},:abs_g3:sym\n{branch} x{r}"
                ),
                WIDE,
                false,
            );
            assert_eq!(wide, run(word, BASE, WIDE, policy).unwrap().0);
        }
    }
}
