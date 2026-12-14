//! Optional independent comparison with the GNU binutils 2.45 listings.
//! Only reads expected output. No assembler or execution engine is needed.
#![cfg(all(feature = "asm", feature = "info", feature = "format"))]
use std::{collections::BTreeSet, fs, path::PathBuf};
use varcha_core::{Profile, State};
use varcha_mips::{
    BIG_ENDIAN, MIPS16, MIPS32, MIPS32E2, MIPS32E2_MT, decode, encode, format,
    mips16::{self, e2},
};

fn number(s: &str) -> u8 {
    match s {
        "zero" => 0,
        "s0" => 16,
        "s1" => 17,
        "v0" => 2,
        "v1" => 3,
        "gp" => 28,
        "a0" => 4,
        "a1" => 5,
        "a2" => 6,
        "a3" => 7,
        "hwr_synci_step" => 1,
        _ => s
            .strip_prefix('$')
            .unwrap_or_else(|| panic!("{s}"))
            .parse()
            .unwrap(),
    }
}

fn expected(name: &str, fields: &str) -> String {
    match name {
        "sync" if fields.is_empty() => return "sync 0".into(),
        "sync_wmb" => return "sync 4".into(),
        "sync_mb" => return "sync 16".into(),
        "sync_release" => return "sync 18".into(),
        "sync_acquire" => return "sync 17".into(),
        "sync_rmb" => return "sync 19".into(),
        _ => {}
    }
    let mut args = Vec::new();
    for field in fields.split(',').filter(|v| !v.is_empty()) {
        if let Some((disp, base)) = field.split_once('(') {
            let base = number(base.strip_suffix(')').unwrap());
            args.push(format!("{disp}(${base})"));
        } else if let Some(n) = field.strip_prefix("0x") {
            args.push(u32::from_str_radix(n, 16).unwrap().to_string());
        } else if let Ok(n) = field.parse::<i32>() {
            args.push(n.to_string());
        } else {
            match field {
                "c0_count" => args.push("$9".to_owned()),
                "c0_pagemask" => args.push("$5".to_owned()),
                "c0_ebase" => args.extend(["$15".to_owned(), "1".to_owned()]),
                _ => args.push(format!("${}", number(field))),
            }
        }
    }
    if matches!(name, "mfc0" | "mtc0") && args.len() == 2 {
        args.push("0".into());
    }
    if args.is_empty() {
        name.to_owned()
    } else {
        format!("{name} {}", args.join(", "))
    }
}

fn compare(p: Profile, bytes: &[u8], text: &str) -> u32 {
    let (i, state) = decode(p, bytes, 0x1002, State::default(), true)
        .unwrap_or_else(|e| panic!("{text} {bytes:02x?}: {e:?}"));
    assert_eq!(i.bytes, bytes);
    assert_eq!(state, State::default());
    let mut out = String::new();
    format(&i, Default::default(), &mut out).unwrap();
    assert_eq!(out, text, "{bytes:02x?}");
    let form = e2::Form::from_code(i.code).unwrap();
    let made = e2::assemble(p, i.ip, form, i.operands()).unwrap();
    assert!(made.bytes.is_empty());
    assert_eq!(made.effects, i.effects);
    assert_eq!(made.modifiers, i.modifiers);
    assert_eq!(e2::detail(&i).unwrap(), e2::detail(&made).unwrap());
    assert_eq!(mips16::access(&i).unwrap(), mips16::access(&made).unwrap());
    let mut result = [0; 4];
    assert_eq!(encode(&made, 0x2000, &mut result), Ok(4));
    assert_eq!(result, bytes);
    i.code
}

#[test]
#[ignore = "requires GNU binutils 2.45 gas/testsuite/gas/mips via VARCHA_MIPS16E2_GAS"]
fn binutils_mips16e2_files() {
    let dir =
        PathBuf::from(std::env::var_os("VARCHA_MIPS16E2_GAS").expect("set VARCHA_MIPS16E2_GAS"));
    let mut forms = BTreeSet::new();
    for (file, want) in [
        ("mips16e2.d", 723),
        ("mips16e2-mt.d", 13),
        ("mips16e2-lui.d", 10),
        ("mips16e2-copy.d", 24),
    ] {
        let text = fs::read_to_string(dir.join(file)).unwrap();
        let mut count = 0;
        for row in text.lines() {
            let Some((_, instruction)) = row.split_once(" <[^>]*> ") else {
                continue;
            };
            let mut fields = instruction.trim().split('\t');
            let words = fields.next().unwrap();
            let name = fields.next().unwrap();
            let args = fields.next().unwrap_or("").replace('\\', "");
            let mt = matches!(name, "dmt" | "emt" | "dvpe" | "evpe");
            let vendor = matches!(name, "copyw" | "ucopyw");
            count += 1;
            for order in [0, BIG_ENDIAN] {
                let p = if mt { MIPS32E2_MT } else { MIPS32E2 };
                let p = p.with_options(p.options | order);
                let bytes: Vec<_> = words
                    .split_whitespace()
                    .flat_map(|w| {
                        let v = u16::from_str_radix(w, 16).unwrap();
                        if order == 0 {
                            v.to_le_bytes()
                        } else {
                            v.to_be_bytes()
                        }
                    })
                    .collect();
                let reject = |p| {
                    assert!(
                        decode(p, &bytes, 0, State::default(), true).is_err(),
                        "{row}"
                    )
                };
                reject(MIPS32.with_options(MIPS16 | order));
                if vendor {
                    reject(MIPS32E2_MT.with_options(MIPS32E2_MT.options | order));
                    continue;
                }
                if mt {
                    reject(MIPS32E2.with_options(MIPS32E2.options | order));
                }
                let code = compare(p, &bytes, &expected(name, &args));
                forms.insert(code);
            }
        }
        assert_eq!(count, want, "{file}");
    }
    assert_eq!(forms.len(), 50);
    assert!(e2::Form::ALL.iter().all(|f| forms.contains(&f.code())));
}
