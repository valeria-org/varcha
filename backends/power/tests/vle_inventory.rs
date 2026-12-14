//! Independent text inventories. Neither source is part of the build.
use std::{collections::BTreeSet, fs};
use varcha_core::{Profile, State};
use varcha_power::{PPC32, VLE, decode};
const P: Profile = PPC32.with_options(VLE);

#[test]
#[ignore = "set VARCHA_NXP_VLE to the plain text of NXP VLEPEM Rev. 0"]
fn nxp_vlepem() {
    let path = std::env::var_os("VARCHA_NXP_VLE").unwrap();
    let text = fs::read_to_string(path).unwrap();
    let mut names = BTreeSet::new();
    let mut ids = BTreeSet::new();
    let mut short = 0;
    for row in text.lines() {
        let Some((bits, rest)) = row.split_once(" VLE ") else {
            continue;
        };
        let Some(name) = rest.split_ascii_whitespace().next() else {
            continue;
        };
        if !name.starts_with("se_") && !name.starts_with("e_") {
            continue;
        }
        let mut group = bits.split_ascii_whitespace();
        let Some(form) = group.next() else {
            continue;
        };
        let Some(value) = group.next() else {
            continue;
        };
        if value.len() != 8 {
            continue;
        }
        let Ok(base) = u32::from_str_radix(value.trim_end_matches("----"), 16) else {
            continue;
        };
        // B-2 and B-3 present the same rows in different orders.
        if !names.insert(name) {
            continue;
        }
        let half = value.ends_with("----");
        assert_eq!(half, name.starts_with("se_"));
        short += usize::from(half);
        let bare = name.split('[').next().unwrap();
        let optional = match name {
            "se_blr" | "se_bctr" => Some((1, 'l')),
            _ if name.ends_with("[l]") => Some((if half { 256 } else { 1 }, 'l')),
            _ if name.ends_with("[.]") => Some((
                match form {
                    "RR" => 1 << 8,
                    "OIM5" => 1 << 9,
                    "SCI8" => 1 << 11,
                    "X" => 1,
                    _ => panic!("{row}"),
                },
                '.',
            )),
            _ => None,
        };
        for (extra, spelling) in std::iter::once((0, bare.to_owned()))
            .chain(optional.map(|(bit, suffix)| (bit, format!("{bare}{suffix}"))))
        {
            let code = base | extra;
            // Keep the address register nonzero and outside the destination
            // range in D8 update and multiple loads.
            let word = code | if form == "D8" { 0x0041_0000 } else { 0 };
            let b = word.to_be_bytes();
            let wire = if half { &b[2..] } else { &b[..] };
            let (i, _) = decode(P, wire, 0, State::default(), true)
                .unwrap_or_else(|e| panic!("{row} {e:?}"));
            assert_eq!(i.mnemonic, spelling, "{row}");
            assert_eq!(i.code, code, "{row}");
            assert!(ids.insert(i.code), "{row}");
            #[cfg(feature = "encode")]
            {
                let mut out = [0; 4];
                let n = varcha_power::encode(&i, 0, &mut out).unwrap();
                assert_eq!(&out[..n], wire);
            }
        }
    }
    assert_eq!((names.len(), short, ids.len()), (116, 58, 133));
    println!("NXP VLEPEM 116 distinct rows, 58 short and 58 long, 133 IDs with Rc and LK");
}

#[cfg(all(feature = "encode", feature = "format"))]
#[test]
#[ignore = "set VARCHA_BINUTILS_PPC to gas/testsuite/gas/ppc"]
fn binutils_ppc_files_vle() {
    use std::path::PathBuf;
    use varcha_core::{Error, Operand};
    use varcha_power::{encode, format_aliases};
    let root = PathBuf::from(std::env::var_os("VARCHA_BINUTILS_PPC").unwrap());
    let mut ids = BTreeSet::new();
    let mut count = 0;
    let mut branches = 0;
    let mut invalid = 0;
    for (file, expected) in [
        ("vle.d", 139),
        ("vle-reloc.d", 81),
        ("vle-simple-1.d", 14),
        ("vle-simple-2.d", 56),
        ("vle-simple-4.d", 6),
        ("vle-simple-5.d", 11),
        ("vle-mult-ld-st-insns.d", 17),
    ] {
        let text = fs::read_to_string(root.join(file)).unwrap();
        let mut seen = 0;
        for line in text.lines() {
            let mut fields = line.split('\t');
            let (Some(addr), Some(hex), Some(asm)) = (fields.next(), fields.next(), fields.next())
            else {
                continue;
            };
            // Exclude the unrelated Book E SUBF rows in vle-simple-4.d.
            if !asm.starts_with("se_") && !asm.starts_with("e_") {
                continue;
            }
            let ip = u64::from_str_radix(addr.trim().trim_end_matches(':'), 16).unwrap();
            let b = hex
                .split_ascii_whitespace()
                .map(|part| {
                    u8::from_str_radix(if part == "0+0" { "00" } else { part }, 16).unwrap()
                })
                .collect::<Vec<_>>();
            seen += 1;
            let result = decode(P, &b, ip, State::default(), true);
            if file == "vle.d" && ip == 0x90 {
                // NXP VLEPEM p. 73 forbids RA=0 on the update load.
                assert_eq!(b, [0x18, 0xe0, 0x01, 0x3e]);
                assert_eq!(result, Err(Error::Invalid));
                invalid += 1;
                continue;
            }
            let (i, _) = result.unwrap_or_else(|e| panic!("{file} {line} {e:?}"));
            assert_eq!(i.bytes, b);
            ids.insert(i.code);
            let mut actual = String::new();
            format_aliases(&i, true, &mut actual).unwrap();
            let mut words = asm.split_ascii_whitespace();
            let expected_name = words.next().unwrap().replace('\\', "");
            let mut args = words.next().unwrap_or("").replace('\\', "");
            if let Some(Operand::Target(address)) = i.operands().last() {
                let (prefix, dst) = args
                    .rsplit_once(',')
                    .map_or(("", args.as_str()), |(p, d)| (&args[..p.len() + 1], d));
                let target = u64::from_str_radix(dst.trim_start_matches("0x"), 16).unwrap();
                assert_eq!(*address, target, "{line}");
                args = format!("{prefix}0x{target:x}");
                branches += 1;
            }
            assert_eq!(
                actual.replace(' ', ""),
                format!("{expected_name}{args}"),
                "{file} {line}"
            );
            let mut out = [0; 4];
            let n = encode(&i, ip, &mut out).unwrap();
            assert_eq!(&out[..n], b);
            #[cfg(feature = "asm")]
            {
                let typed = varcha_power::vle::from_code(P, ip, i.code, i.operands()).unwrap();
                assert_eq!(typed, varcha_core::Instruction { bytes: &[], ..i });
            }
            count += 1;
        }
        assert_eq!(seen, expected, "{file}");
    }
    println!(
        "GNU VLE {count} matched, {branches} direct branches, {} IDs, {invalid} invalid per NXP",
        ids.len()
    );
    assert_eq!((count, branches, invalid, ids.len()), (323, 88, 1, 145));
}
