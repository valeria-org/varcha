//! Optional comparison against local iced test fixtures. Reads plain-text test data only.
use std::path::PathBuf;
use varcha_core::{Operand, Profile, Target};
use varcha_x86::{Register, Span, decode_fields};

fn reg(name: &str) -> u16 {
    if matches!(name, "none" | "rip" | "eip") {
        return 0;
    }
    if let Some(n) = name.strip_prefix("xmm") {
        return Register::xmm(n.parse().unwrap()).unwrap().id();
    }
    let (index, bits) = if name.as_bytes().get(1).is_some_and(u8::is_ascii_digit) {
        let number = name[1..].trim_end_matches('d');
        (
            number.parse().unwrap(),
            if name.ends_with('d') { 32 } else { 64 },
        )
    } else {
        let (short, bits) = if let Some(s) = name.strip_prefix('r') {
            (s, 64)
        } else if let Some(s) = name.strip_prefix('e') {
            (s, 32)
        } else {
            (name, 16)
        };
        (
            ["ax", "cx", "dx", "bx", "sp", "bp", "si", "di"]
                .iter()
                .position(|&s| s == short)
                .unwrap() as u8,
            bits,
        )
    };
    Register::gpr(index, bits).unwrap().id()
}
fn parse(s: &str) -> Vec<u8> {
    let s = s.replace(' ', "");
    (0..s.len())
        .step_by(2)
        .map(|p| u8::from_str_radix(&s[p..p + 2], 16).unwrap())
        .collect()
}
fn main() {
    let root = PathBuf::from(
        std::env::args_os()
            .nth(1)
            .expect("Pass the iced src/UnitTests/Intel/Decoder directory"),
    );
    #[cfg(feature = "encode")]
    let mut matched = 0;
    for (mode, ip) in [(16, 0x7ff0), (32, 0x7fff_fff0), (64, 0x7fff_ffff_ffff_fff0)] {
        let input = std::fs::read_to_string(root.join(format!("MemoryTest{mode}.txt"))).unwrap();
        let p = Profile::new(Target::X86, mode).with_options(varcha_x86::ALL_FEATURES);
        let mut count = 0;
        let mut indexed = 0;
        for line in input
            .lines()
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
        {
            let row: Vec<_> = line.split(',').map(str::trim).collect();
            let vsib = match row[1] {
                "Add_rm16_r16" | "Add_rm32_r32" => false,
                "EVEX_Vpscatterdd_vm32x_k1_xmm" => true,
                _ => panic!("unexpected memory fixture {line}"),
            };
            let b = parse(row[0]);
            let (i, f) = decode_fields(p, &b, ip, true).unwrap();
            assert_eq!(i.bytes, b, "{line}");
            assert_eq!(i.mnemonic, if vsib { "vpscatterdd" } else { "add" });
            assert_eq!(i.operands[1], Operand::Reg(reg(row[2])), "{line}");
            let Operand::Mem(m) = i.operands[0] else {
                panic!("{line}")
            };
            assert_eq!(m.width, if mode == 16 && !vsib { 16 } else { 32 });
            assert_eq!((m.base, m.index), (reg(row[5]), reg(row[6])), "{line}");
            assert_eq!(m.scale, 1 << row[7].parse::<u8>().unwrap(), "{line}");
            let addr = match (mode, b[0] == 0x67) {
                (32, true) | (16, false) => 16,
                (64, false) => 64,
                _ => 32,
            };
            let mask = u64::MAX >> (64 - addr);
            let d = u64::from_str_radix(row[8].trim_start_matches("0x"), 16).unwrap();
            assert_eq!(
                m.target.is_some(),
                matches!(row[5], "rip" | "eip"),
                "{line}"
            );
            assert_eq!(
                m.target.unwrap_or(m.displacement as u64 & mask),
                d,
                "{line}"
            );
            let offsets: Vec<u8> = row[10].split(';').map(|s| s.parse().unwrap()).collect();
            assert_eq!(
                f.displacement.unwrap_or_default(),
                Span {
                    offset: offsets[4],
                    len: offsets[5]
                },
                "{line}"
            );
            #[cfg(feature = "encode")]
            {
                let mut out = [0; 15];
                let n = varcha_x86::encode(&i, ip, &mut out).unwrap();
                let expected = row.get(11).map_or_else(|| b.clone(), |s| parse(s));
                let (canonical, _) = decode_fields(p, &out[..n], ip, true).unwrap();
                assert_eq!(canonical.operands, i.operands, "{line}");
                assert_eq!(&out[..n], expected, "{line}");
                matched += 1;
            }
            if vsib {
                indexed += 1;
            } else {
                count += 1;
            }
        }
        println!("{mode} bit: {count} scalar ADD address checks passed");
        assert_eq!(count, if mode == 64 { 6098 } else { 981 });
        println!("{mode} bit: {indexed} VPSCATTERDD VSIB address checks passed");
        assert_eq!(indexed, if mode == 64 { 12032 } else { 768 });
    }
    #[cfg(feature = "encode")]
    println!("Exact reference encoding matches: {matched}");
}
