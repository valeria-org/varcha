//! Optional comparison against local iced test fixtures. Reads plain-text test data only.
use std::path::PathBuf;
use varcha_core::{Instruction, Operand, Profile, Target};
use varcha_x86::{Access, MemoryUse, Register, Span, Usage, UseRole, decode_fields, usage};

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
fn address_uses(i: &Instruction<'_>) -> (MemoryUse, Vec<(UseRole, u16)>) {
    let mut regs = Vec::new();
    let mut memory = None;
    usage(i, |u| match u {
        Usage::Register(r)
            if matches!(
                r.role,
                UseRole::AddressBase | UseRole::AddressIndex | UseRole::Segment
            ) =>
        {
            assert_eq!(r.access, Access::Read);
            assert_eq!(r.operand, Some(0));
            regs.push((r.role, r.register.id()));
        }
        Usage::Memory(m) => assert!(memory.replace(m).is_none()),
        _ => {}
    })
    .unwrap();
    (memory.unwrap(), regs)
}

// Evaluate the independent column values with an intentionally negative
// 32-bit VSIB lane and nonzero segment bases. No target instruction runs.
fn address(i: &Instruction<'_>, row: &[&str], bits: u8, d: u64, vsib: bool) {
    let (mem, regs) = address_uses(i);
    let base = reg(row[5]);
    let index = reg(row[6]);
    let scale = 1u64 << row[7].parse::<u8>().unwrap();
    let segment = match row[4] {
        "ss" => Register::SS,
        "ds" => Register::DS,
        s => panic!("unexpected segment {s}"),
    };
    assert_eq!(mem.segment, Some(segment));
    assert_eq!(mem.address_bits, bits);
    assert_eq!(mem.vsib_bits, if vsib { 32 } else { 0 });
    assert_eq!((mem.operand, mem.role), (Some(0), UseRole::Operand));
    assert_eq!(Operand::Mem(mem.memory), i.operands[0]);
    assert_eq!(
        mem.access,
        if vsib {
            Access::ConditionalWrite
        } else {
            Access::ReadWrite
        }
    );
    let mut expected = Vec::new();
    if base != 0 {
        expected.push((UseRole::AddressBase, base));
    }
    if index != 0 {
        expected.push((UseRole::AddressIndex, index));
    }
    if i.profile.mode != 64 {
        expected.push((UseRole::Segment, segment.id()));
    }
    assert_eq!(regs, expected, "{row:?}");

    let scalar = |id| {
        if id == 0 {
            0i128
        } else {
            0x1234_5678_89ab_0123 + i128::from(id) * 100
        }
    };
    let value = if vsib { -127 } else { scalar(index) };
    let offset =
        (i128::from(d) + scalar(base) + value * i128::from(scale)).rem_euclid(1i128 << bits);
    let lane = if vsib { 3 } else { 0 };
    let read = |r: Register, n, size| match (n, size) {
        (0, 0) => Some(scalar(r.id()) as u64),
        (3, 32) if vsib && r.id() == index => Some(0xffff_ff81),
        _ => None,
    };
    assert_eq!(
        mem.effective_address(lane, read),
        Ok(offset as u64),
        "{row:?}"
    );
    assert_eq!(
        mem.virtual_address(lane, read),
        Ok((offset + scalar(segment.id())) as u64),
        "{row:?}"
    );
}

fn main() {
    let root = PathBuf::from(
        std::env::args_os()
            .nth(1)
            .expect("Pass the iced src/UnitTests/Intel/Decoder directory"),
    );
    #[cfg(feature = "encode")]
    let mut matched = 0;
    let mut totals = [0; 5];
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
            address(&i, &row, addr as u8, d, vsib);
            let reversible = addr == 16 && m.base != 0;
            totals[0] += usize::from(row[4] == "ss");
            totals[1] += usize::from(m.scale == 1);
            totals[2] += usize::from(reversible);
            totals[3] += usize::from(m.scale > 1 && m.index == 0);
            totals[4] += usize::from(m.scale > 1 && m.index != 0);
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
                let uses = address_uses(&i);
                let mut rebuild = |input| {
                    let args = [Operand::Mem(input), i.operands[1]];
                    let built = varcha_x86::from_code(p, i.code, i.modifiers, &args).unwrap();
                    assert_eq!(address_uses(&built), uses, "{line}");
                    assert_eq!(built.operands(), args);
                    let n = varcha_x86::encode(&built, ip, &mut out).unwrap();
                    assert_eq!(&out[..n], expected, "{line}");
                };
                rebuild(m);
                if m.scale == 1 {
                    rebuild(varcha_core::Memory { scale: 0, ..m });
                }
                if reversible {
                    rebuild(varcha_core::Memory {
                        base: m.index,
                        index: m.base,
                        ..m
                    });
                }
                #[cfg(feature = "asm")]
                if !vsib && mode != 64 {
                    use varcha_core::Memory;
                    use varcha_x86::{Mnemonic, Modifiers, exact, from_code, select};
                    // Build from the independent register and address columns.
                    // Absolute addresses are unsigned, based displacements signed.
                    let absolute = row[5] == "none" && row[6] == "none";
                    let displacement = if absolute {
                        d as i64
                    } else if addr == 16 {
                        i64::from(d as i16)
                    } else {
                        i64::from(d as i32)
                    };
                    let args = [
                        Operand::Mem(Memory {
                            base: reg(row[5]),
                            index: reg(row[6]),
                            scale: 1 << row[7].parse::<u8>().unwrap(),
                            displacement,
                            width: mode as u16,
                            target: None,
                        }),
                        Operand::Reg(reg(row[2])),
                    ];
                    let flags = if mode == 32 && addr == 16 && absolute {
                        Modifiers::ADDRESS_OVERRIDE
                    } else {
                        Modifiers::NONE
                    };
                    let selected = select(p, Mnemonic::Add, &args, flags)
                        .unwrap_or_else(|e| panic!("{e}: {line}"));
                    assert_eq!(exact(&i, &args), Ok(selected), "{line}");
                    assert_eq!(
                        from_code(p, i.code, i.modifiers, &args),
                        Ok(selected),
                        "{line}"
                    );
                    let n = varcha_x86::encode(&selected, ip, &mut out).unwrap();
                    assert_eq!(&out[..n], expected, "{line}");
                }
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
        #[cfg(feature = "asm")]
        if mode != 64 {
            println!("{mode} bit: {count} typed, exact and numeric ADD selections passed");
        }
        println!("{mode} bit: {indexed} VPSCATTERDD VSIB address checks passed");
        assert_eq!(indexed, if mode == 64 { 12032 } else { 768 });
    }
    // SS, unit scale, reversible word pairs, ignored and active nonunit scales.
    assert_eq!(totals, [2696, 5788, 368, 426, 15414]);
    #[cfg(feature = "encode")]
    println!("Exact reference encoding matches: {matched}");
}
