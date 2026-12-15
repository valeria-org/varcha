//! Independent 0F 01 fixed-byte selectors from the iced InstructionInfo corpus.
use super::{field, fixture_flags, hex};
use std::{fs, path::Path};
use varcha_core::{Effects, Flow, Instruction, Profile, Target};
use varcha_x86::*;

pub(super) fn check_width(i: &Instruction<'_>, kind: Fixed01, code: &str) {
    let stem = kind.mnemonic();
    if kind.address_sized() {
        let bits = match code.to_ascii_lowercase().strip_prefix(stem) {
            Some("w") => 16,
            Some("d") => 32,
            Some("q") => 64,
            _ => panic!("{code}"),
        };
        assert_eq!(width(i), bits, "{code}");
        assert_eq!(
            u16::from(address_bits(i.profile, i.modifiers)),
            bits,
            "{code}"
        );
    } else {
        assert!(
            code.eq_ignore_ascii_case(stem) || code == "Vmgexit_F2" && kind == Fixed01::VmgexitF2,
            "{code}"
        );
    }
}

fn profile(mode: u32, name: &str) -> Profile {
    let p = Profile::new(Target::X86, mode);
    let extra = match name {
        "VMX" => return p.with_options(VMX),
        "CET_SS" => return p.with_options(CET_SS),
        "UINTR" => return p.with_extensions(UINTR),
        "XSAVE" => return p.with_extensions(XSAVE),
        "X64" => return p,
        "OSS" => OSS,
        "PCONFIG" => PCONFIG,
        "MONITOR" => MONITOR,
        "SMAP" => SMAP,
        "SGX1" => SGX1,
        "SVM" => SVM,
        "SKINIT_or_SVM" => SKINIT,
        "PKU" => PKU,
        "RDTSCP" => RDTSCP,
        "MONITORX" => MONITORX,
        "CLZERO" => CLZERO,
        "RDPRU" => RDPRU,
        "INVLPGB" => INVLPGB,
        "SEV_ES" => SEV_ES,
        "SEV_SNP" => SEV_SNP,
        "RMPQUERY" => RMPQUERY,
        "MCOMMIT" => MCOMMIT,
        "FRED" => FRED,
        "MSRLIST" => MSRLIST,
        "WRMSRNS" => WRMSRNS,
        "TSE" => TSE,
        "TDX" => TDX,
        "SERIALIZE" => SERIALIZE,
        "TSXLDTRK" => TSXLDTRK,
        _ => panic!("{name}"),
    };
    p.with_extensions_1(extra)
}

pub(super) fn compare(root: &Path, mode: u32) {
    let path = root
        .join("../InstructionInfo")
        .join(format!("InstructionInfoTest_{mode}.txt"));
    let mut matched = 0;
    let mut flow_differences = 0;
    let mut vm_entries = 0;
    for line in fs::read_to_string(path)
        .unwrap()
        .lines()
        .filter(|s| !s.starts_with('#') && !s.trim().is_empty())
    {
        let row: Vec<_> = line.split(',').map(str::trim).collect();
        if row[2] != "Legacy" || row[4].contains("decopt=") {
            continue;
        }
        let raw = hex(row[0]);
        let offset = raw
            .iter()
            .take_while(|&&v| {
                matches!(v, 0x26 | 0x2e | 0x36 | 0x3e | 0x64..=0x67 | 0xf2 | 0xf3)
                    || mode == 64 && matches!(v, 0x40..=0x4f)
            })
            .count();
        let [0x0f, 0x01, mr] = raw[offset..] else {
            continue;
        };
        if mr < 0xc0 || matches!((mr >> 3) & 7, 4 | 6) || matches!(mr, 0xd5 | 0xd6) {
            continue;
        }
        let p = profile(mode, row[3]);
        let decode = |profile| {
            decode_fields(profile, &raw, 0, true)
                .unwrap_or_else(|e| panic!("{e:?} {line}"))
                .0
        };
        let i = decode(p);
        let kind = fixed01_op(&i).unwrap();
        assert!(
            i.available && i.operands().is_empty() && i.bytes == raw,
            "{line}"
        );
        check_width(&i, kind, row[1]);
        if row[3] != "X64" {
            let missing = decode(Profile::new(Target::X86, mode));
            assert!(!missing.available, "{line}");
            assert_eq!(missing.code, i.code, "{line}");
        }
        if row[3] == "SKINIT_or_SVM" {
            assert!(decode(p.with_extensions_1(SVM)).available);
        }
        let attrs = row[4];
        let privileged = attrs.split_ascii_whitespace().any(|s| s == "priv");
        assert_eq!(
            diagnostics(&i, None).unwrap().requires_ring0,
            privileged,
            "{line}"
        );
        assert!(field(attrs, "op0=").is_none(), "{line}");
        let flags = |key| fixture_flags(attrs, key);
        let expected = Effects {
            read: flags("fr="),
            written: flags("fw="),
            cleared: flags("fc="),
            set: flags("fs="),
            undefined: flags("fu="),
            ..Default::default()
        };
        // flags/vm-entry in the iced effects client (check_effects.rs).
        // SDM Vol. 3C 27.3.2.3: VM entry loads RFLAGS from the guest-state
        // area, and VMfail writes CF or ZF. AMD APM Vol. 2 15.5.1: VMRUN
        // saves the host RFLAGS and loads the guest RFLAGS from the VMCB.
        // iced lists the VMfail constants or a read of the host flags.
        let tracked = STATUS | IF | DF | AC;
        let expected = match kind {
            Fixed01::Vmlaunch | Fixed01::Vmresume => {
                let vmfail = Effects {
                    written: CF | ZF,
                    cleared: STATUS & !(CF | ZF),
                    ..Default::default()
                };
                assert_eq!(expected, vmfail, "{line}");
                vm_entries += 1;
                Effects {
                    written: tracked,
                    ..Default::default()
                }
            }
            Fixed01::Vmrun => {
                let host = Effects {
                    read: tracked,
                    ..Default::default()
                };
                assert_eq!(expected, host, "{line}");
                vm_entries += 1;
                Effects {
                    written: tracked,
                    ..host
                }
            }
            _ => expected,
        };
        assert_eq!(i.effects, expected, "{line}");
        let uif = attrs.split_ascii_whitespace().find_map(|s| match s {
            "fs=u" => Some(UifAccess::Set),
            "fc=u" => Some(UifAccess::Clear),
            "fr=u" => Some(UifAccess::Read),
            _ => None,
        });
        assert_eq!(kind.uif(), uif, "{line}");
        let flow = match (field(attrs, "flow="), kind) {
            // Intel SEAMRET returns from SEAM. AMD SKINIT transfers to
            // the loader entry point, with no pending return address.
            (Some("Call"), Fixed01::Seamret) => {
                flow_differences += 1;
                Flow::Return
            }
            (Some("Return"), Fixed01::Skinit) => {
                flow_differences += 1;
                Flow::Indirect
            }
            (Some("Call"), _) => Flow::Call,
            (Some("Return"), _) => Flow::Return,
            (None, _) => Flow::Next,
            _ => panic!("{line}"),
        };
        assert_eq!(i.flow, flow, "{line}");
        matched += 1;
    }
    println!(
        "  Fixed 0F01 instruction-info: {matched} effects matched, {vm_entries} after the reviewed VM entry flags, {flow_differences} flow differences"
    );
    assert_eq!(
        (matched, vm_entries),
        match mode {
            16 => (30, 2),
            32 => (48, 4),
            _ => (87, 4),
        }
    );
}
