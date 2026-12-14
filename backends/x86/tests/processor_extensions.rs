use std::process::{Command, Stdio};

use varcha_core::Profile;
use varcha_x86::*;

fn probe(p: Profile, bytes: &[u8], name: &str, expected: bool) {
    let (i, _) = decode_fields(p, bytes, 0, true).unwrap();
    assert_eq!(i.mnemonic, name, "{bytes:02x?}");
    assert_eq!(i.profile, p);
    assert_eq!(i.available, expected, "{p:?} {name}");
}

#[test]
fn shared_state_and_mode_specific_entries() {
    for &cpu in PROCESSORS {
        let amd = cpu.vendor == Vendor::Amd;
        let long = cpu.profile(64).unwrap();
        assert_eq!(long.extensions, cpu.extensions);
        assert_eq!(long.extensions_hi, cpu.extensions_hi);
        assert_eq!(
            long.extensions & (HLE | RTM | AESKLE | SMM | SMX | UINTR),
            0
        );
        assert_eq!(long.extensions_hi & (SGX1 | PCONFIG | SEV_ES | MCOMMIT), 0);
        for mode in [16, 32, 64] {
            let p = cpu.profile(mode).unwrap();
            assert_eq!(p.options, cpu.options);
            assert_eq!(p.extensions_hi, long.extensions_hi);
            let changed = match (mode, amd) {
                (64, _) => 0,
                (_, true) => SEP,
                (_, false) => SYSCALL,
            };
            assert_eq!(p.extensions ^ long.extensions, changed);
            probe(p, &[15, 5], "syscall", amd || mode == 64);
            probe(p, &[15, 0x34], "sysenter", !amd || mode != 64);
            probe(p, &[15, 0x32], "rdmsr", true);
            probe(p, &[15, 0x33], "rdpmc", true);
            probe(p, &[15, 1, 0xf9], "rdtscp", true);
        }
        for (bytes, name) in [
            (&[15, 0xae, 0][..], "fxsave"),
            (&[15, 0xae, 0x20], "xsave"),
            (&[15, 0xae, 0x30], "xsaveopt"),
            (&[15, 0xae, 0x38], "clflush"),
            (&[0xf3, 15, 0xae, 0xc0], "rdfsbase"),
            (&[15, 0xc7, 0xf0], "rdrand"),
            (&[15, 0xc7, 0xf8], "rdseed"),
            (&[15, 1, 0xc8], "monitor"),
            (&[15, 1, 0xcb], "stac"),
        ] {
            probe(long, bytes, name, true);
        }
    }
}

#[test]
fn family_differences_include_both_extension_words() {
    for &cpu in PROCESSORS {
        let p = cpu.profile(64).unwrap();
        let zen = cpu.vendor == Vendor::Amd;
        let raptor = cpu.name.starts_with("intel-i9-13900-");
        let compact = cpu.name != "intel-i7-6850k";
        let xeon = cpu.name == "intel-xeon-silver-4110";
        let clwb = zen || raptor || xeon || cpu.name == "intel-i9-9980xe";
        let pku = xeon || raptor || cpu.name == "amd-ryzen-7-7700x";
        probe(p, &[15, 0xc7, 0x20], "xsavec", compact);
        probe(p, &[15, 0xc7, 0x28], "xsaves", compact);
        probe(p, &[0x66, 15, 0xae, 0x38], "clflushopt", compact);
        probe(p, &[0x66, 15, 0xae, 0x30], "clwb", clwb);
        probe(p, &[0xf3, 15, 0xc7, 0xf8], "rdpid", zen || raptor);
        probe(p, &[0xf3, 15, 0xae, 0xf0], "umonitor", raptor);
        probe(p, &[0xf3, 15, 0xae, 0xe0], "ptwrite", raptor);
        probe(p, &[15, 1, 0xe8], "serialize", raptor);
        probe(p, &[15, 1, 0xee], "rdpkru", pku);
        probe(p, &[0xf3, 15, 9], "wbnoinvd", zen);
        probe(p, &[15, 1, 0xfd], "rdpru", zen);
        probe(p, &[15, 1, 0xfc], "clzero", zen);
        probe(p, &[15, 1, 0xfa], "monitorx", zen);
        probe(p, &[15, 1, 0xd8], "vmrun", zen);
        probe(p, &[15, 1, 0xde], "skinit", zen);
        let cr8 = [0xf0, 15, 0x20, 0xc1];
        let (i, _) = decode_fields(cpu.profile(32).unwrap(), &cr8, 0, true).unwrap();
        assert_eq!(i.available, zen);
        assert_eq!(i.modifiers & INVALID_LOCK == 0, zen);
    }
}

// Leaf 7.0 (EBX/ECX/EDX), 80000001h (ECX/EDX), 80000008h (EBX).
// Static samples and sibling models are identified in PROCESSORS.md. The
// Skylake-X sample comes from the 9820X. The Xeon has a system report.
#[test]
fn published_cpuid_fields() {
    let intel_ext = [0x121, 0x2c10_0000, 0];
    let raptor = [0x239c_27eb, 0x98c0_07ac, 0xfc18_c410];
    for (model, [b, c, d], [ec, ed, eb]) in [
        ("intel-i7-6850k", [0x021c_bfbb_u32, 0u32, 0u32], intel_ext),
        (
            "intel-i7-9750h",
            [0x029c_67af, 0x4000_0000, 0x9c00_0000],
            intel_ext,
        ),
        (
            "intel-i5-9600kf-hypervisor",
            [0x029c_6fbf, 0x4000_0000, 0xbc00_0000],
            intel_ext,
        ),
        (
            "intel-i9-9980xe",
            [0xd39f_fffb, 0, 0xbc00_2400],
            [0x121, 0x2c10_0800, 0],
        ),
        ("intel-i9-13900-p", raptor, intel_ext),
        ("intel-i9-13900-e", raptor, intel_ext),
        (
            "amd-ryzen-9-3900x",
            [0x219c_91a9, 0x0040_0004, 0],
            [0x75c2_37ff, 0x2fd3_fbff, 0x010e_b757],
        ),
        (
            "amd-ryzen-7-7700x",
            [0xf1bf_97a9, 0x0040_5fce, 0x1000_0010],
            [0x75c2_37ff, 0x2fd3_fbff, 0x191e_f257],
        ),
    ] {
        let p = processor(model).unwrap().profile(64).unwrap();
        let (lo, hi) = (p.extensions, p.extensions_hi);
        for (word, option, reg, bit) in [
            (lo, FSGSBASE, b, 0),
            (lo, RDSEED, b, 18),
            (hi, SMAP, b, 20),
            (lo, CLFLUSHOPT, b, 23),
            (lo, CLWB, b, 24),
            (hi, PKU, c, 3),
            (lo, WAITPKG, c, 5),
            (lo, RDPID, c, 22),
            (lo, KL, c, 23),
            (hi, SERIALIZE, d, 14),
            (hi, PCONFIG, d, 18),
            (hi, SVM, ec, 2),
            (lo, ALT_MOV_CR8, ec, 4),
            (lo, SSE4A, ec, 6),
            (hi, SKINIT, ec, 12),
            (hi, MONITORX, ec, 29),
            (hi, RDTSCP, ed, 27),
            (hi, CLZERO, eb, 0),
            (hi, RDPRU, eb, 4),
            (lo, WBNOINVD, eb, 9),
        ] {
            assert_eq!(
                word & option != 0,
                reg & (1 << bit) != 0,
                "{model} {reg:08x}[{bit}]"
            );
        }
    }
}

// Check the projection against a compiler as an independent target database.
// Only preprocess empty input. No probing of the host or executing sample bytes.
#[test]
#[ignore = "requires Clang 21.1 on PATH, see PROCESSORS.md"]
fn clang_target_macros() {
    for (march, models) in [
        ("broadwell", &["intel-i7-6850k"][..]),
        ("skylake", &["intel-i7-9750h", "intel-i5-9600kf-hypervisor"]),
        (
            "skylake-avx512",
            &["intel-i9-9980xe", "intel-xeon-silver-4110"],
        ),
        ("raptorlake", &["intel-i9-13900-p", "intel-i9-13900-e"]),
        ("znver2", &["amd-ryzen-9-3900x"]),
        ("znver4", &["amd-ryzen-7-7700x"]),
    ] {
        let output = Command::new("clang")
            .args([
                "-target",
                "x86_64-pc-linux-gnu",
                &format!("-march={march}"),
                "-dM",
                "-E",
                "-x",
                "c",
                "-",
            ])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let defines = String::from_utf8(output.stdout).unwrap();
        let has = |name| {
            let token = format!("#define __{name}__ 1");
            defines.lines().any(|line| line == token)
        };
        for &model in models {
            let p = processor(model).unwrap().profile(64).unwrap();
            for (name, bit) in [
                ("FXSR", FXSR),
                ("FSGSBASE", FSGSBASE),
                ("RDRND", RDRAND),
                ("RDSEED", RDSEED),
                ("XSAVE", XSAVE),
                ("XSAVEOPT", XSAVEOPT),
                ("XSAVEC", XSAVEC),
                ("XSAVES", XSAVES),
                ("CLWB", CLWB),
                ("CLFLUSHOPT", CLFLUSHOPT),
                ("RDPID", RDPID),
                ("WAITPKG", WAITPKG),
                ("PTWRITE", PTWRITE),
                ("AVXVNNI", AVX_VNNI),
                ("KL", KL),
                ("WIDEKL", WIDE_KL),
                ("WBNOINVD", WBNOINVD),
                ("SSE4A", SSE4A),
            ] {
                assert_eq!(p.extensions & bit != 0, has(name), "{model} {name}");
            }
            for (name, bit) in [
                ("CLZERO", CLZERO),
                ("MWAITX", MONITORX),
                ("RDPRU", RDPRU),
                ("SERIALIZE", SERIALIZE),
                ("PKU", PKU),
            ] {
                // X-series PKU exposure differs from the Skylake server target.
                let expected = has(name) && !(name == "PKU" && model == "intel-i9-9980xe");
                assert_eq!(p.extensions_hi & bit != 0, expected, "{model} {name}");
            }
        }
    }
}
