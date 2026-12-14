//! Offline correspondence between the installed CPU audit and the public Rust profiles.
#![cfg(feature = "x86")]
use std::collections::BTreeMap;
use varcha::x86::{CpuProfile, PROCESSORS, Vendor};

#[test]
fn processor_identities_are_mode_specific() {
    let source = include_str!("../../../coverage/x86-processors.csv");
    let mut actual = BTreeMap::new();
    for &cpu in PROCESSORS {
        for mode in [16, 32, 64] {
            let name = format!("{}/{mode}", cpu.name);
            let p = cpu.profile(mode).unwrap();
            assert!(actual.insert(name, (cpu, p)).is_none());
        }
    }
    for line in source.lines().skip(1) {
        let fields = line.split(',').collect::<Vec<_>>();
        assert_eq!(fields.len(), 19);
        let name = fields[0];
        let (cpu, profile) = actual.remove(name).expect(name);
        let number = |n: usize| fields[n].parse::<u64>().expect(name);
        assert_eq!(profile.target as u64, number(1), "{name}");
        assert_eq!(u64::from(profile.mode), number(2), "{name}");
        assert_eq!(profile.options, number(3), "{name}");
        assert_eq!(profile.extensions, number(4), "{name}");
        assert_eq!(profile.extensions_hi, number(5), "{name}");
        assert_eq!(profile.extensions_2, number(6), "{name}");
        assert_eq!(number(9), (10..14).map(number).sum::<u64>(), "{name}");
        let vendor = match cpu.vendor {
            Vendor::Intel => "Intel",
            Vendor::Amd => "AMD",
        };
        assert_eq!(fields[16], vendor, "{name}");
        // C uses fixed wire IDs independent of Rust's discriminants.
        let selector = match cpu.flags {
            CpuProfile::Architectural => 0,
            CpuProfile::Intel13900P => 1,
            CpuProfile::Ryzen7700X => 2,
            CpuProfile::Intel13900E => 3,
            CpuProfile::Ryzen3900X => 4,
            CpuProfile::XeonSilver4110 => 5,
            CpuProfile::Intel9600KFHypervisor => 6,
        };
        assert_eq!(number(17), selector, "{name}");
        assert_eq!(fields[18], cpu.archive.unwrap_or("-"), "{name}");
        let key = format!("x86-{},", profile.mode);
        let isa = include_str!("../../../coverage/native-presets.csv")
            .lines()
            .find(|row| row.starts_with(&key))
            .unwrap()
            .split(',')
            .collect::<Vec<_>>();
        // The CPU and ISA rows must use precisely the same independent sources.
        assert_eq!(&fields[7..10], &isa[7..10]);
        assert_eq!(fields[14], isa[14]);
        assert_eq!(fields[15].len(), 64);
        assert!(fields[15].bytes().all(|b| b.is_ascii_hexdigit()));
    }
    assert!(actual.is_empty(), "missing {actual:?}");
}
