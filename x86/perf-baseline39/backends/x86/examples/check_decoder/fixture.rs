//! Shared input adapters for the offline iced comparisons.
use varcha_core::{Profile, Target};

pub(super) fn hex(s: &str) -> Vec<u8> {
    let s = s.replace(' ', "");
    (0..s.len())
        .step_by(2)
        .map(|p| u8::from_str_radix(&s[p..p + 2], 16).unwrap())
        .collect()
}

pub(super) fn field<'a>(attrs: &'a str, key: &str) -> Option<&'a str> {
    attrs
        .split_ascii_whitespace()
        .find_map(|s| s.strip_prefix(key))
}
pub(super) fn normalized(s: &str) -> &str {
    match s {
        "sal" => "shl",
        "cmpnbxadd" => "cmpaexadd",
        "cmpnbexadd" => "cmpaxadd",
        "cmpzxadd" => "cmpexadd",
        "cmpnzxadd" => "cmpnexadd",
        "cmpnlxadd" => "cmpgexadd",
        "cmpnlexadd" => "cmpgxadd",
        "pushfd" | "pushfq" => "pushf",
        "popfd" | "popfq" => "popf",
        _ => s,
    }
}

pub(super) fn decoder_options(attrs: &str) -> impl Iterator<Item = &str> {
    attrs
        .split_ascii_whitespace()
        .filter_map(|s| s.strip_prefix("decopt="))
        .flat_map(|list| list.split(';'))
}

pub(super) fn historical_switch(option: &str) -> u64 {
    use varcha_x86::*;
    match option {
        "Xbts" => XBTS,
        "Cmpxchg486A" => CMPXCHG486A,
        "Umov" => UMOV,
        "Jmpe" => JMPE,
        "Loadall286" => LOADALL286,
        "Loadall386" => LOADALL386,
        "Udbg" => UDBG,
        "Pcommit" => PCOMMIT,
        "ALTINST" => ALTINST,
        "Cl1invmb" => CL1INVMB,
        _ => 0,
    }
}

// Combine fields even when a validation policy precedes the dialect.
// NoInvalidCheck positives are inspected with ordinary structural decoding.
pub(super) fn fixture_profile(mode: u32, attrs: &str) -> Option<Profile> {
    use varcha_x86::*;
    let mut features = ALL_FEATURES;
    let mut hi = 0;
    let mut ext = ALL_EXTENSIONS;
    for option in decoder_options(attrs) {
        hi |= match option {
            "NoInvalidCheck" => continue,
            "KNC" => KNC,
            "NoMPFX_0FBC" => {
                features &= !BMI1;
                continue;
            }
            "NoMPFX_0FBD" => {
                features &= !LZCNT;
                continue;
            }
            "AMD" => {
                features |= AMD_BRANCHES;
                ext |= ALT_MOV_CR8 | SHORT_UD0;
                AMD_SEGMENT_LOAD
            }
            "MovTr" => MOV_TR,
            "Cyrix" if mode != 64 => CYRIX,
            // Only 3DNow! selector rejection is tested in long mode.
            "Cyrix" => continue,
            "Cyrix_DMI" => CYRIX_DMI,
            "Cyrix_SMINT_0F7E" => CYRIX_SMINT_0F7E,
            "OldFpu" => OLD_FPU,
            "MPX" => MPX,
            "NoPause" => NO_PAUSE,
            "NoWbnoinvd" => NO_WBNOINVD,
            "NoLahfSahf64" => NO_LAHF_SAHF64,
            "ForceReservedNop" => FORCE_RESERVED_NOP,
            opt if historical_switch(opt) != 0 => historical_switch(opt),
            _ => return None,
        };
    }
    if hi & KNC != 0 {
        assert_eq!((mode, hi), (64, KNC));
        return Some(KNIGHTS_CORNER);
    }
    Some(
        Profile::new(Target::X86, mode)
            .with_options(features)
            .with_extensions(ext)
            .with_extensions_hi(SYSTEM_EXTENSIONS | hi),
    )
}

pub(super) fn fixture_flags(attrs: &str, key: &str) -> u32 {
    use varcha_x86::{AF, CF, OF, PF, SF, ZF};
    attrs
        .split_ascii_whitespace()
        .filter_map(|s| s.strip_prefix(key))
        .flat_map(str::chars)
        .fold(0, |mask, c| {
            mask | match c {
                'c' => CF,
                'p' => PF,
                'z' => ZF,
                's' => SF,
                'o' => OF,
                'a' => AF,
                'i' => varcha_x86::IF,
                'd' => varcha_x86::DF,
                'A' => varcha_x86::AC,
                '0'..='3' | 'u' => 0, // x87 conditions and UIF live outside RFLAGS
                _ => panic!("Unknown flag {c} in {attrs}"),
            }
        })
}
