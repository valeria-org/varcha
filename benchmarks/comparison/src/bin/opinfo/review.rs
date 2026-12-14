//! Reviewed differences between iced's OpCodeInfo and Varcha's op_info.
//! Each rule names one documented reason. See backends/x86/OPINFO.md,
//! which lists every reason with its evidence and expected count.
use super::Diff;
use iced::Code;
use varcha::x86::OpInfo;

fn any(name: &str, prefixes: &[&str]) -> bool {
    prefixes.iter().any(|p| name.starts_with(p))
}

pub fn reason(mode: u32, code: Code, _v: &OpInfo, d: &Diff) -> Option<&'static str> {
    let name = format!("{code:?}");
    let n = name.as_str();
    let (iced, varcha) = (d.iced.as_str(), d.varcha.as_str());
    Some(match d.field {
        // One Varcha ID covers several iced codes, or the reverse.
        "operands" if any(n, &["VEX_Vbroadcastss", "VEX_Vbroadcastsd"]) => "id-register-memory",
        "operands" if any(n, &["VEX_Kmov"]) && n.contains("_km") => "id-register-memory",
        "modes" if any(n, &["J", "Loop", "Call_", "Retnw"]) => "id-branch-width",
        "modes" if any(n, &["Bndldx", "Bndstx"]) => "id-mpx-width",
        "modes" | "operand-size" if any(n, &["Nopw", "Nopd"]) => "id-nop-width",
        // Reader decisions reflected by the metadata.
        "prefix" if n.starts_with("Getsec") => "reader-ignores-66",
        "prefix" if n == "Wbinvd" && varcha == "F2" => "reader-f2-selector",
        "l" if n.starts_with("VEX_KNC_") && varcha == "LIG" => "reader-knc-lig",
        "lock" if n.starts_with("Cmpxchg486") => "cmpxchg486-lock",
        "cpl0" if n == "Vmcall" => "vmcall-non-root",
        "cpl0" if any(n, &["Rdudbg", "Wrudbg"]) => "udbg-privileged",
        "rounding" if any(n, &["EVEX_Vcvtsi2sd", "EVEX_Vcvtusi2sd", "EVEX_Vcvtdq2pd", "EVEX_Vcvtudq2pd"]) => {
            "exact-conversion"
        }
        "rounding" if any(n, &["MVEX_Vcvtfxpnt", "MVEX_Vrndfxpnt"]) => "mvex-immediate-rounding",
        "rounding" | "sae" if n.starts_with("MVEX_Undoc_") => "mvex-undocumented",
        // CPUID columns audited against Intel XED and vendor manuals.
        "cpuid" => match (iced, varcha) {
            ("1.0.ecx[12]", "1.0.ecx[12]+1.0.ecx[28]") => "cpuid-fma-avx",
            (_, _) if varcha.contains("1.0.edx[23]") && n.contains("_mm_") => "cpuid-mmx-register",
            ("80000001.0.ecx[8]", "") if n.starts_with("Prefetch") => "cpuid-amd-prefetch",
            (_, _) if varcha.starts_with("7.0.ecx[23]+19.0.ebx[0]") => "cpuid-key-locker",
            ("1.0.ecx[26]", "1.0.ecx[26]+1.0.ecx[27]") | ("7.0.ecx[3]", "7.0.ecx[3]+7.0.ecx[4]") => {
                "cpuid-os-enabled"
            }
            (_, _) if any(n, &["Xsha512", "Xstore_alt", "Via_undoc"]) => "cpuid-padlock-generation",
            (_, "") if n.starts_with("Xcryptctr") => "cpuid-unclassified",
            (_, _) if any(n, &["EVEX_Vdpbf16ps", "EVEX_Vcvtneps2bf16", "EVEX_Vcvtne2ps2bf16", "EVEX_Vp2intersect"]) => {
                "cpuid-direct-test"
            }
            ("1.0.edx[0]", "") if any(n, &["Fneni", "Fndisi", "Fnsetpm"]) => "cpuid-obsolete-x87",
            ("1.0.ecx[0]+1.0.edx[0]", "1.0.ecx[0]") => "cpuid-fisttp",
            (_, _) if any(n, &["Vmgexit", "Stgi", "Skinit"]) => "cpuid-svm",
            ("12.0.eax[0]", "7.0.ebx[2]") => "cpuid-sgx",
            (_, _) if n.starts_with("VEX_Td") => "cpuid-amx-tile",
            ("14.0.ebx[4]", "7.0.ebx[25]+14.0.ebx[4]") => "cpuid-ptwrite",
            (_, "") if any(n, &["Pcommit", "Vmfunc"]) => "cpuid-unclassified",
            ("1.0.edx[24]", _) if n.starts_with("Fx") && mode == 64 => "cpuid-long-mode",
            ("", "80000001.0.ecx[0]") if mode == 64 => "cpuid-long-mode",
            _ => return None,
        },
        _ => return None,
    })
}

/// Reviewed differences by field and reason. Each count is the number of
/// mode, iced code and Varcha form pairs with that difference.
pub const EXPECTED: [(&str, &str, usize); 30] = [
    ("cpl0", "udbg-privileged", 6),
    ("cpl0", "vmcall-non-root", 3),
    ("cpuid", "cpuid-amd-prefetch", 18),
    ("cpuid", "cpuid-amx-tile", 6),
    ("cpuid", "cpuid-direct-test", 15),
    ("cpuid", "cpuid-fisttp", 9),
    ("cpuid", "cpuid-fma-avx", 288),
    ("cpuid", "cpuid-key-locker", 30),
    ("cpuid", "cpuid-long-mode", 4),
    ("cpuid", "cpuid-mmx-register", 57),
    ("cpuid", "cpuid-obsolete-x87", 9),
    ("cpuid", "cpuid-os-enabled", 20),
    ("cpuid", "cpuid-padlock-generation", 30),
    ("cpuid", "cpuid-ptwrite", 4),
    ("cpuid", "cpuid-sgx", 6),
    ("cpuid", "cpuid-svm", 12),
    ("cpuid", "cpuid-unclassified", 12),
    ("l", "reader-knc-lig", 48),
    ("lock", "cmpxchg486-lock", 6),
    ("modes", "id-branch-width", 185),
    ("modes", "id-mpx-width", 10),
    ("modes", "id-nop-width", 3),
    ("operand-size", "id-nop-width", 3),
    ("operands", "id-register-memory", 42),
    ("prefix", "reader-f2-selector", 3),
    ("prefix", "reader-ignores-66", 4),
    ("rounding", "exact-conversion", 12),
    ("rounding", "mvex-immediate-rounding", 8),
    ("rounding", "mvex-undocumented", 3),
    ("sae", "mvex-undocumented", 3),
];
