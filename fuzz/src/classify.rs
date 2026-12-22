//! Reviewed difference categories. Each rule is a predicate over the
//! observed verdicts and Varcha's record; see fuzz/README.md for the
//! justification of every category. Anything not matched is a failure.
use crate::check::{Ctx, Family};
use crate::llvm::Disasm;
use crate::oracle::{self, Verdict};
use crate::sink::hex;
use varcha::{Error, Instruction, x86};

#[derive(Clone, Copy)]
pub struct Facts<'a> {
    pub family: Family,
    pub profile: varcha::Profile,
    pub mode: u32,
    pub bytes: &'a [u8],
    pub ip: u64,
    pub varcha: Option<&'a Instruction<'a>>,
    pub varcha_error: Option<Error>,
    pub v: Verdict,
    pub llvm: Verdict,
    pub llvm_text: Option<&'a str>,
    pub iced: Option<Verdict>,
    pub iced_nic: Option<Verdict>,
    pub yaxpeax: Option<Verdict>,
    /// Intel XED's decode, when the oracle is enabled.
    pub xed: Option<&'a crate::xed::Decoded>,
    /// The XED decoder, for checking edited variants of the input.
    pub xed_engine: Option<&'a crate::xed::Xed>,
    /// LLVM-C context, for checking edited variants of the input.
    pub disasm: &'a Disasm,
}

pub fn signature(f: &Facts<'_>, oracle_name: &str) -> String {
    let o = match oracle_name {
        "iced" => f.iced,
        "yaxpeax" => f.yaxpeax,
        "xed" => f.xed.map(|x| x.verdict),
        _ => Some(f.llvm),
    }
    .unwrap_or(Verdict::Reject);
    // A64 signatures include the form ID so that distinct forms of one
    // mnemonic get separate reproducers.
    let what = f.varcha.map_or_else(
        || format!("{:?}", f.varcha_error),
        |i| match f.family {
            Family::A64 | Family::A32 | Family::T32 | Family::Riscv32 | Family::Riscv64 => {
                format!("{}#{:x}", i.mnemonic, i.code)
            }
            Family::X86 => i.mnemonic.to_string(),
        },
    );
    format!("{}/{}/{}", what, f.v.tag(), o.tag())
}

pub fn evidence(f: &Facts<'_>) -> String {
    let mut s = format!("bytes {} mode {} ip {:#x}\n", hex(f.bytes), f.mode, f.ip);
    match (f.varcha, f.varcha_error) {
        (Some(i), _) => {
            s += &format!(
                "  varcha  {} {:?} code {:#x} mods {:#x} available {}\n",
                f.v.tag(),
                varcha::format_owned(i, varcha::Syntax::Intel).unwrap_or_default(),
                i.code,
                i.modifiers,
                i.available
            )
        }
        (None, e) => s += &format!("  varcha  {e:?}\n"),
    }
    if let (Some(i), Family::X86) = (f.varcha, f.family) {
        s += &format!(
            "  varcha-isa {:?} avx10 {:?}\n",
            x86::cpuid::requirements(i),
            x86::avx10_version(i)
        );
    }
    s += &format!(
        "  llvm    {} {:?}\n",
        f.llvm.tag(),
        f.llvm_text.unwrap_or("")
    );
    if f.family == Family::X86 {
        let bits = f.mode;
        s += &format!(
            "  iced    {} {}\n",
            f.iced.map_or("-".into(), |v| v.tag()),
            oracle::iced_text(bits, f.bytes, f.ip, oracle::ICED_DEFAULT)
        );
        s += &format!(
            "  iced-nic {} {}\n",
            f.iced_nic.map_or("-".into(), |v| v.tag()),
            oracle::iced_text(bits, f.bytes, f.ip, oracle::ICED_NO_INVALID_CHECK)
        );
        let (v, t) = oracle::yaxpeax(f.mode, f.bytes);
        s += &format!("  yaxpeax {} {}\n", v.tag(), t);
        if let Some(x) = f.xed {
            s += &format!(
                "  xed     {} {:?}\n",
                x.tag(),
                x.text.as_deref().unwrap_or("")
            );
        }
    }
    s
}

/// Classify a disagreement between Varcha and one oracle. None means the
/// difference is unexplained.
pub fn difference(f: &Facts<'_>, oracle_name: &str) -> Option<&'static str> {
    match f.family {
        Family::X86 => x86_difference(f, oracle_name),
        Family::A64 => a64_difference(f),
        Family::A32 | Family::T32 | Family::Riscv32 | Family::Riscv64 => None,
    }
}

/// Legacy prefixes (SDM Vol. 2A, 2.1.1): LOCK, REPNE, REP, segment, 66, 67.
pub fn is_legacy_prefix(b: u8) -> bool {
    matches!(
        b,
        0xf0 | 0xf2 | 0xf3 | 0x2e | 0x36 | 0x3e | 0x26 | 0x64 | 0x65 | 0x66 | 0x67
    )
}

/// Offset of the first byte after legacy prefixes and (64-bit) REX bytes.
pub fn after_prefixes(bytes: &[u8], mode: u32) -> usize {
    bytes
        .iter()
        .position(|&b| !(is_legacy_prefix(b) || mode == 64 && (0x40..=0x4f).contains(&b)))
        .unwrap_or(bytes.len())
}

/// Opcodes marked i64 (invalid in 64-bit mode) in the one-byte opcode map
/// (SDM Vol. 2D, Table A-2): PUSH/POP ES, CS, SS, DS; DAA, DAS, AAA, AAS;
/// PUSHA/POPA; group 1 alias 82; far CALL/JMP ptr; INTO; AAM; AAD; SALC.
fn i64_opcode(op: u8) -> bool {
    matches!(
        op,
        0x06 | 0x07
            | 0x0e
            | 0x16
            | 0x17
            | 0x1e
            | 0x1f
            | 0x27
            | 0x2f
            | 0x37
            | 0x3f
            | 0x60
            | 0x61
            | 0x82
            | 0x9a
            | 0xce
            | 0xd4
            | 0xd5
            | 0xd6
            | 0xea
    )
}

/// The EVEX payload of an encoding in 64-bit mode, if the first opcode byte is 62.
fn evex_payload(bytes: &[u8], mode: u32) -> Option<(usize, [u8; 3])> {
    let at = after_prefixes(bytes, mode);
    if mode != 64 || bytes.get(at) != Some(&0x62) || bytes.len() < at + 4 {
        return None;
    }
    Some((at, [bytes[at + 1], bytes[at + 2], bytes[at + 3]]))
}

/// Varcha's CPUID requirement for the form names APX_F
/// (CPUID.(EAX=7,ECX=1):EDX[21]) in every alternative.
pub fn requires_apx(i: &Instruction<'_>) -> bool {
    x86::cpuid::requirements(i).is_some_and(|r| {
        let mut any = false;
        let all = r.alternatives().all(|alt| {
            any = true;
            alt.iter().any(|t| {
                t.leaf == 7
                    && t.subleaf == 1
                    && t.register == x86::cpuid::CpuidRegister::Edx
                    && t.mask == 1 << 21
            })
        });
        any && all
    })
}

/// Varcha's CPUID requirement names AVX10 (CPUID.(EAX=7,ECX=1):EDX[19])
/// in some alternative: an EVEX form newer than AVX-512 (for example the
/// EVEX SM4 forms), which iced 1.22 and yaxpeax 2.2.1 do not decode.
pub fn requires_avx10(i: &Instruction<'_>) -> bool {
    x86::cpuid::requirements(i).is_some_and(|r| {
        r.alternatives().any(|alt| {
            alt.iter().any(|t| {
                t.leaf == 7
                    && t.subleaf == 1
                    && t.register == x86::cpuid::CpuidRegister::Edx
                    && t.mask == 1 << 19
            })
        })
    })
}

/// Varcha's CPUID requirement names MSR_IMM (CPUID.(EAX=7,ECX=1):ECX[5]):
/// RDMSR or WRMSRNS with an immediate MSR address in map 7 (backends/x86/
/// MSR.md). iced 1.22 and yaxpeax 2.2.1 know both mnemonics only in their
/// older forms and do not decode these.
pub fn requires_msr_imm(i: &Instruction<'_>) -> bool {
    x86::cpuid::requirements(i).is_some_and(|r| {
        r.alternatives().any(|alt| {
            alt.iter().any(|t| {
                t.leaf == 7
                    && t.subleaf == 1
                    && t.register == x86::cpuid::CpuidRegister::Ecx
                    && t.mask == 1 << 5
            })
        })
    })
}

/// APX encodings (Intel APX spec 355828): REX2 (D5), EVEX map 4, or EVEX
/// with B4 (P0 bit 3) set or X4/U (P1 bit 2) clear.
pub fn apx_encoded(bytes: &[u8], mode: u32, varcha: Option<&Instruction<'_>>) -> bool {
    if mode != 64 {
        return false;
    }
    if varcha.is_some_and(|i| i.modifiers & x86::REX2 != 0 || requires_apx(i)) {
        return true;
    }
    let at = after_prefixes(bytes, mode);
    if bytes.get(at) == Some(&0xd5) {
        return true;
    }
    if let Some((_, [p0, p1, _])) = evex_payload(bytes, mode) {
        return p0 & 7 == 4 || p0 & 0x08 != 0 || p1 & 0x04 == 0;
    }
    false
}

/// Replace a REX2 prefix by the equivalent REX (and 0F escape for map 1)
/// and ask iced for the legacy form. Returns true when iced accepts that
/// base form with the corresponding length. REX2.R4/X4/B4 select register
/// numbers only and never change the length.
fn rex2_base_confirmed(f: &Facts<'_>, vlen: usize) -> bool {
    let at = after_prefixes(f.bytes, f.mode);
    if f.bytes.get(at) != Some(&0xd5) || f.bytes.len() < at + 2 {
        return false;
    }
    let p = f.bytes[at + 1];
    let mut base = f.bytes[..at].to_vec();
    base.push(0x40 | (p & 0x0f));
    let delta = if p & 0x80 != 0 {
        base.push(0x0f);
        0
    } else {
        1
    };
    base.extend_from_slice(&f.bytes[at + 2..]);
    [oracle::ICED_DEFAULT, oracle::ICED_NO_INVALID_CHECK]
        .iter()
        .any(|&o| oracle::iced(f.mode, &base, f.ip, o) == Verdict::Len(vlen - delta))
}

/// Clear the APX register-extension bits of an EVEX encoding (B4 = 0,
/// U = 1) and ask iced and LLVM-free Varcha-independent iced for the base
/// AVX-512 form. Lengths do not depend on these bits.
fn evex_base_confirmed(f: &Facts<'_>, vlen: usize) -> bool {
    let Some((at, [p0, p1, _])) = evex_payload(f.bytes, f.mode) else {
        return false;
    };
    if p0 & 7 == 4 {
        return false;
    }
    let mut base = f.bytes.to_vec();
    base[at + 1] = p0 & !0x08;
    base[at + 2] = p1 | 0x04;
    oracle::iced(f.mode, &base, f.ip, oracle::ICED_DEFAULT) == Verdict::Len(vlen)
}

/// iced's verdict on the non-APX base form of an APX encoding: REX2
/// replaced by REX (+0F), or EVEX with B4 cleared and U set. Neither
/// change affects the instruction length.
fn apx_base_verdict(f: &Facts<'_>) -> Option<Verdict> {
    let at = after_prefixes(f.bytes, f.mode);
    let mut base = f.bytes[..at].to_vec();
    match f.bytes.get(at) {
        Some(0xd5) => {
            let p = *f.bytes.get(at + 1)?;
            base.push(0x40 | (p & 0x0f));
            if p & 0x80 != 0 {
                base.push(0x0f);
            }
            base.extend_from_slice(f.bytes.get(at + 2..)?);
        }
        Some(0x62) => {
            let (p0, p1) = (*f.bytes.get(at + 1)?, *f.bytes.get(at + 2)?);
            if p0 & 7 == 4 {
                return None;
            }
            base.extend_from_slice(&f.bytes[at..]);
            base[at + 1] = p0 & !0x08;
            base[at + 2] = p1 | 0x04;
        }
        _ => return None,
    }
    Some(oracle::iced(f.mode, &base, f.ip, oracle::ICED_DEFAULT))
}

/// Remove 66/F2/F3/F0 and REX bytes that precede a VEX, EVEX or XOP escape
/// and check that Varcha then decodes a vector instruction of length
/// `len - removed`. SDM Vol. 2A 2.3.2: such prefixes cause #UD.
fn prefixed_vector(f: &Facts<'_>, len: usize) -> bool {
    let at = after_prefixes(f.bytes, f.mode);
    let Some(&esc) = f.bytes.get(at) else {
        return false;
    };
    if !matches!(esc, 0xc4 | 0xc5 | 0x62 | 0x8f) {
        return false;
    }
    let kept: Vec<u8> = f.bytes[..at]
        .iter()
        .copied()
        .filter(|&b| !matches!(b, 0x66 | 0xf2 | 0xf3 | 0xf0 | 0x40..=0x4f))
        .collect();
    let removed = at - kept.len();
    if removed == 0 || len < removed {
        return false;
    }
    let mut stripped = kept;
    stripped.extend_from_slice(&f.bytes[at..]);
    matches!(
        varcha::step(f.profile, &stripped, f.ip, varcha::State::default(), true),
        Ok((i, _)) if i.bytes.len() == len - removed
    )
}

/// Opcodes after a REX2 prefix that the APX specification reserves
/// (Intel 355828, "REX2 prefix": map 0 rows 4, 7, A and E, the escape 0F,
/// legacy and VEX/EVEX escape bytes; map 1 rows 3 and 8 and 0F 0F).
/// The same list is in backends/x86/src/apx.rs (`reserved_rex2`), which
/// this harness does not import.
fn rex2_reserved(map1: bool, op: u8) -> bool {
    if map1 {
        matches!(op, 0x0f | 0x30..=0x3f | 0x80..=0x8f)
    } else {
        matches!(op, 0x0f | 0x26 | 0x2e | 0x36 | 0x3e | 0x40..=0x4f | 0x62 | 0x64..=0x67
            | 0x70..=0x7f | 0xa0..=0xaf | 0xc4 | 0xc5 | 0xd5 | 0xe0..=0xef | 0xf0 | 0xf2 | 0xf3)
    }
}

/// An APX memory operand whose SIB base field is 101 with mod 00 and
/// B4 set. SDM Vol. 2A Table 2-3 makes base 101/mod 00 "disp32, no base"
/// by the three-bit field (so r13 also has no base); Varcha applies the
/// same three-bit rule to r21/r29. Returns true when the encoding has
/// that shape.
fn apx_sib_base101(bytes: &[u8], mode: u32) -> bool {
    let at = after_prefixes(bytes, mode);
    let (b4, modrm_at) = match bytes.get(at) {
        Some(0xd5) => (bytes.get(at + 1).is_some_and(|p| p & 0x10 != 0), at + 3),
        Some(0x62) if mode == 64 => (bytes.get(at + 1).is_some_and(|p| p & 0x08 != 0), at + 5),
        _ => return false,
    };
    let (Some(&modrm), Some(&sib)) = (bytes.get(modrm_at), bytes.get(modrm_at + 1)) else {
        return false;
    };
    b4 && modrm >> 6 == 0 && modrm & 7 == 4 && sib & 7 == 5
}

/// Index of the ModRM byte for legacy (0F, 0F38, 0F3A), REX2, VEX, XOP and
/// EVEX encodings, if the escape structure is complete.
pub fn modrm_index(bytes: &[u8], mode: u32) -> Option<usize> {
    let at = after_prefixes(bytes, mode);
    let i = match *bytes.get(at)? {
        0x0f => match *bytes.get(at + 1)? {
            0x38 | 0x3a => at + 3,
            _ => at + 2,
        },
        0xd5 if mode == 64 => at + 3,
        0xc5 if mode == 64 || bytes.get(at + 1).is_some_and(|b| b >> 6 == 3) => at + 3,
        0xc4 | 0x8f if mode == 64 || bytes.get(at + 1).is_some_and(|b| b >> 6 == 3) => at + 4,
        0x62 if mode == 64 || bytes.get(at + 1).is_some_and(|b| b >> 6 == 3) => at + 5,
        _ => at + 1,
    };
    (i < bytes.len()).then_some(i)
}

/// Field edits that make an LLVM-only encoding acceptable to Varcha
/// without changing its opcode, ModRM or operands' layout. Returns the
/// edited field when Varcha then decodes `len - removed` bytes. For
/// encodings iced understands (no APX bits), iced must reject the
/// original and accept the edited encoding with the same length, so the
/// field is invalid by an independent decoder as well.
fn neutralized(f: &Facts<'_>, len: usize, apx: bool) -> Option<&'static str> {
    let at = after_prefixes(f.bytes, f.mode);
    let mut edits: Vec<(&'static str, Vec<u8>)> = Vec::new();
    let strip = |drop: &[u8]| -> Vec<u8> {
        let mut v: Vec<u8> = f.bytes[..at]
            .iter()
            .copied()
            .filter(|b| !drop.contains(b))
            .collect();
        v.extend_from_slice(&f.bytes[at..]);
        v
    };
    edits.push(("mandatory-prefix", strip(&[0xf2, 0xf3])));
    edits.push(("mandatory-prefix", strip(&[0xf2, 0xf3, 0x66])));
    edits.push(("lock", strip(&[0xf0])));
    // LLVM also ignores a mandatory prefix together with LOCK, for
    // example reading F2 F0 0F 78 as VMREAD where F2 0F 78 is INSERTQ.
    edits.push(("mandatory-prefix-and-lock", strip(&[0xf2, 0xf3, 0xf0])));
    edits.push((
        "mandatory-prefix-and-lock",
        strip(&[0xf2, 0xf3, 0x66, 0xf0]),
    ));
    if f.mode == 64 {
        edits.push((
            "rex",
            strip(&[
                0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d,
                0x4e, 0x4f,
            ]),
        ));
    }
    let modrm = modrm_index(f.bytes, f.mode);
    let mut field = |name: &'static str, index: usize, and: u8, or: u8| {
        if let Some(&b) = f.bytes.get(index) {
            let mut v = f.bytes.to_vec();
            v[index] = (b & and) | or;
            if v[index] != b {
                edits.push((name, v));
            }
        }
    };
    // A group opcode whose ModRM.reg must be zero (for example EXTRQ /0).
    if let Some(m) = modrm {
        field("modrm.reg", m, !0x38, 0);
    }
    match f.bytes.get(at) {
        // REX2.R4/X4/B4 select registers 16-31, which legacy SSE/MMX and
        // some operands cannot name.
        Some(0xd5) => {
            field("rex2.r4", at + 1, !0x40, 0);
            field("rex2.x4", at + 1, !0x20, 0);
            field("rex2.b4", at + 1, !0x10, 0);
        }
        Some(0xc5) => {
            field("vex.vvvv", at + 1, 0xff, 0x78);
            field("vex.l", at + 1, !0x04, 0);
        }
        Some(0xc4 | 0x8f) => {
            field("vex.vvvv", at + 2, 0xff, 0x78);
            field("vex.l", at + 2, !0x04, 0);
            field("vex.w", at + 2, !0x80, 0);
            field("vex.map", at + 1, !0x1f, 0x01);
        }
        Some(0x62) => {
            field("evex.ll", at + 3, !0x60, 0);
            field("evex.ll", at + 3, !0x60, 0x20);
            field("evex.ll", at + 3, !0x60, 0x40);
            field("evex.aaa", at + 3, !0x03, 0);
            field("evex.aaa", at + 3, !0x07, 0);
            field("evex.z", at + 3, !0x80, 0);
            field("evex.b", at + 3, !0x10, 0);
            field("evex.v4", at + 3, 0xff, 0x08);
            field("evex.vvvv", at + 2, 0xff, 0x78);
            field("evex.u", at + 2, 0xff, 0x04);
            field("evex.b4", at + 1, !0x08, 0);
            field("evex.w", at + 2, !0x80, 0);
            field("evex.r4", at + 1, 0xff, 0x10);
            field("evex.pp", at + 2, !0x03, 0);
            field("evex.pp", at + 2, !0x03, 1);
        }
        _ => {}
    }
    let accept = |v: &[u8]| -> bool {
        let removed = f.bytes.len() - v.len();
        if removed > len {
            return false;
        }
        let ok = matches!(
            varcha::step(f.profile, v, f.ip, varcha::State::default(), true),
            Ok((i, _)) if i.bytes.len() == len - removed
        );
        if !ok {
            return false;
        }
        if apx {
            return true;
        }
        let iced_orig = f.iced.unwrap_or(Verdict::Reject);
        let iced_edit = oracle::iced(f.mode, v, f.ip, oracle::ICED_DEFAULT);
        iced_orig != Verdict::Len(len) && iced_edit == Verdict::Len(len - removed)
    };
    for (name, v) in &edits {
        if accept(v) {
            return Some(name);
        }
    }
    // Several reserved fields at once: combine two or three same-length
    // field edits (prefix removals change offsets and are not combined).
    let fields: Vec<&(&'static str, Vec<u8>)> = edits
        .iter()
        .filter(|(_, v)| v.len() == f.bytes.len())
        .collect();
    let merge = |parts: &[&Vec<u8>]| -> Vec<u8> {
        let mut v = f.bytes.to_vec();
        for p in parts {
            for (k, b) in p.iter().enumerate() {
                if *b != f.bytes[k] {
                    v[k] = (v[k] & !(f.bytes[k] ^ b)) | (b & (f.bytes[k] ^ b));
                }
            }
        }
        v
    };
    // Subsets of two to four field edits, in increasing size.
    let n = fields.len();
    for size in 2..=6usize {
        let mut idx: Vec<usize> = (0..size).collect();
        if size > n {
            break;
        }
        loop {
            let parts: Vec<&Vec<u8>> = idx.iter().map(|&k| &fields[k].1).collect();
            if accept(&merge(&parts)) {
                return Some("several");
            }
            // Next combination in lexicographic order.
            let mut k = size;
            while k > 0 && idx[k - 1] == n - size + k - 1 {
                k -= 1;
            }
            if k == 0 {
                break;
            }
            idx[k - 1] += 1;
            for j in k..size {
                idx[j] = idx[j - 1] + 1;
            }
        }
    }
    None
}

/// AVX10 bit-matrix multiply, bit reversal and ML-DSA butterfly
/// (Varcha AVX10_BMM and AVX10_BFLY), newer than all three oracles.
const AVX10_BMM_BFLY: &[&str] = &[
    "vbitrev",
    "vbmacor16x16x16",
    "vbmacxor16x16x16",
    "vpmldsabflydq",
];

fn llvm_len(f: &Facts<'_>, bytes: &[u8]) -> Option<usize> {
    f.disasm.decode(bytes, f.ip).map(|x| x.0)
}

/// A one-field variant of an instruction LLVM rejects, which LLVM accepts
/// at the corresponding length and Varcha decodes to the same operands:
/// W cleared (Varcha ignores W on this form), 66 removed (no effect on a
/// form with fixed operand size), or SAL's ModRM.reg 6 replaced by SHL's 4
/// (the same operation, SDM Vol. 2B SAL/SAR/SHL/SHR).
fn llvm_accepts_variant(f: &Facts<'_>, i: &Instruction<'_>) -> Option<&'static str> {
    let vlen = i.bytes.len();
    let at = after_prefixes(f.bytes, f.mode);
    let same = |v: &[u8], removed: usize, mnemonic: bool| {
        matches!(
            varcha::step(f.profile, v, f.ip, varcha::State::default(), true),
            Ok((j, _)) if j.bytes.len() + removed == vlen
                && j.operands == i.operands
                && (!mnemonic || j.mnemonic == i.mnemonic)
        )
    };
    // Single-byte edits at fixed positions; combined below.
    let evex = matches!(f.bytes.get(at), Some(0x62 | 0xc4 | 0x8f));
    let mut edits: Vec<(&'static str, usize, u8, u8)> = Vec::new(); // (name, index, and, or)
    if evex && f.bytes.get(at + 2).is_some_and(|b| b & 0x80 != 0) {
        edits.push(("w1-on-w-ignored-form", at + 2, 0x7f, 0));
    }
    if f.bytes.get(at) == Some(&0x62) {
        if f.bytes.get(at + 2).is_some_and(|b| b & 0x04 == 0) {
            edits.push(("x4-without-index", at + 2, 0xff, 0x04));
        }
        if f.bytes.get(at + 1).is_some_and(|b| b & 7 == 4)
            && f.bytes.get(at + 3).is_some_and(|b| b & 0x04 != 0)
        {
            edits.push(("nf", at + 3, !0x04, 0));
        }
    }
    let sal = i.mnemonic == "sal"
        && f.bytes
            .get(i.opcode_offset + 1)
            .is_some_and(|m| (m >> 3) & 7 == 6);
    if sal {
        edits.push(("sal-alias", i.opcode_offset + 1, !0x38, 0x20));
    }
    // F6/F7 /1 is the TEST alias of /0 (iced and XED decode it); LLVM
    // has no /1 entry, also not for APX CTESTcc.
    let test1 = (i.mnemonic == "test" || i.mnemonic.starts_with("ctest"))
        && f.bytes
            .get(i.opcode_offset)
            .is_some_and(|&o| o == 0xf6 || o == 0xf7)
        && f.bytes
            .get(i.opcode_offset + 1)
            .is_some_and(|m| (m >> 3) & 7 == 1);
    if test1 {
        edits.push(("test-alias", i.opcode_offset + 1, !0x38, 0));
    }
    let strip66 = f.bytes[..at].contains(&0x66);
    let n = edits.len();
    for mask in 1u32..(1 << (n + usize::from(strip66))) {
        let mut v = f.bytes.to_vec();
        let mut names = Vec::new();
        for (k, &(name, index, and, or)) in edits.iter().enumerate() {
            if mask & (1 << k) != 0 {
                v[index] = (v[index] & and) | or;
                names.push(name);
            }
        }
        let mut removed = 0;
        if strip66 && mask & (1 << n) != 0 {
            // A REX followed by another prefix is ignored (SDM Vol. 2A,
            // 2.2.1). Drop it too, so that it does not become active.
            let dead = |k: usize| f.mode == 64 && (0x40..=0x4f).contains(&v[k]) && k + 1 < at;
            let mut w: Vec<u8> = (0..at)
                .filter(|&k| v[k] != 0x66 && !dead(k))
                .map(|k| v[k])
                .collect();
            removed = at - w.len();
            w.extend_from_slice(&v[at..]);
            v = w;
            names.push("operand-size-prefix");
        }
        if removed < vlen
            && llvm_len(f, &v) == Some(vlen - removed)
            && same(
                &v,
                removed,
                !names.contains(&"sal-alias") && !names.contains(&"nf"),
            )
        {
            return Some(if names.len() > 1 { "several" } else { names[0] });
        }
    }
    None
}

/// The shortest length the EVEX layout allows: prefixes, 62 and three
/// payload bytes, opcode, ModRM, SIB and displacement (immediates not
/// counted). None when the bytes end before ModRM.
fn evex_min_len(bytes: &[u8], mode: u32) -> Option<usize> {
    let (at, _) = evex_payload(bytes, mode)?;
    let modrm_at = at + 5;
    let modrm = *bytes.get(modrm_at)?;
    let (md, rm) = (modrm >> 6, modrm & 7);
    let mut len = modrm_at + 1;
    if md == 3 {
        return Some(len);
    }
    let mut disp = match md {
        1 => 1,
        2 => 4,
        _ => 0,
    };
    if rm == 4 {
        len += 1;
        if md == 0 && bytes.get(modrm_at + 1).is_some_and(|sib| sib & 7 == 5) {
            disp = 4;
        }
    } else if md == 0 && rm == 5 {
        disp = 4;
    }
    Some(len + disp)
}

/// A record Varcha keeps for structural inspection and replay only
/// (CONTRACT.md, Operands and effects).
pub fn structural(i: &Instruction<'_>) -> bool {
    !i.available || i.modifiers & (x86::INVALID_LOCK | x86::INVALID_ENCODING) != 0
}

/// Why a structural record is not an instruction, most specific first.
fn structural_category(f: &Facts<'_>, i: &Instruction<'_>) -> &'static str {
    let vlen = i.bytes.len();
    let at = after_prefixes(f.bytes, f.mode);
    let op = f.bytes.get(i.opcode_offset).copied().unwrap_or(0);
    if f.iced_nic == Some(Verdict::Len(vlen)) {
        "structural.iced-nic-length"
    } else if i.modifiers & x86::INVALID_LOCK != 0 {
        "structural.invalid-lock"
    } else if f.mode == 64 && i.opcode_offset == at && i64_opcode(op) {
        "structural.i64-opcode"
    } else if i.modifiers & x86::INVALID_ENCODING != 0 {
        "structural.reserved-encoding"
    } else {
        "structural.unavailable"
    }
}

/// VIA PadLock operations that XED's VIA_PADLOCK extension decodes
/// (datafiles/via/via-padlock-isa.xed.txt).
const VIA_PADLOCK: &[&str] = &[
    "xstore",
    "xcryptecb",
    "xcryptcbc",
    "xcryptctr",
    "xcryptcfb",
    "xcryptofb",
    "xsha1",
    "xsha256",
    "montmul",
];

/// Zhaoxin PadLock and GMI selectors (backends/x86/VENDOR.md) that the
/// pinned XED build has no pattern for.
const ZHAOXIN_ONLY: &[&str] = &[
    "sm2", "sm3", "sm4", "xsha384", "xsha512", "montmul2", "xmodexp", "xrng2",
];

/// XED's decode of an edited input, with its normalized identity.
fn xed_variant(f: &Facts<'_>, bytes: &[u8]) -> Option<crate::xed::Decoded> {
    Some(f.xed_engine?.decode(bytes, None))
}

/// The REX2 payload and the following opcode byte, if the instruction
/// starts with REX2 after its legacy prefixes.
fn rex2_opcode(f: &Facts<'_>) -> Option<(u8, u8)> {
    let at = after_prefixes(f.bytes, f.mode);
    if f.mode != 64 || f.bytes.get(at) != Some(&0xd5) {
        return None;
    }
    Some((*f.bytes.get(at + 1)?, *f.bytes.get(at + 2)?))
}

/// Classify a disagreement between Varcha and XED on the first
/// instruction's verdict (length, rejection or truncation).
fn xed_difference(f: &Facts<'_>) -> Option<&'static str> {
    let x = f.xed?;
    let iced = f.iced.unwrap_or(Verdict::Reject);
    let at = after_prefixes(f.bytes, f.mode);
    match (f.varcha, x.verdict) {
        (Some(i), Verdict::Reject | Verdict::Short) if structural(i) => {
            Some(structural_category(f, i))
        }
        (Some(i), Verdict::Reject | Verdict::Short) => {
            let vlen = i.bytes.len();
            let iced_same = iced == Verdict::Len(vlen);
            // XED's VIA PadLock patterns name the exact selector byte
            // (ModRM.rm = 000) and F3 or no repeat prefix. Varcha follows the
            // KX-6580 observations (VENDOR.md) and iced: the low three bits
            // are ignored and F2 XSTORE is kept.
            if VIA_PADLOCK.contains(&i.mnemonic) && iced_same {
                let m = i.opcode_offset + 1;
                let mut v = f.bytes.to_vec();
                if let Some(b) = v.get_mut(m) {
                    *b &= !7;
                }
                for b in &mut v[..at] {
                    if *b == 0xf2 {
                        *b = 0xf3;
                    }
                }
                if xed_variant(f, &v).is_some_and(|d| d.verdict == Verdict::Len(vlen)) {
                    return Some("xed-padlock-exact-selector");
                }
            }
            if ZHAOXIN_ONLY.contains(&i.mnemonic) {
                return Some("xed-lacks-zhaoxin-selector");
            }
            // Intel withdrew AMX-TRANSPOSE and AMX-TF32 (AMX.md). The XED
            // kit no longer defines them; Varcha's record needs one of the
            // two historical extensions.
            if x86::is_amx(i) {
                let mut p = i.profile;
                p.extensions &= !(x86::AMX_TRANSPOSE | x86::AMX_TF32);
                if matches!(
                    varcha::step(p, f.bytes, f.ip, varcha::State::default(), true),
                    Ok((j, _)) if !j.available
                ) {
                    return Some("xed-lacks-withdrawn-amx");
                }
            }
            // XED's INVLPGB patterns require 32- or 64-bit addressing
            // (datafiles/amd/xed-amd-invlpgb.txt). With 32-bit addressing
            // (67 added in 16-bit code, removed in 32-bit code) XED
            // accepts the same operation.
            if i.mnemonic == "invlpgb" && x86::address_bits(i.profile, i.modifiers) == 16 {
                let mut v: Vec<u8> = f.bytes[..at]
                    .iter()
                    .copied()
                    .filter(|&b| b != 0x67)
                    .collect();
                if f.mode == 16 {
                    v.push(0x67);
                }
                let len = vlen + v.len() - at;
                v.extend_from_slice(&f.bytes[at..]);
                if iced_same
                    && xed_variant(f, &v)
                        .is_some_and(|d| d.verdict == Verdict::Len(len) && d.iclass == "INVLPGB")
                {
                    return Some("xed-lacks-invlpgb-a16");
                }
            }
            // A dialect decoding that iced gates behind an option.
            let dialect = oracle::ICED_DIALECTS.iter().any(|(_, opt)| {
                oracle::iced(f.mode, f.bytes, f.ip, *opt) == Verdict::Len(vlen)
                    && oracle::iced_mnemonic(f.mode, f.bytes, f.ip, *opt).as_deref()
                        == Some(i.mnemonic)
            });
            if dialect && !iced_same {
                return Some("xed-rejects.iced-dialect-option-agrees");
            }
            None
        }
        (None, Verdict::Len(_)) => {
            if let Some((p, op)) = rex2_opcode(f) {
                // As for LLVM: APX defines no REX2 form of VIA PadLock or
                // AMD FEMMS (CPUID-LEGACY.md). Varcha rejects REX2 there.
                if p & 0x80 != 0 && matches!(op, 0xa6 | 0xa7 | 0x0e) {
                    return Some("xed-accepts-rex2-vendor-opcode");
                }
                // UDB raises #UD with or without REX2; Varcha rejects the
                // REX2 encoding, XED's UDB pattern admits it.
                if p & 0x80 == 0 && op == 0xd6 && x.iclass == "UDB" {
                    return Some("xed-rex2-udb");
                }
            }
            // 66 or F2 before 0F 01 FD: XED's RDPRU pattern ignores both.
            // Varcha selects fixed 0F 01 operations by the last repeat
            // prefix or else 66 (F3 FD is RMPQUERY, 66 CC-CF are TDX) and
            // has no 66 or F2 assignment at FD. iced rejects them too.
            let rep = f.bytes[..at]
                .iter()
                .rev()
                .find(|&&b| b == 0xf2 || b == 0xf3)
                .copied();
            if x.iclass == "RDPRU"
                && (rep == Some(0xf2) || rep.is_none() && f.bytes[..at].contains(&0x66))
                && iced == Verdict::Reject
            {
                return Some("xed-ignores-prefix-on-rdpru");
            }
            None
        }
        _ => None,
    }
}

fn x86_difference(f: &Facts<'_>, oracle_name: &str) -> Option<&'static str> {
    if oracle_name == "xed" {
        return xed_difference(f);
    }
    let o = match oracle_name {
        "iced" => f.iced?,
        "yaxpeax" => f.yaxpeax?,
        _ => f.llvm,
    };
    let iced = f.iced.unwrap_or(Verdict::Reject);
    let nic = f.iced_nic.unwrap_or(Verdict::Reject);
    let rex = |b: u8| f.mode == 64 && (0x40..=0x4f).contains(&b);
    // LLVM reports a run of prefixes that does not start a valid
    // instruction as its own one-or-more-byte "instruction".
    if oracle_name == "llvm"
        && let Verdict::Len(n) = o
        && f.bytes[..n].iter().all(|&b| is_legacy_prefix(b) || rex(b))
    {
        return Some("llvm-prefix-token");
    }
    // SDM Vol. 2A 2.3.11: an instruction longer than 15 bytes is invalid.
    if oracle_name == "llvm" && matches!(o, Verdict::Len(n) if n > 15) && f.varcha.is_none() {
        return Some("llvm-exceeds-15-bytes");
    }
    let apx = apx_encoded(f.bytes, f.mode, f.varcha);
    let at = after_prefixes(f.bytes, f.mode);
    match (f.varcha, o) {
        // Varcha keeps a structural record (CONTRACT.md, Operands and
        // effects); the oracle refuses the encoding.
        (Some(i), Verdict::Reject | Verdict::Short) if structural(i) => {
            Some(structural_category(f, i))
        }
        (Some(i), Verdict::Reject | Verdict::Short) => {
            let vlen = i.bytes.len();
            let llvm_same = f.llvm == Verdict::Len(vlen);
            let avx10 = x86::avx10_version(i).unwrap_or(0);
            let known_to_iced = oracle::iced_mnemonics().contains(i.mnemonic)
                && avx10 < 2
                && !(i.modifiers & x86::EVEX != 0 && requires_avx10(i))
                && !requires_msr_imm(i);
            if i.mnemonic == "udb" {
                return Some("udb");
            }
            // AVX10.3 postdates iced 1.22, LLVM 21 and yaxpeax 2.2.1.
            if avx10 >= 3 && f.llvm != Verdict::Len(vlen) && iced != Verdict::Len(vlen) {
                return Some("newer-than-oracles.avx10.3");
            }
            if AVX10_BMM_BFLY.contains(&i.mnemonic)
                && f.llvm != Verdict::Len(vlen)
                && iced != Verdict::Len(vlen)
            {
                return Some("newer-than-oracles.avx10-bmm-bfly");
            }
            // Intel ACE (AMX/AVX-512 compute extensions, Varcha ACE.md)
            // postdates all three oracles.
            if x86::ace_op(i).is_some()
                && f.llvm != Verdict::Len(vlen)
                && iced != Verdict::Len(vlen)
            {
                return Some("newer-than-oracles.ace");
            }
            // The option must yield the same length and the same mnemonic,
            // so a different instruction of equal length does not qualify.
            let dialect = oracle::ICED_DIALECTS.iter().find(|(_, opt)| {
                oracle::iced(f.mode, f.bytes, f.ip, *opt) == Verdict::Len(vlen)
                    && oracle::iced_mnemonic(f.mode, f.bytes, f.ip, *opt).as_deref()
                        == Some(i.mnemonic)
            });
            if oracle_name != "iced" && dialect.is_some() && iced != Verdict::Len(vlen) {
                return Some(if oracle_name == "llvm" {
                    "llvm-rejects.iced-dialect-option-agrees"
                } else {
                    "yaxpeax-rejects.iced-dialect-option-agrees"
                });
            }
            if oracle_name == "iced"
                && let Some((name, _)) = dialect
            {
                return Some(match *name {
                    "cyrix" => "iced-dialect-option.cyrix",
                    "cyrix-smint-0f7e" => "iced-dialect-option.cyrix-smint-0f7e",
                    "cyrix-dmi" => "iced-dialect-option.cyrix-dmi",
                    "mpx" => "iced-dialect-option.mpx",
                    "old-fpu" => "iced-dialect-option.old-fpu",
                    "mov-tr" => "iced-dialect-option.mov-tr",
                    "umov" => "iced-dialect-option.umov",
                    "xbts" => "iced-dialect-option.xbts",
                    "cmpxchg486a" => "iced-dialect-option.cmpxchg486a",
                    "loadall286" => "iced-dialect-option.loadall286",
                    "loadall386" => "iced-dialect-option.loadall386",
                    "cl1invmb" => "iced-dialect-option.cl1invmb",
                    "jmpe" => "iced-dialect-option.jmpe",
                    "altinst" => "iced-dialect-option.altinst",
                    "udbg" => "iced-dialect-option.udbg",
                    "pcommit" => "iced-dialect-option.pcommit",
                    _ => "iced-dialect-option.amd",
                });
            }
            match oracle_name {
                "iced" | "yaxpeax"
                    if apx
                        && (llvm_same
                            || rex2_base_confirmed(f, vlen)
                            || evex_base_confirmed(f, vlen)
                            || apx_sib_base101(f.bytes, f.mode)
                                && f.llvm == Verdict::Len(vlen.saturating_sub(4))) =>
                {
                    Some("oracle-lacks-apx")
                }
                "iced" | "yaxpeax" if !known_to_iced && llvm_same => Some("oracle-lacks-isa"),
                "iced" | "yaxpeax"
                    if (apx || !known_to_iced) && llvm_accepts_variant(f, i).is_some() =>
                {
                    Some(if apx {
                        "oracle-lacks-apx"
                    } else {
                        "oracle-lacks-isa"
                    })
                }
                "llvm" if let Some(v) = llvm_accepts_variant(f, i) => Some(match v {
                    "w1-on-w-ignored-form" => "llvm-rejects-variant.w1-on-w-ignored-form",
                    "operand-size-prefix" => "llvm-rejects-variant.operand-size-prefix",
                    "x4-without-index" => "llvm-rejects-variant.x4-without-index",
                    "nf" => "llvm-rejects-variant.nf",
                    "sal-alias" => "llvm-rejects-variant.sal-alias",
                    "test-alias" => "llvm-rejects-variant.test-alias",
                    _ => "llvm-rejects-variant.several",
                }),
                "llvm" if apx && rex2_base_confirmed(f, vlen) => Some("llvm-lacks-rex2-form"),
                "llvm" if apx && evex_base_confirmed(f, vlen) => Some("llvm-lacks-apx-evex-form"),
                "llvm" if iced == Verdict::Len(vlen) => Some("llvm-rejects.iced-agrees"),
                "yaxpeax" if iced == Verdict::Len(vlen) => Some("yaxpeax-rejects.iced-agrees"),
                "iced" if llvm_same && f.yaxpeax == Some(Verdict::Len(vlen)) => {
                    Some("iced-rejects.others-agree")
                }
                _ => None,
            }
        }
        (None, Verdict::Len(n)) => {
            if prefixed_vector(f, n) {
                return Some("prefix-before-vector-escape");
            }
            // 66 + near Jcc/JMP/CALL in 64-bit mode: Intel keeps rel32 (so the
            // truncated buffer needs more bytes); LLVM reads AMD's rel16.
            if oracle_name == "llvm"
                && f.mode == 64
                && (f.v == Verdict::Short && iced == Verdict::Short || n + 2 > 15)
            {
                let op = &f.bytes[at..];
                let near = matches!(op.first(), Some(0xe8 | 0xe9))
                    || op.first() == Some(&0x0f) && matches!(op.get(1), Some(0x80..=0x8f));
                if near && f.bytes[..at].contains(&0x66) {
                    return Some("llvm-amd-rel16-branch");
                }
            }
            if oracle_name == "llvm" {
                if f.bytes.get(at) == Some(&0xd5)
                    && let (Some(&p), Some(&op)) = (f.bytes.get(at + 1), f.bytes.get(at + 2))
                    && rex2_reserved(p & 0x80 != 0, op)
                {
                    return Some("llvm-accepts-rex2-reserved-opcode");
                }
                // PadLock (0F A6/A7, VIA/Zhaoxin) and FEMMS (0F 0E, AMD 3DNow!)
                // have no APX definition; Varcha
                // rejects REX2 there and accepts the REX form, as iced does.
                if f.bytes.get(at) == Some(&0xd5)
                    && let (Some(&p), Some(&op)) = (f.bytes.get(at + 1), f.bytes.get(at + 2))
                    && p & 0x80 != 0
                    && matches!(op, 0xa6 | 0xa7 | 0x0e)
                {
                    return Some("llvm-accepts-rex2-vendor-opcode");
                }
                if apx_sib_base101(f.bytes, f.mode) {
                    return Some("llvm-apx-sib-base101");
                }
                // LLVM consumed fewer bytes than the ModRM/SIB/displacement
                // layout requires (observed with EVEX.U = 0 or B4 set).
                if apx && evex_min_len(f.bytes, f.mode).is_some_and(|m| n < m) {
                    return Some("llvm-apx-evex-short-modrm");
                }
                if let Some(field) = neutralized(f, n, apx) {
                    return Some(match field {
                        "mandatory-prefix" => "llvm-ignores-field.mandatory-prefix",
                        "lock" => "llvm-ignores-field.lock",
                        "rex" => "llvm-ignores-field.rex-before-escape",
                        "vex.vvvv" => "llvm-ignores-field.vex-vvvv",
                        "vex.l" => "llvm-ignores-field.vex-l",
                        "vex.w" => "llvm-ignores-field.vex-w",
                        "vex.map" => "llvm-ignores-field.vex-map",
                        "evex.ll" => "llvm-ignores-field.evex-ll",
                        "evex.aaa" => "llvm-ignores-field.evex-aaa",
                        "evex.z" => "llvm-ignores-field.evex-z",
                        "evex.b" => "llvm-ignores-field.evex-b",
                        "evex.v4" => "llvm-ignores-field.evex-v4",
                        "evex.vvvv" => "llvm-ignores-field.evex-vvvv",
                        "evex.u" => "llvm-ignores-field.evex-u",
                        "evex.b4" => "llvm-ignores-field.evex-b4",
                        "evex.w" => "llvm-ignores-field.evex-w",
                        "evex.pp" => "llvm-ignores-field.evex-pp",
                        "evex.r4" => "llvm-ignores-field.evex-r4",
                        "rex2.r4" | "rex2.x4" | "rex2.b4" => "llvm-ignores-field.rex2-extension",
                        "modrm.reg" => "llvm-ignores-field.modrm-reg",
                        _ => "llvm-ignores-field.several",
                    });
                }
                // A prefix that #UDs before a vector escape plus reserved fields.
                let at2 = after_prefixes(f.bytes, f.mode);
                if matches!(f.bytes.get(at2), Some(0xc4 | 0xc5 | 0x62 | 0x8f | 0xd5)) {
                    let kept: Vec<u8> = f.bytes[..at2]
                        .iter()
                        .copied()
                        .filter(|&b| !matches!(b, 0x66 | 0xf2 | 0xf3 | 0xf0 | 0x40..=0x4f))
                        .collect();
                    let removed = at2 - kept.len();
                    if removed > 0 && removed < n {
                        let mut stripped = kept;
                        stripped.extend_from_slice(&f.bytes[at2..]);
                        let g = Facts {
                            bytes: &stripped,
                            ..*f
                        };
                        if neutralized(&g, n - removed, apx).is_some() {
                            return Some("llvm-ignores-field.prefix-and-fields");
                        }
                    }
                }
                // APX EVEX/REX2: LLVM's length differs from what the base
                // (non-APX) form needs, and iced agrees with Varcha there.
                if apx && f.v == Verdict::Short && apx_base_verdict(f) == Some(Verdict::Short) {
                    return Some("llvm-apx-length.iced-base-form-agrees");
                }
                // iced needing more input does not accept LLVM's reading
                // either, for example XOP BEXTR with 66, where LLVM shrinks
                // the imm32 to 16 bits.
                if iced.accepted().is_none()
                    && nic != Verdict::Len(n)
                    && f.yaxpeax.is_none_or(|y| y != Verdict::Len(n))
                    && !apx
                {
                    return Some("llvm-only-accepts");
                }
                // iced and yaxpeax cannot judge APX. XED decodes APX and
                // rejects as Varcha does.
                if apx
                    && f.xed.is_some_and(|x| x.verdict.accepted().is_none())
                    && f.yaxpeax.is_none_or(|y| y != Verdict::Len(n))
                {
                    return Some("llvm-only-accepts.xed-agrees");
                }
            }
            if oracle_name == "yaxpeax" && iced == Verdict::Reject && f.llvm != Verdict::Len(n) {
                return Some("yaxpeax-only-accepts");
            }
            if oracle_name == "yaxpeax"
                && let Some(field) = neutralized(f, n, apx)
            {
                return Some(match field {
                    "mandatory-prefix" => "yaxpeax-ignores-field.mandatory-prefix",
                    "lock" => "yaxpeax-ignores-field.lock",
                    "rex" => "yaxpeax-ignores-field.rex-before-escape",
                    _ => "yaxpeax-ignores-field.other",
                });
            }
            None
        }
        (Some(i), Verdict::Len(n)) => {
            let vlen = i.bytes.len();
            if oracle_name == "llvm" && apx_sib_base101(f.bytes, f.mode) && n + 4 == vlen {
                return Some("llvm-apx-sib-base101");
            }
            if oracle_name == "llvm" && apx && apx_base_verdict(f) == Some(Verdict::Len(vlen)) {
                return Some("llvm-apx-length.iced-base-form-agrees");
            }
            // 64-bit near branches ignore 66 on Intel (SDM Vol. 2A, Jcc/JMP/CALL:
            // "operand size is forced to 64 bits"); LLVM decodes the AMD rel16 form.
            if oracle_name == "llvm"
                && f.mode == 64
                && f.bytes[..i.opcode_offset].contains(&0x66)
                && i.operands()
                    .iter()
                    .any(|o| matches!(o, varcha::Operand::Target(_)))
                && n + 2 == vlen
                && (iced == Verdict::Len(vlen) || nic == Verdict::Len(vlen))
            {
                return Some("llvm-amd-rel16-branch");
            }
            match oracle_name {
                "llvm" if iced == Verdict::Len(vlen) || nic == Verdict::Len(vlen) => {
                    Some("llvm-length.iced-agrees")
                }
                "yaxpeax" if iced == Verdict::Len(vlen) || nic == Verdict::Len(vlen) => {
                    Some("yaxpeax-length.iced-agrees")
                }
                _ => None,
            }
        }
        _ => None,
    }
}

/// A64 words that LLVM 21.1 does not decode but that belong to records of
/// the pinned AARCHMRS 2026-03 release which LLVM 23 recognises
/// (backends/arm/INVENTORY.md: "LLVM 23 adds ... SETGO, LSCP, TIndex,
/// hints, half-precision SIMD and SME LUTI6, plus ... additional SVE
/// records"). Mnemonics that LLVM 21 has no spelling for at all:
const A64_NEW_MNEMONICS: &[&str] = &[
    "addqp", "addsubp", "subp", "luti6", "setgop", "setgom", "setgoe", "setgopn", "setgomn",
    "setgoen", "setgopt", "setgomt", "setgoet", "setgoptn", "setgomtn", "setgoetn", "tchangeb",
    "tchangef", "ldap", "ldapp", "stlp", "stlpp", "scvtflt", "ucvtflt", "fcvtzsn", "fcvtzun",
    "tenter", "texit",
];
/// Existing mnemonics whose new forms (form ID) LLVM 21 lacks: FP16
/// widening FDOT and FMMLA (half-precision SIMD), and SVE forms added
/// after LLVM 21 (SABAL/UABAL, 16-bit SDOT/UDOT, two-register narrowing
/// shifts to halfwords and bytes, SCVTF/UCVTF from bytes, non-widening
/// BFMMLA).
const A64_NEW_FORMS: &[(&str, u32)] = &[
    ("fdot", 0x4e80fc00),
    ("fdot", 0x0e80fc00),
    ("fdot", 0x4f409000),
    ("fdot", 0x0f409000),
    ("fmmla", 0x4e40ec00),
    ("fmmla", 0x4ec0ec00),
    ("fmmla", 0x64a0e000),
    ("sabal", 0x4440d400),
    ("sabal", 0x4480d400),
    ("sabal", 0x44c0d400),
    ("uabal", 0x4440dc00),
    ("uabal", 0x4480dc00),
    ("uabal", 0x44c0dc00),
    ("sdot", 0x44200000),
    ("sdot", 0x44400000),
    ("udot", 0x44200400),
    ("udot", 0x44400400),
    ("sqshrn", 0x45b00000),
    ("sqshrun", 0x45b02000),
    ("uqshrn", 0x45b01000),
    ("ucvtf", 0x654c3400),
    ("scvtf", 0x654c3000),
    ("scvtf", 0x658c3000),
    ("scvtf", 0x65cc3000),
    ("bfmmla", 0x64e0e000),
    ("sqshrn", 0x45a80000),
    ("sqrshrn", 0x45a82800),
    ("uqshrn", 0x45a81000),
    ("sqshrun", 0x45a82000),
    ("sqrshrun", 0x45a80800),
    ("uqrshrn", 0x45a83800),
    ("ucvtf", 0x658c3400),
    ("ucvtf", 0x65cc3400),
];

pub fn a64_newer_than_llvm21(i: &Instruction<'_>) -> bool {
    A64_NEW_MNEMONICS.contains(&i.mnemonic) || A64_NEW_FORMS.contains(&(i.mnemonic, i.code))
}

/// FEAT_TME (TSTART, TTEST, TCOMMIT, TCANCEL). The pinned AARCHMRS
/// release has no TME records; LLVM 21 still decodes them.
fn a64_tme(w: u32) -> bool {
    w & 0xffff_ffe0 == 0xd523_3060
        || w & 0xffff_ffe0 == 0xd523_3160
        || w == 0xd503_307f
        || w & 0xffe0_001f == 0xd460_0000
}

fn a64_difference(f: &Facts<'_>) -> Option<&'static str> {
    let w = u32::from_le_bytes(f.bytes.get(..4)?.try_into().ok()?);
    match (f.varcha, f.llvm) {
        (Some(i), Verdict::Reject | Verdict::Short) if !i.available => {
            Some("structural.unavailable")
        }
        (Some(i), Verdict::Reject | Verdict::Short) if a64_newer_than_llvm21(i) => {
            Some("llvm21-lacks-newer-record")
        }
        (None, Verdict::Len(4)) => {
            if a64_tme(w) {
                return Some("llvm-decodes-retired-tme");
            }
            // System register moves (MSR/MRS 0xd51/0xd53, MSRR/MRRS
            // 0xd54/0xd56) encode op0 as 1:o0, so bit 20 is 1. With bit
            // 20 clear LLVM prints a generic S0_/S1_ name for an encoding
            // that is a hint, PSTATE, SYS or unallocated space.
            let text = f.llvm_text.unwrap_or("");
            let class = w & 0xff80_0000;
            if (class == 0xd500_0000 || class == 0xd540_0000)
                && w & (1 << 20) == 0
                && (text.contains("S0_") || text.contains("S1_"))
            {
                return Some("llvm-generic-sysreg-op0");
            }
            None
        }
        _ => None,
    }
}

/// Classify a canonical-encoding refusal of an available, valid record.
pub fn encode_refusal(ctx: &Ctx, i: &Instruction<'_>, e: Error) -> Option<&'static str> {
    if ctx.family == Family::X86 && e == Error::Range {
        // A short branch decoded with redundant prefixes: canonical encoding
        // drops them, the instruction gets shorter and the rel8 field from
        // the new end no longer reaches the unchanged target (CONTRACT.md:
        // "Return Range for an unrepresentable displacement").
        let target = i.operands().iter().find_map(|o| match o {
            varcha::Operand::Target(t) => Some(*t),
            _ => None,
        })?;
        // The IP wraps at the branch width (16 bits for a 66-prefixed short
        // branch in 32-bit code, REL_IP_OVERRIDE), not always the mode width.
        let wrap = |x: u64| -> i64 {
            match x86::branch_bits(i.profile, 1, i.modifiers) {
                16 => x as u16 as i16 as i64,
                32 => x as u32 as i32 as i64,
                _ => x as i64,
            }
        };
        let len = i.bytes.len() as u64;
        let fits = |end: u64| (-128..=127).contains(&wrap(target.wrapping_sub(end)));
        let prefix_bytes = i.opcode_offset as u64;
        if fits(i.ip.wrapping_add(len))
            && (1..=prefix_bytes).any(|d| !fits(i.ip.wrapping_add(len - d)))
        {
            return Some("rel8-out-of-range-without-redundant-prefixes");
        }
    }
    None
}

/// Classify a field that changed through encode and re-decode.
pub fn encode_difference(
    ctx: &Ctx,
    a: &Instruction<'_>,
    b: &Instruction<'_>,
    field: &str,
) -> Option<&'static str> {
    let _ = (ctx, a, b, field);
    None
}

pub fn construct_refusal(i: &Instruction<'_>, e: Error) -> Option<&'static str> {
    let _ = (i, e, x86::APX);
    None
}

/// Classify a listing whose reassembled bytes re-read as different text.
pub fn asm_difference(
    ctx: &Ctx,
    syntax: varcha::Syntax,
    original: &[u8],
    assembled: &[u8],
    listing: &str,
    reread: Option<&str>,
) -> Option<&'static str> {
    if ctx.family == Family::X86 {
        let words: Vec<&str> = listing.split(' ').collect();
        let branch =
            |w: &str| w.starts_with('j') || w.starts_with("loop") || w == "call" || w == "xbegin";
        let without = |t: &str, w: &str| {
            t.split(' ')
                .filter(|x| *x != w)
                .collect::<Vec<_>>()
                .join(" ")
        };
        let has_branch = words.iter().any(|w| branch(w));
        if let Some(r) = reread {
            // `data32`/`data16` on a short branch selects the IP width only
            // (no wrap at the listing address 0x1000); LLVM MC drops it.
            for size in ["data16", "data32"] {
                if has_branch && words.contains(&size) && without(listing, size) == r {
                    return Some("llvm-drops-size-prefix-on-short-branch");
                }
            }
            // LLVM relaxed a short branch to rel32 (redundant prefixes were
            // dropped, so rel8 no longer reaches). Varcha spells F2 on a short
            // JMP/Jcc `repne` and on the rel32 form `bnd`; the target is the same.
            if has_branch && listing.replace("repne ", "bnd ") == r.replace("repne ", "bnd ") {
                return Some("equivalent.branch-relaxation-f2-spelling");
            }
            // LLVM MC's Intel parser in .code16 emits CALL rel32 with 66
            // (the 32-bit target then also escapes the 16-bit IP wrap).
            if ctx.mode == 16
                && syntax == varcha::Syntax::Intel
                && words.contains(&"call")
                && r.split(' ').any(|w| w == "data32")
                && !words.contains(&"data32")
                && assembled.windows(2).any(|w| w == [0x66, 0xe8])
            {
                return Some("llvm-intel-code16-call-adds-data32");
            }
            // MSR.md: Intel APX 6.69-6.70 and XED put the URDMSR destination
            // in ModRM.r/m; LLVM MC 21 swaps the register pair.
            if listing.contains("urdmsr") && r.contains("urdmsr") {
                let ops = |t: &str| -> Option<(String, String)> {
                    let (l, b) = t.rsplit_once(", ")?;
                    Some((l.rsplit_once(' ')?.1.to_string(), b.to_string()))
                };
                if let (Some((a, b)), Some((c, d))) = (ops(listing), ops(r))
                    && a == d
                    && b == c
                {
                    return Some("llvm-urdmsr-register-order");
                }
            }
            // An absolute address that does not fit the default address
            // width (it needs 67): LLVM MC truncates it instead of adding
            // the prefix or reporting an error.
            let addr = |t: &str| -> Option<(u64, String)> {
                let start = t.find("[0x")? + 1;
                let end = start + t[start..].find(']')?;
                let v = u64::from_str_radix(t[start + 2..end].trim(), 16).ok()?;
                Some((v, format!("{}{}", &t[..start], &t[end..])))
            };
            let signed_addr = |t: &str| -> Option<(u64, String)> {
                let start = t.find("[-0x")? + 1;
                let end = start + t[start..].find(']')?;
                let v = u64::from_str_radix(t[start + 3..end].trim(), 16).ok()?;
                Some((v.wrapping_neg(), format!("{}{}", &t[..start], &t[end..])))
            };
            if let (Some((v, rest)), Some((w, rest2))) =
                (addr(listing), addr(r).or_else(|| signed_addr(r)))
                && rest == rest2
                && v != w
                && (w == v & 0xffff || w == v & 0xffff_ffff || w == v as u32 as i32 as i64 as u64)
            {
                return Some("llvm-absolute-address-truncated");
            }
        }
        // XCHG is symmetric; LLVM may swap the register operands.
        if let Some(r) = reread
            && listing.contains("xchg")
        {
            let split = |t: &str| -> Option<(String, Vec<String>)> {
                let (left, right) = t.rsplit_once(", ")?;
                let (head, first) = left.rsplit_once(' ')?;
                let mut ops = vec![first.to_string(), right.to_string()];
                ops.sort();
                Some((head.to_string(), ops))
            };
            if split(listing).is_some() && split(listing) == split(r) {
                return Some("equivalent.xchg-operand-order");
            }
        }
        // `data16 call/jcc label` in 32-bit code: LLVM MC emits 66 with a
        // four-byte displacement (FORMAT.md documents the same isolated 66
        // for PUSH), two bytes longer than the rel16 form Varcha reads.
        if ctx.mode != 16
            && words.contains(&"data16")
            && has_branch
            && matches!(
                varcha::step(ctx.profile, assembled, crate::asm::X86_ASM_IP, varcha::State::default(), true),
                Ok((j, _)) if j.bytes.len() + 2 == assembled.len()
            )
        {
            return Some("llvm-data16-branch-rel32");
        }
    }
    if ctx.family == Family::X86 && ctx.mode == 64 {
        // A0-A3 with a 64-bit moffs. In Intel syntax LLVM MC encodes
        // `mov r, [imm64]` as ModRM/SIB disp32 and silently drops the high
        // half; FORMAT.md documents the same issue for AT&T (Varcha prints
        // `movabs` there).
        let at = after_prefixes(original, ctx.mode);
        let bt = after_prefixes(assembled, ctx.mode);
        if matches!(original.get(at), Some(0xa0..=0xa3))
            && !original[..at].contains(&0x67)
            && matches!(assembled.get(bt), Some(0x88..=0x8b))
            && assembled.get(bt + 2) == Some(&0x25)
            && listing.contains("[0x")
        {
            return Some("llvm-intel-moffs64-truncated");
        }
    }
    None
}

/// Classify a listing that llvm-mc refused to assemble.
pub fn asm_rejection(
    ctx: &Ctx,
    syntax: varcha::Syntax,
    original: &[u8],
    listing: &str,
    message: &str,
) -> Option<&'static str> {
    let _ = syntax;
    match ctx.family {
        Family::X86 => {
            // F2 on a near branch is the MPX BND prefix (SDM Vol. 1, 17.5);
            // GNU as accepts `bnd`, LLVM MC 21 has no such keyword.
            if listing.split(' ').any(|w| w == "bnd") {
                return Some("bnd-prefix-keyword");
            }
            // A rel8-only branch (LOOPcc, JrCXZ) whose redundant prefixes
            // LLVM drops: the target no longer fits in rel8 from the new end.
            // An imm32 printed unsigned (0x80000000-0xffffffff) on a 64-bit
            // operation. LLVM's parser accepts only the sign-extended
            // spelling, which its own listing uses (MSR.md notes the same).
            if message.contains("invalid operand") || message.contains("without a size suffix") {
                let own = match syntax {
                    varcha::Syntax::Gas => ctx
                        .llvm_att
                        .as_ref()
                        .and_then(|d| d.decode(original, crate::asm::X86_ASM_IP)),
                    _ => ctx.llvm.decode(original, crate::asm::X86_ASM_IP),
                }
                .map(|x| x.1)
                .unwrap_or_default();
                let wide = listing
                    .split(|c: char| !c.is_ascii_alphanumeric())
                    .filter_map(|w| w.strip_prefix("0x"))
                    .filter(|h| h.len() == 8)
                    .filter_map(|h| u64::from_str_radix(h, 16).ok())
                    .any(|v| v >= 0x8000_0000 && own.contains(&format!("-{}", (1u64 << 32) - v)));
                if wide {
                    return Some("llvm-imm32-requires-signed-spelling");
                }
            }
            // Varcha names the 0F 18-1F hint space outside the assigned hints
            // `reservednop` (iced: Reservednop_*); assemblers have no mnemonic.
            if message.contains("invalid instruction mnemonic 'reservednop'") {
                return Some("reservednop-mnemonic");
            }
            if message.contains("too large for field of 1 byte")
                || message.contains("too large for field of 2 bytes")
            {
                return Some("rel-target-unreachable-without-redundant-prefixes");
            }
            // Far pointers and far indirect operands: Varcha's Intel listing
            // uses the `far` keyword (as MASM does); LLVM's Intel parser has
            // no such keyword (it spells these `ljmp`/`lcall` or `call fword ptr`).
            if syntax == varcha::Syntax::Intel && listing.split(' ').any(|w| w == "far") {
                return Some("intel-far-keyword");
            }
            // FORMAT.md: LLVM rejects `addr32` in `.code16`.
            if ctx.mode == 16
                && listing.contains("addr32")
                && message.contains("requires: 64-bit mode")
            {
                return Some("llvm-rejects-addr32-in-code16");
            }
            // LLVM's parser accepts a `data16`/`data32` pseudo prefix only
            // directly before a mnemonic, not followed by another prefix keyword.
            let words: Vec<&str> = listing.split(' ').collect();
            let prefix_word = |w: &str| {
                matches!(
                    w,
                    "rep"
                        | "repne"
                        | "repe"
                        | "lock"
                        | "addr16"
                        | "addr32"
                        | "bnd"
                        | "xacquire"
                        | "xrelease"
                        | "notrack"
                        | "cs"
                        | "ds"
                        | "es"
                        | "ss"
                        | "fs"
                        | "gs"
                        | "data16"
                        | "data32"
                )
            };
            if words.windows(2).any(|w| {
                prefix_word(w[0])
                    && prefix_word(w[1])
                    && (matches!(w[0], "data16" | "data32") || matches!(w[1], "data16" | "data32"))
            }) {
                return Some("llvm-size-prefix-keyword-sequence");
            }
            None
        }
        Family::A64 => {
            // A SYS alias (for example the GICv5 `gic` operations) that LLVM
            // 21 does not know; its own listing is the generic `sys`.
            if message.contains("unrecognized instruction mnemonic") {
                let own = ctx
                    .llvm
                    .decode(original, 0)
                    .map(|x| x.1)
                    .unwrap_or_default();
                if own.starts_with("sys") {
                    return Some("sys-alias-unknown-to-llvm21");
                }
            }
            // A system register name that LLVM 21 does not know; LLVM's own
            // listing of the word uses the generic S<op0>_<op1>_C<n>_C<m>_<op2>.
            if message.contains("system register")
                || message.contains("expected") && listing.contains("_el")
            {
                let own = ctx
                    .llvm
                    .decode(original, 0)
                    .map(|x| x.1)
                    .unwrap_or_default();
                if own.contains("S2_") || own.contains("S3_") {
                    return Some("sysreg-name-unknown-to-llvm21");
                }
            }
            None
        }
        Family::A32 | Family::T32 | Family::Riscv32 | Family::Riscv64 => None,
    }
}
