//! Compare external decoder test rows without linking or building another decoder.
//! Accepts iced's src/UnitTests/Intel/Decoder, --details, --x87-effects, --evex0f-effects, --simd0f-effects, --state-effects, --fixed01-effects, --system-effects, --map38-effects, --map3a-effects, --xop-effects, --vendor-effects, --mpx-effects and --fp16-effects.
use std::{collections::BTreeMap, env, fs, path::PathBuf};
#[path = "check_decoder/fixed01.rs"]
mod fixed01;
#[path = "check_decoder/fixture.rs"]
mod fixture;
use fixture::{
    decoder_options, field, fixture_flags, fixture_profile, hex, historical_switch, normalized,
};
#[path = "check_decoder/knc.rs"]
mod knc;
#[path = "check_decoder/knc_info.rs"]
mod knc_info;
#[path = "check_decoder/mpx.rs"]
mod mpx;
#[path = "check_decoder/vendor.rs"]
mod vendor;
use varcha_core::{Error, Instruction, Memory, Operand, Profile, Target};
use varcha_x86::{
    ALL_FEATURES, EvexOptions, Fields, Register, Rounding, decode_fields, evex_options,
};

fn num(s: &str) -> u64 {
    if let Some(h) = s.strip_prefix("0x") {
        u64::from_str_radix(h, 16).unwrap()
    } else {
        s.parse().unwrap()
    }
}
fn register_name(id: u16) -> String {
    if id == 0 {
        return String::new();
    }
    let r = Register::from_id(id).unwrap();
    let n = usize::from(r.index());
    if r.is_cr() {
        return format!("cr{n}");
    }
    if r.is_dr() {
        return format!("dr{n}");
    }
    if r.is_tr() {
        return format!("tr{n}");
    }
    if r.is_bnd() {
        return format!("bnd{n}");
    }
    if r.is_segment() {
        return ["es", "cs", "ss", "ds", "fs", "gs"][n].into();
    }
    if r.is_tmm() {
        return format!("tmm{n}");
    }
    if r.is_mm() {
        return format!("mm{n}");
    }
    if r.is_opmask() {
        return format!("k{n}");
    }
    if r.is_st() {
        return format!("st{n}");
    }
    if r.high_byte() {
        return ["ah", "ch", "dh", "bh"][n].into();
    }
    let bits = r.bits();
    if bits >= 128 {
        return format!(
            "{}mm{n}",
            match bits {
                128 => "x",
                256 => "y",
                _ => "z",
            }
        );
    }
    if n >= 8 {
        return format!(
            "r{n}{}",
            match bits {
                8 => "l",
                16 => "w",
                32 => "d",
                _ => "",
            }
        );
    }
    if bits == 8 {
        return ["al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil"][n].into();
    }
    format!(
        "{}{}",
        match bits {
            16 => "",
            32 => "e",
            _ => "r",
        },
        ["ax", "cx", "dx", "bx", "sp", "bp", "si", "di"][n]
    )
}
fn decorators(attrs: &str) -> EvexOptions {
    let mut opts = EvexOptions::default();
    for token in attrs.split_ascii_whitespace() {
        match token {
            "bcst" => opts.broadcast = true,
            "zmsk" => opts.zeroing = true,
            "rc-rn" => opts.rounding = Some(Rounding::Nearest),
            "rc-rd" => opts.rounding = Some(Rounding::Down),
            "rc-ru" => opts.rounding = Some(Rounding::Up),
            "rc-rz" => opts.rounding = Some(Rounding::TowardZero),
            "sae" => opts.rounding = Some(Rounding::Sae),
            s if s.starts_with('k') && s.len() == 2 => opts.mask = s[1..].parse().unwrap(),
            _ => {}
        }
    }
    opts
}
fn checked_memory(m: Memory, v: &str, address_bits: u8) -> Option<&'static str> {
    let parts: Vec<_> = v.split(';').collect();
    let kind = parts[6];
    let width = if let Some(rest) = kind
        .strip_prefix("FpuEnv")
        .or_else(|| kind.strip_prefix("FpuState"))
    {
        rest.parse::<u16>().map(|n| n * 8)
    } else if let Some(bits) = kind.strip_prefix("SegPtr") {
        bits.parse::<u16>().map(|n| n + 16)
    } else if matches!(kind, "Fxsave_512Byte" | "Fxsave64_512Byte") {
        Ok(4096)
    } else if matches!(kind, "Xsave" | "Xsave64") {
        Ok(0)
    } else if kind == "KLHandleAes128" {
        Ok(384)
    } else if kind == "KLHandleAes256" {
        Ok(512)
    } else if let Some(bits) = kind.strip_prefix("Bnd") {
        bits.parse::<u16>().map(|n| 2 * n)
    } else if kind == "Bound16_WordWord" {
        Ok(32)
    } else if kind == "Tilecfg" {
        Ok(512)
    } else if let Some(n) = kind.strip_prefix("Fword") {
        n.parse::<u16>().map(|n| n * 8)
    } else if kind == "Tile" || kind == "Unknown" && m.width == 0 {
        Ok(0)
    } else if kind == "Bound32_DwordDword" {
        Ok(64)
    } else if matches!(kind, "Bcd" | "SegmentDescSelector") {
        Ok(80)
    } else if kind.starts_with("Broadcast") && kind.ends_with("_UInt52") {
        // IFMA consumes a 52-bit value in a complete qword.
        Ok(64)
    } else if let Some(rest) = kind.strip_prefix("Packed") {
        rest.split('_').next().unwrap().parse::<u16>()
    } else {
        let element = kind.rsplit('_').next().unwrap();
        let (lanes, element) = element
            .split_once('x')
            .map_or((1, element), |(n, t)| (n.parse::<u16>().unwrap(), t));
        element
            .trim_start_matches(|c: char| !c.is_ascii_digit())
            .parse::<u16>()
            .map(|w| w * lanes)
    };
    if Ok(m.width) != width {
        return Some("memory width");
    }
    if matches!(parts[1], "rip" | "eip") {
        if m.target != Some(num(parts[4])) {
            return Some("PC target");
        }
    } else if register_name(m.base) != parts[1]
        || register_name(m.index) != parts[2]
        || u64::from(m.scale) != num(parts[3])
    {
        return Some("memory address");
    } else {
        // iced stores EAs modulo the address size. Varcha keeps the
        // signed displacement on base/index forms. Check both the bit
        // pattern and that this is a genuine sign extension.
        let expected = num(parts[4]);
        let shift = 64 - address_bits;
        if m.displacement as u64 != expected
            && (expected > (u64::MAX >> shift)
                || m.displacement != ((expected << shift) as i64 >> shift))
        {
            return Some("displacement");
        }
    }
    None
}
fn x87_row(mode: u32, bytes: &[u8]) -> bool {
    let opcode = bytes.iter().copied().find(|&b| {
        !(matches!(
            b,
            0x66 | 0x67 | 0x26 | 0x2e | 0x36 | 0x3e | 0x64 | 0x65 | 0xf0 | 0xf2 | 0xf3
        ) || mode == 64 && matches!(b, 0x40..=0x4f))
    });
    matches!(opcode, Some(0xd8..=0xdf | 0x9b))
}
// Converting 32-bit integers to f64 is exact. The pinned iced listing
// reports all four rounding modes for scalar and packed register forms.
// Count these rows separately only after checking every other field below.
fn ignored_rounding(bytes: &[u8], row: &[&str]) -> bool {
    let [0x62, p0, p1, p2, op, mr] = bytes else {
        return false;
    };
    p0 & 15 == 1
        && p2 & 0x10 != 0
        && mr & 0xc0 == 0xc0
        && field(row[4], "rc-").is_some()
        && matches!(
            (row[2], *op, p1 & 0x87),
            ("Vcvtdq2pd", 0xe6, 6)
                | ("Vcvtudq2pd", 0x7a, 6)
                | ("Vcvtsi2sd", 0x2a, 7)
                | ("Vcvtusi2sd", 0x7b, 7)
        )
}
fn check(
    i: &Instruction<'_>,
    fields: &Fields,
    bytes: &[u8],
    row: &[&str],
    ignored_rc: bool,
) -> Option<&'static str> {
    if i.bytes != bytes {
        return Some("length");
    }
    let padlock = varcha_x86::padlock_info(i);
    if let Some(info) = padlock {
        let bits = row[1]
            .rsplit('_')
            .next()?
            .parse::<u8>()
            .expect("PadLock address size");
        if info.address_bits != bits || varcha_x86::width(i) != u16::from(bits) {
            return Some("PadLock address width");
        }
        let expected = row[4]
            .split_ascii_whitespace()
            .find(|t| matches!(*t, "rep" | "repne"));
        let actual = match info.repeat {
            varcha_x86::Repeat::Once => None,
            varcha_x86::Repeat::Rep => Some("rep"),
            varcha_x86::Repeat::UnspecifiedF2 => Some("repne"),
            _ => return Some("PadLock repeat kind"),
        };
        if expected != actual {
            return Some("PadLock repeat prefix");
        }
    }
    let expected_name = match row[2] {
        "Undoc" if row[1].starts_with("Via_undoc_F30FA6F0_") => "montmul2",
        "Undoc" if row[1].starts_with("Via_undoc_F30FA6F8_") => "xmodexp",
        "Xsha512_alt" => "xsha384",
        "Xstore_alt" => "xrng2",
        "Ccs_hash" => "sm3",
        "Ccs_encrypt" => "sm4",
        name => name,
    };
    if normalized(i.mnemonic) != normalized(&expected_name.to_ascii_lowercase()) {
        return Some("mnemonic");
    }
    if let Some(op) = varcha_x86::fixed01_op(i) {
        fixed01::check_width(i, op, row[1]);
    }
    if i.operands().len() != row[3].parse::<usize>().unwrap() {
        return Some("operand count");
    }
    let evex = row[1].starts_with("EVEX_");
    let string = varcha_x86::string_info(i);
    if let Some(s) = string {
        use varcha_x86::Repeat::*;
        let expected = match s.repeat {
            Once => None,
            Rep => Some("rep"),
            Repe => Some("repe"),
            Repne | UnspecifiedF2 => Some("repne"),
        };
        if expected
            != row[4]
                .split_ascii_whitespace()
                .find(|t| matches!(*t, "rep" | "repe" | "repne"))
        {
            return Some("repeat prefix");
        }
    }
    let seg = row[4].split_ascii_whitespace().find_map(|s| match s {
        "es:" => Some(0x26),
        "cs:" => Some(0x2e),
        "ss:" => Some(0x36),
        "ds:" => Some(0x3e),
        "fs:" => Some(0x64),
        "gs:" => Some(0x65),
        _ => None,
    });
    if seg.unwrap_or(0) != (i.modifiers & varcha_x86::SEGMENT_MASK) >> 8 {
        return Some("segment override");
    }
    let mpx = varcha_x86::mpx_op(i).is_some();
    let amx = varcha_x86::is_amx(i);
    let map38 = i.code >> 30 == 1 || amx && bytes[i.opcode_offset - 2] & 31 == 2;
    let mmx = row[1].starts_with("D3NOW_")
        || i.code >> 30 <= 1
            && (0x200..=0x2ff).contains(&(i.code & 0x3ff))
            && (i.code >> 14) & 15 == 8
            && ((i.code >> 10) & 15) < 7;
    let double_shift = matches!(i.mnemonic, "shld" | "shrd");
    let far = row[1].starts_with("Call_ptr16")
        || row[1].starts_with("Jmp_ptr16")
        || row[1].starts_with("Call_m16")
        || row[1].starts_with("Jmp_m16");
    if far {
        let bits = row[1][row[1].len() - 2..].parse::<u16>().unwrap();
        if varcha_x86::far_offset_bits(i) != Some(bits) {
            return Some("far offset width");
        }
    }
    #[cfg(feature = "encode")]
    let legacy = varcha_x86::historical_op(i).is_some()
        || matches!(i.mnemonic, "cmpxchg8b" | "cmpxchg16b" | "salc" | "udb")
        || row[1].ends_with("_imm8_82")
        || matches!(i.mnemonic, "xbegin" | "xabort" | "xend" | "xtest")
        || far
        || row[1].contains("Sreg")
        || matches!(i.operands(),[Operand::Reg(id)] if Register::from_id(*id).is_ok_and(Register::is_segment))
        || string.is_some()
        || padlock.is_some()
        || mpx && i.available
        || i.mnemonic == "femms"
        || mmx
        || i.mnemonic == "enter"
        || varcha_x86::fixed01_op(i).is_some()
        || varcha_x86::system_op(i).is_some() || i.mnemonic=="bswap"
        || varcha_x86::descriptor_op(i).is_some()
        || i.operands().iter().any(|op| matches!(op,Operand::Reg(id) if Register::from_id(*id).is_ok_and(Register::is_system)))
        || seg.is_some() && i.mnemonic == "add"
        || row[1].ends_with("_F6r1")
        || row[1].ends_with("_F7r1")
        || varcha_x86::has_bnd_prefix(i)
        || i.profile.options & varcha_x86::AMD_BRANCHES != 0
        || matches!(i.mnemonic, "bsf" | "bsr" | "ret" | "pause")
        || i.profile.extensions_hi & (varcha_x86::NO_PAUSE|varcha_x86::NO_LAHF_SAHF64)!=0
        || matches!(
            i.mnemonic,
            "daa"
                | "das"
                | "aaa"
                | "aas"
                | "pusha"
                | "pushad"
                | "popa"
                | "popad"
                | "bound"
                | "retf"
                | "into"
                | "iret"
                | "iretd"
                | "iretq"
                | "xlatb"
                | "in"
                | "out"
                | "int1"
        )
        || matches!(row[1], "Movsd_xmm_xmmm64" | "Movss_xmm_xmmm32");
    let xop = varcha_x86::is_xop(i);
    let simd0f = varcha_x86::is_simd0f(i);
    let state = varcha_x86::is_state(i);
    if xop != row[1].starts_with("XOP_") {
        return Some("XOP classification");
    }
    let map3a = i.code >> 30 == 2 && !xop;
    let x87 = x87_row(i.profile.mode, bytes);
    let expected_hle = row[4].split_ascii_whitespace().find_map(|s| match s {
        "xacquire" => Some(varcha_x86::Hle::Xacquire),
        "xrelease" => Some(varcha_x86::Hle::Xrelease),
        _ => None,
    });
    if varcha_x86::hle(i) != expected_hle {
        return Some("HLE prefix");
    }
    let hint = varcha_x86::hint_status(i).is_some() || expected_hle.is_some();
    if ignored_rc {
        let mut expected = decorators(row[4]);
        let ll = (bytes[3] >> 5) & 3;
        assert_eq!(expected.rounding.map(|v| v as u8), Some(ll + 1));
        expected.rounding = None;
        assert_eq!(
            varcha_x86::width(i),
            if bytes[4] == 0x2a || bytes[4] == 0x7b {
                128
            } else {
                512
            }
        );
        assert_eq!(evex_options(i), Some(expected));
        assert_eq!(i.modifiers, expected.modifiers().unwrap());
    } else if evex_options(i) != evex.then(|| decorators(row[4])) {
        return Some("EVEX decorators");
    }
    for (n, op) in i.operands().iter().enumerate() {
        let desc = field(row[4], &format!("op{n}=")).expect("fixture missing operand");
        let (kind, v) = desc.split_once(';').unwrap();
        match *op {
            Operand::Reg(id) if kind == "r" && register_name(id) == v => {}
            Operand::Mem(m) if matches!(i.mnemonic, "maskmovq" | "maskmovdqu" | "vmaskmovdqu") => {
                let expected_seg = match seg.unwrap_or(0x3e) {
                    0x26 => "es",
                    0x2e => "cs",
                    0x36 => "ss",
                    0x3e => "ds",
                    0x64 => "fs",
                    0x65 => "gs",
                    _ => unreachable!(),
                };
                let base =
                    Register::gpr(7, varcha_x86::address_bits(i.profile, i.modifiers).into())
                        .unwrap();
                let bits = if i.mnemonic == "maskmovq" { 64 } else { 128 };
                if m != base.memory(0, bits)
                    || desc != format!("seg{};{expected_seg};UInt{bits}", register_name(m.base))
                {
                    return Some("maskmov implicit memory");
                }
            }
            Operand::Mem(m) if string.is_some() => {
                let info = string.unwrap();
                let base = Register::from_id(m.base).unwrap();
                let reg = register_name(m.base);
                let expected = if Some(base) == info.source_index {
                    let seg = match info.source_segment {
                        Some(0x26) => "es",
                        Some(0x2e) => "cs",
                        Some(0x36) => "ss",
                        Some(0x3e) => "ds",
                        Some(0x64) => "fs",
                        Some(0x65) => "gs",
                        _ => return Some("source segment"),
                    };
                    format!("seg{reg};{seg};UInt{}", m.width)
                } else if Some(base) == info.destination_index {
                    format!("es{reg};UInt{}", m.width)
                } else {
                    return Some("index register");
                };
                if desc != expected || m != base.memory(0, info.element_bits.into()) {
                    return Some("string memory");
                }
            }
            Operand::Mem(m) if kind == "m" => {
                if (evex
                    || i.profile.extensions_hi & varcha_x86::KNC != 0
                    || x87
                    || map38
                    || map3a
                    || xop
                    || mpx
                    || simd0f
                    || state
                    || hint
                    || double_shift
                    || far
                    || row[1].contains("Sreg")
                    || mmx
                    || matches!(i.mnemonic, "xlatb" | "bound"))
                    && let Some(reason) =
                        checked_memory(m, v, varcha_x86::address_bits(i.profile, i.modifiers))
                {
                    return Some(reason);
                }
                let expected = match v.rsplit(';').next() {
                    Some("SegmentDescSelector") => 80,
                    _ if row[1].contains("Sreg") => 16,
                    Some("Float32") => 32,
                    Some("Float64") => 64,
                    _ => continue,
                };
                if m.width != expected {
                    return Some("scalar float memory width");
                }
            }
            Operand::Target(t) if kind.starts_with("nb") && t == num(v) => {}
            Operand::Imm(x)
                if i.mnemonic == "jmpe"
                    && kind.starts_with("nb")
                    && x == num(v)
                    && u64::from(varcha_x86::width(i)) == num(&kind[2..]) => {}
            Operand::Imm(_) if matches!(kind, "fb16" | "fb32") => {
                let (selector, offset) = v.split_once(';').unwrap();
                let Some(pointer) = varcha_x86::far_pointer(i) else {
                    return Some("far pointer");
                };
                if u64::from(pointer.selector()) != num(selector)
                    || u64::from(pointer.offset()) != num(offset)
                    || u64::from(pointer.offset_bits()) != num(&kind[2..])
                {
                    return Some("far selector or offset");
                }
            }
            Operand::Imm(x) if kind.starts_with('i') && x == num(v) => {}
            Operand::Signed(x) if kind.starts_with('i') => {
                let bits: u32 = kind[1..].split("to").last().unwrap().parse().unwrap();
                if (x as u64 & (u64::MAX >> (64 - bits))) != num(v) {
                    return Some("signed immediate");
                }
            }
            Operand::Reg(_) => return Some("register"),
            Operand::Target(_) => return Some("branch target"),
            Operand::Imm(_) => return Some("immediate"),
            _ => return Some("operand kind"),
        }
    }
    if let Some(co) = field(row[4], "co=") {
        let s: Vec<u8> = co.split(';').map(|x| x.parse().unwrap()).collect();
        let imm = fields.immediate.unwrap_or_default();
        let imm2 = fields.immediate2.unwrap_or_default();
        let d = fields.displacement.unwrap_or_default();
        if s != [imm.offset, imm.len, imm2.offset, imm2.len, d.offset, d.len] {
            return Some("field spans");
        }
    }
    if i.profile.extensions_hi & varcha_x86::KNC != 0 {
        return knc::check(i, row, bytes);
    }
    if matches!(
        field(row[4], "decopt="),
        Some("NoInvalidCheck" | "AMD;NoInvalidCheck")
    ) && !i.available
    {
        let strict = i
            .profile
            .with_options(i.profile.options | varcha_x86::STRICT_ENCODING);
        if !matches!(
            decode_fields(strict, bytes, i.ip, true),
            Err(Error::Invalid)
        ) {
            return Some("structural strict rejection");
        }
        let diag = varcha_x86::diagnostics(i, None).unwrap();
        if diag.fault != Some(varcha_x86::Exception::InvalidOpcode) {
            return Some("structural invalid diagnostic");
        }
        #[cfg(feature = "encode")]
        {
            let mut out = [0x55; 15];
            assert_eq!(varcha_x86::encode(i, i.ip, &mut out), Err(Error::Profile));
            assert_eq!(out, [0x55; 15]);
        }
        return None;
    }
    #[cfg(feature = "encode")]
    if evex || x87 || map38 || map3a || xop || simd0f || state || hint || double_shift || legacy {
        if evex || i.code >> 30 != 0 || simd0f || state || hint || double_shift || legacy {
            let rebuilt =
                varcha_x86::from_code(i.profile, i.code, i.modifiers, i.operands()).unwrap();
            assert_eq!(rebuilt.effects, i.effects);
            assert_eq!(rebuilt.mnemonic, i.mnemonic);
        }
        let mut out = [0; 15];
        let Ok(n) = varcha_x86::encode(i, i.ip, &mut out) else {
            return Some(if hint {
                "hint encode failure"
            } else if legacy {
                "legacy encode failure"
            } else if double_shift {
                "double shift encode failure"
            } else if map38 {
                "0F38 encode failure"
            } else if map3a {
                "0F3A encode failure"
            } else if xop {
                "XOP encode failure"
            } else if simd0f {
                "SIMD0F encode failure"
            } else if state {
                "state encode failure"
            } else if x87 {
                "x87 encode failure"
            } else {
                "EVEX encode failure"
            });
        };
        let expected = field(row[4], "enc=").map(hex);
        if ignored_rc {
            let mut canonical = bytes.to_vec();
            canonical[3] =
                (canonical[3] & !0x70) | if varcha_x86::width(i) == 512 { 0x40 } else { 0 };
            assert_ne!(canonical, expected.as_deref().unwrap_or(bytes));
            assert_eq!(out[..n], canonical);
            let (decoded, _) = decode_fields(i.profile, &out[..n], i.ip, true).unwrap();
            assert_eq!(decoded.code, i.code);
            assert_eq!(decoded.operands(), i.operands());
            assert_eq!(decoded.modifiers, i.modifiers);
            assert_eq!(decoded.effects, i.effects);
            let mut edited = *i;
            edited.modifiers = decorators(row[4]).modifiers().unwrap();
            let original = out;
            assert!(varcha_x86::encode(&edited, i.ip, &mut out).is_err());
            assert_eq!(out, original);
        } else if out[..n] != *expected.as_deref().unwrap_or(bytes) {
            return Some(if hint {
                "hint canonical encoding"
            } else if legacy {
                "legacy canonical encoding"
            } else if double_shift {
                "double shift canonical encoding"
            } else if map38 {
                "0F38 canonical encoding"
            } else if map3a {
                "0F3A canonical encoding"
            } else if xop {
                "XOP canonical encoding"
            } else if simd0f {
                "SIMD0F canonical encoding"
            } else if state {
                "state canonical encoding"
            } else if x87 {
                "x87 canonical encoding"
            } else {
                "EVEX canonical encoding"
            });
        }
    }
    None
}

#[derive(Default)]
struct Counts {
    total: usize,
    options: usize,
    valid: usize,
    evex: usize,
    evex_total: usize,
    evex_0f: usize,
    map38: [usize; 3],
    forms38: std::collections::BTreeSet<u32>,
    map3a: [usize; 3],
    forms3a: std::collections::BTreeSet<u32>,
    fp16: [usize; 2],
    forms56: std::collections::BTreeSet<u32>,
    xop: [usize; 3],
    forms_xop: std::collections::BTreeSet<u32>,
    simd0f: [usize; 2],
    forms_simd0f: std::collections::BTreeSet<u32>,
    state: usize,
    forms_state: std::collections::BTreeSet<u32>,
    fixed01: usize,
    forms_fixed01: std::collections::BTreeSet<u32>,
    x87: usize,
    x87_total: usize,
    mismatch: usize,
    iced_rc_difference: usize,
    unsupported: usize,
    rejected: usize,
    invalid_match: usize,
    invalid_unsupported: usize,
    invalid_wrong_error: usize,
    invalid_accepted: usize,
    vendor_difference: usize,
    mpx: mpx::Rows,
    structural_invalid: usize,
    relaxed_match: usize,
    relaxed_unavailable: usize,
    structural_lock: usize,
    hle_rows: usize,
    hle_matched: usize,
    reasons: BTreeMap<String, usize>,
    /// Reviewed differences by DIFFERENCES.psv category.
    ledger: BTreeMap<&'static str, usize>,
}

/// The reviewed category of a negative row where iced expects NoMoreBytes
/// and strict decoding reports Invalid. See backends/x86/DIFFERENCES.psv.
fn error_category(mode: u32, bytes: &[u8], attrs: &str) -> Option<&'static str> {
    let prefix = |b: &u8| {
        matches!(
            b,
            0x26 | 0x2e | 0x36 | 0x3e | 0x64 | 0x65 | 0x66 | 0x67 | 0xf0 | 0xf2 | 0xf3
        ) || mode == 64 && (0x40..=0x4f).contains(b)
    };
    let n = bytes.iter().take_while(|b| prefix(b)).count();
    let (prefixes, body) = bytes.split_at(n);
    Some(match body {
        [0xdb, 0xe5] | [0xdf, 0xe1] | [0xdf, 0xe2] => "iced-historical-x87-selector",
        [0x0f, 0x04] | [0x0f, 0x0a] => "iced-historical-0f-selector",
        [0x9e] | [0x9f] if attrs.contains("NoLahfSahf64") => "iced-lahf-sahf-disabled",
        [0xb8..=0xbf, ..] => {
            let wide = prefixes
                .last()
                .is_some_and(|b| mode == 64 && b & 0xf8 == 0x48);
            let imm = if wide {
                8
            } else if prefixes.contains(&0x66) != (mode == 16) {
                2
            } else {
                4
            };
            if n + 1 + imm <= 15 {
                return None;
            }
            "iced-overlong-mov"
        }
        _ => return None,
    })
}

/// Compare the reviewed iced categories with backends/x86/DIFFERENCES.psv.
fn check_ledger(found: &BTreeMap<&'static str, [usize; 3]>) {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("DIFFERENCES.psv");
    let text = fs::read_to_string(path).unwrap();
    let mut expected = BTreeMap::new();
    for line in text.lines().skip(1) {
        let f: Vec<_> = line.split('|').collect();
        if f[1] != "iced-decoder" {
            continue;
        }
        let c: Vec<usize> = f[3].split('/').map(|n| n.parse().unwrap()).collect();
        expected.insert(f[0], [c[0], c[1], c[2]]);
    }
    for (id, counts) in found {
        println!("ledger iced-decoder {id} {counts:?}");
    }
    let found: BTreeMap<&str, [usize; 3]> = found.iter().map(|(k, v)| (*k, *v)).collect();
    assert_eq!(
        found, expected,
        "iced differences changed; review DIFFERENCES.psv"
    );
}

fn historical_options(attrs: &str) -> u64 {
    decoder_options(attrs).fold(0, |flags, option| flags | historical_switch(option))
}

impl Counts {
    fn row(&mut self, mode: u32, ip: u64, line: &str, label: &str, details: bool) {
        self.total += 1;
        let row: Vec<_> = line.split(',').map(str::trim).collect();
        assert_eq!(row.len(), 5);
        let attrs = row[4];
        let Some(p) = fixture_profile(mode, attrs) else {
            self.options += 1;
            return;
        };
        let cyrix = p.extensions_hi
            & (varcha_x86::CYRIX | varcha_x86::CYRIX_DMI | varcha_x86::CYRIX_SMINT_0F7E);
        let historical = p.extensions_hi & !varcha_x86::SYSTEM_EXTENSIONS;
        let is_hle = row[1] != "INVALID"
            && attrs
                .split_ascii_whitespace()
                .any(|tag| matches!(tag, "xacquire" | "xrelease"));
        self.hle_rows += usize::from(is_hle);
        let ip = field(attrs, "ip=").map_or(ip, num);
        let bytes = hex(row[0]);
        let x87 = row[1] != "INVALID" && cyrix == 0 && x87_row(mode, &bytes);
        self.x87_total += usize::from(x87);
        if row[1].starts_with("EVEX_") {
            self.evex_total += 1;
            let prefix = bytes
                .iter()
                .position(|&x| x == 0x62)
                .expect("missing EVEX prefix");
            self.evex_0f += usize::from(bytes[prefix + 1] & 7 == 1);
        }
        let result = decode_fields(p, &bytes, ip, true);
        if historical == varcha_x86::MPX
            && self
                .mpx
                .inspect(&row, result.as_ref().unwrap(), &bytes, label)
        {
            return;
        }
        // The fork predates the Zhaoxin SM2 assignment. Test both
        // policies explicitly, including the last-prefix-wins case.
        if row[1] == "INVALID"
            && matches!(
                bytes.as_slice(),
                [0xf2, 15, 0xa6, 0xc0] | [0xf3, 0xf2, 15, 0xa6, 0xc0]
            )
        {
            *self.ledger.entry("iced-zhaoxin-sm2").or_default() += 1;
            let (i, _) = result.unwrap();
            assert_eq!(i.mnemonic, "sm2");
            assert!(i.available);
            assert_eq!(i.bytes, bytes);
            assert_eq!(varcha_x86::diagnostics(&i, None).unwrap().fault, None);
            assert!(
                !decode_fields(
                    p.with_extensions(p.extensions & !varcha_x86::GMI_SM2),
                    &bytes,
                    ip,
                    true
                )
                .unwrap()
                .0
                .available
            );
            let (strict, _) = decode_fields(
                p.with_options(p.options | varcha_x86::STRICT_ENCODING),
                &bytes,
                ip,
                true,
            )
            .unwrap();
            assert_eq!(strict.code, i.code);
            #[cfg(feature = "encode")]
            {
                let mut out = [0; 4];
                assert_eq!(varcha_x86::encode(&i, ip, &mut out), Ok(4));
                assert_eq!(out, [0xf2, 15, 0xa6, 0xc0]);
            }
            self.vendor_difference += 1;
            return;
        }
        // iced's negative corpus tests rejection. Report what the default
        // decoder recovered independently of the strict error comparison.
        let result = if row[1] == "INVALID" {
            if let Ok((i, _)) = &result {
                use varcha_x86::{Exception, LockUse, diagnostics};
                let d = diagnostics(i, None).unwrap();
                if historical == varcha_x86::KNC {
                    assert!(!i.available && d.invalid_operand, "{label}");
                    assert_eq!(d.fault, Some(Exception::InvalidOpcode), "{label}");
                }
                if matches!(i.code & 0x3ff, 0x8c | 0x8e) && i.code >> 30 == 0 {
                    assert!(d.invalid_operand && !i.available, "{label}");
                    assert_eq!(d.fault, Some(Exception::InvalidOpcode), "{label}");
                }
                if d.lock == LockUse::Forbidden {
                    assert!(!i.available, "{label}");
                    assert_eq!(d.fault, Some(Exception::InvalidOpcode), "{label}");
                    assert_eq!(i.advance as usize, i.bytes.len(), "{label}");
                    assert!(i.bytes.contains(&0xf0), "{label}");
                    #[cfg(feature = "encode")]
                    {
                        let mut out = [0x55; 15];
                        assert_eq!(
                            varcha_x86::encode(i, i.ip, &mut out),
                            Err(Error::Profile),
                            "{label}"
                        );
                        assert_eq!(out, [0x55; 15], "{label}");
                    }
                }
                self.structural_invalid += 1;
                self.structural_lock += usize::from(i.modifiers & varcha_x86::INVALID_LOCK != 0);
            }
            decode_fields(
                p.with_options(p.options | varcha_x86::STRICT_ENCODING),
                &bytes,
                ip,
                true,
            )
        } else {
            result
        };
        let expected = if field(attrs, "err=") == Some("NoMoreBytes") {
            Error::Truncated
        } else {
            Error::Invalid
        };
        let reason = match (row[1] == "INVALID", result) {
            (true, Err(Error::Unsupported)) => {
                self.invalid_unsupported += 1;
                if details {
                    println!("{label} invalid unsupported: {line}");
                }
                return;
            }
            (true, Err(e)) if e == expected => {
                self.invalid_match += 1;
                return;
            }
            (true, Err(e)) => {
                self.invalid_wrong_error += 1;
                if expected == Error::Truncated
                    && e == Error::Invalid
                    && let Some(id) = error_category(mode, &bytes, attrs)
                {
                    *self.ledger.entry(id).or_default() += 1;
                }
                format!("invalid {expected:?} vs {e:?}")
            }
            (true, Ok((i, _))) => {
                self.invalid_accepted += 1;
                format!("invalid accepted as {}", i.mnemonic)
            }
            (false, Err(Error::Unsupported)) => {
                self.unsupported += 1;
                return;
            }
            (false, Err(e)) => {
                self.rejected += 1;
                format!("{} rejected {e:?}", row[2])
            }
            (false, Ok((i, f))) => {
                let ignored_rc = ignored_rounding(&bytes, &row);
                if let Some(kind) = check(&i, &f, &bytes, &row, ignored_rc) {
                    self.mismatch += 1;
                    format!("{kind} {} vs {}", row[2], i.mnemonic)
                } else if ignored_rc {
                    self.iced_rc_difference += 1;
                    *self
                        .ledger
                        .entry("iced-exact-conversion-rounding")
                        .or_default() += 1;
                    format!("{} register W0: iced reports RC, Varcha ignores RC", row[2])
                } else {
                    self.valid += 1;
                    self.hle_matched += usize::from(is_hle);
                    if attrs.contains("NoInvalidCheck") {
                        self.relaxed_match += 1;
                        self.relaxed_unavailable += usize::from(!i.available);
                    }
                    if varcha_x86::is_state(&i) && !attrs.contains("NoInvalidCheck") {
                        self.state += 1;
                        self.forms_state.insert(i.code);
                    }
                    if varcha_x86::fixed01_op(&i).is_some() {
                        self.fixed01 += 1;
                        self.forms_fixed01.insert(i.code);
                    }
                    if varcha_x86::is_simd0f(&i) {
                        self.simd0f[usize::from(row[1].starts_with("VEX_"))] += 1;
                        self.forms_simd0f.insert(i.code);
                    }
                    if i.code >> 30 != 0
                        && historical != varcha_x86::KNC
                        && (!row[1].starts_with("VEX_K") || row[1].starts_with("VEX_Kshift"))
                    {
                        let k = if row[1].starts_with("EVEX_") {
                            2
                        } else if row[1].starts_with("VEX_") {
                            1
                        } else {
                            0
                        };
                        if varcha_x86::is_xop(&i) {
                            let off = i.opcode_offset - 2;
                            self.xop[usize::from((bytes[off] & 31) - 8)] += 1;
                            self.forms_xop.insert(i.code);
                        } else if i.code >> 30 == 3 && !varcha_x86::is_amx(&i) {
                            self.forms56.insert(i.code);
                            self.fp16[((i.code >> 8) & 1) as usize] += 1;
                        } else if i.code & (1 << 31) != 0 && !varcha_x86::is_amx(&i) {
                            self.forms3a.insert(i.code);
                            self.map3a[k] += 1;
                        } else {
                            self.forms38.insert(i.code);
                            self.map38[k] += 1;
                        }
                    }
                    self.x87 += usize::from(x87);
                    self.evex += usize::from(row[1].starts_with("EVEX_"));
                    return;
                }
            }
        };
        if details {
            println!("{label} {reason}: {line}")
        }
        *self.reasons.entry(reason).or_default() += 1;
    }
    fn report(self, mode: u32) {
        println!(
            "{mode}: NoInvalidCheck matched={} unavailable={}",
            self.relaxed_match, self.relaxed_unavailable
        );
        println!("{mode}: Zhaoxin SM2 differences={}", self.vendor_difference);
        println!("{mode}: MPX {:?}", self.mpx);
        println!(
            "{mode}: HLE fixtures matched {}/{}",
            self.hle_matched, self.hle_rows
        );
        assert_eq!(
            self.hle_matched, self.hle_rows,
            "HLE coverage regression in mode {mode}"
        );
        println!(
            "{mode}: default_structural_invalid={} invalid_lock={} (invalid rows compared in strict mode below)",
            self.structural_invalid, self.structural_lock
        );
        assert_eq!(
            self.total,
            self.options
                + self.valid
                + self.mismatch
                + self.iced_rc_difference
                + self.unsupported
                + self.rejected
                + self.invalid_match
                + self.invalid_unsupported
                + self.invalid_wrong_error
                + self.invalid_accepted
                + self.vendor_difference
                + self.mpx.rex_differences
        );
        println!(
            "{mode}: total={} skipped_options={} valid_match={} valid_mismatch={} valid_iced_rc_difference={} valid_unsupported={} valid_rejected={} invalid_match={} invalid_unsupported={} invalid_wrong_error={} invalid_accepted={}",
            self.total,
            self.options,
            self.valid,
            self.mismatch,
            self.iced_rc_difference,
            self.unsupported,
            self.rejected,
            self.invalid_match,
            self.invalid_unsupported,
            self.invalid_wrong_error,
            self.invalid_accepted
        );
        println!(
            "  EVEX matches within valid_match: {} ({} eligible EVEX rows, {} on map 0F)",
            self.evex, self.evex_total, self.evex_0f
        );
        println!(
            "  0F38 matches within valid_match: legacy={} VEX={} EVEX={}",
            self.map38[0], self.map38[1], self.map38[2]
        );
        println!(
            "  0F3A matches within valid_match: legacy={} VEX={} EVEX={}",
            self.map3a[0], self.map3a[1], self.map3a[2]
        );
        println!(
            "  FP16 matches within valid_match: map5={} map6={}",
            self.fp16[0], self.fp16[1]
        );
        println!(
            "  XOP matches within valid_match: map8={} map9={} mapA={}",
            self.xop[0], self.xop[1], self.xop[2]
        );
        println!(
            "  SIMD0F matches within valid_match: legacy={} VEX={}",
            self.simd0f[0], self.simd0f[1]
        );
        println!("  State group matches within valid_match: {}", self.state);
        println!("  Fixed 0F01 matches within valid_match: {}", self.fixed01);
        println!(
            "  x87 and WAIT matches within valid_match: {} ({} eligible valid rows)",
            self.x87, self.x87_total
        );
        if !self.reasons.is_empty() {
            println!("  {:?}", self.reasons)
        }
    }
}
/// Read the sibling instruction-info corpus only when requested. Its x87 condition
/// codes 0..3 live in the FPU status word, outside the RFLAGS masks checked here.
fn x87_effects(root: &std::path::Path, mode: u32) {
    use varcha_x86::{X87StackEffect::*, x87_stack};
    let path = root
        .join("../InstructionInfo")
        .join(format!("InstructionInfoTest_{mode}.txt"));
    let input = fs::read_to_string(path).unwrap();
    let mut matched = 0;
    let mut skipped = 0;
    for line in input
        .lines()
        .filter(|s| !s.starts_with('#') && !s.trim().is_empty())
    {
        let row: Vec<_> = line.split(',').map(str::trim).collect();
        if !matches!(
            row[0]
                .strip_prefix("66 ")
                .unwrap_or(row[0])
                .split_ascii_whitespace()
                .next(),
            Some("D8" | "D9" | "DA" | "DB" | "DC" | "DD" | "DE" | "DF" | "9B")
        ) {
            continue;
        }
        let attrs = row[4];
        if attrs.contains("decopt=") && !attrs.contains("decopt=OldFpu") {
            skipped += 1;
            continue;
        }
        let raw = hex(row[0]);
        let p = Profile::new(Target::X86, mode)
            .with_options(ALL_FEATURES)
            .with_extensions_hi(if attrs.contains("decopt=OldFpu") {
                varcha_x86::OLD_FPU
            } else {
                0
            });
        // iced's fused waiting forms are two instructions in a decoder stream.
        // Check the prefix separately, then the effects of the non-waiting form.
        let raw = if attrs.contains("special") {
            let (wait, _) = decode_fields(p, &raw, 0, true).unwrap();
            assert_eq!(wait.bytes, &[0x9b]);
            assert_eq!(wait.effects, varcha_core::Effects::default());
            assert_eq!(x87_stack(&wait), Some(Unchanged));
            &raw[1..]
        } else {
            &raw[..]
        };
        let (i, _) = decode_fields(p, raw, 0, true).unwrap_or_else(|e| panic!("{e:?} {line}"));
        assert_eq!(i.bytes, raw, "{line}");
        let mut reads = 0;
        let mut writes = 0;
        for n in 0..2 {
            let access = field(attrs, &format!("op{n}="));
            assert_eq!(access.is_some(), n < i.operands().len(), "{line}");
            // A conditional write preserves the previous destination on the
            // false path. Our coarser masks include that dependency.
            if matches!(access, Some("r" | "cr" | "rw" | "cw")) {
                reads |= 1 << n;
            }
            if matches!(access, Some("w" | "rw" | "cw")) {
                writes |= 1 << n;
            }
        }
        assert_eq!(
            (i.effects.reads, i.effects.writes),
            (reads, writes),
            "{line}"
        );
        assert_eq!(i.effects.read, fixture_flags(attrs, "fr="), "{line}");
        assert_eq!(i.effects.written, fixture_flags(attrs, "fw="), "{line}");
        assert_eq!(i.effects.cleared, fixture_flags(attrs, "fc="), "{line}");
        assert_eq!(i.effects.set, fixture_flags(attrs, "fs="), "{line}");
        assert_eq!(i.effects.undefined, fixture_flags(attrs, "fu="), "{line}");
        let stack = x87_stack(&i).unwrap();
        let delta = match stack {
            Push | ConditionalPush | DecrementTop => -1,
            Pop | IncrementTop => 1,
            PopTwice => 2,
            Unchanged | Reset | Restore => 0,
        };
        assert_eq!(
            delta,
            field(attrs, "fpu-inc=")
                .unwrap_or("0")
                .parse::<i8>()
                .unwrap(),
            "{line}"
        );
        assert_eq!(
            stack == ConditionalPush,
            attrs.contains("fpu-cond"),
            "{line}"
        );
        assert_eq!(
            matches!(stack, Reset | Restore),
            attrs.contains("fpu-writes-top"),
            "{line}"
        );
        matched += 1;
    }
    println!("  x87 instruction-info: {matched} matched, {skipped} option rows skipped");
}

/// Select the target rows independently of whether the decoder accepts them.
fn simd0f_info(mode: u32, bytes: &[u8], code: &str, feature: &str) -> bool {
    if code.contains("_mm")
        || !matches!(feature, "SSE" | "SSE2" | "SSE3" | "SSE4A" | "AVX" | "AVX2")
    {
        return false;
    }
    let first = bytes
        .iter()
        .take_while(|&&v| {
            matches!(v, 0x66 | 0x67 | 0x64 | 0x65 | 0xf2 | 0xf3)
                || mode == 64 && matches!(v, 0x40..=0x4f)
        })
        .count();
    let opcode = match bytes[first..] {
        [0x0f, b, ..] | [0xc5, _, b, ..] => b,
        [0xc4, map, _, b, ..] if map & 31 == 1 => b,
        _ => return false,
    };
    matches!(opcode, 0x12 | 0x13 | 0x16 | 0x17 | 0x2a..=0x2d | 0x50 | 0x63 | 0x6e | 0x71..=0x73 |
        0x78 | 0x79 | 0x7c..=0x7e | 0xae | 0xc2..=0xc6 | 0xd0 | 0xd6 | 0xd7 | 0xe7 | 0xf0 | 0xf7)
}

/// Check independently specified accesses and CPUID groups on supported rows.
/// A conditional memory write is not a read of the previous memory contents.
fn map_effects(root: &std::path::Path, mode: u32, map: u8) {
    use varcha_x86::*;
    let label = match map {
        0 => "VEX mask 0F",
        1 => "EVEX 0F",
        2 => "0F38",
        3 => "0F3A",
        5 => "MAP5",
        6 => "MAP6",
        8 => "XOP",
        9 => "SIMD0F",
        10 => "System",
        11 => "State groups",
        12 => "Historical",
        _ => unreachable!(),
    };
    let path = root
        .join("../InstructionInfo")
        .join(format!("InstructionInfoTest_{mode}.txt"));
    let input = fs::read_to_string(path).unwrap();
    let mut matched = 0;
    let mut skipped = 0;
    let mut insertq_difference = 0;
    let mut legacy_system = [0; 2];
    for line in input
        .lines()
        .filter(|s| !s.starts_with('#') && !s.trim().is_empty())
    {
        let row: Vec<_> = line.split(',').map(str::trim).collect();
        let attrs = row[4];
        let dialect = if map == 12 {
            historical_options(attrs)
        } else {
            0
        };
        if map == 12 && dialect == 0
            || map != 12
                && attrs.contains("decopt=")
                && !(map == 10 && attrs.contains("decopt=MovTr"))
        {
            continue;
        }
        let bytes = hex(row[0]);
        let eligible = match row[2] {
            "Legacy" if map == 12 => true,
            "Legacy" if map == 10 => {
                let off = bytes
                    .iter()
                    .take_while(|&&v| {
                        matches!(v, 0x66 | 0x67 | 0xf2 | 0xf3)
                            || mode == 64 && (0x40..=0x4f).contains(&v)
                    })
                    .count();
                match &bytes[off..] {
                    [0xf, 0, ..] => true,
                    [0xf, 1, mr, ..] => *mr < 0xc0 || matches!((mr >> 3) & 7, 4 | 6),
                    [0xf, 0x78 | 0x79, ..] => {
                        row[1].starts_with("Vmread_") || row[1].starts_with("Vmwrite_")
                    }
                    [
                        0xf,
                        0x02
                        | 0x03
                        | 0x05..=0x09
                        | 0x0b
                        | 0x20..=0x24
                        | 0x26
                        | 0x30
                        | 0x32..=0x35
                        | 0x37
                        | 0xaa
                        | 0xb2
                        | 0xb4
                        | 0xb5
                        | 0xb9
                        | 0xc8..=0xcf
                        | 0xff,
                        ..,
                    ] => true,
                    _ => false,
                }
            }
            "Legacy" if map == 11 => {
                let off = bytes
                    .iter()
                    .take_while(|&&v| {
                        matches!(v, 0x66 | 0x67 | 0x64 | 0x65 | 0xf2 | 0xf3)
                            || mode == 64 && matches!(v, 0x40..=0x4f)
                    })
                    .count();
                match bytes[off..] {
                    [0x0f, 0xc7, mr, ..] => mr & 0x38 != 8,
                    [0x0f, 0xae, ..] => !matches!(row[3], "SSE" | "SSE2"),
                    _ => false,
                }
            }
            "Legacy" | "VEX" if map == 9 => simd0f_info(mode, &bytes, row[1], row[3]),
            "XOP" => map == 8,
            "EVEX" => matches!(&*bytes,[0x62,p0,..] if p0&15==map),
            "VEX" if (2..=3).contains(&map) => matches!(&*bytes,[0xc4,p0,..] if p0&31==map),
            "Legacy" if map == 3 => {
                let bytes = bytes
                    .strip_prefix(&[0x66])
                    .or_else(|| bytes.strip_prefix(&[0xf3]))
                    .unwrap_or(&bytes);
                let bytes = if mode == 64 && matches!(bytes, [0x40..=0x4f, ..]) {
                    &bytes[1..]
                } else {
                    bytes
                };
                bytes.starts_with(&[0x0f, 0x3a])
            }
            "Legacy" if map == 2 => {
                let off = bytes
                    .iter()
                    .take_while(|&&v| {
                        matches!(v, 0x66 | 0x67 | 0xf2 | 0xf3)
                            || mode == 64 && matches!(v, 0x40..=0x4f)
                    })
                    .count();
                bytes[off..].starts_with(&[0x0f, 0x38])
            }
            "VEX" if map == 0 => row[1].starts_with("VEX_K") && !row[1].starts_with("VEX_Kshift"),
            _ => false,
        };
        if !eligible {
            continue;
        }
        let extensions = match row[3] {
            "FXSR" => FXSR,
            "XSAVE" => XSAVE,
            "XSAVEOPT" => XSAVEOPT,
            "XSAVEC" => XSAVEC,
            "XSAVES" => XSAVES,
            "CLFSH" => CLFSH,
            "CLFLUSHOPT" => CLFLUSHOPT,
            "CLWB" => CLWB,
            "RDRAND" => RDRAND,
            "RDSEED" => RDSEED,
            "RDPID" => RDPID,
            "WAITPKG" => WAITPKG,
            "PTWRITE" => PTWRITE,
            "UINTR" => UINTR,
            "FSGSBASE" => FSGSBASE,
            "TBM" => TBM,
            "LWP" => LWP,
            "AMX_TILE" => AMX_TILE,
            "AMX_BF16" => AMX_TILE | AMX_BF16,
            "AMX_FP16" => AMX_TILE | AMX_FP16,
            "AMX_INT8" => AMX_TILE | AMX_INT8,
            "AMX_COMPLEX" => AMX_TILE | AMX_COMPLEX,
            "SSE4A" => SSE4A,
            "MSR" => MSR,
            "RDPMC" => RDPMC,
            "SEP" => SEP,
            "SYSCALL" => SYSCALL,
            "SMX" => SMX,
            "WBNOINVD" => WBNOINVD,
            "SMM" => SMM,
            "RAO_INT" => RAO_INT,
            "KL" => KL,
            "AESKLE" => KL | AESKLE,
            "AESKLE;WIDE_KL" => KL | AESKLE | WIDE_KL,
            "AVX_VNNI" => AVX_VNNI,
            "AVX_VNNI_INT8" => AVX_VNNI_INT8,
            "AVX_VNNI_INT16" => AVX_VNNI_INT16,
            "AVX_NE_CONVERT" => AVX_NE_CONVERT,
            "AVX_IFMA" => AVX_IFMA,
            "AVX;SM4" => SM4,
            "AVX;SHA512" => SHA512,
            _ => 0,
        };
        let decode = |features| {
            let p = Profile::new(Target::X86, mode)
                .with_options(features)
                .with_extensions(extensions)
                .with_extensions_hi(match row[3] {
                    "LKGS" => LKGS,
                    "MOV_TR" => MOV_TR,
                    _ => dialect,
                });
            decode_fields(p, &bytes, 0, true).map(|(i, _)| i)
        };
        let result = decode(ALL_FEATURES);
        if let Err(Error::Unsupported) = result {
            assert_ne!(map, 10, "{line}");
            skipped += 1;
            continue;
        }
        let i = result.unwrap_or_else(|e| panic!("{e:?} {line}"));
        assert_eq!(
            i.code >> 30,
            if row[3].starts_with("AMX_") {
                3
            } else if map == 10 {
                0
            } else if map == 12 {
                assert_eq!(historical_op(&i).unwrap().extension(), dialect, "{line}");
                0
            } else if map == 11 {
                assert!(is_state(&i), "{line}");
                0
            } else if map == 9 {
                assert!(is_simd0f(&i), "{line}");
                0
            } else if map == 8 {
                2
            } else if map == 0 {
                1
            } else {
                u32::from((map - 1).min(3))
            },
            "{line}"
        );
        assert_eq!(i.bytes, bytes, "{line}");
        let mut effects = varcha_core::Effects::default();
        for n in 0..5 {
            let access = field(attrs, &format!("op{n}="));
            assert_eq!(access.is_some(), n < i.operands().len(), "{line}");
            if matches!(access, Some("r" | "rw" | "cr" | "rcw")) {
                effects.reads |= 1 << n;
            }
            if matches!(access, Some("w" | "rw" | "cw" | "rcw")) {
                effects.writes |= 1 << n;
            }
        }
        effects.read = fixture_flags(attrs, "fr=");
        effects.written = fixture_flags(attrs, "fw=");
        effects.cleared = fixture_flags(attrs, "fc=");
        effects.set = fixture_flags(attrs, "fs=");
        effects.undefined = fixture_flags(attrs, "fu=");
        if map == 9 && row[1] == "Insertq_xmm_xmm_imm8_imm8" {
            // AMD APM 26568, INSERTQ retains unselected bits of the old
            // destination. Report the differing conservative operand read.
            assert_eq!(effects.reads, 0b1110);
            assert_eq!(i.effects.reads, 0b1111);
            effects.reads |= 1;
            insertq_difference += 1;
        } else if map == 10 && mode == 32 && matches!(row[1], "Syscall" | "Sysretd") {
            let call = row[1] == "Syscall";
            fixture::legacy_system_flags(i.bytes, call, &mut effects);
            legacy_system[usize::from(call)] += 1;
        }
        assert_eq!(i.effects, effects, "{line}");
        if map == 12 {
            use varcha_core::Flow;
            assert!(
                i.available && decode(STRICT_ENCODING).unwrap().available,
                "{line}"
            );
            assert_eq!(
                i.flow,
                match field(attrs, "flow=") {
                    None => Flow::Next,
                    Some("IndirectBranch") => Flow::Indirect,
                    Some("UnconditionalBranch") => Flow::Branch,
                    _ => panic!("{line}"),
                },
                "{line}"
            );
            assert_eq!(
                diagnostics(&i, None).unwrap().requires_ring0,
                attrs.split_ascii_whitespace().any(|a| a == "priv"),
                "{line}"
            );
            assert!(
                !decode_fields(i.profile.with_extensions_hi(0), &bytes, 0, true)
                    .is_ok_and(|(other, _)| historical_op(&other).is_some() && other.available),
                "{line}"
            );
            matched += 1;
            continue;
        }
        let mut required = if row[2] == "EVEX" || row[1].starts_with("VEX_Kshift") {
            AVX512F
        } else if row[1].starts_with("Palignr_mm") || map == 2 && row[1].contains("_mm_") {
            MMX
        } else {
            0
        };
        for name in row[3].split(';') {
            required |= match name {
                "INTEL286" | "INTEL386" | "INTEL486" | "X64" | "MSR" | "RDPMC" | "SEP"
                | "SYSCALL" | "SMX" | "WBNOINVD" | "SMM" | "LKGS" | "MOV_TR"
                    if map == 10 =>
                {
                    0
                }
                _ if map == 11 && extensions != 0 => 0,
                "SSSE3" => SSSE3,
                "SSE" | "SSE2" | "SSE3" | "SSE4A" if map == 9 => 0,
                "MOVBE" => MOVBE,
                "CET_SS" => CET_SS,
                "INVPCID" => INVPCID,
                "VMX" | "INVEPT" | "INVVPID" => VMX,
                "MOVDIRI" => MOVDIRI,
                "RAO_INT" | "KL" | "AESKLE" | "WIDE_KL" => 0,
                "MOVDIR64B" => MOVDIR64B,
                "ENQCMD" => ENQCMD,
                "CMPCCXADD" => CMPCCXADD,
                "ADX" => ADX,
                "SSE4_1" => SSE41,
                "SSE4_2" => SSE42,
                "AVX" => AVX,
                "AVX2" => AVX2,
                "FMA" => FMA | AVX,
                "F16C" => F16C | AVX,
                "AVX512F" => AVX512F,
                "AVX512VL" => AVX512VL,
                "AVX512BW" => AVX512BW,
                "AVX512DQ" => AVX512DQ,
                "AVX512CD" => AVX512CD,
                "AVX512_VNNI" => AVX512VNNI,
                "AVX512_BITALG" => AVX512BITALG,
                "AVX512_VPOPCNTDQ" => AVX512VPOPCNTDQ,
                "AVX512_VBMI" => AVX512VBMI,
                "AVX512_VBMI2" => AVX512VBMI2,
                "AVX512_IFMA" => AVX512IFMA,
                "AVX512_BF16" => AVX512BF16,
                "AVX512_FP16" => AVX512FP16,
                "VAES" if row[2] == "VEX" => VAES | AVX,
                "VAES" => VAES,
                "AVX_VNNI" | "AVX_VNNI_INT8" | "AVX_VNNI_INT16" | "AVX_NE_CONVERT" | "AVX_IFMA" => {
                    AVX
                }
                "SM4" | "SHA512" => 0,
                "AVX512ER" => AVX512ER,
                "AVX512_VP2INTERSECT" => AVX512VP2INTERSECT,
                "AVX512_4VNNIW" => AVX5124VNNIW,
                "AVX512_4FMAPS" => AVX5124FMAPS,
                "AVX512PF" => AVX512PF,
                "PCLMULQDQ" => PCLMULQDQ,
                // The fork lists only the extension for VEX.256. Intel
                // also requires AVX for this encoding, unlike EVEX.
                "VPCLMULQDQ" if row[1].starts_with("VEX_Vpclmulqdq_ymm") => VPCLMULQDQ | AVX,
                "VPCLMULQDQ" => VPCLMULQDQ,
                "GFNI" => GFNI,
                "HRESET" => HRESET,
                "SHA" => SHA,
                "AES" => AES,
                "BMI1" => BMI1,
                "BMI2" => BMI2,
                "SM3" => SM3,
                "XOP" => XOP | AVX,
                "TBM" | "LWP" if map == 8 => 0,
                _ if map == 2 && name.starts_with("AMX_") && extensions != 0 => 0,
                "FMA4" => FMA4 | AVX,
                _ => panic!("{line}"),
            };
        }
        assert!(decode(required).unwrap().available, "{line}");
        if matches!(row[3], "LKGS" | "MOV_TR") {
            assert!(
                !decode_fields(i.profile.with_extensions_hi(0), &bytes, 0, true)
                    .unwrap()
                    .0
                    .available,
                "{line}"
            );
        }
        if map == 9 && row[3] == "SSE3" {
            assert!(!decode(ALL_FEATURES | NO_SSE3).unwrap().available, "{line}");
        }
        if extensions != 0 {
            let p = i.profile.with_extensions(ALL_EXTENSIONS & !extensions);
            assert!(
                !decode_fields(p, &bytes, 0, true).unwrap().0.available,
                "{line}"
            );
        }
        while let Some(bit) = required.checked_ilog2() {
            let feature = 1u64 << bit;
            // Test removal from the complete set of minimum prerequisites.
            let mut options = i.profile.options & !feature;
            if feature == AVX {
                options &= !AVX2;
            }
            assert!(!decode(options).unwrap().available, "{line} {feature:#x}");
            required ^= feature;
        }
        matched += 1;
    }
    if map == 12 {
        assert_eq!(
            matched,
            match mode {
                16 => 0,
                32 => 39,
                _ => 3,
            }
        );
        assert_eq!(skipped, 0);
    }
    if map == 11 {
        assert_eq!(
            matched,
            match mode {
                16 => 4,
                32 => 10,
                _ => 58,
            }
        );
    }
    if map == 9 {
        println!(
            "  {label} instruction-info: {} matched, {insertq_difference} INSERTQ access differences, {skipped} unsupported",
            matched - insertq_difference
        );
    } else if map == 10 {
        assert_eq!(legacy_system, [usize::from(mode == 32); 2]);
        let adjusted: usize = legacy_system.into_iter().sum();
        println!(
            "  {label} instruction-info: {} matched, {adjusted} legacy SYSCALL/SYSRET flag differences, {skipped} unsupported",
            matched - adjusted
        );
    } else {
        println!("  {label} instruction-info: {matched} matched, {skipped} unsupported");
    }
}

fn main() {
    let root = PathBuf::from(
        env::args_os()
            .nth(1)
            .expect("Pass the iced src/UnitTests/Intel/Decoder directory"),
    );
    let details = env::args_os().any(|a| a == "--details");
    let mut forms38 = std::collections::BTreeSet::new();
    let mut forms3a = std::collections::BTreeSet::new();
    let mut forms56 = std::collections::BTreeSet::new();
    let mut forms_xop = std::collections::BTreeSet::new();
    let mut forms_simd0f = std::collections::BTreeSet::new();
    let mut forms_state = std::collections::BTreeSet::new();
    let mut forms_fixed01 = std::collections::BTreeSet::new();
    let mut ledger: BTreeMap<&'static str, [usize; 3]> = BTreeMap::new();
    for (mode, ip) in [(16, 0x7ff0), (32, 0x7fff_fff0), (64, 0x7fff_ffff_ffff_fff0)] {
        let mut counts = Counts::default();
        for stem in ["DecoderTest", "DecoderTestMisc"] {
            let name = format!("{stem}{mode}.txt");
            let input = fs::read_to_string(root.join(&name)).unwrap();
            for (n, line) in input.lines().enumerate() {
                if line.trim().is_empty() || line.starts_with('#') {
                    continue;
                }
                counts.row(mode, ip, line, &format!("{name}:{}", n + 1), details)
            }
        }
        forms38.append(&mut counts.forms38);
        forms3a.append(&mut counts.forms3a);
        forms56.append(&mut counts.forms56);
        forms_xop.append(&mut counts.forms_xop);
        forms_simd0f.append(&mut counts.forms_simd0f);
        forms_state.append(&mut counts.forms_state);
        forms_fixed01.append(&mut counts.forms_fixed01);
        let slot = [16, 32, 64].iter().position(|m| *m == mode).unwrap();
        if counts.mpx.rex_differences != 0 {
            counts
                .ledger
                .insert("iced-mpx-reserved-bnd", counts.mpx.rex_differences);
        }
        for (id, n) in &counts.ledger {
            ledger.entry(id).or_default()[slot] += n;
        }
        if mode == 64 && env::args_os().any(|a| a == "--knc-effects") {
            knc_info::compare(&root);
        }
        if env::args_os().any(|a| a == "--mpx-effects") {
            counts.mpx.compare(&root, mode);
        }
        if env::args_os().any(|a| a == "--historical-effects") {
            map_effects(&root, mode, 12);
        }
        if env::args_os().any(|a| a == "--fixed01-effects") {
            assert_eq!(counts.fixed01, if mode == 64 { 141 } else { 53 });
            fixed01::compare(&root, mode);
        }
        if env::args_os().any(|a| a == "--state-effects") {
            assert_eq!(counts.state, if mode == 64 { 137 } else { 29 });
            map_effects(&root, mode, 11);
        }
        if env::args_os().any(|a| a == "--simd0f-effects") {
            map_effects(&root, mode, 9);
        }
        if env::args_os().any(|a| a == "--system-effects") {
            map_effects(&root, mode, 10);
        }
        if env::args_os().any(|a| a == "--xop-effects") {
            map_effects(&root, mode, 8);
        }
        counts.report(mode);
        if env::args_os().any(|a| a == "--x87-effects") {
            x87_effects(&root, mode);
        }
        if env::args_os().any(|a| a == "--map38-effects") {
            map_effects(&root, mode, 0);
            map_effects(&root, mode, 2);
        }
        if env::args_os().any(|a| a == "--evex0f-effects") {
            map_effects(&root, mode, 1);
        }
        if env::args_os().any(|a| a == "--map3a-effects") {
            map_effects(&root, mode, 3);
        }
        if env::args_os().any(|a| a == "--fp16-effects") {
            map_effects(&root, mode, 5);
            map_effects(&root, mode, 6);
        }
        if env::args_os().any(|a| a == "--vendor-effects") {
            vendor::compare(&root, mode);
        }
    }
    println!(
        "0F38 distinct form IDs matching decoder rows: {}",
        forms38.len()
    );
    println!(
        "0F3A distinct form IDs matching decoder rows: {}",
        forms3a.len()
    );
    println!(
        "FP16 distinct form IDs matching decoder rows: {}",
        forms56.len()
    );
    println!(
        "XOP distinct form IDs matching decoder rows: {}",
        forms_xop.len()
    );
    println!(
        "SIMD0F distinct form IDs matching decoder rows: {}",
        forms_simd0f.len()
    );
    if env::args_os().any(|a| a == "--state-effects") {
        assert_eq!(forms_state.len(), 52);
    }
    println!(
        "State group distinct form IDs matching decoder rows: {}",
        forms_state.len()
    );
    if env::args_os().any(|a| a == "--fixed01-effects") {
        assert_eq!(forms_fixed01.len(), 78);
    }
    println!(
        "Fixed 0F01 distinct form IDs matching decoder rows: {}",
        forms_fixed01.len()
    );
    check_ledger(&ledger);
}
