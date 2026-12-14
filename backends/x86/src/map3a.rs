//! Immediate and register-control operations on map 0F 3A. The first three
//! slots describe the ModRM/vvvv fields. The final physical byte can describe
//! one or two explicit immediate/register operands in different orders.
use super::*;
use forms::{Form, Slot};

pub(super) const SSE: u16 = 0xa00;
pub(super) const VEX: u16 = 0xb00;
pub(super) const HRESET_OP: u16 = SSE | 0xf0;
pub(super) const MMX_ALIGN: u16 = SSE | 0x0f;
pub(super) const fn contains(op: u16) -> bool {
    op >= SSE && op < 0xc00
}

const fn fma4(b: u8) -> bool {
    matches!(b, 0x5c..=0x5f | 0x68..=0x6f | 0x78..=0x7f)
}
// 0F3A and XOP map 8 share the trailing high-nibble register convention.
pub(super) const fn packed_register(op: u16) -> bool {
    let b = op as u8;
    xop::packed_register(op) || matches!(b, 0x48..=0x4c) || fma4(b)
}
pub(super) const fn swap(f: Form) -> bool {
    let b = f.op as u8;
    xop::swap(f) || contains(f.op) && f.g & 4 != 0 && (matches!(b, 0x48 | 0x49) || fma4(b))
}
pub(super) const fn gpr_rm(b: u8) -> bool {
    matches!(b, 0x14..=0x17 | 0x20 | 0x22 | 0xf0)
}
const fn w_in_long_mode(b: u8) -> bool {
    gpr_rm(b) || matches!(b, 0x60 | 0x61)
}
const fn w_ignored(b: u8, v: bool, ev: bool) -> bool {
    if ev {
        matches!(b, 0x0f | 0x44)
    } else if v {
        matches!(b, 0x08..=0x0f | 0x21 | 0x40..=0x42 | 0x44 | 0x62 | 0x63 | 0xdf)
    } else {
        !w_in_long_mode(b) || b == 0xf0
    }
}
/// The group packs pp, effective W, and the EVEX distinction.
pub(super) const fn group(op: u16, pp: u8, w: bool, ev: bool, mode: u32) -> u8 {
    let b = op as u8;
    let effective = w && !w_ignored(b, op >= VEX, ev) && (mode == 64 || !w_in_long_mode(b));
    pp | ((effective as u8) << 2) | ((ev as u8) << 3)
}

pub(super) const fn scalar(b: u8, g: u8) -> bool {
    matches!(b, 0xa | 0xb | 0x27 | 0x51 | 0x53 | 0x55 | 0x57 | 0x67)
        || b == 0xc2 && g & 3 == 2
        || fma4(b) && b & 2 != 0 && b >= 0x68
}
pub(super) const fn sae(b: u8, g: u8) -> bool {
    matches!(b, 0x08..=0x0b | 0x1d | 0x26 | 0x27 | 0x50..=0x57 | 0xc2)
        && !bf16::contains(VEX | b as u16, g)
}
const fn bcst(b: u8) -> bool {
    matches!(
        b, 0..=1 | 3..=5 | 8 | 9 | 0x1e | 0x1f | 0x23 | 0x25 | 0x26 | 0x43
            | 0x50 | 0x52 | 0x54 | 0x56 | 0x66 | 0x71 | 0x73 | 0xc2 | 0xce | 0xcf
    )
}
pub(super) const fn length(b: u8, g: u8, p2: u8, register: bool, mods: &mut u64) -> Result<u8> {
    let ll = (p2 >> 5) & 3;
    if p2 & 0x10 != 0 {
        if register {
            if !sae(b, g) {
                return Err(Error::Invalid);
            }
            *mods |= 5 << 21;
            return Ok(if scalar(b, g) { 16 } else { 64 });
        }
        *mods |= BROADCAST;
    }
    if ll == 3 {
        return Err(Error::Invalid);
    }
    Ok(if scalar(b, g) { 16 } else { 16 << ll })
}
/// Some non-vector operations share this map. Use the actual GPR size for
/// RORX, the mask element size for KSHIFT, and the byte width for HRESET.
pub(super) const fn size(op: u16, g: u8, vl: u8) -> Result<u8> {
    let b = op as u8;
    let w = g & 4 != 0;
    if op == HRESET_OP {
        return Ok(1);
    }
    if op == MMX_ALIGN && g == 0 {
        return Ok(8);
    }
    if op >= VEX && g < 8 && (matches!(b, 0x30..=0x33 | 0xf0)) {
        if vl != 16 {
            return Err(Error::Invalid);
        }
        return Ok(if b == 0xf0 {
            if w { 8 } else { 4 }
        } else {
            1 << (2 * (b & 1) + w as u8)
        });
    }
    Ok(if scalar(b, g) { 16 } else { vl })
}

const FMA4_NAMES: [&str; 20] = [
    "vfmaddsubps",
    "vfmaddsubpd",
    "vfmsubaddps",
    "vfmsubaddpd",
    "vfmaddps",
    "vfmaddpd",
    "vfmaddss",
    "vfmaddsd",
    "vfmsubps",
    "vfmsubpd",
    "vfmsubss",
    "vfmsubsd",
    "vfnmaddps",
    "vfnmaddpd",
    "vfnmaddss",
    "vfnmaddsd",
    "vfnmsubps",
    "vfnmsubpd",
    "vfnmsubss",
    "vfnmsubsd",
];
pub(super) const fn form(op: u16, g: u8, size: u8) -> Result<Form> {
    use Slot::*;
    let b = op as u8;
    let pp = g & 3;
    let w = g & 4 != 0;
    let wi = w as usize;
    let v = op >= VEX;
    let ev = g >= 8;
    if ev && !v || group(op, pp, w, ev, 64) != g {
        return Err(Error::Operand);
    }
    let mut f = Form {
        op,
        g,
        subop: 0,
        size,
        name: "",
        slots: [Empty; 3],
    };
    match (op, g) {
        (HRESET_OP, 2) if size == 1 => {
            f.name = "hreset";
            return Ok(f);
        }
        (MMX_ALIGN, 0) if size == 8 => {
            f.name = "palignr";
            f.slots = [Mmx, RmMmx, Empty];
            return Ok(f);
        }
        _ => {}
    }
    if v && !ev {
        if b == 0xf0 && pp == 3 && size == (if w { 8 } else { 4 }) {
            f.name = "rorx";
            f.slots = [Reg(size), Rm(size), Empty];
            return Ok(f);
        }
        if matches!(b, 0x30..=0x33) && pp == 1 && size == 1 << (2 * (b & 1) + w as u8) {
            f.name = [
                "kshiftrb", "kshiftrw", "kshiftrd", "kshiftrq", "kshiftlb", "kshiftlw", "kshiftld",
                "kshiftlq",
            ][2 * (b & 3) as usize + wi];
            f.slots = [Mask, RmMask, Empty];
            return Ok(f);
        }
    }
    if !matches!(size, 16 | 32 | 64) || (!ev && size == 64) || ((!v || scalar(b, g)) && size != 16)
    {
        return Err(Error::Unsupported);
    }
    if let Some(form) = bf16::form(op, g, size) {
        return Ok(form);
    }
    let unary = [Reg(size), Rm(size), Empty];
    let full = [Reg(size), VSource, Rm(size)];
    let mut slots = if v { full } else { unary };
    let gp = if w { 8 } else { 4 };
    // For shared SSE, VEX and EVEX operations keep only one mnemonic spelling.
    let name = match (b, pp) {
        (0xcc, 0) if !v => "sha1rnds4",
        (0x14..=0x17, 1) if size == 16 => {
            slots = [Rm(gp), Reg(16), Empty];
            match b {
                0x14 => "vpextrb",
                0x15 => "vpextrw",
                0x16 => ["vpextrd", "vpextrq"][wi],
                _ => "vextractps",
            }
        }
        (0x20..=0x22, 1) if size == 16 && (b != 0x21 || !w) => {
            let rm = Rm(if b == 0x21 { 16 } else { gp });
            slots = if v {
                [Reg(16), VSource, rm]
            } else {
                [Reg(16), rm, Empty]
            };
            match b {
                0x20 => "vpinsrb",
                0x21 => "vinsertps",
                _ => ["vpinsrd", "vpinsrq"][wi],
            }
        }
        (0x0f, 1) => "vpalignr",
        (0x44, 1) => "vpclmulqdq",
        (0xce | 0xcf, 1) if w == v => {
            if b == 0xce {
                "vgf2p8affineqb"
            } else {
                "vgf2p8affineinvqb"
            }
        }
        (0 | 1, 1) if v && w && size >= 32 => {
            slots = unary;
            if b == 0 { "vpermq" } else { "vpermpd" }
        }
        (4 | 5, 1) if v && w == (ev && b == 5) => {
            slots = unary;
            if b == 4 { "vpermilps" } else { "vpermilpd" }
        }
        (0x18 | 0x19 | 0x1a | 0x1b | 0x38 | 0x39 | 0x3a | 0x3b, 1) if v && size >= 32 => {
            let integer = b >= 0x38;
            let block = if b & 2 == 0 { 16 } else { 32 };
            if block >= size {
                return Err(Error::Unsupported);
            }
            if b & 1 == 0 {
                slots[2] = Rm(block)
            } else {
                slots = [Rm(block), Reg(size), Empty]
            }
            if ev {
                let ix = (b & 3) as usize * 2 + wi;
                if integer {
                    [
                        "vinserti32x4",
                        "vinserti64x2",
                        "vextracti32x4",
                        "vextracti64x2",
                        "vinserti32x8",
                        "vinserti64x4",
                        "vextracti32x8",
                        "vextracti64x4",
                    ][ix]
                } else {
                    [
                        "vinsertf32x4",
                        "vinsertf64x2",
                        "vextractf32x4",
                        "vextractf64x2",
                        "vinsertf32x8",
                        "vinsertf64x4",
                        "vextractf32x8",
                        "vextractf64x4",
                    ][ix]
                }
            } else if !w {
                ["vinsertf128", "vextractf128", "vinserti128", "vextracti128"]
                    [integer as usize * 2 + (b & 1) as usize]
            } else {
                return Err(Error::Unsupported);
            }
        }
        (0x1d, 1) if v && !w => {
            slots = [
                Rm(if size / 2 < 16 { 16 } else { size / 2 }),
                Reg(size),
                Empty,
            ];
            "vcvtps2ph"
        }
        (0x08..=0x0b, 1) if !ev => {
            if b <= 9 {
                slots = unary;
            }
            ["vroundps", "vroundpd", "vroundss", "vroundsd"][(b & 3) as usize]
        }
        (0x0c..=0x0e, 1) if !ev => ["vblendps", "vblendpd", "vpblendw"][(b & 3) as usize],
        (0x40, 1) if !ev => "vdpps",
        (0x41, 1) if !ev && size == 16 => "vdppd",
        (0x42, 1) if !ev => "vmpsadbw",
        (0x60..=0x63, 1) if !ev && size == 16 => {
            slots = unary;
            match b {
                0x60 => ["vpcmpestrm", "vpcmpestrm64"][wi],
                0x61 => ["vpcmpestri", "vpcmpestri64"][wi],
                0x62 => "vpcmpistrm",
                _ => "vpcmpistri",
            }
        }
        (0xdf, 1) if !ev && size == 16 => {
            slots = unary;
            "vaeskeygenassist"
        }
        _ if !v => return Err(Error::Unsupported),
        (2, 1) if !ev && !w => "vpblendd",
        (6 | 0x46, 1) if !ev && !w && size == 32 => {
            if b == 6 {
                "vperm2f128"
            } else {
                "vperm2i128"
            }
        }
        (0x48 | 0x49, 1) if !ev => {
            if b == 0x48 {
                "vpermil2ps"
            } else {
                "vpermil2pd"
            }
        }
        (0x4a..=0x4c, 1) if !ev && !w => {
            ["vblendvps", "vblendvpd", "vpblendvb"][(b - 0x4a) as usize]
        }
        (0xde, 1) if !ev && !w && size == 16 => "vsm3rnds2",
        (_, 1) if !ev && fma4(b) => {
            let ix = match b {
                0x5c..=0x5f => b - 0x5c,
                0x68..=0x6f => 4 + b - 0x68,
                _ => 12 + b - 0x78,
            };
            FMA4_NAMES[ix as usize]
        }
        _ if !ev => return Err(Error::Unsupported),
        (0xdc, 1) if w => "vpmldsabflydq",
        (3, 1) => ["valignd", "valignq"][wi],
        (8..=11, 1) if w == (b & 1 != 0) => {
            if b <= 9 {
                slots = unary;
            }
            ["vrndscaleps", "vrndscalepd", "vrndscaless", "vrndscalesd"][(b & 3) as usize]
        }
        (8 | 10, 0) if !w => {
            if b == 8 {
                slots = unary;
                "vrndscaleph"
            } else {
                "vrndscalesh"
            }
        }
        (0x1e | 0x1f | 0x3e | 0x3f, 1) => {
            slots[0] = Mask;
            let ix = 2 * (b & 1) as usize + wi;
            if b < 0x20 {
                ["vpcmpud", "vpcmpuq", "vpcmpd", "vpcmpq"][ix]
            } else {
                ["vpcmpub", "vpcmpuw", "vpcmpb", "vpcmpw"][ix]
            }
        }
        (0x23, 1) if size >= 32 => ["vshuff32x4", "vshuff64x2"][wi],
        (0x25, 1) => ["vpternlogd", "vpternlogq"][wi],
        (0x26 | 0x27 | 0x56 | 0x57 | 0x66 | 0x67, 0 | 1) if pp == 1 || !w => {
            let ix = (b & 1) as usize * 3 + if pp == 0 { 2 } else { wi };
            if b >= 0x66 {
                slots = [Mask, Rm(size), Empty]
            } else if b & 1 == 0 {
                slots = unary;
            }
            match b & !1 {
                0x26 => [
                    "vgetmantps",
                    "vgetmantpd",
                    "vgetmantph",
                    "vgetmantss",
                    "vgetmantsd",
                    "vgetmantsh",
                ][ix],
                0x56 => [
                    "vreduceps",
                    "vreducepd",
                    "vreduceph",
                    "vreducess",
                    "vreducesd",
                    "vreducesh",
                ][ix],
                _ => [
                    "vfpclassps",
                    "vfpclasspd",
                    "vfpclassph",
                    "vfpclassss",
                    "vfpclasssd",
                    "vfpclasssh",
                ][ix],
            }
        }
        (0x42, 1) if !w => "vdbpsadbw",
        (0x42, 2) if !w => "vmpsadbw",
        (0x52, 3) if !w => "vminmaxbf16",
        (0x52, 0) if !w => "vminmaxph",
        (0x53, 0) if !w => "vminmaxsh",
        (0x52, 1) => ["vminmaxps", "vminmaxpd"][wi],
        (0x53, 1) => ["vminmaxss", "vminmaxsd"][wi],
        (0x43, 1) if size >= 32 => ["vshufi32x4", "vshufi64x2"][wi],
        (0x50 | 0x51 | 0x54 | 0x55, 1) => {
            let ix = 2 * (b & 1) as usize + wi;
            if b < 0x54 {
                ["vrangeps", "vrangepd", "vrangess", "vrangesd"][ix]
            } else {
                ["vfixupimmps", "vfixupimmpd", "vfixupimmss", "vfixupimmsd"][ix]
            }
        }
        (0x70 | 0x72, 1) if w => {
            if b == 0x70 {
                "vpshldw"
            } else {
                "vpshrdw"
            }
        }
        (0x71, 1) => ["vpshldd", "vpshldq"][wi],
        (0x73, 1) => ["vpshrdd", "vpshrdq"][wi],
        (0xc2, 0 | 2) if !w => {
            slots[0] = Mask;
            if pp == 0 { "vcmpph" } else { "vcmpsh" }
        }
        _ => return Err(Error::Unsupported),
    };
    f.name = if !v && !name.is_empty() && name.as_bytes()[0] == b'v' {
        name.split_at(1).1
    } else {
        name
    };
    f.slots = slots;
    Ok(f)
}

/// CPUID gates distinguish fixed-width EVEX operations from scalable packed
/// vectors. For example, VEX KSHIFT is an AVX-512 mask operation.
pub(super) const fn requires(f: Form) -> u64 {
    if bf16::contains(f.op, f.g) {
        return 0;
    }
    let b = f.op as u8;
    let w = f.g & 4 != 0;
    if f.op < VEX {
        return match b {
            0xf => SSSE3 | if f.g == 0 { MMX } else { 0 },
            0x44 => PCLMULQDQ,
            0x60..=0x63 => SSE42,
            0xcc => SHA,
            0xce | 0xcf => GFNI,
            0xdf => AES,
            0xf0 => HRESET,
            _ => SSE41,
        };
    }
    if !f.is_evex_vector() {
        return match b {
            0..=2 | 0x38 | 0x39 | 0x46 => AVX2,
            0xe | 0xf | 0x42 | 0x4c if f.size == 32 => AVX2,
            0x1d => AVX | F16C,
            0x30..=0x33 => {
                AVX512F
                    | match f.size {
                        1 => AVX512DQ,
                        2 => 0,
                        _ => AVX512BW,
                    }
            }
            0x44 if f.size == 32 => VPCLMULQDQ | AVX,
            0x44 => PCLMULQDQ | AVX,
            0x48 | 0x49 => XOP | AVX,
            0xce | 0xcf => GFNI | AVX,
            0xde => SM3 | AVX,
            0xdf => AES | AVX,
            0xf0 => BMI2,
            _ if fma4(b) => FMA4 | AVX,
            _ => AVX,
        };
    }
    let vl = if f.size != 64 && !scalar(b, f.g) && !matches!(b, 0x14..=0x17 | 0x20..=0x22) {
        AVX512VL
    } else {
        0
    };
    let ext = match b {
        _ if f.g & 3 != 1 => AVX512FP16,
        0x0f | 0x14 | 0x15 | 0x20 | 0x3e | 0x3f | 0x42 => AVX512BW,
        0x16 | 0x22 | 0x50 | 0x51 | 0x56 | 0x57 | 0x66 | 0x67 => AVX512DQ,
        0x18 | 0x19 | 0x38 | 0x39 if w => AVX512DQ,
        0x1a | 0x1b | 0x3a | 0x3b if !w => AVX512DQ,
        0x44 => VPCLMULQDQ,
        0x70..=0x73 => AVX512VBMI2,
        0xce | 0xcf => GFNI,
        _ => 0,
    };
    AVX512F | vl | ext
}

pub(super) const fn validate(f: Form, p: Profile, mods: u64) -> Result<()> {
    let b = f.op as u8;
    let ctrl = evex::rc(mods);
    if mods & (LOCK | NDD | NF | REX2) != 0
        || f.is_evex_vector() != (mods & EVEX != 0)
        || w_in_long_mode(b) && f.g & 4 != 0 && p.mode != 64
        || mods & ZEROING != 0 && (mods & MASK == 0 || matches!(f.slots[0], Slot::Mask))
        || mods & MASK != 0 && matches!(b, 0x14..=0x17 | 0x20..=0x22 | 0x44 | 0xdc)
        || mods & BROADCAST != 0 && (!bcst(b) || scalar(b, f.g))
        || ctrl != 0 && b == 0x52 && f.g & 3 == 3
        || ctrl != 0
            && (ctrl != 5
                || mods & BROADCAST != 0
                || !sae(b, f.g)
                || f.size != 64 && !scalar(b, f.g))
    {
        return Err(Error::Invalid);
    }
    Ok(())
}
pub(super) fn check_memory(_f: Form, ops: &[Operand<'_>], mods: u64) -> Result<()> {
    evex::check_memory(ops, mods)
}
pub(super) const fn memory_size(f: Form, n: u8, mods: u64) -> u8 {
    let b = f.op as u8;
    if mods & BROADCAST != 0 || scalar(b, f.g) {
        if f.g & 3 != 1 {
            return 2;
        }
        return if matches!(b, 0xa | 0xb) || fma4(b) {
            if b & 1 != 0 { 8 } else { 4 }
        } else if f.g & 4 == 0 {
            4
        } else {
            8
        };
    }
    match b {
        0x14 | 0x20 => 1,
        0x15 => 2,
        0x17 | 0x21 => 4,
        0x1d => f.size / 2,
        _ => n,
    }
}
/// Read the physical byte after all addressing fields, including when its
/// source register precedes the ModRM operand in assembly order.
pub(super) fn tail(f: Form, i: &mut Instruction<'_>, byte: u8) {
    let b = f.op as u8;
    let slot = i.operands().len();
    if packed_register(f.op) {
        let high = (byte >> 4) & if i.profile.mode == 64 { 15 } else { 7 };
        i.operands[slot] = Register::field(high, f.size, true).operand();
        if swap(f) {
            i.operands.swap(2, 3);
        }
        if matches!(b, 0x48 | 0x49) {
            i.operands[4] = Operand::Imm(u64::from(byte & 15));
        }
    } else {
        i.operands[slot] = Operand::Imm(u64::from(byte));
    }
}

#[cfg(feature = "encode")]
pub(super) fn encode_tail(f: Form, i: &Instruction<'_>, count: &mut usize) -> Result<u8> {
    let b = f.op as u8;
    let immediate = |a| match a {
        Operand::Imm(v) => u8::try_from(v).map_err(|_| Error::Range),
        Operand::Signed(v) => i8::try_from(v).map(|v| v as u8).map_err(|_| Error::Range),
        _ => Err(Error::Operand),
    };
    if !packed_register(f.op) {
        let n = immediate(i.operands[*count])?;
        *count += 1;
        return Ok(n);
    }
    let Operand::Reg(id) = i.operands[if swap(f) { 2 } else { 3 }] else {
        return Err(Error::Operand);
    };
    let r = Register::from_id(id)?;
    if r.bits() != u16::from(f.size) * 8 || r.index() >= if i.profile.mode == 64 { 16 } else { 8 } {
        return Err(Error::Operand);
    }
    let mut value = r.index() << 4;
    *count += 1;
    if matches!(b, 0x48 | 0x49) {
        let control = immediate(i.operands[4])?;
        if control > 15 {
            return Err(Error::Range);
        }
        value |= control;
        *count += 1;
    }
    Ok(value)
}

pub(super) fn effects(i: &Instruction<'_>) -> Effects {
    let b = i.code as u8;
    let op = forms::key(i.code);
    if op == HRESET_OP {
        return Effects::default();
    }
    let mut e = Effects {
        reads: (1u8 << i.operands().len()) - 1,
        writes: 1,
        ..Effects::default()
    };
    if matches!(b, 0x60..=0x63) {
        e.writes = 0;
        e.written = CF | OF | SF | ZF;
        e.cleared = AF | PF;
        return e;
    }
    let accumulate = if op == 0xbdc {
        // Intel 319433-063 pp. 85-87. Pair choices 2 and 3 source
        // both A and B from the second vector, independent of DST.
        bfly_control(i).is_none_or(|control| control.pair_select < 2)
    } else if op < VEX {
        !matches!(b, 8 | 9 | 0x14..=0x17 | 0xdf)
    } else {
        matches!(b, 0x25 | 0x54 | 0x55 | 0xde)
    };
    let merge = i.modifiers & MASK != 0
        && i.modifiers & ZEROING == 0
        && matches!(i.operands[0],Operand::Reg(id) if Register::from_id(id).is_ok_and(|r|!r.is_opmask()));
    if !accumulate && !merge {
        e.reads &= !1;
    }
    e
}
