//! Map-0F SSE and VEX. The form group is the mandatory prefix (pp).
use super::*;
use forms::{Form, Slot};

pub(super) const fn opcode(b: u8) -> bool {
    matches!(b,0x10|0x11|0x14|0x15|0x28|0x29|0x2e|0x2f|0x51..=0x62|0x64..=0x6d|0x6f|0x70|0x74..=0x77|0x7f|0xd1..=0xd5|0xd8..=0xe6|0xe8..=0xef|0xf1..=0xf6|0xf8..=0xfe)
}
/// Scalar floating-point forms use XMM registers even when VEX.L is set.
pub(super) fn scalar(op: u16, pp: u8) -> bool {
    if map1::contains(op) {
        return map1::scalar(op, pp);
    }
    if map2::contains(op, pp) {
        return map2::scalar(op);
    }
    if map56::contains(op) {
        return map56::scalar(op, pp);
    }
    if map3a::contains(op) {
        return map3a::scalar(op as u8, pp);
    }
    if map38::contains(op) {
        return map38::scalar(op as u8, pp);
    }
    scalar_0f(op as u8, pp)
}
#[inline]
pub(super) const fn scalar_0f(byte: u8, pp: u8) -> bool {
    matches!(byte, 0x2e | 0x2f)
        || pp >= 2 && matches!(byte, 0x10|0x11|0x51..=0x53|0x58..=0x5a|0x5c..=0x5f)
}
pub(super) const fn widens(b: u8, pp: u8) -> bool {
    matches!((b, pp), (0x5a, 0) | (0xe6, 2))
}
const fn shift(b: u8) -> bool {
    matches!(b,0xd1..=0xd3|0xe1|0xe2|0xf1..=0xf3)
}
#[inline]
pub(super) const fn is_vector(op: u16) -> bool {
    match op {
        0x200..=0x2ff => opcode(op as u8),
        0x300..=0x3ff => op == 0x363 || opcode(op as u8) || map1::contains(op),
        _ => map38::contains(op) || map3a::contains(op) || map56::contains(op),
    }
}
pub(super) const fn vex(op: u16) -> bool {
    map56::contains(op) || op & 0x100 != 0 && is_vector(op)
}
pub(super) fn avx2(op: u16, size: u8) -> bool {
    size == 32
        && !matches!(
            op as u8,
            0x10 | 0x11 | 0x14 | 0x15 | 0x28 | 0x29 | 0x51..=0x5f | 0x6f | 0x77 | 0x7f | 0xe6
        )
}
pub(super) fn form(op: u16, pp: u8, size: u8) -> Result<Form> {
    if avx10_aux::contains(op, pp) {
        return avx10_aux::form(op, pp, size);
    }
    if map56::contains(op) {
        return map56::form(op, pp, size);
    }
    if map3a::contains(op) {
        return map3a::form(op, pp, size);
    }
    if map38::contains(op) {
        return map38::form(op, pp, size);
    }
    form_0f(op, pp, size, vex(op))
}

/// Map and selector have already been classified. The compact path
/// can enter here directly for its restricted set of 0F opcodes.
pub(super) fn form_0f(op: u16, pp: u8, size: u8, v: bool) -> Result<Form> {
    // The width check is the only part that can depend on an opcode
    // family outside the compact 0F subset.
    if size != 16 && scalar(op, if v && pp >= 8 { pp & 3 } else { pp }) {
        return Err(Error::Operand);
    }
    recipe_0f(op, pp, size, v)
}

/// Shared selector and operand recipe. The caller has already checked
/// scalar width. Compact layout masks use the size-independent slots.
#[inline(always)]
pub(super) const fn recipe_0f(op: u16, pp: u8, size: u8, v: bool) -> Result<Form> {
    // Scalar move register forms have three operands. Their memory forms
    // reserve vvvv and use groups 4/5 for VEX, 6/7 for EVEX.
    if matches!(op, 0x310 | 0x311) && matches!(pp, 4..=7) && size == 16 {
        let mut f = match basic_recipe(op, 2 | (pp & 1), size, v) {
            Ok(f) => f,
            Err(e) => return Err(e),
        };
        f.g = pp;
        f.slots = if op == 0x310 {
            [Slot::Reg(16), Slot::Rm(16), Slot::Empty]
        } else {
            [Slot::Rm(16), Slot::Reg(16), Slot::Empty]
        };
        return Ok(f);
    }
    if v && pp >= 8 {
        return evex::form(op, pp, size);
    }
    if size != 16 && !(size == 32 && v) {
        return Err(Error::Operand);
    }
    basic_recipe(op, pp, size, v)
}
pub(super) fn recipe(op: u16, pp: u8, size: u8) -> Result<Form> {
    basic_recipe(op, pp, size, vex(op))
}

pub(super) const fn basic_recipe(op: u16, pp: u8, size: u8, v: bool) -> Result<Form> {
    use Slot::*;
    let b = op as u8;
    let names = match (b, pp) {
        (0x10 | 0x11, 0) => ["movups", "vmovups"],
        (0x10 | 0x11, 1) => ["movupd", "vmovupd"],
        (0x10 | 0x11, 2) => ["movss", "vmovss"],
        (0x10 | 0x11, 3) => ["movsd", "vmovsd"],
        (0x14, 0) => ["unpcklps", "vunpcklps"],
        (0x14, 1) => ["unpcklpd", "vunpcklpd"],
        (0x15, 0) => ["unpckhps", "vunpckhps"],
        (0x15, 1) => ["unpckhpd", "vunpckhpd"],
        (0x2e, 0) => ["ucomiss", "vucomiss"],
        (0x2e, 1) => ["ucomisd", "vucomisd"],
        (0x2f, 0) => ["comiss", "vcomiss"],
        (0x2f, 1) => ["comisd", "vcomisd"],
        (0x28 | 0x29, 0) => ["movaps", "vmovaps"],
        (0x28 | 0x29, 1) => ["movapd", "vmovapd"],
        (0x6f | 0x7f, 1) => ["movdqa", "vmovdqa"],
        (0x6f | 0x7f, 2) => ["movdqu", "vmovdqu"],
        (0x51, 0) => ["sqrtps", "vsqrtps"],
        (0x51, 1) => ["sqrtpd", "vsqrtpd"],
        (0x51, 2) => ["sqrtss", "vsqrtss"],
        (0x51, 3) => ["sqrtsd", "vsqrtsd"],
        (0x52, 0) => ["rsqrtps", "vrsqrtps"],
        (0x52, 2) => ["rsqrtss", "vrsqrtss"],
        (0x53, 0) => ["rcpps", "vrcpps"],
        (0x53, 2) => ["rcpss", "vrcpss"],
        (0x54, 0) => ["andps", "vandps"],
        (0x54, 1) => ["andpd", "vandpd"],
        (0x55, 0) => ["andnps", "vandnps"],
        (0x55, 1) => ["andnpd", "vandnpd"],
        (0x56, 0) => ["orps", "vorps"],
        (0x56, 1) => ["orpd", "vorpd"],
        (0x57, 0) => ["xorps", "vxorps"],
        (0x57, 1) => ["xorpd", "vxorpd"],
        (0x58, 0) => ["addps", "vaddps"],
        (0x58, 1) => ["addpd", "vaddpd"],
        (0x58, 2) => ["addss", "vaddss"],
        (0x58, 3) => ["addsd", "vaddsd"],
        (0x59, 0) => ["mulps", "vmulps"],
        (0x59, 1) => ["mulpd", "vmulpd"],
        (0x59, 2) => ["mulss", "vmulss"],
        (0x59, 3) => ["mulsd", "vmulsd"],
        (0x5a, 0) => ["cvtps2pd", "vcvtps2pd"],
        (0x5a, 1) => ["cvtpd2ps", "vcvtpd2ps"],
        (0x5a, 2) => ["cvtss2sd", "vcvtss2sd"],
        (0x5a, 3) => ["cvtsd2ss", "vcvtsd2ss"],
        (0x5b, 0) => ["cvtdq2ps", "vcvtdq2ps"],
        (0x5b, 1) => ["cvtps2dq", "vcvtps2dq"],
        (0x5b, 2) => ["cvttps2dq", "vcvttps2dq"],
        (0xe6, 1) => ["cvttpd2dq", "vcvttpd2dq"],
        (0xe6, 2) => ["cvtdq2pd", "vcvtdq2pd"],
        (0xe6, 3) => ["cvtpd2dq", "vcvtpd2dq"],
        (0x5c, 0) => ["subps", "vsubps"],
        (0x5c, 1) => ["subpd", "vsubpd"],
        (0x5c, 2) => ["subss", "vsubss"],
        (0x5c, 3) => ["subsd", "vsubsd"],
        (0x5d, 0) => ["minps", "vminps"],
        (0x5d, 1) => ["minpd", "vminpd"],
        (0x5d, 2) => ["minss", "vminss"],
        (0x5d, 3) => ["minsd", "vminsd"],
        (0x5e, 0) => ["divps", "vdivps"],
        (0x5e, 1) => ["divpd", "vdivpd"],
        (0x5e, 2) => ["divss", "vdivss"],
        (0x5e, 3) => ["divsd", "vdivsd"],
        (0x5f, 0) => ["maxps", "vmaxps"],
        (0x5f, 1) => ["maxpd", "vmaxpd"],
        (0x5f, 2) => ["maxss", "vmaxss"],
        (0x5f, 3) => ["maxsd", "vmaxsd"],
        (0x60, 1) => ["punpcklbw", "vpunpcklbw"],
        (0x61, 1) => ["punpcklwd", "vpunpcklwd"],
        (0x62, 1) => ["punpckldq", "vpunpckldq"],
        (0x64, 1) => ["pcmpgtb", "vpcmpgtb"],
        (0x65, 1) => ["pcmpgtw", "vpcmpgtw"],
        (0x66, 1) => ["pcmpgtd", "vpcmpgtd"],
        (0x67, 1) => ["packuswb", "vpackuswb"],
        (0x68, 1) => ["punpckhbw", "vpunpckhbw"],
        (0x69, 1) => ["punpckhwd", "vpunpckhwd"],
        (0x6a, 1) => ["punpckhdq", "vpunpckhdq"],
        (0x6b, 1) => ["packssdw", "vpackssdw"],
        (0x6c, 1) => ["punpcklqdq", "vpunpcklqdq"],
        (0x6d, 1) => ["punpckhqdq", "vpunpckhqdq"],
        (0x70, 1) => ["pshufd", "vpshufd"],
        (0x70, 2) => ["pshufhw", "vpshufhw"],
        (0x70, 3) => ["pshuflw", "vpshuflw"],
        (0x74, 1) => ["pcmpeqb", "vpcmpeqb"],
        (0x75, 1) => ["pcmpeqw", "vpcmpeqw"],
        (0x76, 1) => ["pcmpeqd", "vpcmpeqd"],
        (0x77, 0) if v => ["", if size == 16 { "vzeroupper" } else { "vzeroall" }],
        (0xd1, 1) => ["psrlw", "vpsrlw"],
        (0xd2, 1) => ["psrld", "vpsrld"],
        (0xd3, 1) => ["psrlq", "vpsrlq"],
        (0xd4, 1) => ["paddq", "vpaddq"],
        (0xd5, 1) => ["pmullw", "vpmullw"],
        (0xd8, 1) => ["psubusb", "vpsubusb"],
        (0xd9, 1) => ["psubusw", "vpsubusw"],
        (0xda, 1) => ["pminub", "vpminub"],
        (0xdb, 1) => ["pand", "vpand"],
        (0xdc, 1) => ["paddusb", "vpaddusb"],
        (0xdd, 1) => ["paddusw", "vpaddusw"],
        (0xde, 1) => ["pmaxub", "vpmaxub"],
        (0xdf, 1) => ["pandn", "vpandn"],
        (0xe0, 1) => ["pavgb", "vpavgb"],
        (0xe1, 1) => ["psraw", "vpsraw"],
        (0xe2, 1) => ["psrad", "vpsrad"],
        (0xe3, 1) => ["pavgw", "vpavgw"],
        (0xe4, 1) => ["pmulhuw", "vpmulhuw"],
        (0xe5, 1) => ["pmulhw", "vpmulhw"],
        (0xe8, 1) => ["psubsb", "vpsubsb"],
        (0xe9, 1) => ["psubsw", "vpsubsw"],
        (0xea, 1) => ["pminsw", "vpminsw"],
        (0xeb, 1) => ["por", "vpor"],
        (0xec, 1) => ["paddsb", "vpaddsb"],
        (0xed, 1) => ["paddsw", "vpaddsw"],
        (0xee, 1) => ["pmaxsw", "vpmaxsw"],
        (0xef, 1) => ["pxor", "vpxor"],
        (0xf1, 1) => ["psllw", "vpsllw"],
        (0xf2, 1) => ["pslld", "vpslld"],
        (0xf3, 1) => ["psllq", "vpsllq"],
        (0xf4, 1) => ["pmuludq", "vpmuludq"],
        (0xf5, 1) => ["pmaddwd", "vpmaddwd"],
        (0xf6, 1) => ["psadbw", "vpsadbw"],
        (0xf8, 1) => ["psubb", "vpsubb"],
        (0xf9, 1) => ["psubw", "vpsubw"],
        (0xfa, 1) => ["psubd", "vpsubd"],
        (0xfb, 1) => ["psubq", "vpsubq"],
        (0xfc, 1) => ["paddb", "vpaddb"],
        (0xfd, 1) => ["paddw", "vpaddw"],
        (0xfe, 1) => ["paddd", "vpaddd"],
        _ => return Err(Error::Unsupported),
    };
    let slots = match b {
        0x77 => [Empty; 3],
        0x10 if v && pp >= 2 => [Reg(16), VSource, Rm(16)],
        0x11 if v && pp >= 2 => [Rm(16), VSource, Reg(16)],
        0x11 | 0x29 | 0x7f => [Rm(size), Reg(size), Empty],
        0x70 => [Reg(size), Rm(size), Unsigned(1)],
        _ if widens(b, pp) => [Reg(size), Rm(16), Empty],
        0x5a if pp == 1 => [Reg(16), Rm(size), Empty],
        0xe6 => [Reg(16), Rm(size), Empty],
        0x5b => [Reg(size), Rm(size), Empty],
        0x10 | 0x28 | 0x2e | 0x2f | 0x6f => [Reg(size), Rm(size), Empty],
        0x51..=0x53 if pp < 2 => [Reg(size), Rm(size), Empty],
        _ if v && shift(b) => [Reg(size), VSource, Rm(16)],
        _ if v => [Reg(size), VSource, Rm(size)],
        _ => [Reg(size), Rm(size), Empty],
    };
    Ok(Form {
        op,
        g: pp,
        subop: 0,
        size,
        name: names[v as usize],
        slots,
    })
}
