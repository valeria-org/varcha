//! Standard EVEX maps 5 and 6. FP16 widening and narrowing conversions use
//! the encoded width of the wider side, even when the small side fits in XMM.
use super::*;
use forms::{Form, Slot};

pub(super) const M5: u16 = 0xe00;
pub(super) const M6: u16 = 0xf00;
pub(super) const fn contains(op: u16) -> bool {
    op >= M5 && op < 0x1000
}
fn fma(op: u16) -> bool {
    matches!(op,0xf96..=0xf9f | 0xfa6..=0xfaf | 0xfb6..=0xfbf)
}
pub(super) fn complex(op: u16) -> bool {
    matches!(op, 0xf56 | 0xf57 | 0xfd6 | 0xfd7)
}
fn compare(op: u16) -> bool {
    matches!(op, 0xe2e | 0xe2f)
}
pub(super) const fn gpr_rm(op: u16, pp: u8) -> bool {
    op == 0xe2a || matches!(op, 0xe6e | 0xe7e) && pp == 1 || op == 0xe7b && pp == 2
}
pub(super) fn gpr_reg(op: u16, pp: u8) -> bool {
    satcvtds::scalar(op, pp) || matches!(op, 0xe2c | 0xe2d | 0xe78 | 0xe79) && pp == 2
}
fn has_gpr(op: u16, g: u8) -> bool {
    gpr_rm(op, g & 3) || gpr_reg(op, g & 3)
}
pub(super) fn group(op: u16, pp: u8, w: bool, register: bool, mode: u32) -> u8 {
    let mem_move = matches!(op, 0xe10 | 0xe11) && !register;
    let wide = w && (mode == 64 || !has_gpr(op, pp));
    pp | (u8::from(wide) << 2) | (u8::from(mem_move) << 3)
}

pub(super) fn scalar(op: u16, g: u8) -> bool {
    match op {
        _ if satcvtds::contains(op) => satcvtds::scalar(op, g),
        0xe10
        | 0xe11
        | 0xe2a
        | 0xe2c..=0xe2f
        | 0xe6e
        | 0xe7e
        | 0xf2d
        | 0xf43
        | 0xf4d
        | 0xf4f
        | 0xf57
        | 0xfd7 => true,
        0xe1d | 0xf13 => g & 3 == 0,
        0xe51 | 0xe58..=0xe5a | 0xe5c..=0xe5f | 0xe78 | 0xe79 | 0xe7b => g & 3 >= 2,
        _ => fma(op) && op & 15 >= 9 && op & 1 != 0,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Exceptions {
    None,
    Sae,
    Round,
}
fn exceptions(op: u16, g: u8) -> Exceptions {
    if bf16::contains(op, g) || avx10::version3(op, g) {
        return Exceptions::None;
    }
    match (op, g & 3) {
        _ if satcvtds::contains(op) => Exceptions::Sae,
        (0xf80 | 0xf81, 0) => Exceptions::None,
        (0xe18 | 0xe1b | 0xe1e | 0xe74, _) | (0xe68..=0xe6b, 3) => Exceptions::None,
        (0xe68 | 0xe6a, 0 | 1) => Exceptions::Sae,
        (0xe10 | 0xe11 | 0xe6e | 0xe6f | 0xe7e | 0xf4c..=0xf4f, _) => Exceptions::None,
        (0xe2c | 0xe2e | 0xe2f | 0xe5d | 0xe5f | 0xe78 | 0xe7c | 0xf13 | 0xf42 | 0xf43, _)
        | (0xe5a, 0 | 2)
        | (0xe5b, 2)
        | (0xe7a, 1) => Exceptions::Sae,
        _ => Exceptions::Round,
    }
}

/// EVEX.b on the register form of VCVTTBF162IBS and VCVTTBF162IUBS. XED's
/// pinned patterns admit it and fix the length at 512 bits, but Intel
/// 361050-004 chapter 12 gives these conversions no rounding or SAE, and
/// LLVM rejects it, as for VCVTBF162IBS. The reader keeps the structural
/// ZMM record unavailable and strict decoding rejects it.
pub(super) fn reserved_sae(op: u16, g: u8, p2: u8, register: bool) -> bool {
    register && p2 & 0x10 != 0 && matches!(op, 0xe68 | 0xe6a) && g == 3
}

pub(super) fn length(op: u16, g: u8, p2: u8, register: bool, mods: &mut u64) -> Result<u8> {
    let ll = (p2 >> 5) & 3;
    if matches!(op, 0xe2e | 0xe2f) && g == 2 && ll != 0 {
        return Err(Error::Invalid);
    }
    if p2 & 0x10 != 0 {
        if register {
            // XED fixes the truncating BF16 register form at 512 bits
            // for b=1 without exposing rounding or SAE. See reserved_sae.
            if matches!(op, 0xe68 | 0xe6a) && g == 3 {
                return Ok(64);
            }
            let rc = match exceptions(op, g) {
                Exceptions::None => return Err(Error::Invalid),
                Exceptions::Sae => 5,
                Exceptions::Round => ll + 1,
            };
            *mods |= u64::from(rc) << 21;
            return Ok(if scalar(op, g) { 16 } else { 64 });
        }
        *mods |= BROADCAST;
    }
    if ll == 3 || ll != 0 && matches!(op, 0xe6e | 0xe7e) {
        return Err(Error::Invalid);
    }
    Ok(if scalar(op, g) { 16 } else { 16 << ll })
}

const FMA_NAMES: [[&str; 10]; 3] = [
    [
        "vfmaddsub132ph",
        "vfmsubadd132ph",
        "vfmadd132ph",
        "vfmadd132sh",
        "vfmsub132ph",
        "vfmsub132sh",
        "vfnmadd132ph",
        "vfnmadd132sh",
        "vfnmsub132ph",
        "vfnmsub132sh",
    ],
    [
        "vfmaddsub213ph",
        "vfmsubadd213ph",
        "vfmadd213ph",
        "vfmadd213sh",
        "vfmsub213ph",
        "vfmsub213sh",
        "vfnmadd213ph",
        "vfnmadd213sh",
        "vfnmsub213ph",
        "vfnmsub213sh",
    ],
    [
        "vfmaddsub231ph",
        "vfmsubadd231ph",
        "vfmadd231ph",
        "vfmadd231sh",
        "vfmsub231ph",
        "vfmsub231sh",
        "vfnmadd231ph",
        "vfnmadd231sh",
        "vfnmsub231ph",
        "vfnmsub231sh",
    ],
];

pub(super) fn form(op: u16, g: u8, size: u8) -> Result<Form> {
    use Slot::*;
    if !matches!(size, 16 | 32 | 64) || scalar(op, g) && size != 16 {
        return Err(Error::Operand);
    }
    if satcvtds::contains(op) {
        return satcvtds::form(op, g, size);
    }
    if let Some(f) = avx10::convert::form(op, g, size) {
        return Ok(f);
    }
    if let Some(f) = avx10::interleave::form(op, g, size) {
        return Ok(f);
    }
    if let Some(f) = avx10::int4::form(op, g, size) {
        return Ok(f);
    }
    if let Some(f) = bf16::form(op, g, size) {
        return Ok(f);
    }
    let gpr = if g & 4 == 0 { 4 } else { 8 };
    let full = [Reg(size), VSource, Rm(size)];
    let unary = [Reg(size), Rm(size), Empty];
    let widen2 = [Reg(size), Rm((size / 2).max(16)), Empty];
    let narrow2 = [Reg((size / 2).max(16)), Rm(size), Empty];
    let widen4 = [Reg(size), Rm(16), Empty];
    let narrow4 = [Reg(16), Rm(size), Empty];
    let (name, slots) = match (op, g) {
        (0xe6f, 3) => ("vmovrsb", unary),
        (0xe6f, 7) => ("vmovrsw", unary),
        (0xe6f, 2) => ("vmovrsd", unary),
        (0xe6f, 6) => ("vmovrsq", unary),
        (0xe10, 2) => ("vmovsh", full),
        (0xe11, 2) => ("vmovsh", [Rm(16), VSource, Reg(16)]),
        (0xe10, 10) => ("vmovsh", unary),
        (0xe11, 10) => ("vmovsh", [Rm(16), Reg(16), Empty]),
        (0xe1d, 0) => ("vcvtss2sh", full),
        (0xe1d, 1) => ("vcvtps2phx", narrow2),
        (0xe2a | 0xe7b, 2 | 6) => (
            if op == 0xe2a {
                "vcvtsi2sh"
            } else {
                "vcvtusi2sh"
            },
            [Reg(16), VSource, Rm(gpr)],
        ),
        (0xe2c | 0xe2d | 0xe78 | 0xe79, 2 | 6) => {
            let name = match op {
                0xe2c => "vcvttsh2si",
                0xe2d => "vcvtsh2si",
                0xe78 => "vcvttsh2usi",
                _ => "vcvtsh2usi",
            };
            (name, [Reg(gpr), Rm(16), Empty])
        }
        (0xe2e, 0) => ("vucomish", unary),
        (0xe2f, 0) => ("vcomish", unary),
        (0xe2e, 2) => ("vucomxsh", unary),
        (0xe2f, 2) => ("vcomxsh", unary),
        (0xe51, 0) => ("vsqrtph", unary),
        (0xe51, 2) => ("vsqrtsh", full),
        (0xe58, 0) => ("vaddph", full),
        (0xe58, 2) => ("vaddsh", full),
        (0xe59, 0) => ("vmulph", full),
        (0xe59, 2) => ("vmulsh", full),
        (0xe5a, 0) => ("vcvtph2pd", widen4),
        (0xe5a, 5) => ("vcvtpd2ph", narrow4),
        (0xe5a, 2) => ("vcvtsh2sd", full),
        (0xe5a, 7) => ("vcvtsd2sh", full),
        (0xe5b, 0) => ("vcvtdq2ph", narrow2),
        (0xe5b, 4) => ("vcvtqq2ph", narrow4),
        (0xe5b, 1) => ("vcvtph2dq", widen2),
        (0xe5b, 2) => ("vcvttph2dq", widen2),
        (0xe5c, 0) => ("vsubph", full),
        (0xe5c, 2) => ("vsubsh", full),
        (0xe5d, 0) => ("vminph", full),
        (0xe5d, 2) => ("vminsh", full),
        (0xe5e, 0) => ("vdivph", full),
        (0xe5e, 2) => ("vdivsh", full),
        (0xe5f, 0) => ("vmaxph", full),
        (0xe5f, 2) => ("vmaxsh", full),
        (0xe6e, 1 | 5) => ("vmovw", [Reg(16), Rm(gpr), Empty]),
        (0xe7e, 1 | 5) => ("vmovw", [Rm(gpr), Reg(16), Empty]),
        (0xe6e, 2) => ("vmovw", unary),
        (0xe7e, 2) => ("vmovw", [Rm(16), Reg(16), Empty]),
        (0xe78, 0) => ("vcvttph2udq", widen2),
        (0xe78, 1) => ("vcvttph2uqq", widen4),
        (0xe79, 0) => ("vcvtph2udq", widen2),
        (0xe79, 1) => ("vcvtph2uqq", widen4),
        (0xe7a, 1) => ("vcvttph2qq", widen4),
        (0xe7a, 3) => ("vcvtudq2ph", narrow2),
        (0xe7a, 7) => ("vcvtuqq2ph", narrow4),
        (0xe7b, 1) => ("vcvtph2qq", widen4),
        (0xe7c, 0) => ("vcvttph2uw", unary),
        (0xe7c, 1) => ("vcvttph2w", unary),
        (0xe7d, 0) => ("vcvtph2uw", unary),
        (0xe7d, 1) => ("vcvtph2w", unary),
        (0xe7d, 2) => ("vcvtw2ph", unary),
        (0xe7d, 3) => ("vcvtuw2ph", unary),
        (0xf13, 0) => ("vcvtsh2ss", full),
        (0xf13, 1) => ("vcvtph2psx", widen2),
        (0xf2c, 1) => ("vscalefph", full),
        (0xf2d, 1) => ("vscalefsh", full),
        (0xf42, 1) => ("vgetexpph", unary),
        (0xf43, 1) => ("vgetexpsh", full),
        (0xf4c, 1) => ("vrcpph", unary),
        (0xf4d, 1) => ("vrcpsh", full),
        (0xf4e, 1) => ("vrsqrtph", unary),
        (0xf4f, 1) => ("vrsqrtsh", full),
        (0xf80, 0) if size != 16 => ("vbmacor16x16x16", full),
        (0xf80, 4) if size != 16 => ("vbmacxor16x16x16", full),
        (0xf81, 0) => ("vbitrev", unary),
        (0xf56, 2) => ("vfmaddcph", full),
        (0xf56, 3) => ("vfcmaddcph", full),
        (0xf57, 2) => ("vfmaddcsh", full),
        (0xf57, 3) => ("vfcmaddcsh", full),
        (0xfd6, 2) => ("vfmulcph", full),
        (0xfd6, 3) => ("vfcmulcph", full),
        (0xfd7, 2) => ("vfmulcsh", full),
        (0xfd7, 3) => ("vfcmulcsh", full),
        (_, 1) if fma(op) => {
            let order = usize::from((op - 0xf90) >> 4);
            let variant = usize::from((op & 15) - 6);
            (FMA_NAMES[order][variant], full)
        }
        _ => return Err(Error::Unsupported),
    };
    Ok(Form {
        op,
        g,
        size,
        name,
        slots,
        subop: 0,
    })
}
pub(super) fn requires(f: Form) -> u64 {
    if bf16::contains(f.op, f.g) {
        return 0;
    }
    if f.op == 0xe6f {
        return MOVRS;
    }
    AVX512F
        | AVX512FP16
        | if f.size != 64 && !scalar(f.op, f.g) {
            AVX512VL
        } else {
            0
        }
}
/// Number of output bytes per input byte for a widening packed conversion.
pub(super) fn widening(op: u16, g: u8) -> u8 {
    match (op, g) {
        _ if satcvtds::contains(op) => satcvtds::widening(g),
        (0xe1e, 3) | (0xe1f, 3 | 7) => 2,
        (0xe5a, 0) | (0xe78..=0xe7b, 1) => 4,
        (0xe5b, 1 | 2) | (0xe78 | 0xe79, 0) | (0xf13, 1) => 2,
        _ => 1,
    }
}
pub(super) fn memory_size(f: Form, mods: u64) -> u8 {
    if satcvtds::contains(f.op) {
        return satcvtds::memory_size(f, mods);
    }
    if scalar(f.op, f.g) || mods & BROADCAST != 0 {
        return match (f.op, f.g) {
            (0xe68..=0xe6b, 1) => 4,
            (0xe1d, _) | (0xe2a | 0xe7b, 2) | (0xe5b, 0) | (0xe7a, 3) => 4,
            (0xe5a, 5 | 7) | (0xe2a | 0xe7b, 6) | (0xe5b, 4) | (0xe7a, 7) => 8,
            _ if complex(f.op) => 4,
            _ => 2,
        };
    }
    f.size / widening(f.op, f.g)
}
pub(super) fn validate(f: Form, p: Profile, mods: u64) -> Result<()> {
    let rc = evex::rc(mods);
    let scalar = scalar(f.op, f.g);
    let gp = has_gpr(f.op, f.g);
    if mods & EVEX == 0
        || mods & (NDD | NF | REX2 | LOCK) != 0
        || gp && p.mode != 64 && f.g & 4 != 0
        || f.op == 0xe6f && (p.mode != 64 || mods & BROADCAST != 0)
        || (matches!(f.op, 0xe1e | 0xe1f | 0xf80 | 0xf81) || avx10::interleave::contains(f.op, f.g))
            && mods & BROADCAST != 0
        || mods & MASK != 0 && (f.op == 0xf80 || avx10::int4::contains(f.op, f.g))
        || mods & ZEROING != 0 && mods & MASK == 0
        || mods & MASK != 0 && (gp || compare(f.op) || matches!(f.op, 0xe6e | 0xe7e))
        || mods & BROADCAST != 0 && (scalar || rc != 0)
        || rc != 0
            && (!scalar && f.size != 64
                || match exceptions(f.op, f.g) {
                    Exceptions::None => true,
                    Exceptions::Sae => rc != 5,
                    Exceptions::Round => rc > 4,
                })
    {
        return Err(Error::Invalid);
    }
    Ok(())
}
pub(super) fn overlap(op: u16, ops: &[Operand<'_>]) -> bool {
    complex(op) && matches!(ops, [dst,a,b] if dst == a || dst == b)
}
pub(super) fn check_memory(f: Form, ops: &[Operand<'_>], mods: u64) -> Result<()> {
    evex::check_memory(ops, mods)?;
    let memory = ops.iter().any(|a| matches!(a, Operand::Mem(_)));
    if f.op == 0xe6f && !memory {
        return Err(Error::Invalid);
    }
    if matches!(f.op, 0xe10 | 0xe11) && memory != (f.g & 8 != 0) {
        return Err(Error::Operand);
    }
    // A complex operation cannot overwrite either input while producing
    // the real and imaginary halves of one result. Sources may alias.
    if overlap(f.op, ops) {
        return Err(Error::Invalid);
    }
    Ok(())
}

pub(super) fn effects(i: &Instruction<'_>) -> Effects {
    let op = forms::key(i.code);
    let mut effects = Effects {
        reads: (1u8 << i.operands().len()) - 1,
        writes: 1,
        ..Effects::default()
    };
    if compare(op) {
        effects.writes = 0;
        effects.written = CF | PF | ZF;
        effects.cleared = OF | AF | SF;
        return effects;
    }
    let merge = i.modifiers & MASK != 0
        && i.modifiers & ZEROING == 0
        && matches!(i.operands[0], Operand::Reg(_));
    if !merge && !fma(op) && !matches!(op, 0xf56 | 0xf57 | 0xf80) {
        effects.reads &= !1;
    }
    effects
}
