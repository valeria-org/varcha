//! Legacy and VEX map 0F forms with extra register classes, immediates,
//! mixed widths, ModRM selectors or other restrictions. The shared map1
//! module handles EVEX, while mmx handles the unprefixed 64-bit MM forms.
use super::*;
use forms::{Form, Slot};
#[cfg(feature = "encode")]
mod build;
#[cfg(feature = "encode")]
pub use build::Simd0f;

pub(super) const fn opcode(b: u8) -> bool {
    matches!(b, 0x12 | 0x13 | 0x16 | 0x17 | 0x2a..=0x2d | 0x50 | 0x63 | 0x6e | 0x71..=0x73 |
        0x78 | 0x79 | 0x7c..=0x7e | 0xae | 0xc2..=0xc6 | 0xd0 | 0xd6 | 0xd7 | 0xe7 | 0xf0 | 0xf7)
}
/// The 0x2xx / 0x3xx namespaces are shared. EVEX groups start at 8 on
/// these opcodes, and the 8-byte forms belong to MMX, except MOVNTI.
pub(super) const fn contains(op: u16, g: u8, size: u8) -> bool {
    op >= 0x200 && op <= 0x3ff && g < 8 && (size != 8 || op == 0x2c3) && opcode(op as u8)
}
pub(super) const fn applies(f: Form) -> bool {
    contains(f.op, f.g, f.size)
}

/// Recognize the forms implemented by `Simd0f`, excluding MMX and EVEX.
pub fn is_simd0f(i: &Instruction<'_>) -> bool {
    i.profile.target == Target::X86
        && contains(
            forms::key(i.code),
            ((i.code >> 10) & 15) as u8,
            ((i.code >> 14) & 15) as u8,
        )
}

// Operand-size W is retained on GPR mask transfers, PINSRW and PEXTRW
// to distinguish the r32/r64 spellings even where the high bits are unused.
const fn gpr_reg(b: u8) -> bool {
    matches!(b, 0x2c | 0x2d | 0x50 | 0xc3 | 0xc5 | 0xd7)
}
const fn gpr_rm(b: u8, pp: u8) -> bool {
    matches!(b, 0x2a | 0x6e | 0xc4) || b == 0x7e && pp == 1
}
const fn wide_capable(b: u8, pp: u8) -> bool {
    gpr_reg(b) || gpr_rm(b, pp)
}
const fn scalable(b: u8, pp: u8) -> bool {
    match b {
        0x12 | 0x16 => pp >= 2,
        0x2b | 0xc2 => pp < 2,
        _ => matches!(
            b,
            0x50 | 0x63 | 0x71..=0x73 | 0x7c | 0x7d | 0xc6 | 0xd0 | 0xd7 | 0xe7 | 0xf0
        ),
    }
}
const fn form_size(b: u8, g: u8, vl: u8) -> u8 {
    match b {
        0xae if g >= 5 => 1,
        0xae => 4,
        0xc3 if g & 4 != 0 => 8,
        0xc3 => 4,
        _ => vl,
    }
}
/// REX2 extends addresses and GPR fields. XMM registers retain four bits.
pub(super) fn extensions(b: u8, pp: u8, mr: u8, r: &mut u8, base: &mut u8) {
    if !gpr_reg(b) {
        *r &= 15;
    }
    if mr >= 0xc0 && !gpr_rm(b, pp) {
        *base &= 15;
    }
}

/// Return the group (pp plus effective W), size and opcode extension.
/// Fence aliases use the group for ModRM.reg and subop for the ignored
/// r/m selector, retaining their individual form identities.
pub(super) const fn fields(
    op: u16,
    pp: u8,
    w: bool,
    vl: u8,
    mr: u8,
    mode: u32,
) -> Result<(u8, u8, u8)> {
    let b = op as u8;
    let vex = op >= 0x300;
    let reg = (mr >> 3) & 7;
    let mut group = pp | (((w && mode == 64 && wide_capable(b, pp)) as u8) << 2);
    let subop = match b {
        0x71..=0x73 => reg,
        0x12 | 0x16 if pp == 0 && mr >= 0xc0 => 1,
        0x78 if pp == 1 && reg != 0 => return Err(Error::Invalid),
        0xae if pp != 0 => {
            return Err(if vex {
                Error::Invalid
            } else {
                Error::Unsupported
            });
        }
        0xae if !vex && mr >= 0xe8 => {
            group = reg;
            mr & 7
        }
        0xae if matches!(reg, 2 | 3) => reg,
        0xae => {
            return Err(if vex {
                Error::Invalid
            } else {
                Error::Unsupported
            });
        }
        _ => 0,
    };
    let lig = matches!(b, 0x2a | 0x2c | 0x2d) || b == 0xc2 && pp >= 2;
    if vl == 32 && !lig && !scalable(b, pp) {
        return Err(Error::Invalid);
    }
    Ok((group, form_size(b, group, if lig { 16 } else { vl }), subop))
}

pub(super) const fn fence(f: Form) -> bool {
    f.op == 0x2ae && f.g >= 5
}
#[cfg(feature = "encode")]
pub(super) fn fixed_reg(f: Form) -> Option<u8> {
    match (f.op, f.g) {
        (0x271..=0x273, _) if f.size == 16 => Some(f.subop),
        (0x278, 1) => Some(0),
        (0x2ae | 0x3ae, 0) => Some(f.subop),
        _ => None,
    }
}

pub(super) const fn needs_avx2(f: Form) -> bool {
    f.size == 32 && matches!(f.op, 0x363 | 0x371..=0x373 | 0x3d7)
}

pub(super) const fn available(f: Form, p: Profile, mods: u64) -> bool {
    if f.op >= 0x300 {
        return if needs_avx2(f) {
            p.options & AVX2 != 0
        } else {
            p.options & (AVX | AVX2) != 0
        };
    }
    if mods & REX2 != 0 && p.options & APX == 0 {
        return false;
    }
    match (f.op, f.g) {
        (0x278 | 0x279, _) | (0x22b, 2 | 3) => p.extensions & SSE4A != 0,
        (0x212 | 0x216, 2 | 3) | (0x27c | 0x27d | 0x2d0 | 0x2f0, _) => p.options & NO_SSE3 == 0,
        _ => true, // SSE and SSE2 are part of the baseline
    }
}

pub(super) const fn validate(f: Form, p: Profile, mods: u64) -> Result<()> {
    if mods & !(REX2 | ADDR_OVERRIDE | SEGMENT_MASK) != 0
        || mods & REX2 != 0 && (p.mode != 64 || f.op >= 0x300)
        || p.mode != 64 && f.g & 4 != 0 && !fence(f)
    {
        return Err(Error::Invalid);
    }
    Ok(())
}

pub(super) const fn memory_size(f: Form, register_size: u8) -> u8 {
    match (f.op as u8, f.g & 3) {
        (0x12 | 0x13 | 0x16 | 0x17, 0 | 1) | (0x7e, 2) | (0xd6, _) => 8,
        (0x12, 3) if f.size == 16 => 8,
        (0x2b..=0x2d | 0xc2, 2) => 4,
        (0x2b..=0x2d | 0xc2, 3) => 8,
        (0xc4, _) => 2,
        _ => register_size,
    }
}
/// Which of the first three operands are registers and which are memory.
#[derive(Clone, Copy)]
struct Kinds {
    reg: [bool; 3],
    mem: [bool; 3],
}

// Keep register-only and memory-only restrictions shared with compact
// selection, where the actual address and register numbers are deferred.
const fn valid_kind(f: Form, k: Kinds) -> bool {
    let vex = f.op >= 0x300;
    match (f.op as u8, f.g & 3) {
        (0x12 | 0x16, 0 | 1) if f.subop == 1 => k.reg[1 + vex as usize],
        (0x12 | 0x16, 0 | 1) => k.mem[1 + vex as usize],
        (0x13 | 0x17 | 0x2b | 0xc3 | 0xe7, _) => k.mem[0],
        (0x50 | 0xc5 | 0xd7, _) => k.reg[1],
        (0x71..=0x73, _) => k.reg[vex as usize],
        (0x78 | 0x79, _) => k.reg[0] && (f.op == 0x278 && f.g == 1 || k.reg[1]),
        (0xae, _) => fence(f) || k.mem[0],
        (0xf0, _) => k.mem[1],
        (0xf7, _) => k.reg[2],
        _ => true,
    }
}

pub(super) const fn valid_modrm(f: Form, register: bool) -> bool {
    let mut k = Kinds {
        reg: [false; 3],
        mem: [false; 3],
    };
    let mut n = 0;
    while n < 3 {
        let rm = matches!(f.slots[n], Slot::Rm(_));
        k.reg[n] = register && rm;
        k.mem[n] = !register && rm;
        n += 1;
    }
    valid_kind(f, k)
}

pub(super) fn check_memory(f: Form, args: &[Operand<'_>], mods: u64) -> Result<()> {
    let k = Kinds {
        reg: [0, 1, 2].map(|n| matches!(args.get(n), Some(Operand::Reg(_)))),
        mem: [0, 1, 2].map(|n| matches!(args.get(n), Some(Operand::Mem(_)))),
    };
    if !valid_kind(f, k)
        || args.iter().any(|op| matches!(op, Operand::Reg(165..=180)))
        || mods & ADDR_OVERRIDE != 0 && !args.iter().any(|op| matches!(op, Operand::Mem(_)))
    {
        return Err(Error::Invalid);
    }
    Ok(())
}

const fn pick(vex: bool, legacy: &'static str, modern: &'static str) -> &'static str {
    if vex { modern } else { legacy }
}

const fn pair(vex: bool, size: u8, rm: u8) -> [Slot; 3] {
    if vex {
        [Slot::Reg(size), Slot::VSource, Slot::Rm(rm)]
    } else {
        [Slot::Reg(size), Slot::Rm(rm), Slot::Empty]
    }
}

const fn literal(vex: bool, size: u8, rm: u8) -> [Slot; 3] {
    if vex {
        [Slot::Reg(size), Slot::VSource, Slot::Rm(rm)]
    } else {
        [Slot::Reg(size), Slot::Rm(rm), Slot::Unsigned(1)]
    }
}

pub(super) const fn form(op: u16, g: u8, size: u8, subop: u8) -> Result<Form> {
    use Slot::*;
    let vex = op >= 0x300;
    let b = op as u8;
    let pp = g & 3;
    if size != form_size(b, g, 16) && !(vex && size == 32 && scalable(b, pp))
        || g & 4 != 0 && !wide_capable(b, pp) && op != 0x2ae
        || subop != 0 && !matches!(b, 0x12 | 0x16 | 0x71..=0x73 | 0xae)
    {
        return Err(Error::Invalid);
    }
    let n = if g & 4 != 0 { 8 } else { 4 };
    let load = [Reg(size), Rm(size), Empty];
    let store = [Rm(size), Reg(size), Empty];
    let to_gp = [Reg(n), Rm(size), Empty];
    let (name, slots) = match (b, pp, subop) {
        (0x12, 0, 0) => (pick(vex, "movlps", "vmovlps"), pair(vex, size, 16)),
        (0x12, 0, 1) => (pick(vex, "movhlps", "vmovhlps"), pair(vex, size, 16)),
        (0x12, 1, 0) => (pick(vex, "movlpd", "vmovlpd"), pair(vex, size, 16)),
        (0x12, 2, 0) => (pick(vex, "movsldup", "vmovsldup"), load),
        (0x12, 3, 0) => (pick(vex, "movddup", "vmovddup"), load),
        (0x13, 0, 0) => (pick(vex, "movlps", "vmovlps"), store),
        (0x13, 1, 0) => (pick(vex, "movlpd", "vmovlpd"), store),
        (0x16, 0, 0) => (pick(vex, "movhps", "vmovhps"), pair(vex, size, 16)),
        (0x16, 0, 1) => (pick(vex, "movlhps", "vmovlhps"), pair(vex, size, 16)),
        (0x16, 1, 0) => (pick(vex, "movhpd", "vmovhpd"), pair(vex, size, 16)),
        (0x16, 2, 0) => (pick(vex, "movshdup", "vmovshdup"), load),
        (0x17, 0, 0) => (pick(vex, "movhps", "vmovhps"), store),
        (0x17, 1, 0) => (pick(vex, "movhpd", "vmovhpd"), store),
        (0x2a, 2, _) => (pick(vex, "cvtsi2ss", "vcvtsi2ss"), pair(vex, size, n)),
        (0x2a, 3, _) => (pick(vex, "cvtsi2sd", "vcvtsi2sd"), pair(vex, size, n)),
        (0x2b, 0, _) => (pick(vex, "movntps", "vmovntps"), store),
        (0x2b, 1, _) => (pick(vex, "movntpd", "vmovntpd"), store),
        (0x2b, 2, _) if !vex => ("movntss", store),
        (0x2b, 3, _) if !vex => ("movntsd", store),
        (0x2c, 2, _) => (pick(vex, "cvttss2si", "vcvttss2si"), to_gp),
        (0x2c, 3, _) => (pick(vex, "cvttsd2si", "vcvttsd2si"), to_gp),
        (0x2d, 2, _) => (pick(vex, "cvtss2si", "vcvtss2si"), to_gp),
        (0x2d, 3, _) => (pick(vex, "cvtsd2si", "vcvtsd2si"), to_gp),
        (0x50, 0, _) => (pick(vex, "movmskps", "vmovmskps"), to_gp),
        (0x50, 1, _) => (pick(vex, "movmskpd", "vmovmskpd"), to_gp),
        (0x63, 1, _) => (pick(vex, "packsswb", "vpacksswb"), pair(vex, size, size)),
        (0x6e, 1, _) => (
            if n == 4 {
                pick(vex, "movd", "vmovd")
            } else {
                pick(vex, "movq", "vmovq")
            },
            [Reg(16), Rm(n), Empty],
        ),
        (0x71..=0x73, 1, ext) => {
            let name = match (b, ext) {
                (0x71, 2) => pick(vex, "psrlw", "vpsrlw"),
                (0x71, 4) => pick(vex, "psraw", "vpsraw"),
                (0x71, 6) => pick(vex, "psllw", "vpsllw"),
                (0x72, 2) => pick(vex, "psrld", "vpsrld"),
                (0x72, 4) => pick(vex, "psrad", "vpsrad"),
                (0x72, 6) => pick(vex, "pslld", "vpslld"),
                (0x73, 2) => pick(vex, "psrlq", "vpsrlq"),
                (0x73, 3) => pick(vex, "psrldq", "vpsrldq"),
                (0x73, 6) => pick(vex, "psllq", "vpsllq"),
                (0x73, 7) => pick(vex, "pslldq", "vpslldq"),
                _ => return Err(Error::Invalid),
            };
            (
                name,
                if vex {
                    [VSource, Rm(size), Unsigned(1)]
                } else {
                    [Rm(size), Unsigned(1), Empty]
                },
            )
        }
        (0x78, 1, _) if !vex => ("extrq", [Rm(16), Unsigned(1), Unsigned(1)]),
        (0x78, 3, _) if !vex => ("insertq", [Reg(16), Rm(16), Unsigned(1)]),
        (0x79, 1, _) if !vex => ("extrq", load),
        (0x79, 3, _) if !vex => ("insertq", load),
        (0x7c, 1, _) => (pick(vex, "haddpd", "vhaddpd"), pair(vex, size, size)),
        (0x7c, 3, _) => (pick(vex, "haddps", "vhaddps"), pair(vex, size, size)),
        (0x7d, 1, _) => (pick(vex, "hsubpd", "vhsubpd"), pair(vex, size, size)),
        (0x7d, 3, _) => (pick(vex, "hsubps", "vhsubps"), pair(vex, size, size)),
        (0x7e, 1, _) => (
            if n == 4 {
                pick(vex, "movd", "vmovd")
            } else {
                pick(vex, "movq", "vmovq")
            },
            [Rm(n), Reg(16), Empty],
        ),
        (0x7e, 2, _) => (pick(vex, "movq", "vmovq"), load),
        (0xae, _, 2 | 3) if g == 0 => (
            if subop == 2 {
                pick(vex, "ldmxcsr", "vldmxcsr")
            } else {
                pick(vex, "stmxcsr", "vstmxcsr")
            },
            [Rm(4), Empty, Empty],
        ),
        (0xae, _, _) if !vex && g >= 5 => {
            (["lfence", "mfence", "sfence"][(g - 5) as usize], [Empty; 3])
        }
        (0xc2, 0, _) => (pick(vex, "cmpps", "vcmpps"), literal(vex, size, size)),
        (0xc2, 1, _) => (pick(vex, "cmppd", "vcmppd"), literal(vex, size, size)),
        (0xc2, 2, _) => (pick(vex, "cmpss", "vcmpss"), literal(vex, size, size)),
        (0xc2, 3, _) => (pick(vex, "cmpsd", "vcmpsd"), literal(vex, size, size)),
        (0xc3, 0, _) if !vex => ("movnti", [Rm(n), Reg(n), Empty]),
        (0xc4, 1, _) => (pick(vex, "pinsrw", "vpinsrw"), literal(vex, size, n)),
        (0xc5, 1, _) => (
            pick(vex, "pextrw", "vpextrw"),
            [Reg(n), Rm(16), Unsigned(1)],
        ),
        (0xc6, 0, _) => (pick(vex, "shufps", "vshufps"), literal(vex, size, size)),
        (0xc6, 1, _) => (pick(vex, "shufpd", "vshufpd"), literal(vex, size, size)),
        (0xd0, 1, _) => (pick(vex, "addsubpd", "vaddsubpd"), pair(vex, size, size)),
        (0xd0, 3, _) => (pick(vex, "addsubps", "vaddsubps"), pair(vex, size, size)),
        (0xd6, 1, _) => (pick(vex, "movq", "vmovq"), store),
        (0xd7, 1, _) => (pick(vex, "pmovmskb", "vpmovmskb"), to_gp),
        (0xe7, 1, _) => (pick(vex, "movntdq", "vmovntdq"), store),
        (0xf0, 3, _) => (pick(vex, "lddqu", "vlddqu"), load),
        (0xf7, 1, _) => (
            pick(vex, "maskmovdqu", "vmaskmovdqu"),
            [StringMem(7), Reg(16), Rm(16)],
        ),
        _ => return Err(Error::Invalid),
    };
    Ok(Form {
        op,
        g,
        size,
        subop,
        name,
        slots,
    })
}

pub(super) fn effects(i: &Instruction<'_>, op: u16, g: u8) -> Effects {
    let mut e = Effects::default();
    if matches!(op, 0x2ae | 0x3ae) {
        if g == 0 {
            if (i.code >> 27) & 7 == 2 {
                e.reads = 1;
            } else {
                e.writes = 1;
            }
        }
        return e;
    }
    e.writes = 1;
    e.reads = ((1u8 << i.operands().len()) - 1) & !1;
    // Legacy operations read the old destination, including INSERTQ's
    // unselected bits. VEX takes those bits from its explicit source.
    if matches!(
        op,
        0x22a | 0x263 | 0x271
            ..=0x273 | 0x278 | 0x279 | 0x27c | 0x27d | 0x2c2 | 0x2c4 | 0x2c6 | 0x2d0
    ) || matches!(op, 0x212 | 0x216) && g < 2
    {
        e.reads |= 1;
    }
    e
}
