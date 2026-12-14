//! Additional standard-width integer, PC-relative, memory and system forms.
//! Numeric codes are fixed selector fields, except for AUI whose selector
//! includes a tag bit to distinguish it from LUI. Use `standard_from_code`
//! to rebuild any decoded standard form with new typed operands.
use super::*;
pub(crate) mod memory;
mod system;
#[cfg(feature = "info")]
pub use crate::access::Access;
pub use memory::PcRelative;
pub use system::{Bank, register};

/// Static GPR and memory footprint of a decoded or constructed standard
/// instruction. Includes address-generation reads and the implicit link,
/// except that JALR and JALR.HB write only their explicit rd. Inspect
/// instruction modifiers for HI/LO and conditional or reservation semantics.
/// Floating point and privileged state use their separate operand banks.
#[cfg(feature = "info")]
pub fn effects(i: &Instruction<'_>) -> Option<Access> {
    if i.profile.target != Target::Mips || i.profile.options & (MICROMIPS | MIPS16) != 0 {
        return None;
    }
    let explicit_link = matches!(i.code, 9 | 0x409);
    let access = crate::access::explicit(i, explicit_link);
    Some(crate::access::finish(access))
}

pub(super) fn reservation(w: u32) -> bool {
    matches!(w & 63, 0x1e | 0x2e | 0x26 | 0x27 | 0x36 | 0x37)
}

fn conditional(i: &mut Instruction<'_>, w: u32) -> Result<()> {
    let r6 = i.profile.options & R6 != 0;
    let k = w >> 16 & 31;
    let rs = g(w >> 21);
    let code = w & 0xfc1f0000;
    match k {
        8..=12 | 14 if !r6 => {
            let name = match k {
                8 => "tgei",
                9 => "tgeiu",
                10 => "tlti",
                11 => "tltiu",
                12 => "teqi",
                _ => "tnei",
            };
            set(i, code, name, &[rs, Signed(sign(w, 16))], 1, 0);
            i.flow = Flow::Conditional;
        }
        16 | 17 if r6 && rs == Reg(0) => {
            if k == 16 {
                // No branch. The offset bits are ignored by the architecture.
                // They remain explicit when nonzero for byte-preserving edits.
                let raw = Imm((w & 65535).into());
                let ops = [raw];
                set(i, code, "nal", if raw == Imm(0) { &[] } else { &ops }, 0, 0);
            } else {
                let target = address(
                    i.profile,
                    i.ip.wrapping_add(4).wrapping_add_signed(sign(w, 16) * 4),
                );
                set(i, code, "bal", &[To(target)], 0, 0);
                i.flow = Flow::Call;
            }
            i.modifiers |= DELAYED | LINK;
        }
        16 | 17 if r6 => return Err(Error::Invalid),
        6 | 30 if r6 && i.profile.mode == 64 => {
            set(
                i,
                code,
                if k == 6 { "dahi" } else { "dati" },
                &[rs, rs, Imm((w & 65535).into())],
                2,
                1,
            );
        }
        23 if r6 && rs == Reg(0) => {
            set(i, code, "sigrie", &[Imm((w & 65535).into())], 0, 0);
            i.flow = Flow::Trap;
        }
        31 => memory::decode(i, w)?,
        _ => return Err(Error::Unsupported),
    }
    Ok(())
}

pub(super) fn decode(i: &mut Instruction<'_>, w: u32) -> Result<()> {
    let p = i.profile;
    let r6 = p.options & R6 != 0;
    let wide = p.mode == 64;
    let (rs, rt, rd) = (g(w >> 21), g(w >> 16), g(w >> 11));
    let special = w & 0xfc0007ff;
    let major = w >> 26;
    let counts = ["clz", "clo", "dclz", "dclo"];
    match major {
        0 if r6
            && (0x50..=0x53).contains(&special)
            && rt == Reg(0)
            && (special & 2 == 0 || wide) =>
        {
            set(i, special, counts[(special & 3) as usize], &[rd, rs], 2, 1);
        }
        0 if r6 && matches!(special, 0x35 | 0x37) => {
            set(
                i,
                special,
                if special == 0x35 { "seleqz" } else { "selnez" },
                &[rd, rs, rt],
                6,
                1,
            );
        }
        0 if r6 && (special & 0x73f == 5 || wide && special & 0x73f == 0x15) => {
            let shift = 1 + (w >> 6 & 3);
            set(
                i,
                special & 0x73f,
                if special & 16 == 0 { "lsa" } else { "dlsa" },
                &[rd, rs, rt, Imm(shift.into())],
                6,
                1,
            );
        }
        0 if r6 && w & 63 == 14 => debug_break(i, w),
        28 if !r6 && w & 63 == 63 => debug_break(i, w),
        28 if !r6
            && matches!(special & 0x7ff, 0x20 | 0x21 | 0x24 | 0x25)
            && (special & 4 == 0 || wide) =>
        {
            let idx = (special & 1) | (special & 4) >> 1;
            let fields = [rd, rs, rt];
            let n = if rd == rt {
                2
            } else {
                i.modifiers |= UNPREDICTABLE;
                3
            };
            set(i, special, counts[idx as usize], &fields[..n], 2, 1);
        }
        28 if !r6 && matches!(w & 65535, 0 | 1 | 4 | 5) => {
            let name = match special & 7 {
                0 => "madd",
                1 => "maddu",
                4 => "msub",
                _ => "msubu",
            };
            set(i, special, name, &[rs, rt], 3, 0);
            i.modifiers |= READ_HI | READ_LO | WRITE_HI | WRITE_LO;
        }
        1 => return conditional(i, w),
        15 | 29 if r6 && rs != Reg(0) && (major == 15 || wide) => {
            let (code, name) = if major == 15 {
                (0x3c000001, "aui")
            } else {
                (0x74000000, "daui")
            };
            set(i, code, name, &[rt, rs, Imm((w & 65535).into())], 2, 1);
        }
        29 if r6 && wide => return Err(Error::Invalid), // DAUI rs=0
        16 | 18 => return system::decode(i, w),
        31 if w & 63 == 0x3b && rs == Reg(0) && w & 0x600 == 0 && (r6 || w & 0x1c0 == 0) => {
            set(
                i,
                0x7c00003b,
                "rdhwr",
                &[rt, Bank::Hardware.field(w >> 11), Imm((w >> 6 & 7).into())],
                2,
                1,
            );
        }
        31 if matches!(w & 63, 0x20 | 0x24) => {
            let double = w & 4 != 0;
            if double && !wide {
                return Err(Error::Unsupported);
            }
            let mask = if double { 7 } else { 3 };
            let shift = w >> 6 & 31;
            if r6 && shift & !mask == 8 {
                set(
                    i,
                    special & !(mask << 6),
                    if double { "dalign" } else { "align" },
                    &[rd, rs, rt, Imm((shift & mask).into())],
                    6,
                    1,
                );
            } else {
                if rs != Reg(0) {
                    return Err(Error::Unsupported);
                }
                let name = match (double, shift) {
                    (false, 0) if r6 => "bitswap",
                    (true, 0) if r6 => "dbitswap",
                    (false, 2) => "wsbh",
                    (true, 2) => "dsbh",
                    (true, 5) => "dshd",
                    (false, 16) => "seb",
                    (false, 24) => "seh",
                    _ => return Err(Error::Unsupported),
                };
                set(i, special, name, &[rd, rt], 2, 1);
            }
        }
        59 if r6 => return memory::pc(i, w),
        _ => return memory::decode(i, w),
    }
    Ok(())
}
fn debug_break(i: &mut Instruction<'_>, w: u32) {
    set(
        i,
        w & 0xfc00003f,
        "sdbbp",
        &[Imm((w >> 6 & 0xfffff).into())],
        0,
        0,
    );
    i.flow = Flow::Trap;
}

#[cfg(feature = "encode")]
pub(super) fn encode(i: &Instruction<'_>, ip: u64) -> Result<u32> {
    use encoder::{r, rel, s, u};
    let [a, b, c, d, ..] = i.operands;
    let code = i.code;
    let rrr = || -> Result<u32> { Ok(r(a)? << 11 | r(b)? << 21 | r(c)? << 16) };
    let bits = match code {
        0x50..=0x53 => r(a)? << 11 | r(b)? << 21,
        0x35 | 0x37 => rrr()?,
        5 | 0x15 => {
            let shift = u(d, 3)?;
            if !(1..=4).contains(&shift) {
                return Err(Error::Range);
            }
            rrr()? | (shift - 1) << 6
        }
        0xe | 0x7000003f => u(a, 20)? << 6,
        0x70000020 | 0x70000021 | 0x70000024 | 0x70000025 => {
            r(a)? << 11 | r(a)? << 16 | r(b)? << 21
        }
        0x70000000 | 0x70000001 | 0x70000004 | 0x70000005 => r(a)? << 21 | r(b)? << 16,
        0x04080000..=0x040c0000 | 0x040e0000 => r(a)? << 21 | s(b, 16)?,
        0x04100000 if a == Operand::None => 0,
        0x04100000 | 0x04170000 => u(a, 16)?,
        0x04110000 => rel(i.profile, a, ip, 4, 16)?,
        0x04060000 | 0x041e0000 => r(a)? << 21 | u(c, 16)?,
        0x3c000001 | 0x74000000 => return Ok((code & !1) | r(a)? << 16 | r(b)? << 21 | u(c, 16)?),
        0x7c00003b => r(a)? << 16 | Bank::Hardware.index(b)? << 11 | u(c, 3)? << 6,
        0x7c000220 | 0x7c000224 => rrr()? | u(d, if code & 4 == 0 { 2 } else { 3 })? << 6,
        0x7c000020 | 0x7c000024 | 0x7c0000a0 | 0x7c0000a4 | 0x7c000164 | 0x7c000420
        | 0x7c000620 => r(a)? << 11 | r(b)? << 16,
        _ if matches!(code >> 26, 16 | 18) => return system::encode(i, ip),
        _ => return memory::encode(i, ip),
    };
    Ok(code | bits)
}
