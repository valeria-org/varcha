//! VMOV/VDUP, register lists, base-relative and PC-relative transfers.
use super::*;

/// VFP floating-point system register.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum System {
    /// Floating-point System ID Register (`FPSID`).
    Fpsid = 0,
    /// Floating-point Status and Control Register (`FPSCR`).
    Fpscr = 1,
    /// Media and VFP Feature Register 2 (`MVFR2`).
    Mvfr2 = 5,
    /// Media and VFP Feature Register 1 (`MVFR1`).
    Mvfr1 = 6,
    /// Media and VFP Feature Register 0 (`MVFR0`).
    Mvfr0 = 7,
    /// Floating-point Exception Control Register (`FPEXC`).
    Fpexc = 8,
}
impl System {
    /// Resolve a VFP system register from its 4-bit encoding.
    pub fn from_selector(n: u8) -> Option<Self> {
        Some(match n {
            0 => Self::Fpsid,
            1 => Self::Fpscr,
            5 => Self::Mvfr2,
            6 => Self::Mvfr1,
            7 => Self::Mvfr0,
            8 => Self::Fpexc,
            _ => return None,
        })
    }
    /// Architectural register name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Fpsid => "fpsid",
            Self::Fpscr => "fpscr",
            Self::Mvfr2 => "mvfr2",
            Self::Mvfr1 => "mvfr1",
            Self::Mvfr0 => "mvfr0",
            Self::Fpexc => "fpexc",
        }
    }
    /// Use the register selector as the explicit Index operand.
    pub fn op(self, to_core: bool) -> Result<Op> {
        if !to_core && matches!(self, Self::Mvfr0 | Self::Mvfr1 | Self::Mvfr2) {
            return Err(Error::Operand);
        }
        Ok(Op(0xeee00a10
            | (self as u32) << 16
            | u32::from(to_core) << 20))
    }
}
impl Precision {
    /// Single-register VLDR or VSTR. A literal uses base 15 and an absolute
    /// target. Displacement is in bytes for nonliteral transfers.
    pub const fn transfer(self, load: bool) -> Op {
        Op(0xed000000 | self.field() | (load as u32) << 20)
    }
    /// VLDM/VSTM or the original padded doubleword transfer format.
    /// Operands are the address, the first FP register and a count.
    pub fn multiple(
        self,
        load: bool,
        decrement_before: bool,
        writeback: bool,
        padded: bool,
    ) -> Result<Op> {
        if self == F16 || padded && self != F64 || decrement_before && !writeback {
            return Err(Error::Operand);
        }
        let base = if decrement_before {
            0xed200000
        } else {
            0xec800000 | u32::from(writeback) << 21
        };
        Ok(Op(base
            | self.field()
            | u32::from(load) << 20
            | u32::from(padded)))
    }
    /// One core register for F16/F32, two for F64.
    pub const fn core(self, to_core: bool) -> Op {
        Op((if matches!(self, F64) {
            0xec400010
        } else {
            0xee000010
        }) | self.field()
            | (to_core as u32) << 20)
    }
}

impl Op {
    /// VMOV between two consecutive S registers and two core registers.
    pub const fn singles(to_core: bool) -> Self {
        Self(0xec400a10 | (to_core as u32) << 20)
    }
    /// VMOV to or from a D lane. The final operand holds the lane index.
    /// A signed or unsigned extension applies only to narrow core reads.
    pub fn lane(to_core: bool, unsigned: bool, bits: u8) -> Result<Self> {
        if unsigned && (!to_core || bits == 32) {
            return Err(Error::Operand);
        }
        let size = match bits {
            8 => 0x400000,
            16 => 0x20,
            32 => 0,
            _ => return Err(Error::Range),
        };
        Ok(Self(
            0xee000b10 | u32::from(to_core) << 20 | u32::from(unsigned) << 23 | size,
        ))
    }
    /// VDUP from one core register into a D or Q register.
    pub fn duplicate(q: bool, bits: u8) -> Result<Self> {
        let size = match bits {
            8 => 0x400000,
            16 => 0x20,
            32 => 0,
            _ => return Err(Error::Range),
        };
        Ok(Self(0xee800b10 | u32::from(q) << 21 | size))
    }
}

pub(super) fn form(w: u32, p: Precision) -> Option<Form> {
    let load = w & 0x100000 != 0;
    let base = w >> 24;
    if base == 0xee {
        if p == F32 && w & 0x00e0_00ff == 0x00e0_0010 {
            let reg = System::from_selector((w >> 16 & 15) as u8)?;
            let op = reg.op(load).ok()?;
            return Some(Form::new(
                op.0,
                p,
                Control,
                if load { "vmrs" } else { "vmsr" },
            ));
        }
        if p != F64 {
            if w & 0x00e0_007f != 0x10 {
                return None;
            }
            let mut f = Form::new(p.core(load).0, p, Core, "vmov");
            if p == F16 {
                f.suffix[0] = "f16";
            }
            return Some(f);
        }
        let size = if w & 0x400000 != 0 {
            8
        } else if w & 0x20 != 0 {
            16
        } else if w & 0x40 == 0 {
            32
        } else {
            return None;
        };
        let u = w & 0x800000 != 0;
        let mut f = if u && !load {
            let op = Op::duplicate(w & 0x200000 != 0, size).ok()?;
            if w & !0x000f_f080 != op.0 {
                return None;
            }
            Form::new(op.0, p, Duplicate(size), "vdup")
        } else {
            Form::new(Op::lane(load, u, size).ok()?.0, p, Lane(size), "vmov")
        };
        f.suffix[0] = match (size, load, u) {
            (8, true, false) => "s8",
            (8, true, true) => "u8",
            (8, _, _) => "8",
            (16, true, false) => "s16",
            (16, true, true) => "u16",
            (16, _, _) => "16",
            _ => "32",
        };
        return Some(f);
    }
    if base == 0xec && w & 0x00e0_00d0 == 0x0040_0010 && p != F16 {
        return Some(Form::new(w & !0x000f_f02f, p, Pair, "vmov"));
    }
    if base == 0xed && w & 0x0020_0000 == 0 {
        let mut f = Form::new(
            p.transfer(load).0,
            p,
            Single,
            if load { "vldr" } else { "vstr" },
        );
        if p == F16 {
            f.suffix[0] = "16";
        }
        return Some(f);
    }
    let db = base == 0xed;
    let wb = w & 0x200000 != 0;
    if db == (w & 0x800000 != 0) {
        return None;
    }
    let pad = p == F64 && w & 1 != 0;
    let op = p.multiple(load, db, wb, pad).ok()?;
    let name = match (pad, load, db) {
        (false, false, false) => "vstmia",
        (false, false, true) => "vstmdb",
        (false, true, false) => "vldmia",
        (false, true, true) => "vldmdb",
        (true, false, false) => "fstmiax",
        (true, false, true) => "fstmdbx",
        (true, true, false) => "fldmiax",
        (true, true, true) => "fldmdbx",
    };
    Some(Form::new(op.0, p, List, name))
}

pub(crate) fn pc(p: Profile, ip: u64) -> u32 {
    (ip as u32).wrapping_add(if p.mode == 32 { 8 } else { 4 }) & !3
}
pub(super) fn unpack(i: &mut Instruction<'_>, w: u32, code: u32, f: Form) -> Result<()> {
    let rt = (w >> 12 & 15) as u16;
    let rn = (w >> 16 & 15) as u16;
    let p = f.precision;
    let load = w & 0x100000 != 0;
    let core = Reg(rt);
    let transfer = |i: &mut Instruction<'_>, reg| {
        if load {
            set(i, code, f.name, &[core, reg], 2, 1)
        } else {
            set(i, code, f.name, &[reg, core], 2, 1)
        }
    };
    // Keep constrained Rt=PC visible for the MVE transfer decoder.
    let mve = i.profile.options & MVE != 0 && matches!(f.shape, Lane(_) | Duplicate(_));
    if rt == 15 && !mve && !matches!(f.shape, Control | Single | List) {
        return Err(Error::Invalid);
    }
    match f.shape {
        Core => transfer(i, p.operand(w, 16, 7)),
        Pair => {
            if rn == 15 || load && rt == rn {
                return Err(Error::Invalid);
            }
            let index = p.num(w, 0, 5);
            let reg = p.view().op(index);
            if p == F64 {
                if load {
                    set(i, code, f.name, &[core, Reg(rn), reg], 4, 3);
                } else {
                    set(i, code, f.name, &[reg, core, Reg(rn)], 6, 1);
                }
            } else {
                if index == 31 {
                    return Err(Error::Invalid);
                }
                let next = FpView::S.op(index + 1);
                if load {
                    set(i, code, f.name, &[core, Reg(rn), reg, next], 12, 3);
                } else {
                    set(i, code, f.name, &[reg, next, core, Reg(rn)], 12, 3);
                }
            }
        }
        Control => {
            let reg = Operand::Index(rn.into());
            let fpscr = rn == 1;
            let flags = FPSCR_NZCV
                | FPSCR_CONTROL
                | FPSCR_EXCEPTIONS
                | if i.profile.options & M_PROFILE == 0 {
                    neon::FPSCR_QC
                } else {
                    0
                };
            if rt == 15 {
                if !load || !fpscr {
                    return Err(Error::Invalid);
                }
                set(i, code, f.name, &[Reg(APSR_NZCV), reg], 2, 1);
                i.effects.read |= FPSCR_NZCV;
                i.effects.written |= NZCV;
            } else {
                transfer(i, reg);
                // VMSR FPSID is ignored at privileged levels.
                if rn == 0 && !load {
                    i.effects.reads = 0;
                    i.effects.writes = 0;
                }
                if fpscr {
                    if load {
                        i.effects.read |= flags;
                    } else {
                        i.effects.written |= flags;
                    }
                }
            }
        }
        Lane(bits) => {
            let mut index = w >> 21 & 1;
            if bits == 16 {
                index = index << 1 | w >> 6 & 1;
            }
            if bits == 8 {
                index = index << 2 | w >> 5 & 3;
            }
            let d = p.num(w, 16, 7);
            let reg = if i.profile.options & MVE != 0 {
                index += (d & 1) * (64 / u32::from(bits));
                Reg(160 + (d / 2) as u16)
            } else {
                p.view().op(d)
            };
            transfer(i, reg);
            if !load {
                i.effects.reads |= 1;
            }
            i.operands[2] = Imm(index.into());
        }
        Duplicate(_) => {
            let d = p.num(w, 16, 7);
            let reg = if w & 0x200000 != 0 {
                if d & 1 != 0 {
                    return Err(Error::Invalid);
                }
                Reg(160 + (d / 2) as u16)
            } else {
                p.view().op(d)
            };
            transfer(i, reg);
        }
        Single => {
            let mut mem = memory(rn, 0, p.bits());
            let scale = if p == F16 { 2 } else { 4 };
            let offset = (w & 255) as i32 * scale * if w & 0x800000 != 0 { 1 } else { -1 };
            if rn == 15 {
                if !load && i.profile.mode == 16 {
                    return Err(Error::Invalid);
                }
                mem.target = Some(u64::from(pc(i.profile, i.ip).wrapping_add_signed(offset)));
            } else {
                mem.displacement = i64::from(offset);
            }
            set(
                i,
                code,
                f.name,
                &[p.operand(w, 12, 22), Mem(mem)],
                if load { 2 } else { 1 },
                if load { 1 } else { 2 },
            );
        }
        List => {
            let wb = w & 0x200000 != 0;
            if rn == 15 && (wb || i.profile.mode != 32) {
                return Err(Error::Invalid);
            }
            let first = p.num(w, 12, 22);
            let words = w & 255;
            let count = words >> u32::from(p == F64);
            let end = first + count;
            if count == 0 || end > 32 || p == F64 && (count > 16 || words & 1 != 0 && end > 16) {
                return Err(Error::Invalid);
            }
            let offset = if w & 0x1000000 != 0 {
                -4 * i64::from(words)
            } else {
                0
            };
            // Legacy F{ST,LD}M*X advances over a final padding word,
            // but only the registers themselves are transferred.
            let mut mem = memory(rn, offset, count as u16 * p.bits());
            if rn == 15 {
                mem.target = Some(pc(i.profile, i.ip).into());
            }
            if wb {
                i.modifiers |= WRITEBACK;
            }
            set(
                i,
                code,
                f.name,
                &[Mem(mem), p.view().op(first), Imm(count.into())],
                if load { 1 } else { 2 },
                if load { 2 } else { 1 },
            );
        }
        _ => return Err(Error::Invalid),
    }
    Ok(())
}

// Preserve the original sign bit at zero displacement. A freshly built
// instruction with no source bytes uses positive zero.
#[cfg(any(feature = "format", feature = "encode"))]
pub(crate) fn negative_zero(i: &Instruction<'_>) -> bool {
    let byte = if i.profile.options & BIG_ENDIAN != 0 {
        1
    } else if i.profile.mode == 16 {
        0
    } else {
        2
    };
    i.bytes.get(byte).is_some_and(|b| b & 128 == 0)
}
