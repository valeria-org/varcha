use super::*;

/// Register namespaces outside GPRs and COP1. Standard and microMIPS
/// share the IDs. Only the standard format has an extra Impl immediate.
/// For implementation-defined COP2 selectors this identifies bits 15..11.
/// The trailing immediate retains the other eleven bits of Impl.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u16)]
pub enum Bank {
    /// Hardware registers accessed via `rdhwr`.
    Hardware = 168,
    /// Coprocessor 0 system control registers.
    Cop0 = 200,
    /// Coprocessor 2 data registers.
    Cop2 = 232,
    /// Coprocessor 2 control registers.
    Cop2Control = 264,
    /// Shadow register set accessed via `rdpgpr`/`wrpgpr`.
    Shadow = 296,
    /// Coprocessor 2 condition-code flags.
    Cop2Condition = 328,
}
use Bank::*;
impl Bank {
    /// Encode a register number in its bank. The condition bank has
    /// eight entries. Each of the other banks has thirty-two.
    pub fn id(self, n: u8) -> Result<u16> {
        if n >= if self == Cop2Condition { 8 } else { 32 } {
            return Err(Error::Operand);
        }
        Ok(self as u16 + u16::from(n))
    }
    pub(crate) fn field(self, n: u32) -> Operand<'static> {
        Reg(self as u16 + (n & if self == Cop2Condition { 7 } else { 31 }) as u16)
    }
    #[cfg(feature = "encode")]
    pub(crate) fn index(self, o: Operand<'_>) -> Result<u32> {
        if let Reg(id) = o
            && let Some((bank, n)) = register(id)
            && bank == self
        {
            return Ok(n.into());
        }
        Err(Error::Operand)
    }
}
/// Decode one of the register IDs returned by [Bank::id].
pub fn register(id: u16) -> Option<(Bank, u8)> {
    let bank = match id {
        168..=199 => Hardware,
        200..=231 => Cop0,
        232..=263 => Cop2,
        264..=295 => Cop2Control,
        296..=327 => Shadow,
        328..=335 => Cop2Condition,
        _ => return None,
    };
    Some((bank, (id - bank as u16) as u8))
}

fn cop0(i: &mut Instruction<'_>, w: u32) -> Result<()> {
    let rt = g(w >> 16);
    let r6 = i.profile.options & R6 != 0;
    let wide = i.profile.mode == 64;
    let group = w >> 21 & 31;
    if matches!(group, 0 | 2 | 4 | 6) || (wide && matches!(group, 1 | 5)) {
        if w & 0x7f8 != 0 {
            return Err(Error::Unsupported);
        }
        let name = match group {
            0 => "mfc0",
            1 => "dmfc0",
            2 => "mfhc0",
            4 => "mtc0",
            6 => "mthc0",
            _ => "dmtc0",
        };
        if matches!(group, 2 | 6) {
            i.available = i.profile.options & XPA != 0;
        }
        let (reads, writes) = match group {
            0..=2 => (2, 1),
            6 => (3, 2),
            _ => (1, 2),
        };
        set(
            i,
            w & 0xffe00000,
            name,
            &[rt, Cop0.field(w >> 11), Imm((w & 7).into())],
            reads,
            writes,
        );
    } else if w & 0xffe007ff == 0x41400000 {
        set(
            i,
            0x41400000,
            "rdpgpr",
            &[g(w >> 11), Shadow.field(w >> 16)],
            2,
            1,
        );
    } else if w & 0xffe007ff == 0x41c00000 {
        set(i, 0x41c00000, "wrpgpr", &[Shadow.field(w >> 11), rt], 2, 1);
    } else if group == 11 {
        let name = match w & 65535 {
            0x6000 => "di",
            0x6020 => "ei",
            0x0004 if r6 => "evp",
            0x0024 if r6 => "dvp",
            _ => return Err(Error::Unsupported),
        };
        set(i, w & 0xffe0ffff, name, &[rt], 0, 1);
    } else if w & 0xfe00003f == 0x42000020 {
        set(
            i,
            0x42000020,
            "wait",
            &[Imm((w >> 6 & 0x7ffff).into())],
            0,
            0,
        );
    } else {
        let name = match w {
            0x42000001 => "tlbr",
            0x42000002 => "tlbwi",
            0x42000003 | 0x42000004 => {
                i.available = r6 || i.profile.options & TLBINV != 0;
                if w & 7 == 3 { "tlbinv" } else { "tlbinvf" }
            }
            0x42000006 => "tlbwr",
            0x42000008 => "tlbp",
            0x42000018 => "eret",
            0x42000058 => {
                i.available = r6 || i.profile.options & LLB != 0;
                "eretnc"
            }
            0x4200001f => "deret",
            _ => return Err(Error::Unsupported),
        };
        if w & 0x18 == 0x18 {
            i.flow = Flow::Return;
        }
        set(i, w, name, &[], 0, 0);
    }
    Ok(())
}

pub(super) fn cop2_memory(i: &mut Instruction<'_>, w: u32) -> Result<()> {
    let r6 = i.profile.options & R6 != 0;
    let (code, base, displacement) = if r6 {
        (w & 0xffe00000, w >> 11 & 31, sign(w, 11))
    } else {
        (w & 0xfc000000, w >> 21 & 31, sign(w, 16))
    };
    let (name, width, load) = match code {
        0xc8000000 | 0x49400000 => ("lwc2", 32, true),
        0xd8000000 | 0x49c00000 => ("ldc2", 64, true),
        0xe8000000 | 0x49600000 => ("swc2", 32, false),
        0xf8000000 | 0x49e00000 => ("sdc2", 64, false),
        _ => return Err(Error::Unsupported),
    };
    let m = Memory {
        width,
        base: base as u16,
        displacement,
        ..Memory::default()
    };
    i.available = i.profile.options & COP2 != 0;
    let (reads, writes) = if load { (2, 1) } else { (1, 2) };
    set(i, code, name, &[Cop2.field(w >> 16), Mem(m)], reads, writes);
    Ok(())
}

pub(super) fn decode(i: &mut Instruction<'_>, w: u32) -> Result<()> {
    if w >> 26 == 16 {
        return cop0(i, w);
    }
    let group = w >> 21 & 31;
    let r6 = i.profile.options & R6 != 0;
    i.available = i.profile.options & COP2 != 0;
    let code = w & 0xffe00000;
    match group {
        0..=7 => {
            if matches!(group, 1 | 5) && i.profile.mode != 64 {
                return Err(Error::Unsupported);
            }
            let bank = if group & 3 == 2 { Cop2Control } else { Cop2 };
            let names = [
                "mfc2", "dmfc2", "cfc2", "mfhc2", "mtc2", "dmtc2", "ctc2", "mthc2",
            ];
            // MTHC2 merges the new high word with the previous low word.
            let (reads, writes) = match group {
                0..=3 => (2, 1),
                7 => (3, 2),
                _ => (1, 2),
            };
            set(
                i,
                code,
                names[group as usize],
                &[g(w >> 16), bank.field(w >> 11), Imm((w & 2047).into())],
                reads,
                writes,
            );
        }
        8 | 9 | 13 if (group == 8) != r6 => {
            let target = To(address(
                i.profile,
                i.ip.wrapping_add(4).wrapping_add_signed(sign(w, 16) * 4),
            ));
            let (code, name, src) = if r6 {
                (
                    code,
                    if group == 9 { "bc2eqz" } else { "bc2nez" },
                    Cop2.field(w >> 16),
                )
            } else {
                let k = w >> 16 & 3;
                if k >= 2 {
                    i.modifiers |= LIKELY;
                }
                (
                    w & 0xffe30000,
                    ["bc2f", "bc2t", "bc2fl", "bc2tl"][k as usize],
                    Cop2Condition.field(w >> 18),
                )
            };
            set(i, code, name, &[src, target], 1, 0);
            i.flow = Flow::Conditional;
            i.modifiers |= DELAYED;
        }
        10 | 11 | 14 | 15 if r6 => return cop2_memory(i, w),
        16..=31 => set(i, 0x4a000000, "cop2", &[Imm((w & 0x01ffffff).into())], 0, 0),
        _ => return Err(Error::Unsupported),
    }
    Ok(())
}
#[cfg(feature = "encode")]
pub(super) fn encode(i: &Instruction<'_>, ip: u64) -> Result<u32> {
    use encoder::{r, rel, signed, u};
    let [a, b, c, ..] = i.operands;
    let code = i.code;
    let bits = match code {
        0x40000000 | 0x40200000 | 0x40800000 | 0x40a00000 | 0x40400000 | 0x40c00000 => {
            r(a)? << 16 | Cop0.index(b)? << 11 | u(c, 3)?
        }
        0x41400000 => r(a)? << 11 | Shadow.index(b)? << 16,
        0x41c00000 => Shadow.index(a)? << 11 | r(b)? << 16,
        0x41606000 | 0x41606020 | 0x41600004 | 0x41600024 => r(a)? << 16,
        0x42000020 => u(a, 19)? << 6,
        0x42000001 | 0x42000002 | 0x42000003 | 0x42000004 | 0x42000006 | 0x42000008
        | 0x42000018 | 0x42000058 | 0x4200001f => 0,
        0x48000000..=0x48e00000 => {
            let bank = if code >> 21 & 3 == 2 {
                Cop2Control
            } else {
                Cop2
            };
            r(a)? << 16 | bank.index(b)? << 11 | u(c, 11)?
        }
        0x49000000..=0x49030000 => Cop2Condition.index(a)? << 18 | rel(i.profile, b, ip, 4, 16)?,
        0x49200000 | 0x49a00000 => Cop2.index(a)? << 16 | rel(i.profile, b, ip, 4, 16)?,
        0x49400000 | 0x49600000 | 0x49c00000 | 0x49e00000 => {
            let Mem(m) = b else {
                return Err(Error::Operand);
            };
            Cop2.index(a)? << 16 | r(Reg(m.base))? << 11 | signed(m.displacement, 11)?
        }
        0x4a000000 => u(a, 25)?,
        _ => return Err(Error::Unsupported),
    };
    Ok(code | bits)
}
