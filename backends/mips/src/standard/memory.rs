use super::*;

/// Release 6 PCREL result forms. Discriminants are the standard form codes.
/// In microMIPS the builder selects the corresponding halfword-stream encoding,
/// including the distinct pre-R6 ADDIUPC with its compact register field.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum PcRelative {
    /// Add immediate to PC (`addiupc`).
    Addiupc = 0xec000000,
    /// Load signed word PC-relative (`lwpc`).
    Lwpc = 0xec080000,
    /// Load unsigned word PC-relative (`lwupc`, MIPS64 R6).
    Lwupc = 0xec100000,
    /// Load doubleword PC-relative (`ldpc`, MIPS64 R6).
    Ldpc = 0xec180000,
    /// Add shifted immediate to PC (`auipc`).
    Auipc = 0xec1e0000,
    /// Add shifted immediate to aligned PC (`aluipc`).
    Aluipc = 0xec1f0000,
}
use PcRelative::*;
impl PcRelative {
    fn parse(w: u32) -> Result<Self> {
        match w >> 16 & 31 {
            0..=7 => Ok(Addiupc),
            8..=15 => Ok(Lwpc),
            16..=23 => Ok(Lwupc),
            24..=27 => Ok(Ldpc),
            30 => Ok(Auipc),
            31 => Ok(Aluipc),
            _ => Err(Error::Invalid), // PCREL 11100 and 11101, Table A.16.
        }
    }
    fn fields(self, ip: u64, micro: bool) -> (u64, u32, i64) {
        match self {
            Addiupc | Lwpc => (if micro { ip & !3 } else { ip }, 19, 4),
            // MD00594 6.05 p.307 explicitly uses PC + (offset << 2) for
            // LWUPC. Both the description and operation differ from LWPC.
            Lwupc => (ip, 19, 4),
            Ldpc => (ip & !7, 18, 8),
            Auipc => (ip, 16, 65536),
            Aluipc => (ip & !65535, 16, 65536),
        }
    }
    fn operand(self, t: u64) -> Operand<'static> {
        match self {
            Lwpc | Lwupc | Ldpc => Mem(Memory {
                target: Some(t),
                width: if self == Ldpc { 64 } else { 32 },
                ..Memory::default()
            }),
            _ => To(t),
        }
    }
    /// Build a PC-relative materialization or load from an absolute data
    /// address. The address must be representable from this instruction's IP.
    #[cfg(feature = "asm")]
    pub fn build(self, p: Profile, ip: u64, rt: u8, target: u64) -> Result<Instruction<'static>> {
        let operands = [Reg(rt.into()), self.operand(target)];
        if p.options & MICROMIPS == 0 {
            standard_from_code(p, ip, self as u32, &operands)
        } else if self == Addiupc || p.options & R6 != 0 {
            micro::from_code(p, ip, 0x78000000 | (self as u32 & 0x1fffff), &operands)
        } else {
            Err(Error::Unsupported)
        }
    }
}
pub(crate) fn pc(i: &mut Instruction<'_>, w: u32) -> Result<()> {
    let kind = PcRelative::parse(w)?;
    if matches!(kind, Lwupc | Ldpc) && i.profile.mode != 64 {
        return Err(Error::Unsupported);
    }
    let name = match kind {
        Addiupc => "addiupc",
        Lwpc => "lwpc",
        Lwupc => "lwupc",
        Ldpc => "ldpc",
        Auipc => "auipc",
        Aluipc => "aluipc",
    };
    let (base, bits, scale) = kind.fields(i.ip, i.profile.options & MICROMIPS != 0);
    let t = address(i.profile, base.wrapping_add_signed(sign(w, bits) * scale));
    let src = kind.operand(t);
    set(
        i,
        w & 0xfc000000 | (kind as u32 & 0x1fffff),
        name,
        &[g(w >> 21), src],
        if matches!(src, Mem(_)) { 2 } else { 0 },
        1,
    );
    Ok(())
}

#[derive(Clone, Copy)]
enum Transfer {
    Load,
    Store,
    MergeLoad,
    MergeStore,
    Hint,
}
use Transfer::*;
fn transfer(p: Profile, code: u32) -> Result<(&'static str, Transfer, u16)> {
    let wide = p.mode == 64;
    let r6 = p.options & R6 != 0;
    Ok(match code {
        0x68000000 if !r6 && wide => ("ldl", MergeLoad, 64),
        0x6c000000 if !r6 && wide => ("ldr", MergeLoad, 64),
        0x88000000 if !r6 => ("lwl", MergeLoad, 32),
        0x98000000 if !r6 => ("lwr", MergeLoad, 32),
        0xa8000000 if !r6 => ("swl", MergeStore, 32),
        0xb8000000 if !r6 => ("swr", MergeStore, 32),
        0xb0000000 if !r6 && wide => ("sdl", MergeStore, 64),
        0xb4000000 if !r6 && wide => ("sdr", MergeStore, 64),
        0xcc000000 if !r6 => ("pref", Hint, 0),
        0xbc000000 if !r6 => ("cache", Hint, 0),
        0x7c000035 if r6 => ("pref", Hint, 0),
        0x7c000025 if r6 => ("cache", Hint, 0),
        0x7c000019 if !r6 => ("lwle", MergeLoad, 32),
        0x7c00001a if !r6 => ("lwre", MergeLoad, 32),
        0x7c000021 if !r6 => ("swle", MergeStore, 32),
        0x7c000022 if !r6 => ("swre", MergeStore, 32),
        0x7c00001b => ("cachee", Hint, 0),
        0x7c000023 => ("prefe", Hint, 0),
        0x7c000028 => ("lbue", Load, 8),
        0x7c000029 => ("lhue", Load, 16),
        0x7c00002c => ("lbe", Load, 8),
        0x7c00002d => ("lhe", Load, 16),
        0x7c00002f => ("lwe", Load, 32),
        0x7c00001c => ("sbe", Store, 8),
        0x7c00001d => ("she", Store, 16),
        0x7c00001f => ("swe", Store, 32),
        _ => return Err(Error::Unsupported),
    })
}

pub(super) fn decode(i: &mut Instruction<'_>, w: u32) -> Result<()> {
    let major = w >> 26;
    let base = (w >> 21 & 31) as u16;
    let displacement = if major == 31 {
        sign(w >> 7, 9)
    } else {
        sign(w, 16)
    };
    let mut m = Memory {
        base,
        displacement,
        ..Memory::default()
    };
    if major == 1 {
        set(i, 0x041f0000, "synci", &[Mem(m)], 1, 0);
        return Ok(());
    }
    if matches!(major, 50 | 54 | 58 | 62) && i.profile.options & R6 == 0 {
        return system::cop2_memory(i, w);
    }
    let code = if major == 31 {
        w & 0xfc00007f
    } else {
        w & 0xfc000000
    };
    let (name, op, width) = transfer(i.profile, code)?;
    m.width = width;
    if major == 31 && !matches!(code & 127, 0x25 | 0x35) {
        i.available = i.profile.options & EVA != 0;
    }
    if matches!(op, MergeLoad | MergeStore) {
        i.modifiers |= PARTIAL;
    }
    let (rt, reads, writes) = match op {
        Load => (g(w >> 16), 2, 1),
        MergeLoad => (g(w >> 16), 3, 1),
        Store | MergeStore => (g(w >> 16), 1, 2),
        Hint => (Imm((w >> 16 & 31).into()), 2, 0),
    };
    set(i, code, name, &[rt, Mem(m)], reads, writes);
    Ok(())
}

#[cfg(feature = "encode")]
pub(crate) fn encode(i: &Instruction<'_>, ip: u64) -> Result<u32> {
    use encoder::{r, signed, target, u};
    let [a, b, ..] = i.operands;
    let code = i.code;
    let major = code >> 26;
    if major == 59 || major == 30 && i.profile.options & MICROMIPS != 0 {
        let form = PcRelative::parse(code)?;
        let (base, bits, scale) = form.fields(ip, i.profile.options & MICROMIPS != 0);
        let dest = match b {
            Mem(Memory {
                target: Some(t), ..
            }) => To(t),
            _ => b,
        };
        let d = target(i.profile, dest)?.wrapping_sub(base);
        let d = if i.profile.mode == 32 {
            d as i32 as i64
        } else {
            d as i64
        };
        if d % scale != 0 {
            return Err(Error::Alignment);
        }
        return Ok(code | r(a)? << 21 | signed(d / scale, bits)?);
    }
    if code == 0x041f0000 {
        let Mem(m) = a else {
            return Err(Error::Operand);
        };
        return Ok(code | r(Reg(m.base))? << 21 | signed(m.displacement, 16)?);
    }
    let Mem(m) = b else {
        return Err(Error::Operand);
    };
    let field = if matches!(major, 50 | 54 | 58 | 62) {
        Bank::Cop2.index(a)?
    } else if matches!(transfer(i.profile, code)?.1, Hint) {
        u(a, 5)?
    } else {
        r(a)?
    };
    let offset = if major == 31 {
        signed(m.displacement, 9)? << 7
    } else {
        signed(m.displacement, 16)?
    };
    Ok(code | r(Reg(m.base))? << 21 | field << 16 | offset)
}
