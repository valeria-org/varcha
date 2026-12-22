//! MIPS32 MIPS16e, MD00076 revision 2.50. Addresses are byte addresses
//! without the ISA bit. The first halfword is always fetched first.
use super::*;
pub mod e2;
mod frame;
pub use frame::Frame;
#[cfg(feature = "format")]
pub(super) use frame::render as render_frame;
#[cfg(feature = "encode")]
mod encode;
#[cfg(feature = "encode")]
pub(super) use encode::pack;
#[cfg(feature = "asm")]
pub use encode::{Branch, assemble, branch, from_code, jump, register_jump, stack, with_slot};
#[cfg(feature = "info")]
mod info;
#[cfg(feature = "info")]
pub use info::{Access, access};

const EXT: u32 = 0xf000_0000;

/// Encoding identities. Short opcodes occupy the low halfword. EXTEND
/// contributes 0xf000 in the high halfword. JAL and JALX have their own
/// two-halfword formats and do not accept EXTEND.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u32)]
pub enum Form {
    /// MIPS16e `AddiuSp` instruction template.
    AddiuSp = 0,
    /// MIPS16e `AddiuPc` instruction template.
    AddiuPc = 0x0800,
    /// MIPS16e `B` instruction template.
    B = 0x1000,
    /// MIPS16e `Jal` instruction template.
    Jal = 0x1800_0000,
    /// MIPS16e `Jalx` instruction template.
    Jalx = 0x1c00_0000,
    /// MIPS16e `Beqz` instruction template.
    Beqz = 0x2000,
    /// MIPS16e `Bnez` instruction template.
    Bnez = 0x2800,
    /// MIPS16e `Sll` instruction template.
    Sll = 0x3000,
    /// MIPS16e `Srl` instruction template.
    Srl = 0x3002,
    /// MIPS16e `Sra` instruction template.
    Sra = 0x3003,
    /// MIPS16e `Addiu3` instruction template.
    Addiu3 = 0x4000,
    /// MIPS16e `Addiu` instruction template.
    Addiu = 0x4800,
    /// MIPS16e `Slti` instruction template.
    Slti = 0x5000,
    /// MIPS16e `Sltiu` instruction template.
    Sltiu = 0x5800,
    /// MIPS16e `Bteqz` instruction template.
    Bteqz = 0x6000,
    /// MIPS16e `Btnez` instruction template.
    Btnez = 0x6100,
    /// MIPS16e `SwRa` instruction template.
    SwRa = 0x6200,
    /// MIPS16e `AdjustSp` instruction template.
    AdjustSp = 0x6300,
    /// MIPS16e `Restore` instruction template.
    Restore = 0x6400,
    /// MIPS16e `Save` instruction template.
    Save = 0x6480,
    /// MIPS16e `MoveTo` instruction template.
    MoveTo = 0x6500,
    /// MIPS16e `MoveFrom` instruction template.
    MoveFrom = 0x6700,
    /// MIPS16e `Li` instruction template.
    Li = 0x6800,
    /// MIPS16e `Cmpi` instruction template.
    Cmpi = 0x7000,
    /// MIPS16e `Lb` instruction template.
    Lb = 0x8000,
    /// MIPS16e `Lh` instruction template.
    Lh = 0x8800,
    /// MIPS16e `LwSp` instruction template.
    LwSp = 0x9000,
    /// MIPS16e `Lw` instruction template.
    Lw = 0x9800,
    /// MIPS16e `Lbu` instruction template.
    Lbu = 0xa000,
    /// MIPS16e `Lhu` instruction template.
    Lhu = 0xa800,
    /// MIPS16e `LwPc` instruction template.
    LwPc = 0xb000,
    /// MIPS16e `Sb` instruction template.
    Sb = 0xc000,
    /// MIPS16e `Sh` instruction template.
    Sh = 0xc800,
    /// MIPS16e `SwSp` instruction template.
    SwSp = 0xd000,
    /// MIPS16e `Sw` instruction template.
    Sw = 0xd800,
    /// MIPS16e `Addu` instruction template.
    Addu = 0xe001,
    /// MIPS16e `Subu` instruction template.
    Subu = 0xe003,
    /// MIPS16e `Jr` instruction template.
    Jr = 0xe800,
    /// MIPS16e `JrRa` instruction template.
    JrRa = 0xe820,
    /// MIPS16e `Jalr` instruction template.
    Jalr = 0xe840,
    /// MIPS16e `Jrc` instruction template.
    Jrc = 0xe880,
    /// MIPS16e `JrcRa` instruction template.
    JrcRa = 0xe8a0,
    /// MIPS16e `Jalrc` instruction template.
    Jalrc = 0xe8c0,
    /// MIPS16e `Sdbbp` instruction template.
    Sdbbp = 0xe801,
    /// MIPS16e `Slt` instruction template.
    Slt = 0xe802,
    /// MIPS16e `Sltu` instruction template.
    Sltu = 0xe803,
    /// MIPS16e `Sllv` instruction template.
    Sllv = 0xe804,
    /// MIPS16e `Break` instruction template.
    Break = 0xe805,
    /// MIPS16e `Srlv` instruction template.
    Srlv = 0xe806,
    /// MIPS16e `Srav` instruction template.
    Srav = 0xe807,
    /// MIPS16e `Cmp` instruction template.
    Cmp = 0xe80a,
    /// MIPS16e `Neg` instruction template.
    Neg = 0xe80b,
    /// MIPS16e `And` instruction template.
    And = 0xe80c,
    /// MIPS16e `Or` instruction template.
    Or = 0xe80d,
    /// MIPS16e `Xor` instruction template.
    Xor = 0xe80e,
    /// MIPS16e `Not` instruction template.
    Not = 0xe80f,
    /// MIPS16e `Mfhi` instruction template.
    Mfhi = 0xe810,
    /// MIPS16e `Mflo` instruction template.
    Mflo = 0xe812,
    /// MIPS16e `Zeb` instruction template.
    Zeb = 0xe811,
    /// MIPS16e `Zeh` instruction template.
    Zeh = 0xe831,
    /// MIPS16e `Seb` instruction template.
    Seb = 0xe891,
    /// MIPS16e `Seh` instruction template.
    Seh = 0xe8b1,
    /// MIPS16e `Mult` instruction template.
    Mult = 0xe818,
    /// MIPS16e `Multu` instruction template.
    Multu = 0xe819,
    /// MIPS16e `Div` instruction template.
    Div = 0xe81a,
    /// MIPS16e `Divu` instruction template.
    Divu = 0xe81b,
}

use Form::*;

impl Form {
    /// Distinct templates. NOP is the MOVE $0,$16 idiom.
    pub const ALL: &'static [Self] = &[
        AddiuSp, AddiuPc, B, Jal, Jalx, Beqz, Bnez, Sll, Srl, Sra, Addiu3, Addiu, Slti, Sltiu,
        Bteqz, Btnez, SwRa, AdjustSp, Restore, Save, MoveTo, MoveFrom, Li, Cmpi, Lb, Lh, LwSp, Lw,
        Lbu, Lhu, LwPc, Sb, Sh, SwSp, Sw, Addu, Subu, Jr, JrRa, Jalr, Jrc, JrcRa, Jalrc, Sdbbp,
        Slt, Sltu, Sllv, Break, Srlv, Srav, Cmp, Neg, And, Or, Xor, Not, Mfhi, Mflo, Zeb, Zeh, Seb,
        Seh, Mult, Multu, Div, Divu,
    ];

    /// Return whether this template accepts an `EXTEND` prefix.
    pub const fn extensible(self) -> bool {
        matches!(
            self,
            AddiuSp
                | AddiuPc
                | B
                | Beqz
                | Bnez
                | Sll
                | Srl
                | Sra
                | Addiu3
                | Addiu
                | Slti
                | Sltiu
                | Bteqz
                | Btnez
                | SwRa
                | AdjustSp
                | Restore
                | Save
                | Li
                | Cmpi
                | Lb
                | Lh
                | LwSp
                | Lw
                | Lbu
                | Lhu
                | LwPc
                | Sb
                | Sh
                | SwSp
                | Sw
        )
    }
    /// Return the form ID for the short or extended encoding.
    pub const fn code(self, extended: bool) -> Result<u32> {
        if extended && !self.extensible() {
            return Err(Error::Operand);
        }
        Ok(self as u32 | if extended { EXT } else { 0 })
    }
    /// Recover the template and extension flag from a form ID.
    pub fn from_code(code: u32) -> Result<(Self, bool)> {
        let ext = code & 0xffff_0000 == EXT;
        let f = match code {
            0x1800_0000 => Jal,
            0x1c00_0000 => Jalx,
            _ => classify(code & 0xffff)?,
        };
        if f.code(ext)? != code {
            return Err(Error::Invalid);
        }
        Ok((f, ext))
    }

    /// Return the canonical lowercase mnemonic for this template.
    pub const fn name(self) -> &'static str {
        match self {
            AddiuSp | AddiuPc | Addiu3 | Addiu | AdjustSp => "addiu",
            B => "b",
            Jal => "jal",
            Jalx => "jalx",
            Beqz => "beqz",
            Bnez => "bnez",
            Sll => "sll",
            Srl => "srl",
            Sra => "sra",
            Slti => "slti",
            Sltiu => "sltiu",
            Bteqz => "bteqz",
            Btnez => "btnez",
            Restore => "restore",
            Save => "save",
            MoveTo | MoveFrom => "move",
            Li => "li",
            Cmpi => "cmpi",
            Lb => "lb",
            Lh => "lh",
            Lw | LwSp | LwPc => "lw",
            Lbu => "lbu",
            Lhu => "lhu",
            Sb => "sb",
            Sh => "sh",
            Sw | SwSp | SwRa => "sw",
            Addu => "addu",
            Subu => "subu",
            Jr | JrRa => "jr",
            Jrc | JrcRa => "jrc",
            Jalr => "jalr",
            Jalrc => "jalrc",
            Sdbbp => "sdbbp",
            Slt => "slt",
            Sltu => "sltu",
            Sllv => "sllv",
            Break => "break",
            Srlv => "srlv",
            Srav => "srav",
            Cmp => "cmp",
            Neg => "neg",
            And => "and",
            Or => "or",
            Xor => "xor",
            Not => "not",
            Mfhi => "mfhi",
            Mflo => "mflo",
            Zeb => "zeb",
            Zeh => "zeh",
            Seb => "seb",
            Seh => "seh",
            Mult => "mult",
            Multu => "multu",
            Div => "div",
            Divu => "divu",
        }
    }

    fn width(self) -> u16 {
        match self {
            Lb | Lbu | Sb => 8,
            Lh | Lhu | Sh => 16,
            _ => 32,
        }
    }
}

fn classify(w: u32) -> Result<Form> {
    Ok(match w >> 11 {
        0 => AddiuSp,
        1 => AddiuPc,
        2 => B,
        4 => Beqz,
        5 => Bnez,
        6 => match w & 3 {
            0 => Sll,
            2 => Srl,
            3 => Sra,
            _ => return Err(Error::Unsupported),
        },
        8 if w & 16 == 0 => Addiu3,
        9 => Addiu,
        10 => Slti,
        11 => Sltiu,
        12 => match w >> 8 & 7 {
            0 => Bteqz,
            1 => Btnez,
            2 => SwRa,
            3 => AdjustSp,
            4 if w & 128 == 0 => Restore,
            4 => Save,
            5 => MoveTo,
            7 => MoveFrom,
            _ => return Err(Error::Unsupported),
        },
        13 => Li,
        14 => Cmpi,
        16 => Lb,
        17 => Lh,
        18 => LwSp,
        19 => Lw,
        20 => Lbu,
        21 => Lhu,
        22 => LwPc,
        24 => Sb,
        25 => Sh,
        26 => SwSp,
        27 => Sw,
        28 if w & 3 == 1 => Addu,
        28 if w & 3 == 3 => Subu,
        29 => match w & 31 {
            0 => match w & 255 {
                0 => Jr,
                32 if w == 0xe820 => JrRa,
                64 => Jalr,
                128 => Jrc,
                160 if w == 0xe8a0 => JrcRa,
                192 => Jalrc,
                _ => return Err(Error::Invalid),
            },
            1 => Sdbbp,
            2 => Slt,
            3 => Sltu,
            4 => Sllv,
            5 => Break,
            6 => Srlv,
            7 => Srav,
            10 => Cmp,
            11 => Neg,
            12 => And,
            13 => Or,
            14 => Xor,
            15 => Not,
            16 if w & 0xe0 == 0 => Mfhi,
            18 if w & 0xe0 == 0 => Mflo,
            17 => match w >> 5 & 7 {
                0 => Zeb,
                1 => Zeh,
                4 => Seb,
                5 => Seh,
                _ => return Err(Error::Unsupported),
            },
            24 => Mult,
            25 => Multu,
            26 => Div,
            27 => Divu,
            _ => return Err(Error::Unsupported),
        },
        _ => return Err(Error::Unsupported),
    })
}

/// The byte length depends solely on the first halfword, including for
/// unsupported EXTEND combinations. An isolated EXTEND is never an instruction.
pub const fn length(first: u16) -> usize {
    if matches!(first >> 11, 3 | 30) { 4 } else { 2 }
}

pub(super) fn decode(
    p: Profile,
    bytes: &[u8],
    ip: u64,
    s: State,
    final_input: bool,
) -> Result<(Instruction<'_>, State)> {
    let (mut i, next) = decode_fields(p, bytes, ip, s, final_input)?;
    i.bytes = &bytes[..i.advance as usize];
    Ok((i, next))
}

/// Revalidate effective fields of an edited record, refreshing effects and
/// checking the incoming delay state. The result has no source span.
#[cfg(feature = "encode")]
pub fn checked(i: &Instruction<'_>, state: State) -> Result<(Instruction<'static>, State)> {
    check(i.profile, i.ip)?;
    if i.profile.options & MIPS16 == 0 {
        return Err(Error::Profile);
    }
    if i.opcode_offset != 0 || !i.available {
        return Err(Error::Operand);
    }
    let mut bytes = [0; 4];
    let n = super::encode(i, i.ip, &mut bytes)?;
    let (rebuilt, next) = decode_fields(i.profile, &bytes[..n], i.ip, state, true)?;
    if rebuilt.modifiers != i.modifiers {
        return Err(Error::Context);
    }
    Ok((rebuilt, next))
}

fn decode_fields(
    p: Profile,
    bytes: &[u8],
    ip: u64,
    s: State,
    final_input: bool,
) -> Result<(Instruction<'static>, State)> {
    let mut slot_mods = 0;
    if s != State::default() {
        let short = if s.a & (SLOT_FROM_16 << 16) != 0 {
            SLOT_FROM_16
        } else {
            0
        };
        let off = if short != 0 { 2 } else { 4 };
        if s != micro::slot_state(p, address(p, ip.wrapping_sub(off)), SLOT16 | short) {
            return Err(Error::Context);
        }
        slot_mods = SLOT | SLOT16 | short;
    }
    let half = |a, b| {
        if p.options & BIG_ENDIAN != 0 {
            u16::from_be_bytes([a, b])
        } else {
            u16::from_le_bytes([a, b])
        }
    };
    require(bytes, 2, final_input)?;
    let first = half(bytes[0], bytes[1]);
    let len = length(first);
    if slot_mods != 0 && len != 2 {
        return Err(Error::Context);
    }
    require(bytes, len, final_input)?;
    let word = if len == 2 {
        u32::from(first)
    } else {
        u32::from(first) << 16 | u32::from(half(bytes[2], bytes[3]))
    };
    let mut i = Instruction::new(p, ip, &[], 0, "");
    i.advance = len as u64;
    i.modifiers = slot_mods;
    unpack(&mut i, word)?;
    if slot_mods != 0 && !matches!(i.flow, Flow::Next | Flow::Trap) {
        return Err(Error::Context);
    }
    let next = if i.modifiers & DELAYED != 0 {
        micro::slot_state(p, ip, SLOT16 | if len == 2 { SLOT_FROM_16 } else { 0 })
    } else {
        State::default()
    };
    Ok((i, next))
}

fn pc(i: &Instruction<'_>, ip: u64) -> u64 {
    let origin = if i.modifiers & SLOT != 0 {
        ip.wrapping_sub(if i.modifiers & SLOT_FROM_16 != 0 {
            2
        } else {
            4
        })
    } else {
        ip
    };
    address(i.profile, origin) & !3
}

fn unpack(i: &mut Instruction<'_>, word: u32) -> Result<()> {
    let w = word & 0xffff;
    let h = word >> 16;
    let ext = h >> 11 == 30;
    if ext
        && i.profile.options & MIPS16E2 != 0
        && let Some(form) = e2::classify(word)
    {
        return e2::unpack(i, word, form);
    }
    let f = if h >> 11 == 3 {
        if h & 0x400 == 0 { Jal } else { Jalx }
    } else {
        classify(w)?
    };
    if ext {
        if !f.extensible() {
            return Err(Error::Unsupported);
        }
        // Nonzero reserved extension bits overlap MIPS16e2 forms.
        let reserved = match f {
            Sll | Srl | Sra => h & 0x3f != 0 || w & 0x1c != 0,
            B => w & 0x7e0 != 0,
            Addiu3 | Save | Restore | Lb | Lbu | Lh | Lhu | Lw | Sb | Sh | Sw => false,
            _ => w & 0xe0 != 0,
        };
        if reserved {
            return Err(Error::Unsupported);
        }
    }
    let code = f.code(ext)?;
    let name = f.name();
    let x = compact_g(w >> 8);
    let y = compact_g(w >> 5);
    let long = (h & 31) << 11 | h & 0x7e0 | w & 31;
    let value = |short: i64| if ext { sign(long, 16) } else { short };
    let unsigned = if ext { long } else { w & 255 };
    let base = pc(i, i.ip);
    let next = i.ip.wrapping_add(i.advance);
    let rel = |bits| {
        To(address(
            i.profile,
            next.wrapping_add_signed(value(sign(w, bits)) * 2),
        ))
    };
    match f {
        Addiu => set(i, code, name, &[x, Signed(value(sign(w, 8)))], 1, 1),
        AdjustSp => set(
            i,
            code,
            name,
            &[Reg(29), Signed(value(sign(w, 8) * 8))],
            1,
            1,
        ),
        AddiuSp => set(
            i,
            code,
            name,
            &[x, Reg(29), Signed(value(i64::from(w & 255) * 4))],
            2,
            1,
        ),
        AddiuPc => {
            let t = address(
                i.profile,
                base.wrapping_add_signed(value(i64::from(w & 255) * 4)),
            );
            set(i, code, name, &[x, To(t)], 0, 1);
        }
        Addiu3 => {
            let v = if ext {
                sign((h & 15) << 11 | h & 0x7f0 | w & 15, 15)
            } else {
                sign(w, 4)
            };
            set(i, code, name, &[y, x, Signed(v)], 2, 1);
        }
        Li => set(i, code, name, &[x, Imm(unsigned.into())], 0, 1),
        Cmpi => set(i, code, name, &[x, Imm(unsigned.into())], 1, 0),
        Slti | Sltiu => set(i, code, name, &[x, Signed(value(i64::from(w & 255)))], 1, 0),
        B | Bteqz | Btnez | Beqz | Bnez => {
            let t = rel(if f == B { 11 } else { 8 });
            if matches!(f, Beqz | Bnez) {
                set(i, code, name, &[x, t], 1, 0)
            } else {
                set(i, code, name, &[t], 0, 0)
            }
            i.flow = if f == B {
                Flow::Branch
            } else {
                Flow::Conditional
            };
        }
        Jal | Jalx => {
            let lower = ((h & 31) << 21 | (h & 0x3e0) << 11 | w) << 2;
            let target = (next & 0xf000_0000) | u64::from(lower);
            set(i, code, name, &[To(target)], 0, 0);
            i.flow = Flow::Call;
            i.modifiers |= DELAYED | LINK | SLOT16;
        }
        Jr | JrRa | Jrc | JrcRa | Jalr | Jalrc => {
            let ra = matches!(f, JrRa | JrcRa);
            set(i, code, name, &[if ra { Reg(31) } else { x }], 1, 0);
            i.flow = if ra {
                Flow::Return
            } else if matches!(f, Jalr | Jalrc) {
                i.modifiers |= LINK;
                Flow::Call
            } else {
                Flow::Indirect
            };
            i.modifiers |= if matches!(f, Jrc | JrcRa | Jalrc) {
                COMPACT
            } else {
                DELAYED | SLOT16
            };
        }
        Break | Sdbbp => {
            set(i, code, name, &[Imm(((w >> 5) & 63).into())], 0, 0);
            i.flow = Flow::Trap;
        }
        Addu | Subu => set(i, code, name, &[compact_g(w >> 2), x, y], 6, 1),
        And | Or | Xor => set(i, code, name, &[x, y], 3, 1),
        Slt | Sltu | Cmp => set(i, code, name, &[x, y], 3, 0),
        Neg | Not => set(i, code, name, &[x, y], 2, 1),
        Sll | Sra | Srl => {
            let n = if ext {
                h >> 6 & 31
            } else {
                let raw = w >> 2 & 7;
                if raw == 0 { 8 } else { raw }
            };
            set(i, code, name, &[x, y, Imm(n.into())], 2, 1);
        }
        Sllv | Srav | Srlv => set(i, code, name, &[y, x], 3, 1),
        Zeb | Zeh | Seb | Seh => set(i, code, name, &[x], 1, 1),
        MoveTo => {
            let r = g((w & 0x18) | (w >> 5 & 7));
            set(i, code, name, &[r, compact_g(w)], 2, 1);
        }
        MoveFrom => set(i, code, name, &[y, g(w)], 2, 1),
        Mfhi | Mflo => {
            set(i, code, name, &[x], 0, 1);
            i.modifiers |= if f == Mfhi { READ_HI } else { READ_LO };
        }
        Div | Divu | Mult | Multu => {
            set(i, code, name, &[x, y], 3, 0);
            i.modifiers |= WRITE_HI | WRITE_LO;
        }
        Save | Restore => {
            let frame = Frame::unpack(h, w)?;
            let reads = if f == Save {
                u8::from(frame.arguments != 0) | u8::from(frame.registers != 0) << 2
            } else {
                0
            };
            let writes = if f == Restore && frame.registers != 0 {
                4
            } else {
                0
            };
            set(i, code, name, &frame.operands(), reads, writes);
        }
        Lb | Lh | Lw | Lbu | Lhu | Sb | Sh | Sw | LwSp | SwSp | SwRa | LwPc => {
            let width = f.width();
            let load = matches!(f, Lb | Lh | Lw | Lbu | Lhu | LwSp | LwPc);
            let mut m = Memory {
                width,
                ..Memory::default()
            };
            let r = match f {
                LwSp | SwSp | SwRa => {
                    m.base = 29;
                    m.displacement = value(i64::from(w & 255) * 4);
                    if f == SwRa { Reg(31) } else { x }
                }
                LwPc => {
                    m.target = Some(address(
                        i.profile,
                        base.wrapping_add_signed(value(i64::from(w & 255) * 4)),
                    ));
                    x
                }
                _ => {
                    let Reg(base) = x else { unreachable!() };
                    m.base = base;
                    m.displacement = value(i64::from(w & 31) * i64::from(width / 8));
                    y
                }
            };
            let (reads, writes) = if load { (2, 1) } else { (1, 2) };
            set(i, code, name, &[r, Mem(m)], reads, writes);
        }
    }
    Ok(())
}
