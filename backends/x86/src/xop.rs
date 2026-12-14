//! AMD XOP. Map A's only two opcodes fit the unused 10h/12h holes of
//! internal map 8. The wire maps remain distinct, including on invalid input.
use super::*;
use forms::{Form, Slot};

pub(super) fn contains(op: u16) -> bool {
    (0x800..=0x9ff).contains(&op)
}

/// True for AMD's 8F-prefixed vector, TBM and LWP forms, excluding POP.
pub fn is_xop(i: &Instruction<'_>) -> bool {
    i.profile.target == Target::X86 && contains(forms::key(i.code))
}

pub(super) fn key(map: u8, opcode: u8) -> Result<u16> {
    let base = match (map, opcode) {
        (8, 0x10 | 0x12) => return Err(Error::Invalid),
        (8, _) | (10, 0x10 | 0x12) => 0x800,
        (9, _) => 0x900,
        _ => return Err(Error::Invalid),
    };
    Ok(base | u16::from(opcode))
}
#[cfg(feature = "encode")]
pub(super) fn map(op: u16) -> u8 {
    if matches!(op, 0x810 | 0x812) {
        10
    } else {
        (op >> 8) as u8
    }
}

pub(super) fn grouped(op: u16) -> bool {
    matches!(op, 0x901 | 0x902 | 0x912 | 0x812)
}
fn scalar(op: u16) -> bool {
    op == 0x810 || grouped(op)
}
pub(super) fn fields(op: u16, mode: u32, payload: u8) -> Result<(u8, u8)> {
    if payload & 3 != 0 {
        return Err(Error::Invalid);
    }
    let w = payload >> 7;
    let long = payload & 4 != 0;
    if scalar(op) {
        if long {
            return Err(Error::Invalid);
        }
        Ok((if mode == 64 && w != 0 { 8 } else { 4 }, 0))
    } else {
        Ok((if long { 32 } else { 16 }, w))
    }
}
#[cfg(feature = "encode")]
pub(super) fn wide(f: Form) -> bool {
    if scalar(f.op) { f.size == 8 } else { f.g == 1 }
}
pub(super) fn tail(op: u16) -> bool {
    packed_register(op) || matches!(op, 0x8cc..=0x8cf | 0x8ec..=0x8ef)
}
pub(super) const fn packed_register(op: u16) -> bool {
    op >= 0x885 && op <= 0x8b6
}
pub(super) const fn swap(f: Form) -> bool {
    matches!(f.op, 0x8a2 | 0x8a3) && f.g == 1
}

pub(super) fn available(p: Profile, op: u16) -> bool {
    match op {
        0x810 | 0x901 | 0x902 => p.extensions & TBM != 0,
        0x812 | 0x912 => p.extensions & LWP != 0,
        _ => p.options & XOP != 0 && p.options & (AVX | AVX2) != 0,
    }
}

/// AMD XOP operation. Use `build` for fresh construction, or `from_code`
/// to retain a specific W-bit register ordering after editing.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct Xop(u16, u8);
impl Xop {
    /// BEXTR (XOP.A 10 /r id): extract the bit field whose start (bits 7–0) and
    /// length (bits 15–8) the 32-bit immediate gives. Writes ZF and clears CF and OF.
    /// TBM.
    pub const BEXTR: Self = Self(0x810, 0);
    /// LWPINS (XOP.A 12 /0 id): insert a user event record into the Lightweight
    /// Profiling ring buffer from a general register, a 32-bit register or memory
    /// value and the immediate. Writes CF. LWP.
    pub const LWPINS: Self = Self(0x812, 0);
    /// LWPVAL (XOP.A 12 /1 id): count a programmed value-sample event and insert a
    /// record from the same operands when the counter expires. LWP.
    pub const LWPVAL: Self = Self(0x812, 1);
    /// BLCFILL (XOP.9 01 /1): `src & (src + 1)`, clearing the trailing one bits.
    /// Writes CF, SF and ZF and clears OF. TBM.
    pub const BLCFILL: Self = Self(0x901, 1);
    /// BLSFILL (XOP.9 01 /2): `src | (src - 1)`, setting the trailing zero bits.
    /// Writes CF, SF and ZF and clears OF. TBM.
    pub const BLSFILL: Self = Self(0x901, 2);
    /// BLCS (XOP.9 01 /3): `src | (src + 1)`, setting the lowest clear bit.
    /// Writes CF, SF and ZF and clears OF. TBM.
    pub const BLCS: Self = Self(0x901, 3);
    /// TZMSK (XOP.9 01 /4): `!src & (src - 1)`, a mask of the trailing zero bits.
    /// Writes CF, SF and ZF and clears OF. TBM.
    pub const TZMSK: Self = Self(0x901, 4);
    /// BLCIC (XOP.9 01 /5): `!src & (src + 1)`, isolating the lowest clear bit.
    /// Writes CF, SF and ZF and clears OF. TBM.
    pub const BLCIC: Self = Self(0x901, 5);
    /// BLSIC (XOP.9 01 /6): `!src | (src - 1)`, all ones except at the lowest set bit.
    /// Writes CF, SF and ZF and clears OF. TBM.
    pub const BLSIC: Self = Self(0x901, 6);
    /// T1MSKC (XOP.9 01 /7): `!src | (src + 1)`, all ones except the trailing one
    /// bits.
    /// Writes CF, SF and ZF and clears OF. TBM.
    pub const T1MSKC: Self = Self(0x901, 7);
    /// BLCMSK (XOP.9 02 /1): `src ^ (src + 1)`, a mask up to and including the lowest
    /// clear bit.
    /// Writes CF, SF and ZF and clears OF. TBM.
    pub const BLCMSK: Self = Self(0x902, 1);
    /// BLCI (XOP.9 02 /6): `src | !(src + 1)`, setting every bit except the lowest
    /// clear bit.
    /// Writes CF, SF and ZF and clears OF. TBM.
    pub const BLCI: Self = Self(0x902, 6);
    /// LLWPCB (XOP.9 12 /0): load the Lightweight Profiling control block address
    /// from a general register. LWP.
    pub const LLWPCB: Self = Self(0x912, 0);
    /// SLWPCB (XOP.9 12 /1): store the Lightweight Profiling control block address
    /// in a general register. LWP.
    pub const SLWPCB: Self = Self(0x912, 1);

    /// VPMACSSWW (XOP.8 85 /r is4): multiply signed words and add the words of the
    /// fourth operand, with signed saturation.
    pub const VPMACSSWW: Self = Self(0x885, 0);
    /// VPMACSSWD (XOP.8 86 /r is4): multiply the odd signed words and add the dwords
    /// of the fourth operand, with signed saturation.
    pub const VPMACSSWD: Self = Self(0x886, 0);
    /// VPMACSSDQL (XOP.8 87 /r is4): multiply the low signed dword of each quadword
    /// and add the quadwords of the fourth operand, with signed saturation.
    pub const VPMACSSDQL: Self = Self(0x887, 0);
    /// VPMACSSDD (XOP.8 8E /r is4): multiply signed dwords and add the dwords of the
    /// fourth operand, with signed saturation.
    pub const VPMACSSDD: Self = Self(0x88e, 0);
    /// VPMACSSDQH (XOP.8 8F /r is4): multiply the high signed dword of each quadword
    /// and add the quadwords of the fourth operand, with signed saturation.
    pub const VPMACSSDQH: Self = Self(0x88f, 0);
    /// VPMACSWW (XOP.8 95 /r is4): multiply signed words and add the words of the
    /// fourth operand, with wraparound.
    pub const VPMACSWW: Self = Self(0x895, 0);
    /// VPMACSWD (XOP.8 96 /r is4): multiply the odd signed words and add the dwords of
    /// the fourth operand, with wraparound.
    pub const VPMACSWD: Self = Self(0x896, 0);
    /// VPMACSDQL (XOP.8 97 /r is4): multiply the low signed dword of each quadword and
    /// add the quadwords of the fourth operand, with wraparound.
    pub const VPMACSDQL: Self = Self(0x897, 0);
    /// VPMACSDD (XOP.8 9E /r is4): multiply signed dwords and add the dwords of the
    /// fourth operand, with wraparound.
    pub const VPMACSDD: Self = Self(0x89e, 0);
    /// VPMACSDQH (XOP.8 9F /r is4): multiply the high signed dword of each quadword and
    /// add the quadwords of the fourth operand, with wraparound.
    pub const VPMACSDQH: Self = Self(0x89f, 0);
    /// VPCMOV (XOP.8 A2 /r is4): take each bit from the second operand where the
    /// fourth operand's bit is set, else from the third. 128 or 256 bits.
    pub const VPCMOV: Self = Self(0x8a2, 0);
    /// VPPERM (XOP.8 A3 /r is4): choose each byte from the 32 bytes of the two sources
    /// by the fourth operand's byte, which can also invert, bit-reverse or replace it.
    pub const VPPERM: Self = Self(0x8a3, 0);
    /// VPMADCSSWD (XOP.8 A6 /r is4): multiply signed words, add each adjacent pair of
    /// products and the fourth operand's dword, with signed saturation.
    pub const VPMADCSSWD: Self = Self(0x8a6, 0);
    /// VPMADCSWD (XOP.8 B6 /r is4): multiply signed words, add each adjacent pair of
    /// products and the fourth operand's dword, with wraparound.
    pub const VPMADCSWD: Self = Self(0x8b6, 0);
    /// VPCOMB (XOP.8 CC /r ib): compare signed bytes by the immediate's predicate
    /// (lt, le, gt, ge, eq, neq, false or true), giving a mask per byte.
    pub const VPCOMB: Self = Self(0x8cc, 0);
    /// VPCOMW (XOP.8 CD /r ib): compare signed words by the immediate's predicate.
    pub const VPCOMW: Self = Self(0x8cd, 0);
    /// VPCOMD (XOP.8 CE /r ib): compare signed dwords by the immediate's predicate.
    pub const VPCOMD: Self = Self(0x8ce, 0);
    /// VPCOMQ (XOP.8 CF /r ib): compare signed quadwords by the immediate's predicate.
    pub const VPCOMQ: Self = Self(0x8cf, 0);
    /// VPCOMUB (XOP.8 EC /r ib): compare unsigned bytes by the immediate's predicate.
    pub const VPCOMUB: Self = Self(0x8ec, 0);
    /// VPCOMUW (XOP.8 ED /r ib): compare unsigned words by the immediate's predicate.
    pub const VPCOMUW: Self = Self(0x8ed, 0);
    /// VPCOMUD (XOP.8 EE /r ib): compare unsigned dwords by the immediate's predicate.
    pub const VPCOMUD: Self = Self(0x8ee, 0);
    /// VPCOMUQ (XOP.8 EF /r ib): compare unsigned quadwords by the immediate's
    /// predicate.
    pub const VPCOMUQ: Self = Self(0x8ef, 0);
    /// VFRCZPS (XOP.9 80 /r): extract the fractional part of packed single-precision
    /// values. 128 or 256 bits.
    pub const VFRCZPS: Self = Self(0x980, 0);
    /// VFRCZPD (XOP.9 81 /r): extract the fractional part of packed double-precision
    /// values. 128 or 256 bits.
    pub const VFRCZPD: Self = Self(0x981, 0);
    /// VFRCZSS (XOP.9 82 /r): extract the fractional part of the low single-precision
    /// value.
    pub const VFRCZSS: Self = Self(0x982, 0);
    /// VFRCZSD (XOP.9 83 /r): extract the fractional part of the low double-precision
    /// value.
    pub const VFRCZSD: Self = Self(0x983, 0);
    /// VPROTB (XOP.9 90 /r, or XOP.8 C0 /r ib with an immediate count): rotate bytes,
    /// left for a positive count and right for a negative one.
    pub const VPROTB: Self = Self(0x990, 0);
    /// VPROTW (XOP.9 91 /r, or XOP.8 C1 /r ib with an immediate count): rotate words
    /// by signed counts.
    pub const VPROTW: Self = Self(0x991, 0);
    /// VPROTD (XOP.9 92 /r, or XOP.8 C2 /r ib with an immediate count): rotate dwords
    /// by signed counts.
    pub const VPROTD: Self = Self(0x992, 0);
    /// VPROTQ (XOP.9 93 /r, or XOP.8 C3 /r ib with an immediate count): rotate
    /// quadwords by signed counts.
    pub const VPROTQ: Self = Self(0x993, 0);
    /// VPSHLB (XOP.9 94 /r): shift bytes logically by per-element signed counts, left
    /// for a positive count and right for a negative one.
    pub const VPSHLB: Self = Self(0x994, 0);
    /// VPSHLW (XOP.9 95 /r): shift words logically by per-element signed counts.
    pub const VPSHLW: Self = Self(0x995, 0);
    /// VPSHLD (XOP.9 96 /r): shift dwords logically by per-element signed counts.
    pub const VPSHLD: Self = Self(0x996, 0);
    /// VPSHLQ (XOP.9 97 /r): shift quadwords logically by per-element signed counts.
    pub const VPSHLQ: Self = Self(0x997, 0);
    /// VPSHAB (XOP.9 98 /r): shift bytes arithmetically by per-element signed counts,
    /// left for a positive count and right for a negative one.
    pub const VPSHAB: Self = Self(0x998, 0);
    /// VPSHAW (XOP.9 99 /r): shift words arithmetically by per-element signed counts.
    pub const VPSHAW: Self = Self(0x999, 0);
    /// VPSHAD (XOP.9 9A /r): shift dwords arithmetically by per-element signed counts.
    pub const VPSHAD: Self = Self(0x99a, 0);
    /// VPSHAQ (XOP.9 9B /r): shift quadwords arithmetically by per-element signed
    /// counts.
    pub const VPSHAQ: Self = Self(0x99b, 0);
    /// VPHADDBW (XOP.9 C1 /r): add each adjacent pair of signed bytes into a word.
    pub const VPHADDBW: Self = Self(0x9c1, 0);
    /// VPHADDBD (XOP.9 C2 /r): add each group of four signed bytes into a dword.
    pub const VPHADDBD: Self = Self(0x9c2, 0);
    /// VPHADDBQ (XOP.9 C3 /r): add each group of eight signed bytes into a quadword.
    pub const VPHADDBQ: Self = Self(0x9c3, 0);
    /// VPHADDWD (XOP.9 C6 /r): add each adjacent pair of signed words into a dword.
    pub const VPHADDWD: Self = Self(0x9c6, 0);
    /// VPHADDWQ (XOP.9 C7 /r): add each group of four signed words into a quadword.
    pub const VPHADDWQ: Self = Self(0x9c7, 0);
    /// VPHADDDQ (XOP.9 CB /r): add each adjacent pair of signed dwords into a quadword.
    pub const VPHADDDQ: Self = Self(0x9cb, 0);
    /// VPHADDUBW (XOP.9 D1 /r): add each adjacent pair of unsigned bytes into a word.
    pub const VPHADDUBW: Self = Self(0x9d1, 0);
    /// VPHADDUBD (XOP.9 D2 /r): add each group of four unsigned bytes into a dword.
    pub const VPHADDUBD: Self = Self(0x9d2, 0);
    /// VPHADDUBQ (XOP.9 D3 /r): add each group of eight unsigned bytes into a
    /// quadword.
    pub const VPHADDUBQ: Self = Self(0x9d3, 0);
    /// VPHADDUWD (XOP.9 D6 /r): add each adjacent pair of unsigned words into a dword.
    pub const VPHADDUWD: Self = Self(0x9d6, 0);
    /// VPHADDUWQ (XOP.9 D7 /r): add each group of four unsigned words into a quadword.
    pub const VPHADDUWQ: Self = Self(0x9d7, 0);
    /// VPHADDUDQ (XOP.9 DB /r): add each adjacent pair of unsigned dwords into a
    /// quadword.
    pub const VPHADDUDQ: Self = Self(0x9db, 0);
    /// VPHSUBBW (XOP.9 E1 /r): subtract the odd signed byte from the even byte of each
    /// pair into a word.
    pub const VPHSUBBW: Self = Self(0x9e1, 0);
    /// VPHSUBWD (XOP.9 E2 /r): subtract the odd signed word from the even word of each
    /// pair into a dword.
    pub const VPHSUBWD: Self = Self(0x9e2, 0);
    /// VPHSUBDQ (XOP.9 E3 /r): subtract the odd signed dword from the even dword of
    /// each pair into a quadword.
    pub const VPHSUBDQ: Self = Self(0x9e3, 0);

    fn name(self) -> Result<&'static str> {
        Ok(match self {
            Self::BEXTR => "bextr",
            Self::LWPINS => "lwpins",
            Self::LWPVAL => "lwpval",
            Self::BLCFILL => "blcfill",
            Self::BLSFILL => "blsfill",
            Self::BLCS => "blcs",
            Self::TZMSK => "tzmsk",
            Self::BLCIC => "blcic",
            Self::BLSIC => "blsic",
            Self::T1MSKC => "t1mskc",
            Self::BLCMSK => "blcmsk",
            Self::BLCI => "blci",
            Self::LLWPCB => "llwpcb",
            Self::SLWPCB => "slwpcb",
            Self::VPMACSSWW => "vpmacssww",
            Self::VPMACSSWD => "vpmacsswd",
            Self::VPMACSSDQL => "vpmacssdql",
            Self::VPMACSSDD => "vpmacssdd",
            Self::VPMACSSDQH => "vpmacssdqh",
            Self::VPMACSWW => "vpmacsww",
            Self::VPMACSWD => "vpmacswd",
            Self::VPMACSDQL => "vpmacsdql",
            Self::VPMACSDD => "vpmacsdd",
            Self::VPMACSDQH => "vpmacsdqh",
            Self::VPCMOV => "vpcmov",
            Self::VPPERM => "vpperm",
            Self::VPMADCSSWD => "vpmadcsswd",
            Self::VPMADCSWD => "vpmadcswd",
            Self::VPCOMB => "vpcomb",
            Self::VPCOMW => "vpcomw",
            Self::VPCOMD => "vpcomd",
            Self::VPCOMQ => "vpcomq",
            Self::VPCOMUB => "vpcomub",
            Self::VPCOMUW => "vpcomuw",
            Self::VPCOMUD => "vpcomud",
            Self::VPCOMUQ => "vpcomuq",
            Self::VFRCZPS => "vfrczps",
            Self::VFRCZPD => "vfrczpd",
            Self::VFRCZSS => "vfrczss",
            Self::VFRCZSD => "vfrczsd",
            Self::VPROTB => "vprotb",
            Self::VPROTW => "vprotw",
            Self::VPROTD => "vprotd",
            Self::VPROTQ => "vprotq",
            Self::VPSHLB => "vpshlb",
            Self::VPSHLW => "vpshlw",
            Self::VPSHLD => "vpshld",
            Self::VPSHLQ => "vpshlq",
            Self::VPSHAB => "vpshab",
            Self::VPSHAW => "vpshaw",
            Self::VPSHAD => "vpshad",
            Self::VPSHAQ => "vpshaq",
            Self::VPHADDBW => "vphaddbw",
            Self::VPHADDBD => "vphaddbd",
            Self::VPHADDBQ => "vphaddbq",
            Self::VPHADDWD => "vphaddwd",
            Self::VPHADDWQ => "vphaddwq",
            Self::VPHADDDQ => "vphadddq",
            Self::VPHADDUBW => "vphaddubw",
            Self::VPHADDUBD => "vphaddubd",
            Self::VPHADDUBQ => "vphaddubq",
            Self::VPHADDUWD => "vphadduwd",
            Self::VPHADDUWQ => "vphadduwq",
            Self::VPHADDUDQ => "vphaddudq",
            Self::VPHSUBBW => "vphsubbw",
            Self::VPHSUBWD => "vphsubwd",
            Self::VPHSUBDQ => "vphsubdq",
            _ => return Err(Error::Invalid),
        })
    }

    /// Select W from the memory operand position, using W=0 for vector
    /// register-only forms. Rotate counts can be immediate or vector.
    #[cfg(feature = "encode")]
    pub fn build(self, p: Profile, args: &[Operand<'_>]) -> Result<Instruction<'static>> {
        let Some(&Operand::Reg(id)) = args.first() else {
            return Err(Error::Operand);
        };
        let size = (Register::from_id(id)?.bits() / 8) as u8;
        let mut op = self.0;
        let mut group = self.1;
        match (op, args.last()) {
            (0x990..=0x993, Some(Operand::Imm(_) | Operand::Signed(_))) => op = 0x8c0 | (op & 3),
            (0x990..=0x99b | 0x8a2 | 0x8a3, Some(Operand::Mem(_))) => group = 1,
            _ => {}
        }
        construct::make(p, op, group, size, 0, args)
    }
}

pub(super) fn form(op: u16, g: u8, size: u8, subop: u8) -> Result<Form> {
    use Slot::*;
    if subop != 0 {
        // XOP never sets this field. Only a malformed form ID can reach here.
        return Err(Error::Operand);
    }
    let (kind, slots) = if scalar(op) {
        if !matches!(size, 4 | 8) {
            return Err(Error::Invalid);
        }
        let slots = match op {
            0x810 => [Reg(size), Rm(size), Unsigned(4)],
            0x812 => [VSource, Rm(4), Unsigned(4)],
            0x912 => [Rm(size), Empty, Empty],
            _ => [VSource, Rm(size), Empty],
        };
        (Xop(op, g), slots)
    } else {
        if size != 16 && !(size == 32 && matches!(op, 0x8a2 | 0x980 | 0x981)) {
            return Err(Error::Invalid);
        }
        if g != 0 && !(g == 1 && matches!(op, 0x8a2 | 0x8a3 | 0x990..=0x99b)) {
            return Err(Error::Invalid);
        }
        let mut kind = Xop(op, 0);
        let slots = match op {
            0x8c0..=0x8c3 => {
                kind = Xop(0x990 | (op & 3), 0);
                [Reg(size), Rm(size), Unsigned(1)]
            }
            0x990..=0x99b if g == 0 => [Reg(size), Rm(size), VSource],
            0x800..=0x8ff | 0x990..=0x99b => [Reg(size), VSource, Rm(size)],
            _ => [Reg(size), Rm(size), Empty],
        };
        (kind, slots)
    };
    Ok(Form {
        op,
        g,
        size,
        subop,
        name: kind.name()?,
        slots,
    })
}

pub(super) fn effects(i: &Instruction<'_>, op: u16, g: u8) -> Effects {
    let mut e = Effects::default();
    match op {
        0x912 if g == 0 => e.reads = 1,
        0x912 => e.writes = 1,
        0x812 => {
            e.reads = 7;
            if g == 0 {
                e.written = CF;
            }
        }
        0x901 | 0x902 => {
            e.reads = 2;
            e.writes = 1;
            e.written = CF | SF | ZF;
            e.cleared = OF;
            e.undefined = AF | PF;
        }
        0x810 => {
            e.reads = 6;
            e.writes = 1;
            e.written = ZF;
            e.cleared = CF | OF;
            e.undefined = SF | AF | PF;
        }
        _ => {
            e.reads = ((1u8 << i.operands().len()) - 1) & !1;
            e.writes = 1;
        }
    }
    e
}
