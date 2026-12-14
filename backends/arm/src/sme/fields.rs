use super::*;

/// A possibly split immediate. Low-order field runs hold low-order bits.
#[derive(Clone, Copy)]
pub(super) struct Field(pub u32);
impl Field {
    pub(super) fn get(self, w: u32) -> u32 {
        let mut mask = self.0;
        let mut value = 0;
        let mut place = 0;
        while mask != 0 {
            let at = mask.trailing_zeros();
            let n = (mask >> at).trailing_ones();
            let run = ((1 << n) - 1) << at;
            value |= ((w & run) >> at) << place;
            mask &= !run;
            place += n;
        }
        value
    }
    fn put(self, mut value: u32) -> Result<u32> {
        let mut mask = self.0;
        let mut w = 0;
        while mask != 0 {
            let at = mask.trailing_zeros();
            let n = (mask >> at).trailing_ones();
            let low = (1 << n) - 1;
            w |= (value & low) << at;
            mask &= !(low << at);
            value >>= n;
        }
        if value == 0 { Ok(w) } else { Err(Error::Range) }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Pred {
    Plain,
    Plain3,
    Merge,
    Zero,
    Typed(u8),
    Counter,
    CounterZero,
    CounterSized(u8, bool),
    Pair(u8),         // WHILE uses Pd<3:1>. Bit zero selects the condition.
    WrappingPair(u8), // PEXT encodes all four bits of Pd.
}
impl Pred {
    fn bank(self) -> u16 {
        if matches!(
            self,
            Self::Counter | Self::CounterZero | Self::CounterSized(_, false)
        ) {
            136
        } else {
            128
        }
    }
    #[inline]
    fn mask(self) -> u32 {
        match self {
            Self::Plain | Self::Typed(_) | Self::WrappingPair(_) | Self::CounterSized(_, true) => {
                15
            }
            Self::Pair(_) => 14,
            _ => 7,
        }
    }
}

#[derive(Clone, Copy)]
pub(super) enum Address {
    Fixed,
    Row,
    Index(u8, u8),
    Scaled(u8, u8),
}
impl Address {
    #[inline]
    fn mask(self) -> u32 {
        0x3e0
            | match self {
                Self::Fixed => 0,
                Self::Row => 15,
                Self::Index(..) => 0x1f0000,
                Self::Scaled(..) => 0xf0000,
            }
    }
    fn get(self, w: u32) -> Memory {
        let mut m = Memory {
            base: a64::gp(w >> 5 & 31, true, true),
            ..Memory::default()
        };
        match self {
            Self::Fixed => m.width = 512,
            Self::Row => m.displacement = (w & 15).into(),
            Self::Index(size, _) => {
                m.index = a64::gp(w >> 16 & 31, true, false);
                m.scale = 1 << size;
                m.width = bits(size);
            }
            Self::Scaled(size, count) => {
                m.displacement = sign(w >> 16, 4) * i64::from(count);
                m.width = bits(size);
            }
        }
        m
    }
    fn put(self, m: Memory) -> Result<u32> {
        let r = xreg(m.base, true)? << 5;
        let off = match self {
            Self::Fixed => 0,
            Self::Row if (0..16).contains(&m.displacement) => m.displacement as u32,
            Self::Row => return Err(Error::Range),
            Self::Index(..) => xreg(m.index, false)? << 16,
            Self::Scaled(_, count) => {
                let k = i64::from(count);
                let d = m.displacement / k;
                if !(-8..=7).contains(&d) {
                    return Err(Error::Range);
                }
                if m.displacement % k != 0 {
                    return Err(Error::Alignment);
                }
                (d as u32 & 15) << 16
            }
        };
        Ok(r | off)
    }
}

fn xreg(r: u16, sp: bool) -> Result<u32> {
    match (r, sp) {
        (32..=62, _) => Ok(u32::from(r - 32)),
        (SP, true) | (XZR, false) => Ok(31),
        _ => Err(Error::Operand),
    }
}

/// Most fields name a Z register directly. MOP4 supplies the high bit
/// of Zm. The sparse control register is assembled as 1:K:1:Zk.
#[derive(Clone, Copy)]
pub(super) enum Bank {
    Direct,
    Upper,
    Control,
}
impl Bank {
    fn unpack(self, v: u8) -> u8 {
        match self {
            Self::Direct => v,
            Self::Upper => 16 | v,
            Self::Control => 20 | (v & 4) << 1 | (v & 3),
        }
    }
    pub(super) fn pack(self, r: u8, mask: u8) -> Option<u8> {
        let value = match self {
            Self::Direct | Self::Upper => r,
            Self::Control => (r & 8) >> 1 | (r & 3),
        } & mask;
        (self.unpack(value) == r).then_some(value)
    }
}

#[derive(Clone, Copy)]
pub(super) enum Arg {
    End,
    Fixed(u16),
    X(u8, bool),
    W(u8, u8),
    Vect {
        size: u8,
        bank: Bank,
        at: u8,
        mask: u8,
        count: u8,
        stride: u8,
    },
    P(u8, Pred),
    Tile(u8, u8),
    Number(Field, u8),
    Length(u8),
    Shift(Field, u8),
    Signed6,
    Address(Address),
}
impl Arg {
    #[inline(always)]
    pub fn mask(self) -> u32 {
        match self {
            End | Fixed(_) => 0,
            X(at, _) => 31 << at,
            W(at, _) => 3 << at,
            Vect { at, mask, .. } => u32::from(mask) << at,
            P(at, kind) => kind.mask() << at,
            Tile(at, size) => ((1 << size) - 1) << at,
            Number(f, _) | Shift(f, _) => f.0,
            Length(at) => 1 << at,
            Signed6 => 63 << 5,
            Address(a) => a.mask(),
        }
    }
    pub fn get(self, w: u32) -> Operand<'static> {
        self.value(w)
    }
    /// [`Self::get`] written to `out`. The printer writes each operand in
    /// place: a value returned through a temporary would be read back in
    /// wide pieces that do not forward from the callee's stores.
    #[cfg(feature = "format")]
    #[inline(never)]
    pub(crate) fn write(self, w: u32, out: &mut Operand<'_>) {
        *out = self.value(w);
    }
    #[inline(always)]
    fn value(self, w: u32) -> Operand<'static> {
        match self {
            End => Operand::None,
            Fixed(r) => Reg(r),
            X(at, sp) => Reg(a64::gp(w >> at & 31, true, sp)),
            W(at, base) => Reg(u16::from(base) + (w >> at & 3) as u16),
            Vect { at, mask, bank, .. } => Reg(96 + u16::from(bank.unpack((w >> at) as u8 & mask))),
            P(at, kind) => Reg(kind.bank() + ((w >> at) & kind.mask()) as u16),
            Tile(at, size) => Reg(FIRST_TILE + ((w >> at) & ((1 << size) - 1)) as u16),
            Number(f, step) => Imm(u64::from(f.get(w)) * u64::from(step)),
            Length(at) => Imm(2 << (w >> at & 1)),
            Shift(f, limit) => Imm(u64::from(limit) - u64::from(f.get(w))),
            Signed6 => Signed(sign(w >> 5, 6)),
            Address(a) => Mem(a.get(w)),
        }
    }
    pub fn put(self, o: Operand<'_>) -> Result<u32> {
        let sub = |r: u16, bank: u16| r.checked_sub(bank).map(u32::from).ok_or(Error::Operand);
        let raw = match (self, o) {
            (End, Operand::None) => 0,
            (Fixed(r), Reg(y)) if r == y => 0,
            (X(at, sp), Reg(r)) => xreg(r, sp)? << at,
            (W(at, bank), Reg(r)) => sub(r, bank.into())? << at,
            (Vect { at, mask, bank, .. }, Reg(r @ 96..=127)) => {
                u32::from(bank.pack((r - 96) as u8, mask).ok_or(Error::Operand)?) << at
            }
            (P(at, kind), Reg(r)) => sub(r, kind.bank())? << at,
            (Tile(at, ..), Reg(r)) => sub(r, FIRST_TILE)? << at,
            (Number(f, step), Imm(v)) => {
                let v = u32::try_from(v).map_err(|_| Error::Range)?;
                if !v.is_multiple_of(u32::from(step)) {
                    return Err(Error::Alignment);
                }
                f.put(v / u32::from(step))?
            }
            (Shift(f, limit), Imm(v)) if (1..=u64::from(limit)).contains(&v) => {
                f.put(u32::from(limit) - v as u32)?
            }
            (Length(at), Imm(v @ (2 | 4))) => u32::from(v == 4) << at,
            (Signed6, Signed(v @ -32..=31)) => (v as u32 & 63) << 5,
            (Signed6, Signed(_)) | (Shift(..), Imm(_)) => return Err(Error::Range),
            (Address(a), Mem(m)) => a.put(m)?,
            _ => return Err(Error::Operand),
        };
        if raw & !self.mask() != 0 {
            return Err(Error::Operand);
        }
        Ok(raw)
    }
}
pub(super) fn group(size: u8, at: u8, count: u8, mask: u8) -> Arg {
    Vect {
        size,
        bank: Bank::Direct,
        at,
        mask,
        count,
        stride: 1,
    }
}
pub(super) fn vec(size: u8, at: u8) -> Arg {
    group(size, at, 1, 31)
}
