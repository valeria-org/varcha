//! FEAT_LRCPC3 ordered pairs, writeback and floating-point transfers,
//! and FEAT_LSCP 64-bit pairs.
//! Older no-writeback and integer unscaled instructions use [atomic].
use super::*;
use a64::base::Head;
use atomic::Order;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    Pair,
    Single,
    Scalar,
    Lane,
}

/// A fixed encoding with all register, displacement and lane fields clear.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Form {
    code: u32,
    kind: Kind,
}

/// Physical masks omit XZR and WZR. SP uses bit 31. Tag checking is the
/// request made by the instruction, independent of the runtime MTE state.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Info {
    /// The form.
    pub form: Form,
    /// Ordering of the access: RCpc acquire for loads, acquire for LDAP and release
    /// for stores.
    pub order: Order,
    /// Same as `order`: the access keeps its ordering even with a discarded destination.
    pub effective_order: Order,
    /// Memory width of each element in bits.
    pub element_bits: u8,
    /// Number of elements: 2 for pairs, otherwise 1.
    pub elements: u8,
    /// Whether the base register is written back.
    pub writeback: bool,
    /// A load pair with equal destinations, or writeback to a base that is also a
    /// transfer register.
    pub constrained: bool,
    /// Whether the instruction requests tag checking: writeback forms and non-SP bases.
    pub tagchecked: bool,
    /// General registers read: bit n for Xn or Wn and bit 31 for SP.
    pub gpr_read: u32,
    /// General registers written, in the same layout as `gpr_read`.
    pub gpr_written: u32,
    /// SIMD&FP registers read, one bit per register.
    pub vector_read: u32,
    /// SIMD&FP registers written, one bit per register.
    pub vector_written: u32,
}

/// All 24 FEAT_LRCPC3 encodings plus three FEAT_LSCP pairs.
pub fn forms() -> impl Iterator<Item = Form> {
    [
        0x9900_0800,
        0x9900_1800,
        0x9940_0800,
        0x9940_1800,
        0xd900_0800,
        0xd900_1800,
        0xd940_0800,
        0xd940_1800,
        0x9980_0800,
        0x99c0_0800,
        0xd980_0800,
        0xd9c0_0800,
        0x1d00_0800,
        0x1d40_0800,
        0x1d80_0800,
        0x1dc0_0800,
        0x5d00_0800,
        0x5d40_0800,
        0x9d00_0800,
        0x9d40_0800,
        0xdd00_0800,
        0xdd40_0800,
        0x0d01_8400,
        0x0d41_8400,
        0xd900_5800,
        0xd940_5800,
        0xd940_7800,
    ]
    .into_iter()
    .filter_map(Form::from_code)
}

pub(super) fn parse(w: u32) -> Option<Form> {
    let (kind, mask) = if w & 0xbfa0_ec00 == 0x9900_0800
        || matches!(w & 0xffe0_fc00, 0xd900_5800 | 0xd940_5800 | 0xd940_7800)
    {
        (Kind::Pair, 0xffe0_fc00)
    } else if w & 0xbfbf_fc00 == 0x9980_0800 {
        (Kind::Single, 0xffff_fc00)
    } else if w & 0x3f20_0c00 == 0x1d00_0800 && (w >> 30 == 0 || w & (1 << 23) == 0) {
        (Kind::Scalar, 0xffe0_0c00)
    } else if w & 0xbfbf_fc00 == 0x0d01_8400 {
        (Kind::Lane, 0xbfff_fc00)
    } else {
        return None;
    };
    Some(Form {
        code: w & mask,
        kind,
    })
}

impl Form {
    /// Resolve an exact form ID returned by [`Form::code`], or None.
    pub fn from_code(code: u32) -> Option<Self> {
        parse(code).filter(|f| f.code == code)
    }
    /// The form of a decoded or constructed A64 instruction, or None for other targets, modes
    /// and words.
    pub fn of(i: &Instruction<'_>) -> Option<Self> {
        if i.profile.target != Target::Arm || i.profile.mode != 64 {
            return None;
        }
        Self::from_code(i.code)
    }
    /// The form ID: the fixed encoding with register, displacement and lane fields clear.
    pub const fn code(self) -> u32 {
        self.code
    }
    /// Whether the form loads from memory.
    pub const fn load(self) -> bool {
        self.code & 1 << 22 != 0
    }
    /// Whether the form transfers a register pair (LDIAPP, STILP, LDAP, LDAPP, STLP).
    pub const fn pair(self) -> bool {
        matches!(self.kind, Kind::Pair)
    }
    /// Whether the form writes the base back: the writeback LDAPR and STLR forms and the
    /// LDIAPP and STILP writeback encodings.
    pub const fn writeback(self) -> bool {
        matches!(self.kind, Kind::Single) || self.pair() && self.code & 0x1000 == 0
    }
    /// Minimum bit in Profile.extensions for this encoding.
    pub const fn extensions(self) -> u64 {
        match self.code {
            0xd900_5800 | 0xd940_5800 | 0xd940_7800 => ext::LSCP,
            _ => ext::LRCPC3,
        }
    }
    /// Lowercase mnemonic, for example `"ldiapp"` or `"stl1"`.
    pub const fn mnemonic(self) -> &'static str {
        match self.code {
            0xd900_5800 => return "stlp",
            0xd940_5800 => return "ldap",
            0xd940_7800 => return "ldapp",
            _ => (),
        }
        match (self.kind, self.load()) {
            (Kind::Single, true) => "ldapr",
            (Kind::Single, false) => "stlr",
            (Kind::Pair, true) => "ldiapp",
            (Kind::Pair, false) => "stilp",
            (Kind::Scalar, true) => "ldapur",
            (Kind::Scalar, false) => "stlur",
            (Kind::Lane, true) => "ldap1",
            (Kind::Lane, false) => "stl1",
        }
    }
    pub(super) fn enabled(self, p: Profile) -> bool {
        p.mode == 64
            && p.extensions & self.extensions() != 0
            && match self.kind {
                Kind::Scalar => p.options & NO_FP == 0,
                Kind::Lane => p.options & (NO_FP | NO_ASIMD) == 0,
                _ => true,
            }
    }
    fn scale(self) -> u32 {
        match self.kind {
            Kind::Lane => 3,
            Kind::Scalar if self.code & (1 << 23) != 0 => 4,
            _ => self.code >> 30,
        }
    }
    fn displacement(self) -> i64 {
        if !self.writeback() {
            return 0;
        }
        let amount = (if self.pair() { 2 } else { 1 }) << self.scale();
        if self.load() { amount } else { -amount }
    }
    fn constrained(self, base: u16, first: u16, second: u16) -> bool {
        self.pair() && self.load() && first == second
            || self.writeback()
                && base != SP
                && ((first & 31) == (base & 31) || self.pair() && (second & 31) == (base & 31))
    }
    /// An editable example using the minimum feature profile.
    pub fn example(self) -> Instruction<'static> {
        let p = A64.with_extensions(self.extensions());
        let mut i = Instruction::new(p, 0, &[], 0, "");
        let fields = (if self.pair() { 1 << 16 } else { 0 }) | 2 << 5;
        self.decode(&mut i, self.code | fields);
        i.advance = 4;
        i
    }
    /// The form ID, modifiers and availability of [Form::decode].
    pub(super) fn head(self, p: &Profile, w: u32) -> Head {
        let mut modifiers = 0;
        if self.writeback() {
            modifiers |= WRITEBACK;
            if self.load() {
                modifiers |= POST_INDEX;
            }
        }
        let mut available = self.enabled(*p);
        if matches!(self.kind, Kind::Pair | Kind::Single) {
            let x = self.scale() == 3;
            let base = a64::gp(w >> 5 & 31, true, true);
            let t = a64::gp(w & 31, x, false);
            let t2 = a64::gp(w >> 16 & 31, x, false);
            available &= !self.constrained(base, t, t2);
        }
        Head::extended(self.code, modifiers, available)
    }
    pub(super) fn decode(self, i: &mut Instruction<'_>, w: u32) {
        let base = a64::gp(w >> 5 & 31, true, true);
        let load = self.load();
        let scale = self.scale();
        let disp = if self.kind == Kind::Scalar {
            sign(w >> 12, 9)
        } else {
            self.displacement()
        };
        let mem = Mem(memory(base, disp, 8 << scale));
        let head = self.head(&i.profile, w);
        i.available = head.available();
        i.modifiers |= head.modifiers;
        let name = self.mnemonic();
        match self.kind {
            Kind::Pair | Kind::Single => {
                let t = a64::gp(w & 31, scale == 3, false);
                let t2 = a64::gp(w >> 16 & 31, scale == 3, false);
                if self.pair() {
                    let (reads, writes) = if load { (4, 3) } else { (3, 4) };
                    set(i, self.code, name, &[Reg(t), Reg(t2), mem], reads, writes);
                } else {
                    let (reads, writes) = if load { (2, 1) } else { (1, 2) };
                    set(i, self.code, name, &[Reg(t), mem], reads, writes);
                }
            }
            Kind::Scalar => {
                let (reads, writes) = if load { (2, 1) } else { (1, 2) };
                set(
                    i,
                    self.code,
                    name,
                    &[FpView::scalar(scale).op(w), mem],
                    reads,
                    writes,
                );
            }
            Kind::Lane => {
                let (reads, writes) = if load { (5, 1) } else { (1, 4) };
                set(
                    i,
                    self.code,
                    name,
                    &[FpView::V2D.op(w), Imm(1), mem, Imm((w >> 30).into())],
                    reads,
                    writes,
                );
            }
        }
    }

    /// Assemble the selected register and memory operands. A D-lane
    /// operation uses (V2D register, list length one, memory, lane index).
    #[cfg(feature = "asm")]
    pub fn assemble(
        self,
        p: Profile,
        ip: u64,
        args: &[Operand<'_>],
    ) -> Result<Instruction<'static>> {
        validate(p, ip)?;
        if !self.enabled(p) {
            return Err(Error::Profile);
        }
        if args.len() > 4 || args.contains(&Operand::None) {
            return Err(Error::Operand);
        }
        let mut ops = [Operand::None; 5];
        ops[..args.len()].copy_from_slice(args);
        let (_, i) = self.reconstruct(p, ip, &ops)?;
        if !i.available {
            return Err(Error::Operand);
        }
        Ok(i)
    }

    fn reconstruct(
        self,
        p: Profile,
        ip: u64,
        ops: &[Operand<'_>; 5],
    ) -> Result<(u32, Instruction<'static>)> {
        let [Reg(rt), b, c, d, _] = *ops else {
            return Err(Error::Operand);
        };
        let mut word = self.code | u32::from(rt & 31);
        let mem = match self.kind {
            Kind::Pair => {
                let Reg(rt2) = b else {
                    return Err(Error::Operand);
                };
                word |= u32::from(rt2 & 31) << 16;
                c
            }
            Kind::Lane => {
                let Imm(n) = d else {
                    return Err(Error::Operand);
                };
                if n > 1 {
                    return Err(Error::Range);
                }
                word |= (n as u32) << 30;
                c
            }
            _ => b,
        };
        let Mem(m) = mem else {
            return Err(Error::Operand);
        };
        let n = if m.base == SP { 31 } else { m.base & 31 };
        word |= u32::from(n) << 5;
        if self.kind == Kind::Scalar {
            if !(-256..=255).contains(&m.displacement) {
                return Err(Error::Range);
            }
            word |= (m.displacement as u32 & 511) << 12;
        }
        let mut i = Instruction::new(p, ip, &[], 0, "");
        self.decode(&mut i, word);
        if i.operands != *ops {
            return Err(Error::Operand);
        }
        i.advance = 4;
        Ok((word, i))
    }

    #[cfg(feature = "encode")]
    pub(super) fn encode(self, i: &Instruction<'_>) -> Result<u32> {
        if !self.enabled(i.profile) {
            return Err(Error::Profile);
        }
        let (word, check) = self.reconstruct(i.profile, i.ip, &i.operands)?;
        if !check.available || !i.available || check.modifiers != i.modifiers {
            return Err(Error::Operand);
        }
        Ok(word)
    }
}

/// Static transfer properties, including discarded reads and overlap conditions.
pub fn info(i: &Instruction<'_>) -> Option<Info> {
    let f = Form::of(i)?;
    let (word, checked) = f.reconstruct(i.profile, i.ip, &i.operands).ok()?;
    if checked.modifiers != i.modifiers {
        return None;
    }
    let n = word >> 5 & 31;
    let t = word & 31;
    let t2 = word >> 16 & 31;
    let mut read = 1u32 << n;
    let mut written = if f.writeback() { read } else { 0 };
    let mut vr = 0;
    let mut vw = 0;
    let mut constrained = false;
    if matches!(f.kind, Kind::Lane | Kind::Scalar) {
        if !f.load() || f.kind == Kind::Lane {
            vr = 1 << t;
        }
        if f.load() {
            vw = 1 << t;
        }
    } else {
        let mut data = 1 << t;
        if f.pair() {
            data |= 1 << t2;
        }
        data &= 0x7fff_ffff;
        constrained = f.constrained(a64::gp(n, true, true), t as u16, t2 as u16);
        if f.load() {
            written |= data;
        } else {
            read |= data;
        }
    }
    let order = if f.code() == 0xd940_5800 {
        Order::Acquire
    } else if f.load() {
        Order::AcquirePc
    } else {
        Order::Release
    };
    Some(Info {
        form: f,
        order,
        // The access descriptor requests ordering even with discarded
        // destinations. See Arm 102105_M.a_03_en.
        effective_order: order,
        element_bits: 8 << f.scale(),
        elements: if f.pair() { 2 } else { 1 },
        writeback: f.writeback(),
        constrained,
        tagchecked: f.writeback() || n != 31,
        gpr_read: read,
        gpr_written: written,
        vector_read: vr,
        vector_written: vw,
    })
}
