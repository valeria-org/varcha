//! Common A64 layouts. Selection, reserved fields and availability live
//! here for both readers. Expansion uses the original word and IP.
use super::*;
use Kind::*;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Kind {
    Branch,
    Cond,
    Compare,
    Test,
    Indirect,
    Address,
    Add,
    Shift,
    Mask,
    Bitfield,
    Extract,
    Move,
    Triple,
    Select,
    FlagCompare,
    Multiply,
    Transfer,
    FpTransfer,
    Integer,
    FpScalar,
    Simd,
    Extended,
    /// SVE form. Operands and the name come from the recipe of the word.
    Scalable,
    /// SME form, as for `Scalable`.
    Matrix,
}

/// A selected layout: form ID, modifiers, flow, kind and availability.
/// The form ID and the three small fields share one word, so a head moves
/// between functions as two whole-word stores and loads. Separate field
/// stores read back as a whole word would not forward from the store
/// buffer and stall every read.
#[derive(Clone, Copy)]
pub(crate) struct Head {
    pub modifiers: u64,
    // Form ID in bits 31:0, flow in 39:32, kind in 47:40 and availability
    // in bit 48.
    bits: u64,
}

const AVAILABLE: u64 = 1 << 48;

impl Head {
    #[inline]
    pub(crate) const fn of(
        kind: Kind,
        code: u32,
        modifiers: u64,
        flow: Flow,
        available: bool,
    ) -> Self {
        Self {
            modifiers,
            bits: code as u64
                | (flow as u64) << 32
                | (kind as u64) << 40
                | if available { AVAILABLE } else { 0 },
        }
    }

    #[inline]
    fn new(kind: Kind, code: u32) -> Self {
        Self::of(kind, code, 0, Flow::Next, true)
    }

    /// An extension form selected without the editable record. Its name
    /// and operands come from the general decoder of the word.
    #[inline]
    pub(crate) const fn extended(code: u32, modifiers: u64, available: bool) -> Self {
        Self::of(Extended, code, modifiers, Flow::Next, available)
    }

    #[inline]
    pub(crate) const fn with_flow(self, flow: Flow) -> Self {
        Self {
            bits: self.bits & !(0xff << 32) | (flow as u64) << 32,
            ..self
        }
    }

    #[inline]
    pub(crate) const fn code(self) -> u32 {
        self.bits as u32
    }

    #[inline]
    pub(crate) const fn available(self) -> bool {
        self.bits & AVAILABLE != 0
    }

    #[inline]
    pub(crate) const fn flow(self) -> Flow {
        // The arms follow the discriminants, so the match folds away.
        match (self.bits >> 32) as u8 & 7 {
            0 => Flow::Next,
            1 => Flow::Branch,
            2 => Flow::Conditional,
            3 => Flow::Call,
            4 => Flow::Return,
            5 => Flow::Indirect,
            6 => Flow::Trap,
            _ => Flow::Stop,
        }
    }

    #[inline]
    pub(crate) const fn kind(self) -> Kind {
        match (self.bits >> 40) as u8 & 31 {
            0 => Branch,
            1 => Cond,
            2 => Compare,
            3 => Test,
            4 => Indirect,
            5 => Address,
            6 => Add,
            7 => Shift,
            8 => Mask,
            9 => Bitfield,
            10 => Extract,
            11 => Move,
            12 => Triple,
            13 => Select,
            14 => FlagCompare,
            15 => Multiply,
            16 => Transfer,
            17 => FpTransfer,
            18 => Integer,
            19 => FpScalar,
            20 => Simd,
            21 => Extended,
            22 => Scalable,
            _ => Matrix,
        }
    }
}

/// CSEL and CCMP families share the condition field, but CCMP has
/// separate encodings for Rm and imm5, and a fixed zero at bit 4.
#[inline]
pub(crate) fn conditional_data(w: u32) -> Option<Head> {
    let mut h = if w & 0x3fe0_0800 == 0x1a80_0000 {
        Head::new(Select, w & 0xffe0_0c00)
    } else if w & 0x3fe0_0410 == 0x3a40_0000 {
        Head::new(FlagCompare, w & 0xffe0_0c10)
    } else {
        return None;
    };
    h.modifiers = PRED | u64::from(w >> 12 & 15);
    Some(h)
}

/// Keep extension-specific selectors outside the common families. This
/// includes ADDG/SUBG, compare branches, authenticated branches, STGP and
/// extension-specific system instructions.
#[inline(never)]
pub(crate) fn select(p: &Profile, w: u32) -> Result<Option<Head>> {
    let x = w >> 31 != 0;
    let op = w >> 29 & 3;
    let h = match (w >> 24) & 31 {
        0x10 => {
            let mut h = Head::new(Address, w & 0x9f00_0000);
            if x {
                h.modifiers = PAGE;
            }
            h
        }
        0x11 if w & 0x0080_0000 == 0 => Head::new(Add, w & 0xff80_0000),
        0x12 if w & 0x0080_0000 == 0 => {
            mask_shape(w, x)?;
            Head::new(Mask, w & 0xff80_0000)
        }
        0x12 => {
            if !x && w >> 21 & 3 >= 2 || op == 1 {
                return Err(Error::Invalid);
            }
            Head::new(Move, w & 0xff80_0000)
        }
        0x13 if w & 0x0080_0000 == 0 => {
            if op == 3 || w >> 22 & 1 != w >> 31 || !x && w & 0x0020_8000 != 0 {
                return Err(Error::Invalid);
            }
            Head::new(Bitfield, w & 0xffc0_0000)
        }
        0x13 if w & 0x7fa0_0000 == 0x1380_0000 => {
            if w >> 22 & 1 != w >> 31 || !x && w & 0x8000 != 0 {
                return Err(Error::Invalid);
            }
            Head::new(Extract, w & 0xffe0_0000)
        }
        0x0a | 0x0b if w & 0x0120_0000 != 0x0120_0000 => {
            if !x && w & 0x8000 != 0 || w & 0x01c0_0000 == 0x01c0_0000 {
                return Err(Error::Invalid);
            }
            Head::new(Shift, w & 0xff20_0000)
        }
        0x14..=0x17 if w & 0x7c00_0000 == 0x1400_0000 => {
            let h = Head::new(Branch, w & 0xfc00_0000);
            if x {
                Head {
                    modifiers: LINK,
                    ..h.with_flow(Flow::Call)
                }
            } else {
                h.with_flow(Flow::Branch)
            }
        }
        0x14 if w >> 24 == 0x54 => {
            let flow = if w & 15 < 14 {
                Flow::Conditional
            } else {
                Flow::Branch
            };
            let available = w & 16 == 0 || p.options & HBC != 0;
            Head::of(
                Cond,
                w & 0xff00_0010,
                PRED | u64::from(w & 15),
                flow,
                available,
            )
        }
        0x14..=0x17 if w & 0x7c00_0000 == 0x3400_0000 => Head::new(
            if w & 0x0200_0000 == 0 { Compare } else { Test },
            w & 0xff00_0000,
        )
        .with_flow(Flow::Conditional),
        0x16 => {
            let code = w & 0xffff_fc1f;
            let (modifiers, flow) = match code {
                0xd61f_0000 => (0, Flow::Indirect),
                0xd63f_0000 => (LINK, Flow::Call),
                0xd65f_0000 => (0, Flow::Return),
                _ => return Ok(None),
            };
            Head::of(Indirect, code, modifiers, flow, true)
        }
        0x1a if matches!(
            w & 0x7fe0_fc00,
            0x1ac0_0800
                | 0x1ac0_0c00
                | 0x1ac0_2000
                | 0x1ac0_2400
                | 0x1ac0_2800
                | 0x1ac0_2c00
                | 0x1a00_0000
                | 0x3a00_0000
                | 0x5a00_0000
                | 0x7a00_0000
        ) =>
        {
            Head::new(Triple, w & 0xffe0_fc00)
        }
        0x1a => match conditional_data(w) {
            Some(h) => h,
            None => return integer::brief(p, w),
        },
        0x1b if w & 0x7fe0_0000 == 0x1b00_0000 => Head::new(Multiply, w & 0xffe0_8000),
        0x00 | 0x0b | 0x11 | 0x14 | 0x15 | 0x1b => return integer::brief(p, w),
        0x0c | 0x0d | 0x1c | 0x1d => return transfer::select(p, w),
        0x1e | 0x1f if w & 0x6000_0000 == 0 => return float::brief(p, w),
        0x08 | 0x09 | 0x18 | 0x19 => {
            let Some((code, modifiers, available)) = load::brief(w)? else {
                return Ok(None);
            };
            Head::of(Transfer, code, modifiers, Flow::Next, available)
        }
        _ => return Ok(None),
    };
    Ok(Some(h))
}

/// [select] for `w & 0x1a00_0000 == 0`: SVE (bits 28:25 == 0010, with SME
/// checked first where SME claims an SVE encoding), primary SME (bit 31 == 1,
/// bits 28:25 == 0000), and the remaining op0=0 op1=0000 encodings (UDF).
#[inline(never)]
pub(crate) fn scalable(p: &Profile, w: u32) -> Result<Option<Head>> {
    if w & 0x0400_0000 != 0 {
        if crate::sme::claims_scalable(w) {
            return crate::sme::brief(p, w);
        }
        return crate::sve::brief(p, w).map(Some);
    }
    if (w as i32) < 0 {
        return crate::sme::brief(p, w);
    }
    integer::brief(p, w)
}

impl Kind {
    pub(crate) fn name(self, w: u32) -> &'static str {
        // Use shared storage. On Windows x64, indexing an inline array
        // literal can materialize every string view on the stack per use.
        static LOGICAL: [&str; 8] = ["and", "bic", "orr", "orn", "eor", "eon", "ands", "bics"];
        static MASK: [&str; 4] = ["and", "orr", "eor", "ands"];
        static BITFIELD: [&str; 3] = ["sbfm", "bfm", "ubfm"];
        static MOVE: [&str; 4] = ["movn", "", "movz", "movk"];
        static CARRY: [&str; 4] = ["adc", "adcs", "sbc", "sbcs"];
        static SELECT: [&str; 4] = ["csel", "csinc", "csinv", "csneg"];
        static ADD_SUB: [&str; 4] = ["add", "adds", "sub", "subs"];

        let op = (w >> 29 & 3) as usize;
        let x = w >> 31 != 0;
        match self {
            Branch => {
                if x {
                    "bl"
                } else {
                    "b"
                }
            }
            Cond => {
                if w & 16 == 0 {
                    "b"
                } else {
                    "bc"
                }
            }
            Compare => {
                if w >> 24 & 1 == 0 {
                    "cbz"
                } else {
                    "cbnz"
                }
            }
            Test => {
                if w >> 24 & 1 == 0 {
                    "tbz"
                } else {
                    "tbnz"
                }
            }
            Indirect => match w & 0xffff_fc1f {
                0xd61f_0000 => "br",
                0xd63f_0000 => "blr",
                _ => "ret",
            },
            Address => {
                if x {
                    "adrp"
                } else {
                    "adr"
                }
            }
            Shift if w >> 24 & 1 == 0 => LOGICAL[op * 2 + (w >> 21 & 1) as usize],
            Mask => MASK[op],
            Bitfield => BITFIELD[op],
            Extract => "extr",
            Move => MOVE[op],
            Multiply => {
                if w >> 15 & 1 == 0 {
                    "madd"
                } else {
                    "msub"
                }
            }
            Triple if w >> 21 & 7 == 0 => CARRY[op],
            Triple => match w >> 10 & 63 {
                2 => "udiv",
                3 => "sdiv",
                8 => "lslv",
                9 => "lsrv",
                10 => "asrv",
                _ => "rorv",
            },
            Select => SELECT[((w >> 29 & 2) | (w >> 10 & 1)) as usize],
            FlagCompare => {
                if w >> 30 & 1 == 0 {
                    "ccmn"
                } else {
                    "ccmp"
                }
            }
            Transfer => load::brief_name(w),
            FpTransfer => transfer::name(w),
            Integer => integer::selected(w).mnemonic(),
            FpScalar => float::name(w),
            Simd => simd::name(w),
            Scalable => crate::sve::name(w),
            Matrix => crate::sme::name(w),
            Extended => unreachable!(),
            Add | Shift => ADD_SUB[op],
        }
    }

    pub(crate) fn write_operands(self, w: u32, ip: u64, out: &mut [Operand<'_>; 5]) {
        let x = w >> 31 != 0;
        let d = w & 31;
        let n = w >> 5 & 31;
        let m = w >> 16 & 31;
        let rd = Reg(gp(d, x, false));
        let rn = Reg(gp(n, x, false));
        let rm = Reg(gp(m, x, false));
        let op = w >> 29 & 3;
        let rel = |v, b| To(ip.wrapping_add_signed(sign(v, b) * 4));
        let z = Operand::None;
        let imm = |v: u32| Imm(u64::from(v));
        *out = match self {
            Branch => [rel(w, 26), z, z, z, z],
            Cond => [rel(w >> 5, 19), z, z, z, z],
            Compare => [rd, rel(w >> 5, 19), z, z, z],
            Test => [
                rd,
                imm((w >> 19 & 31) | ((w >> 31) << 5)),
                rel(w >> 5, 14),
                z,
                z,
            ],
            Indirect => [rn, z, z, z, z],
            Address => {
                let off = sign((w >> 5 & 0x7ffff) << 2 | (w >> 29 & 3), 21);
                let target = if x {
                    (ip & !4095).wrapping_add_signed(off * 4096)
                } else {
                    ip.wrapping_add_signed(off)
                };
                [Reg(gp(d, true, false)), To(target), z, z, z]
            }
            Add => [
                Reg(gp(d, x, op & 1 == 0)),
                Reg(gp(n, x, true)),
                imm(w >> 10 & 4095),
                imm((w >> 22 & 1) * 12),
                z,
            ],
            Shift => [rd, rn, rm, imm(w >> 22 & 3), imm(w >> 10 & 63)],
            Mask => [
                Reg(gp(d, x, op != 3)),
                rn,
                Imm(expand_mask(w, x).expect("validated logical mask")),
                z,
                z,
            ],
            Bitfield => [rd, rn, imm(w >> 16 & 63), imm(w >> 10 & 63), z],
            Extract => [rd, rn, rm, imm(w >> 10 & 63), z],
            Move => [rd, imm(w >> 5 & 65535), imm((w >> 21 & 3) * 16), z, z],
            Triple | Select => [rd, rn, rm, z, z],
            FlagCompare => [rn, if w & 0x800 != 0 { imm(m) } else { rm }, imm(d), z, z],
            Multiply => [rd, rn, rm, Reg(gp(w >> 10 & 31, x, false)), z],
            FpTransfer => return transfer::write_operands(w, ip, out),
            Integer => return integer::selected(w).write_operands(w, out),
            FpScalar => return float::write_operands(w, out),
            Simd => return simd::write_operands(w, out),
            Scalable => return crate::sve::write_operands(w, out),
            Matrix => return crate::sme::write_operands(w, out),
            Transfer | Extended => unreachable!(),
        }
    }
}

impl Head {
    pub(crate) fn fill(self, i: &mut Instruction<'_>, w: u32) -> Result<()> {
        i.code = self.code();
        i.flow = self.flow();
        i.available = self.available();
        i.modifiers = self.modifiers;
        let kind = self.kind();
        if kind == Transfer {
            load::fill(i, w);
            return Ok(());
        }
        if kind == Integer {
            integer::selected(w).fill(i, w);
            return Ok(());
        }
        if kind == Simd {
            return simd::fill(i, w);
        }
        if kind == FpScalar {
            float::fill(i, w);
            return Ok(());
        }
        i.mnemonic = kind.name(w);
        kind.write_operands(w, i.ip, &mut i.operands);
        let op = w >> 29 & 3;
        let (reads, writes) = match kind {
            Branch => (0, 0),
            Cond => {
                pred(i, w & 15);
                (0, 0)
            }
            Compare | Test | Indirect => (1, 0),
            Address => (0, 1),
            Add | Shift => {
                let logical = kind == Shift && w >> 24 & 1 == 0;
                if logical && op == 3 {
                    i.effects.written = NF | ZF;
                    i.effects.cleared = CF | VF;
                } else if !logical && op & 1 != 0 {
                    i.effects.written = NZCV;
                }
                (if kind == Add { 2 } else { 6 }, 1)
            }
            Mask => {
                if op == 3 {
                    i.effects.written = NF | ZF;
                    i.effects.cleared = CF | VF;
                }
                (2, 1)
            }
            Bitfield => (if op == 1 { 3 } else { 2 }, 1),
            Extract => (6, 1),
            Move => (u8::from(op == 3), 1),
            Triple => {
                if w >> 21 & 7 == 0 {
                    i.effects.read = CF;
                    if op & 1 != 0 {
                        i.effects.written = NZCV
                    }
                }
                (6, 1)
            }
            Select => {
                let cc = w >> 12 & 15;
                pred(i, cc);
                (if cc >= 14 { 2 } else { 6 }, 1)
            }
            FlagCompare => {
                pred(i, w >> 12 & 15);
                i.effects.written = NZCV;
                (if w & 0x800 != 0 { 1 } else { 3 }, 0)
            }
            Multiply => (14, 1),
            FpTransfer => transfer::access(w),
            FpScalar | Simd | Integer | Transfer | Extended | Scalable | Matrix => {
                unreachable!()
            }
        };
        i.effects.reads = reads;
        i.effects.writes = writes;
        Ok(())
    }
}
