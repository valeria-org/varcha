//! SVE gather loads and scatter stores. The address register and offset
//! fields are shared between the three address forms. Their interpretation
//! is selected by the operation, never inferred from the register number.
use super::*;

/// Address selection for [Element::gather] and [Element::scatter].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VectorAddress {
    /// Scalar base plus vector offsets. A scaled index is multiplied
    /// by the in-memory element size in bytes.
    Offset {
        /// Extension of each offset. [`Extend::None`] selects 64-bit offsets
        /// in D lanes.
        extend: Extend,
        /// Multiply each offset by the in-memory element size in bytes. Not
        /// available for byte elements.
        scaled: bool,
    },
    /// Vector base and unsigned byte displacement.
    Immediate,
    /// Vector base and 64-bit scalar byte offset. Selects SVE2 LDNT1/STNT1.
    Scalar,
}
impl Element {
    /// Gather into S or D lanes. Supply the in-memory element size, address
    /// class and whether to sign-extend the data or use first-fault handling.
    pub fn gather(
        self,
        memory: Element,
        address: VectorAddress,
        signed_load: bool,
        first_fault: bool,
    ) -> Result<Op> {
        select(self, memory, address, true, signed_load, first_fault)
    }
    /// Scatter S or D lanes to the chosen in-memory element size.
    pub fn scatter(self, memory: Element, address: VectorAddress) -> Result<Op> {
        select(self, memory, address, false, false, false)
    }
}

fn select(
    element: Element,
    memory: Element,
    address: VectorAddress,
    load: bool,
    signed: bool,
    first: bool,
) -> Result<Op> {
    let s = element as u8;
    let size = memory as u8;
    if s < 2 || size > s || signed && size == s {
        return Err(Error::Operand);
    }
    let d = s == 3;
    let base = if !load {
        0xe400_0000
    } else if d {
        0xc400_0000
    } else {
        0x8400_0000
    };
    let op = if load {
        u32::from(!signed) << 1 | u32::from(first)
    } else {
        0
    };
    let (mode, kind) = match address {
        VectorAddress::Immediate => {
            if load {
                (1, 4 | op)
            } else {
                (2 + u32::from(!d), 5)
            }
        }
        VectorAddress::Scalar => {
            if first {
                return Err(Error::Operand);
            }
            if load {
                (
                    0,
                    if signed {
                        4
                    } else if d {
                        6
                    } else {
                        5
                    },
                )
            } else {
                (u32::from(!d) << 1, 1)
            }
        }
        VectorAddress::Offset { extend, scaled } => {
            if scaled && size == 0 || extend == Extend::None && !d {
                return Err(Error::Operand);
            }
            let shift = u32::from(scaled);
            let sx = extend == Extend::Sxtw;
            match (load, extend) {
                (true, Extend::None) => (2 | shift, 4 | op),
                (true, _) => (u32::from(sx) << 1 | shift, op),
                (false, Extend::None) => (shift, 5),
                (false, _) => (u32::from(!d) << 1 | shift, if sx { 6 } else { 4 }),
            }
        }
    };
    Ok(Op(base | u32::from(size) << 23 | mode << 21 | kind << 13))
}

#[derive(Clone, Copy)]
pub(super) struct Access {
    pub(super) address: VectorAddress,
    pub(super) elem: u8,
    pub(super) size: u8,
    pub(super) signed: bool,
    pub(super) first: bool,
}

impl Access {
    #[inline]
    pub(super) fn indexed(self) -> bool {
        self.address != VectorAddress::Immediate
    }
    pub(super) fn get(self, w: u32) -> Memory {
        let n = w >> 5 & 31;
        let m = w >> 16 & 31;
        let width = bits(self.size);
        let zbase = 96 + n as u16;
        match self.address {
            VectorAddress::Offset { scaled, .. } => Memory {
                base: a64::gp(n, true, true),
                index: 96 + m as u16,
                scale: if scaled { 1 << self.size } else { 1 },
                width,
                ..Default::default()
            },
            VectorAddress::Immediate => memory(zbase, i64::from(m << self.size), width),
            VectorAddress::Scalar => Memory {
                base: zbase,
                index: a64::gp(m, true, false),
                scale: 1,
                width,
                ..Default::default()
            },
        }
    }
    #[cfg(feature = "encode")]
    pub(super) fn put(self, m: Memory) -> Result<u32> {
        let second = if self.indexed() {
            r(Reg(m.index))?
        } else {
            if m.displacement < 0 || m.displacement > 31 << self.size {
                return Err(Error::Range);
            }
            if m.displacement & ((1 << self.size) - 1) != 0 {
                return Err(Error::Alignment);
            }
            (m.displacement >> self.size) as u32
        };
        let w = r(Reg(m.base))? << 5 | second << 16;
        // Exact comparison checks the required register classes, SP versus
        // XZR, scale, memory width and absence of unrelated target metadata.
        if self.get(w) != m {
            return Err(Error::Operand);
        }
        Ok(w)
    }
    pub(super) fn describe(self, out: &mut Info, m: Memory) -> Option<()> {
        out.memory_bits = bits(self.size);
        if out.prefetch.is_none() {
            out.registers = 1;
            // LD1Q/ST1Q use the even D element of each 128-bit address pair.
            out.divisor = if self.size == QUAD {
                1
            } else {
                1 << (self.elem - self.size)
            };
        }
        out.first_fault = self.first;
        out.signed_load = self.signed;
        out.address_bits = bits(self.elem) as u8;
        out.address = match self.address {
            VectorAddress::Offset { extend, .. } => {
                out.extend = extend;
                out.vector_read |= 1 << z_index(m.index)?;
                out.gpr_read |= gpr_mask(m.base)?;
                Address::VectorOffset
            }
            VectorAddress::Immediate => {
                out.vector_read |= 1 << z_index(m.base)?;
                Address::VectorBase
            }
            VectorAddress::Scalar => {
                out.vector_read |= 1 << z_index(m.base)?;
                out.gpr_read |= gpr_mask(m.index)?;
                out.non_temporal = self.size != QUAD;
                Address::VectorScalar
            }
        };
        Some(())
    }
}

pub(super) fn lookup(w: u32) -> Option<Form> {
    let size = (w >> 23 & 3) as u8;
    let mode = w >> 21 & 3;
    let kind = w >> 13 & 7;
    // Bit 21 selects the offset scale only in scalar-plus-vector forms.
    // The corresponding byte offsets occupy other classes (such as PRF).
    let scaled = mode & 1 != 0;
    let scale_ok = !scaled || size > 0;
    let load = w & 0xfe00_0000 != 0xe400_0000;
    let (elem, address, signed, first) = if load {
        let elem = if w >> 30 & 1 != 0 { 3 } else { 2 };
        let signed = kind & 2 == 0;
        let first = kind & 1 != 0;
        let (address, signed, first) = match kind {
            0..=3 if scale_ok => {
                let extend = if mode & 2 != 0 {
                    Extend::Sxtw
                } else {
                    Extend::Uxtw
                };
                (VectorAddress::Offset { extend, scaled }, signed, first)
            }
            4..=7 if mode == 1 => (VectorAddress::Immediate, signed, first),
            4..=7 if mode >= 2 && elem == 3 && scale_ok => (
                VectorAddress::Offset {
                    extend: Extend::None,
                    scaled,
                },
                signed,
                first,
            ),
            4..=6 if mode == 0 && (kind == 4 || kind == u32::from(elem) + 3) => {
                (VectorAddress::Scalar, kind == 4, false)
            }
            _ => return None,
        };
        (elem, address, signed, first)
    } else {
        let elem = if mode & 2 != 0 { 2 } else { 3 };
        let (elem, address) = match kind {
            1 if !scaled => (elem, VectorAddress::Scalar),
            4 | 6 if scale_ok => {
                let extend = if kind == 4 {
                    Extend::Uxtw
                } else {
                    Extend::Sxtw
                };
                (elem, VectorAddress::Offset { extend, scaled })
            }
            5 if mode < 2 && scale_ok => (
                3,
                VectorAddress::Offset {
                    extend: Extend::None,
                    scaled,
                },
            ),
            5 if mode >= 2 => (if scaled { 2 } else { 3 }, VectorAddress::Immediate),
            _ => return None,
        };
        (elem, address, false, false)
    };
    if size > elem || signed && size == elem {
        return None;
    }
    let access = Access {
        address,
        elem,
        size,
        signed,
        first,
    };
    let nt = address == VectorAddress::Scalar;
    let name = if load {
        let index = usize::from(size) + if signed { 4 } else { 0 };
        (&[
            ["ld1b", "ld1h", "ld1w", "ld1d", "ld1sb", "ld1sh", "ld1sw"],
            [
                "ldff1b", "ldff1h", "ldff1w", "ldff1d", "ldff1sb", "ldff1sh", "ldff1sw",
            ],
            [
                "ldnt1b", "ldnt1h", "ldnt1w", "ldnt1d", "ldnt1sb", "ldnt1sh", "ldnt1sw",
            ],
        ])[if nt { 2 } else { usize::from(first) }][index]
    } else {
        (&[
            ["st1b", "st1h", "st1w", "st1d"],
            ["stnt1b", "stnt1h", "stnt1w", "stnt1d"],
        ])[usize::from(nt)][usize::from(size)]
    };
    let pg = Pg(if load { Policy::Zero } else { Policy::Filter }, 10, 3);
    let args = [VecReg(elem, 0), pg, Indirect(access), End];
    // LDFF1 may retain old destination elements after a suppressed access.
    let f = if load {
        form(name, args, 6 | u8::from(first)).ffr(first, first)
    } else {
        form(name, args, 3).writes(4)
    };
    Some(if nt { f.sve2() } else { f })
}
