//! A32 and T32 share the low 24 bits. Keep both register list geometry
//! and the writeback role in the form key. The lane itself is editable.
use super::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// A32/T32 NEON structure load/store form key.
pub struct Op {
    key: u32,
    meta: Info,
}

impl Op {
    /// Resolve an exact A32 or T32 form key, excluding register numbers
    /// and lane. Register post-index keys represent Rm by zero.
    pub fn from_code(code: u32) -> Option<Self> {
        let op = split(code)?;
        (op.key == code & 0x00ff_ffff).then_some(op)
    }
    /// Look up the selector, independently of editable operands.
    pub fn of(i: &Instruction<'_>) -> Option<Self> {
        if !matches(i.profile, i.code) {
            return None;
        }
        Self::from_code(i.code)
    }
    /// Return the canonical form ID for `p`.
    pub const fn code(self, p: Profile) -> u32 {
        let prefix = if p.mode == 16 {
            0xf900_0000
        } else {
            0xf400_0000
        };
        prefix | self.key
    }
    pub(super) fn describe(self) -> Info {
        self.meta
    }

    /// Construct a memory operand with the proper transfer width.
    /// A register post-index needs Some(Rm), including Some(0) for R0.
    /// All other forms require None.
    pub fn memory(self, base: u8, index: Option<u8>) -> Result<Memory> {
        self.meta.memory(base.into(), index.map(u16::from))
    }

    /// Transfer whole registers. `fields` selects the mnemonic suffix
    /// digit and `registers` is the physical D register count. The four-D
    /// VLD2/VST2 list uses stride one. Use zero for omitted alignment.
    pub fn multiple(
        load: bool,
        fields: u8,
        element_bits: u8,
        registers: u8,
        stride: u8,
        alignment_bits: u16,
        update: Update,
    ) -> Result<Self> {
        let kind = match (fields, registers, stride) {
            (4, 4, 1) => 0,
            (4, 4, 2) => 1,
            (1, 4, 1) => 2,
            (2, 4, 1) => 3,
            (3, 3, 1) => 4,
            (3, 3, 2) => 5,
            (1, 3, 1) => 6,
            (1, 1, 1) => 7,
            (2, 2, 1) => 8,
            (2, 2, 2) => 9,
            (1, 2, 1) => 10,
            _ => return Err(Error::Operand),
        };
        let a = match alignment_bits {
            0 => 0,
            64 => 1,
            128 => 2,
            256 => 3,
            _ => return Err(Error::Operand),
        };
        let sz = size(element_bits)?;
        Self::select(load, update, kind << 8 | sz << 6 | a << 4, alignment_bits)
    }
    /// A single lane in each of `fields` D registers. The lane index
    /// belongs at operand slot 3. Use zero for omitted alignment.
    pub fn lane(
        load: bool,
        fields: u8,
        element_bits: u8,
        stride: u8,
        alignment_bits: u16,
        update: Update,
    ) -> Result<Self> {
        if !(1..=4).contains(&fields)
            || !matches!(stride, 1 | 2)
            || element_bits == 64
            || (fields == 1 || element_bits == 8) && stride != 1
        {
            return Err(Error::Operand);
        }
        let sz = size(element_bits)?;
        let a = match (fields, element_bits, alignment_bits) {
            (_, _, 0) => 0,
            (1, 32, 32) => 3,
            (4, 32, 128) => 2,
            _ => 1,
        };
        let spacing = u32::from(stride - 1) << (4 + sz);
        Self::select(
            load,
            update,
            0x0080_0000 | sz << 10 | u32::from(fields - 1) << 8 | spacing | a << 4,
            alignment_bits,
        )
    }
    /// Load one structure and replicate its values across all lanes.
    /// VLD1 can fill two adjacent D registers with a single element.
    pub fn replicate(
        fields: u8,
        element_bits: u8,
        registers: u8,
        stride: u8,
        alignment_bits: u16,
        update: Update,
    ) -> Result<Self> {
        let t = match (fields, registers, stride) {
            (1, 1..=2, 1) => registers - 1,
            (2..=4, _, 1..=2) if fields == registers => stride - 1,
            _ => return Err(Error::Operand),
        };
        if element_bits == 64 {
            return Err(Error::Operand);
        }
        let mut sz = size(element_bits)?;
        if fields == 4 && element_bits == 32 && alignment_bits == 128 {
            sz = 3
        }
        let a = u32::from(alignment_bits != 0);
        Self::select(
            true,
            update,
            0x0080_0c00 | u32::from(fields - 1) << 8 | sz << 6 | u32::from(t) << 5 | a << 4,
            alignment_bits,
        )
    }
    fn select(load: bool, update: Update, fields: u32, alignment_bits: u16) -> Result<Self> {
        let code = 0xf400_0000 | u32::from(load) << 21 | fields | update.rm();
        Self::from_code(code)
            .filter(|op| op.meta.alignment_bits == alignment_bits)
            .ok_or(Error::Operand)
    }
}
fn size(bits: u8) -> Result<u32> {
    if matches!(bits, 8 | 16 | 32 | 64) {
        Ok(bits.ilog2() - 3)
    } else {
        Err(Error::Operand)
    }
}

pub(super) fn split(w: u32) -> Option<Op> {
    if !matches!(w & 0xff10_0000, 0xf400_0000 | 0xf900_0000) {
        return None;
    }
    let load = w & 0x0020_0000 != 0;
    let update = Update::from_rm(w & 15);
    let kind = if w & 0x0080_0000 == 0 {
        Kind::Multiple
    } else if w & 0xc00 != 0xc00 {
        Kind::Lane
    } else if load {
        Kind::Replicate
    } else {
        return None;
    };
    let mut meta = Info {
        kind,
        update,
        load,
        fields: 1 + ((w >> 8 & 3) as u8),
        element_bits: 8,
        registers: 1,
        stride: 1,
        alignment_bits: 0,
        transfer_bytes: 0,
        register_mask: 0,
    };
    match kind {
        Kind::Multiple => multiple(&mut meta, w)?,
        Kind::Lane => lane(&mut meta, w)?,
        Kind::Replicate => replicate(&mut meta, w)?,
    }
    meta.transfer_bytes = if kind == Kind::Multiple {
        meta.registers * 8
    } else {
        meta.fields * (meta.element_bits / 8)
    };
    let key = w & 0x00a0_0ff0 & !meta.lane_mask() | update.rm();
    Some(Op { key, meta })
}

fn multiple(meta: &mut Info, w: u32) -> Option<()> {
    let ty = w >> 8 & 15;
    (meta.fields, meta.registers, meta.stride) = match ty {
        0 | 1 => (4, 4, ty as u8 + 1),
        2 => (1, 4, 1),
        3 => (2, 4, 1),
        4 | 5 => (3, 3, ty as u8 - 3),
        6 => (1, 3, 1),
        7 => (1, 1, 1),
        8 | 9 => (2, 2, ty as u8 - 7),
        10 => (1, 2, 1),
        _ => return None,
    };
    let sz = w >> 6 & 3;
    if sz == 3 && meta.fields != 1 {
        return None;
    }
    meta.element_bits = 8 << sz;
    let align = w >> 4 & 3;
    // Explicit alignment must divide the total transfer size.
    let max = 1 + meta.registers.trailing_zeros();
    if align > max {
        return None;
    }
    if align != 0 {
        meta.alignment_bits = 32 << align;
    }
    Some(())
}
fn lane(meta: &mut Info, w: u32) -> Option<()> {
    let sz = w >> 10 & 3;
    meta.element_bits = 8 << sz;
    meta.registers = meta.fields;
    // Only the multi-field 16- and 32-bit encodings carry a stride bit.
    let mut a = w >> 4 & ((2 << sz) - 1);
    if sz > 0 && meta.fields > 1 {
        meta.stride = 1 + ((a >> sz) as u8);
        a &= (1 << sz) - 1;
    }
    meta.alignment_bits = match (meta.fields, sz, a) {
        (_, _, 0) => 0,
        (1, 1, 1) => 16,
        (1, 2, 3) => 32,
        (2, _, 1) => 16 << sz,
        (4, 0, 1) => 32,
        (4, 1 | 2, 1) => 64,
        (4, 2, 2) => 128,
        _ => return None,
    };
    Some(())
}
fn replicate(meta: &mut Info, w: u32) -> Option<()> {
    let sz = w >> 6 & 3;
    let t = (w >> 5 & 1) as u8;
    let a = w & 16 != 0;
    meta.registers = meta.fields;
    if meta.fields == 1 {
        meta.registers += t;
    } else {
        meta.stride += t;
    }
    // For VLD4 the final size code represents a 32-bit element with
    // an explicit 128-bit alignment, not a 64-bit element.
    if sz == 3 {
        if meta.fields != 4 || !a {
            return None;
        }
        meta.element_bits = 32;
        meta.alignment_bits = 128;
    } else {
        meta.element_bits = 8 << sz;
        if a {
            meta.alignment_bits = match meta.fields {
                1 if sz != 0 => 8 << sz,
                2 => 16 << sz,
                4 => {
                    if sz == 0 {
                        32
                    } else {
                        64
                    }
                }
                _ => return None,
            };
        }
    }
    Some(())
}
