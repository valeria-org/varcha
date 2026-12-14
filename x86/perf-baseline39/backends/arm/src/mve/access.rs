//! DDI 0553B.v C2.4.360-361, 365-366, 480-481 and 485-486.
//! Memory width is the total payload in bits across all active beats,
//! before predication. The address register can be a vector of bases.
use super::*;

const LOAD: u32 = 1 << 20;
const WRITE: u32 = 1 << 21;
const ADD: u32 = 1 << 23;
const PRE: u32 = 1 << 24;
const U: u32 = 1 << 28;
const QD: u32 = 7 << 13;
const RN: u32 = 15 << 16;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Kind {
    Scalar { shift: u8, low: bool },
    Vector { shift: u8 },
    Indexed { shift: u8 },
    List { count: u8 },
}
use Kind::*;

fn interleaved(load: bool, size: usize, pattern: usize) -> &'static str {
    let names = if load {
        [
            [
                "vld20.8", "vld21.8", "vld40.8", "vld41.8", "vld42.8", "vld43.8",
            ],
            [
                "vld20.16", "vld21.16", "vld40.16", "vld41.16", "vld42.16", "vld43.16",
            ],
            [
                "vld20.32", "vld21.32", "vld40.32", "vld41.32", "vld42.32", "vld43.32",
            ],
        ]
    } else {
        [
            [
                "vst20.8", "vst21.8", "vst40.8", "vst41.8", "vst42.8", "vst43.8",
            ],
            [
                "vst20.16", "vst21.16", "vst40.16", "vst41.16", "vst42.16", "vst43.16",
            ],
            [
                "vst20.32", "vst21.32", "vst40.32", "vst41.32", "vst42.32", "vst43.32",
            ],
        ]
    };
    names[size][pattern]
}
fn name(load: bool, unsigned: bool, shift: u8, size: u8) -> Option<&'static str> {
    Some(match (load, unsigned, shift, size) {
        (true, true, 0, 0) => "vldrb.u8",
        (true, true, 0, 1) => "vldrb.u16",
        (true, true, 0, 2) => "vldrb.u32",
        (true, false, 0, 1) => "vldrb.s16",
        (true, false, 0, 2) => "vldrb.s32",
        (true, true, 1, 1) => "vldrh.u16",
        (true, true, 1, 2) => "vldrh.u32",
        (true, false, 1, 2) => "vldrh.s32",
        (true, true, 2, 2) => "vldrw.u32",
        (true, true, 3, 3) => "vldrd.u64",
        (false, _, 0, 0) => "vstrb.8",
        (false, _, 0, 1) => "vstrb.16",
        (false, _, 0, 2) => "vstrb.32",
        (false, _, 1, 1) => "vstrh.16",
        (false, _, 1, 2) => "vstrh.32",
        (false, _, 2, 2) => "vstrw.32",
        (false, _, 3, 3) => "vstrd.64",
        _ => return None,
    })
}

pub(super) fn identify(w: u32) -> Option<Op> {
    if w & 0xee40_0e00 != 0xec00_0e00 {
        return None;
    }
    let load = w & LOAD != 0;
    let u = w & U != 0;
    let size = (w >> 7 & 3) as u8;
    let make = |code, k, bits, n| Some(op(code, n, Form::Memory(k), bits, false));
    let full = w & 0x1000 != 0;
    if full && u && w & PRE == 0 {
        // The size 11 space is shared with other encodings.
        let four = w & 1 != 0;
        if size == 3 || w & ADD == 0 || w & 0x1e != 0 || !four && w & 64 != 0 {
            return None;
        }
        let pattern = (w >> 5 & 3) as usize + if four { 2 } else { 0 };
        return make(
            w & !(QD | RN),
            List {
                count: if four { 4 } else { 2 },
            },
            8 << size,
            interleaved(load, size.into(), pattern),
        );
    }
    let (code, k, shift, size, unsigned) = if full && u {
        if w & 0x0001_0080 != 0 {
            return None;
        }
        let shift = 2 + (w >> 8 & 1) as u8;
        (
            (w & !(QD | RN | 127)) | ADD,
            Vector { shift },
            shift,
            shift,
            true,
        )
    } else if w & (PRE | WRITE) != 0 {
        if size == 3 || !full && !load && u {
            return None;
        }
        let shift = if full { size } else { (w >> 19 & 1) as u8 };
        if !full && size <= shift {
            return None;
        }
        let base = if full { RN } else { 7 << 16 };
        (
            (w & !(QD | base | 127)) | ADD,
            Scalar { shift, low: !full },
            shift,
            size,
            full || u,
        )
    } else {
        if full || w & ADD == 0 || w & 32 != 0 || !load && u {
            return None;
        }
        let shift = ((w >> 5 & 2) | (w >> 4 & 1)) as u8;
        (w & !(QD | RN | 15), Indexed { shift }, shift, size, u)
    };
    make(code, k, 8 << size, name(load, unsigned, shift, size)?)
}

pub(super) fn forms() -> impl Iterator<Item = Op> {
    // Transfer type and element size are part of each key. The sign of
    // an offset and the optional UXTW shift belong to the memory operand.
    let consecutive = [
        0xed90_1e00,
        0xed90_1e80,
        0xed90_1f00,
        0xed80_1e00,
        0xed80_1e80,
        0xed80_1f00,
        0xed90_0e80,
        0xed90_0f00,
        0xed98_0f00,
        0xfd90_0e80,
        0xfd90_0f00,
        0xfd98_0f00,
        0xed80_0e80,
        0xed80_0f00,
        0xed88_0f00,
    ]
    .into_iter()
    .flat_map(|w| [w, w | WRITE, w ^ PRE ^ WRITE]);
    let vector = [0xfd90_1e00, 0xfd90_1f00, 0xfd80_1e00, 0xfd80_1f00]
        .into_iter()
        .flat_map(|w| [w, w | WRITE]);
    let indexed = [
        0xfc90_0e00,
        0xfc90_0e80,
        0xfc90_0f00,
        0xec90_0e80,
        0xec90_0f00,
        0xfc90_0e90,
        0xfc90_0f10,
        0xec90_0f10,
        0xfc90_0f40,
        0xfc90_0fd0,
        0xec80_0e00,
        0xec80_0e80,
        0xec80_0f00,
        0xec80_0e90,
        0xec80_0f10,
        0xec80_0f40,
        0xec80_0fd0,
    ];
    let groups = [0xfc80_1e00, 0xfc80_1e80, 0xfc80_1f00]
        .into_iter()
        .flat_map(|w| [w, w | WRITE, w | LOAD, w | LOAD | WRITE])
        .flat_map(|w| [w, w | 32, w | 1, w | 33, w | 65, w | 97]);
    consecutive
        .chain(vector)
        .chain(indexed)
        .chain(groups)
        .filter_map(identify)
}

impl Kind {
    #[cfg(feature = "asm")]
    pub(super) fn sample(self, code: u32) -> u32 {
        if matches!(self, Indexed { .. } | Vector { .. }) {
            code | 1 << 13
        } else {
            code
        }
    }
    fn width(self, bits: u8) -> u16 {
        match self {
            List { .. } => 128,
            Indexed { shift } | Vector { shift } | Scalar { shift, .. } => {
                (128 / u16::from(bits)) * (8 << shift)
            }
        }
    }
    fn registers(self) -> usize {
        match self {
            List { count } => count.into(),
            _ => 1,
        }
    }
    // A gather destination cannot be the vector used to compute addresses.
    // Scatter takes both as inputs and permits this alias.
    fn constrained(self, code: u32, d: u16, m: Memory) -> bool {
        let load = code & LOAD != 0;
        m.base == 15
            || m.base == 13 && code & WRITE != 0
            || match self {
                List { count } => d + u16::from(count) > 168,
                Vector { .. } => load && m.base == d,
                Indexed { shift } => load && m.index == d || shift == 0 && m.scale != 1,
                _ => false,
            }
    }
    pub(super) fn unpack(self, i: &mut Instruction<'_>, w: u32, op: Op) -> Result<()> {
        let n = self.registers();
        if n > 1 && i.modifiers & IN_VPT != 0 {
            return Err(Error::Context);
        }
        let d = 160 + (w >> 13 & 7) as u16;
        let width = self.width(op.bits);
        let rn = (w >> 16 & 15) as u16;
        let offset = |shift: u8| {
            let abs = i64::from(w & 127) << shift;
            if w & ADD != 0 { abs } else { -abs }
        };
        let m = match self {
            Indexed { shift } => {
                i.modifiers |= INDEXED;
                Memory {
                    index: 160 + (w >> 1 & 7) as u16,
                    // Use a noncanonical scale on a constrained byte shift
                    // so the unavailable encoding stays distinguishable.
                    scale: if w & 1 == 0 {
                        1
                    } else if shift == 0 {
                        0
                    } else {
                        1 << shift
                    },
                    ..memory(rn, 0, width)
                }
            }
            Scalar { shift, low } => memory(if low { rn & 7 } else { rn }, offset(shift), width),
            Vector { shift } => memory(160 + (rn >> 1), offset(shift), width),
            List { .. } => memory(rn, 0, width),
        };
        if w & WRITE != 0 {
            i.modifiers |= WRITEBACK;
            if matches!(self, Scalar { .. }) && w & PRE == 0 {
                i.modifiers |= POST_INDEX
            }
        }
        let mut args = [Operand::None; 5];
        for (k, a) in args[..n].iter_mut().enumerate() {
            *a = Reg(d + k as u16)
        }
        args[n] = Mem(m);
        let vector_mask = (1 << n) - 1;
        let (reads, writes) = if w & LOAD != 0 {
            // Inactive lanes of a regular or gather load are zeroed. In
            // contrast, each deinterleaving beat retains part of every Q.
            (
                if n > 1 {
                    vector_mask | (1 << n)
                } else {
                    1 << n
                },
                vector_mask,
            )
        } else {
            (vector_mask, 1 << n)
        };
        set(i, op.code, op.name, &args, reads, writes);
        i.available = !self.constrained(op.code, d, m);
        Ok(())
    }
    pub(super) fn address(self, i: &Instruction<'_>, x: &mut Info) -> Option<()> {
        let Reg(d @ 160..=167) = i.operands[0] else {
            return None;
        };
        let Mem(m) = i.operands[self.registers()] else {
            return None;
        };
        x.constrained = self.constrained(i.code, d, m);
        let write = i.code & WRITE != 0;
        match m.base {
            k @ 0..=15 => {
                x.gpr_read |= 1 << k;
                if write {
                    x.gpr_written |= 1 << k
                }
            }
            k @ 160..=167 => {
                x.q_read |= 1 << (k - 160);
                if write {
                    x.q_written |= 1 << (k - 160)
                }
            }
            _ => return None,
        }
        if matches!(self, Indexed { .. }) {
            if !(160..=167).contains(&m.index) {
                return None;
            }
            x.q_read |= 1 << (m.index - 160)
        }
        Some(())
    }
}

#[cfg(any(feature = "format", feature = "encode"))]
fn minus_zero(i: &Instruction<'_>, m: Memory) -> bool {
    // Keep an explicit #-0 during exact reconstruction. A new typed
    // request has no original bytes and uses the ordinary #0 spelling.
    if m.displacement != 0 {
        return false;
    }
    let Ok(bytes) = <[u8; 4]>::try_from(i.bytes) else {
        return false;
    };
    let w = if i.profile.options & BIG_ENDIAN != 0 {
        u32::from_be_bytes(bytes)
    } else {
        u32::from_le_bytes(bytes).rotate_left(16)
    };
    w & (ADD | 127) == 0 && identify(w).is_some_and(|op| op.code == i.code)
}

impl Kind {
    #[cfg(feature = "encode")]
    pub(super) fn pack(self, i: &Instruction<'_>, code: u32) -> Result<u32> {
        let d = qbits(i.operands[0])?;
        let n = self.registers();
        let Mem(m) = i.operands[n] else {
            return Err(Error::Operand);
        };
        if self.constrained(code, 160 + d as u16, m) {
            return Err(Error::Operand);
        }
        for (j, &item) in i.operands[..n].iter().enumerate().skip(1) {
            if qbits(item)? != d + j as u32 {
                return Err(Error::Operand);
            }
        }
        let offset = |shift: u8| {
            let abs = m.displacement.unsigned_abs();
            if abs & ((1 << shift) - 1) != 0 {
                return Err(Error::Alignment);
            }
            if abs >> shift > 127 {
                return Err(Error::Range);
            }
            let add = if m.displacement < 0 || minus_zero(i, m) {
                0
            } else {
                ADD
            };
            Ok(add | ((abs >> shift) as u32))
        };
        let base = |max| {
            if m.base <= max {
                Ok(u32::from(m.base) << 16)
            } else {
                Err(Error::Operand)
            }
        };
        let fields = match self {
            Scalar { shift, low } => base(if low { 7 } else { 14 })? | offset(shift)?,
            Vector { shift } => qbits(Reg(m.base))? << 17 | offset(shift)?,
            List { .. } => base(14)?,
            Indexed { shift } => {
                let os = match m.scale {
                    1 => 0,
                    k if k == 1 << shift => 1,
                    _ => return Err(Error::Operand),
                };
                base(14)? | qbits(Reg(m.index))? << 1 | os
            }
        };
        // Op::assemble and encode also compare the unpacked memory width,
        // index, target, unused fields, and all trailing operands.
        Ok((if matches!(self, Scalar { .. } | Vector { .. }) {
            code & !ADD
        } else {
            code
        }) | d << 13
            | fields)
    }

    #[cfg(feature = "format")]
    pub(super) fn render(
        self,
        i: &Instruction<'_>,
        o: &mut varcha_core::printing::Printer<'_, '_>,
    ) -> core::fmt::Result {
        use core::fmt::{Error as E, Write};
        use varcha_core::printing::Role;
        let n = self.registers();
        for (j, &item) in i.operands[..n].iter().enumerate() {
            let Reg(k) = item else { return Err(E) };
            o.separator(j == 0)?;
            o.operand(j);
            if j == 0 && n > 1 {
                o.write_char('{')?
            }
            print::reg(o, k, false)?;
        }
        if n > 1 {
            o.write_char('}')?
        }
        o.separator(false)?;
        o.operand(n);
        let Mem(m) = i.operands[n] else { return Err(E) };
        o.write_char('[')?;
        print::reg(o, m.base, false)?;
        let post = i.modifiers & POST_INDEX != 0;
        let write = i.modifiers & WRITEBACK != 0;
        if post {
            o.write_char(']')?
        }
        if let Indexed { shift } = self {
            o.separator(false)?;
            print::reg(o, m.index, false)?;
            if m.scale != 1 {
                o.separator(false)?;
                o.tag(Role::Keyword, "uxtw")?;
                o.write_str(" #")?;
                o.unsigned(shift.into())?;
            }
        } else if m.displacement != 0
            || minus_zero(i, m)
            || post
            || write && matches!(self, Scalar { low: false, .. })
        {
            o.separator(false)?;
            o.write_char('#')?;
            if minus_zero(i, m) {
                o.tag(Role::Operator, "-")?
            }
            o.integer(m.displacement)?;
        }
        if !post {
            o.write_char(']')?;
            if write {
                o.write_char('!')?
            }
        }
        Ok(())
    }
}
