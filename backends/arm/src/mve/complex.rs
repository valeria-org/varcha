//! Complex operations, whole-vector carry arithmetic and carry shift.
//! DDI0553B.v C2.4.301, 312, 313, 316, 321, 356, 469 and 473.
use super::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Kind {
    Add,
    AddFloat,
    Multiply,
    Accumulate,
    Carry,
    ShiftCarry,
}
use Kind::*;
const CODES: [u32; 17] = [
    0xee00_0f00,
    0xee10_0f00,
    0xee20_0f00,
    0xfe00_0f00,
    0xfe10_0f00,
    0xfe20_0f00,
    0xfc80_0840,
    0xfc90_0840,
    0xee30_0e00,
    0xfe30_0e00,
    0xfc20_0840,
    0xfc30_0840,
    0xee30_0f00,
    0xee30_1f00,
    0xfe30_0f00,
    0xfe30_1f00,
    0xeea0_0fc0,
];

pub(super) fn forms() -> impl Iterator<Item = Op> {
    CODES.into_iter().filter_map(identify)
}
pub(super) fn identify(w: u32) -> Option<Op> {
    let v = w & 0xfff1_1ff1;
    let (kind, key) = match v {
        0xee30_0f00 | 0xee30_1f00 | 0xfe30_0f00 | 0xfe30_1f00 => (Carry, v),
        _ if w & 0xffe0_1ff0 == 0xeea0_0fc0 => (ShiftCarry, CODES[16]),
        _ if v & 0xefc1_0fff == 0xee00_0f00 => (Add, v & !0x1000),
        _ if v & 0xfeef_ffff == 0xfc80_0840 => (AddFloat, v & !0x100_0000),
        _ if v & 0xfe6f_ffff == 0xfc20_0840 => (Accumulate, v & !0x180_0000),
        _ if v & 0xefff_effe == 0xee30_0e00 => (Multiply, v & !0x1001),
        _ => return None,
    };
    let (name, bits, fp) = match kind {
        Add => {
            let ty = (key >> 20 & 3) as usize;
            let name = if key >> 28 == 15 {
                ["vcadd.i8", "vcadd.i16", "vcadd.i32"][ty]
            } else {
                ["vhcadd.s8", "vhcadd.s16", "vhcadd.s32"][ty]
            };
            (name, 8 << ty, false)
        }
        AddFloat | Multiply | Accumulate => {
            let wide = if kind == Multiply {
                key >> 28 == 15
            } else {
                key & 0x100000 != 0
            };
            let names = if kind == Multiply {
                ["vcmul.f16", "vcmul.f32"]
            } else if kind == Accumulate {
                ["vcmla.f16", "vcmla.f32"]
            } else {
                ["vcadd.f16", "vcadd.f32"]
            };
            (names[usize::from(wide)], if wide { 32 } else { 16 }, true)
        }
        Carry => {
            let k = (key >> 27 & 2) | (key >> 12 & 1);
            (
                ["vadc.i32", "vadci.i32", "vsbc.i32", "vsbci.i32"][k as usize],
                32,
                false,
            )
        }
        ShiftCarry => ("vshlc", 32, false),
    };
    Some(op(key, name, Form::Complex(kind), bits, fp))
}

impl Kind {
    pub(super) fn conflicts(self, bits: u8, args: &[Operand<'_>; 5]) -> bool {
        let [d, n, m, ..] = *args;
        match self {
            Add | AddFloat => bits == 32 && d == m,
            Multiply | Accumulate => bits == 32 && (d == m || d == n),
            ShiftCarry => matches!(n, Reg(13 | 15)),
            Carry => false,
        }
    }

    pub(super) fn unpack(self, i: &mut Instruction<'_>, w: u32, f: Op, slot: bool) {
        let d = q(w >> 13);
        if self == ShiftCarry {
            let count = w >> 16 & 31;
            let args = [
                d,
                Reg((w & 15) as u16),
                Imm(if count == 0 { 32 } else { count.into() }),
            ];
            set(i, f.code, f.name, &args, 3, 3);
            return;
        }
        let rotation = match self {
            Add => 90 + 180 * (w >> 12 & 1),
            AddFloat => 90 + 180 * (w >> 24 & 1),
            Multiply => 90 * ((w >> 11 & 2) | (w & 1)),
            Accumulate => 90 * (w >> 23 & 3),
            Carry => 0,
            ShiftCarry => unreachable!(),
        };
        let args = [d, q(w >> 17), q(w >> 1), Imm(rotation.into())];
        let merge = slot || self == Accumulate;
        set(
            i,
            f.code,
            f.name,
            &args[..if self == Carry { 3 } else { 4 }],
            if merge { 7 } else { 6 },
            1,
        );
        if self == Carry {
            // The carry crosses beats in FPSCR, independently of APSR.
            // VADCI and VSBCI initialize the flags even if beat zero
            // is disabled. Other predicated forms may keep all four.
            let initial = w & 0x1000 != 0;
            let carry = CF << 9;
            let rest = vfp::FPSCR_NZCV & !carry;
            if !initial {
                i.effects.read |= if slot { vfp::FPSCR_NZCV } else { carry };
            }
            if slot && !initial {
                i.effects.written |= vfp::FPSCR_NZCV;
            } else {
                i.effects.written |= carry;
                i.effects.cleared |= rest;
            }
        }
    }

    #[cfg(feature = "encode")]
    pub(super) fn pack(self, i: &Instruction<'_>, code: u32) -> Result<u32> {
        let [d, n, m, r, ..] = i.operands;
        let dest = code | qbits(d)? << 13;
        if self == ShiftCarry {
            let Imm(k @ 1..=32) = m else {
                return Err(Error::Operand);
            };
            return Ok(dest | gpr(n, false)? | ((k as u32 & 31) << 16));
        }
        let ops = dest | qbits(n)? << 17 | qbits(m)? << 1;
        if self == Carry {
            return Ok(ops);
        }
        let Imm(angle @ (0 | 90 | 180 | 270)) = r else {
            return Err(Error::Operand);
        };
        let quarter = (angle / 90) as u32;
        let field = match self {
            Add if quarter & 1 != 0 => (quarter >> 1) << 12,
            AddFloat if quarter & 1 != 0 => (quarter >> 1) << 24,
            Accumulate => quarter << 23,
            Multiply => ((quarter & 2) << 11) | (quarter & 1),
            _ => return Err(Error::Operand),
        };
        Ok(ops | field)
    }
}
