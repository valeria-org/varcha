//! MVE two-Q operations, immediate shifts and modified constants.
//! Form IDs are actual words with Qd/Qm clear and a valid representative
//! immediate. Keep the cmode field and the distinct full-width VSHLL class.
use super::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Kind {
    Plain,
    Merge,
    Reverse64,
    Constant,
    Logical,
    Left,
    Right,
    InsertLeft,
    InsertRight,
    Fixed,
    Narrow,
    Long,
    Full,
}
use Kind::*;

const Q_FIELDS: u32 = 0xe00e;
const T: u32 = 1 << 12;
const U: u32 = 1 << 28;
const SIZE: u32 = 0xc0000;

fn unary(code: u32, name: &'static str, kind: Kind, bits: u8, fp: bool) -> Op {
    op(code, name, Form::Unary(kind), bits, fp)
}

pub(super) fn identify(w: u32) -> Option<Op> {
    // All four classes require D=0. Only the modified constant has
    // register-independent payload in the low five bits.
    let key = w & !Q_FIELDS;
    match w & 0xefc0_0000 {
        0xef80_0000 if w & 0xeff8_10d0 == 0xef80_0050 => modified(w),
        0xef80_0000 if w & 0xfff0_0000 == 0xffb0_0000 && w & 0x10 == 0 => pair(key),
        0xef80_0000 => shift(key),
        0xee00_0000 => mixed(key),
        0xee80_0000 => change_width(key),
        _ => None,
    }
}

// DDI0553B.v C2.4.396, .309, .414 and .425. Even VMOV.F32 uses
// ExtType_Mve. The encoded immediate represents the input to VMVN/VBIC.
fn modified(w: u32) -> Option<Op> {
    let code = w & !(U | 0x0007_e00f);
    let cmode = w >> 8 & 15;
    let neg = w & 32 != 0;
    let (name, bits, kind) = match (cmode, neg) {
        (15, true) => return None,
        (15, false) => ("vmov.f32", 32, Constant),
        (14, true) => ("vmov.i64", 64, Constant),
        (14, false) => ("vmov.i8", 8, Constant),
        (9 | 11, false) => ("vorr.i16", 16, Logical),
        (9 | 11, true) => ("vbic.i16", 16, Logical),
        (8 | 10, false) => ("vmov.i16", 16, Constant),
        (8 | 10, true) => ("vmvn.i16", 16, Constant),
        (1 | 3 | 5 | 7, false) => ("vorr.i32", 32, Logical),
        (1 | 3 | 5 | 7, true) => ("vbic.i32", 32, Logical),
        (_, true) => ("vmvn.i32", 32, Constant),
        (_, false) => ("vmov.i32", 32, Constant),
    };
    Some(unary(code, name, kind, bits, false))
}

// Two registers, same size. FP encodings reserve sizes 0 and 3.
fn pair(code: u32) -> Option<Op> {
    let size = (code >> 18 & 3) as usize;
    let bits = 8 << size;
    let key = code & !SIZE;
    let integer = match key {
        0xffb0_0040 => {
            return Some(unary(
                code,
                ["vrev64.8", "vrev64.16", "vrev64.32"].get(size)?,
                Reverse64,
                bits,
                false,
            ));
        }
        0xffb0_00c0 => {
            return Some(unary(
                code,
                ["vrev32.8", "vrev32.16"].get(size)?,
                Plain,
                bits,
                false,
            ));
        }
        0xffb0_0140 if size == 0 => return Some(unary(code, "vrev16.8", Plain, 8, false)),
        0xffb0_05c0 if size == 0 => return Some(unary(code, "vmvn", Plain, 8, false)),
        0xffb0_0440 => Some(["vcls.s8", "vcls.s16", "vcls.s32"]),
        0xffb0_04c0 => Some(["vclz.i8", "vclz.i16", "vclz.i32"]),
        0xffb0_0740 => Some(["vqabs.s8", "vqabs.s16", "vqabs.s32"]),
        0xffb0_07c0 => Some(["vqneg.s8", "vqneg.s16", "vqneg.s32"]),
        0xffb1_0340 => Some(["vabs.s8", "vabs.s16", "vabs.s32"]),
        0xffb1_03c0 => Some(["vneg.s8", "vneg.s16", "vneg.s32"]),
        _ => None,
    };
    if let Some(names) = integer {
        return Some(unary(code, names.get(size)?, Plain, bits, false));
    }
    let names = match key {
        0xffb1_0740 => ["vabs.f16", "vabs.f32"],
        0xffb1_07c0 => ["vneg.f16", "vneg.f32"],
        0xffb2_0440 => ["vrintn.f16", "vrintn.f32"],
        0xffb2_04c0 => ["vrintx.f16", "vrintx.f32"],
        0xffb2_0540 => ["vrinta.f16", "vrinta.f32"],
        0xffb2_05c0 => ["vrintz.f16", "vrintz.f32"],
        0xffb2_06c0 => ["vrintm.f16", "vrintm.f32"],
        0xffb2_07c0 => ["vrintp.f16", "vrintp.f32"],
        0xffb3_0040 => ["vcvta.s16.f16", "vcvta.s32.f32"],
        0xffb3_00c0 => ["vcvta.u16.f16", "vcvta.u32.f32"],
        0xffb3_0140 => ["vcvtn.s16.f16", "vcvtn.s32.f32"],
        0xffb3_01c0 => ["vcvtn.u16.f16", "vcvtn.u32.f32"],
        0xffb3_0240 => ["vcvtp.s16.f16", "vcvtp.s32.f32"],
        0xffb3_02c0 => ["vcvtp.u16.f16", "vcvtp.u32.f32"],
        0xffb3_0340 => ["vcvtm.s16.f16", "vcvtm.s32.f32"],
        0xffb3_03c0 => ["vcvtm.u16.f16", "vcvtm.u32.f32"],
        0xffb3_0640 => ["vcvt.f16.s16", "vcvt.f32.s32"],
        0xffb3_06c0 => ["vcvt.f16.u16", "vcvt.f32.u32"],
        0xffb3_0740 => ["vcvt.s16.f16", "vcvt.s32.f32"],
        0xffb3_07c0 => ["vcvt.u16.f16", "vcvt.u32.f32"],
        _ => return None,
    };
    Some(unary(
        code,
        names.get(size.checked_sub(1)?)?,
        Plain,
        bits,
        true,
    ))
}

// The same size and T fields select absolute min/max, precision conversions,
// narrowing moves or the separate full-width VSHLL encoding.
fn mixed(code: u32) -> Option<Op> {
    let size = (code >> 18 & 3) as usize;
    let top = usize::from(code & T != 0);
    let key = code & !T;
    let (name, bits, kind) = match key {
        0xee3f_0e01 => (["vcvtb.f16.f32", "vcvtt.f16.f32"][top], 32, Merge),
        0xfe3f_0e01 => (["vcvtb.f32.f16", "vcvtt.f32.f16"][top], 16, Plain),
        0xee3f_0e81 => (["vmaxnma.f32", "vminnma.f32"][top], 32, Merge),
        0xfe3f_0e81 => (["vmaxnma.f16", "vminnma.f16"][top], 16, Merge),
        _ => {
            let sel = 2 * size + top;
            let (names, kind, base): (&[&str], _, u8) = match key & !SIZE {
                0xee33_0e81 => (
                    &[
                        "vmaxa.s8",
                        "vmina.s8",
                        "vmaxa.s16",
                        "vmina.s16",
                        "vmaxa.s32",
                        "vmina.s32",
                    ],
                    Merge,
                    8,
                ),
                0xee33_0e01 => (
                    &["vqmovnb.s16", "vqmovnt.s16", "vqmovnb.s32", "vqmovnt.s32"],
                    Merge,
                    16,
                ),
                0xfe33_0e01 => (
                    &["vqmovnb.u16", "vqmovnt.u16", "vqmovnb.u32", "vqmovnt.u32"],
                    Merge,
                    16,
                ),
                0xee31_0e81 => (
                    &[
                        "vqmovunb.s16",
                        "vqmovunt.s16",
                        "vqmovunb.s32",
                        "vqmovunt.s32",
                    ],
                    Merge,
                    16,
                ),
                0xfe31_0e81 => (
                    &["vmovnb.i16", "vmovnt.i16", "vmovnb.i32", "vmovnt.i32"],
                    Merge,
                    16,
                ),
                0xee31_0e01 | 0xfe31_0e01 => (long_names(key), Full, 8),
                _ => return None,
            };
            return Some(unary(code, names.get(sel)?, kind, base << size, false));
        }
    };
    Some(unary(code, name, kind, bits, true))
}

fn long_names(w: u32) -> &'static [&'static str; 4] {
    if w & U == 0 {
        &["vshllb.s8", "vshllt.s8", "vshllb.s16", "vshllt.s16"]
    } else {
        &["vshllb.u8", "vshllt.u8", "vshllb.u16", "vshllt.u16"]
    }
}

// T1 VSHLL shares the zero-count encoding with VMOVL. Narrowing shifts
// instead encode the input element width minus the requested shift count.
fn change_width(w: u32) -> Option<Op> {
    let field = w >> 16 & 31;
    let index = match field {
        8..=15 => 0,
        16..=31 => 1,
        _ => return None,
    };
    let sel = index * 2 + usize::from(w & T != 0);
    let base = 8u32 << index;
    let code = w & !((base - 1) << 16);
    let key = w & !(T | 0x001f0000);
    if key & !U == 0xeea0_0f40 {
        if field == base {
            let names = if w & U == 0 {
                ["vmovlb.s8", "vmovlt.s8", "vmovlb.s16", "vmovlt.s16"]
            } else {
                ["vmovlb.u8", "vmovlt.u8", "vmovlb.u16", "vmovlt.u16"]
            };
            return Some(unary(code, names[sel], Plain, base as u8, false));
        }
        // Keep a representative shift by one to distinguish the VMOVL ID.
        return Some(unary(
            code | 0x10000,
            long_names(w)[sel],
            Long,
            base as u8,
            false,
        ));
    }
    let names = match key {
        0xee80_0f40 => ["vqshrnb.s16", "vqshrnt.s16", "vqshrnb.s32", "vqshrnt.s32"],
        0xfe80_0f40 => ["vqshrnb.u16", "vqshrnt.u16", "vqshrnb.u32", "vqshrnt.u32"],
        0xee80_0f41 => [
            "vqrshrnb.s16",
            "vqrshrnt.s16",
            "vqrshrnb.s32",
            "vqrshrnt.s32",
        ],
        0xfe80_0f41 => [
            "vqrshrnb.u16",
            "vqrshrnt.u16",
            "vqrshrnb.u32",
            "vqrshrnt.u32",
        ],
        0xee80_0fc0 => [
            "vqshrunb.s16",
            "vqshrunt.s16",
            "vqshrunb.s32",
            "vqshrunt.s32",
        ],
        0xfe80_0fc0 => [
            "vqrshrunb.s16",
            "vqrshrunt.s16",
            "vqrshrunb.s32",
            "vqrshrunt.s32",
        ],
        0xee80_0fc1 => ["vshrnb.i16", "vshrnt.i16", "vshrnb.i32", "vshrnt.i32"],
        0xfe80_0fc1 => ["vrshrnb.i16", "vrshrnt.i16", "vrshrnb.i32", "vrshrnt.i32"],
        _ => return None,
    };
    Some(unary(code, names[sel], Narrow, (base * 2) as u8, false))
}

// The highest set bit of imm6 selects size for same-width shifts. Fixed
// conversions use a separate size bit and carry 64 minus the fraction bits.
fn shift(w: u32) -> Option<Op> {
    let field = w >> 16 & 63;
    let size = match field {
        8..=15 => 0,
        16..=31 => 1,
        32..=63 => 2,
        _ => return None,
    };
    let bits = 8u32 << size;
    let key = w & !0x003f_0000;
    let (kind, names) = match key {
        0xef80_0050 => (Right, ["vshr.s8", "vshr.s16", "vshr.s32"]),
        0xff80_0050 => (Right, ["vshr.u8", "vshr.u16", "vshr.u32"]),
        0xef80_0250 => (Right, ["vrshr.s8", "vrshr.s16", "vrshr.s32"]),
        0xff80_0250 => (Right, ["vrshr.u8", "vrshr.u16", "vrshr.u32"]),
        0xff80_0450 => (InsertRight, ["vsri.8", "vsri.16", "vsri.32"]),
        0xef80_0550 => (Left, ["vshl.i8", "vshl.i16", "vshl.i32"]),
        0xff80_0550 => (InsertLeft, ["vsli.8", "vsli.16", "vsli.32"]),
        0xff80_0650 => (Left, ["vqshlu.s8", "vqshlu.s16", "vqshlu.s32"]),
        0xef80_0750 => (Left, ["vqshl.s8", "vqshl.s16", "vqshl.s32"]),
        0xff80_0750 => (Left, ["vqshl.u8", "vqshl.u16", "vqshl.u32"]),
        _ => {
            let (name, width) = match key {
                0xef80_0c50 => ("vcvt.f16.s16", 16),
                0xff80_0c50 => ("vcvt.f16.u16", 16),
                0xef80_0d50 => ("vcvt.s16.f16", 16),
                0xff80_0d50 => ("vcvt.u16.f16", 16),
                0xef80_0e50 => ("vcvt.f32.s32", 32),
                0xff80_0e50 => ("vcvt.f32.u32", 32),
                0xef80_0f50 => ("vcvt.s32.f32", 32),
                0xff80_0f50 => ("vcvt.u32.f32", 32),
                _ => return None,
            };
            let min = 64 - width;
            return (field >= min).then(|| unary(key | min << 16, name, Fixed, width as u8, true));
        }
    };
    Some(unary(
        key | bits << 16,
        names[size],
        kind,
        bits as u8,
        false,
    ))
}

impl Kind {
    pub(super) fn unpack(self, i: &mut Instruction<'_>, w: u32, f: Op, slot: bool) {
        let d = q(w >> 13);
        let m = q(w >> 1);
        let bits = u32::from(f.bits);
        let field = w >> 16 & 63;
        let preserve = slot || matches!(self, Merge | Narrow | InsertLeft | InsertRight | Logical);
        let reads = u8::from(preserve);
        let amount = match self {
            Constant | Logical => {
                let raw = (w >> 21 & 0x80) | (w >> 12 & 0x70) | (w & 15);
                set(
                    i,
                    f.code,
                    f.name,
                    &[d, Imm(neon::shift::expanded(w, raw))],
                    reads,
                    1,
                );
                return;
            }
            Plain | Merge | Reverse64 => {
                set(i, f.code, f.name, &[d, m], reads | 2, 1);
                return;
            }
            Left | InsertLeft => field - bits,
            Right | InsertRight => bits * 2 - field,
            Long => (field & 31) - bits,
            Narrow => bits - field,
            Full => bits,
            Fixed => 64 - field,
        };
        set(i, f.code, f.name, &[d, m, Imm(amount.into())], reads | 2, 1);
    }

    #[cfg(feature = "encode")]
    pub(super) fn pack(self, i: &Instruction<'_>, f: Op) -> Result<u32> {
        let [a, b, c, ..] = i.operands;
        let base = f.code | qbits(a)? << 13;
        if matches!(self, Constant | Logical) {
            let Imm(value) = b else {
                return Err(Error::Operand);
            };
            // A32 uses bit 24 for imm8[7], T32 uses bit 28.
            let payload = neon::shift::compressed(base, value)?;
            return Ok(base | (payload & 0x0007_000f) | (payload & 0x0100_0000) << 4);
        }
        let base = base | qbits(b)? << 1;
        if matches!(self, Plain | Merge | Reverse64) {
            return Ok(base);
        }
        let Imm(n) = c else {
            return Err(Error::Operand);
        };
        let bits = u64::from(f.bits);
        let field = match self {
            Left | InsertLeft if n < bits => bits + n,
            Right | InsertRight if (1..=bits).contains(&n) => 2 * bits - n,
            Fixed if (1..=bits).contains(&n) => 64 - n,
            Narrow if (1..=bits / 2).contains(&n) => bits - n,
            Long if (1..bits).contains(&n) => 32 + bits + n,
            Full if n == bits => return Ok(base),
            _ => return Err(Error::Range),
        };
        Ok((base & !0x003f_0000) | (field as u32) << 16)
    }

    #[cfg(feature = "format")]
    pub(super) fn render(
        self,
        i: &Instruction<'_>,
        o: &mut varcha_core::printing::Printer<'_, '_>,
        n: u64,
    ) -> core::fmt::Result {
        use core::fmt::Write;
        use varcha_core::printing::Role;
        o.write_char('#')?;
        match self {
            Constant if i.code == 0xef80_0f50 => {
                let value = fp_immediate(i).ok_or(core::fmt::Error)?;
                o.tag(Role::Immediate, format_args!("{value:?}"))
            }
            Constant | Logical => o.hex(n),
            _ => o.unsigned(n),
        }
    }
}

pub(super) fn forms() -> impl Iterator<Item = Op> {
    // Probe fixed selector fields only. Each identity is a legal encoding
    // with register fields clear, apart from the VREV64 overlap constraint.
    let simple = (0..512).map(|k| 0xffb0_0040 | (k >> 5) << 16 | (k & 31) << 7);
    let varying = (0..64).map(|k| {
        0xee31_0e01
            | (k >> 5) << 28
            | (k >> 3 & 3) << 18
            | (k >> 2 & 1) << 17
            | (k >> 1 & 1) << 12
            | (k & 1) << 7
    });
    let immediates = (0..31).map(|k| 0xef80_0050 | (k >> 1) << 8 | (k & 1) << 5);
    let shifts = (0..128).map(|k| {
        0xef80_0050 | (k >> 6) << 28 | [8, 16, 32, 48][(k >> 4 & 3) as usize] << 16 | (k & 15) << 8
    });
    let narrow = (0..32).map(|k| {
        0xee80_0f40
            | (k >> 4) << 28
            | (8 << (k >> 3 & 1)) << 16
            | (k >> 2 & 1) << 12
            | (k >> 1 & 1) << 7
            | (k & 1)
    });
    let long = (0..16).map(|k| {
        0xeea0_0f40 | (k >> 3) << 28 | [8, 9, 16, 17][(k >> 1 & 3) as usize] << 16 | (k & 1) << 12
    });
    simple
        .chain(varying)
        .chain(immediates)
        .chain(shifts)
        .chain(narrow)
        .chain(long)
        .filter_map(|key| identify(key).filter(|op| op.code == key))
}
