//! Core-register operands, two-register shifts and long or high products.
use super::*;

pub(super) fn more(w: u32) -> Option<Op> {
    if w & 0xef80_0e10 != 0xee00_0e00 {
        return None;
    }
    if w & 64 == 0 {
        return product(w);
    }
    if w & 0x0031_1f60 == 0x0031_1e60 {
        return shift(w);
    }
    scalar(w)
}

fn shift(w: u32) -> Option<Op> {
    let code = w & 0xffff_1ff0;
    let size = (w >> 18 & 3) as usize;
    if size == 3 {
        return None;
    }
    let names = match code & !0xc0000 {
        0xee31_1e60 => ["vshl.s8", "vshl.s16", "vshl.s32"],
        0xfe31_1e60 => ["vshl.u8", "vshl.u16", "vshl.u32"],
        0xee31_1ee0 => ["vqshl.s8", "vqshl.s16", "vqshl.s32"],
        0xfe31_1ee0 => ["vqshl.u8", "vqshl.u16", "vqshl.u32"],
        0xee33_1e60 => ["vrshl.s8", "vrshl.s16", "vrshl.s32"],
        0xfe33_1e60 => ["vrshl.u8", "vrshl.u16", "vrshl.u32"],
        0xee33_1ee0 => ["vqrshl.s8", "vqrshl.s16", "vqrshl.s32"],
        0xfe33_1ee0 => ["vqrshl.u8", "vqrshl.u16", "vqrshl.u32"],
        _ => return None,
    };
    Some(op(code, names[size], Form::Shift, 8 << size, false))
}

fn scalar(w: u32) -> Option<Op> {
    let code = w & 0xfff1_1ff0;
    let size = (code >> 20 & 3) as usize;
    let mut accumulate = false;
    let mut fp = false;
    let mut bits = 8 << size;
    let name = if size == 3 {
        bits = if code >> 28 == 14 { 32 } else { 16 };
        fp = true;
        match code {
            0xee30_0f40 => "vadd.f32",
            0xfe30_0f40 => "vadd.f16",
            0xee30_1f40 => "vsub.f32",
            0xfe30_1f40 => "vsub.f16",
            0xee31_0e60 => "vmul.f32",
            0xfe31_0e60 => "vmul.f16",
            0xee31_0e40 => {
                accumulate = true;
                "vfma.f32"
            }
            0xfe31_0e40 => {
                accumulate = true;
                "vfma.f16"
            }
            0xee31_1e40 => {
                accumulate = true;
                "vfmas.f32"
            }
            0xfe31_1e40 => {
                accumulate = true;
                "vfmas.f16"
            }
            0xee30_0f60 => {
                fp = false;
                bits = 16;
                "vqdmullb.s16"
            }
            0xee30_1f60 => {
                fp = false;
                bits = 16;
                "vqdmullt.s16"
            }
            0xfe30_0f60 => {
                fp = false;
                bits = 32;
                "vqdmullb.s32"
            }
            0xfe30_1f60 => {
                fp = false;
                bits = 32;
                "vqdmullt.s32"
            }
            _ => return None,
        }
    } else {
        let names = match code & !0x0030_0000 {
            0xee00_0e40 => {
                accumulate = true;
                ["vqrdmlah.s8", "vqrdmlah.s16", "vqrdmlah.s32"]
            }
            0xee00_0e60 => {
                accumulate = true;
                ["vqdmlah.s8", "vqdmlah.s16", "vqdmlah.s32"]
            }
            0xee00_1e40 => {
                accumulate = true;
                ["vqrdmlash.s8", "vqrdmlash.s16", "vqrdmlash.s32"]
            }
            0xee00_1e60 => {
                accumulate = true;
                ["vqdmlash.s8", "vqdmlash.s16", "vqdmlash.s32"]
            }
            0xee00_0f40 => ["vhadd.s8", "vhadd.s16", "vhadd.s32"],
            0xfe00_0f40 => ["vhadd.u8", "vhadd.u16", "vhadd.u32"],
            0xee00_0f60 => ["vqadd.s8", "vqadd.s16", "vqadd.s32"],
            0xfe00_0f60 => ["vqadd.u8", "vqadd.u16", "vqadd.u32"],
            0xee00_1f40 => ["vhsub.s8", "vhsub.s16", "vhsub.s32"],
            0xfe00_1f40 => ["vhsub.u8", "vhsub.u16", "vhsub.u32"],
            0xee00_1f60 => ["vqsub.s8", "vqsub.s16", "vqsub.s32"],
            0xfe00_1f60 => ["vqsub.u8", "vqsub.u16", "vqsub.u32"],
            0xee01_0e40 => {
                accumulate = true;
                ["vmla.i8", "vmla.i16", "vmla.i32"]
            }
            0xee01_1e40 => {
                accumulate = true;
                ["vmlas.i8", "vmlas.i16", "vmlas.i32"]
            }
            0xee01_0e60 => ["vqdmulh.s8", "vqdmulh.s16", "vqdmulh.s32"],
            0xfe01_0e60 => ["vqrdmulh.s8", "vqrdmulh.s16", "vqrdmulh.s32"],
            0xee01_1e60 => ["vmul.i8", "vmul.i16", "vmul.i32"],
            0xfe01_1e60 => ["vbrsr.8", "vbrsr.16", "vbrsr.32"],
            0xee01_0f40 => ["vadd.i8", "vadd.i16", "vadd.i32"],
            0xee01_1f40 => ["vsub.i8", "vsub.i16", "vsub.i32"],
            _ => return None,
        };
        names[size]
    };
    Some(op(code, name, Form::Scalar { accumulate }, bits, fp))
}

fn product(w: u32) -> Option<Op> {
    let code = w & 0xfff1_1ff1;
    let size = (code >> 20 & 3) as usize;
    let mut bits = 8 << size;
    let name = if size == 3 {
        match code {
            0xee31_0e00 => {
                bits = 8;
                "vmullb.p8"
            }
            0xee31_1e00 => {
                bits = 8;
                "vmullt.p8"
            }
            0xfe31_0e00 => {
                bits = 16;
                "vmullb.p16"
            }
            0xfe31_1e00 => {
                bits = 16;
                "vmullt.p16"
            }
            0xee30_0f01 => {
                bits = 16;
                "vqdmullb.s16"
            }
            0xee30_1f01 => {
                bits = 16;
                "vqdmullt.s16"
            }
            0xfe30_0f01 => {
                bits = 32;
                "vqdmullb.s32"
            }
            0xfe30_1f01 => {
                bits = 32;
                "vqdmullt.s32"
            }
            _ => return None,
        }
    } else {
        let names = match code & !0x0030_0000 {
            0xee00_0e00 => ["vqdmladh.s8", "vqdmladh.s16", "vqdmladh.s32"],
            0xee00_0e01 => ["vqrdmladh.s8", "vqrdmladh.s16", "vqrdmladh.s32"],
            0xee00_1e00 => ["vqdmladhx.s8", "vqdmladhx.s16", "vqdmladhx.s32"],
            0xee00_1e01 => ["vqrdmladhx.s8", "vqrdmladhx.s16", "vqrdmladhx.s32"],
            0xfe00_0e00 => ["vqdmlsdh.s8", "vqdmlsdh.s16", "vqdmlsdh.s32"],
            0xfe00_0e01 => ["vqrdmlsdh.s8", "vqrdmlsdh.s16", "vqrdmlsdh.s32"],
            0xfe00_1e00 => ["vqdmlsdhx.s8", "vqdmlsdhx.s16", "vqdmlsdhx.s32"],
            0xfe00_1e01 => ["vqrdmlsdhx.s8", "vqrdmlsdhx.s16", "vqrdmlsdhx.s32"],
            0xee01_0e00 => ["vmullb.s8", "vmullb.s16", "vmullb.s32"],
            0xee01_1e00 => ["vmullt.s8", "vmullt.s16", "vmullt.s32"],
            0xfe01_0e00 => ["vmullb.u8", "vmullb.u16", "vmullb.u32"],
            0xfe01_1e00 => ["vmullt.u8", "vmullt.u16", "vmullt.u32"],
            0xee01_0e01 => ["vmulh.s8", "vmulh.s16", "vmulh.s32"],
            0xee01_1e01 => ["vrmulh.s8", "vrmulh.s16", "vrmulh.s32"],
            0xfe01_0e01 => ["vmulh.u8", "vmulh.u16", "vmulh.u32"],
            0xfe01_1e01 => ["vrmulh.u8", "vrmulh.u16", "vrmulh.u32"],
            _ => return None,
        };
        names[size]
    };
    // Dual products replace alternate lanes and preserve the other lanes.
    let accumulate = size != 3 && code & 0x10000 == 0;
    Some(op(
        code,
        name,
        Form::Vector {
            swap: false,
            accumulate,
        },
        bits,
        false,
    ))
}

pub(super) fn forms() -> impl Iterator<Item = Op> {
    // Enumerate the opcode bits. Avoid field values naming register operands.
    let general = (0..512).filter_map(|x| {
        let code = 0xee00_0e00
            | (x >> 8) << 28
            | (x >> 6 & 3) << 20
            | (x >> 5 & 1) << 16
            | (x >> 4 & 1) << 12
            | (x >> 3 & 1) << 8
            | (x >> 2 & 1) << 6
            | (x >> 1 & 1) << 5
            | x & 1;
        more(code).filter(|op| op.code == code && !matches!(op.form, Form::Shift))
    });
    let shifts = (0..32).filter_map(|x| {
        shift(0xee31_1e60 | (x >> 4) << 28 | (x >> 2 & 3) << 18 | (x >> 1 & 1) << 17 | (x & 1) << 7)
    });
    general.chain(shifts)
}
