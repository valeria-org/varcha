//! Qd, Qn, Qm encodings. Register shifts interchange Qn and Qm.
use super::*;

pub(super) fn three(w: u32) -> Option<Op> {
    let code = w & 0xfff1_1ff1;
    let shape = code & !0x0030_0000;
    let size = (code >> 20 & 3) as usize;
    let mut bits = 8 << size;
    let mut fp = false;
    let mut swap = false;
    let mut accumulate = false;
    let name = match code {
        0xfe31_0f01 => "vpsel",
        0xef00_0150 => "vand",
        0xef10_0150 => "vbic",
        0xef20_0150 => "vorr",
        0xef30_0150 => "vorn",
        0xff00_0150 => "veor",
        _ if matches!(
            shape,
            0xef00_0c50 | 0xef00_0d40 | 0xff00_0d40 | 0xff00_0d50 | 0xff00_0f50
        ) =>
        {
            fp = true;
            bits = 32 >> (size & 1);
            let names = match shape {
                0xef00_0c50 => {
                    accumulate = true;
                    ["vfma.f32", "vfma.f16", "vfms.f32", "vfms.f16"]
                }
                0xef00_0d40 => ["vadd.f32", "vadd.f16", "vsub.f32", "vsub.f16"],
                0xff00_0d40 if size >= 2 => ["", "", "vabd.f32", "vabd.f16"],
                0xff00_0d50 if size < 2 => ["vmul.f32", "vmul.f16", "", ""],
                0xff00_0f50 => ["vmaxnm.f32", "vmaxnm.f16", "vminnm.f32", "vminnm.f16"],
                _ => return None,
            };
            names[size]
        }
        _ if size < 3 => {
            swap = matches!(shape & 0xff0, 0x440 | 0x450 | 0x540 | 0x550);
            let names = match shape {
                0xef00_0840 => ["vadd.i8", "vadd.i16", "vadd.i32"],
                0xff00_0840 => ["vsub.i8", "vsub.i16", "vsub.i32"],
                0xef00_0950 => ["vmul.i8", "vmul.i16", "vmul.i32"],
                0xef00_0040 => ["vhadd.s8", "vhadd.s16", "vhadd.s32"],
                0xff00_0040 => ["vhadd.u8", "vhadd.u16", "vhadd.u32"],
                0xef00_0050 => ["vqadd.s8", "vqadd.s16", "vqadd.s32"],
                0xff00_0050 => ["vqadd.u8", "vqadd.u16", "vqadd.u32"],
                0xef00_0140 => ["vrhadd.s8", "vrhadd.s16", "vrhadd.s32"],
                0xff00_0140 => ["vrhadd.u8", "vrhadd.u16", "vrhadd.u32"],
                0xef00_0240 => ["vhsub.s8", "vhsub.s16", "vhsub.s32"],
                0xff00_0240 => ["vhsub.u8", "vhsub.u16", "vhsub.u32"],
                0xef00_0250 => ["vqsub.s8", "vqsub.s16", "vqsub.s32"],
                0xff00_0250 => ["vqsub.u8", "vqsub.u16", "vqsub.u32"],
                0xef00_0440 => ["vshl.s8", "vshl.s16", "vshl.s32"],
                0xff00_0440 => ["vshl.u8", "vshl.u16", "vshl.u32"],
                0xef00_0450 => ["vqshl.s8", "vqshl.s16", "vqshl.s32"],
                0xff00_0450 => ["vqshl.u8", "vqshl.u16", "vqshl.u32"],
                0xef00_0540 => ["vrshl.s8", "vrshl.s16", "vrshl.s32"],
                0xff00_0540 => ["vrshl.u8", "vrshl.u16", "vrshl.u32"],
                0xef00_0550 => ["vqrshl.s8", "vqrshl.s16", "vqrshl.s32"],
                0xff00_0550 => ["vqrshl.u8", "vqrshl.u16", "vqrshl.u32"],
                0xef00_0640 => ["vmax.s8", "vmax.s16", "vmax.s32"],
                0xff00_0640 => ["vmax.u8", "vmax.u16", "vmax.u32"],
                0xef00_0650 => ["vmin.s8", "vmin.s16", "vmin.s32"],
                0xff00_0650 => ["vmin.u8", "vmin.u16", "vmin.u32"],
                0xef00_0740 => ["vabd.s8", "vabd.s16", "vabd.s32"],
                0xff00_0740 => ["vabd.u8", "vabd.u16", "vabd.u32"],
                0xef00_0b40 => ["vqdmulh.s8", "vqdmulh.s16", "vqdmulh.s32"],
                0xff00_0b40 => ["vqrdmulh.s8", "vqrdmulh.s16", "vqrdmulh.s32"],
                _ => return None,
            };
            names[size]
        }
        _ => return None,
    };
    if !name.contains('.') {
        bits = 8;
    }
    Some(op(code, name, Form::Vector { swap, accumulate }, bits, fp))
}
