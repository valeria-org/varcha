//! A-profile coprocessor-space SIMD encodings. These fixed bits are
//! identical in A32 and T32 and do not use the Thumb U-bit remapping.
use super::*;

pub(super) fn describe(w: u32) -> Option<Form> {
    let q = w & 64 != 0;
    let v = View::vector(q);
    let scalar = w >> 24 == 0xfe;
    let key = w & !(DNM | 64);
    let mut f = match key {
        0xfc800800 | 0xfd800800 | 0xfc900800 | 0xfd900800 => {
            let half = w & 0x0010_0000 == 0;
            let mut f = Form::three(w & !0x0100_0000, "vcadd", float(half), [v; 3])
                .needs(FCMA)
                .floating(half);
            f.shape = Rotate(Rotation::Add);
            f
        }
        k if k & !0x0190_0000 == 0xfc200800 => {
            let half = w & 0x0010_0000 == 0;
            let mut f = Form::three(w & !0x0180_0000, "vcmla", float(half), [v; 3])
                .needs(FCMA)
                .floating(half);
            f.shape = Rotate(Rotation::Mla);
            f
        }
        k if k & !0x00b0_0000 == 0xfe000800 => {
            let half = w & 0x0080_0000 == 0;
            let mut f = Form::three(w & !0x0030_0000, "vcmla", float(half), [v, v, D])
                .needs(FCMA)
                .floating(half);
            f.shape = Complex(if half { Lane::Word } else { Lane::Full });
            f
        }
        0xfc200810 | 0xfca00810 | 0xfe000810 | 0xfe100810 => {
            let name = if matches!(key, 0xfca00810 | 0xfe100810) {
                "vfmsl"
            } else {
                "vfmal"
            };
            let src = if q { D } else { S };
            let mut f = Form::three(w, name, "f16", [v, src, src])
                .needs(FHM)
                .floating(false);
            if scalar {
                f.shape = By(if q { Lane::Half } else { Lane::Single })
            }
            f
        }
        0xfc300810 | 0xfe300810 => {
            // Here bit 6 selects top/bottom, the destination is always Q.
            let mut f = Form::three(
                w,
                if q { "vfmat" } else { "vfmab" },
                "bf16",
                [Q, Q, if scalar { D } else { Q }],
            )
            .needs(BF16)
            .floating(false);
            if scalar {
                f.shape = By(Lane::Half)
            }
            f
        }
        0xfc000c00 if q => Form::three(w, "vmmla", "bf16", [Q; 3]).needs(BF16),
        0xfc200c00 if q => Form::three(w, "vsmmla", "s8", [Q; 3]).needs(I8MM),
        0xfc200c10 if q => Form::three(w, "vummla", "u8", [Q; 3]).needs(I8MM),
        0xfca00c00 if q => Form::three(w, "vusmmla", "s8", [Q; 3]).needs(I8MM),
        _ => {
            let (name, suffix, feature) = match key {
                0xfc000d00 | 0xfe000d00 => ("vdot", "bf16", BF16),
                0xfc200d00 | 0xfe200d00 => ("vsdot", "s8", DOTPROD),
                0xfc200d10 | 0xfe200d10 => ("vudot", "u8", DOTPROD),
                0xfca00d00 | 0xfe800d00 => ("vusdot", "s8", I8MM),
                0xfe800d10 => ("vsudot", "u8", I8MM),
                _ => return None,
            };
            let mut f =
                Form::three(w, name, suffix, [v, v, if scalar { D } else { v }]).needs(feature);
            if scalar {
                f.shape = By(Lane::Word)
            }
            f
        }
    };
    f = f.accumulate(f.shape != Rotate(Rotation::Add));
    Some(f.unconditional())
}
