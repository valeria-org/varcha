//! Lookup tables, cryptographic transforms, predicate counts, quad reductions,
//! checked pointer arithmetic and pairwise integer operations.
use super::*;

/// A segment selector indexes a vector, independently of the register number.
#[derive(Clone, Copy)]
pub(super) enum Segment {
    Key,
    Byte,
    Half,
    Split,
}
impl Segment {
    #[inline]
    pub(super) fn mask(self) -> u32 {
        match self {
            Self::Key => 3 << 19,
            Self::Byte => 1 << 23,
            Self::Half => 3 << 22,
            Self::Split => 3 << 22 | 1 << 12,
        }
    }
    pub(super) fn decode(self, w: u32) -> u64 {
        let w = w & self.mask();
        u64::from(match self {
            Self::Key => w >> 19,
            Self::Byte => w >> 23,
            Self::Half => w >> 22,
            Self::Split => w >> 21 | (w >> 12 & 1),
        })
    }
    #[cfg(feature = "encode")]
    pub(super) fn encode(self, v: u64) -> Result<u32> {
        Ok(match self {
            Self::Key if v < 4 => (v as u32) << 19,
            Self::Byte if v < 2 => (v as u32) << 23,
            Self::Half if v < 4 => (v as u32) << 22,
            Self::Split if v < 8 => (v as u32 >> 1) << 22 | (v as u32 & 1) << 12,
            _ => return Err(Error::Range),
        })
    }
}

pub(super) fn lookup(w: u32, s: u8, k: u8, m: u8) -> Option<Form> {
    use Segment::*;
    let lut = |name, size, count, part| {
        form(
            name,
            [VecReg(size, 0), Table(size, count), VecReg(WHOLE, 16), part],
            6,
        )
        .sve2()
    };
    if k == 43 {
        return Some(match s {
            0 => lut("luti6", 0, 2, End).requires_ext(ext::SVE2P3),
            1 | 3 => lut("luti6", 1, 2, Part(Byte))
                .requires_ext(ext::SVE2P3)
                .streaming(SME2, ext::SME2P3),
            _ => return None,
        });
    }
    if k < 48 {
        return Some(
            match k {
                41 if s & 1 != 0 => lut("luti4", 0, 1, Part(Byte)),
                42 | 46 => lut("luti2", 1, 1, Part(Split)),
                44 => lut("luti2", 0, 1, Part(Half)),
                45 | 47 => lut("luti4", 1, if k == 45 { 2 } else { 1 }, Part(Half)),
                _ => return None,
            }
            .requires(LUT)
            .streaming(SME2 | LUT, 0),
        );
    }
    if s != 0 {
        return None;
    }
    let aes = |f: Form, feature| {
        f.sve2()
            .requires_ext(feature)
            .streaming(SME2, feature | ext::SSVE_AES)
    };
    let b = VecReg(0, 0);
    Some(match k {
        56 | 57 if m == 0 && w & 0x3e0 == 0 => aes(
            form(
                if k == 56 { "aesmc" } else { "aesimc" },
                [b, b, End, End],
                2,
            ),
            ext::SVE_AES,
        ),
        56 | 57 if m == 2 => aes(
            form(
                if k == 56 { "aese" } else { "aesd" },
                [b, b, VecReg(0, 5), End],
                6,
            ),
            ext::SVE_AES,
        ),
        56 if m == 3 => form("sm4e", [VecReg(2, 0), VecReg(2, 0), VecReg(2, 5), End], 6)
            .sve2()
            .requires_ext(ext::SVE_SM4),
        58 | 59 if m & 2 != 0 => {
            let count = if m & 4 == 0 { 2 } else { 4 };
            if w & (count - 1) != 0 {
                return None;
            }
            let name = (&["aese", "aesd", "aesemc", "aesdimc"])[usize::from((m & 1) * 2 + (k & 1))];
            let dst = Block(0, count as u8);
            aes(
                form(name, [dst, dst, VecReg(QUAD, 5), Part(Key)], 6),
                ext::SVE_AES2,
            )
        }
        60 => form(
            "sm4ekey",
            [VecReg(2, 0), VecReg(2, 5), VecReg(2, 16), End],
            6,
        )
        .sve2()
        .requires_ext(ext::SVE_SM4),
        61 => form("rax1", [VecReg(3, 0), VecReg(3, 5), VecReg(3, 16), End], 6)
            .sve2()
            .requires_ext(ext::SVE_SHA3)
            .streaming(SME2, ext::SVE_SHA3 | ext::SME2P1),
        62 | 63 if w & 1 == 0 => aes(
            form(
                if k == 62 { "pmull" } else { "pmlal" },
                [Block(QUAD, 2), VecReg(3, 5), VecReg(3, 16), End],
                6 | k & 1,
            ),
            ext::SVE_AES2,
        ),
        _ => return None,
    })
}

const LOOKUPS: [u32; 7] = [
    0x4560_a400,
    0x4520_a800,
    0x4520_b000,
    0x4520_b400,
    0x4520_bc00,
    0x4520_ac00,
    0x4560_ac00,
];
const TRANSFORMS: [u32; 17] = [
    0x4520_e000,
    0x4520_e400,
    0x4522_e000,
    0x4522_e400,
    0x4523_e000,
    0x4522_e800,
    0x4522_ec00,
    0x4523_e800,
    0x4523_ec00,
    0x4526_e800,
    0x4526_ec00,
    0x4527_e800,
    0x4527_ec00,
    0x4520_f000,
    0x4520_f400,
    0x4520_f800,
    0x4520_fc00,
];

/// Iterate the operations in this module in a stable order for this release.
/// Obtain a template with [Op::example] and supply the explicit operands,
/// including tied registers, to the scalable assembler.
pub fn forms() -> impl Iterator<Item = Op> {
    let cterm = [0x25a0_2000, 0x25a0_2010, 0x25e0_2000, 0x25e0_2010];
    let pointers = [
        0x04c4_0000,
        0x04c5_0000,
        0x04e0_0800,
        0x04e0_0c00,
        0x44c0_d000,
        0x44c0_d800,
    ];
    let sized = (0..4).flat_map(|size| {
        let count = (8..14).flat_map(move |m| {
            [0, 2, 3].into_iter().filter_map(move |k| {
                if k == 0 && size == 0 || k == 3 && m >= 12 {
                    return None;
                }
                Some(0x2520_8000 | m << 16 | k << 10)
            })
        });
        let reduce = [5, 12, 13, 14, 15, 28, 29, 30].map(|m| 0x0400_2000 | m << 16);
        [
            0x2521_8000,
            0x2522_8000,
            0x0420_7800,
            0x0420_7c00,
            0x4410_a000,
        ]
        .into_iter()
        .chain(reduce)
        .chain(count)
        .map(move |code| code | size << 22)
    });
    LOOKUPS
        .into_iter()
        .chain(TRANSFORMS)
        .chain(cterm)
        .chain(pointers)
        .chain(sized)
        .map(Op)
}

pub(super) fn minimum_vl(code: u32) -> u16 {
    match code {
        0x4520_bc00 | 0x4520_ac00 => 256,
        0x4560_ac00 => 512,
        _ => 128,
    }
}
