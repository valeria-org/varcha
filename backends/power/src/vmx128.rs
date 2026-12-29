//! Microsoft Xenon (Xbox 360) VMX128 vector and cache extensions.
//!
//! All 91 forms are kept separate from [`crate::vector`] and [`crate::system`]
//! because five Xenon encodings reuse numeric form IDs assigned to POWER8–10
//! vector operations (`vcmpeqfp128`/`lxvp`, `lvlx128`/`vabsdub`,
//! `lvrx128`/`vabsduh`, `stvlxl128`/`vpopcntb`, `stvrxl128`/`vpopcnth`).
//! Enabling [`crate::VMX128`] implies 32-register [`crate::VMX`] (AltiVec) and
//! is rejected together with [`crate::VLE`], [`crate::VSX`], [`crate::POWER8`],
//! [`crate::POWER9`], or [`crate::POWER10`].

use super::*;
use varcha_core::Memory;

const VSCR_SAT: u32 = 1;
const VSCR_NJ: u32 = 1 << 16;

const ACC: u8 = 1;
const SAT: u8 = 2;
const FLOAT: u8 = 4;
const REC: u8 = 8;
const STORE: u8 = 16;
const ADDR: u8 = 32;
const CACHE_ZERO: u8 = 64;

/// Construct vector register operand `v0` through `v127`.
///
/// Registers `v0..v31` reuse [`VR`]`..VR + 32`; registers `v32..v127` use
/// [`VR_HIGH`]`..VR_HIGH + 96`.
pub fn vr(n: u8) -> Result<Operand<'static>> {
    match n {
        0..=31 => Ok(Reg(VR + u16::from(n))),
        32..=127 => Ok(Reg(VR_HIGH + u16::from(n - 32))),
        _ => Err(Error::Operand),
    }
}

/// Convert a Power vector register ID (`v0..v127`) into its architectural index.
pub const fn vr_index(id: u16) -> Option<u8> {
    match id {
        96..=127 => Some((id - 96) as u8),
        200..=295 => Some((id - 200 + 32) as u8),
        _ => None,
    }
}

/// Bitmasks describing fixed and operand fields of a VMX128 instruction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Encoding {
    /// Mask of fixed opcode bits in the 32-bit word.
    pub fixed_mask: u32,
    /// Expected value of bits selected by `fixed_mask`.
    pub fixed_bits: u32,
    /// Per-operand field bitmasks in the 32-bit word.
    pub operand_masks: [u32; 5],
}

/// Potential register and status accesses for a VMX128 or classic VMX vector instruction.
///
/// Bit `n` of `vr_read` and `vr_written` denotes architectural register `vn`
/// across all 128 Xenon vector registers (`v0..v127`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Effects {
    /// Bitmask of potentially read GPRs (`r0..r31`).
    pub gpr_read: u32,
    /// Bitmask of potentially read vector registers (`v0..v127`).
    pub vr_read: u128,
    /// Bitmask of potentially written vector registers (`v0..v127`).
    pub vr_written: u128,
    /// Bitmask of potentially read `VSCR` bits.
    pub vscr_read: u32,
    /// Bitmask of potentially written `VSCR` bits.
    pub vscr_written: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Field {
    /// 7-bit destination/source vector register `VD128`/`VS128` (`v0..v127`).
    T128,
    /// Tied accumulator/selector copy of `T128` with zero bitmask.
    T128Dup,
    /// 7-bit source vector register `VA128` (`v0..v127`).
    A128,
    /// 7-bit source vector register `VB128` (`v0..v127`).
    B128,
    /// 3-bit source vector register `VC128` (`v0..v7` only).
    C128,
    /// 5-bit vector register `VD`/`VS` (`v0..v31` only, primary-31 transfers).
    T,
    /// 8-bit unsigned permute immediate (`vpermwi128`).
    Perm8,
    /// Unsigned immediate at `(lsb, width)`.
    U(u8, u8),
    /// Signed 5-bit immediate in bits `20..16` (`-16..=15`).
    Sim,
    /// GPR in bits `20..16` (used for `lvsl128`/`lvsr128`).
    Ga,
    /// GPR in bits `15..11` (used for `lvsl128`/`lvsr128`).
    Gb,
    /// Indexed memory `[RA|0, RB]` with element width in bits.
    Indexed(u16),
}

use Field::*;

impl Field {
    const fn mask(self) -> u32 {
        match self {
            T128 => 0x03e0_000c,
            T128Dup => 0,
            A128 => 0x001f_0420,
            B128 => 0x0000_f803,
            C128 => 0x0000_01c0,
            T => 0x03e0_0000,
            Perm8 => 0x001f_01c0,
            U(s, n) => ((1u32 << n) - 1) << s,
            Sim | Ga => 0x001f_0000,
            Gb => 0x0000_f800,
            Indexed(_) => 0x001f_f800,
        }
    }

    fn decode(self, w: u32) -> Operand<'static> {
        let vr_op = |n: u32| vr(n as u8).expect("7-bit vector index");
        match self {
            T128 | T128Dup => vr_op(((w >> 21) & 0x1f) | ((w & 0xc) << 3)),
            A128 => vr_op(((w >> 16) & 0x1f) | (w & 0x20) | ((w >> 4) & 0x40)),
            B128 => vr_op(((w >> 11) & 0x1f) | ((w & 0x3) << 5)),
            C128 => Reg(VR + ((w >> 6) & 0x7) as u16),
            T => Reg(VR + ((w >> 21) & 0x1f) as u16),
            Perm8 => Imm(u64::from(((w >> 16) & 0x1f) | ((w >> 1) & 0xe0))),
            U(s, _) => Imm(u64::from((w & self.mask()) >> s)),
            Sim => Signed(sign(u64::from(w >> 16), 5)),
            Ga => g(w >> 16),
            Gb => g(w >> 11),
            Indexed(width) => Mem(Memory {
                base: ((w >> 16) & 31) as u16,
                index: ((w >> 11) & 31) as u16,
                scale: 1,
                width,
                ..Memory::default()
            }),
        }
    }

    #[cfg(feature = "encode")]
    fn encode(self, o: Operand<'_>, slot0: Operand<'_>) -> Result<u32> {
        use super::encoder::{r, signed, u};
        let v128 = |op: Operand<'_>| -> Result<u32> {
            let Reg(id) = op else {
                return Err(Error::Operand);
            };
            vr_index(id).map(u32::from).ok_or(Error::Operand)
        };
        Ok(match self {
            T128 => {
                let n = v128(o)?;
                ((n & 0x1f) << 21) | ((n & 0x60) >> 3)
            }
            T128Dup => {
                let _ = v128(o)?;
                if o != slot0 {
                    return Err(Error::Operand);
                }
                0
            }
            A128 => {
                let n = v128(o)?;
                ((n & 0x1f) << 16) | (n & 0x20) | ((n & 0x40) << 4)
            }
            B128 => {
                let n = v128(o)?;
                ((n & 0x1f) << 11) | ((n & 0x60) >> 5)
            }
            C128 => match o {
                Reg(id) if (VR..VR + 8).contains(&id) => u32::from(id - VR) << 6,
                _ => return Err(Error::Operand),
            },
            T => match o {
                Reg(id) if (VR..VR + 32).contains(&id) => u32::from(id - VR) << 21,
                _ => return Err(Error::Operand),
            },
            Perm8 => {
                let n = u(o, 8)?;
                ((n & 0x1f) << 16) | ((n & 0xe0) << 1)
            }
            U(s, n) => u(o, u32::from(n))? << s,
            Sim => {
                let Signed(n) = o else {
                    return Err(Error::Operand);
                };
                (signed(n, 5)? as u32) << 16
            }
            Ga => r(o)? << 16,
            Gb => r(o)? << 11,
            Indexed(_) => {
                let Mem(m) = o else {
                    return Err(Error::Operand);
                };
                (r(Reg(m.base))? << 16) | (r(Reg(m.index))? << 11)
            }
        })
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Desc {
    pub(crate) code: u32,
    pub(crate) fixed_mask: u32,
    pub(crate) name: &'static str,
    fields: &'static [Field],
    flags: u8,
}

const F_V3: &[Field] = &[T128, A128, B128];
const F_TIED_D: &[Field] = &[T128, A128, B128, T128Dup];
const F_TIED_C: &[Field] = &[T128, A128, T128Dup, B128];
const F_B_U5: &[Field] = &[T128, B128, U(16, 5)];
const F_B: &[Field] = &[T128, B128];
const F_ADDR: &[Field] = &[T128, Ga, Gb];
const F_MEM32: &[Field] = &[T128, Indexed(32)];
const F_MEM128: &[Field] = &[T128, Indexed(128)];
const F_MEM128_V32: &[Field] = &[T, Indexed(128)];
const F_VSLDOI: &[Field] = &[T128, A128, B128, U(6, 4)];
const F_VPERM: &[Field] = &[T128, A128, B128, C128];
const F_VPERMWI: &[Field] = &[T128, B128, Perm8];
const F_VSPLTISW: &[Field] = &[T128, Sim];
const F_VPKD3D: &[Field] = &[T128, B128, U(18, 3), U(16, 2), U(6, 2)];
const F_VRLIMI: &[Field] = &[T128, B128, U(16, 5), U(6, 2)];
const F_DCBZ128: &[Field] = &[Indexed(1024)];

const fn d(
    code: u32,
    fixed_mask: u32,
    name: &'static str,
    fields: &'static [Field],
    flags: u8,
) -> Desc {
    Desc {
        code,
        fixed_mask,
        name,
        fields,
        flags,
    }
}

const M_VX128_1: u32 = 0xfc00_07f3;
const M_VX128_5: u32 = 0xfc00_0010;
const M_VX128_2: u32 = 0xfc00_0210;
const M_VX128: u32 = 0xfc00_03d0;
const M_VX128_P: u32 = 0xfc00_0630;
const M_VX128_3: u32 = 0xfc00_07f0;
const M_VX128_3_2OP: u32 = 0xfc1f_07f0;
const M_VSPLTISW: u32 = 0xfc00_fff3;
const M_VX128_4: u32 = 0xfc00_0730;
const M_OP31_X: u32 = 0xfc00_07ff;
const M_DCBZ128: u32 = 0xffe0_07ff;

const FORMS: [Desc; 91] = [
    // Primary 4 (17 forms)
    d(0x1000_0010, M_VX128_5, "vsldoi128", F_VSLDOI, 0),
    d(0x1000_0003, M_VX128_1, "lvsl128", F_ADDR, ADDR),
    d(0x1000_0043, M_VX128_1, "lvsr128", F_ADDR, ADDR),
    d(0x1000_0083, M_VX128_1, "lvewx128", F_MEM32, 0),
    d(0x1000_0183, M_VX128_1, "stvewx128", F_MEM32, STORE),
    d(0x1000_00c3, M_VX128_1, "lvx128", F_MEM128, 0),
    d(0x1000_01c3, M_VX128_1, "stvx128", F_MEM128, STORE),
    d(0x1000_02c3, M_VX128_1, "lvxl128", F_MEM128, 0),
    d(0x1000_03c3, M_VX128_1, "stvxl128", F_MEM128, STORE),
    d(0x1000_0403, M_VX128_1, "lvlx128", F_MEM128, 0),
    d(0x1000_0443, M_VX128_1, "lvrx128", F_MEM128, 0),
    d(0x1000_0503, M_VX128_1, "stvlx128", F_MEM128, STORE),
    d(0x1000_0543, M_VX128_1, "stvrx128", F_MEM128, STORE),
    d(0x1000_0603, M_VX128_1, "lvlxl128", F_MEM128, 0),
    d(0x1000_0643, M_VX128_1, "lvrxl128", F_MEM128, 0),
    d(0x1000_0703, M_VX128_1, "stvlxl128", F_MEM128, STORE),
    d(0x1000_0743, M_VX128_1, "stvrxl128", F_MEM128, STORE),
    // Primary 5 (25 forms)
    d(0x1400_0000, M_VX128_2, "vperm128", F_VPERM, 0),
    d(0x1400_0010, M_VX128, "vaddfp128", F_V3, FLOAT),
    d(0x1400_0050, M_VX128, "vsubfp128", F_V3, FLOAT),
    d(0x1400_0090, M_VX128, "vmulfp128", F_V3, FLOAT),
    d(0x1400_00d0, M_VX128, "vmaddfp128", F_TIED_D, FLOAT),
    d(0x1400_0110, M_VX128, "vmaddcfp128", F_TIED_C, FLOAT),
    d(0x1400_0150, M_VX128, "vnmsubfp128", F_TIED_D, FLOAT),
    d(0x1400_0190, M_VX128, "vmsum3fp128", F_V3, FLOAT),
    d(0x1400_01d0, M_VX128, "vmsum4fp128", F_V3, FLOAT),
    d(0x1400_0200, M_VX128, "vpkshss128", F_V3, SAT),
    d(0x1400_0210, M_VX128, "vand128", F_V3, 0),
    d(0x1400_0240, M_VX128, "vpkshus128", F_V3, SAT),
    d(0x1400_0250, M_VX128, "vandc128", F_V3, 0),
    d(0x1400_0280, M_VX128, "vpkswss128", F_V3, SAT),
    d(0x1400_0290, M_VX128, "vnor128", F_V3, 0),
    d(0x1400_02c0, M_VX128, "vpkswus128", F_V3, SAT),
    d(0x1400_02d0, M_VX128, "vor128", F_V3, 0),
    d(0x1400_0300, M_VX128, "vpkuhum128", F_V3, 0),
    d(0x1400_0310, M_VX128, "vxor128", F_V3, 0),
    d(0x1400_0340, M_VX128, "vpkuhus128", F_V3, SAT),
    d(0x1400_0350, M_VX128, "vsel128", F_TIED_D, 0),
    d(0x1400_0380, M_VX128, "vpkuwum128", F_V3, 0),
    d(0x1400_0390, M_VX128, "vslo128", F_V3, 0),
    d(0x1400_03c0, M_VX128, "vpkuwus128", F_V3, SAT),
    d(0x1400_03d0, M_VX128, "vsro128", F_V3, 0),
    // Primary 6 (40 forms)
    d(0x1800_0000, M_VX128, "vcmpeqfp128", F_V3, FLOAT),
    d(0x1800_0040, M_VX128, "vcmpeqfp128.", F_V3, FLOAT | REC),
    d(0x1800_0050, M_VX128, "vrlw128", F_V3, 0),
    d(0x1800_0080, M_VX128, "vcmpgefp128", F_V3, FLOAT),
    d(0x1800_00c0, M_VX128, "vcmpgefp128.", F_V3, FLOAT | REC),
    d(0x1800_00d0, M_VX128, "vslw128", F_V3, 0),
    d(0x1800_0100, M_VX128, "vcmpgtfp128", F_V3, FLOAT),
    d(0x1800_0140, M_VX128, "vcmpgtfp128.", F_V3, FLOAT | REC),
    d(0x1800_0150, M_VX128, "vsraw128", F_V3, 0),
    d(0x1800_0180, M_VX128, "vcmpbfp128", F_V3, FLOAT),
    d(0x1800_01c0, M_VX128, "vcmpbfp128.", F_V3, FLOAT | REC),
    d(0x1800_01d0, M_VX128, "vsrw128", F_V3, 0),
    d(0x1800_0200, M_VX128, "vcmpequw128", F_V3, 0),
    d(0x1800_0210, M_VX128_P, "vpermwi128", F_VPERMWI, 0),
    d(0x1800_0230, M_VX128_3, "vcfpsxws128", F_B_U5, FLOAT | SAT),
    d(0x1800_0240, M_VX128, "vcmpequw128.", F_V3, REC),
    d(0x1800_0270, M_VX128_3, "vcfpuxws128", F_B_U5, FLOAT | SAT),
    d(0x1800_0280, M_VX128, "vmaxfp128", F_V3, FLOAT),
    d(0x1800_02b0, M_VX128_3, "vcsxwfp128", F_B_U5, FLOAT),
    d(0x1800_02c0, M_VX128, "vminfp128", F_V3, FLOAT),
    d(0x1800_02f0, M_VX128_3, "vcuxwfp128", F_B_U5, FLOAT),
    d(0x1800_0300, M_VX128, "vmrghw128", F_V3, 0),
    d(0x1800_0330, M_VX128_3_2OP, "vrfim128", F_B, FLOAT),
    d(0x1800_0340, M_VX128, "vmrglw128", F_V3, 0),
    d(0x1800_0370, M_VX128_3_2OP, "vrfin128", F_B, FLOAT),
    d(0x1800_0380, M_VX128_3_2OP, "vupkhsb128", F_B, 0),
    d(0x1800_03b0, M_VX128_3_2OP, "vrfip128", F_B, FLOAT),
    d(0x1800_03c0, M_VX128_3_2OP, "vupklsb128", F_B, 0),
    d(0x1800_03f0, M_VX128_3_2OP, "vrfiz128", F_B, FLOAT),
    d(0x1800_0610, M_VX128_4, "vpkd3d128", F_VPKD3D, ACC | FLOAT),
    d(0x1800_0630, M_VX128_3_2OP, "vrefp128", F_B, FLOAT),
    d(0x1800_0670, M_VX128_3_2OP, "vrsqrtefp128", F_B, FLOAT),
    d(0x1800_06b0, M_VX128_3_2OP, "vexptefp128", F_B, FLOAT),
    d(0x1800_06f0, M_VX128_3_2OP, "vlogefp128", F_B, FLOAT),
    d(0x1800_0710, M_VX128_4, "vrlimi128", F_VRLIMI, ACC),
    d(0x1800_0730, M_VX128_3, "vspltw128", F_B_U5, 0),
    d(0x1800_0770, M_VSPLTISW, "vspltisw128", F_VSPLTISW, 0),
    d(0x1800_07a0, M_VX128_3_2OP, "vupkhsh128", F_B, 0),
    d(0x1800_07e0, M_VX128_3_2OP, "vupklsh128", F_B, 0),
    d(0x1800_07f0, M_VX128_3, "vupkd3d128", F_B_U5, 0),
    // Primary 31 (9 forms)
    d(0x7c00_040e, M_OP31_X, "lvlx", F_MEM128_V32, 0),
    d(0x7c00_044e, M_OP31_X, "lvrx", F_MEM128_V32, 0),
    d(0x7c00_050e, M_OP31_X, "stvlx", F_MEM128_V32, STORE),
    d(0x7c00_054e, M_OP31_X, "stvrx", F_MEM128_V32, STORE),
    d(0x7c00_060e, M_OP31_X, "lvlxl", F_MEM128_V32, 0),
    d(0x7c00_064e, M_OP31_X, "lvrxl", F_MEM128_V32, 0),
    d(0x7c00_070e, M_OP31_X, "stvlxl", F_MEM128_V32, STORE),
    d(0x7c00_074e, M_OP31_X, "stvrxl", F_MEM128_V32, STORE),
    d(0x7c20_07ec, M_DCBZ128, "dcbz128", F_DCBZ128, CACHE_ZERO),
];

const fn desc_by_code(code: u32) -> Option<&'static Desc> {
    let mut i = 0;
    while i < FORMS.len() {
        if FORMS[i].code == code {
            return Some(&FORMS[i]);
        }
        i += 1;
    }
    None
}

// Compile-time check that every form's fixed_mask equals !union(operand_masks)
// and that all 91 forms are pairwise disjoint.
const _: () = {
    let mut i = 0;
    while i < FORMS.len() {
        let mut op_union = 0u32;
        let mut j = 0;
        while j < FORMS[i].fields.len() {
            let m = FORMS[i].fields[j].mask();
            assert!(op_union & m == 0);
            op_union |= m;
            j += 1;
        }
        assert!(FORMS[i].fixed_mask == !op_union);
        assert!(FORMS[i].code & !FORMS[i].fixed_mask == 0);
        let mut k = i + 1;
        while k < FORMS.len() {
            let common = FORMS[i].fixed_mask & FORMS[k].fixed_mask;
            assert!((FORMS[i].code & common) != (FORMS[k].code & common));
            k += 1;
        }
        i += 1;
    }
};

/// Exact Xenon VMX128 operation identified by its fixed instruction bits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Op(u32);

impl Op {
    /// Validate an exact VMX128 form ID independently of profile settings.
    pub fn from_code(code: u32) -> Result<Self> {
        desc_by_code(code)
            .map(|d| Self(d.code))
            .ok_or(Error::Unsupported)
    }

    /// Return the VMX128 operation of `i` if decoded or assembled under [`VMX128`].
    pub fn of(i: &Instruction<'_>) -> Option<Self> {
        if i.profile.target != Target::Power || i.profile.options & VMX128 == 0 {
            return None;
        }
        let d = desc_by_code(i.code)?;
        (i.mnemonic.is_empty() || i.mnemonic == d.name).then_some(Self(d.code))
    }

    /// Return the numeric form ID matching [`Instruction::code`].
    pub const fn code(self) -> u32 {
        self.0
    }

    /// Return the canonical mnemonic of this VMX128 operation.
    pub fn mnemonic(self) -> &'static str {
        desc_by_code(self.0).expect("validated vmx128::Op").name
    }

    /// Look up a VMX128 operation by lowercase exact mnemonic.
    pub fn select(name: &str) -> Option<Self> {
        FORMS.iter().find(|d| d.name == name).map(|d| Self(d.code))
    }

    /// Assemble this VMX128 operation at `ip` under `profile`.
    #[cfg(feature = "asm")]
    pub fn assemble(
        self,
        profile: Profile,
        ip: u64,
        operands: &[Operand<'_>],
    ) -> Result<Instruction<'static>> {
        assemble(profile, ip, self, operands)
    }
}

/// Iterate over all 91 Xenon VMX128 operations in table order.
pub fn forms() -> impl Iterator<Item = Op> {
    FORMS.iter().map(|d| Op(d.code))
}

#[inline]
pub(crate) fn lookup_word(w: u32) -> core::result::Result<Option<&'static Desc>, Error> {
    let idx = match w >> 26 {
        4 => {
            if w & 0x10 != 0 {
                0
            } else if w & 0x33 == 0x03 {
                match w & 0x7f3 {
                    0x003 => 1,
                    0x043 => 2,
                    0x083 => 3,
                    0x183 => 4,
                    0x0c3 => 5,
                    0x1c3 => 6,
                    0x2c3 => 7,
                    0x3c3 => 8,
                    0x403 => 9,
                    0x443 => 10,
                    0x503 => 11,
                    0x543 => 12,
                    0x603 => 13,
                    0x643 => 14,
                    0x703 => 15,
                    0x743 => 16,
                    _ => return Ok(None),
                }
            } else {
                return Ok(None);
            }
        }
        5 => {
            if w & 0x210 == 0 {
                17
            } else {
                match w & 0x3d0 {
                    0x010 => 18,
                    0x050 => 19,
                    0x090 => 20,
                    0x0d0 => 21,
                    0x110 => 22,
                    0x150 => 23,
                    0x190 => 24,
                    0x1d0 => 25,
                    0x200 => 26,
                    0x210 => 27,
                    0x240 => 28,
                    0x250 => 29,
                    0x280 => 30,
                    0x290 => 31,
                    0x2c0 => 32,
                    0x2d0 => 33,
                    0x300 => 34,
                    0x310 => 35,
                    0x340 => 36,
                    0x350 => 37,
                    0x380 => 38,
                    0x390 => 39,
                    0x3c0 => 40,
                    0x3d0 => 41,
                    _ => return Ok(None),
                }
            }
        }
        6 => {
            let k10 = w & 0x3d0;
            let k11 = w & 0x7f0;
            if w & 0x630 == 0x210 {
                55
            } else if w & 0x730 == 0x610 {
                71
            } else if w & 0x730 == 0x710 {
                76
            } else {
                match k11 {
                    0x230 => 56,
                    0x270 => 58,
                    0x2b0 => 60,
                    0x2f0 => 62,
                    0x330 => 64,
                    0x370 => 66,
                    0x380 => 67,
                    0x3b0 => 68,
                    0x3c0 => 69,
                    0x3f0 => 70,
                    0x630 => 72,
                    0x670 => 73,
                    0x6b0 => 74,
                    0x6f0 => 75,
                    0x730 => 77,
                    0x770 => 78,
                    0x7a0 => 79,
                    0x7e0 => 80,
                    0x7f0 => 81,
                    _ => match k10 {
                        0x000 => 42,
                        0x040 => 43,
                        0x050 => 44,
                        0x080 => 45,
                        0x0c0 => 46,
                        0x0d0 => 47,
                        0x100 => 48,
                        0x140 => 49,
                        0x150 => 50,
                        0x180 => 51,
                        0x1c0 => 52,
                        0x1d0 => 53,
                        0x200 => 54,
                        0x240 => 57,
                        0x280 => 59,
                        0x2c0 => 61,
                        0x300 => 63,
                        0x340 => 65,
                        _ => return Ok(None),
                    },
                }
            }
        }
        31 => match (w >> 1) & 1023 {
            519 => 82,
            551 => 83,
            647 => 84,
            679 => 85,
            775 => 86,
            807 => 87,
            903 => 88,
            935 => 89,
            1014 if w & (1 << 21) != 0 => 90,
            _ => return Ok(None),
        },
        _ => return Ok(None),
    };
    let desc = &FORMS[idx];
    if w & desc.fixed_mask == desc.code {
        Ok(Some(desc))
    } else {
        Err(Error::Invalid)
    }
}

#[inline]
pub(crate) fn recognize_packed(w: u32) -> Option<u64> {
    match lookup_word(w) {
        Ok(Some(d)) => Some(ok_head(d.code, Flow::Next, true, d.fields.len() as u8)),
        Ok(None) => None,
        Err(e) => Some(pack_err(e)),
    }
}

pub(crate) fn decode_desc(i: &mut Instruction<'_>, w: u32, d: &'static Desc) -> Result<()> {
    debug_assert_eq!(w & d.fixed_mask, d.code);
    i.code = d.code;
    i.mnemonic = d.name;
    for (n, &field) in d.fields.iter().enumerate() {
        let value = field.decode(w);
        i.operands[n] = value;
        let bit = 1u8 << n;
        match value {
            Reg(_) | Mem(_) => {
                if d.flags & CACHE_ZERO != 0 {
                    if matches!(value, Mem(Memory { base: 0, .. })) {
                        i.modifiers |= ZERO_BASE;
                    }
                    i.effects.writes |= bit;
                    continue;
                }
                let dst = if d.flags & STORE != 0 {
                    matches!(value, Mem(_))
                } else {
                    n == 0
                };
                let zero = matches!(value, Mem(Memory { base: 0, .. }))
                    || (d.flags & ADDR != 0 && field == Ga && value == Reg(0));
                if zero {
                    i.modifiers |= ZERO_BASE;
                }
                if dst {
                    i.effects.writes |= bit;
                }
                if (!dst || d.flags & ACC != 0) && !(zero && field == Ga) {
                    i.effects.reads |= bit;
                }
            }
            _ => {}
        }
    }
    if d.flags & REC != 0 {
        i.modifiers |= RECORD;
        i.effects.written |= CR6;
    }
    if d.flags & (SAT | FLOAT) != 0 {
        i.modifiers |= READ_VSCR;
    }
    if d.flags & SAT != 0 {
        i.modifiers |= WRITE_VSCR;
    }
    Ok(())
}

/// Return the bitmasks describing fixed and operand fields of a VMX128 instruction.
pub fn encoding(i: &Instruction<'_>) -> Option<Encoding> {
    let op = Op::of(i)?;
    let d = desc_by_code(op.0)?;
    let mut operand_masks = [0u32; 5];
    for (n, &field) in d.fields.iter().enumerate() {
        operand_masks[n] = field.mask();
    }
    Some(Encoding {
        fixed_mask: d.fixed_mask,
        fixed_bits: d.code,
        operand_masks,
    })
}

/// Inspect register and `VSCR` accesses for a VMX128 instruction or a classic
/// 32-register VMX instruction.
///
/// Returns `None` for non-vector instructions (including `dcbz128`, which is
/// covered by [`crate::integer::effects`]).
pub fn effects(i: &Instruction<'_>) -> Option<Effects> {
    if i.profile.target != Target::Power || i.profile.options & VLE != 0 {
        return None;
    }
    if let Some(op) = Op::of(i) {
        let d = desc_by_code(op.0)?;
        if d.flags & CACHE_ZERO != 0 {
            return None;
        }
        let mut e = Effects::default();
        if d.flags & SAT != 0 {
            e.vscr_read |= VSCR_SAT;
            e.vscr_written |= VSCR_SAT;
        }
        if d.flags & FLOAT != 0 {
            e.vscr_read |= VSCR_NJ;
        }
        for (n, _) in d.fields.iter().enumerate() {
            let read = i.effects.reads & (1 << n) != 0;
            let write = i.effects.writes & (1 << n) != 0;
            match i.operands[n] {
                Reg(r) if r < 32 => {
                    if read {
                        e.gpr_read |= 1u32 << r;
                    }
                }
                Reg(r) => {
                    let bit = 1u128 << vr_index(r)?;
                    if read {
                        e.vr_read |= bit;
                    }
                    if write {
                        e.vr_written |= bit;
                    }
                }
                Mem(m) => {
                    if (1..32).contains(&m.base) {
                        e.gpr_read |= 1u32 << m.base;
                    }
                    if m.scale == 1 && m.index < 32 {
                        e.gpr_read |= 1u32 << m.index;
                    }
                }
                _ => {}
            }
        }
        return Some(e);
    }
    if vector::required(i) == Some(vector::Level::Vmx) {
        let ve = vector::effects(i)?;
        return Some(Effects {
            gpr_read: ve.gpr_read,
            vr_read: u128::from(ve.vsr_read >> 32),
            vr_written: u128::from(ve.vsr_written >> 32),
            vscr_read: ve.vscr_read,
            vscr_written: ve.vscr_written,
        });
    }
    None
}

#[cfg(feature = "encode")]
pub(crate) fn encode(i: &Instruction<'_>, op: Op) -> Result<u32> {
    if i.profile.options & VMX128 == 0 {
        return Err(Error::Unsupported);
    }
    let d = desc_by_code(op.0).ok_or(Error::Unsupported)?;
    if i.code != d.code || i.operands().len() != d.fields.len() {
        return Err(Error::Operand);
    }
    let mut word = d.code;
    let slot0 = i.operands[0];
    for (&field, &value) in d.fields.iter().zip(&i.operands) {
        word |= field.encode(value, slot0)?;
    }
    Ok(word)
}

/// Validate operands and assemble a Xenon VMX128 instruction at `ip`.
///
/// Requires [`VMX128`] on `profile`; returns [`Error::Profile`] otherwise.
#[cfg(feature = "asm")]
pub fn assemble(
    profile: Profile,
    ip: u64,
    op: Op,
    operands: &[Operand<'_>],
) -> Result<Instruction<'static>> {
    check(profile, ip)?;
    if profile.options & VMX128 == 0 {
        return Err(Error::Profile);
    }
    let d = desc_by_code(op.0).ok_or(Error::Unsupported)?;
    if operands.len() != d.fields.len() || operands.contains(&Operand::None) {
        return Err(Error::Operand);
    }
    let mut normalized = [Operand::None; 5];
    for (n, (&field, &val)) in d.fields.iter().zip(operands.iter()).enumerate() {
        normalized[n] = match (field, val) {
            (Indexed(width), Mem(m))
                if m.displacement == 0
                    && m.target.is_none()
                    && matches!(m.scale, 0 | 1)
                    && (m.width == 0 || m.width == width) =>
            {
                Mem(Memory {
                    base: m.base,
                    index: m.index,
                    scale: 1,
                    width,
                    ..Memory::default()
                })
            }
            _ => val,
        };
    }
    let mut req = Instruction::new(profile, ip, &[], d.code, d.name);
    req.operands = normalized;
    let w = encode(&req, op)?;
    let mut out = Instruction::new(profile, ip, &[], 0, "");
    decode_desc(&mut out, w, d)?;
    out.advance = 4;
    if out.code != d.code || out.operands != normalized {
        return Err(Error::Operand);
    }
    Ok(out)
}

#[cfg(feature = "asm")]
pub(crate) fn is_known_name(name: &str) -> bool {
    matches!(name, "vmr128" | "vnot128") || Op::select(name).is_some()
}

#[cfg(feature = "asm")]
pub(crate) fn select_by_name(
    profile: Profile,
    ip: u64,
    name: &str,
    operands: &[Operand<'_>],
) -> Option<Result<Instruction<'static>>> {
    match name {
        "vmr128" => {
            let [d, s] = operands else {
                return Some(Err(Error::Operand));
            };
            return Some(assemble(
                profile,
                ip,
                Op(0x1400_02d0), // vor128
                &[*d, *s, *s],
            ));
        }
        "vnot128" => {
            let [d, s] = operands else {
                return Some(Err(Error::Operand));
            };
            return Some(assemble(
                profile,
                ip,
                Op(0x1400_0290), // vnor128
                &[*d, *s, *s],
            ));
        }
        _ => {}
    }
    let op = Op::select(name)?;
    // Accept 3-operand shorthand for the 4 tied instructions.
    if operands.len() == 3 {
        match op.0 {
            0x1400_00d0 | 0x1400_0150 | 0x1400_0350 => {
                return Some(assemble(
                    profile,
                    ip,
                    op,
                    &[operands[0], operands[1], operands[2], operands[0]],
                ));
            }
            0x1400_0110 => {
                return Some(assemble(
                    profile,
                    ip,
                    op,
                    &[operands[0], operands[1], operands[0], operands[2]],
                ));
            }
            _ => {}
        }
    }
    Some(assemble(profile, ip, op, operands))
}
