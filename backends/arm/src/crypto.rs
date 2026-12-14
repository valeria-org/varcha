//! A64 Advanced SIMD crypto and CRC32. Op IDs use the fixed bits from the A64 encoding.
use super::*;
use FpView::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// An A64 crypto or CRC32 operation. The wrapped value is the A64 form ID: the fixed
/// encoding bits with every register and immediate field zero.
pub struct Op(u32);
/// AESE: AES single round encryption. Requires [`crate::AES`].
pub const AESE: Op = Op(0x4e28_4800);
/// AESD: AES single round decryption. Requires [`crate::AES`].
pub const AESD: Op = Op(0x4e28_5800);
/// AESMC: AES mix columns. Requires [`crate::AES`].
pub const AESMC: Op = Op(0x4e28_6800);
/// AESIMC: AES inverse mix columns. Requires [`crate::AES`].
pub const AESIMC: Op = Op(0x4e28_7800);
/// PMULL with `1Q, 1D, 1D` operands: 64-bit polynomial multiply of the lower doublewords.
/// Requires [`crate::PMULL`].
pub const PMULL64: Op = Op(0x0ee0_e000);
/// PMULL2 with `1Q, 2D, 2D` operands: 64-bit polynomial multiply of the upper doublewords.
/// Requires [`crate::PMULL`].
pub const PMULL2: Op = Op(0x4ee0_e000);
/// SHA1C: SHA1 hash update, choose function. Requires [`crate::SHA1`].
pub const SHA1C: Op = Op(0x5e00_0000);
/// SHA1P: SHA1 hash update, parity function. Requires [`crate::SHA1`].
pub const SHA1P: Op = Op(0x5e00_1000);
/// SHA1M: SHA1 hash update, majority function. Requires [`crate::SHA1`].
pub const SHA1M: Op = Op(0x5e00_2000);
/// SHA1SU0: SHA1 schedule update 0. Requires [`crate::SHA1`].
pub const SHA1SU0: Op = Op(0x5e00_3000);
/// SHA1H: SHA1 fixed rotate. Requires [`crate::SHA1`].
pub const SHA1H: Op = Op(0x5e28_0800);
/// SHA1SU1: SHA1 schedule update 1. Requires [`crate::SHA1`].
pub const SHA1SU1: Op = Op(0x5e28_1800);
/// SHA256H: SHA256 hash update, part 1. Requires [`crate::SHA256`].
pub const SHA256H: Op = Op(0x5e00_4000);
/// SHA256H2: SHA256 hash update, part 2. Requires [`crate::SHA256`].
pub const SHA256H2: Op = Op(0x5e00_5000);
/// SHA256SU0: SHA256 schedule update 0. Requires [`crate::SHA256`].
pub const SHA256SU0: Op = Op(0x5e28_2800);
/// SHA256SU1: SHA256 schedule update 1. Requires [`crate::SHA256`].
pub const SHA256SU1: Op = Op(0x5e00_6000);
/// SHA512H: SHA512 hash update, part 1. Requires [`crate::SHA512`].
pub const SHA512H: Op = Op(0xce60_8000);
/// SHA512H2: SHA512 hash update, part 2. Requires [`crate::SHA512`].
pub const SHA512H2: Op = Op(0xce60_8400);
/// SHA512SU0: SHA512 schedule update 0. Requires [`crate::SHA512`].
pub const SHA512SU0: Op = Op(0xcec0_8000);
/// SHA512SU1: SHA512 schedule update 1. Requires [`crate::SHA512`].
pub const SHA512SU1: Op = Op(0xce60_8800);
/// EOR3: three-way exclusive OR of 16B vectors. Requires [`crate::SHA3`].
pub const EOR3: Op = Op(0xce00_0000);
/// BCAX: bit clear and exclusive OR of 16B vectors. Requires [`crate::SHA3`].
pub const BCAX: Op = Op(0xce20_0000);
/// RAX1: rotate and exclusive OR of 2D vectors. Requires [`crate::SHA3`].
pub const RAX1: Op = Op(0xce60_8c00);
/// XAR: exclusive OR and rotate of 2D vectors by a six-bit immediate.
/// Requires [`crate::SHA3`].
pub const XAR: Op = Op(0xce80_0000);
/// SM3SS1: SM3 SS1 computation. Requires [`crate::SM3`].
pub const SM3SS1: Op = Op(0xce40_0000);
/// SM3TT1A: SM3 TT1A with a two-bit lane index. Requires [`crate::SM3`].
pub const SM3TT1A: Op = Op(0xce40_8000);
/// SM3TT1B: SM3 TT1B with a two-bit lane index. Requires [`crate::SM3`].
pub const SM3TT1B: Op = Op(0xce40_8400);
/// SM3TT2A: SM3 TT2A with a two-bit lane index. Requires [`crate::SM3`].
pub const SM3TT2A: Op = Op(0xce40_8800);
/// SM3TT2B: SM3 TT2B with a two-bit lane index. Requires [`crate::SM3`].
pub const SM3TT2B: Op = Op(0xce40_8c00);
/// SM3PARTW1: SM3 message expansion, part 1. Requires [`crate::SM3`].
pub const SM3PARTW1: Op = Op(0xce60_c000);
/// SM3PARTW2: SM3 message expansion, part 2. Requires [`crate::SM3`].
pub const SM3PARTW2: Op = Op(0xce60_c400);
/// SM4E: SM4 encryption rounds. Requires [`crate::SM4`].
pub const SM4E: Op = Op(0xcec0_8400);
/// SM4EKEY: SM4 key schedule. Requires [`crate::SM4`].
pub const SM4EKEY: Op = Op(0xce60_c800);
/// CRC32B: CRC-32 of a byte into a 32-bit accumulator. Requires [`crate::CRC32`].
pub const CRC32B: Op = Op(0x1ac0_4000);
/// CRC32H: CRC-32 of a halfword. Requires [`crate::CRC32`].
pub const CRC32H: Op = Op(0x1ac0_4400);
/// CRC32W: CRC-32 of a word. Requires [`crate::CRC32`].
pub const CRC32W: Op = Op(0x1ac0_4800);
/// CRC32X: CRC-32 of a doubleword from an X register. Requires [`crate::CRC32`].
pub const CRC32X: Op = Op(0x9ac0_4c00);
/// CRC32CB: CRC-32C (Castagnoli) of a byte. Requires [`crate::CRC32`].
pub const CRC32CB: Op = Op(0x1ac0_5000);
/// CRC32CH: CRC-32C of a halfword. Requires [`crate::CRC32`].
pub const CRC32CH: Op = Op(0x1ac0_5400);
/// CRC32CW: CRC-32C of a word. Requires [`crate::CRC32`].
pub const CRC32CW: Op = Op(0x1ac0_5800);
/// CRC32CX: CRC-32C of a doubleword from an X register. Requires [`crate::CRC32`].
pub const CRC32CX: Op = Op(0x9ac0_5c00);

const CRC: [Op; 8] = [
    CRC32B, CRC32H, CRC32W, CRC32X, CRC32CB, CRC32CH, CRC32CW, CRC32CX,
];
const CRC_NAMES: [&str; 8] = [
    "crc32b", "crc32h", "crc32w", "crc32x", "crc32cb", "crc32ch", "crc32cw", "crc32cx",
];
const fn crc_index(op: Op) -> usize {
    (op.0 >> 10 & 7) as usize
}

// Split register indices D:Vd, N:Vn and M:Vm are D numbers in AArch32.
// A Q operand must begin on an even D.
#[cfg(feature = "wip-arm32")]
const DM: u32 = 0x0040_f02f;
#[cfg(feature = "wip-arm32")]
const DNM: u32 = DM | 0x000f_0080;
#[cfg(feature = "wip-arm32")]
const A32_OPS: [(u32, Op, &str); 15] = [
    (0xf3b0_0300, AESE, "aese.8"),
    (0xf3b0_0340, AESD, "aesd.8"),
    (0xf3b0_0380, AESMC, "aesmc.8"),
    (0xf3b0_03c0, AESIMC, "aesimc.8"),
    (0xf3b9_02c0, SHA1H, "sha1h.32"),
    (0xf3ba_0380, SHA1SU1, "sha1su1.32"),
    (0xf3ba_03c0, SHA256SU0, "sha256su0.32"),
    (0xf2a0_0e00, PMULL64, "vmull.p64"),
    (0xf200_0c40, SHA1C, "sha1c.32"),
    (0xf210_0c40, SHA1P, "sha1p.32"),
    (0xf220_0c40, SHA1M, "sha1m.32"),
    (0xf230_0c40, SHA1SU0, "sha1su0.32"),
    (0xf300_0c40, SHA256H, "sha256h.32"),
    (0xf310_0c40, SHA256H2, "sha256h2.32"),
    (0xf320_0c40, SHA256SU1, "sha256su1.32"),
];
#[cfg(feature = "wip-arm32")]
fn t32(code: u32) -> u32 {
    0xef00_0000 | code & 0x00ff_ffff | (code & 1 << 24) << 4
}

impl Op {
    /// Resolve the exact A64 form ID of a crypto or CRC32 operation.
    /// A word containing additional register or immediate bits is not an ID.
    pub fn from_code(code: u32) -> Option<Self> {
        lookup64(code).filter(|op| op.0 == code)
    }

    /// Required feature bit. Polynomial byte multiplies are in base SIMD.
    pub fn options(self) -> u64 {
        match self {
            AESE | AESD | AESMC | AESIMC => AES,
            PMULL64 | PMULL2 => PMULL,
            SHA1C | SHA1P | SHA1M | SHA1H | SHA1SU0 | SHA1SU1 => SHA1,
            SHA256H | SHA256H2 | SHA256SU0 | SHA256SU1 => SHA256,
            SHA512H | SHA512H2 | SHA512SU0 | SHA512SU1 => SHA512,
            EOR3 | BCAX | RAX1 | XAR => SHA3,
            SM3SS1 | SM3TT1A | SM3TT1B | SM3TT2A | SM3TT2B | SM3PARTW1 | SM3PARTW2 => SM3,
            SM4E | SM4EKEY => SM4,
            _ => CRC32,
        }
    }

    /// The fixed bits of this operation in the selected execution state.
    /// Returns None if there is no corresponding encoding.
    pub fn code(self, p: Profile) -> Option<u32> {
        if p.target != Target::Arm {
            return None;
        }
        match p.mode {
            64 => Some(self.0),
            #[cfg(feature = "wip-arm32")]
            32 | 16 if self.options() == CRC32 => {
                let k = crc_index(self) as u32;
                if k & 3 == 3 {
                    return None;
                }
                Some(if p.mode == 32 {
                    0xe100_0040 | (k & 3) << 21 | (k & 4) << 7
                } else {
                    0xfac0_f080 | (k & 3) << 4 | (k & 4) << 18
                })
            }
            #[cfg(feature = "wip-arm32")]
            32 | 16 => A32_OPS
                .iter()
                .find(|r| r.1 == self)
                .map(|r| if p.mode == 32 { r.0 } else { t32(r.0) }),
            _ => None,
        }
    }
    fn accumulates(self) -> bool {
        !matches!(
            self,
            AESMC | AESIMC | PMULL64 | PMULL2 | SHA1H | EOR3 | BCAX | RAX1 | XAR | SM3SS1 | SM4EKEY
        ) && self.options() != CRC32
    }
    fn pair(self) -> bool {
        matches!(
            self,
            AESE | AESD | AESMC | AESIMC | SHA1H | SHA1SU1 | SHA256SU0 | SHA512SU0 | SM4E
        )
    }
}

/// Construct an AArch32 crypto Q operand. The VFP D views use [FpView::D].
#[cfg(feature = "wip-arm32")]
pub fn q32(n: u8) -> Result<Operand<'static>> {
    if n < 16 {
        Ok(Reg(160 + u16::from(n)))
    } else {
        Err(Error::Operand)
    }
}

/// A necessary condition for [lookup64] on an Advanced SIMD vector word,
/// whose top byte is never 0xce, 0x1a or 0x9a: PMULL with 64-bit elements,
/// the two-register AES and SHA forms, and the three-register SHA forms.
/// The tests combine without branches.
#[inline(always)]
pub(crate) fn vector_candidate(w: u32) -> bool {
    (w & 0xbfe0_fc00 == 0x0ee0_e000)
        | (w & 0xafff_0c00 == 0x0e28_0800)
        | (w & 0xffe0_8c00 == 0x5e00_0000)
}

pub(crate) fn lookup64(w: u32) -> Option<Op> {
    let op = match w >> 24 {
        0x4e | 0x0e | 0x5e | 0xce => {
            let two = Op(w & !1023);
            if two.pair() {
                return Some(two);
            }
            let four = Op(w & 0xffe0_8000);
            if matches!(four, EOR3 | BCAX | SM3SS1) {
                return Some(four);
            }
            if w & 0xffe0_0000 == XAR.0 {
                return Some(XAR);
            }
            let lane = Op(w & 0xffe0_cc00);
            if matches!(lane, SM3TT1A | SM3TT1B | SM3TT2A | SM3TT2B) {
                return Some(lane);
            }
            Op(w & 0xffe0_fc00)
        }
        0x1a | 0x9a => {
            let op = Op(w & 0xffe0_fc00);
            return (CRC[crc_index(op)] == op).then_some(op);
        }
        _ => return None,
    };
    matches!(
        op,
        PMULL64
            | PMULL2
            | SHA1C
            | SHA1P
            | SHA1M
            | SHA1SU0
            | SHA256H
            | SHA256H2
            | SHA256SU1
            | SHA512H
            | SHA512H2
            | SHA512SU1
            | RAX1
            | SM3PARTW1
            | SM3PARTW2
            | SM4EKEY
    )
    .then_some(op)
}

#[cfg(feature = "wip-arm32")]
fn lookup32(mode: u32, w: u32) -> Option<Op> {
    let arm = match (mode, w >> 24) {
        (32, 0xe1) if w & 0xff90_0df0 == 0xe100_0040 => {
            let k = (w >> 21 & 3) | (w >> 7 & 4);
            return (k & 3 != 3).then_some(CRC[k as usize]);
        }
        (16, 0xfa) if w & 0xffe0_f0c0 == 0xfac0_f080 => {
            let k = (w >> 4 & 3) | (w >> 18 & 4);
            return (k & 3 != 3).then_some(CRC[k as usize]);
        }
        (32, 0xf2 | 0xf3) => w,
        (16, 0xef | 0xff) => 0xf200_0000 | w & 0x00ff_ffff | (w >> 4 & 1 << 24),
        _ => return None,
    };
    A32_OPS
        .iter()
        .find(|row| arm & !(if row.1.pair() { DM } else { DNM }) == row.0)
        .map(|row| row.1)
}

fn lookup(p: Profile, w: u32) -> Option<Op> {
    match p.mode {
        64 => lookup64(w),
        #[cfg(feature = "wip-arm32")]
        16 | 32 => lookup32(p.mode, w),
        _ => None,
    }
}

/// Recover the operation from an instruction.
pub fn operation(i: &Instruction<'_>) -> Option<Op> {
    let op = lookup(i.profile, i.code)?;
    (op.code(i.profile) == Some(i.code)).then_some(op)
}

// A64 and Armv8-R preserve disabled crypto and CRC words for inspection.
// Other profiles keep their original unsupported-instruction policy.
fn retain_disabled(p: Profile) -> bool {
    p.mode == 64 || p.extensions_1 & R_PROFILE != 0
}

/// The A64 form ID and availability of [decode], without operands.
pub(crate) fn brief(p: &Profile, w: u32) -> Option<a64::base::Head> {
    let op = lookup64(w)?;
    let available = p.options & op.options() != 0;
    Some(a64::base::Head::extended(op.0, 0, available))
}

pub(crate) fn decode(i: &mut Instruction<'_>, w: u32) -> Option<Result<()>> {
    let op = lookup(i.profile, w)?;
    if i.profile.options & op.options() == 0 {
        if !retain_disabled(i.profile) {
            return Some(Err(Error::Unsupported));
        }
        i.available = false;
    }
    if i.modifiers & (IN_IT | IN_VPT) != 0 {
        return Some(Err(Error::Context));
    }
    #[cfg(feature = "wip-arm32")]
    if i.profile.mode != 64 {
        return Some(decode32(i, w, op));
    }
    Some(decode64(i, w, op))
}

#[cfg(feature = "wip-arm32")]
fn decode32(i: &mut Instruction<'_>, w: u32, op: Op) -> Result<()> {
    let code = op.code(i.profile).ok_or(Error::Unsupported)?;
    if op.options() == CRC32 {
        let d = w >> if i.profile.mode == 32 { 12 } else { 8 } & 15;
        let n = w >> 16 & 15;
        let m = w & 15;
        if d == 15 || n == 15 || m == 15 {
            return Err(Error::Invalid);
        }
        set(
            i,
            code,
            CRC_NAMES[crc_index(op)],
            &[Reg(d as u16), Reg(n as u16), Reg(m as u16)],
            6,
            1,
        );
        return Ok(());
    }
    let q = |x: u32| {
        if x & 1 != 0 {
            Err(Error::Invalid)
        } else {
            q32((x >> 1) as u8)
        }
    };
    let d = q((w >> 18 & 16) | (w >> 12 & 15))?;
    let n = (w >> 3 & 16) | (w >> 16 & 15);
    let m = (w >> 1 & 16) | (w & 15);
    let name = A32_OPS
        .iter()
        .find(|row| row.1 == op)
        .ok_or(Error::Invalid)?
        .2;
    let reads = u8::from(op.accumulates());
    if op == PMULL64 {
        set(i, code, name, &[d, D.op(n), D.op(m)], 6, 1)
    } else if op.pair() {
        set(i, code, name, &[d, q(m)?], reads | 2, 1)
    } else {
        set(i, code, name, &[d, q(n)?, q(m)?], reads | 6, 1)
    }
    Ok(())
}

/// All A64 crypto and CRC32 operations. Catalog positions are local
/// to the current build. Use [Op::code] for form identity.
pub fn forms() -> impl Iterator<Item = Op> {
    [
        AESE, AESD, AESMC, AESIMC, PMULL64, PMULL2, SHA1C, SHA1P, SHA1M, SHA1SU0, SHA1H, SHA1SU1,
        SHA256H, SHA256H2, SHA256SU0, SHA256SU1, SHA512H, SHA512H2, SHA512SU0, SHA512SU1, EOR3,
        BCAX, RAX1, XAR, SM3SS1, SM3TT1A, SM3TT1B, SM3TT2A, SM3TT2B, SM3PARTW1, SM3PARTW2, SM4E,
        SM4EKEY,
    ]
    .into_iter()
    .chain(CRC)
}

impl Op {
    /// Lowercase A64 mnemonic, for example `"sha256h"` or `"crc32cx"`.
    pub fn mnemonic(self) -> &'static str {
        match vector_shape(self) {
            Some((name, _)) => name,
            None => CRC_NAMES[crc_index(self)],
        }
    }
}

#[inline]
fn vector_shape(op: Op) -> Option<(&'static str, [FpView; 3])> {
    let w = op.0;
    Some(match op {
        AESE | AESD | AESMC | AESIMC => (
            ["aese", "aesd", "aesmc", "aesimc"][(w >> 12 & 3) as usize],
            [V16B; 3],
        ),
        PMULL64 => ("pmull", [V1Q, V1D, V1D]),
        PMULL2 => ("pmull2", [V1Q, V2D, V2D]),
        SHA1C | SHA1P | SHA1M => (
            ["sha1c", "sha1p", "sha1m"][(w >> 12 & 3) as usize],
            [Q, S, V4S],
        ),
        SHA1SU0 => ("sha1su0", [V4S; 3]),
        SHA1SU1 => ("sha1su1", [V4S; 3]),
        SHA1H => ("sha1h", [S; 3]),
        SHA256H => ("sha256h", [Q, Q, V4S]),
        SHA256H2 => ("sha256h2", [Q, Q, V4S]),
        SHA256SU0 => ("sha256su0", [V4S; 3]),
        SHA256SU1 => ("sha256su1", [V4S; 3]),
        SHA512H => ("sha512h", [Q, Q, V2D]),
        SHA512H2 => ("sha512h2", [Q, Q, V2D]),
        SHA512SU0 => ("sha512su0", [V2D; 3]),
        SHA512SU1 => ("sha512su1", [V2D; 3]),
        EOR3 => ("eor3", [V16B; 3]),
        BCAX => ("bcax", [V16B; 3]),
        RAX1 => ("rax1", [V2D; 3]),
        XAR => ("xar", [V2D; 3]),
        SM3SS1 => ("sm3ss1", [V4S; 3]),
        SM3PARTW1 => ("sm3partw1", [V4S; 3]),
        SM3PARTW2 => ("sm3partw2", [V4S; 3]),
        SM3TT1A | SM3TT1B | SM3TT2A | SM3TT2B => (
            ["sm3tt1a", "sm3tt1b", "sm3tt2a", "sm3tt2b"][(w >> 10 & 3) as usize],
            [V4S; 3],
        ),
        SM4E => ("sm4e", [V4S; 3]),
        SM4EKEY => ("sm4ekey", [V4S; 3]),
        _ => return None,
    })
}

fn decode64(i: &mut Instruction<'_>, w: u32, op: Op) -> Result<()> {
    let Some((name, views)) = vector_shape(op) else {
        let m = (w >> 16 & 31) as u16 + if w >> 31 != 0 { 32 } else { 0 };
        set(
            i,
            op.0,
            CRC_NAMES[crc_index(op)],
            &[Reg((w & 31) as u16), Reg((w >> 5 & 31) as u16), Reg(m)],
            6,
            1,
        );
        return Ok(());
    };
    let other = match op {
        EOR3 | BCAX | SM3SS1 => views[0].op(w >> 10),
        XAR => Imm((w >> 10 & 63).into()),
        SM3TT1A | SM3TT1B | SM3TT2A | SM3TT2B => Imm((w >> 12 & 3).into()),
        _ => Operand::None,
    };
    let m = if op.pair() {
        Operand::None
    } else {
        views[2].op(w >> 16)
    };
    let reads = if op.pair() {
        2
    } else if matches!(other, Reg(_)) {
        14
    } else {
        6
    };
    set(
        i,
        op.0,
        name,
        &[views[0].op(w), views[1].op(w >> 5), m, other],
        reads | u8::from(op.accumulates()),
        1,
    );
    Ok(())
}

#[cfg(feature = "encode")]
pub(crate) fn encode(i: &Instruction<'_>) -> Option<Result<u32>> {
    let op = operation(i)?;
    Some(pack(i, op))
}

#[cfg(feature = "encode")]
fn pack(i: &Instruction<'_>, op: Op) -> Result<u32> {
    if i.profile.options & op.options() == 0 && retain_disabled(i.profile) {
        return Err(Error::Profile);
    }
    let [a, b, c, d, ..] = i.operands;
    if i.profile.mode == 64 {
        let extra = match op {
            EOR3 | BCAX | SM3SS1 => r(d)? << 10,
            XAR if imm(d)? < 64 => imm(d)? << 10,
            SM3TT1A | SM3TT1B | SM3TT2A | SM3TT2B if imm(d)? < 4 => imm(d)? << 12,
            XAR | SM3TT1A | SM3TT1B | SM3TT2A | SM3TT2B => return Err(Error::Range),
            _ => 0,
        };
        return Ok(i.code | r(a)? | r(b)? << 5 | if op.pair() { 0 } else { r(c)? << 16 } | extra);
    }
    #[cfg(not(feature = "wip-arm32"))]
    {
        Err(Error::Profile)
    }
    #[cfg(feature = "wip-arm32")]
    {
        if op.options() == CRC32 {
            return Ok(i.code
                | r(a)? << if i.profile.mode == 32 { 12 } else { 8 }
                | r(b)? << 16
                | r(c)?);
        }
        let v = |o: Operand<'_>| match o {
            Reg(n @ 160..=175) => Ok(u32::from(n - 160) * 2),
            Reg(n @ 288..=319) => Ok(u32::from(n - 288)),
            _ => Err(Error::Operand),
        };
        let d = v(a)?;
        let (n, m) = if op.pair() {
            (0, v(b)?)
        } else {
            (v(b)?, v(c)?)
        };
        Ok(i.code
            | (d & 15) << 12
            | (d & 16) << 18
            | (n & 15) << 16
            | (n & 16) << 3
            | (m & 15)
            | (m & 16) << 1)
    }
}

/// Build a crypto or CRC instruction for the chosen execution state.
/// Use [FpView] register IDs for scalar and vector operands.
/// The fourth operand of SM3TT is the lane, and that of XAR is the rotation.
#[cfg(feature = "asm")]
pub fn assemble(
    p: Profile,
    ip: u64,
    op: Op,
    operands: &[Operand<'_>],
) -> Result<Instruction<'static>> {
    validate(p, ip)?;
    let code = op.code(p).ok_or(Error::Unsupported)?;
    if operands.len() > 4 || operands.contains(&Operand::None) {
        return Err(Error::Operand);
    }
    let mut request = Instruction::new(p, ip, &[], code, "");
    request.operands[..operands.len()].copy_from_slice(operands);
    let word = pack(&request, op)?;
    let mut i = Instruction::new(p, ip, &[], 0, "");
    decode(&mut i, word).ok_or(Error::Operand)??;
    if i.code != code || i.operands != request.operands {
        return Err(Error::Operand);
    }
    i.advance = 4;
    Ok(i)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Neither function reads bits 9:0, so every other bit pattern of the
    // Advanced SIMD vector words is covered.
    #[test]
    fn vector_candidate_is_necessary() {
        for high in 0..1u32 << 22 {
            let w = high << 10;
            let vector = w & 0x9e00_0000 == 0x0e00_0000 || w & 0xde00_0000 == 0x5e00_0000;
            if vector && lookup64(w).is_some() {
                assert!(vector_candidate(w), "{w:08x}");
            }
        }
    }
}
