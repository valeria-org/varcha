//! VIA PadLock and Zhaoxin GMI register encodings (0F A6/A7 C0..FF).
use super::*;
use forms::{Form, Slot};

pub(super) fn opcode(op: u16) -> bool {
    matches!(op, 0x1a6 | 0x1a7)
}

/// VIA PadLock and Zhaoxin GMI operations. Discriminants 0 to 7 select 0F A6 with
/// ModRM C0 to F8 and 8 to 15 select 0F A7 with ModRM C0 to F8. SM2 is F2 0F A6 C0.
/// Every other operation except XSTORE requires an F3 prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PadLockOp {
    /// MONTMUL (F3 0F A6 C0): Montgomery multiplication. Needs [`PADLOCK_PMM`] and 32-bit
    /// addresses.
    Montmul,
    /// XSHA1 (F3 0F A6 C8): SHA-1 hash. Needs [`PADLOCK_PHE`].
    Xsha1,
    /// XSHA256 (F3 0F A6 D0): SHA-256 hash. Needs [`PADLOCK_PHE`].
    Xsha256,
    /// XSHA384 (F3 0F A6 D8): SHA-384 hash. Needs [`PADLOCK_PHE2`].
    Xsha384,
    /// XSHA512 (F3 0F A6 E0): SHA-512 hash. Needs [`PADLOCK_PHE2`].
    Xsha512,
    /// GMI SM3 (F3 0F A6 E8): SM3 hash. Needs [`PADLOCK_GMI`].
    Sm3,
    /// MONTMUL2 (F3 0F A6 F0): second-generation Montgomery multiplication. Needs
    /// [`PADLOCK_PMM2`].
    Montmul2,
    /// XMODEXP (F3 0F A6 F8): modular exponentiation. Needs [`PADLOCK_PMM2`].
    Xmodexp,
    /// XSTORE (0F A7 C0): store random bytes from the PadLock RNG. Needs [`PADLOCK_RNG`].
    Xstore,
    /// XCRYPTECB (F3 0F A7 C8): AES in ECB mode. Needs [`PADLOCK_ACE`].
    Xcryptecb,
    /// XCRYPTCBC (F3 0F A7 D0): AES in CBC mode. Needs [`PADLOCK_ACE`].
    Xcryptcbc,
    /// XCRYPTCTR (F3 0F A7 D8): AES in CTR mode. Needs [`PADLOCK_ACE2`].
    Xcryptctr,
    /// XCRYPTCFB (F3 0F A7 E0): AES in CFB mode. Needs [`PADLOCK_ACE`].
    Xcryptcfb,
    /// XCRYPTOFB (F3 0F A7 E8): AES in OFB mode. Needs [`PADLOCK_ACE`].
    Xcryptofb,
    /// GMI SM4 (F3 0F A7 F0): SM4 block cipher. Needs [`PADLOCK_GMI`].
    Sm4,
    /// XRNG2 (F3 0F A7 F8): second-generation random number generator. Needs
    /// [`PADLOCK_RNG2`].
    Xrng2,
    /// GMI SM2 (F2 0F A6 C0): SM2 public-key operations. Needs [`GMI_SM2`].
    Sm2,
}
use PadLockOp::*;

impl PadLockOp {
    /// Every operation with its canonical mnemonic, in discriminant order.
    pub const ALL: [(Self, &'static str); 17] = [
        (Montmul, "montmul"),
        (Xsha1, "xsha1"),
        (Xsha256, "xsha256"),
        (Xsha384, "xsha384"),
        (Xsha512, "xsha512"),
        (Sm3, "sm3"),
        (Montmul2, "montmul2"),
        (Xmodexp, "xmodexp"),
        (Xstore, "xstore"),
        (Xcryptecb, "xcryptecb"),
        (Xcryptcbc, "xcryptcbc"),
        (Xcryptctr, "xcryptctr"),
        (Xcryptcfb, "xcryptcfb"),
        (Xcryptofb, "xcryptofb"),
        (Sm4, "sm4"),
        (Xrng2, "xrng2"),
        (Sm2, "sm2"),
    ];

    /// Required bit in `Profile::extensions`.
    pub fn extensions(self) -> u64 {
        match self {
            Montmul => PADLOCK_PMM,
            Xsha1 | Xsha256 => PADLOCK_PHE,
            Xsha512 | Xsha384 => PADLOCK_PHE2,
            Sm3 | Sm4 => PADLOCK_GMI,
            Xstore => PADLOCK_RNG,
            Xrng2 => PADLOCK_RNG2,
            Sm2 => GMI_SM2,
            Xcryptctr => PADLOCK_ACE2,
            Montmul2 | Xmodexp => PADLOCK_PMM2,
            _ => PADLOCK_ACE,
        }
    }

    /// Required opcode prefixes are automatic. Pass
    /// `HINT_F3` for REP XSTORE or `HINT_F2` for its observed F2 variant.
    /// Use `ADDR_OVERRIDE` for an alternate address width.
    #[cfg(feature = "encode")]
    pub fn build(self, p: Profile, mut mods: u64) -> Result<Instruction<'static>> {
        if mods & !(ADDR_OVERRIDE | HINT_F2 | HINT_F3 | SEGMENT_MASK) != 0
            || mods & HINT_F2 != 0 && (!matches!(self, Xstore | Sm2) || mods & HINT_F3 != 0)
            || self == Sm2 && mods & HINT_F3 != 0
        {
            return Err(Error::Operand);
        }
        if self == Sm2 {
            mods |= HINT_F2;
        } else if self != Xstore {
            mods |= HINT_F3;
        }
        let size = address_bits(p, mods) / 8;
        if self == Montmul && size != 4 {
            return Err(Error::Invalid);
        }
        construct::make(
            p,
            if self == Sm2 {
                0x1a6
            } else {
                0x1a6 + u16::from(self as u8 >> 3)
            },
            if self == Sm2 {
                SM2_GROUP
            } else {
                self as u8 & 7
            },
            size,
            mods,
            &[],
        )
    }
}

// SM2 shares its opcode and the fixed C0 byte with MONTMUL.
// Its mandatory F2 byte is part of the opcode, not a repeat count.
pub(super) const SM2_GROUP: u8 = 8;
pub(super) fn sm2(op: u16, g: u8) -> bool {
    (op, g) == (0x1a6, SM2_GROUP)
}

fn entry(op: u16, g: u8) -> Option<(PadLockOp, &'static str)> {
    if sm2(op, g) {
        return Some(PadLockOp::ALL[Sm2 as usize]);
    }
    if !opcode(op) || g > 7 {
        return None;
    }
    Some(PadLockOp::ALL[usize::from(op - 0x1a6) * 8 + g as usize])
}

pub(super) fn form(op: u16, g: u8, size: u8, addr: u8, subop: u8) -> Result<Form> {
    if subop != 0 || !matches!(size, 2 | 4 | 8) || size * 8 != addr {
        return Err(Error::Operand);
    }
    let (_, name) = entry(op, g).ok_or(Error::Operand)?;
    Ok(Form {
        op,
        g,
        size,
        subop,
        name,
        slots: [Slot::Empty; 3],
    })
}

pub(super) fn bad_prefix(op: u16, g: u8, mods: u64) -> bool {
    if sm2(op, g) {
        return mods & HINT_F2 == 0;
    }
    opcode(op) && (op, g) != (0x1a7, 0) && mods & HINT_F3 == 0
}

pub(super) fn bad_address(op: u16, g: u8, size: u8) -> bool {
    (op, g) == (0x1a6, 0) && size != 4
}

pub(super) fn validate(f: Form, p: Profile, mods: u64) -> Result<()> {
    if mods & !(ADDR_OVERRIDE | HINT_F2 | HINT_F3 | SEGMENT_MASK) != 0
        || mods & (HINT_F2 | HINT_F3) == (HINT_F2 | HINT_F3)
        || p.options & STRICT_ENCODING != 0
            && (bad_prefix(f.op, f.g, mods) || bad_address(f.op, f.g, f.size))
    {
        return Err(Error::Invalid);
    }
    Ok(())
}

pub(super) fn available(f: Form, i: &Instruction<'_>) -> bool {
    entry(f.op, f.g).is_some_and(|(op, _)| i.profile.extensions & op.extensions() != 0)
        && !bad_prefix(f.op, f.g, i.modifiers)
        && !bad_address(f.op, f.g, f.size)
}

/// Possible implicit accesses for one complete operation, including
/// count-dependent accesses. Bit n is GPR family n (A,C,D,B,SP,BP,SI,DI).
/// Memory masks identify ES-relative pointer registers. They omit data
/// reached indirectly through pointer tables. No byte counts are implied.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PadLockAccess {
    /// General register families read.
    pub gpr_read: u8,
    /// General register families written.
    pub gpr_written: u8,
    /// Pointer registers whose ES-relative memory is read.
    pub memory_read: u8,
    /// Pointer registers whose ES-relative memory is written.
    pub memory_written: u8,
}

/// A decoded PadLock or GMI operation with its prefix and register effects.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PadLockInfo {
    /// The operation.
    pub op: PadLockOp,
    /// Effective address width in bits of the pointer registers.
    pub address_bits: u8,
    /// F2 on XSTORE has been seen to repeat on the KX-6580.
    pub repeat: Repeat,
    /// Absent for invalid encodings or missing vendor evidence.
    pub access: Option<PadLockAccess>,
}

/// Which published register effects to consult. The default union covers
/// differences between VIA PadLock 1.66 and the Zhaoxin references.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PadLockModel {
    /// The union of the VIA and Zhaoxin effects.
    Union,
    /// The VIA PadLock 1.66 effects. Zhaoxin-only operations report no access.
    Via,
    /// The Zhaoxin references.
    Zhaoxin,
}

/// PadLock and GMI capabilities from a vendor's CPUID.C0000001H:EDX.
/// The masks use Varcha extension bits. No instruction is executed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PadLockFeatures {
    /// Features reported as present.
    pub present: u64,
    /// Only includes features reported as both present and enabled.
    /// Other execution state such as CR4 remains external.
    pub enabled: u64,
}

impl PadLockModel {
    /// The caller checks the vendor and maximum extended leaf first.
    /// A union has no CPUID layout of its own.
    pub fn features(self, edx: u32) -> Option<PadLockFeatures> {
        let extra: &[(u8, u64)] = match self {
            Self::Union => return None,
            Self::Via => &[(8, PADLOCK_ACE2)],
            // The Zhaoxin ACE pair covers all five block modes.
            Self::Zhaoxin => &[
                (0, GMI_SM2),
                (4, PADLOCK_GMI),
                (6, PADLOCK_ACE2),
                (22, PADLOCK_RNG2),
                (25, PADLOCK_PHE2),
                (27, PADLOCK_PMM2),
            ],
        };
        let shared = [
            (2, PADLOCK_RNG),
            (6, PADLOCK_ACE),
            (10, PADLOCK_PHE),
            (12, PADLOCK_PMM),
        ];
        let mut f = PadLockFeatures {
            present: 0,
            enabled: 0,
        };
        for &(bit, feature) in shared.iter().chain(extra) {
            if edx & (1 << bit) != 0 {
                f.present |= feature;
                if edx & (2 << bit) != 0 {
                    f.enabled |= feature;
                }
            }
        }
        Some(f)
    }
}

/// Describe a PadLock or GMI form with the union of the published register effects. The
/// same as [`padlock_info_for`] with [`PadLockModel::Union`].
pub fn padlock_info(i: &Instruction<'_>) -> Option<PadLockInfo> {
    padlock_info_for(i, PadLockModel::Union)
}

/// Describe a PadLock or GMI form with the register effects of `model`. Returns `None`
/// for other targets and forms, independent of availability.
pub fn padlock_info_for(i: &Instruction<'_>, model: PadLockModel) -> Option<PadLockInfo> {
    if i.profile.target != Target::X86 {
        return None;
    }
    let key = forms::key(i.code);
    let g = ((i.code >> 10) & 15) as u8;
    let (op, _) = entry(key, g)?;
    let address_bits = address_bits(i.profile, i.modifiers);
    let repeat = match i.modifiers & (HINT_F2 | HINT_F3) {
        HINT_F2 if op == Sm2 => Repeat::Once,
        HINT_F2 => Repeat::UnspecifiedF2,
        HINT_F3 => Repeat::Rep,
        _ => Repeat::Once,
    };
    let access = if bad_prefix(key, g, i.modifiers)
        || bad_address(key, g, address_bits / 8)
        || i.modifiers & INVALID_LOCK != 0
    {
        None
    } else {
        op.access(repeat != Repeat::Once, model)
    };
    Some(PadLockInfo {
        op,
        address_bits,
        repeat,
        access,
    })
}

impl PadLockOp {
    fn access(self, rep: bool, model: PadLockModel) -> Option<PadLockAccess> {
        const A: u8 = 1;
        const C: u8 = 2;
        const D: u8 = 4;
        const B: u8 = 8;
        const SI: u8 = 64;
        const DI: u8 = 128;
        let via = model != PadLockModel::Zhaoxin;
        let zx = model != PadLockModel::Via;
        if !zx
            && matches!(
                self,
                Xrng2 | Xsha384 | Xsha512 | Xmodexp | Montmul2 | Sm2 | Sm3 | Sm4
            )
        {
            return None;
        }
        let (gpr_read, gpr_written, memory_read, memory_written) = match self {
            // Scratch and output areas may be written. SM2 includes
            // verification, whose signature pointer is an input.
            Sm2 => (
                A | C | D | B | SI | DI,
                A | C | D | DI,
                A | B | SI | DI,
                SI | DI,
            ),
            Montmul2 | Xmodexp => (A | C | D | B | SI | DI, 0, A | B | D | SI, SI | DI),
            Montmul => (
                A | C | SI,
                if via { A | C | D } else { 0 },
                SI,
                if zx { SI } else { 0 },
            ),
            Xrng2 => (A | C | D | DI, C | D | DI, 0, DI),
            Xstore => {
                let count = if rep { C } else { 0 };
                let result = if !rep || via { A } else { 0 };
                let quality = if zx { D } else { 0 };
                (D | DI | count, result | quality | DI | count, 0, DI)
            }
            Xsha1 | Xsha256 | Xsha512 | Xsha384 | Sm3 => {
                let accumulator = if matches!(self, Xsha512 | Xsha384) {
                    0
                } else {
                    A
                };
                let control = if self == Sm3 { B } else { 0 };
                (
                    accumulator | control | C | SI | DI,
                    accumulator | C | SI,
                    SI | DI,
                    DI,
                )
            }
            Sm4 => (A | C | D | B | SI | DI, C | SI | DI, D | B | SI, D | DI),
            _ => {
                let iv = if self == Xcryptecb { 0 } else { A };
                // VIA 1.66, p.17: encryption can advance AX/EAX for
                // CBC and CFB. Zhaoxin instead documents an in-place IV.
                let advance = if via && matches!(self, Xcryptcbc | Xcryptcfb) {
                    A
                } else {
                    0
                };
                (
                    iv | C | D | B | SI | DI,
                    advance | C | SI | DI,
                    iv | D | B | SI,
                    iv | DI,
                )
            }
        };
        Some(PadLockAccess {
            gpr_read,
            gpr_written,
            memory_read,
            memory_written,
        })
    }
}
