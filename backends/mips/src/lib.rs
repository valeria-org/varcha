#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![doc=include_str!("../README.md")]
use Operand::{Imm, Mem, Reg, Signed, Target as To};
use varcha_core::{
    Error, Flow, Instruction, Memory, Operand, Profile, Result, State, Target, require,
};
#[cfg(feature = "info")]
mod access;
mod atomic;
mod compact;
mod fast;
pub mod fcsr;
mod fp;
mod inst;
mod integer;
pub mod micro;
pub mod mips16;
#[cfg(feature = "asm")]
mod select;
pub mod standard;
#[cfg(feature = "asm")]
pub use atomic::{PairedReservation, Reservation, paired_reservation, reservation};
pub use compact::{CompactDecoder, CompactInstruction};
#[cfg(feature = "asm")]
pub use fp::{
    FpBinary, FpFormat, FpTransfer, fp_binary, fp_branch, fp_compare, fp_convert, fp_from_code,
    fp_transfer,
};
pub use fp::{
    FpControl, FpEffects, FpView, fcc, fcc_index, fp_condition, fp_control, fp_effects,
    fp_register, fpr,
};
#[cfg(feature = "encode")]
pub use inst::encode_inst;
#[cfg(feature = "format")]
pub use inst::format_inst;
pub use inst::{Inst, effects_inst};
#[cfg(feature = "asm")]
pub use integer::{
    BitField, CompactBranch, bit_field, compact_branch, jump_indexed, standard_from_code,
};
#[cfg(feature = "asm")]
pub use select::select;

/// Standard MIPS32 little-endian pre-R6 profile.
pub const MIPS32: Profile = Profile::new(Target::Mips, 32);
/// Standard MIPS64 little-endian pre-R6 profile.
pub const MIPS64: Profile = Profile::new(Target::Mips, 64);
/// Default MIPS profile ([`MIPS32`]).
pub const DEFAULT: Profile = MIPS32;
/// Select big-endian byte order.
pub const BIG_ENDIAN: u64 = 1;
/// Select MIPS Release 6 encoding rules.
pub const R6: u64 = 2;
/// Select MIPS32 MIPS16e encoding.
pub const MIPS16: u64 = 4;
/// Select 64-bit FPRs. The default on MIPS64 and Release 6.
pub const FP64: u64 = 8;
/// Exclude the floating-point coprocessor and FCC-dependent integer moves.
pub const NO_FPU: u64 = 32;
/// Mixed 16/32-bit microMIPS. R6 selects the recoded compact branches.
pub const MICROMIPS: u64 = 64;
/// Select 32-bit FPRs. Pre-R6 doubles occupy even-odd pairs. Release 6
/// supports single-precision and word formats only in this model.
pub const FP32: u64 = 128;
/// Optional Release 5 user-mode control aliases for Status.FR.
pub const UFR: u64 = 256;
/// Optional Release 6 control aliases for Config5.FRE.
pub const FRE: u64 = 512;
/// The pre-R6 paired-single extension requires 64-bit FPRs.
pub const PAIRED_SINGLE: u64 = 1024;
/// Config5.XNP. Disable Release 6 paired linked loads and conditional stores.
pub const XNP: u64 = 2048;
/// Config5.EVA. Enable Enhanced Virtual Addressing transfers and hints.
pub const EVA: u64 = 4096;
/// MIPS16e2 additions to the MIPS16 profile. Bits 13 and 14 are reserved
/// for the mode in pending delay-slot state.
pub const MIPS16E2: u64 = 1 << 15;
/// MIPS MT controls in MIPS16e2 mode.
pub const MIPS16E2_MT: u64 = 1 << 16;
/// Optional application-specific coprocessor in standard and microMIPS modes.
pub const COP2: u64 = 1 << 17;
/// Config5.LLB. Enable ERETNC on pre-R6 profiles (introduced in R5).
pub const LLB: u64 = 1 << 18;
/// Extended physical address CP0 high-half transfers.
pub const XPA: u64 = 1 << 19;
/// TLB invalidation operations on pre-R6 processors.
pub const TLBINV: u64 = 1 << 20;
/// MIPS32 MIPS16e2 little-endian profile.
pub const MIPS32E2: Profile = MIPS32.with_options(MIPS16 | MIPS16E2);
/// MIPS32 MIPS16e2 little-endian profile with MT controls.
pub const MIPS32E2_MT: Profile = MIPS32.with_options(MIPS16 | MIPS16E2 | MIPS16E2_MT);

/// Profile option bits in [`varcha_core::Profile::options`].
pub mod opt {
    pub use crate::{
        BIG_ENDIAN, COP2, EVA, FP32, FP64, FRE, LLB, MICROMIPS, MIPS16, MIPS16E2, MIPS16E2_MT,
        NO_FPU, PAIRED_SINGLE, R6, TLBINV, UFR, XNP, XPA,
    };
    /// Default option bits for [`crate::DEFAULT`]: none.
    pub const DEFAULT: u64 = 0;
    /// Mask of every accepted MIPS option bit.
    ///
    /// Bits `4` (`16`) and `13..=14` are reserved for pending delay-slot
    /// state and are intentionally excluded.
    pub const MASK: u64 = BIG_ENDIAN
        | R6
        | MIPS16
        | FP64
        | NO_FPU
        | MICROMIPS
        | FP32
        | UFR
        | FRE
        | PAIRED_SINGLE
        | XNP
        | EVA
        | MIPS16E2
        | MIPS16E2_MT
        | COP2
        | LLB
        | XPA
        | TLBINV;
}

const FP_OPTIONS: u64 = FP32 | FP64 | UFR | FRE | PAIRED_SINGLE;
/// The branch or jump executes one following delay-slot instruction.
pub const DELAYED: u64 = 1;
/// Branch-likely instruction that annuls its delay slot when not taken.
pub const LIKELY: u64 = 2;
/// Instruction occupies a branch delay slot.
pub const SLOT: u64 = 4;
/// Delay-slot instruction is annulled when its owning branch is not taken.
pub const ANNUL_ON_FALSE: u64 = 8;
/// Instruction writes a return link address.
pub const LINK: u64 = 16;
/// Instruction reads the HI accumulator register.
pub const READ_HI: u64 = 32;
/// Instruction reads the LO accumulator register.
pub const READ_LO: u64 = 64;
/// Instruction writes the HI accumulator register.
pub const WRITE_HI: u64 = 128;
/// Instruction writes the LO accumulator register.
pub const WRITE_LO: u64 = 256;
/// Destination write depends on a runtime condition or reservation success.
pub const CONDITIONAL_WRITE: u64 = 512;
/// Load-linked or store-conditional memory reservation instruction.
pub const RESERVATION: u64 = 1024;
/// Branch or jump has no delay slot.
pub const COMPACT: u64 = 2048;
/// The delayed instruction requires a halfword slot (MIPS16e or microMIPS).
pub const SLOT16: u64 = 4096;
/// A microMIPS delayed instruction specifically requires a two-halfword slot.
pub const SLOT32: u64 = 8192;
/// This slot follows a two-byte MIPS16e or microMIPS instruction.
pub const SLOT_FROM_16: u64 = 16384;
/// A control transfer executed on the fallthrough path is forbidden.
/// The following instruction has no delay-slot association or annulment.
pub const FORBIDDEN_NEXT: u64 = 32768;
/// The paired load names the same nonzero register twice. The encoding
/// remains recognizable but the architectural result is unpredictable.
pub const PAIR_UNPREDICTABLE: u64 = 65536;
/// The link also switches instruction sets after the delay slot.
pub const EXCHANGE: u64 = 1 << 17;
/// Merge transfer. Memory width is an upper bound on the byte count.
pub const PARTIAL: u64 = 1 << 18;
/// Standard CLZ/CLO redundant fields disagree or a link cannot be restarted.
pub const UNPREDICTABLE: u64 = 1 << 19;
/// An explicit instruction hazard barrier (JR.HB or JALR.HB).
pub const HAZARD_BARRIER: u64 = 1 << 20;
pub(crate) const MODIFIERS_MASK: u64 = (1u64 << 21) - 1;

/// Origin address and annulment policy of a decoded delay-slot instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DelaySlot {
    /// Address of the branch or jump owning this delay slot.
    pub origin: u64,
    /// Whether this slot is annulled when the branch is not taken.
    pub annul_on_false: bool,
}
/// Inspect delay-slot provenance for an instruction decoded in a delay slot.
pub fn delay_slot(i: &Instruction<'_>) -> Option<DelaySlot> {
    (i.modifiers & SLOT != 0).then(|| DelaySlot {
        origin: address(
            i.profile,
            i.ip.wrapping_sub(if i.modifiers & SLOT_FROM_16 != 0 {
                2
            } else {
                4
            }),
        ),
        annul_on_false: i.modifiers & ANNUL_ON_FALSE != 0,
    })
}
fn address(p: Profile, a: u64) -> u64 {
    if p.mode == 32 { a as u32 as u64 } else { a }
}

pub(crate) const SLOT_IN: u8 = 1 << 0;
pub(crate) const SLOT_ANNUL: u8 = 1 << 1;
pub(crate) const SLOT_W16: u8 = 1 << 2;
pub(crate) const SLOT_W32: u8 = 1 << 3;
pub(crate) const SLOT_FROM16: u8 = 1 << 4;

#[inline(always)]
fn address_ref(p: &Profile, a: u64) -> u64 {
    if p.mode == 32 { a as u32 as u64 } else { a }
}

#[cfg(feature = "format")]
pub(crate) const SUBISA_PACKED_MASK: u32 = (1 << 2) | (1 << 5);

#[inline(always)]
pub(crate) const fn pack_profile_slot(p: &Profile, slot_desc: u8) -> u32 {
    let o = p.options;
    let opts = ((o & 0x0f) | ((o >> 5 & 0xff) << 4) | ((o >> 15 & 0x3f) << 12)) as u32;
    opts | (if p.mode == 64 { 1 << 18 } else { 0 }) | ((slot_desc as u32) << 19)
}

#[inline(always)]
pub(crate) const fn slot_desc_from_mods(modifiers: u64) -> u8 {
    if modifiers & SLOT == 0 {
        return 0;
    }
    SLOT_IN
        | if modifiers & ANNUL_ON_FALSE != 0 {
            SLOT_ANNUL
        } else {
            0
        }
        | if modifiers & SLOT16 != 0 { SLOT_W16 } else { 0 }
        | if modifiers & SLOT32 != 0 { SLOT_W32 } else { 0 }
        | if modifiers & SLOT_FROM_16 != 0 {
            SLOT_FROM16
        } else {
            0
        }
}

#[inline]
pub(crate) const fn unpack_profile(profile_slot: u32) -> Profile {
    let p = profile_slot & 0x3_ffff;
    let options =
        ((p & 0x0f) as u64) | (((p >> 4 & 0xff) as u64) << 5) | (((p >> 12 & 0x3f) as u64) << 15);
    let mode = if profile_slot & (1 << 18) != 0 {
        64
    } else {
        32
    };
    Profile::new(Target::Mips, mode).with_options(options)
}

pub(crate) fn validate_slot_desc(p: Profile, desc: u8) -> Result<()> {
    if desc == 0 {
        return Ok(());
    }
    if desc & !0x1f != 0 || desc & SLOT_IN == 0 {
        return Err(Error::Context);
    }
    if p.options & MICROMIPS != 0 {
        if p.options & R6 != 0
            || desc & SLOT_ANNUL != 0
            || desc & (SLOT_W16 | SLOT_W32) == (SLOT_W16 | SLOT_W32)
        {
            return Err(Error::Context);
        }
    } else if p.options & MIPS16 != 0 {
        if desc & SLOT_W16 == 0 || desc & (SLOT_ANNUL | SLOT_W32) != 0 {
            return Err(Error::Context);
        }
    } else if desc & (SLOT_W16 | SLOT_W32 | SLOT_FROM16) != 0
        || (desc & SLOT_ANNUL != 0 && p.options & R6 != 0)
    {
        return Err(Error::Context);
    }
    Ok(())
}

#[inline]
pub(crate) fn pack_slot_desc(p: Profile, modifiers: u64) -> Result<u8> {
    if modifiers & SLOT == 0 {
        if modifiers & (ANNUL_ON_FALSE | SLOT_FROM_16) != 0 {
            return Err(Error::Context);
        }
        return Ok(0);
    }
    let desc = SLOT_IN
        | if modifiers & ANNUL_ON_FALSE != 0 {
            SLOT_ANNUL
        } else {
            0
        }
        | if modifiers & SLOT16 != 0 { SLOT_W16 } else { 0 }
        | if modifiers & SLOT32 != 0 { SLOT_W32 } else { 0 }
        | if modifiers & SLOT_FROM_16 != 0 {
            SLOT_FROM16
        } else {
            0
        };
    validate_slot_desc(p, desc)?;
    Ok(desc)
}

pub(crate) fn unpack_state(p: Profile, ip: u64, desc: u8) -> State {
    if desc == 0 {
        return State::default();
    }
    if p.options & (MICROMIPS | MIPS16) != 0 {
        let short = if desc & SLOT_FROM16 != 0 {
            SLOT_FROM_16
        } else {
            0
        };
        let w16 = if desc & SLOT_W16 != 0 { SLOT16 } else { 0 };
        let w32 = if desc & SLOT_W32 != 0 { SLOT32 } else { 0 };
        let origin = address(p, ip.wrapping_sub(if short != 0 { 2 } else { 4 }));
        micro::slot_state(p, origin, w16 | w32 | short)
    } else {
        slot(p, address(p, ip.wrapping_sub(4)), desc & SLOT_ANNUL != 0)
    }
}

pub(crate) fn detach_operands(ops: [Operand<'_>; 5]) -> Result<[Operand<'static>; 5]> {
    let mut out = [Operand::None; 5];
    for (dst, src) in out.iter_mut().zip(ops) {
        *dst = match src {
            Operand::None => Operand::None,
            Reg(r) => Reg(r),
            Imm(v) => Imm(v),
            Signed(v) => Signed(v),
            To(t) => To(t),
            Mem(m) => Mem(m),
            Operand::Index(x) => Operand::Index(x),
            Operand::Depth(d) => Operand::Depth(d),
            Operand::Bytes(_) => return Err(Error::Operand),
        };
    }
    Ok(out)
}

pub(crate) fn detach_instruction(i: &Instruction<'_>) -> Result<Instruction<'static>> {
    let mut out = Instruction::new(i.profile, i.ip, &[], i.code, i.mnemonic);
    out.advance = i.advance;
    out.opcode_offset = i.opcode_offset;
    out.operands = detach_operands(i.operands)?;
    out.modifiers = i.modifiers;
    out.flow = i.flow;
    out.effects = i.effects;
    out.available = i.available;
    Ok(out)
}

/// Validate a MIPS profile independently of input bytes or address.
///
/// Returns [`Error::Unsupported`] if `p.target != Target::Mips`, and
/// [`Error::Profile`] for an invalid mode, nonzero extension words, unknown
/// option bits, or incompatible option combinations.
pub fn check_profile(p: Profile) -> Result<()> {
    if p.target != Target::Mips {
        return Err(Error::Unsupported);
    }
    if p.extensions != 0
        || p.extensions_1 != 0
        || p.extensions_2 != 0
        || !matches!(p.mode, 32 | 64)
        || p.options & !opt::MASK != 0
        || p.options & (COP2 | LLB | XPA | TLBINV) != 0 && p.options & MIPS16 != 0
        || p.options & MIPS16E2 != 0 && p.options & MIPS16 == 0
        || p.options & MIPS16E2_MT != 0 && p.options & MIPS16E2 == 0
        || p.options & MIPS16 != 0 && (p.mode == 64 || p.options & (R6 | MICROMIPS | EVA) != 0)
        || p.options & XNP != 0 && p.options & R6 == 0
        || p.options & (MIPS16 | NO_FPU) != 0 && p.options & FP_OPTIONS != 0
        || p.options & FP32 != 0 && p.options & (FRE | FP64) != 0
        || p.options & R6 != 0 && p.options & (UFR | PAIRED_SINGLE) != 0
        || p.options & FRE != 0 && p.options & R6 == 0
        || p.options & PAIRED_SINGLE != 0 && !fp::fr1(p)
    {
        return Err(Error::Profile);
    }
    Ok(())
}

#[inline(always)]
pub(crate) fn check_ip_checked(p: &Profile, ip: u64) -> Result<()> {
    if ip
        & if p.options & (MIPS16 | MICROMIPS) != 0 {
            1
        } else {
            3
        }
        != 0
    {
        return Err(Error::Alignment);
    }
    if ip != address_ref(p, ip) {
        return Err(Error::Range);
    }
    Ok(())
}

fn check(p: Profile, ip: u64) -> Result<()> {
    check_profile(p)?;
    check_ip_checked(&p, ip)
}
fn slot(p: Profile, ip: u64, likely: bool) -> State {
    State {
        a: u64::from(p.mode) << 8 | p.options | if likely { 16 } else { 0 },
        b: ip,
    }
}
fn g(x: u32) -> Operand<'static> {
    Reg((x & 31) as u16)
}
fn compact_g(x: u32) -> Operand<'static> {
    g([16, 17, 2, 3, 4, 5, 6, 7][(x & 7) as usize])
}
fn set<'a>(
    i: &mut Instruction<'a>,
    code: u32,
    mnemonic: &'static str,
    ops: &[Operand<'a>],
    reads: u8,
    writes: u8,
) {
    i.code = code;
    i.mnemonic = mnemonic;
    i.operands[..ops.len()].copy_from_slice(ops);
    i.effects.reads = reads;
    i.effects.writes = writes;
}
fn sign(v: u32, bits: u32) -> i64 {
    ((v << (32 - bits)) as i32 >> (32 - bits)) as i64
}
#[derive(Clone, Copy)]
pub(crate) struct MipsHead {
    pub(crate) len: u8,
    pub(crate) wire: [u8; 4],
    pub(crate) code: u32,
    pub(crate) modifiers: u64,
    pub(crate) flow: Flow,
    pub(crate) available: bool,
    pub(crate) op_count: u8,
}

#[inline]
fn micro16_head(first: u16) -> Option<MipsHead> {
    let op = u32::from(first >> 10);
    let (out_code, op_count) = match op {
        1 | 9 => ((op << 10 | u32::from(first & 1)) << 16, 3),
        3 | 59 => ((op << 10) << 16, 2),
        11 => ((op << 10) << 16, 3),
        19 => (
            (op << 10 | u32::from(first & 1)) << 16,
            if first & 1 == 0 { 2 } else { 1 },
        ),
        27 => (
            (op << 10 | u32::from(first & 1)) << 16,
            if first & 1 == 0 { 3 } else { 2 },
        ),
        2 | 10 | 18 | 25 | 26 | 34 | 42 | 50 | 58 => ((op << 10) << 16, 2),
        _ => return None,
    };
    Some(MipsHead {
        len: 2,
        wire: [0; 4],
        code: out_code,
        modifiers: 0,
        flow: Flow::Next,
        available: true,
        op_count,
    })
}

#[inline(always)]
fn mips16_head(first: u16) -> Option<(u32, Flow, u8)> {
    let op = first >> 11;
    match op {
        0 => Some((0, Flow::Next, 3)),
        1 => Some((0x0800, Flow::Next, 2)),
        2 => Some((0x1000, Flow::Branch, 1)),
        4 => Some((0x2000, Flow::Conditional, 2)),
        5 => Some((0x2800, Flow::Conditional, 2)),
        6 if first & 3 != 1 => Some((0x3000 | u32::from(first & 3), Flow::Next, 3)),
        8 if first & 16 == 0 => Some((0x4000, Flow::Next, 3)),
        9 => Some((0x4800, Flow::Next, 2)),
        10 => Some((0x5000, Flow::Next, 2)),
        11 => Some((0x5800, Flow::Next, 2)),
        12 => match (first >> 8) & 7 {
            0 => Some((0x6000, Flow::Conditional, 1)),
            1 => Some((0x6100, Flow::Conditional, 1)),
            2 => Some((0x6200, Flow::Next, 2)),
            3 => Some((0x6300, Flow::Next, 2)),
            5 => Some((0x6500, Flow::Next, 2)),
            7 => Some((0x6700, Flow::Next, 2)),
            _ => None,
        },
        13 => Some((0x6800, Flow::Next, 2)),
        14 => Some((0x7000, Flow::Next, 2)),
        16..=22 | 24..=27 => Some((u32::from(op) << 11, Flow::Next, 2)),
        28 if matches!(first & 3, 1 | 3) => Some((0xe000 | u32::from(first & 3), Flow::Next, 3)),
        29 if matches!(first & 31, 2..=4 | 6 | 7 | 10..=15) => {
            Some((0xe800 | u32::from(first & 31), Flow::Next, 2))
        }
        _ => None,
    }
}

#[inline(never)]
pub(crate) fn scan_subisa(
    p: &Profile,
    bytes: &[u8],
    ip: u64,
    s: State,
    position: usize,
    final_input: bool,
) -> Result<(varcha_core::Summary, State)> {
    check_ip_checked(p, ip)?;
    if s == State::default() && bytes.len() >= 2 {
        let first = if p.options & BIG_ENDIAN != 0 {
            u16::from_be_bytes([bytes[0], bytes[1]])
        } else {
            u16::from_le_bytes([bytes[0], bytes[1]])
        };
        if p.options & MICROMIPS != 0 {
            if let Some(head) = micro16_head(first) {
                return Ok((
                    varcha_core::Summary {
                        position,
                        ip,
                        len: 2,
                        advance: 2,
                        code: head.code,
                        flow: head.flow,
                        available: true,
                    },
                    State::default(),
                ));
            }
        } else if let Some((code, flow, _)) = mips16_head(first) {
            return Ok((
                varcha_core::Summary {
                    position,
                    ip,
                    len: 2,
                    advance: 2,
                    code,
                    flow,
                    available: true,
                },
                State::default(),
            ));
        }
    }
    let (inst, next) = if p.options & MICROMIPS != 0 {
        micro::decode(*p, bytes, ip, s, final_input)?
    } else {
        mips16::decode(*p, bytes, ip, s, final_input)?
    };
    Ok((
        varcha_core::Summary {
            position,
            ip,
            len: inst.bytes.len(),
            advance: inst.bytes.len() as u64,
            code: inst.code,
            flow: inst.flow,
            available: inst.available,
        },
        next,
    ))
}

#[inline(never)]
pub(crate) fn read_subisa<'a>(
    p: &Profile,
    bytes: &'a [u8],
    ip: u64,
    s: State,
    final_input: bool,
) -> Result<(compact::CompactInstruction<'a>, State)> {
    check_ip_checked(p, ip)?;
    if s == State::default() && bytes.len() >= 2 {
        let first = if p.options & BIG_ENDIAN != 0 {
            u16::from_be_bytes([bytes[0], bytes[1]])
        } else {
            u16::from_le_bytes([bytes[0], bytes[1]])
        };
        if p.options & MICROMIPS != 0 {
            if let Some(head) = micro16_head(first) {
                return Ok((
                    compact::CompactInstruction::from_parts(
                        &bytes[..2],
                        ip,
                        p,
                        0,
                        head.flow,
                        true,
                        head.code,
                    ),
                    State::default(),
                ));
            }
        } else if let Some((code, flow, _)) = mips16_head(first) {
            return Ok((
                compact::CompactInstruction::from_parts(&bytes[..2], ip, p, 0, flow, true, code),
                State::default(),
            ));
        }
    }
    let (inst, next) = if p.options & MICROMIPS != 0 {
        micro::decode(*p, bytes, ip, s, final_input)?
    } else {
        mips16::decode(*p, bytes, ip, s, final_input)?
    };
    let slot_desc = slot_desc_from_mods(inst.modifiers);
    Ok((
        compact::CompactInstruction::from_parts(
            inst.bytes,
            ip,
            p,
            slot_desc,
            inst.flow,
            inst.available,
            inst.code,
        ),
        next,
    ))
}

#[inline(never)]
pub(crate) fn decode_inst_subisa(
    p: &Profile,
    bytes: &[u8],
    ip: u64,
    s: State,
    final_input: bool,
) -> Result<(inst::Inst, State)> {
    check_ip_checked(p, ip)?;
    if s == State::default() && bytes.len() >= 2 {
        let first = if p.options & BIG_ENDIAN != 0 {
            u16::from_be_bytes([bytes[0], bytes[1]])
        } else {
            u16::from_le_bytes([bytes[0], bytes[1]])
        };
        if p.options & MICROMIPS != 0 {
            if let Some(mut head) = micro16_head(first) {
                head.wire[0] = bytes[0];
                head.wire[1] = bytes[1];
                return Ok((inst::from_head(p, ip, 0, &head), State::default()));
            }
        } else if let Some((code, flow, op_count)) = mips16_head(first) {
            let head = MipsHead {
                len: 2,
                wire: [bytes[0], bytes[1], 0, 0],
                code,
                modifiers: 0,
                flow,
                available: true,
                op_count,
            };
            return Ok((inst::from_head(p, ip, 0, &head), State::default()));
        }
    }
    let (decoded, next) = if p.options & MICROMIPS != 0 {
        micro::decode(*p, bytes, ip, s, final_input)?
    } else {
        mips16::decode(*p, bytes, ip, s, final_input)?
    };
    let slot_desc = slot_desc_from_mods(decoded.modifiers);
    Ok((inst::from_decoded(p, ip, slot_desc, &decoded), next))
}

#[inline]
pub(crate) fn decode_checked(
    p: Profile,
    bytes: &[u8],
    ip: u64,
    s: State,
    final_input: bool,
) -> Result<(Instruction<'_>, State)> {
    check_ip_checked(&p, ip)?;
    if p.options & MICROMIPS != 0 {
        return micro::decode(p, bytes, ip, s, final_input);
    }
    if p.options & MIPS16 != 0 {
        return mips16::decode(p, bytes, ip, s, final_input);
    }
    let mut i = Instruction::new(p, ip, &[], 0, "");
    let in_slot = s != State::default();
    if in_slot {
        let likely = s.a & 16 != 0;
        if s != slot(p, address(p, ip.wrapping_sub(4)), likely) || likely && p.options & R6 != 0 {
            return Err(Error::Context);
        }
        i.modifiers |= SLOT | if likely { ANNUL_ON_FALSE } else { 0 };
    }
    require(bytes, 4, final_input)?;
    i.bytes = &bytes[..4];
    i.advance = 4;
    let data = [bytes[0], bytes[1], bytes[2], bytes[3]];
    let w = if p.options & BIG_ENDIAN != 0 {
        u32::from_be_bytes(data)
    } else {
        u32::from_le_bytes(data)
    };
    let i = standard_instruction(i, w)?;
    if in_slot && restricted_follower(&i) {
        return Err(Error::Context);
    }
    let following = if i.modifiers & DELAYED != 0 {
        slot(p, ip, i.modifiers & LIKELY != 0)
    } else {
        State::default()
    };
    Ok((i, following))
}

/// Decode one MIPS, microMIPS, or MIPS16e/MIPS16e2 instruction from `bytes` at `ip`.
///
/// Pass the returned [`State`] to the next sequential decode so delay-slot
/// constraints and MIPS16e PC-relative bases are validated across boundaries.
pub fn decode(
    p: Profile,
    bytes: &[u8],
    ip: u64,
    s: State,
    final_input: bool,
) -> Result<(Instruction<'_>, State)> {
    check_profile(p)?;
    decode_checked(p, bytes, ip, s, final_input)
}

fn restricted_follower(i: &Instruction<'_>) -> bool {
    i.modifiers & (DELAYED | COMPACT) != 0
        || i.profile.options & (MICROMIPS | MIPS16) == 0
            && matches!(i.code, 0x42000018 | 0x42000058 | 0x4200001f | 0x42000020)
        // PAUSE is encoded as SLL $0, $0, 5.
        || i.code == 0 && i.operands() == [Reg(0), Reg(0), Imm(5)]
}

/// Check a proposed sequential edge for Release 6 compact branch restrictions.
/// A conditional compact branch forbids a control transfer or PAUSE when it
/// falls through. It does not own its successor, which can still be entered
/// independently. This helper takes the caller's proposed instruction order
/// and does not compare the two source addresses.
pub fn check_fallthrough(branch: &Instruction<'_>, successor: &Instruction<'_>) -> Result<()> {
    if branch.profile != successor.profile {
        return Err(Error::Profile);
    }
    if branch.modifiers & FORBIDDEN_NEXT != 0 && restricted_follower(successor) {
        return Err(Error::Context);
    }
    Ok(())
}

fn standard_instruction(mut i: Instruction<'_>, w: u32) -> Result<Instruction<'_>> {
    let p = i.profile;
    let ip = i.ip;
    let op = w >> 26;
    let code = op << 26;
    let rs = g(w >> 21);
    let rt = g(w >> 16);
    let rd = g(w >> 11);
    let sa = w >> 6 & 31;
    let imm = Signed(sign(w, 16));
    let uimm = Imm((w & 65535) as u64);
    let next = address(p, ip.wrapping_add(4));
    let rel = |n| To(address(p, next.wrapping_add_signed(sign(w, n) * 4)));
    let wide = p.mode == 64;
    let r6 = p.options & R6 != 0;
    match op {
        0 if w & 63 == 1 => fp::decode(&mut i, w)?,
        17 | 19 | 49 | 53 | 57 | 61 => fp::decode(&mut i, w)?,
        0 => {
            let f = w & 63;
            match f {
                0 | 2 | 3 | 56 | 58 | 59 | 60 | 62 | 63
                    if rs == Reg(0) || rs == Reg(1) && matches!(f, 2 | 58 | 62) =>
                {
                    if f >= 56 && !wide {
                        return Err(Error::Unsupported);
                    }
                    let name = match f {
                        0 => "sll",
                        2 if rs == Reg(1) => "rotr",
                        2 => "srl",
                        3 => "sra",
                        56 => "dsll",
                        58 if rs == Reg(1) => "drotr",
                        58 => "dsrl",
                        59 => "dsra",
                        60 => "dsll32",
                        62 if rs == Reg(1) => "drotr32",
                        62 => "dsrl32",
                        _ => "dsra32",
                    };
                    set(
                        &mut i,
                        w & 0x03e0003f,
                        name,
                        &[rd, rt, Imm(sa as u64)],
                        2,
                        1,
                    )
                }
                4 | 6 | 7 | 20 | 22 | 23 if sa == 0 || sa == 1 && matches!(f, 6 | 22) => {
                    if f >= 20 && !wide {
                        return Err(Error::Unsupported);
                    }
                    let name = match f {
                        4 => "sllv",
                        6 if sa == 1 => "rotrv",
                        6 => "srlv",
                        7 => "srav",
                        20 => "dsllv",
                        22 if sa == 1 => "drotrv",
                        22 => "dsrlv",
                        _ => "dsrav",
                    };
                    set(&mut i, w & 0x7ff, name, &[rd, rt, rs], 6, 1)
                }
                8 if !r6 && rt == Reg(0) && rd == Reg(0) && matches!(sa, 0 | 16) => {
                    if sa == 16 {
                        i.modifiers |= HAZARD_BARRIER;
                    }
                    set(
                        &mut i,
                        w & 2047,
                        if sa == 16 { "jr.hb" } else { "jr" },
                        &[rs],
                        1,
                        0,
                    );
                    i.flow = if rs == Reg(31) {
                        Flow::Return
                    } else {
                        Flow::Indirect
                    };
                    i.modifiers |= DELAYED;
                }
                9 if rt == Reg(0) && matches!(sa, 0 | 16) => {
                    if sa == 16 {
                        i.modifiers |= HAZARD_BARRIER;
                    }
                    if rd == rs {
                        i.modifiers |= UNPREDICTABLE;
                    }
                    set(
                        &mut i,
                        w & 2047,
                        if sa == 16 { "jalr.hb" } else { "jalr" },
                        &[rd, rs],
                        2,
                        1,
                    );
                    i.modifiers |= DELAYED;
                    i.flow = if rd != Reg(0) {
                        i.modifiers |= LINK;
                        Flow::Call
                    } else if rs == Reg(31) {
                        Flow::Return
                    } else {
                        Flow::Indirect
                    }
                }
                10 | 11 if !r6 && sa == 0 => {
                    set(
                        &mut i,
                        f,
                        if f == 10 { "movz" } else { "movn" },
                        &[rd, rs, rt],
                        6,
                        1,
                    );
                    i.modifiers |= CONDITIONAL_WRITE;
                }
                12 | 13 => {
                    set(
                        &mut i,
                        f,
                        if f == 12 { "syscall" } else { "break" },
                        &[Imm((w >> 6 & 0xfffff) as u64)],
                        0,
                        0,
                    );
                    i.flow = Flow::Trap
                }
                15 if w >> 11 == 0 => set(&mut i, 15, "sync", &[Imm(sa as u64)], 0, 0),
                16..=19
                    if !r6
                        && sa == 0
                        && rt == Reg(0)
                        && (if f & 1 == 0 { rs } else { rd }) == Reg(0) =>
                {
                    let read = f & 1 == 0;
                    i.modifiers |= [READ_HI, WRITE_HI, READ_LO, WRITE_LO][(f - 16) as usize];
                    set(
                        &mut i,
                        f,
                        ["mfhi", "mthi", "mflo", "mtlo"][(f - 16) as usize],
                        &[if read { rd } else { rs }],
                        (!read) as u8,
                        read as u8,
                    )
                }
                24..=31 if (f < 28 || wide) && !r6 && rd == Reg(0) && sa == 0 => {
                    i.modifiers |= WRITE_HI | WRITE_LO;
                    set(
                        &mut i,
                        f,
                        [
                            "mult", "multu", "div", "divu", "dmult", "dmultu", "ddiv", "ddivu",
                        ][(f - 24) as usize],
                        &[rs, rt],
                        3,
                        0,
                    )
                }
                24..=31 if (f < 28 || wide) && r6 && matches!(sa, 2 | 3) => {
                    let names = [
                        "mul", "muh", "mulu", "muhu", "div", "mod", "divu", "modu", "dmul", "dmuh",
                        "dmulu", "dmuhu", "ddiv", "dmod", "ddivu", "dmodu",
                    ];
                    set(
                        &mut i,
                        w & 2047,
                        names[((f - 24) * 2 + sa - 2) as usize],
                        &[rd, rs, rt],
                        6,
                        1,
                    )
                }
                32..=39 | 42..=47 if sa == 0 && (f < 44 || wide) => {
                    let names = [
                        "add", "addu", "sub", "subu", "and", "or", "xor", "nor", "", "", "slt",
                        "sltu", "dadd", "daddu", "dsub", "dsubu",
                    ];
                    set(&mut i, f, names[(f - 32) as usize], &[rd, rs, rt], 6, 1)
                }
                48..=52 | 54 => {
                    let names = ["tge", "tgeu", "tlt", "tltu", "teq", "", "tne"];
                    set(
                        &mut i,
                        f,
                        names[(f - 48) as usize],
                        &[rs, rt, Imm((w >> 6 & 1023) as u64)],
                        3,
                        0,
                    );
                    i.flow = Flow::Conditional
                }
                _ => standard::decode(&mut i, w)?,
            }
        }
        1 if r6 && matches!(w >> 16 & 31, 16 | 17) => standard::decode(&mut i, w)?,
        1 if matches!(w>>16&31,0..=3|16..=19) => {
            let k = w >> 16 & 31;
            if r6 && k > 1 {
                return Err(Error::Unsupported);
            }
            let name = [
                "bltz", "bgez", "bltzl", "bgezl", "bltzal", "bgezal", "bltzall", "bgezall",
            ][((k & 3) | (k >> 2 & 4)) as usize];
            set(&mut i, w & 0xfc1f0000, name, &[rs, rel(16)], 1, 0);
            i.flow = if k >= 16 {
                if rs == Reg(31) {
                    i.modifiers |= UNPREDICTABLE;
                }
                i.modifiers |= LINK;
                Flow::Call
            } else {
                Flow::Conditional
            };
            i.modifiers |= DELAYED | if k & 2 != 0 { LIKELY } else { 0 };
        }
        2 | 3 | 29 if op != 29 || !r6 => {
            if op == 29 {
                i.modifiers |= EXCHANGE;
            }
            let target = (next & !0xfffffff) | u64::from(w & 0x3ffffff) << 2;
            set(
                &mut i,
                code,
                if op == 2 {
                    "j"
                } else if op == 29 {
                    "jalx"
                } else {
                    "jal"
                },
                &[To(target)],
                0,
                0,
            );
            i.flow = if op == 2 {
                Flow::Branch
            } else {
                i.modifiers |= LINK;
                Flow::Call
            };
            i.modifiers |= DELAYED;
        }
        6 | 7 | 22 | 23 if r6 && rt != Reg(0) => integer::compact(&mut i, w)?,
        8 | 24 | 50 | 54 | 58 | 62 if r6 => integer::compact(&mut i, w)?,
        4..=7 | 20..=23 if op < 20 || !r6 => {
            let names = [
                "beq", "bne", "blez", "bgtz", "beql", "bnel", "blezl", "bgtzl",
            ];
            let name = names[((op & 3) | (op >> 2 & 4)) as usize];
            if op & 2 != 0 {
                if rt != Reg(0) {
                    return Err(Error::Unsupported);
                }
                set(&mut i, code, name, &[rs, rel(16)], 1, 0)
            } else {
                set(&mut i, code, name, &[rs, rt, rel(16)], 3, 0)
            }
            i.flow = Flow::Conditional;
            i.modifiers |= DELAYED | if op >= 20 { LIKELY } else { 0 }
        }
        8..=14 | 24 | 25 if (op < 24 || wide) && (!r6 || !matches!(op, 8 | 24)) => {
            let name = if op < 24 {
                ["addi", "addiu", "slti", "sltiu", "andi", "ori", "xori"][(op - 8) as usize]
            } else if op == 24 {
                "daddi"
            } else {
                "daddiu"
            };
            set(
                &mut i,
                code,
                name,
                &[rt, rs, if matches!(op, 12..=14) { uimm } else { imm }],
                2,
                1,
            )
        }
        15 if rs == Reg(0) => set(&mut i, code, "lui", &[rt, uimm], 0, 1),
        28 if !r6 && w & 2047 == 2 => {
            set(&mut i, code | 2, "mul", &[rd, rs, rt], 6, 1);
            i.modifiers |= WRITE_HI | WRITE_LO
        }
        31 if w & 63 < 8 => integer::field(&mut i, w)?,
        31 if !standard::reservation(w) => standard::decode(&mut i, w)?,
        31 | 48 | 52 | 56 | 60 => atomic::standard(&mut i, w)?,
        32 | 33 | 35 | 36 | 37 | 39 | 40 | 41 | 43 | 55 | 63 => {
            let (name, width, load) = match op {
                32 => ("lb", 8, true),
                33 => ("lh", 16, true),
                35 => ("lw", 32, true),
                36 => ("lbu", 8, true),
                37 => ("lhu", 16, true),
                39 if wide => ("lwu", 32, true),
                40 => ("sb", 8, false),
                41 => ("sh", 16, false),
                43 => ("sw", 32, false),
                55 if wide => ("ld", 64, true),
                63 if wide => ("sd", 64, false),
                _ => return Err(Error::Unsupported),
            };
            let mem = Memory {
                width,
                base: (w >> 21 & 31) as u16,
                displacement: sign(w, 16),
                ..Memory::default()
            };
            set(
                &mut i,
                code,
                name,
                &[rt, Mem(mem)],
                if load { 2 } else { 1 },
                if load { 1 } else { 2 },
            )
        }
        _ => standard::decode(&mut i, w)?,
    }
    Ok(i)
}
#[cfg(feature = "encode")]
mod encoder;
#[cfg(feature = "encode")]
pub use encoder::{encode, encode_pair};

/// Generic layout cannot infer which instruction should occupy a delay slot.
pub fn check_move(i: &Instruction<'_>) -> Result<()> {
    if i.modifiers & (DELAYED | SLOT) != 0 {
        return Err(Error::Context);
    }
    Ok(())
}
/// Validate and rebuild an instruction into a detached [`Instruction<'static>`].
///
/// Rejects unavailable forms with [`Error::Profile`], nonzero `opcode_offset`
/// or mismatched `code`/`mnemonic`/`operands`/`modifiers` with
/// [`Error::Operand`], and inconsistent delay-slot modifiers with
/// [`Error::Context`].
#[cfg(feature = "encode")]
pub fn exact(i: &Instruction<'_>) -> Result<Instruction<'static>> {
    check(i.profile, i.ip)?;
    if !i.available {
        return Err(Error::Profile);
    }
    if i.opcode_offset != 0 {
        return Err(Error::Operand);
    }
    let slot_desc = pack_slot_desc(i.profile, i.modifiers)?;
    let st = unpack_state(i.profile, i.ip, slot_desc);
    let mut bytes = [0u8; 4];
    let n = encode(i, i.ip, &mut bytes)?;
    let (rebuilt, _) = decode(i.profile, &bytes[..n], i.ip, st, true)?;
    if rebuilt.code != i.code
        || rebuilt.mnemonic != i.mnemonic
        || rebuilt.operands != i.operands
        || rebuilt.modifiers != i.modifiers
    {
        return Err(Error::Operand);
    }
    detach_instruction(&rebuilt)
}

#[cfg(feature = "asm")]
pub use encoder::{addiu, beq};
#[cfg(feature = "format")]
const SMALL_DEC: [[u8; 2]; 100] = {
    let mut t = [[0u8; 2]; 100];
    let mut i = 0;
    while i < 100 {
        t[i] = [b'0' + (i / 10) as u8, b'0' + (i % 10) as u8];
        i += 1;
    }
    t
};

#[cfg(feature = "format")]
const HEX_PAIRS: [[u8; 2]; 256] = {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut t = [[0u8; 2]; 256];
    let mut i = 0;
    while i < 256 {
        t[i] = [H[i >> 4], H[i & 15]];
        i += 1;
    }
    t
};

#[cfg(feature = "format")]
const GPR_NAMES: [&str; 32] = [
    "$0", "$1", "$2", "$3", "$4", "$5", "$6", "$7", "$8", "$9", "$10", "$11", "$12", "$13", "$14",
    "$15", "$16", "$17", "$18", "$19", "$20", "$21", "$22", "$23", "$24", "$25", "$26", "$27",
    "$28", "$29", "$30", "$31",
];

#[cfg(feature = "format")]
const FPR_NAMES: [&str; 32] = [
    "$f0", "$f1", "$f2", "$f3", "$f4", "$f5", "$f6", "$f7", "$f8", "$f9", "$f10", "$f11", "$f12",
    "$f13", "$f14", "$f15", "$f16", "$f17", "$f18", "$f19", "$f20", "$f21", "$f22", "$f23", "$f24",
    "$f25", "$f26", "$f27", "$f28", "$f29", "$f30", "$f31",
];

#[cfg(feature = "format")]
const FCC_NAMES: [&str; 8] = [
    "$fcc0", "$fcc1", "$fcc2", "$fcc3", "$fcc4", "$fcc5", "$fcc6", "$fcc7",
];

#[cfg(feature = "format")]
const CC_NAMES: [&str; 8] = [
    "$cc0", "$cc1", "$cc2", "$cc3", "$cc4", "$cc5", "$cc6", "$cc7",
];

#[cfg(feature = "format")]
const GPR_PACKED: [[u8; 4]; 32] = {
    let mut t = [[0u8; 4]; 32];
    let mut i = 0;
    while i < 32 {
        t[i][0] = b'$';
        if i < 10 {
            t[i][1] = b'0' + i as u8;
        } else {
            let p = SMALL_DEC[i];
            t[i][1] = p[0];
            t[i][2] = p[1];
        }
        i += 1;
    }
    t
};

#[cfg(feature = "format")]
const FPR_PACKED: [[u8; 4]; 32] = {
    let mut t = [[0u8; 4]; 32];
    let mut i = 0;
    while i < 32 {
        t[i][0] = b'$';
        t[i][1] = b'f';
        if i < 10 {
            t[i][2] = b'0' + i as u8;
        } else {
            let p = SMALL_DEC[i];
            t[i][2] = p[0];
            t[i][3] = p[1];
        }
        i += 1;
    }
    t
};

#[cfg(feature = "format")]
#[derive(Clone, Copy)]
struct Mnem {
    bytes: [u8; 12],
    len: u8,
}

#[cfg(feature = "format")]
const fn mnem(s: &str) -> Mnem {
    let b = s.as_bytes();
    assert!(b.len() <= 11);
    let mut bytes = [0u8; 12];
    let mut i = 0;
    while i < b.len() {
        bytes[i] = b[i];
        i += 1;
    }
    bytes[b.len()] = b' ';
    Mnem {
        bytes,
        len: (b.len() + 1) as u8,
    }
}

#[cfg(feature = "format")]
const fn mnem_raw(s: &str) -> Mnem {
    let b = s.as_bytes();
    assert!(b.len() <= 12);
    let mut bytes = [0u8; 12];
    let mut i = 0;
    while i < b.len() {
        bytes[i] = b[i];
        i += 1;
    }
    Mnem {
        bytes,
        len: b.len() as u8,
    }
}

/// Compact 48-byte buffer for standard MIPS fast formatting (max real output
/// is 34 bytes; extra slack eliminates bounds checks and libc `memcpy` calls).
#[cfg(feature = "format")]
pub(crate) struct StdBuf {
    buf: [u8; 48],
    len: usize,
}

#[cfg(feature = "format")]
impl StdBuf {
    #[inline(always)]
    pub(crate) fn new() -> Self {
        Self {
            buf: [0u8; 48],
            len: 0,
        }
    }

    #[inline(always)]
    pub(crate) fn as_str(&self) -> &str {
        core::str::from_utf8(&self.buf[..self.len.min(48)]).expect("valid UTF-8 in StdBuf")
    }

    #[inline(always)]
    fn set_mnem(&mut self, m: Mnem) {
        self.buf[0..12].copy_from_slice(&m.bytes);
        self.len = (m.len as usize).min(12);
    }

    #[inline(always)]
    fn push_byte(&mut self, b: u8) {
        let i = self.len.min(47);
        self.buf[i] = b;
        self.len = i + 1;
    }

    #[inline(always)]
    fn push_comma_space(&mut self) {
        let i = self.len.min(46);
        self.buf[i] = b',';
        self.buf[i + 1] = b' ';
        self.len = i + 2;
    }

    #[inline(always)]
    fn push_comma_lparen(&mut self) {
        let i = self.len.min(45);
        self.buf[i] = b',';
        self.buf[i + 1] = b' ';
        self.buf[i + 2] = b'(';
        self.len = i + 3;
    }

    #[inline(always)]
    fn push_gpr(&mut self, reg: u32) {
        let r = (reg & 31) as usize;
        let i = self.len.min(44);
        self.buf[i..i + 4].copy_from_slice(&GPR_PACKED[r]);
        self.len = i + 2 + usize::from(r >= 10);
    }

    #[inline(always)]
    fn push_fpr(&mut self, reg: u32) {
        let r = (reg & 31) as usize;
        let i = self.len.min(44);
        self.buf[i..i + 4].copy_from_slice(&FPR_PACKED[r]);
        self.len = i + 3 + usize::from(r >= 10);
    }

    #[inline(always)]
    fn push_fcc(&mut self, idx: u32) {
        let i = self.len.min(43);
        self.buf[i..i + 4].copy_from_slice(b"$fcc");
        self.buf[i + 4] = b'0' + (idx & 7) as u8;
        self.len = i + 5;
    }

    #[inline(always)]
    fn push_cc(&mut self, idx: u32) {
        let i = self.len.min(44);
        self.buf[i..i + 3].copy_from_slice(b"$cc");
        self.buf[i + 3] = b'0' + (idx & 7) as u8;
        self.len = i + 4;
    }

    #[inline(always)]
    fn push_u64_dec(&mut self, v: u64) {
        let i = self.len.min(28);
        if v < 10 {
            self.buf[i] = b'0' + v as u8;
            self.len = i + 1;
            return;
        }
        if v < 100 {
            let p = SMALL_DEC[v as usize];
            self.buf[i] = p[0];
            self.buf[i + 1] = p[1];
            self.len = i + 2;
            return;
        }
        self.push_u64_dec_medium(v);
    }

    #[inline(never)]
    fn push_u64_dec_medium(&mut self, v: u64) {
        let i = self.len.min(28);
        if v < 10_000 {
            let n = v as usize;
            let hi = n / 100;
            let lo = SMALL_DEC[n - hi * 100];
            if hi < 10 {
                self.buf[i] = b'0' + hi as u8;
                self.buf[i + 1] = lo[0];
                self.buf[i + 2] = lo[1];
                self.len = i + 3;
            } else {
                let hp = SMALL_DEC[hi];
                self.buf[i] = hp[0];
                self.buf[i + 1] = hp[1];
                self.buf[i + 2] = lo[0];
                self.buf[i + 3] = lo[1];
                self.len = i + 4;
            }
            return;
        }
        if v < 1_000_000 {
            let n = v as usize;
            let hi = n / 10_000;
            let rem = n - hi * 10_000;
            let mid = rem / 100;
            let lo = SMALL_DEC[rem - mid * 100];
            let mp = SMALL_DEC[mid];
            if hi < 10 {
                self.buf[i] = b'0' + hi as u8;
                self.buf[i + 1] = mp[0];
                self.buf[i + 2] = mp[1];
                self.buf[i + 3] = lo[0];
                self.buf[i + 4] = lo[1];
                self.len = i + 5;
            } else {
                let hp = SMALL_DEC[hi];
                self.buf[i] = hp[0];
                self.buf[i + 1] = hp[1];
                self.buf[i + 2] = mp[0];
                self.buf[i + 3] = mp[1];
                self.buf[i + 4] = lo[0];
                self.buf[i + 5] = lo[1];
                self.len = i + 6;
            }
            return;
        }
        self.push_u64_dec_slow(v);
    }

    #[cold]
    #[inline(never)]
    fn push_u64_dec_slow(&mut self, mut v: u64) {
        let mut tmp = [0u8; 20];
        let mut pos = 20;
        while v >= 100 {
            pos -= 2;
            let p = SMALL_DEC[(v % 100) as usize];
            tmp[pos] = p[0];
            tmp[pos + 1] = p[1];
            v /= 100;
        }
        if v >= 10 {
            pos -= 2;
            let p = SMALL_DEC[v as usize];
            tmp[pos] = p[0];
            tmp[pos + 1] = p[1];
        } else {
            pos -= 1;
            tmp[pos] = b'0' + v as u8;
        }
        let n = 20 - pos;
        let i = self.len.min(48 - n);
        self.buf[i..i + n].copy_from_slice(&tmp[pos..]);
        self.len = i + n;
    }

    #[inline]
    fn push_i64_dec(&mut self, v: i64) {
        let neg = v < 0;
        let i = self.len.min(47);
        self.buf[i] = b'-';
        self.len = i + usize::from(neg);
        self.push_u64_dec(v.unsigned_abs());
    }

    #[inline(always)]
    fn push_u64_hex(&mut self, mut v: u64) {
        let i = self.len.min(30);
        self.buf[i] = b'0';
        self.buf[i + 1] = b'x';
        let nibs = ((67 - (v | 1).leading_zeros()) >> 2) as usize;
        let end = (i + 2 + nibs).min(48);
        let mut p = end;
        while p >= i + 4 && v >= 0x100 {
            p -= 2;
            let pair = HEX_PAIRS[(v & 0xff) as usize];
            self.buf[p] = pair[0];
            self.buf[p + 1] = pair[1];
            v >>= 8;
        }
        if p >= i + 4 && v >= 0x10 {
            let pair = HEX_PAIRS[v as usize];
            self.buf[p - 2] = pair[0];
            self.buf[p - 1] = pair[1];
        } else if p >= i + 3 {
            self.buf[p - 1] = HEX_PAIRS[(v & 0xf) as usize][1];
        }
        self.len = end;
    }
}

#[cfg(feature = "format")]
pub(crate) struct StackBuf {
    buf: [u8; 64],
    len: usize,
}

#[cfg(feature = "format")]
impl StackBuf {
    #[inline]
    pub(crate) fn new() -> Self {
        Self {
            buf: [0u8; 64],
            len: 0,
        }
    }

    #[inline]
    pub(crate) fn as_str(&self) -> &str {
        core::str::from_utf8(&self.buf[..self.len]).expect("valid UTF-8 in StackBuf")
    }

    #[inline]
    fn try_push_str(&mut self, s: &str) -> bool {
        let Some(end) = self.len.checked_add(s.len()) else {
            return false;
        };
        if end > self.buf.len() {
            return false;
        }
        self.buf[self.len..end].copy_from_slice(s.as_bytes());
        self.len = end;
        true
    }

    #[inline]
    fn try_push_byte(&mut self, b: u8) -> bool {
        if self.len >= self.buf.len() {
            return false;
        }
        self.buf[self.len] = b;
        self.len += 1;
        true
    }

    #[inline]
    fn try_push_u64_dec(&mut self, mut v: u64) -> bool {
        if v < 10 {
            return self.try_push_byte(b'0' + v as u8);
        }
        if v < 100 {
            let Some(end) = self.len.checked_add(2) else {
                return false;
            };
            if end > self.buf.len() {
                return false;
            }
            let p = SMALL_DEC[v as usize];
            self.buf[self.len] = p[0];
            self.buf[self.len + 1] = p[1];
            self.len = end;
            return true;
        }
        let mut tmp = [0u8; 20];
        let mut pos = 20;
        while v >= 100 {
            pos -= 2;
            let p = SMALL_DEC[(v % 100) as usize];
            tmp[pos] = p[0];
            tmp[pos + 1] = p[1];
            v /= 100;
        }
        if v >= 10 {
            pos -= 2;
            let p = SMALL_DEC[v as usize];
            tmp[pos] = p[0];
            tmp[pos + 1] = p[1];
        } else {
            pos -= 1;
            tmp[pos] = b'0' + v as u8;
        }
        let n = 20 - pos;
        let Some(end) = self.len.checked_add(n) else {
            return false;
        };
        if end > self.buf.len() {
            return false;
        }
        self.buf[self.len..end].copy_from_slice(&tmp[pos..]);
        self.len = end;
        true
    }

    #[inline]
    fn try_push_i64_dec(&mut self, v: i64) -> bool {
        if v < 0 && !self.try_push_byte(b'-') {
            return false;
        }
        self.try_push_u64_dec(v.unsigned_abs())
    }

    #[inline]
    fn try_push_u64_hex(&mut self, mut v: u64) -> bool {
        let mut tmp = [0u8; 18];
        let mut pos = 18;
        while v >= 0x100 {
            pos -= 2;
            let p = HEX_PAIRS[(v & 0xff) as usize];
            tmp[pos] = p[0];
            tmp[pos + 1] = p[1];
            v >>= 8;
        }
        if v >= 0x10 {
            pos -= 2;
            let p = HEX_PAIRS[v as usize];
            tmp[pos] = p[0];
            tmp[pos + 1] = p[1];
        } else {
            pos -= 1;
            tmp[pos] = HEX_PAIRS[v as usize][1];
        }
        pos -= 2;
        tmp[pos] = b'0';
        tmp[pos + 1] = b'x';
        let n = 18 - pos;
        let Some(end) = self.len.checked_add(n) else {
            return false;
        };
        if end > self.buf.len() {
            return false;
        }
        self.buf[self.len..end].copy_from_slice(&tmp[pos..]);
        self.len = end;
        true
    }

    #[inline]
    fn try_push_reg(&mut self, r: u16) -> bool {
        match r {
            0..=31 => self.try_push_str(GPR_NAMES[r as usize]),
            32..=127 => self.try_push_str(FPR_NAMES[(r & 31) as usize]),
            128..=135 => self.try_push_str(FCC_NAMES[(r - 128) as usize]),
            136..=167 => self.try_push_str(GPR_NAMES[(r - 136) as usize]),
            168..=327 => self.try_push_str(GPR_NAMES[((r - 168) % 32) as usize]),
            328..=335 => self.try_push_str(CC_NAMES[(r - 328) as usize]),
            _ => self.try_push_byte(b'$') && self.try_push_u64_dec(u64::from(r)),
        }
    }
}

#[cfg(feature = "format")]
impl core::fmt::Write for StackBuf {
    #[inline]
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let end = self.len.checked_add(s.len()).ok_or(core::fmt::Error)?;
        if end > self.buf.len() {
            return Err(core::fmt::Error);
        }
        self.buf[self.len..end].copy_from_slice(s.as_bytes());
        self.len = end;
        Ok(())
    }
}

#[cfg(feature = "format")]
#[inline(always)]
fn fmt_addr(wide: bool, a: u64) -> u64 {
    if wide { a } else { a as u32 as u64 }
}

#[cfg(feature = "format")]
#[inline(always)]
fn write_rr(buf: &mut StdBuf, name: Mnem, a: u32, b: u32) {
    buf.set_mnem(name);
    buf.push_gpr(a);
    buf.push_comma_space();
    buf.push_gpr(b);
}

#[cfg(feature = "format")]
#[inline(always)]
fn write_rrr(buf: &mut StdBuf, name: Mnem, a: u32, b: u32, c: u32) {
    write_rr(buf, name, a, b);
    buf.push_comma_space();
    buf.push_gpr(c);
}

#[cfg(feature = "format")]
#[inline(always)]
fn write_ff(buf: &mut StdBuf, name: Mnem, a: u32, b: u32) {
    buf.set_mnem(name);
    buf.push_fpr(a);
    buf.push_comma_space();
    buf.push_fpr(b);
}

#[cfg(feature = "format")]
#[inline(always)]
fn write_fff(buf: &mut StdBuf, name: Mnem, a: u32, b: u32, c: u32) {
    write_ff(buf, name, a, b);
    buf.push_comma_space();
    buf.push_fpr(c);
}

#[cfg(feature = "format")]
#[inline(always)]
fn write_mem(buf: &mut StdBuf, name: Mnem, reg: u32, base: u32, disp: i64) {
    buf.set_mnem(name);
    buf.push_gpr(reg);
    buf.push_comma_space();
    buf.push_i64_dec(disp);
    buf.push_byte(b'(');
    buf.push_gpr(base);
    buf.push_byte(b')');
}

#[cfg(feature = "format")]
#[inline(always)]
fn write_hint_mem(buf: &mut StdBuf, name: Mnem, hint: u32, base: u32, disp: i64) {
    buf.set_mnem(name);
    buf.push_u64_dec(u64::from(hint));
    buf.push_comma_space();
    buf.push_i64_dec(disp);
    buf.push_byte(b'(');
    buf.push_gpr(base);
    buf.push_byte(b')');
}

#[cfg(feature = "format")]
#[inline(always)]
fn write_branch_r(buf: &mut StdBuf, name: Mnem, reg: u32, target: u64) {
    buf.set_mnem(name);
    buf.push_gpr(reg);
    buf.push_comma_space();
    buf.push_u64_hex(target);
}

#[cfg(feature = "format")]
#[inline(always)]
fn write_branch_rr(buf: &mut StdBuf, name: Mnem, a: u32, b: u32, target: u64) {
    write_rr(buf, name, a, b);
    buf.push_comma_space();
    buf.push_u64_hex(target);
}

#[cfg(feature = "format")]
#[inline(always)]
fn fmt_rel(wide: bool, ip: u64, w: u32, bits: u32) -> u64 {
    let next = fmt_addr(wide, ip.wrapping_add(4));
    fmt_addr(wide, next.wrapping_add_signed(sign(w, bits) * 4))
}

#[cfg(feature = "format")]
macro_rules! m {
    ($s:literal) => {
        const { mnem($s) }
    };
}

#[cfg(feature = "format")]
macro_rules! m_raw {
    ($s:literal) => {
        const { mnem_raw($s) }
    };
}

#[cfg(feature = "format")]
#[inline]
pub(crate) fn format_standard_fast_raw(
    r6: bool,
    wide: bool,
    ip: u64,
    w: u32,
    buf: &mut StdBuf,
) -> bool {
    let op = w >> 26;
    let rs = w >> 21 & 31;
    let rt = w >> 16 & 31;
    let rd = w >> 11 & 31;
    let sa = w >> 6 & 31;
    match op {
        0 => {
            let f = w & 63;
            match f {
                0 | 2 | 3 | 56 | 58 | 59 | 60 | 62 | 63 => {
                    let name = match f {
                        0 => m!("sll"),
                        2 if rs == 1 => m!("rotr"),
                        2 => m!("srl"),
                        3 => m!("sra"),
                        56 => m!("dsll"),
                        58 if rs == 1 => m!("drotr"),
                        58 => m!("dsrl"),
                        59 => m!("dsra"),
                        60 => m!("dsll32"),
                        62 if rs == 1 => m!("drotr32"),
                        62 => m!("dsrl32"),
                        _ => m!("dsra32"),
                    };
                    write_rr(buf, name, rd, rt);
                    buf.push_comma_space();
                    buf.push_u64_dec(u64::from(sa));
                }
                1 => {
                    write_rr(
                        buf,
                        if w & 0x10000 != 0 {
                            m!("movt")
                        } else {
                            m!("movf")
                        },
                        rd,
                        rs,
                    );
                    buf.push_comma_space();
                    buf.push_fcc(w >> 18);
                }
                4 | 6 | 7 | 20 | 22 | 23 => {
                    let name = match f {
                        4 => m!("sllv"),
                        6 if sa == 1 => m!("rotrv"),
                        6 => m!("srlv"),
                        7 => m!("srav"),
                        20 => m!("dsllv"),
                        22 if sa == 1 => m!("drotrv"),
                        22 => m!("dsrlv"),
                        _ => m!("dsrav"),
                    };
                    write_rrr(buf, name, rd, rt, rs);
                }
                8 => {
                    buf.set_mnem(if sa == 16 { m!("jr.hb") } else { m!("jr") });
                    buf.push_gpr(rs);
                }
                9 => write_rr(
                    buf,
                    if sa == 16 { m!("jalr.hb") } else { m!("jalr") },
                    rd,
                    rs,
                ),
                10 | 11 => write_rrr(
                    buf,
                    if f == 10 { m!("movz") } else { m!("movn") },
                    rd,
                    rs,
                    rt,
                ),
                12..=14 => {
                    buf.set_mnem(match f {
                        12 => m!("syscall"),
                        13 => m!("break"),
                        _ => m!("sdbbp"),
                    });
                    buf.push_u64_dec(u64::from(w >> 6 & 0xfffff));
                }
                15 => {
                    buf.set_mnem(m!("sync"));
                    buf.push_u64_dec(u64::from(sa));
                }
                16..=19 if !r6 => {
                    const NAMES: [Mnem; 4] =
                        [mnem("mfhi"), mnem("mthi"), mnem("mflo"), mnem("mtlo")];
                    buf.set_mnem(NAMES[(f - 16) as usize]);
                    buf.push_gpr(if f & 1 == 0 { rd } else { rs });
                }
                24..=31 if !r6 => {
                    const NAMES: [Mnem; 8] = [
                        mnem("mult"),
                        mnem("multu"),
                        mnem("div"),
                        mnem("divu"),
                        mnem("dmult"),
                        mnem("dmultu"),
                        mnem("ddiv"),
                        mnem("ddivu"),
                    ];
                    write_rr(buf, NAMES[(f - 24) as usize], rs, rt);
                }
                24..=31 => {
                    const NAMES: [Mnem; 16] = [
                        mnem("mul"),
                        mnem("muh"),
                        mnem("mulu"),
                        mnem("muhu"),
                        mnem("div"),
                        mnem("mod"),
                        mnem("divu"),
                        mnem("modu"),
                        mnem("dmul"),
                        mnem("dmuh"),
                        mnem("dmulu"),
                        mnem("dmuhu"),
                        mnem("ddiv"),
                        mnem("dmod"),
                        mnem("ddivu"),
                        mnem("dmodu"),
                    ];
                    write_rrr(buf, NAMES[((f - 24) * 2 + sa - 2) as usize], rd, rs, rt);
                }
                32..=39 | 42..=47 => {
                    const NAMES: [Mnem; 16] = [
                        mnem("add"),
                        mnem("addu"),
                        mnem("sub"),
                        mnem("subu"),
                        mnem("and"),
                        mnem("or"),
                        mnem("xor"),
                        mnem("nor"),
                        mnem(""),
                        mnem(""),
                        mnem("slt"),
                        mnem("sltu"),
                        mnem("dadd"),
                        mnem("daddu"),
                        mnem("dsub"),
                        mnem("dsubu"),
                    ];
                    write_rrr(buf, NAMES[(f - 32) as usize], rd, rs, rt);
                }
                48..=52 | 54 => {
                    const NAMES: [Mnem; 7] = [
                        mnem("tge"),
                        mnem("tgeu"),
                        mnem("tlt"),
                        mnem("tltu"),
                        mnem("teq"),
                        mnem(""),
                        mnem("tne"),
                    ];
                    write_rr(buf, NAMES[(f - 48) as usize], rs, rt);
                    buf.push_comma_space();
                    buf.push_u64_dec(u64::from(w >> 6 & 1023));
                }
                _ => {
                    let special = w & 0x7ff;
                    if r6 && (0x50..=0x53).contains(&special) {
                        const COUNTS: [Mnem; 4] =
                            [mnem("clz"), mnem("clo"), mnem("dclz"), mnem("dclo")];
                        write_rr(buf, COUNTS[(special & 3) as usize], rd, rs);
                    } else if r6 && matches!(special, 0x35 | 0x37) {
                        write_rrr(
                            buf,
                            if special == 0x35 {
                                m!("seleqz")
                            } else {
                                m!("selnez")
                            },
                            rd,
                            rs,
                            rt,
                        );
                    } else if r6 && matches!(special & 0x73f, 5 | 0x15) {
                        write_rrr(
                            buf,
                            if special & 16 == 0 {
                                m!("lsa")
                            } else {
                                m!("dlsa")
                            },
                            rd,
                            rs,
                            rt,
                        );
                        buf.push_comma_space();
                        buf.push_u64_dec(u64::from(1 + (w >> 6 & 3)));
                    } else {
                        return false;
                    }
                }
            }
        }
        1 if r6 && rt == 16 => {
            buf.set_mnem(m_raw!("nal"));
            let raw = w & 0xffff;
            if raw != 0 {
                buf.push_byte(b' ');
                buf.push_u64_dec(u64::from(raw));
            }
        }
        1 if r6 && rt == 17 => {
            buf.set_mnem(m!("bal"));
            buf.push_u64_hex(fmt_rel(wide, ip, w, 16));
        }
        1 if matches!(rt, 0..=3 | 16..=19) => {
            const NAMES: [Mnem; 8] = [
                mnem("bltz"),
                mnem("bgez"),
                mnem("bltzl"),
                mnem("bgezl"),
                mnem("bltzal"),
                mnem("bgezal"),
                mnem("bltzall"),
                mnem("bgezall"),
            ];
            write_branch_r(
                buf,
                NAMES[((rt & 3) | (rt >> 2 & 4)) as usize],
                rs,
                fmt_rel(wide, ip, w, 16),
            );
        }
        1 if !r6 && matches!(rt, 8..=12 | 14) => {
            let name = match rt {
                8 => m!("tgei"),
                9 => m!("tgeiu"),
                10 => m!("tlti"),
                11 => m!("tltiu"),
                12 => m!("teqi"),
                _ => m!("tnei"),
            };
            buf.set_mnem(name);
            buf.push_gpr(rs);
            buf.push_comma_space();
            buf.push_i64_dec(sign(w, 16));
        }
        1 if r6 && matches!(rt, 6 | 30) => {
            write_rr(buf, if rt == 6 { m!("dahi") } else { m!("dati") }, rs, rs);
            buf.push_comma_space();
            buf.push_u64_dec(u64::from(w & 65535));
        }
        1 if r6 && rt == 23 => {
            buf.set_mnem(m!("sigrie"));
            buf.push_u64_dec(u64::from(w & 65535));
        }
        1 if rt == 31 => {
            buf.set_mnem(m!("synci"));
            buf.push_i64_dec(sign(w, 16));
            buf.push_byte(b'(');
            buf.push_gpr(rs);
            buf.push_byte(b')');
        }
        2 | 3 | 29 if op != 29 || !r6 => {
            let next = fmt_addr(wide, ip.wrapping_add(4));
            let target = (next & !0xfffffff) | u64::from(w & 0x3ffffff) << 2;
            buf.set_mnem(if op == 2 {
                m!("j")
            } else if op == 29 {
                m!("jalx")
            } else {
                m!("jal")
            });
            buf.push_u64_hex(target);
        }
        6 | 7 | 22 | 23 if r6 && rt != 0 => format_compact_fast(op, rs, rt, w, wide, ip, buf),
        8 | 24 | 50 | 54 | 58 | 62 if r6 => format_compact_fast(op, rs, rt, w, wide, ip, buf),
        4..=7 | 20..=23 => {
            const NAMES: [Mnem; 8] = [
                mnem("beq"),
                mnem("bne"),
                mnem("blez"),
                mnem("bgtz"),
                mnem("beql"),
                mnem("bnel"),
                mnem("blezl"),
                mnem("bgtzl"),
            ];
            let name = NAMES[((op & 3) | (op >> 2 & 4)) as usize];
            if op & 2 != 0 {
                write_branch_r(buf, name, rs, fmt_rel(wide, ip, w, 16));
            } else {
                write_branch_rr(buf, name, rs, rt, fmt_rel(wide, ip, w, 16));
            }
        }
        8..=14 | 24 | 25 => {
            const ALU_IMM: [Mnem; 7] = [
                mnem("addi"),
                mnem("addiu"),
                mnem("slti"),
                mnem("sltiu"),
                mnem("andi"),
                mnem("ori"),
                mnem("xori"),
            ];
            let name = match op {
                24 => m!("daddi"),
                25 => m!("daddiu"),
                _ => ALU_IMM[(op - 8) as usize],
            };
            write_rr(buf, name, rt, rs);
            buf.push_comma_space();
            if matches!(op, 12..=14) {
                buf.push_u64_dec(u64::from(w & 65535));
            } else {
                buf.push_i64_dec(sign(w, 16));
            }
        }
        15 if rs == 0 => {
            buf.set_mnem(m!("lui"));
            buf.push_gpr(rt);
            buf.push_comma_space();
            buf.push_u64_dec(u64::from(w & 65535));
        }
        15 | 29 => {
            write_rr(buf, if op == 15 { m!("aui") } else { m!("daui") }, rt, rs);
            buf.push_comma_space();
            buf.push_u64_dec(u64::from(w & 65535));
        }
        16 => return format_cop0_fast(w, rs, rt, rd, buf),
        17 => return format_cop1_fast(r6, wide, ip, w, rs, rt, rd, sa, buf),
        18 => return format_cop2_fast(r6, wide, ip, w, rs, rt, rd, buf),
        19 => return format_cop1x_fast(w, rs, rt, rd, sa, buf),
        28 => return format_special2_fast(w, rs, rt, rd, buf),
        31 => return format_special3_fast(r6, w, rs, rt, rd, sa, buf),
        26 | 27 | 32..=46 | 48 | 52 | 55 | 56 | 60 | 63 => {
            const LS_NAMES: [Mnem; 38] = [
                mnem("ldl"),
                mnem("ldr"),
                mnem(""),
                mnem(""),
                mnem(""),
                mnem(""),
                mnem("lb"),
                mnem("lh"),
                mnem("lwl"),
                mnem("lw"),
                mnem("lbu"),
                mnem("lhu"),
                mnem("lwr"),
                mnem("lwu"),
                mnem("sb"),
                mnem("sh"),
                mnem("swl"),
                mnem("sw"),
                mnem("sdl"),
                mnem("sdr"),
                mnem("swr"),
                mnem(""),
                mnem("ll"),
                mnem(""),
                mnem(""),
                mnem(""),
                mnem("lld"),
                mnem(""),
                mnem(""),
                mnem("ld"),
                mnem("sc"),
                mnem(""),
                mnem(""),
                mnem(""),
                mnem("scd"),
                mnem(""),
                mnem(""),
                mnem("sd"),
            ];
            write_mem(buf, LS_NAMES[(op - 26) as usize], rt, rs, sign(w, 16));
        }
        47 | 51 => write_hint_mem(
            buf,
            if op == 47 { m!("cache") } else { m!("pref") },
            rt,
            rs,
            sign(w, 16),
        ),
        49 | 53 | 57 | 61 => {
            let name = match op {
                49 => m!("lwc1"),
                53 => m!("ldc1"),
                57 => m!("swc1"),
                _ => m!("sdc1"),
            };
            buf.set_mnem(name);
            buf.push_fpr(rt);
            buf.push_comma_space();
            buf.push_i64_dec(sign(w, 16));
            buf.push_byte(b'(');
            buf.push_gpr(rs);
            buf.push_byte(b')');
        }
        50 | 54 | 58 | 62 => {
            let name = match op {
                50 => m!("lwc2"),
                54 => m!("ldc2"),
                58 => m!("swc2"),
                _ => m!("sdc2"),
            };
            write_mem(buf, name, rt, rs, sign(w, 16));
        }
        59 => {
            let (name, base, bits, scale) = match rt {
                0..=7 => (m!("addiupc"), ip, 19, 4),
                8..=15 => (m!("lwpc"), ip, 19, 4),
                16..=23 => (m!("lwupc"), ip, 19, 4),
                24..=27 => (m!("ldpc"), ip & !7, 18, 8),
                30 => (m!("auipc"), ip, 16, 65536),
                31 => (m!("aluipc"), ip & !65535, 16, 65536),
                _ => return false,
            };
            let target = fmt_addr(wide, base.wrapping_add_signed(sign(w, bits) * scale));
            write_branch_r(buf, name, rs, target);
        }
        _ => return false,
    }
    true
}

#[cfg(feature = "format")]
#[inline]
fn format_cop0_fast(w: u32, group: u32, rt: u32, rd: u32, buf: &mut StdBuf) -> bool {
    if matches!(group, 0..=2 | 4..=6) {
        let name = match group {
            0 => m!("mfc0"),
            1 => m!("dmfc0"),
            2 => m!("mfhc0"),
            4 => m!("mtc0"),
            5 => m!("dmtc0"),
            _ => m!("mthc0"),
        };
        write_rr(buf, name, rt, rd);
        buf.push_comma_space();
        buf.push_u64_dec(u64::from(w & 7));
    } else if w & 0xffe0_07ff == 0x4140_0000 {
        write_rr(buf, m!("rdpgpr"), rd, rt);
    } else if w & 0xffe0_07ff == 0x41c0_0000 {
        write_rr(buf, m!("wrpgpr"), rd, rt);
    } else if group == 11 {
        let name = match w & 0xffff {
            0x6000 => m!("di"),
            0x6020 => m!("ei"),
            0x0004 => m!("evp"),
            0x0024 => m!("dvp"),
            _ => return false,
        };
        buf.set_mnem(name);
        buf.push_gpr(rt);
    } else if w & 0xfe00_003f == 0x4200_0020 {
        buf.set_mnem(m!("wait"));
        buf.push_u64_dec(u64::from(w >> 6 & 0x7ffff));
    } else {
        let name = match w {
            0x4200_0001 => m_raw!("tlbr"),
            0x4200_0002 => m_raw!("tlbwi"),
            0x4200_0003 => m_raw!("tlbinv"),
            0x4200_0004 => m_raw!("tlbinvf"),
            0x4200_0006 => m_raw!("tlbwr"),
            0x4200_0008 => m_raw!("tlbp"),
            0x4200_0018 => m_raw!("eret"),
            0x4200_0058 => m_raw!("eretnc"),
            0x4200_001f => m_raw!("deret"),
            _ => return false,
        };
        buf.set_mnem(name);
    }
    true
}

#[cfg(feature = "format")]
#[inline(never)]
fn format_cop1_paired_fast(w: u32, rt: u32, rd: u32, sa: u32, buf: &mut StdBuf) -> bool {
    const PS_CMP: [Mnem; 16] = [
        mnem("c.f.ps"),
        mnem("c.un.ps"),
        mnem("c.eq.ps"),
        mnem("c.ueq.ps"),
        mnem("c.olt.ps"),
        mnem("c.ult.ps"),
        mnem("c.ole.ps"),
        mnem("c.ule.ps"),
        mnem("c.sf.ps"),
        mnem("c.ngle.ps"),
        mnem("c.seq.ps"),
        mnem("c.ngl.ps"),
        mnem("c.lt.ps"),
        mnem("c.nge.ps"),
        mnem("c.le.ps"),
        mnem("c.ngt.ps"),
    ];
    let f = w & 63;
    match f {
        0..=2 | 44..=47 => {
            let name = match f {
                0 => m!("add.ps"),
                1 => m!("sub.ps"),
                2 => m!("mul.ps"),
                44 => m!("pll.ps"),
                45 => m!("plu.ps"),
                46 => m!("pul.ps"),
                _ => m!("puu.ps"),
            };
            write_fff(buf, name, sa, rd, rt);
        }
        5..=7 | 32 | 40 => {
            let name = match f {
                5 => m!("abs.ps"),
                6 => m!("mov.ps"),
                7 => m!("neg.ps"),
                32 => m!("cvt.s.pu"),
                _ => m!("cvt.s.pl"),
            };
            write_ff(buf, name, sa, rd);
        }
        17 => {
            write_ff(
                buf,
                if rt & 1 == 0 {
                    m!("movf.ps")
                } else {
                    m!("movt.ps")
                },
                sa,
                rd,
            );
            buf.push_comma_space();
            buf.push_fcc(rt >> 2);
        }
        18 | 19 => {
            write_ff(
                buf,
                if f == 18 {
                    m!("movz.ps")
                } else {
                    m!("movn.ps")
                },
                sa,
                rd,
            );
            buf.push_comma_space();
            buf.push_gpr(rt);
        }
        48..=63 => {
            buf.set_mnem(PS_CMP[(f - 48) as usize]);
            buf.push_fcc(w >> 8);
            buf.push_comma_space();
            buf.push_fpr(rd);
            buf.push_comma_space();
            buf.push_fpr(rt);
        }
        _ => return false,
    }
    true
}

#[cfg(feature = "format")]
#[allow(clippy::too_many_arguments)]
#[inline(always)]
fn format_cop1_fast(
    r6: bool,
    wide: bool,
    ip: u64,
    w: u32,
    kind: u32,
    rt: u32,
    rd: u32,
    sa: u32,
    buf: &mut StdBuf,
) -> bool {
    const FK_NONE: u8 = 0;
    const FK_FFF: u8 = 1;
    const FK_FF: u8 = 2;
    const FK_CMP: u8 = 3;
    const FK_MOVC: u8 = 4;
    const FK_MOVZ: u8 = 5;

    const SD_MNEMS: [[Mnem; 2]; 47] = [
        [mnem("add.s"), mnem("add.d")],
        [mnem("sub.s"), mnem("sub.d")],
        [mnem("mul.s"), mnem("mul.d")],
        [mnem("div.s"), mnem("div.d")],
        [mnem("sqrt.s"), mnem("sqrt.d")],
        [mnem("abs.s"), mnem("abs.d")],
        [mnem("mov.s"), mnem("mov.d")],
        [mnem("neg.s"), mnem("neg.d")],
        [mnem("round.l.s"), mnem("round.l.d")],
        [mnem("trunc.l.s"), mnem("trunc.l.d")],
        [mnem("ceil.l.s"), mnem("ceil.l.d")],
        [mnem("floor.l.s"), mnem("floor.l.d")],
        [mnem("round.w.s"), mnem("round.w.d")],
        [mnem("trunc.w.s"), mnem("trunc.w.d")],
        [mnem("ceil.w.s"), mnem("ceil.w.d")],
        [mnem("floor.w.s"), mnem("floor.w.d")],
        [mnem("sel.s"), mnem("sel.d")],
        [mnem("seleqz.s"), mnem("seleqz.d")],
        [mnem("selnez.s"), mnem("selnez.d")],
        [mnem("maddf.s"), mnem("maddf.d")],
        [mnem("msubf.s"), mnem("msubf.d")],
        [mnem("min.s"), mnem("min.d")],
        [mnem("mina.s"), mnem("mina.d")],
        [mnem("max.s"), mnem("max.d")],
        [mnem("maxa.s"), mnem("maxa.d")],
        [mnem("movz.s"), mnem("movz.d")],
        [mnem("movn.s"), mnem("movn.d")],
        [mnem("recip.s"), mnem("recip.d")],
        [mnem("rsqrt.s"), mnem("rsqrt.d")],
        [mnem("rint.s"), mnem("rint.d")],
        [mnem("class.s"), mnem("class.d")],
        [mnem("c.f.s"), mnem("c.f.d")],
        [mnem("c.un.s"), mnem("c.un.d")],
        [mnem("c.eq.s"), mnem("c.eq.d")],
        [mnem("c.ueq.s"), mnem("c.ueq.d")],
        [mnem("c.olt.s"), mnem("c.olt.d")],
        [mnem("c.ult.s"), mnem("c.ult.d")],
        [mnem("c.ole.s"), mnem("c.ole.d")],
        [mnem("c.ule.s"), mnem("c.ule.d")],
        [mnem("c.sf.s"), mnem("c.sf.d")],
        [mnem("c.ngle.s"), mnem("c.ngle.d")],
        [mnem("c.seq.s"), mnem("c.seq.d")],
        [mnem("c.ngl.s"), mnem("c.ngl.d")],
        [mnem("c.lt.s"), mnem("c.lt.d")],
        [mnem("c.nge.s"), mnem("c.nge.d")],
        [mnem("c.le.s"), mnem("c.le.d")],
        [mnem("c.ngt.s"), mnem("c.ngt.d")],
    ];

    const fn sd_pack(idx: u8, shape: u8) -> u16 {
        (idx as u16) | ((shape as u16) << 8)
    }

    const fn build_sd_table(r6: bool) -> [u16; 64] {
        let mut t = [0u16; 64];
        let mut f = 0usize;
        while f < 64 {
            t[f] = match f {
                0..=3 => sd_pack(f as u8, FK_FFF),
                4..=7 => sd_pack(f as u8, FK_FF),
                8..=15 => sd_pack(f as u8, FK_FF),
                16 if r6 => sd_pack(16, FK_FFF),
                17 if !r6 => sd_pack(0, FK_MOVC),
                18 if !r6 => sd_pack(25, FK_MOVZ),
                19 if !r6 => sd_pack(26, FK_MOVZ),
                20 if r6 => sd_pack(17, FK_FFF),
                21 => sd_pack(27, FK_FF),
                22 => sd_pack(28, FK_FF),
                23 if r6 => sd_pack(18, FK_FFF),
                24 if r6 => sd_pack(19, FK_FFF),
                25 if r6 => sd_pack(20, FK_FFF),
                26 if r6 => sd_pack(29, FK_FF),
                27 if r6 => sd_pack(30, FK_FF),
                28 if r6 => sd_pack(21, FK_FFF),
                29 if r6 => sd_pack(22, FK_FFF),
                30 if r6 => sd_pack(23, FK_FFF),
                31 if r6 => sd_pack(24, FK_FFF),
                48..=63 if !r6 => sd_pack((31 + (f - 48)) as u8, FK_CMP),
                _ => sd_pack(0, FK_NONE),
            };
            f += 1;
        }
        t
    }

    const SD_TABLE: [[u16; 64]; 2] = [build_sd_table(false), build_sd_table(true)];

    const R6_CMP: [[Mnem; 2]; 22] = [
        [mnem("cmp.af.s"), mnem("cmp.af.d")],
        [mnem("cmp.un.s"), mnem("cmp.un.d")],
        [mnem("cmp.eq.s"), mnem("cmp.eq.d")],
        [mnem("cmp.ueq.s"), mnem("cmp.ueq.d")],
        [mnem("cmp.lt.s"), mnem("cmp.lt.d")],
        [mnem("cmp.ult.s"), mnem("cmp.ult.d")],
        [mnem("cmp.le.s"), mnem("cmp.le.d")],
        [mnem("cmp.ule.s"), mnem("cmp.ule.d")],
        [mnem("cmp.saf.s"), mnem("cmp.saf.d")],
        [mnem("cmp.sun.s"), mnem("cmp.sun.d")],
        [mnem("cmp.seq.s"), mnem("cmp.seq.d")],
        [mnem("cmp.sueq.s"), mnem("cmp.sueq.d")],
        [mnem("cmp.slt.s"), mnem("cmp.slt.d")],
        [mnem("cmp.sult.s"), mnem("cmp.sult.d")],
        [mnem("cmp.sle.s"), mnem("cmp.sle.d")],
        [mnem("cmp.sule.s"), mnem("cmp.sule.d")],
        [mnem("cmp.or.s"), mnem("cmp.or.d")],
        [mnem("cmp.une.s"), mnem("cmp.une.d")],
        [mnem("cmp.ne.s"), mnem("cmp.ne.d")],
        [mnem("cmp.sor.s"), mnem("cmp.sor.d")],
        [mnem("cmp.sune.s"), mnem("cmp.sune.d")],
        [mnem("cmp.sne.s"), mnem("cmp.sne.d")],
    ];
    let f = w & 63;
    match kind {
        0..=7 => {
            const NAMES: [Mnem; 8] = [
                mnem("mfc1"),
                mnem("dmfc1"),
                mnem("cfc1"),
                mnem("mfhc1"),
                mnem("mtc1"),
                mnem("dmtc1"),
                mnem("ctc1"),
                mnem("mthc1"),
            ];
            buf.set_mnem(NAMES[kind as usize]);
            buf.push_gpr(rt);
            buf.push_comma_space();
            if kind & 3 == 2 {
                buf.push_gpr(rd);
            } else {
                buf.push_fpr(rd);
            }
        }
        8 if !r6 => {
            const NAMES: [Mnem; 4] = [mnem("bc1f"), mnem("bc1t"), mnem("bc1fl"), mnem("bc1tl")];
            buf.set_mnem(NAMES[(rt & 3) as usize]);
            buf.push_fcc(w >> 18);
            buf.push_comma_space();
            buf.push_u64_hex(fmt_rel(wide, ip, w, 16));
        }
        9 | 13 if r6 => {
            buf.set_mnem(if kind == 9 {
                m!("bc1eqz")
            } else {
                m!("bc1nez")
            });
            buf.push_fpr(rt);
            buf.push_comma_space();
            buf.push_u64_hex(fmt_rel(wide, ip, w, 16));
        }
        16 if f == 38 => write_fff(buf, m!("cvt.ps.s"), sa, rd, rt),
        22 => return format_cop1_paired_fast(w, rt, rd, sa, buf),
        16 | 17 | 20 | 21 => {
            let dbl = (kind & 1) as usize;
            if f == 32 || f == 33 || f == 36 || f == 37 {
                const CVT_NAMES: [[Mnem; 4]; 4] = [
                    [mnem(""), mnem("cvt.s.d"), mnem("cvt.s.w"), mnem("cvt.s.l")],
                    [mnem("cvt.d.s"), mnem(""), mnem("cvt.d.w"), mnem("cvt.d.l")],
                    [mnem("cvt.w.s"), mnem("cvt.w.d"), mnem(""), mnem("")],
                    [mnem("cvt.l.s"), mnem("cvt.l.d"), mnem(""), mnem("")],
                ];
                let row = match f {
                    32 => 0,
                    33 => 1,
                    36 => 2,
                    _ => 3,
                };
                write_ff(
                    buf,
                    CVT_NAMES[row][((kind & 1) | (kind >> 1 & 2)) as usize],
                    sa,
                    rd,
                );
                return true;
            }
            if kind >= 20 {
                if r6 && f < 32 {
                    let idx = match f {
                        0..=15 => f,
                        17..=19 => f - 1,
                        25..=27 => f - 6,
                        _ => return false,
                    };
                    write_fff(buf, R6_CMP[idx as usize][dbl], sa, rd, rt);
                    return true;
                }
                return false;
            }
            let entry = SD_TABLE[usize::from(r6)][f as usize];
            let shape = (entry >> 8) as u8;
            let idx = (entry & 0xff) as usize;
            match shape {
                FK_FFF => write_fff(buf, SD_MNEMS[idx][dbl], sa, rd, rt),
                FK_FF => write_ff(buf, SD_MNEMS[idx][dbl], sa, rd),
                FK_CMP => {
                    buf.set_mnem(SD_MNEMS[idx][dbl]);
                    buf.push_fcc(w >> 8);
                    buf.push_comma_space();
                    buf.push_fpr(rd);
                    buf.push_comma_space();
                    buf.push_fpr(rt);
                }
                FK_MOVC => {
                    const MOVC: [[Mnem; 2]; 2] = [
                        [mnem("movf.s"), mnem("movf.d")],
                        [mnem("movt.s"), mnem("movt.d")],
                    ];
                    write_ff(buf, MOVC[(rt & 1) as usize][dbl], sa, rd);
                    buf.push_comma_space();
                    buf.push_fcc(rt >> 2);
                }
                FK_MOVZ => {
                    write_ff(buf, SD_MNEMS[idx][dbl], sa, rd);
                    buf.push_comma_space();
                    buf.push_gpr(rt);
                }
                _ => return false,
            }
        }
        _ => return false,
    }
    true
}

#[cfg(feature = "format")]
#[allow(clippy::too_many_arguments)]
#[inline]
fn format_cop2_fast(
    r6: bool,
    wide: bool,
    ip: u64,
    w: u32,
    group: u32,
    rt: u32,
    rd: u32,
    buf: &mut StdBuf,
) -> bool {
    match group {
        0..=7 => {
            const NAMES: [Mnem; 8] = [
                mnem("mfc2"),
                mnem("dmfc2"),
                mnem("cfc2"),
                mnem("mfhc2"),
                mnem("mtc2"),
                mnem("dmtc2"),
                mnem("ctc2"),
                mnem("mthc2"),
            ];
            write_rr(buf, NAMES[group as usize], rt, rd);
            buf.push_comma_space();
            buf.push_u64_dec(u64::from(w & 2047));
        }
        8 if !r6 => {
            const NAMES: [Mnem; 4] = [mnem("bc2f"), mnem("bc2t"), mnem("bc2fl"), mnem("bc2tl")];
            buf.set_mnem(NAMES[(rt & 3) as usize]);
            buf.push_cc(w >> 18);
            buf.push_comma_space();
            buf.push_u64_hex(fmt_rel(wide, ip, w, 16));
        }
        9 | 13 if r6 => {
            write_branch_r(
                buf,
                if group == 9 {
                    m!("bc2eqz")
                } else {
                    m!("bc2nez")
                },
                rt,
                fmt_rel(wide, ip, w, 16),
            );
        }
        10 | 11 | 14 | 15 if r6 => {
            let name = match group {
                10 => m!("lwc2"),
                11 => m!("swc2"),
                14 => m!("ldc2"),
                _ => m!("sdc2"),
            };
            write_mem(buf, name, rt, rd, sign(w, 11));
        }
        16..=31 => {
            buf.set_mnem(m!("cop2"));
            buf.push_u64_dec(u64::from(w & 0x01ff_ffff));
        }
        _ => return false,
    }
    true
}

#[cfg(feature = "format")]
#[inline]
fn format_cop1x_fast(w: u32, rs: u32, rt: u32, rd: u32, sa: u32, buf: &mut StdBuf) -> bool {
    let f = w & 63;
    match f {
        15 => {
            buf.set_mnem(m!("prefx"));
            buf.push_u64_dec(u64::from(rd));
            buf.push_comma_space();
            buf.push_gpr(rt);
            buf.push_byte(b'(');
            buf.push_gpr(rs);
            buf.push_byte(b')');
        }
        30 => {
            write_fff(buf, m!("alnv.ps"), sa, rd, rt);
            buf.push_comma_space();
            buf.push_gpr(rs);
        }
        38 | 46 | 54 | 62 => {
            const NAMES: [Mnem; 4] = [
                mnem("madd.ps"),
                mnem("msub.ps"),
                mnem("nmadd.ps"),
                mnem("nmsub.ps"),
            ];
            write_fff(buf, NAMES[(f >> 3 & 3) as usize], sa, rs, rd);
            buf.push_comma_space();
            buf.push_fpr(rt);
        }
        0 | 1 | 5 | 8 | 9 | 13 => {
            let (name, ft) = match f {
                0 => (m!("lwxc1"), sa),
                1 => (m!("ldxc1"), sa),
                5 => (m!("luxc1"), sa),
                8 => (m!("swxc1"), rd),
                9 => (m!("sdxc1"), rd),
                _ => (m!("suxc1"), rd),
            };
            buf.set_mnem(name);
            buf.push_fpr(ft);
            buf.push_comma_space();
            buf.push_gpr(rt);
            buf.push_byte(b'(');
            buf.push_gpr(rs);
            buf.push_byte(b')');
        }
        32..=63 if f & 6 == 0 => {
            const NAMES: [[Mnem; 2]; 4] = [
                [mnem("madd.s"), mnem("madd.d")],
                [mnem("msub.s"), mnem("msub.d")],
                [mnem("nmadd.s"), mnem("nmadd.d")],
                [mnem("nmsub.s"), mnem("nmsub.d")],
            ];
            write_fff(
                buf,
                NAMES[(f >> 3 & 3) as usize][(f & 1) as usize],
                sa,
                rs,
                rd,
            );
            buf.push_comma_space();
            buf.push_fpr(rt);
        }
        _ => return false,
    }
    true
}

#[cfg(feature = "format")]
#[inline]
fn format_special2_fast(w: u32, rs: u32, rt: u32, rd: u32, buf: &mut StdBuf) -> bool {
    let special = w & 0x7ff;
    if special == 2 {
        write_rrr(buf, m!("mul"), rd, rs, rt);
    } else if w & 63 == 63 {
        buf.set_mnem(m!("sdbbp"));
        buf.push_u64_dec(u64::from(w >> 6 & 0xfffff));
    } else if matches!(special, 0x20 | 0x21 | 0x24 | 0x25) {
        const COUNTS: [Mnem; 4] = [mnem("clz"), mnem("clo"), mnem("dclz"), mnem("dclo")];
        let idx = (special & 1) | ((special & 4) >> 1);
        if rd == rt {
            write_rr(buf, COUNTS[idx as usize], rd, rs);
        } else {
            write_rrr(buf, COUNTS[idx as usize], rd, rs, rt);
        }
    } else if matches!(w & 0xffff, 0 | 1 | 4 | 5) {
        let name = match special & 7 {
            0 => m!("madd"),
            1 => m!("maddu"),
            4 => m!("msub"),
            _ => m!("msubu"),
        };
        write_rr(buf, name, rs, rt);
    } else {
        return false;
    }
    true
}

#[cfg(feature = "format")]
#[inline]
fn format_special3_fast(
    r6: bool,
    w: u32,
    rs: u32,
    rt: u32,
    rd: u32,
    sa: u32,
    buf: &mut StdBuf,
) -> bool {
    let f = w & 63;
    if f < 8 {
        const NAMES: [Mnem; 8] = [
            mnem("ext"),
            mnem("dextm"),
            mnem("dextu"),
            mnem("dext"),
            mnem("ins"),
            mnem("dinsm"),
            mnem("dinsu"),
            mnem("dins"),
        ];
        let pos = sa + if matches!(f, 2 | 6) { 32 } else { 0 };
        let high = rd + if matches!(f, 1 | 5 | 6) { 32 } else { 0 };
        let size = if f >= 4 { high - pos + 1 } else { high + 1 };
        write_rr(buf, NAMES[f as usize], rt, rs);
        buf.push_comma_space();
        buf.push_u64_dec(u64::from(pos));
        buf.push_comma_space();
        buf.push_u64_dec(u64::from(size));
        return true;
    }
    if f == 0x3b {
        write_rr(buf, m!("rdhwr"), rt, rd);
        buf.push_comma_space();
        buf.push_u64_dec(u64::from(w >> 6 & 7));
        return true;
    }
    if matches!(f, 0x20 | 0x24) {
        let double = w & 4 != 0;
        let mask = if double { 7 } else { 3 };
        if r6 && sa & !mask == 8 {
            write_rrr(
                buf,
                if double { m!("dalign") } else { m!("align") },
                rd,
                rs,
                rt,
            );
            buf.push_comma_space();
            buf.push_u64_dec(u64::from(sa & mask));
        } else {
            let name = match (double, sa) {
                (false, 0) => m!("bitswap"),
                (true, 0) => m!("dbitswap"),
                (false, 2) => m!("wsbh"),
                (true, 2) => m!("dsbh"),
                (true, 5) => m!("dshd"),
                (false, 16) => m!("seb"),
                (false, 24) => m!("seh"),
                _ => return false,
            };
            write_rr(buf, name, rd, rt);
        }
        return true;
    }
    let sel = w & 127;
    if matches!(f, 0x1e | 0x2e | 0x26 | 0x27 | 0x36 | 0x37) {
        match sel {
            0x2e | 0x1e | 0x36 | 0x26 | 0x37 | 0x27 => {
                let name = match sel {
                    0x2e => m!("lle"),
                    0x1e => m!("sce"),
                    0x36 => m!("ll"),
                    0x26 => m!("sc"),
                    0x37 => m!("lld"),
                    _ => m!("scd"),
                };
                write_mem(buf, name, rt, rs, sign(w >> 7, 9));
            }
            _ => {
                let name = match w & 0x7ff {
                    0x76 => m!("llwp"),
                    0x66 => m!("scwp"),
                    0x77 => m!("lldp"),
                    0x67 => m!("scdp"),
                    0x6e => m!("llwpe"),
                    0x5e => m!("scwpe"),
                    _ => return false,
                };
                write_rr(buf, name, rt, rd);
                buf.push_comma_lparen();
                buf.push_gpr(rs);
                buf.push_byte(b')');
            }
        }
        return true;
    }
    let disp = sign(w >> 7, 9);
    match sel {
        0x25 => write_hint_mem(buf, m!("cache"), rt, rs, disp),
        0x35 => write_hint_mem(buf, m!("pref"), rt, rs, disp),
        0x1b => write_hint_mem(buf, m!("cachee"), rt, rs, disp),
        0x23 => write_hint_mem(buf, m!("prefe"), rt, rs, disp),
        0x19 => write_mem(buf, m!("lwle"), rt, rs, disp),
        0x1a => write_mem(buf, m!("lwre"), rt, rs, disp),
        0x21 => write_mem(buf, m!("swle"), rt, rs, disp),
        0x22 => write_mem(buf, m!("swre"), rt, rs, disp),
        0x28 => write_mem(buf, m!("lbue"), rt, rs, disp),
        0x29 => write_mem(buf, m!("lhue"), rt, rs, disp),
        0x2c => write_mem(buf, m!("lbe"), rt, rs, disp),
        0x2d => write_mem(buf, m!("lhe"), rt, rs, disp),
        0x2f => write_mem(buf, m!("lwe"), rt, rs, disp),
        0x1c => write_mem(buf, m!("sbe"), rt, rs, disp),
        0x1d => write_mem(buf, m!("she"), rt, rs, disp),
        0x1f => write_mem(buf, m!("swe"), rt, rs, disp),
        _ => return false,
    }
    true
}

#[cfg(feature = "format")]
#[inline]
fn format_compact_fast(op: u32, rs: u32, rt: u32, w: u32, wide: bool, ip: u64, buf: &mut StdBuf) {
    match op {
        50 | 58 => {
            buf.set_mnem(if op == 50 { m!("bc") } else { m!("balc") });
            buf.push_u64_hex(fmt_rel(wide, ip, w, 26));
        }
        54 | 62 if rs == 0 => {
            buf.set_mnem(if op == 54 { m!("jic") } else { m!("jialc") });
            buf.push_gpr(rt);
            buf.push_comma_space();
            buf.push_i64_dec(sign(w, 16));
        }
        54 | 62 => {
            buf.set_mnem(if op == 54 { m!("beqzc") } else { m!("bnezc") });
            buf.push_gpr(rs);
            buf.push_comma_space();
            buf.push_u64_hex(fmt_rel(wide, ip, w, 21));
        }
        8 | 24 if rs >= rt => {
            buf.set_mnem(if op == 8 { m!("bovc") } else { m!("bnvc") });
            buf.push_gpr(rs);
            buf.push_comma_space();
            buf.push_gpr(rt);
            buf.push_comma_space();
            buf.push_u64_hex(fmt_rel(wide, ip, w, 16));
        }
        _ if rs == 0 || rs == rt => {
            let name = match (op, rs == 0) {
                (6, true) => m!("blezalc"),
                (6, false) => m!("bgezalc"),
                (7, true) => m!("bgtzalc"),
                (7, false) => m!("bltzalc"),
                (8, true) => m!("beqzalc"),
                (24, true) => m!("bnezalc"),
                (22, true) => m!("blezc"),
                (22, false) => m!("bgezc"),
                (23, true) => m!("bgtzc"),
                _ => m!("bltzc"),
            };
            buf.set_mnem(name);
            buf.push_gpr(rt);
            buf.push_comma_space();
            buf.push_u64_hex(fmt_rel(wide, ip, w, 16));
        }
        _ => {
            let name = match op {
                6 => m!("bgeuc"),
                7 => m!("bltuc"),
                8 => m!("beqc"),
                22 => m!("bgec"),
                23 => m!("bltc"),
                _ => m!("bnec"),
            };
            buf.set_mnem(name);
            buf.push_gpr(rs);
            buf.push_comma_space();
            buf.push_gpr(rt);
            buf.push_comma_space();
            buf.push_u64_hex(fmt_rel(wide, ip, w, 16));
        }
    }
}

#[cfg(feature = "format")]
fn format_decoded_fast(i: &Instruction<'_>, buf: &mut StackBuf) -> bool {
    let compressed = i.profile.options & MIPS16 != 0;
    if compressed
        && (i.code == 0x6500
            || matches!(i.code & 0xffff, 0x6400 | 0x6480)
            || matches!(i.code, 0x0800 | 0xf000_0800))
    {
        return false;
    }
    let micro = i.profile.options & MICROMIPS != 0;
    if micro
        && matches!(
            i.mnemonic,
            "lwm16" | "swm16" | "lwm32" | "swm32" | "ldm" | "sdm"
        )
    {
        return false;
    }
    if !buf.try_push_str(i.mnemonic) {
        return false;
    }
    for (n, o) in i.operands().iter().enumerate() {
        if !buf.try_push_str(if n == 0 { " " } else { ", " }) {
            return false;
        }
        let ok = match o {
            Reg(r) => buf.try_push_reg(*r),
            Imm(v) => buf.try_push_u64_dec(*v),
            Signed(v) => buf.try_push_i64_dec(*v),
            To(t) => buf.try_push_u64_hex(*t),
            Mem(m) => {
                if let Some(t) = m.target {
                    buf.try_push_u64_hex(t)
                } else {
                    let prefix_ok = if m.scale != 0 {
                        buf.try_push_byte(b'$') && buf.try_push_u64_dec(u64::from(m.index))
                    } else if i.modifiers & RESERVATION == 0 || n != 2 {
                        buf.try_push_i64_dec(m.displacement)
                    } else {
                        true
                    };
                    prefix_ok
                        && buf.try_push_str("($")
                        && buf.try_push_u64_dec(u64::from(m.base))
                        && buf.try_push_byte(b')')
                }
            }
            _ => false,
        };
        if !ok {
            return false;
        }
    }
    true
}

/// Format an instruction using `syntax` into `out`.
#[cfg(feature = "format")]
pub fn format(
    i: &Instruction<'_>,
    syntax: varcha_core::Syntax,
    out: &mut dyn core::fmt::Write,
) -> core::fmt::Result {
    let mut buf = StackBuf::new();
    if syntax == varcha_core::Syntax::Default && format_decoded_fast(i, &mut buf) {
        return out.write_str(buf.as_str());
    }
    buf.len = 0;
    if render(
        i,
        &mut varcha_core::printing::Printer::plain(&mut buf, syntax),
    )
    .is_ok()
    {
        out.write_str(buf.as_str())
    } else {
        render(i, &mut varcha_core::printing::Printer::plain(out, syntax))
    }
}

/// Render an instruction with semantic token roles into `out`.
#[cfg(feature = "format")]
pub fn render(
    i: &Instruction<'_>,
    out: &mut varcha_core::printing::Printer<'_, '_>,
) -> core::fmt::Result {
    use core::fmt::Write;
    out.begin(i.profile.target);
    use varcha_core::printing::ReferenceKind;
    use varcha_core::printing::Role;
    let compressed = i.profile.options & MIPS16 != 0;
    if compressed
        && !out.options.no_aliases
        && i.code == 0x6500
        && i.operands() == [Reg(0), Reg(16)]
    {
        return out.tag(Role::Mnemonic, "nop");
    }
    out.tag(Role::Mnemonic, i.mnemonic)?;
    if compressed && matches!(i.code & 0xffff, 0x6400 | 0x6480) {
        return mips16::render_frame(i, out);
    }
    let micro = i.profile.options & MICROMIPS != 0;
    for (n, o) in i.operands().iter().enumerate() {
        out.separator(n == 0)?;
        if compressed && n == 1 && matches!(i.code, 0x0800 | 0xf0000800) {
            out.tag(Role::Register, "$pc")?;
            out.separator(false)?;
        }
        out.operand(n);
        match o {
            Reg(r @ 32..=127) => out.tag(Role::Register, format_args!("$f{}", r & 31))?,
            Reg(r @ 128..=135) => out.tag(Role::Register, format_args!("$fcc{}", r - 128))?,
            Reg(r @ 136..=167) => out.tag(Role::Register, format_args!("${}", r - 136))?,
            Reg(r @ 168..=327) => out.tag(Role::Register, format_args!("${}", (r - 168) % 32))?,
            Reg(r @ 328..=335) => out.tag(Role::Register, format_args!("$cc{}", r - 328))?,
            Reg(r) => out.tag(Role::Register, format_args!("${r}"))?,
            Operand::Index(r) if compressed && i.profile.options & MIPS16E2 != 0 => {
                out.tag(Role::Register, format_args!("${r}"))?;
            }
            Imm(mask)
                if micro
                    && matches!(
                        i.mnemonic,
                        "lwm16" | "swm16" | "lwm32" | "swm32" | "ldm" | "sdm"
                    ) =>
            {
                let mut separator = "";
                for r in 0..32 {
                    if mask & (1 << r) != 0 {
                        out.write_str(separator)?;
                        out.tag(Role::Register, format_args!("${r}"))?;
                        separator = ", ";
                    }
                }
            }
            Imm(v) => out.unsigned(*v)?,
            Signed(v) => out.integer(*v)?,
            To(t) => out.address(*t, ReferenceKind::Target)?,
            Mem(m) => {
                if let Some(t) = m.target {
                    out.address(t, ReferenceKind::Memory)?;
                    continue;
                }
                if m.scale != 0 {
                    out.tag(Role::Register, format_args!("${}", m.index))?;
                } else if i.modifiers & RESERVATION == 0 || n != 2 {
                    out.signed(Role::Displacement, m.displacement, false)?;
                }
                out.write_char('(')?;
                out.tag(Role::Register, format_args!("${}", m.base))?;
                out.write_char(')')?;
            }
            _ => return Err(core::fmt::Error),
        }
    }
    Ok(())
}
