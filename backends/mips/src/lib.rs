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
fn head_from_instruction(inst: &Instruction<'_>) -> MipsHead {
    let mut wire = [0u8; 4];
    let len = inst.bytes.len();
    debug_assert!(len == 2 || len == 4);
    wire[..len].copy_from_slice(&inst.bytes[..len]);
    MipsHead {
        len: len as u8,
        wire,
        code: inst.code,
        modifiers: inst.modifiers,
        flow: inst.flow,
        available: inst.available,
        op_count: inst.operands().len() as u8,
    }
}

#[inline]
fn restricted_follower_std(head: &MipsHead, w: u32) -> bool {
    head.modifiers & (DELAYED | COMPACT) != 0
        || matches!(
            head.code,
            0x4200_0018 | 0x4200_0058 | 0x4200_001f | 0x4200_0020
        )
        // PAUSE is encoded as SLL $0, $0, 5 (w == 0x0000_0140).
        || w == 0x0000_0140
}

#[inline(always)]
fn standard_head(p: &Profile, w: u32, slot_mods: u64) -> Option<Result<MipsHead>> {
    let op = w >> 26;
    let code = op << 26;
    let rs = w >> 21 & 31;
    let rt = w >> 16 & 31;
    let rd = w >> 11 & 31;
    let sa = w >> 6 & 31;
    let wide = p.mode == 64;
    let r6 = p.options & R6 != 0;
    let mut mods = slot_mods;
    let mut flow = Flow::Next;
    let mut available = true;
    let (out_code, op_count): (u32, u8) = match op {
        0 => {
            let f = w & 63;
            if f == 1 {
                return None;
            }
            match f {
                0 | 2 | 3 | 56 | 58 | 59 | 60 | 62 | 63
                    if rs == 0 || rs == 1 && matches!(f, 2 | 58 | 62) =>
                {
                    if f >= 56 && !wide {
                        return Some(Err(Error::Unsupported));
                    }
                    (w & 0x03e0_003f, 3)
                }
                4 | 6 | 7 | 20 | 22 | 23 if sa == 0 || sa == 1 && matches!(f, 6 | 22) => {
                    if f >= 20 && !wide {
                        return Some(Err(Error::Unsupported));
                    }
                    (w & 0x7ff, 3)
                }
                8 if !r6 && rt == 0 && rd == 0 && matches!(sa, 0 | 16) => {
                    if sa == 16 {
                        mods |= HAZARD_BARRIER;
                    }
                    mods |= DELAYED;
                    flow = if rs == 31 {
                        Flow::Return
                    } else {
                        Flow::Indirect
                    };
                    (w & 0x7ff, 1)
                }
                9 if rt == 0 && matches!(sa, 0 | 16) => {
                    if sa == 16 {
                        mods |= HAZARD_BARRIER;
                    }
                    if rd == rs {
                        mods |= UNPREDICTABLE;
                    }
                    mods |= DELAYED;
                    flow = if rd != 0 {
                        mods |= LINK;
                        Flow::Call
                    } else if rs == 31 {
                        Flow::Return
                    } else {
                        Flow::Indirect
                    };
                    (w & 0x7ff, 2)
                }
                10 | 11 if !r6 && sa == 0 => {
                    mods |= CONDITIONAL_WRITE;
                    (f, 3)
                }
                12 | 13 => {
                    flow = Flow::Trap;
                    (f, 1)
                }
                15 if w >> 11 == 0 => (15, 1),
                16..=19 if !r6 && sa == 0 && rt == 0 && (if f & 1 == 0 { rs } else { rd }) == 0 => {
                    mods |= [READ_HI, WRITE_HI, READ_LO, WRITE_LO][(f - 16) as usize];
                    (f, 1)
                }
                24..=31 if (f < 28 || wide) && !r6 && rd == 0 && sa == 0 => {
                    mods |= WRITE_HI | WRITE_LO;
                    (f, 2)
                }
                24..=31 if (f < 28 || wide) && r6 && matches!(sa, 2 | 3) => (w & 0x7ff, 3),
                32..=39 | 42..=47 if sa == 0 && (f < 44 || wide) => (f, 3),
                48..=52 | 54 => {
                    flow = Flow::Conditional;
                    (f, 3)
                }
                _ => {
                    let special = w & 0x7ff;
                    if r6
                        && (0x50..=0x53).contains(&special)
                        && rt == 0
                        && (special & 2 == 0 || wide)
                    {
                        (special, 2)
                    } else if r6 && matches!(special, 0x35 | 0x37) {
                        (special, 3)
                    } else if r6 && (special & 0x73f == 5 || wide && special & 0x73f == 0x15) {
                        (special & 0x73f, 4)
                    } else if r6 && f == 14 {
                        flow = Flow::Trap;
                        (14, 1)
                    } else {
                        return None;
                    }
                }
            }
        }
        1 if r6 && matches!(rt, 16 | 17) => {
            if rs != 0 {
                return Some(Err(Error::Invalid));
            }
            mods |= DELAYED | LINK;
            if rt == 16 {
                (w & 0xfc1f_0000, u8::from(w & 0xffff != 0))
            } else {
                flow = Flow::Call;
                (w & 0xfc1f_0000, 1)
            }
        }
        1 if matches!(rt, 0..=3 | 16..=19) => {
            if r6 && rt > 1 {
                return Some(Err(Error::Unsupported));
            }
            flow = if rt >= 16 {
                if rs == 31 {
                    mods |= UNPREDICTABLE;
                }
                mods |= LINK;
                Flow::Call
            } else {
                Flow::Conditional
            };
            mods |= DELAYED | if rt & 2 != 0 { LIKELY } else { 0 };
            (w & 0xfc1f_0000, 2)
        }
        1 if !r6 && matches!(rt, 8..=12 | 14) => {
            flow = Flow::Conditional;
            (w & 0xfc1f_0000, 2)
        }
        2 | 3 | 29 if op != 29 || !r6 => {
            if op == 29 {
                mods |= EXCHANGE;
            }
            mods |= DELAYED;
            flow = if op == 2 {
                Flow::Branch
            } else {
                mods |= LINK;
                Flow::Call
            };
            (code, 1)
        }
        6 | 7 | 22 | 23 if r6 && rt != 0 => {
            match compact_head(op, code, rs, rt, w, &mut mods, &mut flow) {
                Ok(pair) => pair,
                Err(e) => return Some(Err(e)),
            }
        }
        8 | 24 | 50 | 54 | 58 | 62 if r6 => {
            match compact_head(op, code, rs, rt, w, &mut mods, &mut flow) {
                Ok(pair) => pair,
                Err(e) => return Some(Err(e)),
            }
        }
        4..=7 | 20..=23 if op < 20 || !r6 => {
            let count = if op & 2 != 0 {
                if rt != 0 {
                    return Some(Err(Error::Unsupported));
                }
                2
            } else {
                3
            };
            flow = Flow::Conditional;
            mods |= DELAYED | if op >= 20 { LIKELY } else { 0 };
            (code, count)
        }
        8..=14 | 24 | 25 if (op < 24 || wide) && (!r6 || !matches!(op, 8 | 24)) => (code, 3),
        15 if rs == 0 => (code, 2),
        15 if r6 => (0x3c00_0001, 3),
        29 if r6 && wide => {
            if rs == 0 {
                return Some(Err(Error::Invalid));
            }
            (0x7400_0000, 3)
        }
        28 if !r6 && w & 2047 == 2 => {
            mods |= WRITE_HI | WRITE_LO;
            (code | 2, 3)
        }
        31 if w & 63 < 8 => {
            let function = w & 63;
            let double = !matches!(function, 0 | 4);
            if double && !wide {
                return Some(Err(Error::Unsupported));
            }
            let position = sa + if matches!(function, 2 | 6) { 32 } else { 0 };
            let high = rd + if matches!(function, 1 | 5 | 6) { 32 } else { 0 };
            let size = if function >= 4 {
                match high.checked_sub(position) {
                    Some(d) => d + 1,
                    None => return Some(Err(Error::Invalid)),
                }
            } else {
                high + 1
            };
            if position + size > if double { 64 } else { 32 } {
                return Some(Err(Error::Invalid));
            }
            (code | function, 4)
        }
        31 if standard::reservation(w) => {
            let sel = w & 127;
            let (tag, is_double, is_store, is_eva) = match sel {
                0x2e => (0x2e, false, false, true),
                0x1e => (0x1e, false, true, true),
                0x36 if r6 => (0x36, false, false, false),
                0x26 if r6 => (0x26, false, true, false),
                0x37 if r6 => (0x37, true, false, false),
                0x27 if r6 => (0x27, true, true, false),
                _ => return None,
            };
            if is_double && !wide {
                return Some(Err(Error::Unsupported));
            }
            if is_eva && p.options & EVA == 0 {
                available = false;
            }
            mods |= RESERVATION | if is_store { CONDITIONAL_WRITE } else { 0 };
            (code | tag, 2)
        }
        48 | 52 | 56 | 60 => {
            if r6 || (matches!(op, 52 | 60) && !wide) {
                return Some(Err(Error::Unsupported));
            }
            mods |= RESERVATION
                | if matches!(op, 56 | 60) {
                    CONDITIONAL_WRITE
                } else {
                    0
                };
            (code, 2)
        }
        32 | 33 | 35 | 36 | 37 | 39 | 40 | 41 | 43 | 55 | 63 => {
            if matches!(op, 39 | 55 | 63) && !wide {
                return Some(Err(Error::Unsupported));
            }
            (code, 2)
        }
        34 | 38 | 42 | 46 => {
            if r6 {
                return Some(Err(Error::Unsupported));
            }
            mods |= PARTIAL;
            (code, 2)
        }
        26 | 27 | 44 | 45 => {
            if r6 || !wide {
                return Some(Err(Error::Unsupported));
            }
            mods |= PARTIAL;
            (code, 2)
        }
        _ => return None,
    };
    let wire = if p.options & BIG_ENDIAN != 0 {
        w.to_be_bytes()
    } else {
        w.to_le_bytes()
    };
    Some(Ok(MipsHead {
        len: 4,
        wire,
        code: out_code,
        modifiers: mods,
        flow,
        available,
        op_count,
    }))
}

#[inline]
fn compact_head(
    op: u32,
    code: u32,
    rs: u32,
    rt: u32,
    w: u32,
    mods: &mut u64,
    flow: &mut Flow,
) -> Result<(u32, u8)> {
    *mods |= COMPACT;
    match op {
        50 | 58 => {
            *flow = if op == 50 {
                Flow::Branch
            } else {
                *mods |= LINK;
                Flow::Call
            };
            return Ok((code, 1));
        }
        54 | 62 if rs == 0 => {
            *flow = if op == 62 {
                *mods |= LINK;
                Flow::Call
            } else if rt == 31 && w & 0xffff == 0 {
                Flow::Return
            } else {
                Flow::Indirect
            };
            return Ok((code | 1, 2));
        }
        _ => {}
    }
    *mods |= FORBIDDEN_NEXT;
    *flow = Flow::Conditional;
    match op {
        54 | 62 => Ok((code, 2)),
        8 | 24 if rs >= rt => Ok((code | 3, 3)),
        _ if rs == 0 || rs == rt => {
            if !matches!(op, 22 | 23) {
                if rt == 31 {
                    return Err(Error::Invalid);
                }
                *mods |= LINK;
                *flow = Flow::Call;
            }
            Ok((code | if rs == 0 { 1 } else { 2 }, 2))
        }
        _ => Ok((code | 4, 3)),
    }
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

#[inline(always)]
pub(crate) fn recognize_standard_checked(
    p: &Profile,
    bytes: &[u8],
    ip: u64,
    s: State,
    final_input: bool,
) -> Result<(MipsHead, State)> {
    if ip & 3 != 0 {
        return Err(Error::Alignment);
    }
    if ip != address_ref(p, ip) {
        return Err(Error::Range);
    }
    let in_slot = s != State::default();
    let slot_mods = if in_slot {
        let likely = s.a & 16 != 0;
        if s != slot(*p, address_ref(p, ip.wrapping_sub(4)), likely)
            || likely && p.options & R6 != 0
        {
            return Err(Error::Context);
        }
        SLOT | if likely { ANNUL_ON_FALSE } else { 0 }
    } else {
        0
    };
    require(bytes, 4, final_input)?;
    let data = [bytes[0], bytes[1], bytes[2], bytes[3]];
    let w = if p.options & BIG_ENDIAN != 0 {
        u32::from_be_bytes(data)
    } else {
        u32::from_le_bytes(data)
    };
    let head = match standard_head(p, w, slot_mods) {
        Some(res) => res?,
        None => {
            let (inst, next) = decode_checked(*p, bytes, ip, s, final_input)?;
            return Ok((head_from_instruction(&inst), next));
        }
    };
    if in_slot && restricted_follower_std(&head, w) {
        return Err(Error::Context);
    }
    let following = if head.modifiers & DELAYED != 0 {
        slot(*p, ip, head.modifiers & LIKELY != 0)
    } else {
        State::default()
    };
    Ok((head, following))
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
    fn push_str(&mut self, s: &str) {
        let end = self.len + s.len();
        self.buf[self.len..end].copy_from_slice(s.as_bytes());
        self.len = end;
    }

    #[inline]
    fn push_byte(&mut self, b: u8) {
        self.buf[self.len] = b;
        self.len += 1;
    }

    #[inline]
    fn push_gpr(&mut self, reg: u32) {
        self.push_str(GPR_NAMES[(reg & 31) as usize]);
    }

    #[inline]
    fn push_u64_dec(&mut self, mut v: u64) {
        let mut tmp = [0u8; 20];
        let mut pos = 20;
        loop {
            pos -= 1;
            tmp[pos] = b'0' + (v % 10) as u8;
            v /= 10;
            if v == 0 {
                break;
            }
        }
        let n = 20 - pos;
        self.buf[self.len..self.len + n].copy_from_slice(&tmp[pos..]);
        self.len += n;
    }

    #[inline]
    fn push_i64_dec(&mut self, v: i64) {
        if v < 0 {
            self.push_byte(b'-');
        }
        self.push_u64_dec(v.unsigned_abs());
    }

    #[inline]
    fn push_u64_hex(&mut self, mut v: u64) {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut tmp = [0u8; 18];
        let mut pos = 18;
        loop {
            pos -= 1;
            tmp[pos] = HEX[(v & 15) as usize];
            v >>= 4;
            if v == 0 {
                break;
            }
        }
        pos -= 2;
        tmp[pos] = b'0';
        tmp[pos + 1] = b'x';
        let n = 18 - pos;
        self.buf[self.len..self.len + n].copy_from_slice(&tmp[pos..]);
        self.len += n;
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
        let mut tmp = [0u8; 20];
        let mut pos = 20;
        loop {
            pos -= 1;
            tmp[pos] = b'0' + (v % 10) as u8;
            v /= 10;
            if v == 0 {
                break;
            }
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
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut tmp = [0u8; 18];
        let mut pos = 18;
        loop {
            pos -= 1;
            tmp[pos] = HEX[(v & 15) as usize];
            v >>= 4;
            if v == 0 {
                break;
            }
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
        const FPR_NAMES: [&str; 32] = [
            "$f0", "$f1", "$f2", "$f3", "$f4", "$f5", "$f6", "$f7", "$f8", "$f9", "$f10", "$f11",
            "$f12", "$f13", "$f14", "$f15", "$f16", "$f17", "$f18", "$f19", "$f20", "$f21", "$f22",
            "$f23", "$f24", "$f25", "$f26", "$f27", "$f28", "$f29", "$f30", "$f31",
        ];
        const FCC_NAMES: [&str; 8] = [
            "$fcc0", "$fcc1", "$fcc2", "$fcc3", "$fcc4", "$fcc5", "$fcc6", "$fcc7",
        ];
        const CC_NAMES: [&str; 8] = [
            "$cc0", "$cc1", "$cc2", "$cc3", "$cc4", "$cc5", "$cc6", "$cc7",
        ];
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
const GPR_NAMES: [&str; 32] = [
    "$0", "$1", "$2", "$3", "$4", "$5", "$6", "$7", "$8", "$9", "$10", "$11", "$12", "$13", "$14",
    "$15", "$16", "$17", "$18", "$19", "$20", "$21", "$22", "$23", "$24", "$25", "$26", "$27",
    "$28", "$29", "$30", "$31",
];

#[cfg(feature = "format")]
#[inline]
pub(crate) fn format_standard_fast(p: &Profile, ip: u64, w: u32, buf: &mut StackBuf) -> bool {
    let op = w >> 26;
    let rs = w >> 21 & 31;
    let rt = w >> 16 & 31;
    let rd = w >> 11 & 31;
    let sa = w >> 6 & 31;
    let r6 = p.options & R6 != 0;
    let next = address_ref(p, ip.wrapping_add(4));
    let rel = |bits: u32| address_ref(p, next.wrapping_add_signed(sign(w, bits) * 4));
    let write_rr = |buf: &mut StackBuf, name: &str, a: u32, b: u32| {
        buf.push_str(name);
        buf.push_byte(b' ');
        buf.push_gpr(a);
        buf.push_str(", ");
        buf.push_gpr(b);
    };
    let write_rrr = |buf: &mut StackBuf, name: &str, a: u32, b: u32, c: u32| {
        write_rr(buf, name, a, b);
        buf.push_str(", ");
        buf.push_gpr(c);
    };
    let write_mem = |buf: &mut StackBuf, name: &str, reg: u32, base: u32, disp: i64| {
        buf.push_str(name);
        buf.push_byte(b' ');
        buf.push_gpr(reg);
        buf.push_str(", ");
        buf.push_i64_dec(disp);
        buf.push_byte(b'(');
        buf.push_gpr(base);
        buf.push_byte(b')');
    };
    let write_branch_r = |buf: &mut StackBuf, name: &str, reg: u32, target: u64| {
        buf.push_str(name);
        buf.push_byte(b' ');
        buf.push_gpr(reg);
        buf.push_str(", ");
        buf.push_u64_hex(target);
    };
    let write_branch_rr = |buf: &mut StackBuf, name: &str, a: u32, b: u32, target: u64| {
        write_rr(buf, name, a, b);
        buf.push_str(", ");
        buf.push_u64_hex(target);
    };
    match op {
        0 => {
            let f = w & 63;
            match f {
                0 | 2 | 3 | 56 | 58 | 59 | 60 | 62 | 63 => {
                    let name = match f {
                        0 => "sll",
                        2 if rs == 1 => "rotr",
                        2 => "srl",
                        3 => "sra",
                        56 => "dsll",
                        58 if rs == 1 => "drotr",
                        58 => "dsrl",
                        59 => "dsra",
                        60 => "dsll32",
                        62 if rs == 1 => "drotr32",
                        62 => "dsrl32",
                        _ => "dsra32",
                    };
                    write_rr(buf, name, rd, rt);
                    buf.push_str(", ");
                    buf.push_u64_dec(u64::from(sa));
                }
                4 | 6 | 7 | 20 | 22 | 23 => {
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
                    write_rrr(buf, name, rd, rt, rs);
                }
                8 => {
                    buf.push_str(if sa == 16 { "jr.hb " } else { "jr " });
                    buf.push_gpr(rs);
                }
                9 => write_rr(buf, if sa == 16 { "jalr.hb" } else { "jalr" }, rd, rs),
                10 | 11 => write_rrr(buf, if f == 10 { "movz" } else { "movn" }, rd, rs, rt),
                12 | 13 => {
                    buf.push_str(if f == 12 { "syscall " } else { "break " });
                    buf.push_u64_dec(u64::from(w >> 6 & 0xfffff));
                }
                15 => {
                    buf.push_str("sync ");
                    buf.push_u64_dec(u64::from(sa));
                }
                16..=19 => {
                    const NAMES: [&str; 4] = ["mfhi", "mthi", "mflo", "mtlo"];
                    buf.push_str(NAMES[(f - 16) as usize]);
                    buf.push_byte(b' ');
                    buf.push_gpr(if f & 1 == 0 { rd } else { rs });
                }
                24..=31 if !r6 => {
                    const NAMES: [&str; 8] = [
                        "mult", "multu", "div", "divu", "dmult", "dmultu", "ddiv", "ddivu",
                    ];
                    write_rr(buf, NAMES[(f - 24) as usize], rs, rt);
                }
                24..=31 => {
                    const NAMES: [&str; 16] = [
                        "mul", "muh", "mulu", "muhu", "div", "mod", "divu", "modu", "dmul", "dmuh",
                        "dmulu", "dmuhu", "ddiv", "dmod", "ddivu", "dmodu",
                    ];
                    write_rrr(buf, NAMES[((f - 24) * 2 + sa - 2) as usize], rd, rs, rt);
                }
                32..=39 | 42..=47 => {
                    const NAMES: [&str; 16] = [
                        "add", "addu", "sub", "subu", "and", "or", "xor", "nor", "", "", "slt",
                        "sltu", "dadd", "daddu", "dsub", "dsubu",
                    ];
                    write_rrr(buf, NAMES[(f - 32) as usize], rd, rs, rt);
                }
                48..=52 | 54 => {
                    const NAMES: [&str; 7] = ["tge", "tgeu", "tlt", "tltu", "teq", "", "tne"];
                    write_rr(buf, NAMES[(f - 48) as usize], rs, rt);
                    buf.push_str(", ");
                    buf.push_u64_dec(u64::from(w >> 6 & 1023));
                }
                _ => return false,
            }
        }
        1 if r6 && rt == 16 => {
            buf.push_str("nal");
            let raw = w & 0xffff;
            if raw != 0 {
                buf.push_byte(b' ');
                buf.push_u64_dec(u64::from(raw));
            }
        }
        1 if r6 && rt == 17 => {
            buf.push_str("bal ");
            buf.push_u64_hex(rel(16));
        }
        1 if matches!(rt, 0..=3 | 16..=19) => {
            const NAMES: [&str; 8] = [
                "bltz", "bgez", "bltzl", "bgezl", "bltzal", "bgezal", "bltzall", "bgezall",
            ];
            write_branch_r(buf, NAMES[((rt & 3) | (rt >> 2 & 4)) as usize], rs, rel(16));
        }
        1 if !r6 && matches!(rt, 8..=12 | 14) => {
            let name = match rt {
                8 => "tgei",
                9 => "tgeiu",
                10 => "tlti",
                11 => "tltiu",
                12 => "teqi",
                _ => "tnei",
            };
            buf.push_str(name);
            buf.push_byte(b' ');
            buf.push_gpr(rs);
            buf.push_str(", ");
            buf.push_i64_dec(sign(w, 16));
        }
        2 | 3 | 29 if op != 29 || !r6 => {
            let target = (next & !0xfffffff) | u64::from(w & 0x3ffffff) << 2;
            buf.push_str(if op == 2 {
                "j "
            } else if op == 29 {
                "jalx "
            } else {
                "jal "
            });
            buf.push_u64_hex(target);
        }
        6 | 7 | 22 | 23 if r6 && rt != 0 => format_compact_fast(op, rs, rt, w, rel, buf),
        8 | 24 | 50 | 54 | 58 | 62 if r6 => format_compact_fast(op, rs, rt, w, rel, buf),
        4..=7 | 20..=23 => {
            const NAMES: [&str; 8] = [
                "beq", "bne", "blez", "bgtz", "beql", "bnel", "blezl", "bgtzl",
            ];
            let name = NAMES[((op & 3) | (op >> 2 & 4)) as usize];
            if op & 2 != 0 {
                write_branch_r(buf, name, rs, rel(16));
            } else {
                write_branch_rr(buf, name, rs, rt, rel(16));
            }
        }
        8..=14 | 24 | 25 => {
            let name = match op {
                8 => "addi",
                9 => "addiu",
                10 => "slti",
                11 => "sltiu",
                12 => "andi",
                13 => "ori",
                14 => "xori",
                24 => "daddi",
                _ => "daddiu",
            };
            write_rr(buf, name, rt, rs);
            buf.push_str(", ");
            if matches!(op, 12..=14) {
                buf.push_u64_dec(u64::from(w & 65535));
            } else {
                buf.push_i64_dec(sign(w, 16));
            }
        }
        15 if rs == 0 => {
            buf.push_str("lui ");
            buf.push_gpr(rt);
            buf.push_str(", ");
            buf.push_u64_dec(u64::from(w & 65535));
        }
        15 | 29 => {
            write_rr(buf, if op == 15 { "aui" } else { "daui" }, rt, rs);
            buf.push_str(", ");
            buf.push_u64_dec(u64::from(w & 65535));
        }
        28 if !r6 && w & 2047 == 2 => write_rrr(buf, "mul", rd, rs, rt),
        26 | 27 | 32..=46 | 48 | 52 | 55 | 56 | 60 | 63 => {
            let name = match op {
                26 => "ldl",
                27 => "ldr",
                32 => "lb",
                33 => "lh",
                34 => "lwl",
                35 => "lw",
                36 => "lbu",
                37 => "lhu",
                38 => "lwr",
                39 => "lwu",
                40 => "sb",
                41 => "sh",
                42 => "swl",
                43 => "sw",
                44 => "sdl",
                45 => "sdr",
                46 => "swr",
                48 => "ll",
                52 => "lld",
                55 => "ld",
                56 => "sc",
                60 => "scd",
                _ => "sd",
            };
            write_mem(buf, name, rt, rs, sign(w, 16));
        }
        _ => return false,
    }
    true
}

#[cfg(feature = "format")]
#[inline]
fn format_compact_fast(
    op: u32,
    rs: u32,
    rt: u32,
    w: u32,
    rel: impl Fn(u32) -> u64,
    buf: &mut StackBuf,
) {
    match op {
        50 | 58 => {
            buf.push_str(if op == 50 { "bc " } else { "balc " });
            buf.push_u64_hex(rel(26));
        }
        54 | 62 if rs == 0 => {
            buf.push_str(if op == 54 { "jic " } else { "jialc " });
            buf.push_gpr(rt);
            buf.push_str(", ");
            buf.push_i64_dec(sign(w, 16));
        }
        54 | 62 => {
            buf.push_str(if op == 54 { "beqzc " } else { "bnezc " });
            buf.push_gpr(rs);
            buf.push_str(", ");
            buf.push_u64_hex(rel(21));
        }
        8 | 24 if rs >= rt => {
            buf.push_str(if op == 8 { "bovc " } else { "bnvc " });
            buf.push_gpr(rs);
            buf.push_str(", ");
            buf.push_gpr(rt);
            buf.push_str(", ");
            buf.push_u64_hex(rel(16));
        }
        _ if rs == 0 || rs == rt => {
            let name = match (op, rs == 0) {
                (6, true) => "blezalc ",
                (6, false) => "bgezalc ",
                (7, true) => "bgtzalc ",
                (7, false) => "bltzalc ",
                (8, true) => "beqzalc ",
                (24, true) => "bnezalc ",
                (22, true) => "blezc ",
                (22, false) => "bgezc ",
                (23, true) => "bgtzc ",
                _ => "bltzc ",
            };
            buf.push_str(name);
            buf.push_gpr(rt);
            buf.push_str(", ");
            buf.push_u64_hex(rel(16));
        }
        _ => {
            let name = match op {
                6 => "bgeuc ",
                7 => "bltuc ",
                8 => "beqc ",
                22 => "bgec ",
                23 => "bltc ",
                _ => "bnec ",
            };
            buf.push_str(name);
            buf.push_gpr(rs);
            buf.push_str(", ");
            buf.push_gpr(rt);
            buf.push_str(", ");
            buf.push_u64_hex(rel(16));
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
