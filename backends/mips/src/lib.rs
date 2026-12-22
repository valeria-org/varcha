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

#[inline]
pub(crate) const fn pack_profile_slot(p: Profile, slot_desc: u8) -> u32 {
    let o = p.options;
    let opts = ((o & 0x0f) | ((o >> 5 & 0xff) << 4) | ((o >> 15 & 0x3f) << 12)) as u32;
    opts | (if p.mode == 64 { 1 << 18 } else { 0 }) | ((slot_desc as u32) << 19)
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

fn check(p: Profile, ip: u64) -> Result<()> {
    check_profile(p)?;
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
    if ip != address(p, ip) {
        return Err(Error::Range);
    }
    Ok(())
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
    check(p, ip)?;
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
/// Format an instruction using `syntax` into `out`.
#[cfg(feature = "format")]
pub fn format(
    i: &Instruction<'_>,
    syntax: varcha_core::Syntax,
    out: &mut dyn core::fmt::Write,
) -> core::fmt::Result {
    render(i, &mut varcha_core::printing::Printer::plain(out, syntax))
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
