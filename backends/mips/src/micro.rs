//! microMIPS halfword stream. A narrow form code stores its halfword in
//! bits 31..16, keeping major opcode selection identical at both lengths.
#[cfg(feature = "encode")]
use super::encoder::{r, s, signed, target, u};
use super::*;
#[cfg(feature = "info")]
mod access;
#[cfg(feature = "info")]
pub use access::{Access, effects};
mod control;
mod extra;
mod memory;
#[cfg(feature = "asm")]
pub use memory::multiple;
pub(crate) mod cop1;
mod narrow;
mod wide;

const SLOT_INFO: u64 = SLOT16 | SLOT32 | SLOT_FROM_16;

/// Length in bytes given a first halfword in architectural bit order.
pub const fn length(first: u16) -> usize {
    if matches!(first >> 10 & 7, 1..=3) {
        2
    } else {
        4
    }
}

pub(super) fn slot_state(p: Profile, origin: u64, mods: u64) -> State {
    let mut state = slot(p, origin, false);
    state.a |= (mods & SLOT_INFO) << 16;
    state
}

pub(super) fn decode(
    p: Profile,
    bytes: &[u8],
    ip: u64,
    s: State,
    final_input: bool,
) -> Result<(Instruction<'_>, State)> {
    let mut slot_mods = 0;
    if s != State::default() {
        let meta = (s.a >> 16) & SLOT_INFO;
        let branch_len = if meta & SLOT_FROM_16 != 0 { 2 } else { 4 };
        if p.options & R6 != 0
            || meta & (SLOT16 | SLOT32) == SLOT16 | SLOT32
            || s != slot_state(p, address(p, ip.wrapping_sub(branch_len)), meta)
        {
            return Err(Error::Context);
        }
        slot_mods = meta | SLOT;
    }
    let half = |a, b| {
        if p.options & BIG_ENDIAN != 0 {
            u16::from_be_bytes([a, b])
        } else {
            u16::from_le_bytes([a, b])
        }
    };
    require(bytes, 2, final_input)?;
    let first = half(bytes[0], bytes[1]);
    let len = length(first);
    if slot_mods & (if len == 2 { SLOT32 } else { SLOT16 }) != 0 {
        return Err(Error::Context);
    }
    require(bytes, len, final_input)?;
    let mut i = Instruction::new(p, ip, &bytes[..len], 0, "");
    let low = if len == 2 {
        0
    } else {
        u32::from(half(bytes[2], bytes[3]))
    };
    instruction(&mut i, u32::from(first) << 16 | low)?;
    if slot_mods != 0 && restricted(&i) {
        return Err(Error::Context);
    }
    i.modifiers |= slot_mods;
    let state = if i.modifiers & DELAYED != 0 {
        slot_state(p, ip, i.modifiers | if len == 2 { SLOT_FROM_16 } else { 0 })
    } else {
        State::default()
    };
    Ok((i, state))
}
// A pre-R6 slot cannot itself transfer control, pause, or start a
// multi-register transfer. LWM32/SWM32, LDM/SDM and pairs use POOL32B.
fn restricted(i: &Instruction<'_>) -> bool {
    i.modifiers & (DELAYED | COMPACT) != 0
        || matches!(
            i.code,
            0x45000000 | 0x45400000 | 0xe37c | 0xf37c | 0x1f37c | 0x937c
        )
        || i.code >> 26 == 8 && matches!(i.code >> 12 & 7, 1 | 4 | 5 | 7)
        || i.code == 0 && i.operands() == [Reg(0), Reg(0), Imm(5)]
}

fn instruction(i: &mut Instruction<'_>, w: u32) -> Result<()> {
    if length((w >> 16) as u16) == 2 {
        narrow::decode(i, w >> 16)
    } else if cop1::matches(i.profile, w) {
        cop1::decode(i, w)
    } else if let Some(extra) = extra::select(i.profile, w) {
        extra.decode(i, w)
    } else if memory::handles(i.profile, w) {
        memory::decode(i, w)
    } else {
        wide::decode(i, w)
    }
}

fn mem(base: u32, displacement: i64, width: u16) -> Operand<'static> {
    Mem(Memory {
        base: (base & 31) as u16,
        displacement,
        width,
        ..Memory::default()
    })
}
fn relative(i: &Instruction<'_>, value: u32, bits: u32, shift: u32) -> Operand<'static> {
    let next = i.ip.wrapping_add(i.advance);
    To(address(
        i.profile,
        next.wrapping_add_signed(sign(value, bits) << shift),
    ))
}
fn indirect(i: &mut Instruction<'_>, reg: u32, link: bool, delay: u64) {
    i.modifiers |= delay;
    i.flow = if link {
        i.modifiers |= LINK;
        Flow::Call
    } else if reg == 31 {
        Flow::Return
    } else {
        Flow::Indirect
    };
}
#[cfg(feature = "encode")]
fn displacement(
    i: &Instruction<'_>,
    o: Operand<'_>,
    base: u64,
    shift: u32,
    bits: u32,
) -> Result<u32> {
    let d = target(i.profile, o)?.wrapping_sub(base);
    let d = if i.profile.mode == 32 {
        d as i32 as i64
    } else {
        d as i64
    };
    if d & ((1 << shift) - 1) != 0 {
        return Err(Error::Alignment);
    }
    signed(d >> shift, bits)
}
#[cfg(feature = "encode")]
fn compact_reg(o: Operand<'_>) -> Result<u32> {
    match o {
        Reg(16) => Ok(0),
        Reg(17) => Ok(1),
        Reg(n @ 2..=7) => Ok(n.into()),
        _ => Err(Error::Operand),
    }
}
#[cfg(feature = "encode")]
pub(super) fn encode(i: &Instruction<'_>, ip: u64) -> Result<(u32, usize)> {
    if length((i.code >> 16) as u16) == 2 {
        Ok((narrow::encode(i, ip)?, 2))
    } else if cop1::matches(i.profile, i.code) {
        Ok((cop1::encode(i, ip)?, 4))
    } else if let Some(extra) = extra::select(i.profile, i.code) {
        Ok((extra.encode(i, ip)?, 4))
    } else if memory::handles(i.profile, i.code) {
        Ok((memory::encode(i)?, 4))
    } else {
        Ok((wide::encode(i, ip)?, 4))
    }
}

/// Construct an exact microMIPS form, detached from stream context. The fixed
/// bits come from an existing code, and all variable fields are validated.
/// A branch's pending state is produced by decoding the emitted instruction.
#[cfg(feature = "asm")]
pub fn from_code(
    p: Profile,
    ip: u64,
    code: u32,
    args: &[Operand<'_>],
) -> Result<Instruction<'static>> {
    check(p, ip)?;
    if p.options & MICROMIPS == 0 {
        return Err(Error::Profile);
    }
    if args.len() > 5 {
        return Err(Error::Operand);
    }
    let mut request = Instruction::new(p, ip, &[], code, "");
    request.operands[..args.len()].copy_from_slice(args);
    let (word, len) = encode(&request, ip)?;
    let mut i = Instruction::new(p, ip, &[], 0, "");
    i.advance = len as u64;
    instruction(&mut i, if len == 2 { word << 16 } else { word })?;
    atomic::check_encoding(&i)?;
    if i.code != code || i.operands() != args {
        return Err(Error::Operand);
    }
    Ok(i)
}

/// A short branch tests one of the compact registers, or branches unconditionally.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Branch16 {
    /// Unconditional `b16` / `bc16`.
    Always,
    /// Branch if the compact register equals zero (`beqz16` / `beqzc16`).
    Zero(u8),
    /// Branch if the compact register is nonzero (`bnez16` / `bnezc16`).
    Nonzero(u8),
}
/// Construct B16, BEQZ16 or BNEZ16 and their Release 6 compact counterparts.
#[cfg(feature = "asm")]
pub fn branch16(
    p: Profile,
    ip: u64,
    kind: Branch16,
    destination: u64,
) -> Result<Instruction<'static>> {
    let target = To(destination);
    match kind {
        Branch16::Always => from_code(p, ip, 0xcc00_0000, &[target]),
        Branch16::Zero(n) => from_code(p, ip, 0x8c00_0000, &[Reg(n.into()), target]),
        Branch16::Nonzero(n) => from_code(p, ip, 0xac00_0000, &[Reg(n.into()), target]),
    }
}
/// Construct a short load-immediate. The encodable range is -1 through 126.
#[cfg(feature = "asm")]
pub fn li16(p: Profile, ip: u64, rd: u8, value: i16) -> Result<Instruction<'static>> {
    from_code(p, ip, 0xec00_0000, &[Reg(rd.into()), Signed(value.into())])
}

/// Short integer transfer. Select an SP or GP variant explicitly to preserve
/// the encoding when several forms could represent the same address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transfer16 {
    /// Load byte unsigned (`lbu16`).
    Lbu,
    /// Load halfword unsigned (`lhu16`).
    Lhu,
    /// Load word (`lw16`).
    Lw,
    /// Store byte (`sb16`).
    Sb,
    /// Store halfword (`sh16`).
    Sh,
    /// Store word (`sw16`).
    Sw,
    /// Load word relative to `$sp` (`lw rd, off($29)`).
    LwSp,
    /// Store word relative to `$sp` (`sw rd, off($29)`).
    SwSp,
    /// Load word relative to `$gp` (`lw rd, off($28)`).
    LwGp,
}

/// Encode a short transfer using an architectural register number and a
/// byte displacement. SP and GP variants require base 29 and 28 respectively.
#[cfg(feature = "asm")]
pub fn transfer16(
    p: Profile,
    ip: u64,
    kind: Transfer16,
    rt: u8,
    base: u8,
    offset: i16,
) -> Result<Instruction<'static>> {
    let (major, width) = match kind {
        Transfer16::Lbu => (2, 8),
        Transfer16::Lhu => (10, 16),
        Transfer16::Lw => (26, 32),
        Transfer16::Sb => (34, 8),
        Transfer16::Sh => (42, 16),
        Transfer16::Sw => (58, 32),
        Transfer16::LwSp => (18, 32),
        Transfer16::SwSp => (50, 32),
        Transfer16::LwGp => (25, 32),
    };
    if base >= 32 {
        return Err(Error::Operand);
    }
    from_code(
        p,
        ip,
        major << 26,
        &[Reg(rt.into()), mem(base.into(), offset.into(), width)],
    )
}

/// Construct a short unsigned three-register add. The position of the
/// destination field changes in Release 6.
#[cfg(feature = "asm")]
pub fn addu16(p: Profile, ip: u64, rd: u8, rs: u8, rt: u8) -> Result<Instruction<'static>> {
    from_code(
        p,
        ip,
        0x0400_0000,
        &[Reg(rd.into()), Reg(rs.into()), Reg(rt.into())],
    )
}

/// Construct an unconditional 32-bit BC or BALC with a halfword-scaled
/// displacement. Both forms require Release 6.
#[cfg(feature = "asm")]
pub fn compact_branch(
    p: Profile,
    ip: u64,
    destination: u64,
    link: bool,
) -> Result<Instruction<'static>> {
    if p.options & R6 == 0 {
        return Err(Error::Unsupported);
    }
    from_code(
        p,
        ip,
        if link { 0xb400_0000 } else { 0x9400_0000 },
        &[To(destination)],
    )
}
