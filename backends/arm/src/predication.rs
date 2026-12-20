//! Sequential Thumb IT and MVE VPT / VPST state. A state represents the
//! beginning of one instruction. It does not contain dynamic flag values,
//! per-beat exception state or the predicate bits in VPR.P0.
use super::*;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
/// Thumb predication block or slot classification.
pub enum Kind {
    /// Scalar `IT` block header.
    It = 1,
    /// MVE `VPT` block header.
    Vpt,
    /// MVE `VPST` block header.
    Vpst,
    /// Instruction predicated by an active `IT` block.
    Scalar,
    /// Instruction predicated by an active `VPT`/`VPST` block.
    Vector,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
/// Predication state transition for one Thumb instruction.
pub struct Info {
    /// Predication role of the instruction.
    pub kind: Kind,
    /// Incoming state, empty for an introducer.
    pub before: State,
    /// State to pass when decoding the next instruction.
    pub after: State,
    /// Number of predicated instructions remaining after this instruction.
    pub slots_after: u8,
    /// First condition for IT, effective condition for a scalar slot.
    /// BKPT executes without a condition even when inside IT.
    pub condition: Option<u8>,
    /// Decorator for a vector slot. Individual IT slots only carry the
    /// effective condition, so their original Then/Else spelling is unknown.
    pub vector_then: Option<bool>,
    /// VPTAdvance inverts P0 after a nonfinal slot whose mask shifts out 1.
    /// Other explicit writes are reported separately by mve::info.
    pub invert_p0: bool,
}

pub(crate) fn valid_it(cc: u64, mask: u64) -> bool {
    (1..=15).contains(&mask) && (cc < 14 || cc == 14 && mask.is_power_of_two())
}

pub(crate) fn validate_state(p: Profile, s: State) -> Result<()> {
    // Else is only reachable after shifting a nonfinal VPT mask at
    // least once. A four-slot mask always starts in Then.
    if s.a != 0 && (s.b != 0 || thumb16::baseline(p) || !valid_it(s.a >> 4, s.a & 15))
        || s.b != 0 && (p.options & MVE == 0 || s.b > 31 || s.b & 15 == 0 || s.b & 17 == 17)
    {
        return Err(Error::Context);
    }
    Ok(())
}

pub(crate) fn invert_p0(before: u8) -> bool {
    before & 15 > 8
}

/// Inspect a decoded or constructed IT, VPT or VPST head or member.
/// Ordinary instructions, including branches with their own encoded
/// predicate, have no incoming group state and return None.
pub fn info(i: &Instruction<'_>) -> Option<Info> {
    if i.profile.target != Target::Arm || i.profile.mode != 16 {
        return None;
    }
    let before = predicate_state(i);
    validate_state(i.profile, before).ok()?;
    let (kind, condition, after) = if i.code == 0xbf01 {
        let [Imm(cc), Imm(mask)] = *i.operands() else {
            return None;
        };
        if !valid_it(cc, mask) || before != State::default() || thumb16::baseline(i.profile) {
            return None;
        }
        (
            Kind::It,
            Some(cc as u8),
            State {
                a: cc << 4 | mask,
                b: 0,
            },
        )
    } else if mve::starts_group(i) {
        if before != State::default() {
            return None;
        }
        let kind = if i.code == mve::VPST {
            Kind::Vpst
        } else {
            Kind::Vpt
        };
        let b = u64::from(mve::info(i)?.mask_after);
        (kind, None, State { a: 0, b })
    } else if before.a != 0 && i.modifiers & IN_VPT == 0 {
        let cc = (i.code != 0xbe00).then_some((before.a >> 4) as u8);
        if cc != condition(i) {
            return None;
        }
        let a = u64::from(arm32::advance_it(before.a as u32));
        (Kind::Scalar, cc, State { a, b: 0 })
    } else if before.b != 0 {
        let b = u64::from(arm32::advance_vpt(before.b as u32));
        (Kind::Vector, None, State { a: 0, b })
    } else {
        return None;
    };
    let mask = (after.a | after.b) & 15;
    Some(Info {
        kind,
        before,
        after,
        slots_after: if mask == 0 {
            0
        } else {
            4 - mask.trailing_zeros() as u8
        },
        condition,
        vector_then: vector_then(i),
        invert_p0: invert_p0(before.b as u8),
    })
}

/// Assemble a checked IT introducer. The low four bits are the architectural
/// mask. A one-slot group uses 8. The result includes the first slot's state.
#[cfg(feature = "asm")]
pub fn it(p: Profile, ip: u64, cc: Condition32, mask: u8) -> Result<(Instruction<'static>, State)> {
    if !valid_it(cc as u64, mask.into()) {
        return Err(Error::Operand);
    }
    thumb16::Op::It.assemble(
        p,
        ip,
        Condition32::Al,
        State::default(),
        &[Imm(cc as u64), Imm(mask.into())],
    )
}

/// Assemble a checked VPST. Zero is reserved for the distinct VPNOT form.
#[cfg(feature = "asm")]
pub fn vpst(p: Profile, ip: u64, mask: u8) -> Result<(Instruction<'static>, State)> {
    mve::Op::from_code(mve::VPST)
        .ok_or(Error::Unsupported)?
        .assemble(p, ip, State::default(), &[Imm(mask.into())])
}

/// Reinterpret the same checked Thumb encoding under a supplied incoming
/// state. Recomputes flags, merging reads, mnemonic and control flow.
/// Prefixes must be rebuilt separately. Original source bytes and IP, when
/// present, are retained for grouped relocation. Do not mix the old members
/// with a replacement head without validating their incoming states.
#[cfg(feature = "asm")]
pub fn with_state<'a>(i: &Instruction<'a>, state: State) -> Result<(Instruction<'a>, State)> {
    if i.profile.target != Target::Arm || i.profile.mode != 16 {
        return Err(Error::Profile);
    }
    if i.code == 0xbf01 || mve::starts_group(i) {
        return Err(Error::Context);
    }
    let n = encode(i, i.ip, &mut [0; 4])?;
    let (w, _) = arm32::encode_thumb(i, i.ip)?;
    let mut rebuilt = Instruction::new(i.profile, i.ip, i.bytes, 0, "");
    let next = arm32::thumb(&mut rebuilt, w, state)?;
    if !rebuilt.available {
        return Err(Error::Profile);
    }
    if rebuilt.code != i.code || rebuilt.operands != i.operands {
        return Err(Error::Operand);
    }
    rebuilt.advance = n as u64;
    Ok((rebuilt, next))
}
