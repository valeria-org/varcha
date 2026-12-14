//! x87 control word, tag word and exception status, beside the condition
//! codes of `x87_condition` and the TOP movement of `x87_stack`.
use super::*;

/// Nominal x87 state uses on successful execution. `None` in a field means
/// no use. TOP and C0–C3 have their own queries. See EFFECTS.md.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct X87State {
    /// FCW: exception masks and, for rounding forms, RC and PC. Written by
    /// FLDCW, FNINIT, FLDENV and FRSTOR, read by the stores of the word.
    pub control: Option<Access>,
    /// FTW changes beyond the tag of a pushed or popped register, which
    /// `x87_stack` implies. MMX forms mark every tag valid, EMMS empty.
    pub tags: Option<Access>,
    /// FSW exception flags (IE, DE, ZE, OE, UE, PE, SF, ES). A possible
    /// exception is a conditional write.
    pub status: Option<Access>,
    /// An MMX form sets TOP to zero.
    pub top_reset: bool,
}

fn name(i: &Instruction<'_>) -> Option<&'static str> {
    forms::form(
        forms::key(i.code),
        ((i.code >> 10) & 15) as u8,
        forms::from_size_tag(((i.code >> 14) & 15) as u8),
        address_bits(i.profile, i.modifiers),
        i.modifiers,
        ((i.code >> 27) & 7) as u8,
    )
    .ok()
    .map(|f| f.name)
}

/// x87 state uses of an x87, MMX, 3DNow! or state-save form, otherwise
/// `None`. Historical and Cyrix x87 forms without a classified condition
/// also return `None`; `audit` reports them as unknown.
pub fn x87_state(i: &Instruction<'_>) -> Option<X87State> {
    use Access::*;
    if i.profile.target != Target::X86 {
        return None;
    }
    let name = name(i)?;
    let all = |a| {
        Some(X87State {
            control: Some(a),
            tags: Some(a),
            status: Some(a),
            top_reset: false,
        })
    };
    match name {
        "fxsave" | "fxsave64" => return all(Read),
        "fxrstor" | "fxrstor64" => return all(Write),
        "emms" | "femms" => {
            return Some(X87State {
                tags: Some(Write),
                ..X87State::default()
            });
        }
        _ if state_op(i).is_some() => {
            // The XSAVE state mask selects the x87 component.
            return match name.strip_prefix('x') {
                Some(s) if s.starts_with("save") => all(ConditionalRead),
                Some(s) if s.starts_with("rstor") => all(ConditionalWrite),
                _ => None,
            };
        }
        _ => {}
    }
    let mmx = i.operands().iter().any(
        |o| matches!(*o, Operand::Reg(id) if Register::from_id(id).is_ok_and(Register::is_mm)),
    );
    if mmx && !x87::is_opcode(forms::key(i.code)) {
        return Some(X87State {
            tags: Some(Write),
            top_reset: true,
            ..X87State::default()
        });
    }
    // The condition-code classification identifies the documented forms.
    x87_condition(i)?;
    let mut s = X87State::default();
    match name {
        "wait" => s.status = Some(Read),
        "fninit" => return all(Write),
        "fnsave" => return all(ReadWrite),
        "frstor" | "fldenv" => return all(Write),
        "fnstenv" => {
            // FNSTENV masks all exceptions after storing the environment.
            s.control = Some(ReadWrite);
            s.tags = Some(Read);
            s.status = Some(Read);
        }
        "fnstsw" => s.status = Some(Read),
        "fnstcw" => s.control = Some(Read),
        "fldcw" => s.control = Some(Write),
        "fnclex" => s.status = Some(Write),
        "ffree" | "ffreep" => s.tags = Some(Write),
        // No floating-point exceptions.
        "fnop" | "fincstp" | "fdecstp" | "fxam" => {}
        _ => {
            s.control = Some(Read);
            s.status = Some(ConditionalWrite);
        }
    }
    Some(s)
}
