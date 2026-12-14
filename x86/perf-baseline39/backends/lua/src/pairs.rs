//! Adjacent words that must be kept together in a bytecode fragment.
//!
//! The PUC Lua contracts come from the interpreter dispatch in
//! [5.1](https://www.lua.org/source/5.1/lvm.c.html),
//! [5.2](https://www.lua.org/source/5.2/lvm.c.html),
//! [5.3](https://www.lua.org/source/5.3/lvm.c.html) and
//! [5.4](https://www.lua.org/source/5.4/lvm.c.html). LuaJIT's compiler
//! [emits](https://github.com/LuaJIT/LuaJIT/blob/2a8e017ef1ece6a95b983ffca073d30609dce7c4/src/lj_parse.c#L2792-L2793)
//! iterator pairs and its [recorder](https://github.com/LuaJIT/LuaJIT/blob/2a8e017ef1ece6a95b983ffca073d30609dce7c4/src/lj_record.c#L2693-L2703)
//! relies on the relationship.
//!
//! Fragments can omit a prologue, a terminator, surrounding loop setup
//! and the endpoints of open-result chains. Use prototype checks for those,
//! branch destinations, constant kinds, 5.1 closure captures, register frame
//! bounds and other nonlocal constraints. Runtime JIT trace patches that
//! replace an iterator call with JLOOP need separate trace metadata.

use super::{
    Dialect, Extra, Kind, RAW_WORDS, arithmetic::Arithmetic, companion, decode, dialect, layout,
};
use Dialect::*;
use varcha_core::{Error, Instruction, Operand, Profile, Result, State};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Next {
    Free,
    Jump(u8),
    Skip,
    Iterator,
    Arithmetic,
    ExtraArg,
}

struct Role {
    next: Next,
    // These words cannot independently begin a fragment. A JMP can.
    follower: bool,
    grouped: bool,
}

fn role(p: Profile, d: Dialect, i: &Instruction<'_>) -> Result<Role> {
    if i.profile != p {
        return Err(Error::Profile);
    }
    let op = i.code as u8;
    let f = d.form(op).ok_or(Error::Invalid)?;
    if i.code != d.form_id(op) {
        return Err(Error::Invalid);
    }
    let raw = p.options & RAW_WORDS != 0;
    let is_extra = d.extra_code() == Some(op);
    if is_extra && !raw {
        return Err(Error::Context);
    }
    // Project the SETLIST selector from the edited operands. The other
    // payload forms depend only on the opcode.
    let selector = match (d, op) {
        (Lua51, 34) | (Lua52, 36) | (Lua53, 43) => match i.operands[2] {
            Operand::Imm(c @ 0..=511) => (c as u32) << 14,
            _ => return Err(Error::Operand),
        },
        (Lua54, 78) => match i.operands[3] {
            Operand::Imm(k @ 0..=1) => (k as u32) << 15,
            _ => return Err(Error::Operand),
        },
        _ => 0,
    };
    let extra = companion(d, op, selector);
    if raw && extra == Extra::Raw {
        // A 5.1 SETLIST block number is arbitrary data. Decoding the next
        // four bytes as an instruction is not a valid way to recover it.
        return Err(Error::Context);
    }
    let grouped = extra != Extra::None && !raw;
    if grouped {
        let slot = f.fields.into_iter().filter(|k| *k != Kind::Unused).count();
        if !matches!(
            (extra, i.operands[slot]),
            (Extra::Raw | Extra::Ax, Operand::Imm(_)) | (Extra::Constant, Operand::Index(_))
        ) {
            return Err(Error::Context);
        }
    }
    let next = match (d, op) {
        _ if raw && extra != Extra::None => Next::ExtraArg,
        (Lua51, 23..=27 | 33) => Next::Jump(22),
        (Lua52, 24..=28) => Next::Jump(23),
        (Lua53, 31..=35) => Next::Jump(30),
        (Lua54, 57..=67) => Next::Jump(56),
        (Jit21 | Jit21BitOps, 0..=15) => Next::Jump(88),
        (Lua51, 2) | (Lua52 | Lua53, 3) if i.operands[2] != Operand::Imm(0) => Next::Skip,
        (Lua54, 6) => Next::Skip,
        (Lua52, 34) | (Lua53, 41) | (Lua54, 76) | (Jit21 | Jit21BitOps, 69 | 70) => Next::Iterator,
        (Lua54, 21..=45) => Next::Arithmetic,
        _ => Next::Free,
    };
    let follower = is_extra
        || matches!(
            (d, op),
            (Lua52, 35) | (Lua53, 42) | (Lua54, 46..=48 | 77) | (Jit21 | Jit21BitOps, 82..=84)
        );
    let bindings = d == Lua51 && op == 36 && matches!(i.operands[2], Operand::Bytes(_));
    Ok(Role {
        next,
        follower,
        grouped: grouped || bindings,
    })
}

// Only the arithmetic ABC(k) fields are needed here. Work without the encode
// feature, preserve edits and handle owned instructions that have no bytes.
// Arithmetic::decode supplies the event, flip and signed-immediate rules.
fn arithmetic_word(i: &Instruction<'_>) -> Result<[u8; 4]> {
    let op = i.code as u8;
    let f = Lua54.form(op).ok_or(Error::Invalid)?;
    let mut word = u32::from(op);
    for ((field, kind), operand) in layout(Lua54, f.shape)
        .into_iter()
        .zip(f.fields)
        .zip(i.operands)
    {
        let n = match (kind, operand) {
            (Kind::Unused, _) => continue,
            (Kind::Destination | Kind::Register, Operand::Reg(r)) => u32::from(r),
            (Kind::Constant, Operand::Index(k)) => k,
            (Kind::Literal, Operand::Imm(n)) => u32::try_from(n).map_err(|_| Error::Range)?,
            (Kind::Signed, Operand::Signed(n)) => {
                let v = n.checked_add(field.bias()).ok_or(Error::Range)?;
                u32::try_from(v).map_err(|_| Error::Range)?
            }
            _ => return Err(Error::Operand),
        };
        if n > field.mask() {
            return Err(Error::Range);
        }
        word |= n << field.0;
    }
    Ok(word.to_le_bytes())
}

fn iterator(d: Dialect, left: &Instruction<'_>, right: &Instruction<'_>) -> bool {
    let (Operand::Reg(base @ 0..=255), Operand::Imm(count @ 1..=255)) =
        (left.operands[0], left.operands[1])
    else {
        return false;
    };
    let tail = right.code as u8;
    if d.jit() {
        // B is results + 1 and C is two arguments + 1. ITERN reads the
        // following ITERL displacement directly. Only ITERC can be paired
        // with a patched loop end (IITERL or JITERL).
        return base >= 3
            && count >= 2
            && left.operands[2] == Operand::Imm(3)
            && right.operands[0] == Operand::Reg(base)
            && match left.code as u8 {
                69 => matches!(tail, 82..=84),
                70 => count <= 3 && tail == 82,
                _ => false,
            };
    }
    let control = if d == Lua54 { base } else { base + 2 };
    tail == left.code as u8 + 1 && control <= 255 && right.operands[0] == Operand::Reg(control)
}

/// Check one boundary in a sequence of decoded or assembled records.
///
/// Call on `(None, first)`, every consecutive pair, and `(last, None)`.
/// The empty boundary is valid. `Ok(true)` joins two words that must stay
/// adjacent. `Ok(false)` permits a cut under these local rules. A missing
/// or incompatible fixed partner yields [Error::Context]. Profiles and form
/// IDs are checked. IPs, source bytes and cached mnemonic text are ignored.
/// The caller is responsible for normal operand and encoding validation.
///
/// Tests require a following JMP. LOADBOOL with C set and LFALSESKIP
/// require one skippable word, which need not have a particular opcode.
/// Iterator calls require matching loop steps. Lua 5.4 arithmetic requires
/// a matching MMBIN, MMBINI or MMBINK, checked in both directions. Grouped
/// payloads stay inside their instruction. With [RAW_WORDS], EXTRAARG is
/// checked as a separate partner. For a 5.1 SETLIST with C zero use grouped
/// records or [check_stream], as the raw payload has no opcode.
pub fn check(
    p: Profile,
    left: Option<&Instruction<'_>>,
    right: Option<&Instruction<'_>>,
) -> Result<bool> {
    let d = dialect(p)?;
    let next = match left {
        Some(i) => role(p, d, i)?.next,
        None => Next::Free,
    };
    let Some(right) = right else {
        return if next == Next::Free {
            Ok(false)
        } else {
            Err(Error::Context)
        };
    };
    let r = role(p, d, right)?;
    let op = right.code as u8;
    let Some(left) = left.filter(|_| next != Next::Free) else {
        return if r.follower {
            Err(Error::Context)
        } else {
            Ok(false)
        };
    };
    let valid = match next {
        Next::Free => unreachable!(),
        Next::Jump(jump) => {
            op == jump
                && (d != Lua51
                    || left.code as u8 != 33
                    || matches!(left.operands[1], Operand::Imm(1..=255)))
        }
        // Skipping a group head would land on a private follower.
        Next::Skip => {
            !r.follower
                && !r.grouped
                && !matches!(r.next, Next::ExtraArg | Next::Arithmetic | Next::Iterator)
        }
        Next::Iterator => iterator(d, left, right),
        Next::ExtraArg => d.extra_code() == Some(op),
        Next::Arithmetic => {
            if !matches!(op, 46..=48) {
                return Err(Error::Context);
            }
            let mut pair = [0; 8];
            pair[..4].copy_from_slice(&arithmetic_word(left)?);
            pair[4..].copy_from_slice(&arithmetic_word(right)?);
            Arithmetic::decode(Lua54.profile(), &pair, true)?;
            true
        }
    };
    if valid { Ok(true) } else { Err(Error::Context) }
}

/// Check a direct branch into a typed fragment after [check] has validated
/// adjacency. An EXTRAARG, arithmetic fallback or iterator continuation
/// requires its producer. A JMP after a Lua 5.1 iterator or LuaJIT test
/// is private as in the prototype validators. The word following a simple
/// skip can be a legitimate destination, for example LOADTRUE in Lua 5.4.
/// The caller still needs prototype context for the dynamic top and frame.
pub fn check_entry(
    p: Profile,
    previous: Option<&Instruction<'_>>,
    i: &Instruction<'_>,
) -> Result<()> {
    let d = dialect(p)?;
    if role(p, d, i)?.follower
        || previous.is_some_and(|prev| {
            matches!(
                (d, prev.code as u8, i.code as u8),
                (Lua51, 33, 22) | (Jit21 | Jit21BitOps, 0..=15, 88)
            )
        })
    {
        return Err(Error::Context);
    }
    Ok(())
}

/// Validate a complete fragment including its two ends and any proposed
/// cuts. Cuts are byte offsets from the start of `bytes` in any order.
/// Duplicates, zero and the end are allowed. A cut inside a grouped record
/// or between fixed partners returns [Error::Context]. Under [RAW_WORDS]
/// the 5.1 SETLIST data word is still treated as opaque. Other decode
/// errors, including truncation of a grouped payload, are propagated.
pub fn check_stream(p: Profile, bytes: &[u8], ip: u64, cuts: &[usize]) -> Result<()> {
    let d = dialect(p)?;
    for &cut in cuts {
        if cut > bytes.len() {
            return Err(Error::Range);
        }
        if cut % 4 != 0 {
            return Err(Error::Alignment);
        }
    }
    let p = if d == Lua51 {
        p.with_options(p.options & !RAW_WORDS)
    } else {
        p
    };
    let mut offset = 0;
    let mut previous = None;
    while offset < bytes.len() {
        let (i, _) = decode(
            p,
            &bytes[offset..],
            p.next_ip(ip, offset as u64),
            State::default(),
            true,
        )?;
        if check(p, previous.as_ref(), Some(&i))? && cuts.contains(&offset) {
            return Err(Error::Context);
        }
        let end = offset + i.bytes.len();
        if end > offset + 4 && cuts.iter().any(|&cut| offset < cut && cut < end) {
            return Err(Error::Context);
        }
        previous = Some(i);
        offset = end;
    }
    check(p, previous.as_ref(), None)?;
    Ok(())
}
