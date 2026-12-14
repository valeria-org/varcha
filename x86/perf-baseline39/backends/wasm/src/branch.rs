//! Structured control operands. Label depths are relative to the enclosing
//! frames, independently of function, block type and exception tag indices.
use super::*;

/// Resolve symbolic IDs in the active label stack, outermost to innermost.
/// Include the function label first. As in WAT, a nested name shadows an
/// enclosing one. A try_table resolves its catches *before* opening its label.
/// Scratch holds one u32 per target. Its contents are unspecified on error.
#[cfg(feature = "relocate")]
pub fn label_depths<'a>(
    scope: &[u32],
    targets: &[u32],
    scratch: &'a mut [u32],
) -> Result<&'a [u32]> {
    if scope.is_empty() {
        return Err(Error::Context);
    }
    let depths = scratch
        .get_mut(..targets.len())
        .ok_or(Error::Scratch(targets.len()))?;
    for (slot, id) in depths.iter_mut().zip(targets) {
        let depth = scope
            .iter()
            .rev()
            .position(|v| v == id)
            .ok_or(Error::Unbound)?;
        *slot = u32::try_from(depth).map_err(|_| Error::Overflow)?;
    }
    Ok(depths)
}

/// Apply symbolic targets in [branch_depths] order. Like [with_depths], the
/// result can borrow storage, never the temporary depth scratch or ID lists.
#[cfg(feature = "relocate")]
pub fn with_labels<'a>(
    i: &Instruction<'a>,
    scope: &[u32],
    targets: &[u32],
    scratch: &mut [u32],
    storage: &'a mut [u8],
) -> Result<Instruction<'a>> {
    with_depths(i, label_depths(scope, targets, scratch)?, storage)
}

/// Enumerate the effective label depths. A br_table ends with its default.
/// A try_table lists one depth per catch. A single branch has one depth.
/// This operation checks the wire shape, not the enclosing control stack.
pub fn branch_depths<'a>(
    i: &Instruction<'a>,
) -> Result<impl ExactSizeIterator<Item = u32> + Clone + 'a> {
    check(i.profile)?;
    let ops = i.operands();
    if i.modifiers != 0 || i.operands[ops.len()..].iter().any(|o| *o != Operand::None) {
        return Err(Error::Operand);
    }
    use Operand::{Bytes, Depth};
    let (b, count, last): (&'a [u8], usize, Option<u32>) = match (i.code, ops) {
        (12 | 13 | 0xd5 | 0xd6, [Depth(d)]) => (&[], 0, Some(*d)),
        (0xfb18 | 0xfb19, _) => {
            let gc::Immediate::Branch { depth, .. } =
                gc::lookup(i.code).ok_or(Error::Invalid)?.immediate(ops)?
            else {
                return Err(Error::Operand);
            };
            (&[], 0, Some(depth))
        }
        (14, [Bytes(b), Depth(d)]) => {
            let mut n = 0u32;
            for x in depths(b) {
                x?;
                n = n.checked_add(1).ok_or(Error::Overflow)?;
            }
            (b, n as usize, Some(*d))
        }
        (0x1f, [block, Bytes(b)]) => {
            exception::check_block(*block, i.profile)?;
            (b, exception::catches(i)?.len(), None)
        }
        _ => return Err(Error::Operand),
    };
    let len = count
        .checked_add(usize::from(last.is_some()))
        .ok_or(Error::Overflow)?;
    let mut r = Read {
        b,
        pos: 0,
        last: true,
    };
    Ok((0..len).map(move |n| {
        if let Some(default) = last {
            if n == count {
                default
            } else {
                r.index().expect("validated immutable depth vector")
            }
        } else {
            exception::Catch::read(&mut r)
                .expect("validated immutable catch vector")
                .depth()
        }
    }))
}

#[cfg(any(feature = "asm", feature = "relocate"))]
fn make_table<'a>(
    p: Profile,
    arms: &[u32],
    default: u32,
    storage: &'a mut [u8],
) -> Result<Instruction<'a>> {
    check(p)?;
    u32::try_from(arms.len()).map_err(|_| Error::Overflow)?;
    let mut tmp = [0; 5];
    let mut size = 0usize;
    for &d in arms {
        size = size
            .checked_add(module::uleb32(d as usize, &mut tmp)?.len())
            .ok_or(Error::Overflow)?;
    }
    let payload = storage.get_mut(..size).ok_or(Error::Capacity(size))?;
    let mut pos = 0;
    for &d in arms {
        let bytes = module::uleb32(d as usize, &mut tmp)?;
        payload[pos..pos + bytes.len()].copy_from_slice(bytes);
        pos += bytes.len();
    }
    checked(&instruction(
        p,
        14,
        &[Operand::Bytes(payload), Operand::Depth(default)],
    )?)
}

/// Build a br_table. Storage holds only the unsigned LEB32-encoded arms,
/// excluding the vector count and default. A short buffer is unchanged.
#[cfg(feature = "asm")]
pub fn br_table<'a>(
    p: Profile,
    arms: &[u32],
    default: u32,
    storage: &'a mut [u8],
) -> Result<Instruction<'a>> {
    make_table(p, arms, default, storage)
}

/// Replace the list returned by [branch_depths]. A br_table can change its
/// number of arms, with the final entry always the default. Preserve all
/// tag/type operands. Storage holds the new branch or catch vector only.
/// The original span is retained for layout, never for replay after edits.
#[cfg(feature = "relocate")]
pub fn with_depths<'a>(
    i: &Instruction<'a>,
    values: &[u32],
    storage: &'a mut [u8],
) -> Result<Instruction<'a>> {
    use exception::Catch;
    let mut result = checked(i)?;
    if i.code == 14 {
        let (&default, arms) = values.split_last().ok_or(Error::Operand)?;
        let mut table = make_table(i.profile, arms, default, storage)?;
        table.ip = i.ip;
        table.bytes = i.bytes;
        return Ok(table);
    }
    if branch_depths(i)?.len() != values.len() {
        return Err(Error::Operand);
    }
    match i.code {
        0x1f => {
            let clauses = exception::catches(i)?.zip(values).map(|(c, &depth)| {
                Ok(match c {
                    Catch::Tag { tag, .. } => Catch::Tag { tag, depth },
                    Catch::TagRef { tag, .. } => Catch::TagRef { tag, depth },
                    Catch::All { .. } => Catch::All { depth },
                    Catch::AllRef { .. } => Catch::AllRef { depth },
                })
            });
            result.operands[1] = Operand::Bytes(exception::payload(clauses, storage)?);
        }
        12 | 13 | 0xd5 | 0xd6 => result.operands[0] = Operand::Depth(values[0]),
        0xfb18 | 0xfb19 => result.operands[1] = Operand::Depth(values[0]),
        _ => return Err(Error::Operand),
    }
    checked(&result)
}
