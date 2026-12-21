//! An unmapped address may become an interior address after placement. Check
//! the final typed spans as well as the original spans checked by resolve().
//! Opaque data, padding, fragment ends and external addresses remain untyped.
use super::*;

fn entry(blocks: &[Block<'_>], map: &[Mapping], target: u64) -> Result<()> {
    for point in map {
        if target < point.ip || target - point.ip >= point.len as u64 {
            continue;
        }
        let items = blocks[point.block].statements;
        let Some(_instruction) = items[point.index].instruction() else {
            return Ok(());
        };
        if target != point.ip {
            return Err(Error::Context);
        }
        #[cfg(feature = "wip-lua")]
        if _instruction.profile.target == Target::Lua {
            let previous = point
                .index
                .checked_sub(1)
                .and_then(|n| items[n].instruction());
            lua::pairs::check_entry(_instruction.profile, previous.as_ref(), &_instruction)?;
        }
        return Ok(());
    }
    Ok(())
}

pub(super) fn validate(blocks: &[Block<'_>], map: &[Mapping], symbols: &[Symbol]) -> Outcome<()> {
    for (statement, point) in map.iter().enumerate() {
        let s = blocks[point.block].statements[point.index];
        let Some(i) = s.instruction() else {
            continue;
        };
        // The facade enforces a single ISA and VM dialect throughout.
        let vm = i.profile.target == Target::Cil;
        #[cfg(feature = "wip-cpython")]
        let vm = vm || i.profile.target == Target::CPython;
        #[cfg(feature = "wip-lua")]
        let vm = vm || i.profile.target == Target::Lua;
        if !vm {
            break;
        }
        let fail = |reason| Failure { statement, reason };
        // A decoded operand uses the old address space. Constructed targets
        // and explicit bindings already use output coordinates.
        let resolve = |address| {
            if point.source.is_some() {
                varcha_layout::resolve(map, address)
            } else {
                Ok(address)
            }
        };
        #[cfg(feature = "cil")]
        if i.profile.target == Target::Cil && i.code == 0x45 {
            // The CIL backend computes the signed offsets relative to the
            // complete table end with wrapping 64-bit arithmetic.
            for target in cil::switch_targets(&i).map_err(fail)? {
                entry(blocks, map, resolve(target).map_err(fail)?).map_err(fail)?;
            }
            continue;
        }
        for (index, operand) in i.operands().iter().enumerate() {
            let Operand::Target(old) = *operand else {
                continue;
            };
            let target = match s {
                Statement::Reference(_, slot, label) if slot == index => {
                    varcha_layout::lookup_label(map, symbols, label).map_err(fail)?
                }
                _ => resolve(old).map_err(fail)?,
            };
            entry(blocks, map, target).map_err(fail)?;
        }
    }
    Ok(())
}
