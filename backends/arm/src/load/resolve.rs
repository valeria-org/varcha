//! Nominal addresses for single-base and literal A64 transfers.
use super::*;

/// First byte addressed by the transfer and, for pre/post-indexed
/// operations, the architectural base register ID and value written back.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ResolvedAddress {
    /// Byte address of the first byte accessed.
    pub address: u64,
    /// For pre-index and post-index forms, the base register ID and the value written back.
    pub writeback: Option<(u16, u64)>,
}

/// Evaluate a decoded or checked [Op], fixed-width FP/SIMD, ordered,
/// atomic or LSUI transfer with pre-instruction register values.
/// Supply the raw Xn or SP base and the raw offset register, when needed.
/// W indices use the low 32 bits. ZR, PC literals and immediate offsets
/// need no corresponding input. An index that aliases the base can reuse
/// its value. Missing or contradictory inputs return [Error::Context].
///
/// A pair, structure or LS64 transfer returns its starting address. Hints report the
/// nominal address, with no promise of a memory transaction. RPRFM without
/// the extension has no address dependency and returns [Error::Unsupported].
/// Constrained overlaps and disabled operations return [Error::Profile].
/// Authenticated loads are outside this API and return [Error::Unsupported].
/// No memory, alignment, tag or access checks run.
pub fn resolve_address(
    i: &Instruction<'_>,
    base: Option<u64>,
    index: Option<u64>,
) -> Result<ResolvedAddress> {
    let (fp, extension) = if let Some(op) = Op::of(i) {
        if !i.available || !op.enabled(i.profile) || integer_overlap(i) {
            return Err(Error::Profile);
        }
        if op == Op::RPRFM && i.profile.extensions & ext::RPRFM == 0 {
            return Err(Error::Unsupported);
        }
        (false, false)
    } else if a64::fp_transfer(i) {
        if !i.available
            || i.profile.options & NO_FP != 0
            || a64::fp_structure(i.code) && i.profile.options & NO_ASIMD != 0
            || fp_overlap(i)
        {
            return Err(Error::Profile);
        }
        (true, false)
    } else {
        let access = additional::query(i).ok_or(Error::Unsupported)?;
        if !i.available || !access.enabled || access.effects.constrained {
            return Err(Error::Profile);
        }
        (false, true)
    };
    let structure = fp && a64::fp_structure(i.code);
    // Exclusive pair stores have three registers before the memory, CASP
    // has four. Both normal and ordered lane transfers end with a lane.
    let m = match i.operands() {
        [_, Mem(m)] | [_, _, Mem(m)] => *m,
        [_, _, _, Mem(m)] | [_, _, _, _, Mem(m)] if extension => *m,
        [_, _, Mem(m), Imm(_)] if structure || extension => *m,
        _ => return Err(Error::Operand),
    };
    if matches!(i.code & 0x3f00_0000, 0x1800_0000 | 0x1c00_0000) {
        if m.base != PC || m.index != 0 || m.displacement != 0 {
            return Err(Error::Operand);
        }
        return Ok(ResolvedAddress {
            address: m.target.ok_or(Error::Operand)?,
            writeback: None,
        });
    }
    if !matches!(m.base, 32..=62 | SP) || m.target.is_some() {
        return Err(Error::Operand);
    }
    let base_value = base.ok_or(Error::Context)?;
    // W0 has register ID zero. The fixed form, not a nonzero index
    // number, tells us when the offset register is present.
    let offset = if i.modifiers & INDEXED != 0 {
        let w = i.code;
        // Structure post-increments always use an unscaled X register.
        // Field 31 names the immediate form and cannot stand for XZR here.
        let option = if structure { 3 } else { w >> 13 & 7 };
        let word = option & 1 == 0;
        let scale = if structure || w & (1 << 12) == 0 {
            1
        } else if fp {
            1 << a64::fp_size(w)?
        } else {
            1 << (w >> 30)
        };
        if (word && m.index > WZR)
            || (!word && !(32..=XZR).contains(&m.index))
            || structure && m.index == XZR
            || m.scale != scale
            || m.displacement != 0
        {
            return Err(Error::Operand);
        }
        let extend = |raw: u64| match option {
            2 => u64::from(raw as u32),
            6 => raw as i32 as u64,
            // LSL and SXTX use the full two's-complement bit pattern.
            _ => raw,
        };
        let value = if matches!(m.index, WZR | XZR) {
            0
        } else if (m.index | 32) == m.base {
            let from_base = extend(base_value);
            if index.is_some_and(|x| extend(x) != from_base) {
                return Err(Error::Context);
            }
            from_base
        } else {
            extend(index.ok_or(Error::Context)?)
        };
        value.wrapping_mul(u64::from(scale))
    } else {
        if m.index != 0 {
            return Err(Error::Operand);
        }
        m.displacement as u64
    };
    let adjusted = base_value.wrapping_add(offset);
    Ok(ResolvedAddress {
        address: if i.modifiers & POST_INDEX != 0 {
            base_value
        } else {
            adjusted
        },
        writeback: (i.modifiers & WRITEBACK != 0).then_some((m.base, adjusted)),
    })
}
