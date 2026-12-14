//! Knights Corner masked memory data. See Intel 327364-001, ch. 2 and 6.
use super::*;

/// Additional input needed by a particular Knights Corner memory operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MvexMemoryContext {
    /// Linear stream start, including the segment base. For high pack and
    /// unpack instructions this is the nominal origin, already adjusted by -64.
    StreamOrigin(u64),
    /// Original VPERMD index register, low dword first. Each low nibble
    /// selects one dword from the memory operand.
    PermuteIndices([u32; 16]),
    /// Observed mask after one successful gather or scatter invocation.
    /// No assumption is made about the implementation's selected subset.
    RemainingMask(u16),
}

/// Resolve an MVEX operation with a supplied stream address, permutation
/// vector or observed result mask. See [masked_memory_use] for the bit mapping.
/// Supplying a context for another form returns [Error::Operand].
pub fn mvex_masked_memory_use(
    i: &Instruction<'_>,
    mask: u64,
    context: &MvexMemoryContext,
) -> Result<MaskedMemoryUse> {
    resolve(i, mask, Some(context))
}

fn immediate(i: &Instruction<'_>) -> Result<u64> {
    match i.operands().last() {
        Some(Operand::Imm(n @ 0..=255)) => Ok(*n),
        _ => Err(Error::Operand),
    }
}

// Initialization and any subsequent invocation are separate operations.
// The least significant requested bit must be cleared on normal completion.
fn completed(request: u64, context: Option<&MvexMemoryContext>) -> Result<u64> {
    let remaining = match context {
        Some(MvexMemoryContext::RemainingMask(k)) => u64::from(*k),
        None if request.count_ones() <= 1 => 0,
        None => return Err(Error::Context),
        _ => return Err(Error::Operand),
    };
    let first = request.isolate_lowest_one();
    if remaining & (!request | first) != 0 {
        return Err(Error::Operand);
    }
    Ok(request & !remaining)
}

fn stream(request: u64, bits: u8, high: bool, context: Option<&MvexMemoryContext>) -> Result<u64> {
    let origin = match context {
        Some(MvexMemoryContext::StreamOrigin(address)) => *address,
        None if request == 0 => return Ok(0),
        None => return Err(Error::Context),
        _ => return Err(Error::Operand),
    };
    let size = u64::from(bits / 8);
    if origin & (size - 1) != 0 {
        return Err(Error::Alignment);
    }
    // Only selected lanes advance the stream. The high and low forms
    // use the same origin and disjoint parts of this contiguous prefix.
    let prefix = low(request.count_ones() as u16);
    let first = low(((64 - (origin & 63)) / size) as u16);
    Ok(prefix & if high { !first } else { first })
}

fn permute(request: u64, context: Option<&MvexMemoryContext>) -> Result<u64> {
    let indices = match context {
        Some(MvexMemoryContext::PermuteIndices(indices)) => indices,
        None if request == 0 => return Ok(0),
        None => return Err(Error::Context),
        _ => return Err(Error::Operand),
    };
    let mut selected = 0;
    for (n, index) in indices.iter().enumerate() {
        if request & (1 << n) != 0 {
            selected |= 1 << (index & 15);
        }
    }
    Ok(selected)
}

pub(super) fn elements(
    i: &Instruction<'_>,
    k: KncForm,
    lanes: u16,
    m: MemoryUse,
    mask: u64,
    context: Option<&MvexMemoryContext>,
) -> Result<(u8, u64)> {
    let bits = match mvex_options(i).ok_or(Error::Operand)?.transform {
        MvexTransform::Memory(Conversion::Uint8 | Conversion::Sint8) => 8,
        MvexTransform::Memory(Conversion::Float16 | Conversion::Uint16 | Conversion::Sint16) => 16,
        _ if k.wide_element() => 64,
        _ => 32,
    };
    let name = k.mnemonic();
    let selected = mask & low(lanes);
    if m.vsib_bits != 0 {
        return Ok((bits, completed(selected, context)?));
    }
    if let Some(high) = mvex_stream_high(name) {
        return Ok((bits, stream(selected, bits, high, context)?));
    }
    if name == "vpermd" {
        return Ok((bits, permute(selected, context)?));
    }
    if context.is_some() {
        return Err(Error::Operand);
    }
    // Map destination mask bits back onto the contributing source lanes.
    let source = match name {
        "valignd" => selected << (immediate(i)? & 15) & 0xffff,
        "vpshufd" | "vpermf32x4" => {
            let imm = immediate(i)?;
            let mut active = 0;
            for n in 0..16 {
                if selected & (1 << n) != 0 {
                    let lane = if name == "vpshufd" {
                        (n & !3) | ((imm >> (2 * (n & 3))) & 3)
                    } else {
                        (n & 3) | (((imm >> (2 * (n >> 2))) & 3) << 2)
                    };
                    active |= 1 << lane;
                }
            }
            active
        }
        // Every participating four-lane group needs its scale and bias.
        "vfmadd233ps" | "vpmadd233d" => {
            let mut active = 0;
            for n in (0..16).step_by(4) {
                if (selected >> n) & 15 != 0 {
                    active |= 3 << n;
                }
            }
            active
        }
        _ => selected,
    };
    // A one- or four-element tuple is repeated to the destination length.
    let count = m.memory.width / u16::from(bits);
    if count == 0 || count > lanes {
        return Err(Error::Operand);
    }
    let mut active = 0;
    for group in 0..lanes / count {
        active |= (source >> (group * count)) & low(count);
    }
    Ok((bits, active))
}
