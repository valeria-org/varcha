//! Logical data elements used by selected writemasks. See USAGE.md.
use super::*;

mod mvex;
pub use mvex::{MvexMemoryContext, mvex_masked_memory_use};

/// A mask-dependent subset of the nominal memory expression returned by
/// [usage]. The expression retains its conditional access and operand width.
/// This is a data-dependency query, with no prediction of faults, alignment
/// checks, retry state, bus transactions or the order of scattered writes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MaskedMemoryUse {
    /// The nominal memory use, as [usage] reports it.
    pub memory: MemoryUse,
    /// Size of one memory element, in bits.
    pub element_bits: u8,
    /// Bit j is set for a participating memory element. For a VSIB operand
    /// j is the index lane to pass to [MemoryUse::virtual_address]. Otherwise
    /// evaluate the base with element zero. Element j is at byte offset
    /// j * element_bits / 8. Broadcast inputs appear just once.
    pub active: u64,
}

pub(super) fn vector_mask(name: &str, op: u16) -> bool {
    matches!(op, 0x790..=0x793)
        || matches!(
            name,
            "maskmovq"
                | "maskmovdqu"
                | "vmaskmovdqu"
                | "vmaskmovps"
                | "vmaskmovpd"
                | "vpmaskmovd"
                | "vpmaskmovq"
        )
}

fn low(n: u16) -> u64 {
    if n >= 64 { u64::MAX } else { (1u64 << n) - 1 }
}

// Most forms consume one memory element per selected destination. A scalar
// broadcast reuses element zero, even when only a high lane is selected.
fn elements(f: forms::Form, m: MemoryUse, mask: u64, broadcast: bool) -> Result<(u8, u64)> {
    let vl = u16::from(f.size) * 8;
    let bits = m.memory.width;
    let lane = |size| {
        if broadcast {
            (size as u8, u64::from(mask & low(vl / size) != 0))
        } else {
            (size as u8, mask & low(bits / size))
        }
    };
    Ok(match f.name {
        // The encoded length is the larger of the index and data vectors.
        // A physical XMM may hold unused high index or mask lanes.
        _ if m.vsib_bits != 0 => {
            let count = vl / bits.max(u16::from(m.vsib_bits));
            (bits as u8, mask & low(count))
        }
        "maskmovq" | "maskmovdqu" | "vmaskmovdqu" | "vmovdqu8" | "vpopcntb" | "vgf2p8mulb"
        | "vpshufbitqmb" => lane(8),
        "vmovdqu16" | "vmovsh" | "vpopcntw" | "vpshldw" | "vpshldvw" | "vpshrdw" | "vpshrdvw"
        | "vaddph" | "vsubph" | "vmulph" | "vdivph" | "vmaxph" | "vminph" | "vsqrtph" => lane(16),
        // A complex FP16 number or a dot product group consumes one dword.
        // VCVTNE2PS2BF16 takes only the low half of its result from memory.
        "vmaskmovps" | "vpmaskmovd" | "vmovdqa32" | "vmovdqu32" | "vmovss" | "vmovaps"
        | "vmovups" | "vpopcntd" | "vpshldd" | "vpshldvd" | "vpshrdd" | "vpshrdvd" | "vaddps"
        | "vsubps" | "vmulps" | "vdivps" | "vmaxps" | "vminps" | "vsqrtps" | "vfixupimmps"
        | "vrangeps" | "vpdpbusd" | "vpdpbusds" | "vpdpwssd" | "vpdpwssds" | "vdpbf16ps"
        | "vfcmaddcph" | "vfmaddcph" | "vfcmulcph" | "vfmulcph" | "vcvtne2ps2bf16" => lane(32),
        "vmaskmovpd" | "vpmaskmovq" | "vmovdqa64" | "vmovdqu64" | "vmovsd" | "vmovapd"
        | "vmovupd" | "vpopcntq" | "vpshldq" | "vpshldvq" | "vpshrdq" | "vpshrdvq" | "vaddpd"
        | "vsubpd" | "vmulpd" | "vdivpd" | "vmaxpd" | "vminpd" | "vsqrtpd" | "vfixupimmpd"
        | "vrangepd" => lane(64),
        // Expand reads and compress stores use consecutive memory elements
        // irrespective of the selected vector positions.
        "vexpandps" | "vexpandpd" | "vpexpandb" | "vpexpandw" | "vpexpandd" | "vpexpandq"
        | "vcompressps" | "vcompresspd" | "vpcompressb" | "vpcompressw" | "vpcompressd"
        | "vpcompressq" => {
            let size = f.disp8_scale(f.size) * 8;
            let selected = mask & low(vl / u16::from(size));
            (size, low(selected.count_ones() as u16))
        }
        // A selected output byte uses the whole corresponding 8x8 matrix.
        "vgf2p8affineqb" | "vgf2p8affineinvqb" => {
            if broadcast {
                (64, u64::from(mask & low(vl / 8) != 0))
            } else {
                let mut matrices = 0;
                for j in 0..vl / 64 {
                    if (mask >> (8 * j)) & 255 != 0 {
                        matrices |= 1 << j;
                    }
                }
                (64, matrices)
            }
        }
        // Each participating result uses all four input dwords.
        "v4fmaddps" | "v4fnmaddps" | "vp4dpwssd" | "vp4dpwssds" => {
            (32, if mask & 0xffff != 0 { 15 } else { 0 })
        }
        "v4fmaddss" | "v4fnmaddss" => (32, if mask & 1 != 0 { 15 } else { 0 }),
        // Fold repeated blocks onto the original memory operand.
        "vbroadcastss" | "vbroadcastf32x2" | "vbroadcastf32x4" | "vbroadcastf32x8"
        | "vbroadcasti32x2" | "vbroadcasti32x4" | "vbroadcasti32x8" | "vpbroadcastd"
        | "vbroadcastsd" | "vbroadcastf64x2" | "vbroadcastf64x4" | "vbroadcasti64x2"
        | "vbroadcasti64x4" | "vpbroadcastq" | "vpbroadcastb" | "vpbroadcastw" => {
            let size = match f.name {
                "vpbroadcastb" => 8,
                "vpbroadcastw" => 16,
                "vpbroadcastq" | "vbroadcastsd" | "vbroadcastf64x2" | "vbroadcastf64x4"
                | "vbroadcasti64x2" | "vbroadcasti64x4" => 64,
                _ => 32,
            };
            let block = bits / size;
            let mut active = 0;
            for k in 0..vl / bits {
                active |= (mask >> (k * block)) & low(block);
            }
            (size as u8, active)
        }
        _ => return Err(Error::Unsupported),
    })
}

/// Resolve the logical memory elements consumed or produced on normal
/// completion. Pass the original EVEX/MVEX k-register value, or the packed sign
/// bits of the original vector mask for legacy and VEX forms. In either
/// case bit zero selects the low lane. Ignore bits above the active length.
///
/// When mask bits alone cannot resolve an MVEX operation, [Error::Context]
/// indicates that [mvex_masked_memory_use] requires an additional input.
/// A zero result is distinct from [Error::Unsupported]. Unmasked EVEX/MVEX,
/// unclassified instructions and register-only forms return the latter.
/// Use a decoded or checked instruction. This query does not read memory.
pub fn masked_memory_use(i: &Instruction<'_>, mask: u64) -> Result<MaskedMemoryUse> {
    resolve(i, mask, None)
}

fn resolve(
    i: &Instruction<'_>,
    mask: u64,
    context: Option<&MvexMemoryContext>,
) -> Result<MaskedMemoryUse> {
    check(i.profile)?;
    let op = forms::key(i.code);
    let mods = i.modifiers;
    let phi = if knc::contains(op) {
        let k = knc_form(i).ok_or(Error::Operand)?;
        if mods & MASK == 0 {
            return Err(Error::Unsupported);
        }
        Some((k, k.data_mask_lanes().ok_or(Error::Unsupported)?))
    } else {
        if context.is_some() {
            return Err(Error::Operand);
        }
        None
    };
    let f = forms::form(
        op,
        ((i.code >> 10) & 15) as u8,
        (width(i) / 8) as u8,
        address_bits(i.profile, mods),
        mods,
        ((i.code >> 27) & 7) as u8,
    )?;
    let indexed = if phi.is_some() {
        knc::index_size(f) != 0
    } else {
        map2::vsib(op) && !map2::prefetch(op)
    };
    if f.is_evex_vector() {
        if mods & EVEX == 0 || mods & MASK == 0 {
            return Err(Error::Unsupported);
        }
    } else if phi.is_none() && !vector_mask(f.name, op) {
        return Err(Error::Unsupported);
    }
    if !i.available || !forms::available(f, i) {
        return Err(Error::Profile);
    }
    if f.id(mods) != i.code || mods & (INVALID_ENCODING | INVALID_LOCK) != 0 {
        return Err(Error::Operand);
    }
    f.validate(i.profile, mods).map_err(|_| Error::Operand)?;
    let operands = i.operands();
    f.check_memory(i.profile, operands, mods)
        .map_err(|_| Error::Operand)?;
    if operands
        .iter()
        .filter(|o| matches!(o, Operand::Mem(_)))
        .count()
        > 1
        || !f.is_evex_vector() && map38::overlap(op, operands)
    {
        return Err(Error::Operand);
    }
    let mut nominal = None;
    usage(i, |u| {
        if let Usage::Memory(m) = u {
            nominal = Some(m);
        }
    })?;
    let memory = nominal.ok_or(Error::Unsupported)?;
    if !matches!(memory.access, ConditionalRead | ConditionalWrite)
        || indexed != (memory.vsib_bits != 0)
    {
        return Err(Error::Unsupported);
    }
    let slot = memory.operand.ok_or(Error::Operand)? as usize;
    let expected = match f.slots.get(slot) {
        Some(forms::Slot::Rm(n)) => f.memory_size(*n, mods),
        Some(forms::Slot::StringMem(7)) => f.size,
        _ => return Err(Error::Operand),
    };
    if expected == 0 || expected > 64 || memory.memory.width != u16::from(expected) * 8 {
        return Err(Error::Operand);
    }
    if indexed
        && Register::from_id(memory.memory.index)?.bits() != u16::from(knc::index_size(f)) * 8
    {
        return Err(Error::Operand);
    }
    memory
        .effective_address(0, |r, _, _| (r != Register::AL).then_some(0))
        .map_err(|_| Error::Operand)?;
    let (element_bits, active) = match phi {
        Some((k, lanes)) => mvex::elements(i, k, lanes, memory, mask, context)?,
        None => elements(f, memory, mask, mods & BROADCAST != 0)?,
    };
    Ok(MaskedMemoryUse {
        memory,
        element_bits,
        active,
    })
}
