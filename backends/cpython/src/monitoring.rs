//! CPython v3.12.10 Python/instrumentation.c, DE_INSTRUMENT and
//! _Py_GetBaseOpcode. A LINE wrapper can itself hide INSTRUCTION or a
//! monitored opcode. Only the outermost event survives in the snapshot.
use super::{PY312, PY312_MONITORED, baseline_opcode, parse};
use varcha_core::{Error, Profile, Result};

/// Visible event on a physical opcode. Values match sys.monitoring.events.
/// This describes the trigger, not a guarantee of callback delivery.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum Event {
    /// Function/frame entry (`PY_START`).
    PyStart = 1,
    /// Generator/coroutine resumption (`PY_RESUME`).
    PyResume = 2,
    /// Return from frame (`PY_RETURN`).
    PyReturn = 4,
    /// Yield from frame (`PY_YIELD`).
    PyYield = 8,
    /// Call site (`CALL`).
    Call = 16,
    /// Line event wrapper (`LINE`).
    Line = 32,
    /// Per-instruction wrapper (`INSTRUCTION`).
    Instruction = 64,
    /// Unconditional jump (`JUMP`).
    Jump = 128,
    /// Conditional branch or loop step (`BRANCH`).
    Branch = 256,
    /// Loop or `send` cleanup (`STOP_ITERATION`).
    StopIteration = 512,
}

pub(super) const fn fixed(code: u8) -> Option<(u8, &'static str)> {
    Some(match code {
        237 => (141, "INSTRUMENTED_LOAD_SUPER_ATTR"),
        238 => (129, "INSTRUMENTED_POP_JUMP_IF_NONE"),
        239 => (128, "INSTRUMENTED_POP_JUMP_IF_NOT_NONE"),
        240 => (151, "INSTRUMENTED_RESUME"),
        241 => (171, "INSTRUMENTED_CALL"),
        242 => (83, "INSTRUMENTED_RETURN_VALUE"),
        243 => (150, "INSTRUMENTED_YIELD_VALUE"),
        244 => (142, "INSTRUMENTED_CALL_FUNCTION_EX"),
        245 => (110, "INSTRUMENTED_JUMP_FORWARD"),
        246 => (140, "INSTRUMENTED_JUMP_BACKWARD"),
        247 => (121, "INSTRUMENTED_RETURN_CONST"),
        248 => (93, "INSTRUMENTED_FOR_ITER"),
        249 => (114, "INSTRUMENTED_POP_JUMP_IF_FALSE"),
        250 => (115, "INSTRUMENTED_POP_JUMP_IF_TRUE"),
        251 => (4, "INSTRUMENTED_END_FOR"),
        252 => (5, "INSTRUMENTED_END_SEND"),
        _ => return None,
    })
}

pub(super) const fn wrapper(profile: Profile, code: u8) -> Option<&'static str> {
    match (profile, code) {
        (PY312_MONITORED, 253) => Some("INSTRUMENTED_INSTRUCTION"),
        (PY312_MONITORED, 254) => Some("INSTRUMENTED_LINE"),
        _ => None,
    }
}

/// Event selected by a physical opcode at a known non-cache position.
/// Use the argument byte on the physical RESUME word to distinguish entry
/// and resumption. Ordinary instructions have no visible event.
pub const fn monitoring_event(profile: Profile, code: u8, argument: u8) -> Option<Event> {
    use Event::*;
    if !matches!(profile, PY312_MONITORED) {
        return None;
    }
    Some(match code {
        237 | 241 | 244 => Call,
        238 | 239 | 248..=250 => Branch,
        240 if argument == 0 => PyStart,
        240 => PyResume,
        242 | 247 => PyReturn,
        243 => PyYield,
        245 | 246 => Jump,
        251 | 252 => StopIteration,
        253 => Instruction,
        254 => Line,
        _ => return None,
    })
}

/// Replace LINE and INSTRUCTION wrapper bytes using the matching co_code
/// from the same code object. Preserve every other physical byte, including
/// fixed monitored opcodes, specializations, arguments and opaque caches.
/// The output remains a read-only PY312_MONITORED snapshot. Retain the
/// original bytes for physical replay and inspection of wrapper events.
///
/// Context is authoritative for hidden opcodes. Verify length, framing,
/// every visible family and every non-cache argument before writing.
/// An unrelated co_code with compatible fields cannot be distinguished.
/// Positions are unchanged, including wrappers on EXTENDED_ARG words.
/// Use metadata::validate_code_object on the result for complete boundary
/// validation, and deoptimize_stream before editing or moving it.
pub fn resolve_monitoring(
    profile: Profile,
    snapshot: &[u8],
    baseline: &[u8],
    ip: u64,
    out: &mut [u8],
) -> Result<usize> {
    if profile != PY312_MONITORED {
        return Err(Error::Profile);
    }
    if ip & 1 != 0 {
        return Err(Error::Alignment);
    }
    if snapshot.len() != baseline.len() {
        return Err(Error::Context);
    }
    let scan = |mut dest: Option<&mut [u8]>| -> Result<()> {
        let mut start = 0;
        while start < baseline.len() {
            let at = ip.checked_add(start as u64).ok_or(Error::Overflow)?;
            let group = parse(PY312, &baseline[start..], at, true)?;
            let end = start + group.end;
            let opcode = start + group.offset;
            for n in (start..=opcode).step_by(2) {
                let (raw, base) = (snapshot[n], baseline[n]);
                if snapshot[n + 1] != baseline[n + 1] {
                    return Err(Error::Context);
                }
                let resolved = if wrapper(profile, raw).is_some() {
                    // _Py_Instrument excludes RESUME and END_FOR. END_SEND
                    // can be hidden, including when it is a jump target.
                    if matches!(base, 4 | 151) {
                        return Err(Error::Context);
                    }
                    base
                } else {
                    if baseline_opcode(profile, raw).ok_or(Error::Unsupported)? != base {
                        return Err(Error::Context);
                    }
                    raw
                };
                if let Some(buf) = dest.as_deref_mut() {
                    buf[n] = resolved;
                    buf[n + 1] = snapshot[n + 1];
                }
            }
            if let Some(buf) = dest.as_deref_mut() {
                buf[opcode + 2..end].copy_from_slice(&snapshot[opcode + 2..end]);
            }
            start = end;
        }
        Ok(())
    };
    scan(None)?;
    let buf = out
        .get_mut(..snapshot.len())
        .ok_or(Error::Capacity(snapshot.len()))?;
    scan(Some(buf))?;
    Ok(snapshot.len())
}
