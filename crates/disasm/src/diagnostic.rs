//! On-demand diagnostics for the next uncommitted instruction.
use super::*;

/// A stream failure and a bounded prefix of the caller's remaining input.
/// The evidence has no recovery or skip semantics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Diagnostic<'a> {
    /// The error and the checkpoint of the instruction that failed.
    pub fault: Fault,
    /// A prefix of the remaining input that reproduces the error. Empty for
    /// profile and alignment errors.
    pub evidence: &'a [u8],
}

/// Diagnose one stream step without advancing `at`. The first supplied byte
/// is at `at.position`. A valid next instruction and final EOF return `None`.
///
/// Incomplete instructions retain the supplied fragment. Bad profiles and
/// address alignment errors need no instruction bytes. Otherwise the span
/// is the shortest nonempty prefix reproducing the same error with non-final
/// input, or the full native window if finality is required. This is a
/// reproducible example of the failure, not a count of physical reads.
/// Never advance a cursor by its length.
///
/// This function uses the ordinary reader up to 15 times on x86, 4 times on
/// A64/MIPS/RISC-V, 8 times on Power/Lua, 28 times on CPython, 32 times on
/// CIL/Wasm, or 33 times on EVM. Decoding and iteration never invoke it implicitly.
pub fn diagnose(
    profile: Profile,
    bytes: &[u8],
    at: Checkpoint,
    final_input: bool,
) -> Option<Diagnostic<'_>> {
    let report = |error, len| Diagnostic {
        fault: Fault { at, error },
        evidence: &bytes[..len],
    };
    let next = match reader(profile) {
        Ok(next) => next,
        Err(error) => return Some(report(error, 0)),
    };
    if bytes.is_empty() {
        return (!final_input).then(|| report(Error::NeedMore(1), 0));
    }
    let mask = ip_mask(profile);
    let failure =
        |input: &[u8], last| decode_at(next, profile, mask, input, at, last, |_, _| ()).err();
    let error = failure(bytes, final_input)?;
    let limit = bytes.len().min(match profile.target {
        Target::X86 => Snapshot::MAX_LEN,
        Target::Arm | Target::Mips | Target::Riscv => 4,
        Target::Power | Target::Lua => 8,
        Target::CPython => 28,
        Target::Cil | Target::Wasm => 32,
        Target::Evm => 33,
        _ => 0,
    });
    let len = match error {
        Error::Alignment | Error::Profile => 0,
        Error::NeedMore(_) | Error::Truncated => limit,
        _ => (1..limit)
            .find(|&n| failure(&bytes[..n], false) == Some(error))
            .unwrap_or(limit),
    };
    Some(report(error, len))
}

impl<'a> Decoder<'a> {
    /// Diagnose the next native read, even after iteration has stopped.
    /// This does not reset the iterator or change the checkpoint.
    pub fn diagnose(&self) -> Option<Diagnostic<'a>> {
        diagnose(self.profile, self.remaining(), self.checkpoint(), true)
    }
}
