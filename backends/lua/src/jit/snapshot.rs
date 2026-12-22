//! Offline LuaJIT prototype snapshots. See lj_trace.c trace_stop,
//! trace_unpatch and blacklist_pc and lj_bcwrite.c bcwrite_bytecode.
//! The caller owns all words and trace starts. No VM pointers are used.
use super::{
    FR2, MAX_BC, P_VARARG, Prototype,
    code::{Body, Frame},
};
use crate::{BIG_ENDIAN, Dialect, dialect, unpack};
use varcha_core::{Error, Profile, Result};

/// One active root patch in this prototype. Use word PCs, counting the
/// function header as PC 0. Store startins as an integer, opcode in bits 0..7.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(C)]
pub struct TraceStart {
    /// Word PC inside the copied prototype, counting the header as PC `0`.
    pub pc: usize,
    /// Trace number installed at `pc` (`1..=65534`).
    pub trace: u32,
    /// Original unpatched numeric instruction word (`startins`).
    pub word: u32,
}

/// Classification of a physical LuaJIT bytecode word in a runtime snapshot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum PatchKind {
    /// Includes already despecialized JMP and ITERC words.
    Plain,
    /// Interpreter-only loop, iterator, numeric step or fixed header.
    Interpreter,
    /// JFORI keeps its original displacement. JFORL carries the trace.
    NumericSetup,
    /// A root trace overwrote D and may also have overwritten A.
    Trace,
}

/// A physical runtime word. A trace number denotes a required startins
/// record. No jump target, frame slot or original opcode is guessed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Patch {
    /// Kind of physical patch site.
    pub kind: PatchKind,
    /// `true` for a synthesized function header opcode.
    pub header: bool,
    /// Active root trace number when `kind == PatchKind::Trace`.
    pub trace: Option<u16>,
    /// Recovered original word when no trace record is required.
    pub original: Option<u32>,
}

fn funcf(profile: Profile) -> Result<u8> {
    match dialect(profile)? {
        Dialect::Jit21 => Ok(89),
        Dialect::Jit21BitOps => Ok(96),
        _ => Err(Error::Profile),
    }
}

/// Classify a numeric instruction word independently of its serialized
/// byte order. Select the opcode table of the actual runtime, which need
/// not match the mode inferred from a dump containing no bit operations.
pub fn patch(profile: Profile, word: u32) -> Result<Patch> {
    use PatchKind::*;
    let first = funcf(profile)?;
    let op = word as u8;
    let header = op >= first;
    let kind = if header {
        match op - first {
            0 | 3 => Plain,
            1 => Interpreter,
            2 => Trace,
            // IFUNCV and JFUNCV are not installed as root patches by
            // trace_stop. FUNCC and FUNCCW are not Lua prototype headers.
            4..=7 => return Err(Error::Unsupported),
            _ => return Err(Error::Invalid),
        }
    } else {
        match op {
            16 | 17 => return Err(Error::Unsupported), // internal library stubs
            78 => NumericSetup,
            80 | 83 | 86 => Interpreter,
            81 | 84 | 87 => Trace,
            _ => Plain,
        }
    };
    let d = (word >> 16) as u16;
    if header && (!(1..250).contains(&((word >> 8) as u8)) || kind != Trace && d != 0) {
        return Err(Error::Range);
    }
    let (trace, original) = match kind {
        Plain => (None, Some(word)),
        Interpreter | NumericSetup => (None, Some(word - 1)),
        Trace => {
            if matches!(d, 0 | u16::MAX) {
                return Err(Error::Range);
            }
            (Some(d), None)
        }
    };
    Ok(Patch {
        kind,
        header,
        trace,
        original,
    })
}

pub(super) fn original(
    profile: Profile,
    word: u32,
    pc: usize,
    starts: &[TraceStart],
) -> Result<u32> {
    let site = patch(profile, word)?;
    if site.header != (pc == 0) {
        return Err(Error::Context);
    }
    let Some(trace) = site.trace else {
        return site.original.ok_or(Error::Context);
    };
    let k = starts
        .binary_search_by_key(&u32::from(trace), |s| s.trace)
        .map_err(|_| Error::Context)?;
    let start = starts[k];
    if start.pc != pc {
        return Err(Error::Context);
    }
    let old = start.word as u8;
    let current = word as u8;
    let valid = if current == 87 && matches!(old, 70 | 74..=76) {
        // trace_stop writes snap[0].nslots, not the original register.
        (word >> 8) as u8 <= 250
    } else {
        // FORL, ITERL, LOOP and FUNCF retain A. Their opcodes advance
        // by two. A pristine FUNCF also has zero D.
        old == current - 2
            && (word ^ start.word) & 0xff00 == 0
            && (!site.header || start.word >> 16 == 0)
    };
    valid.then_some(start.word).ok_or(Error::Context)
}

/// Recover the stored code of a copied LuaJIT prototype, omitting the
/// synthesized header. Input includes PC 0. Sort trace starts by increasing
/// trace number, with exactly one record per active root in this snapshot.
/// The output retains the runtime byte order. It may be decoded at byte
/// address zero or passed to the normal editing APIs after validation.
///
/// Checks structural control, frame shape, patch pairs and trace references
/// before writing. Without a dump the pool contents, parameter and capture
/// counts are unknown. Use Prototype::recover_snapshot for those checks.
pub fn recover_snapshot(
    profile: Profile,
    fr2: bool,
    input: &[u8],
    starts: &[TraceStart],
    out: &mut [u8],
) -> Result<usize> {
    recover(profile, fr2, input, starts, None, out)
}

impl Prototype<'_> {
    /// Recover code using the original dump's frame layout, stack size,
    /// variable argument flag, constant pools, captures and code length.
    /// The runtime profile may be mode 211 for a mode 210 dump, but the
    /// dump and snapshot must have matching byte order.
    pub fn recover_snapshot(
        &self,
        profile: Profile,
        input: &[u8],
        starts: &[TraceStart],
        out: &mut [u8],
    ) -> Result<usize> {
        recover(
            profile,
            self.chunk.flags & FR2 != 0,
            input,
            starts,
            Some(self),
            out,
        )
    }
}

fn recover(
    profile: Profile,
    fr2: bool,
    input: &[u8],
    starts: &[TraceStart],
    prototype: Option<&Prototype<'_>>,
    out: &mut [u8],
) -> Result<usize> {
    let first = funcf(profile)?;
    if input.len() & 3 != 0 {
        return Err(Error::Alignment);
    }
    let bytes = input.get(4..).ok_or(Error::Truncated)?;
    if !(1..MAX_BC).contains(&(bytes.len() / 4)) || starts.len() >= 65535 {
        return Err(Error::Range);
    }
    if starts.windows(2).any(|s| s[0].trace >= s[1].trace) {
        return Err(Error::Context);
    }
    // Validate the reverse mapping too. This rejects stale or extra
    // starts even when the visible instructions never mention them.
    for site in starts {
        let start = site.pc.checked_mul(4).ok_or(Error::Overflow)?;
        let item = input
            .get(start..)
            .filter(|b| b.len() >= 4)
            .ok_or(Error::Range)?;
        let info = patch(profile, unpack(profile, item))?;
        if info.trace.map(u32::from) != Some(site.trace) {
            return Err(Error::Context);
        }
    }
    let header = original(profile, unpack(profile, input), 0, starts)?;
    let stack = (header >> 8) as u8;
    let vararg = header as u8 == first + 3;
    if let Some(p) = prototype {
        if (p.profile.options ^ profile.options) & BIG_ENDIAN != 0 || p.profile.mode > profile.mode
        {
            return Err(Error::Profile);
        }
        if p.code.len() != bytes.len()
            || stack != p.max_stack
            || vararg != (p.flags & P_VARARG != 0)
        {
            return Err(Error::Context);
        }
    }
    let body = Body {
        bytes,
        profile,
        fr2: usize::from(fr2),
        traces: Some(starts),
    };
    body.check(
        Frame {
            stack,
            vararg,
            prototype,
        },
        &[],
    )?;
    let dest = out
        .get_mut(..bytes.len())
        .ok_or(Error::Capacity(bytes.len()))?;
    for (pc, word) in dest.as_chunks_mut::<4>().0.iter_mut().enumerate() {
        let value = body.raw(pc)?;
        let packed = if profile.options & BIG_ENDIAN != 0 {
            value.to_be_bytes()
        } else {
            value.to_le_bytes()
        };
        word.copy_from_slice(&packed);
    }
    Ok(bytes.len())
}
