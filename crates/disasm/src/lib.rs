#![no_std]
#![forbid(unsafe_code)]
//! Feature-selected, zero-allocation instruction streams.
#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(feature = "std")]
extern crate std;
#[cfg(all(feature = "arm", feature = "asm"))]
mod arm_asm;
#[cfg(all(feature = "asm", any(feature = "arm", feature = "x86")))]
mod block_asm;
#[cfg(all(feature = "asm", any(feature = "arm", feature = "x86")))]
pub use block_asm::Builder as BlockAssembler;
#[cfg(feature = "format")]
mod listing;
#[cfg(feature = "arm")]
pub mod arm {
    //! A64 operations and profile-specific assembly over the common layout engine.
    #[cfg(feature = "asm")]
    pub use crate::arm_asm::*;
    pub use ::arm::*;
}
#[cfg(feature = "wip-cil")]
pub use cil;
#[cfg(feature = "wip-cpython")]
pub use cpython;
#[cfg(feature = "wip-evm")]
pub use evm;
#[cfg(feature = "format")]
pub use listing::*;
#[cfg(feature = "wip-lua")]
pub use lua;
#[cfg(feature = "wip-mips")]
pub use mips;
#[cfg(feature = "wip-power")]
pub use power;
pub use varcha_core::*;
mod compact;
mod diagnostic;
pub use diagnostic::{Diagnostic, diagnose};
#[cfg(any(feature = "x86", feature = "arm"))]
mod native;
pub use compact::{CompactReader, CompactStream, CompactView, visit_compact};
#[cfg(any(feature = "x86", feature = "arm"))]
pub use native::{NativeDecoder, NativeView};
mod records;
#[cfg(any(feature = "x86", feature = "arm"))]
pub use records::NativeRecord;
#[cfg(feature = "x86")]
pub use records::x86_effects;
pub use records::{RecordReader, visit_records};
mod profiles;
pub use profiles::{
    named_profile, presets, profile_extensions, profile_extensions_2, profile_extensions_hi,
    profile_options,
};
#[cfg(feature = "wip-wasm")]
pub use wasm;
#[cfg(all(feature = "x86", feature = "asm"))]
mod x86_asm;
#[cfg(feature = "x86")]
pub mod x86 {
    //! Typed x86 operations and profile-specific assembly over the common layout engine.
    #[cfg(feature = "asm")]
    pub use crate::x86_asm::*;
    pub use ::x86::*;
}

#[cfg(feature = "layout")]
mod layout;
#[cfg(feature = "layout")]
pub use layout::*;
#[cfg(feature = "relocate")]
mod relocate;
#[cfg(feature = "relocate")]
pub use relocate::*;

pub type Step = for<'a> fn(Profile, &'a [u8], u64, State, bool) -> Result<(Instruction<'a>, State)>;
pub fn backend(target: Target) -> Result<(Profile, Step)> {
    #[allow(unreachable_patterns)]
    match target {
        #[cfg(feature = "x86")]
        Target::X86 => Ok((x86::DEFAULT, x86::decode)),
        #[cfg(feature = "arm")]
        Target::Arm => Ok((arm::DEFAULT, arm::decode)),
        #[cfg(feature = "wip-mips")]
        Target::Mips => Ok((mips::DEFAULT, mips::decode)),
        #[cfg(feature = "wip-power")]
        Target::Power => Ok((power::DEFAULT, power::decode)),
        #[cfg(feature = "wip-evm")]
        Target::Evm => Ok((evm::DEFAULT, evm::decode)),
        #[cfg(feature = "wip-lua")]
        Target::Lua => Ok((lua::DEFAULT, lua::decode)),
        #[cfg(feature = "wip-cpython")]
        Target::CPython => Ok((cpython::DEFAULT, cpython::decode)),
        #[cfg(feature = "wip-wasm")]
        Target::Wasm => Ok((wasm::DEFAULT, wasm::decode)),
        #[cfg(feature = "wip-cil")]
        Target::Cil => Ok((cil::DEFAULT, cil::decode)),
        _ => Err(Error::Unsupported),
    }
}
pub fn default_profile(target: Target) -> Result<Profile> {
    Ok(backend(target)?.0)
}
/// Check the extra feature bits independently of input availability.
/// The backend validates mode and instruction-specific restrictions.
#[inline]
pub fn check_extensions(p: Profile) -> Result<()> {
    let (mask, mask_hi, mask_2) = match p.target {
        #[cfg(feature = "x86")]
        Target::X86 => (
            x86::EXTENSION_MASK,
            x86::EXTENSION_HI_MASK,
            x86::EXTENSION_2_MASK,
        ),
        #[cfg(feature = "arm")]
        Target::Arm => (arm::ext::MASK, arm::EXTENSIONS_HI, 0),
        _ => (0, 0, 0),
    };
    if p.extensions & !mask != 0 || p.extensions_hi & !mask_hi != 0 || p.extensions_2 & !mask_2 != 0
    {
        Err(Error::Profile)
    } else {
        Ok(())
    }
}
/// Validate a complete profile independently of any instruction bytes.
/// This checks target support, mode and incompatible feature combinations.
/// Use [check_extensions] for just the known extension bits.
pub fn check_profile(p: Profile) -> Result<()> {
    match p.target {
        #[cfg(feature = "x86")]
        Target::X86 => x86::check_profile(p),
        #[cfg(feature = "arm")]
        Target::Arm => arm::check_profile(p),
        _ => {
            backend(p.target)?;
            check_extensions(p)
        }
    }
}

fn reader(p: Profile) -> Result<Step> {
    check_profile(p)?;
    Ok(backend(p.target)?.1)
}

pub fn step(
    p: Profile,
    bytes: &[u8],
    ip: u64,
    state: State,
    final_input: bool,
) -> Result<(Instruction<'_>, State)> {
    if bytes.is_empty() {
        check_profile(p)?;
        return Err(if final_input {
            Error::Truncated
        } else {
            Error::NeedMore(1)
        });
    }
    backend(p.target)?.1(p, bytes, ip, state, final_input)
}

/// Immutable proof of origin. Editing yields a separate value without a replay method.
#[derive(Debug, Clone, Copy)]
pub struct Decoded<'a>(Instruction<'a>, Checkpoint);
impl<'a> core::ops::Deref for Decoded<'a> {
    type Target = Instruction<'a>;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
impl<'a> Decoded<'a> {
    pub fn origin(&self) -> Checkpoint {
        self.1
    }
    /// Small value record for indexing a stream without retaining its bytes.
    pub fn summary(&self) -> Summary {
        Summary::from_instruction(self, self.1.position)
    }
    /// Detach the original bytes and stream context without allocating.
    pub fn snapshot(&self) -> Snapshot {
        Snapshot::capture(self.profile, self.1, self.bytes)
    }
    pub const fn edit(self) -> Instruction<'a> {
        self.0
    }
    pub fn replay(&self, ip: u64, out: &mut [u8]) -> Result<usize> {
        if self.ip != ip {
            return Err(Error::Context);
        }
        emit(out, self.bytes)
    }
}
/// An owned native instruction span and its original stream context.
///
/// The maximum x86 instruction length is 15 bytes. A64 uses four. Inline
/// storage lets the caller retain a decoded instruction without an allocator
/// or a borrow of the input, cursor or decoder. Expanding a view decodes
/// those bytes again. Replaying a snapshot does not need to decode them.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Snapshot {
    input: [u8; Self::MAX_LEN],
    len: u8,
    profile: Profile,
    at: Checkpoint,
}
impl Snapshot {
    const MAX_LEN: usize = 15;

    // The full decoder enforces the native length limit. A user-supplied
    // CompactReader must also pass the bound check before reaching here.
    fn capture(profile: Profile, at: Checkpoint, bytes: &[u8]) -> Self {
        let mut input = [0; Self::MAX_LEN];
        input[..bytes.len()].copy_from_slice(bytes);
        Self {
            input,
            len: bytes.len() as u8,
            profile,
            at,
        }
    }

    pub const fn profile(&self) -> Profile {
        self.profile
    }
    pub const fn origin(&self) -> Checkpoint {
        self.at
    }
    pub fn bytes(&self) -> &[u8] {
        &self.input[..usize::from(self.len)]
    }

    /// Copy the original bytes at their original IP. For relocation, first
    /// obtain an editable instruction from [Self::view].
    pub fn replay(&self, ip: u64, out: &mut [u8]) -> Result<usize> {
        if self.at.ip != ip {
            return Err(Error::Context);
        }
        emit(out, self.bytes())
    }

    pub fn view(&self) -> Result<Decoded<'_>> {
        let (i, _) = step(self.profile, self.bytes(), self.at.ip, self.at.state, true)?;
        if i.bytes.len() != usize::from(self.len) {
            return Err(Error::Invalid);
        }
        Ok(Decoded(i, self.at))
    }
}
/// Position, instruction address and incoming state. Default starts at byte and address zero.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Checkpoint {
    pub position: usize,
    pub ip: u64,
    pub state: State,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fault {
    pub at: Checkpoint,
    pub error: Error,
}
impl core::fmt::Display for Fault {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "{} at byte {} (IP {:#x})",
            self.error, self.at.position, self.at.ip
        )
    }
}
impl core::error::Error for Fault {}

impl Checkpoint {
    #[inline]
    fn after(
        self,
        p: Profile,
        bytes: &[u8],
        len: usize,
        advance: u64,
        state: State,
    ) -> Result<Self> {
        if len == 0 || len > bytes.len() {
            return Err(Error::Invalid);
        }
        Ok(Self {
            position: self.position.checked_add(len).ok_or(Error::Overflow)?,
            ip: p.next_ip(self.ip, advance),
            state,
        })
    }
}

// Let stream consumers project the fields they need without copying the
// complete decoded record across an additional call boundary.
#[inline(always)]
fn decode_at<'a, T>(
    next: Step,
    p: Profile,
    bytes: &'a [u8],
    at: Checkpoint,
    final_input: bool,
    project: impl FnOnce(&Instruction<'a>, Checkpoint) -> T,
) -> Result<(T, Checkpoint)> {
    let result = next(p, bytes, at.ip, at.state, final_input);
    let (i, state) = result.as_ref().map_err(|e| *e)?;
    let after = at.after(p, bytes, i.bytes.len(), i.advance, *state)?;
    Ok((project(i, at), after))
}

/// Visit up to `limit` complete instructions, selecting the backend once.
/// The first byte of `bytes` corresponds to `cursor.position`. A callback
/// error, overflow or incomplete instruction leaves the cursor at the first
/// uncommitted byte. Resume by passing that suffix and any newly arrived bytes.
/// Empty non-final input requests one byte. A complete nonempty chunk may
/// return successfully even if more chunks are expected.
pub fn visit<'a>(
    p: Profile,
    mut bytes: &'a [u8],
    cursor: &mut Checkpoint,
    final_input: bool,
    limit: usize,
    mut accept: impl FnMut(Decoded<'a>) -> Result<()>,
) -> Result<usize> {
    let next = reader(p)?;
    if limit != 0 && bytes.is_empty() && !final_input {
        return Err(Error::NeedMore(1));
    }
    let mut count = 0;
    while count < limit && !bytes.is_empty() {
        let (i, after) = decode_at(next, p, bytes, *cursor, final_input, |i, at| {
            Decoded(*i, at)
        })?;
        accept(i)?;
        *cursor = after;
        bytes = &bytes[i.bytes.len()..];
        count += 1;
    }
    Ok(count)
}

/// Visit index entries with the same cursor and retry guarantees as [`visit`].
/// Compact readers skip derived work when the requested view permits it.
pub fn visit_summaries(
    p: Profile,
    bytes: &[u8],
    cursor: &mut Checkpoint,
    final_input: bool,
    limit: usize,
    mut accept: impl FnMut(Summary) -> Result<()>,
) -> Result<usize> {
    // Profiles invalid at construction still go through the ordinary
    // stream API, which preserves input and profile error precedence.
    #[cfg(feature = "x86")]
    if p.target == Target::X86
        && let Ok(d) = x86::CompactDecoder::new(p)
    {
        return compact::summaries(&d, bytes, cursor, final_input, limit, accept);
    }
    #[cfg(feature = "arm")]
    if p.target == Target::Arm
        && let Ok(d) = arm::CompactDecoder::new(p)
    {
        return compact::summaries(&d, bytes, cursor, final_input, limit, accept);
    }
    #[cfg(feature = "wip-evm")]
    if p.target == Target::Evm
        && let Ok(d) = evm::CompactDecoder::new(p)
    {
        return compact::summaries(&d, bytes, cursor, final_input, limit, accept);
    }
    visit(p, bytes, cursor, final_input, limit, |i| {
        accept(i.summary())
    })
}

/// Validate a byte position from the original base address, scanning only
/// the instructions that precede it. Keep the entire buffer available, since
/// bytes beyond a proposed boundary can change the preceding instruction.
/// A failed scan reports the start of the first unaccepted instruction.
/// For a position past the end, the failure checkpoint is the initial one.
pub fn checkpoint_at(
    profile: Profile,
    input: &[u8],
    base: u64,
    position: usize,
    final_input: bool,
) -> core::result::Result<Checkpoint, Fault> {
    let mut at = Checkpoint {
        position: 0,
        ip: base,
        state: State::default(),
    };
    let result = (|| {
        if position > input.len() {
            return Err(Error::Range);
        }
        match (profile.target, &mut at, final_input) {
            #[cfg(feature = "x86")]
            (Target::X86, cursor, last) => compact::seek(
                &x86::CompactDecoder::new(profile)?,
                input,
                cursor,
                position,
                last,
            ),
            #[cfg(feature = "arm")]
            (Target::Arm, cursor, last) => compact::seek(
                &arm::CompactDecoder::new(profile)?,
                input,
                cursor,
                position,
                last,
            ),
            _ => Err(Error::Unsupported),
        }
    })();
    result.map(|()| at).map_err(|error| Fault { at, error })
}

#[derive(Clone)]
pub struct Decoder<'a> {
    input: &'a [u8],
    profile: Profile,
    next: Step,
    cursor: Checkpoint,
    base: u64,
    failed: bool,
}
impl<'a> Decoder<'a> {
    pub fn with_ip(profile: Profile, input: &'a [u8], ip: u64) -> Result<Self> {
        let next = reader(profile)?;
        Ok(Self {
            input,
            profile,
            next,
            cursor: Checkpoint {
                position: 0,
                ip,
                state: State::default(),
            },
            base: ip,
            failed: false,
        })
    }
    pub fn new(profile: Profile, input: &'a [u8]) -> Result<Self> {
        Self::with_ip(profile, input, 0)
    }
    pub const fn position(&self) -> usize {
        self.cursor.position
    }
    pub const fn ip(&self) -> u64 {
        self.cursor.ip
    }
    pub const fn checkpoint(&self) -> Checkpoint {
        self.cursor
    }
    pub fn remaining(&self) -> &'a [u8] {
        &self.input[self.position()..]
    }
    /// Scan from the beginning with [checkpoint_at] and commit only on success.
    pub fn seek(&mut self, position: usize) -> Result<()> {
        self.cursor = checkpoint_at(self.profile, self.input, self.base, position, true)
            .map_err(|fault| fault.error)?;
        self.failed = false;
        Ok(())
    }
    #[inline(always)]
    fn consume<T>(
        &mut self,
        accept: impl FnOnce(&Instruction<'a>, Checkpoint) -> T,
    ) -> Result<Option<T>> {
        let bytes = self.remaining();
        if bytes.is_empty() {
            return Ok(None);
        }
        let (item, after) = decode_at(self.next, self.profile, bytes, self.cursor, true, accept)?;
        self.cursor = after;
        Ok(Some(item))
    }
    #[inline(always)]
    pub fn try_decode(&mut self) -> Result<Option<Decoded<'a>>> {
        self.consume(|i, at| Decoded(*i, at))
    }
    /// Retain the next instruction without allocating or borrowing the input.
    pub fn try_snapshot(&mut self) -> Result<Option<Snapshot>> {
        self.consume(|i, at| Snapshot::capture(i.profile, at, i.bytes))
    }
    pub fn decode_into(&mut self, slot: &mut Instruction<'a>) -> Result<bool> {
        Ok(self.consume(|i, _| *slot = *i)?.is_some())
    }
    pub fn batch(
        &mut self,
        slots: &mut [Instruction<'a>],
    ) -> core::result::Result<usize, (usize, Fault)> {
        let mut count = 0;
        for slot in slots {
            match self.try_decode() {
                Ok(Some(i)) => {
                    *slot = i.edit();
                    count += 1;
                }
                Ok(None) => break,
                Err(error) => {
                    return Err((
                        count,
                        Fault {
                            at: self.cursor,
                            error,
                        },
                    ));
                }
            }
        }
        Ok(count)
    }
    pub fn summaries(
        &mut self,
        slots: &mut [Summary],
    ) -> core::result::Result<usize, (usize, Fault)> {
        let mut count = 0;
        visit_summaries(
            self.profile,
            self.remaining(),
            &mut self.cursor,
            true,
            slots.len(),
            |entry| {
                slots[count] = entry;
                count += 1;
                Ok(())
            },
        )
        .map_err(|error| {
            (
                count,
                Fault {
                    at: self.cursor,
                    error,
                },
            )
        })
    }
}
impl<'a> Iterator for Decoder<'a> {
    type Item = core::result::Result<Decoded<'a>, Fault>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.failed {
            return None;
        }
        match self.try_decode() {
            Ok(item) => item.map(Ok),
            Err(error) => {
                self.failed = true;
                Some(Err(Fault {
                    at: self.cursor,
                    error,
                }))
            }
        }
    }
}
#[cfg(feature = "encode")]
#[allow(unused_variables, unreachable_patterns)]
pub fn encode(i: &Instruction<'_>, ip: u64, out: &mut [u8]) -> Result<usize> {
    if !i.available {
        return Err(Error::Profile);
    }
    match i.profile.target {
        #[cfg(feature = "x86")]
        Target::X86 => x86::encode(i, ip, out),
        #[cfg(feature = "arm")]
        Target::Arm => arm::encode(i, ip, out),
        #[cfg(feature = "wip-power")]
        Target::Power => power::encode(i, ip, out),
        #[cfg(feature = "wip-mips")]
        Target::Mips => mips::encode(i, ip, out),
        #[cfg(feature = "wip-evm")]
        Target::Evm => evm::encode(i, ip, out),
        #[cfg(feature = "wip-lua")]
        Target::Lua => lua::encode(i, ip, out),
        #[cfg(feature = "wip-wasm")]
        Target::Wasm => wasm::encode(i, ip, out),
        #[cfg(feature = "wip-cil")]
        Target::Cil => cil::encode(i, ip, out),
        #[cfg(feature = "wip-cpython")]
        Target::CPython => cpython::encode(i, ip, out),
        _ => Err(Error::Unsupported),
    }
}

#[cfg(feature = "format")]
#[allow(unused_variables, unreachable_patterns)]
pub fn format(
    i: &Instruction<'_>,
    syntax: Syntax,
    out: &mut dyn core::fmt::Write,
) -> core::fmt::Result {
    render(i, &mut printing::Printer::plain(out, syntax))
}

/// Render through the same family rules as `format`, with optional semantic
/// spans, inline address resolution and formatting controls.
#[cfg(feature = "format")]
#[allow(unused_variables, unreachable_patterns)]
pub fn render(i: &Instruction<'_>, out: &mut printing::Printer<'_, '_>) -> core::fmt::Result {
    check_extensions(i.profile).map_err(|_| core::fmt::Error)?;
    match i.profile.target {
        #[cfg(feature = "x86")]
        Target::X86 => x86::render(i, out),
        #[cfg(feature = "arm")]
        Target::Arm => arm::render(i, out),
        #[cfg(feature = "wip-power")]
        Target::Power => power::render(i, out),
        #[cfg(feature = "wip-mips")]
        Target::Mips => mips::render(i, out),
        #[cfg(feature = "wip-evm")]
        Target::Evm => evm::render(i, out),
        #[cfg(feature = "wip-lua")]
        Target::Lua => lua::render(i, out),
        #[cfg(feature = "wip-wasm")]
        Target::Wasm => wasm::render(i, out),
        #[cfg(feature = "wip-cil")]
        Target::Cil => cil::render(i, out),
        #[cfg(feature = "wip-cpython")]
        Target::CPython => cpython::render(i, out),
        _ => Err(core::fmt::Error),
    }
}
#[cfg(feature = "format")]
pub fn format_into<'b>(i: &Instruction<'_>, syntax: Syntax, out: &'b mut [u8]) -> Result<&'b str> {
    check_extensions(i.profile)?;
    let mut sink = Buffer::new(out);
    format(i, syntax, &mut sink).map_err(|_| Error::Unsupported)?;
    sink.finish()
}
#[cfg(all(feature = "alloc", feature = "format"))]
pub fn format_owned(i: &Instruction<'_>, syntax: Syntax) -> Result<alloc::string::String> {
    check_extensions(i.profile)?;
    let mut out = alloc::string::String::new();
    format(i, syntax, &mut out).map_err(|_| Error::Unsupported)?;
    Ok(out)
}
