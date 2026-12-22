//! Runtime selection without requiring an expanded instruction per step.
use super::*;

/// A checked decoder selected at runtime. Use [NativeDecoder::visit] to
/// select the backend once per chunk, or pass this to a [CompactStream]
/// to interleave views, scans and snapshots.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum NativeDecoder {
    /// The x86 compact decoder.
    #[cfg(feature = "x86")]
    X86(x86::CompactDecoder),
    /// The Arm compact decoder.
    #[cfg(feature = "arm")]
    Arm(arm::CompactDecoder),
    /// The MIPS compact decoder.
    #[cfg(feature = "mips")]
    Mips(mips::CompactDecoder),
    /// The Power compact decoder.
    #[cfg(feature = "power")]
    Power(power::CompactDecoder),
    /// The CIL compact decoder.
    #[cfg(feature = "cil")]
    Cil(cil::CompactDecoder),
    /// The EVM compact decoder.
    #[cfg(feature = "evm")]
    Evm(evm::CompactDecoder),
    /// The Lua and LuaJIT compact decoder.
    #[cfg(feature = "lua")]
    Lua(lua::CompactDecoder),
    /// The CPython compact decoder.
    #[cfg(feature = "cpython")]
    CPython(cpython::CompactDecoder),
    /// The WebAssembly compact decoder.
    #[cfg(feature = "wasm")]
    Wasm(wasm::CompactDecoder),
    /// The RISC-V compact decoder.
    #[cfg(feature = "riscv")]
    Riscv(riscv::CompactDecoder),
}

/// Borrowed, immutable result from a [NativeDecoder]. Match the variant
/// for target-specific projections such as x86 constant offsets. The view
/// borrows the decoder and the input independently of any cursor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum NativeView<'a> {
    /// An x86 compact view.
    #[cfg(feature = "x86")]
    X86(x86::CompactInstruction<'a>),
    /// An Arm compact view.
    #[cfg(feature = "arm")]
    Arm(arm::CompactInstruction<'a>),
    /// A MIPS compact view.
    #[cfg(feature = "mips")]
    Mips(mips::CompactInstruction<'a>),
    /// A Power compact view.
    #[cfg(feature = "power")]
    Power(power::CompactInstruction<'a>),
    /// A CIL compact view.
    #[cfg(feature = "cil")]
    Cil(cil::CompactInstruction<'a>),
    /// An EVM compact view.
    #[cfg(feature = "evm")]
    Evm(evm::CompactInstruction<'a>),
    /// A Lua or LuaJIT compact view.
    #[cfg(feature = "lua")]
    Lua(lua::CompactInstruction<'a>),
    /// A CPython compact view.
    #[cfg(feature = "cpython")]
    CPython(cpython::CompactInstruction<'a>),
    /// A WebAssembly compact view.
    #[cfg(feature = "wasm")]
    Wasm(wasm::CompactInstruction<'a>),
    /// A RISC-V compact view.
    #[cfg(feature = "riscv")]
    Riscv(riscv::CompactInstruction<'a>),
}

const _: () = assert!(core::mem::size_of::<NativeView<'_>>() <= 48);

impl NativeDecoder {
    /// Validate the complete profile, even when no input is available.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Unsupported`] for a target that is not enabled and
    /// the backend's profile errors, such as [`Error::Profile`], otherwise.
    pub fn new(profile: Profile) -> Result<Self> {
        match profile.target {
            #[cfg(feature = "x86")]
            Target::X86 => x86::CompactDecoder::new(profile).map(Self::X86),
            #[cfg(feature = "arm")]
            Target::Arm => arm::CompactDecoder::new(profile).map(Self::Arm),
            #[cfg(feature = "mips")]
            Target::Mips => mips::CompactDecoder::new(profile).map(Self::Mips),
            #[cfg(feature = "power")]
            Target::Power => power::CompactDecoder::new(profile).map(Self::Power),
            #[cfg(feature = "cil")]
            Target::Cil => cil::CompactDecoder::new(profile).map(Self::Cil),
            #[cfg(feature = "evm")]
            Target::Evm => evm::CompactDecoder::new(profile).map(Self::Evm),
            #[cfg(feature = "lua")]
            Target::Lua => lua::CompactDecoder::new(profile).map(Self::Lua),
            #[cfg(feature = "cpython")]
            Target::CPython => cpython::CompactDecoder::new(profile).map(Self::CPython),
            #[cfg(feature = "wasm")]
            Target::Wasm => wasm::CompactDecoder::new(profile).map(Self::Wasm),
            #[cfg(feature = "riscv")]
            Target::Riscv => riscv::CompactDecoder::new(profile).map(Self::Riscv),
            _ => Err(Error::Unsupported),
        }
    }

    /// The validated profile.
    pub const fn profile(&self) -> Profile {
        match self {
            #[cfg(feature = "x86")]
            Self::X86(d) => d.profile(),
            #[cfg(feature = "arm")]
            Self::Arm(d) => d.profile(),
            #[cfg(feature = "mips")]
            Self::Mips(d) => d.profile(),
            #[cfg(feature = "power")]
            Self::Power(d) => d.profile(),
            #[cfg(feature = "cil")]
            Self::Cil(d) => d.profile(),
            #[cfg(feature = "evm")]
            Self::Evm(d) => d.profile(),
            #[cfg(feature = "lua")]
            Self::Lua(d) => d.profile(),
            #[cfg(feature = "cpython")]
            Self::CPython(d) => d.profile(),
            #[cfg(feature = "wasm")]
            Self::Wasm(d) => d.profile(),
            #[cfg(feature = "riscv")]
            Self::Riscv(d) => d.profile(),
        }
    }

    /// Visit at most `limit` instructions. A failed callback, truncated
    /// instruction or overflow leaves the cursor on the first unaccepted
    /// input byte. Retry at the same checkpoint with that suffix.
    #[inline]
    pub fn visit<'a>(
        &'a self,
        bytes: &'a [u8],
        cursor: &mut Checkpoint,
        final_input: bool,
        limit: usize,
        mut accept: impl FnMut(Checkpoint, NativeView<'a>) -> Result<()>,
    ) -> Result<usize> {
        match self {
            #[cfg(feature = "x86")]
            Self::X86(d) => visit_compact(d, bytes, cursor, final_input, limit, |at, view| {
                accept(at, NativeView::X86(view))
            }),
            #[cfg(feature = "arm")]
            Self::Arm(d) => visit_compact(d, bytes, cursor, final_input, limit, |at, view| {
                accept(at, NativeView::Arm(view))
            }),
            #[cfg(feature = "mips")]
            Self::Mips(d) => visit_compact(d, bytes, cursor, final_input, limit, |at, view| {
                accept(at, NativeView::Mips(view))
            }),
            #[cfg(feature = "power")]
            Self::Power(d) => visit_compact(d, bytes, cursor, final_input, limit, |at, view| {
                accept(at, NativeView::Power(view))
            }),
            #[cfg(feature = "cil")]
            Self::Cil(d) => visit_compact(d, bytes, cursor, final_input, limit, |at, view| {
                accept(at, NativeView::Cil(view))
            }),
            #[cfg(feature = "evm")]
            Self::Evm(d) => visit_compact(d, bytes, cursor, final_input, limit, |at, view| {
                accept(at, NativeView::Evm(view))
            }),
            #[cfg(feature = "lua")]
            Self::Lua(d) => visit_compact(d, bytes, cursor, final_input, limit, |at, view| {
                accept(at, NativeView::Lua(view))
            }),
            #[cfg(feature = "cpython")]
            Self::CPython(d) => visit_compact(d, bytes, cursor, final_input, limit, |at, view| {
                accept(at, NativeView::CPython(view))
            }),
            #[cfg(feature = "wasm")]
            Self::Wasm(d) => visit_compact(d, bytes, cursor, final_input, limit, |at, view| {
                accept(at, NativeView::Wasm(view))
            }),
            #[cfg(feature = "riscv")]
            Self::Riscv(d) => visit_compact(d, bytes, cursor, final_input, limit, |at, view| {
                accept(at, NativeView::Riscv(view))
            }),
        }
    }
}

impl CompactReader for NativeDecoder {
    type View<'a> = NativeView<'a>;

    #[inline]
    fn profile(&self) -> Profile {
        self.profile()
    }

    #[inline]
    fn read_at<'a>(
        &'a self,
        bytes: &'a [u8],
        at: Checkpoint,
        final_input: bool,
    ) -> Result<(NativeView<'a>, State)> {
        match self {
            #[cfg(feature = "x86")]
            Self::X86(d) => d
                .read_at(bytes, at, final_input)
                .map(|(v, s)| (NativeView::X86(v), s)),
            #[cfg(feature = "arm")]
            Self::Arm(d) => d
                .read_at(bytes, at, final_input)
                .map(|(v, s)| (NativeView::Arm(v), s)),
            #[cfg(feature = "mips")]
            Self::Mips(d) => d
                .read_at(bytes, at, final_input)
                .map(|(v, s)| (NativeView::Mips(v), s)),
            #[cfg(feature = "power")]
            Self::Power(d) => d
                .read_at(bytes, at, final_input)
                .map(|(v, s)| (NativeView::Power(v), s)),
            #[cfg(feature = "cil")]
            Self::Cil(d) => d
                .read_at(bytes, at, final_input)
                .map(|(v, s)| (NativeView::Cil(v), s)),
            #[cfg(feature = "evm")]
            Self::Evm(d) => d
                .read_at(bytes, at, final_input)
                .map(|(v, s)| (NativeView::Evm(v), s)),
            #[cfg(feature = "lua")]
            Self::Lua(d) => d
                .read_at(bytes, at, final_input)
                .map(|(v, s)| (NativeView::Lua(v), s)),
            #[cfg(feature = "cpython")]
            Self::CPython(d) => d
                .read_at(bytes, at, final_input)
                .map(|(v, s)| (NativeView::CPython(v), s)),
            #[cfg(feature = "wasm")]
            Self::Wasm(d) => d
                .read_at(bytes, at, final_input)
                .map(|(v, s)| (NativeView::Wasm(v), s)),
            #[cfg(feature = "riscv")]
            Self::Riscv(d) => d
                .read_at(bytes, at, final_input)
                .map(|(v, s)| (NativeView::Riscv(v), s)),
        }
    }

    #[inline]
    fn scan_at(&self, bytes: &[u8], at: Checkpoint, final_input: bool) -> Result<(Summary, State)> {
        match self {
            #[cfg(feature = "x86")]
            Self::X86(d) => d.scan_at(bytes, at, final_input),
            #[cfg(feature = "arm")]
            Self::Arm(d) => d.scan_at(bytes, at, final_input),
            #[cfg(feature = "mips")]
            Self::Mips(d) => d.scan_at(bytes, at, final_input),
            #[cfg(feature = "power")]
            Self::Power(d) => d.scan_at(bytes, at, final_input),
            #[cfg(feature = "cil")]
            Self::Cil(d) => d.scan_at(bytes, at, final_input),
            #[cfg(feature = "evm")]
            Self::Evm(d) => d.scan_at(bytes, at, final_input),
            #[cfg(feature = "lua")]
            Self::Lua(d) => d.scan_at(bytes, at, final_input),
            #[cfg(feature = "cpython")]
            Self::CPython(d) => d.scan_at(bytes, at, final_input),
            #[cfg(feature = "wasm")]
            Self::Wasm(d) => d.scan_at(bytes, at, final_input),
            #[cfg(feature = "riscv")]
            Self::Riscv(d) => d.scan_at(bytes, at, final_input),
        }
    }
}

// Forward projections directly to enabled compact records. No recognition or
// operand decisions live in this adapter.
macro_rules! project {
    ($view:expr, $method:ident($($arg:expr),*)) => {
        match $view {
            #[cfg(feature = "x86")]
            NativeView::X86(v) => v.$method($($arg),*),
            #[cfg(feature = "arm")]
            NativeView::Arm(v) => v.$method($($arg),*),
            #[cfg(feature = "mips")]
            NativeView::Mips(v) => v.$method($($arg),*),
            #[cfg(feature = "power")]
            NativeView::Power(v) => v.$method($($arg),*),
            #[cfg(feature = "cil")]
            NativeView::Cil(v) => v.$method($($arg),*),
            #[cfg(feature = "evm")]
            NativeView::Evm(v) => v.$method($($arg),*),
            #[cfg(feature = "lua")]
            NativeView::Lua(v) => v.$method($($arg),*),
            #[cfg(feature = "cpython")]
            NativeView::CPython(v) => v.$method($($arg),*),
            #[cfg(feature = "wasm")]
            NativeView::Wasm(v) => v.$method($($arg),*),
            #[cfg(feature = "riscv")]
            NativeView::Riscv(v) => v.$method($($arg),*),
        }
    }
}

impl<'a> NativeView<'a> {
    /// The decoder's profile.
    pub const fn profile(&self) -> Profile {
        match self {
            #[cfg(feature = "x86")]
            Self::X86(v) => *v.profile(),
            #[cfg(feature = "arm")]
            Self::Arm(v) => *v.profile(),
            #[cfg(feature = "mips")]
            Self::Mips(v) => v.profile(),
            #[cfg(feature = "power")]
            Self::Power(v) => v.profile(),
            #[cfg(feature = "cil")]
            Self::Cil(v) => v.profile(),
            #[cfg(feature = "evm")]
            Self::Evm(v) => v.profile(),
            #[cfg(feature = "lua")]
            Self::Lua(v) => v.profile(),
            #[cfg(feature = "cpython")]
            Self::CPython(v) => v.profile(),
            #[cfg(feature = "wasm")]
            Self::Wasm(v) => v.profile(),
            #[cfg(feature = "riscv")]
            Self::Riscv(v) => v.profile(),
        }
    }
    /// The encoded bytes, borrowed from the input.
    pub const fn bytes(&self) -> &'a [u8] {
        project!(self, bytes())
    }
    /// Address of the instruction.
    pub const fn ip(&self) -> u64 {
        project!(self, ip())
    }
    /// Length of the encoding in bytes.
    pub const fn len(&self) -> usize {
        project!(self, len())
    }
    /// Whether the encoding is empty. Decoded views never are.
    pub const fn is_empty(&self) -> bool {
        project!(self, is_empty())
    }
    /// Form ID.
    pub fn code(&self) -> u32 {
        project!(self, code())
    }
    /// Structural control flow.
    pub fn flow(&self) -> Flow {
        project!(self, flow())
    }
    /// Whether the form is available on the decoder's profile.
    pub const fn is_available(&self) -> bool {
        project!(self, is_available())
    }
    /// Target-specific modifier bits.
    pub fn modifiers(&self) -> u64 {
        project!(self, modifiers())
    }
    /// Byte offset from this instruction's start. Targets without prefixes return `0`.
    pub const fn opcode_offset(&self) -> usize {
        match self {
            #[cfg(feature = "x86")]
            Self::X86(v) => v.opcode_offset(),
            #[cfg(feature = "arm")]
            Self::Arm(_) => 0,
            #[cfg(feature = "mips")]
            Self::Mips(_) => 0,
            #[cfg(feature = "power")]
            Self::Power(_) => 0,
            #[cfg(feature = "cil")]
            Self::Cil(v) => v.opcode_offset(),
            #[cfg(feature = "evm")]
            Self::Evm(_) => 0,
            #[cfg(feature = "lua")]
            Self::Lua(_) => 0,
            #[cfg(feature = "cpython")]
            Self::CPython(v) => v.opcode_offset(),
            #[cfg(feature = "wasm")]
            Self::Wasm(_) => 0,
            #[cfg(feature = "riscv")]
            Self::Riscv(_) => 0,
        }
    }
    /// Mnemonic of the form.
    pub fn mnemonic(&self) -> &'static str {
        project!(self, mnemonic())
    }
    /// Explicit operand slots, padded with [`Operand::None`].
    pub fn operands(&self) -> [Operand<'a>; 5] {
        project!(self, operands())
    }
    /// The [`Summary`] of this view, found at `position` in the input.
    #[inline]
    pub fn summary(&self, position: usize) -> Summary {
        project!(self, summary(position))
    }
    /// Copy the exact span and incoming checkpoint without expanding the
    /// operands. Use the checkpoint passed to [NativeDecoder::visit] or
    /// captured just before reading this view. The byte position is supplied
    /// by the caller. A different IP or inconsistent Arm/MIPS/Power state is
    /// rejected. Instructions exceeding [`Snapshot`]'s 15-byte inline buffer
    /// return [`Error::Unsupported`].
    pub fn snapshot(&self, at: Checkpoint) -> Result<Snapshot> {
        if at.ip != self.ip() {
            return Err(Error::Context);
        }
        #[cfg(feature = "arm")]
        if matches!(self, Self::Arm(v) if v.state() != at.state) {
            return Err(Error::Context);
        }
        #[cfg(feature = "mips")]
        if matches!(self, Self::Mips(v) if v.state() != at.state) {
            return Err(Error::Context);
        }
        #[cfg(feature = "power")]
        if matches!(self, Self::Power(_) if at.state != State::default()) {
            return Err(Error::Context);
        }
        Snapshot::try_capture(self.profile(), at, self.bytes())
    }

    /// The complete, editable [`Instruction`], including its ordinary effects.
    pub fn expand(&self) -> Instruction<'a> {
        project!(self, expand())
    }
}

impl<'a> CompactView<'a> for NativeView<'a> {
    #[inline]
    fn bytes(&self) -> &'a [u8] {
        self.bytes()
    }
    #[inline]
    fn mnemonic(&self) -> &'static str {
        self.mnemonic()
    }
    #[inline]
    fn operands(&self) -> [Operand<'a>; 5] {
        self.operands()
    }
    #[inline]
    fn summary(&self, position: usize) -> Summary {
        self.summary(position)
    }
    #[inline]
    fn expand(&self) -> Instruction<'a> {
        self.expand()
    }
}
