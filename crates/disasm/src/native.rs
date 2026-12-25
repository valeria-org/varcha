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

macro_rules! decoder_match {
    ($self:expr, $d:ident => $body:expr) => {
        match $self {
            #[cfg(feature = "x86")]
            Self::X86($d) => $body,
            #[cfg(feature = "arm")]
            Self::Arm($d) => $body,
            #[cfg(feature = "mips")]
            Self::Mips($d) => $body,
            #[cfg(feature = "power")]
            Self::Power($d) => $body,
            #[cfg(feature = "cil")]
            Self::Cil($d) => $body,
            #[cfg(feature = "evm")]
            Self::Evm($d) => $body,
            #[cfg(feature = "lua")]
            Self::Lua($d) => $body,
            #[cfg(feature = "cpython")]
            Self::CPython($d) => $body,
            #[cfg(feature = "wasm")]
            Self::Wasm($d) => $body,
            #[cfg(feature = "riscv")]
            Self::Riscv($d) => $body,
        }
    };
}

impl NativeDecoder {
    /// Validate the complete profile, even when no input is available.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Unsupported`] for a target that is not enabled and
    /// the backend's profile errors, such as [`Error::Profile`], otherwise.
    pub fn new(profile: Profile) -> Result<Self> {
        macro_rules! arms {
            ($(($var:ident, $mod:ident, $feat:literal)),+ $(,)?) => {
                target_match!(profile.target, {
                    $(($var, $feat) => $mod::CompactDecoder::new(profile).map(Self::$var),)+
                }, _ => Err(Error::Unsupported))
            };
        }
        each_target!(arms)
    }

    /// The validated profile.
    pub const fn profile(&self) -> Profile {
        decoder_match!(self, d => d.profile())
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
        macro_rules! visit_variant {
            ($(($var:ident, $mod:ident, $feat:literal)),+ $(,)?) => {
                match self {
                    $(
                        #[cfg(feature = $feat)]
                        Self::$var(d) => visit_compact(d, bytes, cursor, final_input, limit, |at, view| {
                            accept(at, NativeView::$var(view))
                        }),
                    )+
                }
            };
        }
        each_target!(visit_variant)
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
        macro_rules! read_variant {
            ($(($var:ident, $mod:ident, $feat:literal)),+ $(,)?) => {
                match self {
                    $(
                        #[cfg(feature = $feat)]
                        Self::$var(d) => d
                            .read_at(bytes, at, final_input)
                            .map(|(v, s)| (NativeView::$var(v), s)),
                    )+
                }
            };
        }
        each_target!(read_variant)
    }

    #[inline]
    fn scan_at(&self, bytes: &[u8], at: Checkpoint, final_input: bool) -> Result<(Summary, State)> {
        decoder_match!(self, d => d.scan_at(bytes, at, final_input))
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
    /// Logical address advance in bytes (may exceed [`len`](Self::len) on
    /// truncated EVM `PUSH` immediates).
    #[inline]
    pub fn advance(&self) -> u64 {
        project!(self, advance())
    }
    /// Explicit operand slots padded with [`Operand::None`].
    pub fn operands(&self) -> [Operand<'a>; 5] {
        project!(self, operands())
    }
    /// Number of explicit operands populated by this view.
    pub fn operand_count(&self) -> usize {
        use varcha_core::CompactRecordView;
        project!(self, operand_count())
    }
    /// Explicit operand at `n`, or [`Operand::None`] past the last one.
    pub fn operand(&self, n: usize) -> Operand<'a> {
        use varcha_core::CompactRecordView;
        project!(self, operand(n))
    }
    /// Convert this borrowed view into its owned [`NativeRecord`].
    pub fn try_record(&self) -> Result<NativeRecord> {
        macro_rules! to_rec {
            ($(($var:ident, $mod:ident, $feat:literal)),+ $(,)?) => {
                match self {
                    $(
                        #[cfg(feature = $feat)]
                        Self::$var(v) => varcha_core::CompactRecordView::try_record(v)
                            .map(NativeRecord::$var),
                    )+
                }
            };
        }
        each_target!(to_rec)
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

    /// Format this borrowed compact view directly into `out` without allocating
    /// or expanding to a `304`-byte [`Instruction`].
    #[cfg(feature = "format")]
    pub fn format_to(&self, syntax: Syntax, out: &mut dyn core::fmt::Write) -> core::fmt::Result {
        project!(self, format_view(syntax, out))
    }

    /// Format this borrowed compact view directly into `storage` without allocating.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Capacity`] when `storage` is too small and
    /// [`Error::Unsupported`] when the backend rejects `syntax`.
    #[cfg(feature = "format")]
    pub fn format_into<'b>(&self, syntax: Syntax, storage: &'b mut [u8]) -> Result<&'b str> {
        let mut out = Buffer::new(storage);
        self.format_to(syntax, &mut out)
            .map_err(|_| Error::Unsupported)?;
        out.finish()
    }

    /// Format this borrowed compact view into an owned `String`, staging
    /// short lines on the stack first.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Unsupported`] when the backend rejects `syntax`.
    #[cfg(all(feature = "format", feature = "alloc"))]
    pub fn format(&self, syntax: Syntax) -> Result<alloc::string::String> {
        let mut stack = [0u8; 128];
        match self.format_into(syntax, &mut stack) {
            Ok(text) => Ok(alloc::string::String::from(text)),
            Err(Error::Capacity(_)) => {
                let mut out = alloc::string::String::new();
                self.format_to(syntax, &mut out)
                    .map_err(|_| Error::Unsupported)?;
                Ok(out)
            }
            Err(err) => Err(err),
        }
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
