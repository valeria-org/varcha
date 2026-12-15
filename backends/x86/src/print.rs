//! x86 listings in five styles. One generic body writes either into a
//! fixed byte buffer (`format`, `format_with` and span-free `render`) or
//! through a `Printer` that records spans and resolves symbols. The
//! common unprefixed instructions take a plain path, and `Syntax::Fast`
//! with its default options a minimal one. Both read general and packed
//! records alike.
use super::*;
use core::fmt::{self, Write};
use varcha_core::{
    Syntax,
    printing::{Printer, ReferenceKind, Role, Symbol},
};

mod fast;
mod names;
mod number;
mod options;
mod out;
mod plain;
mod pseudo;
mod view;

use number::Pad;
pub use options::{
    Affixes, ConditionA, ConditionAe, ConditionB, ConditionBe, ConditionE, ConditionG, ConditionGe,
    ConditionL, ConditionLe, ConditionNe, ConditionNp, ConditionP, Conditions, FormatOptions,
    Immediates, MemorySize, NumberBase, OperandOptions, OperandOptionsProvider,
};
use out::{Case, Out, Scoped, Text, Tokens};
use view::{Form, Names, Packed, View};

static DEFAULTS: [FormatOptions<'static>; 6] = [
    FormatOptions::new(Syntax::Default),
    FormatOptions::new(Syntax::Intel),
    FormatOptions::new(Syntax::Gas),
    FormatOptions::new(Syntax::Nasm),
    FormatOptions::new(Syntax::Masm),
    FormatOptions::new(Syntax::Fast),
];

fn defaults(syntax: Syntax) -> &'static FormatOptions<'static> {
    &DEFAULTS[match syntax {
        Syntax::Default => 0,
        Syntax::Intel => 1,
        Syntax::Gas => 2,
        Syntax::Nasm => 3,
        Syntax::Masm => 4,
        Syntax::Fast => 5,
    }]
}

/// Whether `f` selects the minimal Fast path: the default Fast options.
#[inline]
fn minimal(f: &FormatOptions<'_>) -> bool {
    core::ptr::eq(f, &DEFAULTS[5]) || f.syntax == Syntax::Fast && *f == DEFAULTS[5]
}

/// Passes a writer of any type to the buffered paths.
struct Dyn<'w, W: ?Sized>(&'w mut W);

impl<W: Write + ?Sized> Write for Dyn<'_, W> {
    #[inline]
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.0.write_str(s)
    }
}

/// Format with the default settings of one syntax.
#[inline]
pub fn format<W: Write + ?Sized>(i: &Instruction<'_>, syntax: Syntax, out: &mut W) -> fmt::Result {
    format_with(i, defaults(syntax), out)
}

/// Format with explicit options. The text is written with one call.
#[inline]
pub fn format_with<W: Write + ?Sized>(
    i: &Instruction<'_>,
    f: &FormatOptions<'_>,
    out: &mut W,
) -> fmt::Result {
    if minimal(f)
        && let Some(result) = fast::fast(i, out)
    {
        return result;
    }
    buffered(i, f, &mut Dyn(out))
}

#[inline(never)]
fn buffered(i: &Instruction<'_>, f: &FormatOptions<'_>, out: &mut dyn Write) -> fmt::Result {
    let mut text = Text::new(out, case(f));
    body(i, f, &mut text);
    text.finish()
}

/// Format a packed record with the default settings of one syntax.
///
/// `source` holds the record's encoded bytes, as for
/// [`Inst::to_instruction`]. Pass an empty slice for an edited or
/// constructed record. The text equals that of
/// `format(&inst.to_instruction(profile, source), syntax, out)` with the
/// default profile in the record's mode. Reuse an [`InstFormatter`] to
/// list many records: the record rebuilds its mnemonic on every call.
pub fn format_inst<W: Write + ?Sized>(
    inst: &Inst,
    source: &[u8],
    syntax: Syntax,
    out: &mut W,
) -> fmt::Result {
    format_inst_with(inst, source, defaults(syntax), out)
}

/// Format a packed record with explicit options. See [`format_inst`].
pub fn format_inst_with<W: Write + ?Sized>(
    inst: &Inst,
    source: &[u8],
    f: &FormatOptions<'_>,
    out: &mut W,
) -> fmt::Result {
    packed(
        &Packed::new(inst, source, &Form::of(inst)),
        f,
        minimal(f),
        out,
    )
}

/// Lists packed records with one set of options.
///
/// A packed record rebuilds its mnemonic from the form ID, which takes
/// longer than listing a plain instruction. The formatter keeps the
/// mnemonic and plain-path facts of recently listed forms in a 1024-entry
/// table of about 40 KiB, so a stream of records looks each form up once.
/// The output of [`format`](Self::format) is that of [`format_inst_with`]
/// with the same options.
#[derive(Clone)]
pub struct InstFormatter<'a> {
    options: FormatOptions<'a>,
    minimal: bool,
    names: Names,
}

impl<'a> InstFormatter<'a> {
    /// A formatter with explicit options.
    pub fn new(options: FormatOptions<'a>) -> Self {
        Self {
            minimal: minimal(&options),
            options,
            names: Names::new(),
        }
    }
    /// A formatter with the default settings of one syntax.
    pub fn with_syntax(syntax: Syntax) -> Self {
        Self::new(*defaults(syntax))
    }
    /// The options in use.
    pub fn options(&self) -> &FormatOptions<'a> {
        &self.options
    }
    /// Format one record. `source` holds its encoded bytes, as for
    /// [`Inst::to_instruction`], or is empty.
    #[inline]
    pub fn format<W: Write + ?Sized>(
        &mut self,
        inst: &Inst,
        source: &[u8],
        out: &mut W,
    ) -> fmt::Result {
        let form = self.names.get(inst);
        packed(
            &Packed::new(inst, source, form),
            &self.options,
            self.minimal,
            out,
        )
    }
    /// Format one record into the bytes of `out` and return the length of
    /// its text, which is the UTF-8 of [`format`](Self::format). Bytes of
    /// `out` past the text may change.
    ///
    /// A `fmt::Write` destination takes text as `str`, so a line built in
    /// a buffer must pass a UTF-8 check before it is written, and that
    /// check reads the bytes that the pieces were just stored as, which
    /// the processor cannot forward from the overlapping stores. A byte
    /// destination needs no check. For `Syntax::Fast` with its default
    /// options and the shapes that compiled code uses most, the pieces go
    /// straight into `out`, with fixed-size moves, when it holds 128 bytes.
    ///
    /// # Errors
    ///
    /// [`Error::Capacity`] with the length of the text when `out` is
    /// shorter than it, and [`Error::Unsupported`] where
    /// [`format`](Self::format) fails.
    pub fn format_bytes(
        &mut self,
        inst: &Inst,
        source: &[u8],
        out: &mut [u8],
    ) -> varcha_core::Result<usize> {
        let form = self.names.get(inst);
        let v = Packed::new(inst, source, form);
        if self.minimal {
            if let Some(len) = fast::fast_bytes(&v, out) {
                return Ok(len);
            }
            // A short destination takes a line built on the stack.
            let mut line = [0; fast::LINE];
            if out.len() < fast::LINE
                && let Some(len) = fast::fast_bytes(&v, &mut line)
            {
                let dst = out
                    .get_mut(..len)
                    .ok_or(varcha_core::Error::Capacity(len))?;
                dst.copy_from_slice(&line[..len]);
                return Ok(len);
            }
        }
        let mut sink = Bytes { out, len: 0 };
        packed(&v, &self.options, self.minimal, &mut sink)
            .map_err(|_| varcha_core::Error::Unsupported)?;
        if sink.len > sink.out.len() {
            return Err(varcha_core::Error::Capacity(sink.len));
        }
        Ok(sink.len)
    }
}

/// A byte destination that counts the text it cannot hold.
struct Bytes<'b> {
    out: &'b mut [u8],
    len: usize,
}

impl Write for Bytes<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let end = self.len + s.len();
        if let Some(dst) = self.out.get_mut(self.len..end) {
            dst.copy_from_slice(s.as_bytes());
        }
        self.len = end;
        Ok(())
    }
}

impl Default for InstFormatter<'_> {
    fn default() -> Self {
        Self::with_syntax(Syntax::Default)
    }
}

impl fmt::Debug for InstFormatter<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InstFormatter")
            .field("options", &self.options)
            .finish_non_exhaustive()
    }
}

#[inline]
fn packed<W: Write + ?Sized>(
    v: &Packed<'_, '_>,
    f: &FormatOptions<'_>,
    minimal: bool,
    out: &mut W,
) -> fmt::Result {
    if minimal && let Some(result) = fast::fast(v, out) {
        return result;
    }
    packed_buffered(v, f, &mut Dyn(out))
}

#[inline(never)]
fn packed_buffered(v: &Packed<'_, '_>, f: &FormatOptions<'_>, out: &mut dyn Write) -> fmt::Result {
    let mut text = Text::new(out, case(f));
    if !plain::plain(v, f, &mut text) {
        v.with_record(|i| general(i, f, &mut text, Listing))
    }
    text.finish()
}

/// Render through a printer with the shared options. Spans, operand
/// slots and symbol resolution follow the printing contract.
pub fn render(i: &Instruction<'_>, out: &mut Printer<'_, '_>) -> fmt::Result {
    out.begin(i.profile.target);
    let f = FormatOptions::from_printing(&out.options);
    if out.is_plain() {
        let mut text = Text::new(out, case(&f));
        body(i, &f, &mut text);
        return text.finish();
    }
    // The printer applies its own case to mnemonics, prefixes and registers.
    let mut tokens = Tokens::new(out, Case::default());
    body(i, &f, &mut tokens);
    tokens.finish()
}

/// Render through a printer with explicit x86 options. The printer's own
/// syntax, radix, case and alias settings are ignored for this listing.
pub fn render_with(
    i: &Instruction<'_>,
    f: &FormatOptions<'_>,
    out: &mut Printer<'_, '_>,
) -> fmt::Result {
    out.begin(i.profile.target);
    let saved = out.options;
    out.options.uppercase_mnemonics = false;
    out.options.uppercase_registers = false;
    let mut tokens = Tokens::new(out, case(f));
    body(i, f, &mut tokens);
    let result = tokens.finish();
    out.options = saved;
    result
}

/// Format with explicit options, asking `provider` for the options of
/// each operand that is not a register.
///
/// This is the counterpart of iced's `FormatterOptionsProvider`. With a
/// provider that changes nothing, the text equals that of [`format_with`]
/// in every syntax, Fast included. The provider changes the fields of
/// [`OperandOptions`] for one operand at a time. A packed record lists
/// through [`Inst::to_instruction`]. Nothing allocates, and
/// [`format_with`] and the other listing paths run the same instructions
/// as before providers existed.
///
/// ```
/// use varcha_core::{Instruction, Syntax};
/// use varcha_x86::{DEFAULT, FormatOptions, NumberBase, OperandOptions};
/// use varcha_x86::{decode_fields, format_with_provider};
///
/// // mov dword ptr [rax + 0x10], 0x64: the immediate in decimal.
/// let (i, _) = decode_fields(DEFAULT, &[0xc7, 0x40, 0x10, 0x64, 0, 0, 0], 0x1000, true)?;
/// let mut decimal = |_: &Instruction<'_>, operand: usize, o: &mut OperandOptions<'_>| {
///     if operand == 1 {
///         o.number_base = NumberBase::Decimal;
///     }
/// };
/// let mut text = String::new();
/// format_with_provider(&i, &FormatOptions::new(Syntax::Intel), &mut decimal, &mut text)?;
/// assert_eq!(text, "mov dword ptr [rax + 0x10], 100");
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn format_with_provider<'a, W: Write + ?Sized>(
    i: &Instruction<'_>,
    f: &FormatOptions<'a>,
    provider: &mut dyn OperandOptionsProvider<'a>,
    out: &mut W,
) -> fmt::Result {
    provided(i, f, provider, &mut Dyn(out))
}

// The provider paths list into `Scoped` sinks, so that their copies of
// the listing body share no generic function with the default paths: a
// second caller would change how the compiler inlines those. They take a
// trait object and no type parameter, so that no private function of
// this module becomes reachable from other crates.
#[inline(never)]
fn provided<'a>(
    i: &Instruction<'_>,
    f: &FormatOptions<'a>,
    provider: &mut dyn OperandOptionsProvider<'a>,
    out: &mut dyn Write,
) -> fmt::Result {
    let mut text = Scoped(Text::new(out, case(f)));
    general(i, f, &mut text, Provided(provider));
    text.0.finish()
}

/// [`render_with`] with a provider of per-operand options, as in
/// [`format_with_provider`]. Spans, operand slots and the printer's
/// resolver behave as in `render_with`.
pub fn render_with_provider<'a>(
    i: &Instruction<'_>,
    f: &FormatOptions<'a>,
    provider: &mut dyn OperandOptionsProvider<'a>,
    out: &mut Printer<'_, '_>,
) -> fmt::Result {
    out.begin(i.profile.target);
    let saved = out.options;
    out.options.uppercase_mnemonics = false;
    out.options.uppercase_registers = false;
    let mut tokens = Scoped(Tokens::new(out, case(f)));
    general(i, f, &mut tokens, Provided(provider));
    let result = tokens.0.finish();
    out.options = saved;
    result
}

/// Where `operands` takes the options of one operand from. `Listing`
/// keeps the listing's options and compiles to nothing, so the listing
/// paths run the same instructions as without providers.
trait Hook<'a> {
    const ACTIVE: bool;
    fn options(
        &mut self,
        i: &Instruction<'_>,
        operand: usize,
        f: &FormatOptions<'a>,
    ) -> FormatOptions<'a>;
}

struct Listing;

impl<'a> Hook<'a> for Listing {
    const ACTIVE: bool = false;
    #[inline(always)]
    fn options(
        &mut self,
        _: &Instruction<'_>,
        _: usize,
        f: &FormatOptions<'a>,
    ) -> FormatOptions<'a> {
        *f
    }
}

struct Provided<'p, 'a>(&'p mut dyn OperandOptionsProvider<'a>);

impl<'a> Hook<'a> for Provided<'_, 'a> {
    const ACTIVE: bool = true;
    fn options(
        &mut self,
        i: &Instruction<'_>,
        operand: usize,
        f: &FormatOptions<'a>,
    ) -> FormatOptions<'a> {
        let mut o = OperandOptions::of(f);
        self.0.operand_options(i, operand, &mut o);
        o.apply_to(*f)
    }
}

fn case(f: &FormatOptions<'_>) -> Case {
    Case::default()
        .with(Role::Mnemonic, f.uppercase_mnemonics)
        .with(Role::Prefix, f.uppercase_prefixes)
        .with(Role::Register, f.uppercase_registers)
        .with(Role::Keyword, f.uppercase_keywords)
        .with(Role::Decorator, f.uppercase_decorators)
}

/// Facts about one instruction and the selected dialect.
struct Ctx<'f, 'a> {
    f: &'f FormatOptions<'a>,
    syntax: Syntax,
    gas: bool,
    fast: bool,
    masm: bool,
    nasm: bool,
    key: u16,
    group: u8,
    size: u16,
}

#[inline]
fn register<'s, O: Out<'s>>(out: &mut O, c: &Ctx<'_, '_>, id: u16, gas: bool) {
    out.open(Role::Register);
    if gas && !c.f.gas_naked_registers && names::valid(id) {
        out.byte(b'%');
    }
    out.name(names::register(id));
    out.close();
}

/// A fixed register name such as a segment or `rip`, with the GAS sigil.
fn fixed_register<'s, O: Out<'s>>(out: &mut O, c: &Ctx<'_, '_>, name: &str) {
    out.open(Role::Register);
    if c.gas && !c.f.gas_naked_registers {
        out.byte(b'%');
    }
    out.raw(name);
    out.close();
}

fn prefix<'s, O: Out<'s>>(out: &mut O, name: &str) {
    out.token(Role::Prefix, name);
    out.byte(b' ');
}

fn segment_name(prefix: u64) -> &'static str {
    match prefix {
        0x26 => "es",
        0x2e => "cs",
        0x36 => "ss",
        0x3e => "ds",
        0x64 => "fs",
        0x65 => "gs",
        _ => "",
    }
}

// Keep explicit widths where the other operands and the mnemonic alone
// cannot distinguish forms. Fast syntax is a compact inspection view.
fn fast_width<'a, V: View<'a>>(i: &V, key: u16) -> bool {
    if matches!(i.mnemonic().as_bytes(), b"fldcw" | b"fnstcw" | b"fnstsw") {
        return false;
    }
    if compact_vector_length(i)
        || matches!(
            i.mnemonic().as_bytes(),
            b"movsx"
                | b"movzx"
                | b"crc32"
                | b"ptwrite"
                | b"jmpe"
                | b"nop"
                | b"cvtsi2sd"
                | b"cvtsi2ss"
                | b"vcvtsi2sd"
                | b"vcvtsi2ss"
                | b"vcvtsi2sh"
                | b"vcvtusi2sd"
                | b"vcvtusi2ss"
                | b"vcvtusi2sh"
        )
    {
        return true;
    }
    matches!(key,0x80..=0x83 | 0x8f | 0xc0..=0xc1 | 0xc6..=0xc7 | 0xd0..=0xd3
        | 0xd8..=0xdf | 0xf6..=0xf7 | 0xfe..=0xff | 0x1ba)
        && i.modifiers() & NDD == 0
}

// Absolute offsets and base-free VSIB have no scalar register to spell
// their address size. The vector index names neither a 32- nor 64-bit address.
fn address_size_hidden(operand: &Operand<'_>) -> bool {
    matches!(operand, Operand::Mem(m)
        if m.base == 0 && m.target.is_none()
        && (m.index == 0 || Register::from_id(m.index).is_ok_and(|r| r.bits() >= 128)))
}

// A broadcast specifies only the scalar width. A mask destination or a
// narrowing conversion may leave two or three possible source lengths.
fn needs_vector_length<'a, V: View<'a>>(i: &V) -> bool {
    // Every listed conversion is a VEX or EVEX form.
    let name = i.mnemonic();
    if !name.starts_with('v') {
        return false;
    }
    let code = i.code();
    match name.as_bytes() {
        b"vfpclassph" | b"vfpclassps" | b"vfpclasspd" | b"vcvtpd2ph" | b"vcvtqq2ph"
        | b"vcvtuqq2ph" => true,
        b"vcvtpd2ps" | b"vcvtqq2ps" | b"vcvttpd2dq" | b"vcvtpd2dq" | b"vcvtneps2bf16"
        | b"vcvtdq2ph" | b"vcvtudq2ph" | b"vcvtps2phx" | b"vcvttpd2udq" | b"vcvtpd2udq"
        | b"vcvtuqq2ps" => code_width(code) < 512,
        _ => {
            satcvtds::contains(forms::key(code)) && (code >> 10) & 15 == 4 && code_width(code) < 512
        }
    }
}

/// The operation width of a form ID, as `width` reports it.
#[inline(always)]
fn code_width(code: u32) -> u16 {
    u16::from(forms::from_size_tag(((code >> 14) & 15) as u8)) * 8
}

/// Address width of a record, as `address_bits` reports it.
#[inline(always)]
fn view_address_bits<'a, V: View<'a>>(i: &V) -> u8 {
    address_bits(
        Profile {
            mode: i.mode(),
            ..DEFAULT
        },
        i.modifiers(),
    )
}

// AT&T has no size keyword, so the VL suffix must select the memory
// source wherever the destination does not. FP16 and BF16 to FP8 halve
// the width, so only a ZMM source has a YMM result. FP32 to FP8 and
// FP16 or BF16 to FP4 or INT4 quarter it, and VFPCLASSBF16 writes a mask,
// so every length has the same destination. LLVM MC 21 spells the AVX10.2
// forms with these suffixes, as for VCVTPD2PS.
fn gas_vector_length<'a, V: View<'a>>(i: &V) -> bool {
    needs_vector_length(i)
        || match i.mnemonic().as_bytes() {
            b"vcvtph2bf8" | b"vcvtph2bf8s" | b"vcvtph2hf8" | b"vcvtph2hf8s" | b"vcvtbf162bf8"
            | b"vcvtbf162bf8s" | b"vcvtbf162hf8" | b"vcvtbf162hf8s" | b"vcvtbf162uf8"
            | b"vcvtbf162uf8s" => code_width(i.code()) < 512,
            b"vcvtps2bf8" | b"vcvtps2bf8s" | b"vcvtps2hf8" | b"vcvtps2hf8s" | b"vcvtrops2hf8"
            | b"vcvtrops2hf8s" | b"vcvtph2bf4s" | b"vcvtph2sns" | b"vcvtph2uns"
            | b"vcvtbf162bf4s" | b"vcvtbf162sns" | b"vcvtbf162uns" | b"vfpclassbf16" => true,
            _ => false,
        }
}

// For AVX10.2/3 single-source conversions to FP8, only the ZMM input
// has a YMM result. FP4/INT4 always writes XMM for a single source.
// Paired and biased inputs have another full-width register in the text.
fn compact_vector_length<'a, V: View<'a>>(i: &V) -> bool {
    needs_vector_length(i)
        || i.mnemonic() == "vfpclassbf16"
        || i.modifiers() & EVEX != 0 && i.with_record(evex_vector_length)
}

#[inline(never)]
fn evex_vector_length(i: &Instruction<'_>) -> bool {
    matches!(i.operands(), [Operand::Reg(_), Operand::Mem(_)])
        && (Int4Convert::of(i).is_some()
            || width(i) < 512 && AvxConvert::of(i).is_some_and(AvxConvert::narrow))
}

fn notrack(i: &Instruction<'_>) -> bool {
    forms::key(i.code) == 0xff
        && matches!((i.code >> 10) & 15, 2 | 4)
        && (i.modifiers & SEGMENT_MASK) >> 8 == 0x3e
}

// The width of a memory operand is implied when another explicit register
// operand has the same width and the form has no other source length.
fn width_implied<'a, V: View<'a>>(i: &V, m: &Memory, minimal: bool) -> bool {
    if i.modifiers() & BROADCAST != 0 || compact_vector_length(i) {
        return false;
    }
    // A shift or rotate count in CL says nothing about the data width.
    // CRC32, PTWRITE, MOVZX and MOVSX accept several source widths for one
    // register.
    let name = i.mnemonic().as_bytes();
    if matches!(name, b"crc32" | b"ptwrite" | b"movzx" | b"movsx") {
        return false;
    }
    let count = matches!(
        name,
        b"rol" | b"ror" | b"rcl" | b"rcr" | b"shl" | b"sal" | b"shr" | b"sar"
    );
    (0..i.count()).any(|k| match i.operand(k) {
        Operand::Reg(id) if count && id == Register::CL.id() => false,
        Operand::Reg(id) => Register::from_id(id).is_ok_and(|r| {
            !r.is_opmask()
                && (r.bits() == m.width
                    || minimal && r.bits() >= 128 && !r.is_bnd() && r.id() != Register::BSR0.id())
        }),
        _ => false,
    })
}

// Forms whose operation fixes the memory width. The names come first so
// a packed LEA needs no general record.
#[inline(never)]
fn size_hidden<'a, V: View<'a>>(v: &V, c: &Ctx<'_, '_>, m: &Memory) -> bool {
    let name = v.mnemonic().as_bytes();
    matches!(
        name,
        b"lea"
            | b"bound"
            | b"fldenv"
            | b"fnstenv"
            | b"frstor"
            | b"fnsave"
            | b"lfs"
            | b"lgs"
            | b"lss"
            | b"clrssbsy"
    ) || c.nasm && matches!(name, b"cmpxchg8b" | b"cmpxchg16b" | b"lds" | b"les")
        || v.with_record(|i| {
            is_amx(i)
                || mpx_op(i).is_some_and(|k| k != MpxOp::Bndmov)
                || matches!(m.width, 0 | 4096) && is_state(i)
                || key_locker_op(i).is_some()
                || descriptor_op(i).is_some_and(|_| descriptor::memory_only(c.key, c.group))
        })
}

// Size keywords for the memory operand.
fn memory_size<'s, O: Out<'s>>(
    out: &mut O,
    c: &Ctx<'_, '_>,
    i: &Instruction<'_>,
    m: &Memory,
    bcst: bool,
) {
    let (fast, nasm, gas) = (c.fast, c.nasm, c.gas);
    let key = c.key;
    if fast && x87::is_opcode(key) && matches!(m.width, 112 | 224 | 752 | 864) {
        // The size in the type name carries the operand-size selection.
        out.keyword(match m.width {
            112 => "fpuenv14 ptr ",
            224 => "fpuenv28 ptr ",
            752 => "fpustate94 ptr ",
            _ => "fpustate108 ptr ",
        });
    } else if nasm && far_offset_bits(i).is_some() {
        out.keyword(match m.width {
            32 => "word far ",
            48 => "dword far ",
            80 => "qword far ",
            _ => "? far ",
        });
    } else if !gas && m.width != 0 && show_size(c, i, m, bcst) {
        size_keyword(out, c, i.operands(), m, bcst);
    }
}

// Whether the size keyword of an ordinary memory operand is shown.
#[inline]
fn show_size<'a, V: View<'a>>(c: &Ctx<'_, '_>, i: &V, m: &Memory, bcst: bool) -> bool {
    let shown = if c.fast {
        match c.f.memory_size {
            MemorySize::Always => true,
            MemorySize::Default => bcst || fast_width(i, c.key),
            MemorySize::Minimal => bcst || fast_width(i, c.key) && !width_implied(i, m, true),
            MemorySize::Never => bcst,
        }
    } else {
        match c.f.memory_size {
            MemorySize::Always => true,
            MemorySize::Default => bcst || !width_implied(i, m, false),
            MemorySize::Minimal => bcst || !width_implied(i, m, true),
            MemorySize::Never => bcst,
        }
    };
    shown && !(plain::SIZE_RULES.has(c.key) && size_hidden(i, c, m))
}

fn size_keyword<'s, O: Out<'s>>(
    out: &mut O,
    c: &Ctx<'_, '_>,
    ops: &[Operand<'_>],
    m: &Memory,
    bcst: bool,
) {
    size_keyword_mm(out, c, || ops.iter().copied().any(is_mm), m, bcst)
}

fn is_mm(o: Operand<'_>) -> bool {
    matches!(o, Operand::Reg(id) if Register::from_id(id).is_ok_and(Register::is_mm))
}

/// `size_keyword` with the MASM test for an MMX register operand, which
/// runs only for a 64-bit MASM operand.
#[inline]
fn size_keyword_mm<'s, O: Out<'s>>(
    out: &mut O,
    c: &Ctx<'_, '_>,
    mm: impl FnOnce() -> bool,
    m: &Memory,
    bcst: bool,
) {
    let nasm = c.nasm;
    out.keyword(match m.width {
        8 => "byte",
        16 => "word",
        32 => "dword",
        48 => "fword",
        64 if c.masm && mm() => "mmword",
        64 => "qword",
        80 if nasm => "tword",
        80 => "tbyte",
        128 if nasm => "oword",
        256 if nasm => "yword",
        512 if nasm => "zword",
        128 => "xmmword",
        256 => "ymmword",
        512 => "zmmword",
        _ => "?",
    });
    out.keyword(if nasm {
        " "
    } else if bcst {
        " bcst "
    } else {
        " ptr "
    });
}

/// An unprefixed memory operand without an instruction-relative target.
/// The plain path guarantees no segment, broadcast or address form.
#[inline]
fn memory_plain<'s, 'a, O: Out<'s>, V: View<'a>>(out: &mut O, c: &Ctx<'_, '_>, i: &V, m: Memory) {
    let f = c.f;
    if m.target.is_some()
        || f.always_show_segment_register
        || c.masm && (f.masm_add_ds_prefix32 || !f.masm_displ_in_brackets)
    {
        return i.with_record(|i| memory(out, c, i, m));
    }
    if c.gas {
        let show_zero = f.show_zero_displacements && (m.base != 0 || m.index != 0);
        if m.displacement != 0 || show_zero || m.base == 0 && m.index == 0 {
            displacement(out, c, i, m.displacement, false);
        }
        if m.base != 0 || m.index != 0 {
            let comma = if f.gas_space_after_memory_operand_comma {
                ", "
            } else {
                ","
            };
            out.byte(b'(');
            if f.space_after_memory_bracket {
                out.byte(b' ');
            }
            if m.base != 0 {
                register(out, c, m.base, true);
            }
            if m.index != 0 {
                out.raw(comma);
                register(out, c, m.index, true);
                // AT&T defaults to scale 1. Varcha spells it by default.
                if m.scale > 1 || c.f.always_show_scale {
                    out.raw(comma);
                    number::decimal(out, Role::Scale, u64::from(m.scale.max(1)));
                }
            }
            if f.space_after_memory_bracket {
                out.byte(b' ');
            }
            out.byte(b')');
        }
        return;
    }
    if m.width != 0 && show_size(c, i, &m, false) {
        size_keyword_mm(
            out,
            c,
            || (0..i.count()).any(|k| is_mm(i.operand(k))),
            &m,
            false,
        );
    }
    open_bracket(out, c);
    let mut term = m.base != 0;
    if term {
        register(out, c, m.base, false);
    }
    if m.index != 0 {
        if term {
            plus(out, c, false);
        }
        let scale = m.scale > 1 || c.fast && m.base == 0 || f.always_show_scale;
        let mul = if f.space_between_memory_mul_operators {
            " * "
        } else {
            "*"
        };
        if scale && f.scale_before_index {
            number::decimal(out, Role::Scale, u64::from(m.scale.max(1)));
            out.raw(mul);
        }
        register(out, c, m.index, false);
        if scale && !f.scale_before_index {
            out.raw(mul);
            number::decimal(out, Role::Scale, u64::from(m.scale.max(1)));
        }
        term = true;
    }
    if m.displacement != 0 || !term || f.show_zero_displacements {
        displacement(out, c, i, m.displacement, term);
    }
    close_bracket(out, c)
}

// The segment that applies without an override prefix.
fn default_segment(i: &Instruction<'_>, m: &Memory) -> &'static str {
    let base = Register::from_id(m.base).map_or(u8::MAX, Register::index);
    if strings::opcode(forms::key(i.code)) && base == 7 {
        "es"
    } else if m.target.is_none() && matches!(base, 4 | 5) && m.base != 0 {
        "ss"
    } else {
        "ds"
    }
}

fn plus<'s, O: Out<'s>>(out: &mut O, c: &Ctx<'_, '_>, negative: bool) {
    let spaced = c.f.space_between_memory_add_operators;
    out.raw(match (spaced, negative) {
        (false, true) => "-",
        (false, false) => "+",
        (true, true) => " - ",
        (true, false) => " + ",
    });
}

fn open_bracket<'s, O: Out<'s>>(out: &mut O, c: &Ctx<'_, '_>) {
    out.byte(b'[');
    if c.f.space_after_memory_bracket {
        out.byte(b' ');
    }
}

fn close_bracket<'s, O: Out<'s>>(out: &mut O, c: &Ctx<'_, '_>) {
    if c.f.space_after_memory_bracket {
        out.byte(b' ');
    }
    out.byte(b']');
}

fn symbol<'s, O: Out<'s>>(out: &mut O, c: &Ctx<'_, '_>, s: Symbol<'_>, address: u64, pad: Pad) {
    out.token(Role::Symbol, s.name);
    if s.addend != 0 {
        out.token(Role::Operator, if s.addend < 0 { "-" } else { "+" });
        number::addend(out, c.f, s.addend.unsigned_abs());
    }
    if c.f.show_symbol_address {
        out.raw(" (");
        number::number(out, c.f, Role::Address, address, pad);
        out.byte(b')');
    }
}

fn displacement_bits(i: &Instruction<'_>) -> u32 {
    match decode_fields(i.profile, i.bytes, i.ip, true) {
        Ok((_, fields)) => fields.displacement.map_or(0, |s| u32::from(s.len) * 8),
        Err(_) => u32::from(address_bits(i.profile, i.modifiers)),
    }
}

// A displacement with its sign. Unsigned displacements wrap at the
// address width.
fn displacement<'s, 'a, O: Out<'s>, V: View<'a>>(
    out: &mut O,
    c: &Ctx<'_, '_>,
    i: &V,
    d: i64,
    leading: bool,
) {
    let pad = if c.f.displacement_leading_zeros {
        Pad::Displacement(i.with_record(displacement_bits))
    } else {
        Pad::None
    };
    if d < 0 && !c.f.signed_memory_displacements {
        let bits = view_address_bits(i);
        let value = (d as u64) & (u64::MAX >> (64 - u32::from(bits)));
        if leading {
            plus(out, c, false);
        }
        return number::number(out, c.f, Role::Displacement, value, pad);
    }
    if leading {
        plus(out, c, d < 0);
    } else if d < 0 {
        out.byte(b'-');
    }
    number::number(out, c.f, Role::Displacement, d.unsigned_abs(), pad);
}

fn memory<'s, O: Out<'s>>(out: &mut O, c: &Ctx<'_, '_>, i: &Instruction<'_>, m: Memory) {
    let (gas, fast, nasm, masm) = (c.gas, c.fast, c.nasm, c.masm);
    let syntax = c.syntax;
    let key = c.key;
    let bcst = (masm || fast)
        && i.modifiers & BROADCAST != 0
        && evex_options(i).is_some_and(|o| o.broadcast);
    let ip = if address_bits(i.profile, i.modifiers) == 32 {
        "eip"
    } else {
        "rip"
    };
    let mut seg = if strings::opcode(key) && Register::from_id(m.base).is_ok_and(|r| r.index() == 7)
    {
        if (fast || masm) && i.modifiers & SEGMENT_MASK == 0 {
            ""
        } else {
            "es"
        }
    } else if notrack(i)
        && (i.profile.mode == 64
            || !Register::from_id(m.base).is_ok_and(|r| matches!(r.index(), 4 | 5)))
    {
        // DS can still change a BP/SP-relative memory reference in legacy modes.
        ""
    } else {
        segment_name((i.modifiers & SEGMENT_MASK) >> 8)
    };
    if seg.is_empty() && c.f.always_show_segment_register {
        seg = default_segment(i, &m);
    }
    if seg.is_empty()
        && masm
        && c.f.masm_add_ds_prefix32
        && i.profile.mode != 64
        && m.base == 0
        && m.index == 0
        && m.target.is_none()
    {
        seg = "ds";
    }
    memory_size(out, c, i, &m, bcst);
    // NASM places the segment override inside the effective address.
    if nasm {
        open_bracket(out, c);
    }
    if !seg.is_empty() {
        fixed_register(out, c, seg);
        out.byte(b':');
    }
    let absolute = !c.f.rip_relative_addresses;
    if let Some(target) = m.target
        && let Some(s) = out.resolve(ReferenceKind::Memory, target)
    {
        let pad = Pad::Branch(u32::from(address_bits(i.profile, i.modifiers)));
        if gas {
            symbol(out, c, s, target, pad);
            out.byte(b'(');
            fixed_register(out, c, ip);
            return out.byte(b')');
        }
        if !nasm {
            if masm && !c.f.masm_symbol_displ_in_brackets {
                return symbol(out, c, s, target, pad);
            }
            open_bracket(out, c);
        }
        if nasm {
            out.keyword("rel ");
        } else if syntax != Syntax::Masm && !fast {
            fixed_register(out, c, ip);
            plus(out, c, false);
        }
        symbol(out, c, s, target, pad);
        return close_bracket(out, c);
    }
    // Unplaced instructions have an absolute destination but no usable
    // displacement yet. Never treat a template's old displacement as current.
    if let Some(target) = m.target
        && absolute
        && (fast || !nasm && !i.bytes.is_empty())
    {
        let pad = Pad::Branch(u32::from(address_bits(i.profile, i.modifiers)));
        if gas {
            return number::number(out, c.f, Role::Address, target, pad);
        }
        open_bracket(out, c);
        number::number(out, c.f, Role::Address, target, pad);
        return close_bracket(out, c);
    }
    if let Some(target) = m.target
        && i.bytes.is_empty()
    {
        out.keyword(if gas {
            "rel("
        } else if nasm {
            "rel "
        } else {
            "[rel "
        });
        number::number(out, c.f, Role::Address, target, Pad::None);
        return out.byte(if gas { b')' } else { b']' });
    }
    if matches!(key, 0xa0..=0xa3) {
        if !gas && !nasm {
            open_bracket(out, c);
        }
        if nasm && (i.profile.mode == 64 || i.modifiers & ADDR_OVERRIDE != 0) {
            out.keyword(match address_bits(i.profile, i.modifiers) {
                16 => "word ",
                32 => "dword ",
                _ => "qword ",
            });
        }
        let pad = if c.f.displacement_leading_zeros {
            Pad::Displacement(u32::from(address_bits(i.profile, i.modifiers)))
        } else {
            Pad::None
        };
        number::number(out, c.f, Role::Displacement, m.displacement as u64, pad);
        if !gas {
            close_bracket(out, c);
        }
        return;
    }
    if gas {
        let show_zero = c.f.show_zero_displacements && (m.base != 0 || m.index != 0);
        if m.displacement != 0 || show_zero || (m.base == 0 && m.index == 0 && m.target.is_none()) {
            displacement(out, c, i, m.displacement, false);
        }
        if m.target.is_some() {
            out.byte(b'(');
            fixed_register(out, c, ip);
            return out.byte(b')');
        }
        if m.base != 0 || m.index != 0 {
            let comma = if c.f.gas_space_after_memory_operand_comma {
                ", "
            } else {
                ","
            };
            out.byte(b'(');
            if c.f.space_after_memory_bracket {
                out.byte(b' ');
            }
            if m.base != 0 {
                register(out, c, m.base, true);
            }
            if m.index != 0 {
                out.raw(comma);
                register(out, c, m.index, true);
                // AT&T defaults to scale 1. Varcha spells it by default.
                if m.scale > 1 || c.f.always_show_scale {
                    out.raw(comma);
                    number::decimal(out, Role::Scale, u64::from(m.scale.max(1)));
                }
            }
            if c.f.space_after_memory_bracket {
                out.byte(b' ');
            }
            out.byte(b')');
        }
        return;
    }
    // MASM can place a numeric displacement before the brackets.
    let outside = masm
        && !c.f.masm_displ_in_brackets
        && m.displacement != 0
        && m.target.is_none()
        && (m.base != 0 || m.index != 0);
    if outside {
        displacement(out, c, i, m.displacement, false);
    }
    if !nasm {
        open_bracket(out, c);
    }
    let mut term = m.target.is_some() || m.base != 0;
    if let Some(target) = m.target
        && nasm
        && absolute
    {
        out.keyword("rel ");
        number::number(out, c.f, Role::Address, target, Pad::None);
        return close_bracket(out, c);
    }
    if m.target.is_some() {
        fixed_register(out, c, ip);
    } else if m.base != 0 {
        register(out, c, m.base, false);
    }
    let split_mib = nasm && mpx_op(i).is_some_and(MpxOp::uses_mib);
    if m.index != 0 && !split_mib {
        if term {
            plus(out, c, false);
        }
        // Preserve the difference between an index-only and a base-only
        // expression. MIB and BNDMK assign different roles to the two.
        let scale = m.scale > 1
            || fast && m.base == 0
            || m.base == 0 && mpx_op(i).is_some_and(|k| k.uses_mib() || k == MpxOp::Bndmk)
            || c.f.always_show_scale;
        let mul = if c.f.space_between_memory_mul_operators {
            " * "
        } else {
            "*"
        };
        if scale && c.f.scale_before_index {
            number::decimal(out, Role::Scale, u64::from(m.scale.max(1)));
            out.raw(mul);
        }
        register(out, c, m.index, false);
        if scale && !c.f.scale_before_index {
            out.raw(mul);
            number::decimal(out, Role::Scale, u64::from(m.scale.max(1)));
        }
        term = true;
    }
    let show_zero = c.f.show_zero_displacements && term && m.target.is_none();
    if !outside && (m.displacement != 0 || !term || show_zero) {
        displacement(out, c, i, m.displacement, term);
    }
    if split_mib && m.index != 0 {
        comma(out, c);
        register(out, c, m.index, false);
    }
    close_bracket(out, c)
}

fn x87_mnemonic<'s, O: Out<'s>>(i: &Instruction<'_>, c: &Ctx<'_, '_>, out: &mut O) {
    let gas = c.gas;
    let op = i.code & 0x3ff;
    let size = c.size;
    let name = if gas && matches!(op, 0xdc | 0xde) && matches!(i.operands[0], Operand::Reg(_)) {
        // AT&T interchanges the reverse forms when the destination is ST(i).
        match i.mnemonic {
            "fsub" => "fsubr",
            "fsubr" => "fsub",
            "fsubp" => "fsubrp",
            "fsubrp" => "fsubp",
            "fdiv" => "fdivr",
            "fdivr" => "fdiv",
            "fdivp" => "fdivrp",
            "fdivrp" => "fdivp",
            name => name,
        }
    } else {
        i.mnemonic
    };
    out.raw(name);
    if gas && matches!(i.operands[0], Operand::Mem(_)) {
        let suffix = if name.starts_with("fi") {
            match size {
                16 => "s",
                32 => "l",
                64 => "ll",
                _ => "",
            }
        } else if matches!(
            name.as_bytes(),
            b"fld"
                | b"fst"
                | b"fstp"
                | b"fadd"
                | b"fmul"
                | b"fcom"
                | b"fcomp"
                | b"fsub"
                | b"fsubr"
                | b"fdiv"
                | b"fdivr"
        ) {
            match size {
                32 => "s",
                64 => "l",
                80 => "t",
                _ => "",
            }
        } else {
            ""
        };
        out.raw(suffix);
    }
}

// Named predicates in Intel 327364, VCMPPD/PS and VPCMPD/UD.
// Keep the full immediate for unspecified integer predicates or excess bits.
fn knc_comparison(i: &Instruction<'_>) -> Option<(&'static str, &'static str, &'static str)> {
    let (base, kind) = match i.mnemonic {
        "vcmpps" => ("vcmp", "ps"),
        "vcmppd" => ("vcmp", "pd"),
        "vpcmpd" => ("vpcmp", "d"),
        "vpcmpud" => ("vpcmp", "ud"),
        _ => return None,
    };
    let predicate = match i.operands().last()? {
        Operand::Imm(0) => "eq",
        Operand::Imm(1) => "lt",
        Operand::Imm(2) => "le",
        Operand::Imm(3) if base == "vcmp" => "unord",
        Operand::Imm(4) => "neq",
        Operand::Imm(5) => "nlt",
        Operand::Imm(6) => "nle",
        Operand::Imm(7) if base == "vcmp" => "ord",
        _ => return None,
    };
    Some((base, predicate, kind))
}

// In these register forms W does not select qword data. The decoder
// retains the spelling that distinguishes W=1 for exact construction,
// but several assemblers require the architectural r32 spelling.
fn dword_alias(name: &str) -> bool {
    matches!(
        name.as_bytes(),
        b"tpause"
            | b"umwait"
            | b"vmovw"
            | b"pinsrb"
            | b"vpinsrb"
            | b"pinsrw"
            | b"vpinsrw"
            | b"pextrb"
            | b"vpextrb"
            | b"pextrw"
            | b"vpextrw"
            | b"extractps"
            | b"vextractps"
            | b"movmskps"
            | b"vmovmskps"
            | b"movmskpd"
            | b"vmovmskpd"
            | b"pmovmskb"
            | b"vpmovmskb"
    )
}

// ML64 14.51.36260 can silently select a different form or address.
// Keep this independent of the original bytes so edits are checked too.
fn needs_masm_bytes(i: &Instruction<'_>, no_aliases: bool) -> bool {
    if i.profile.mode != 64 || i.modifiers & EVEX == 0 {
        return false;
    }
    if i.modifiers & BROADCAST != 0 {
        // BCST does not say which source length to choose on these
        // narrowing forms. ML64 rejects our disambiguating {1toN}.
        return needs_vector_length(i)
            || matches!(i.mnemonic.as_bytes(), b"vpackssdw" | b"vpackusdw");
    }
    match i.mnemonic {
        // ML64 compresses using half the full tuple scale. A disp32 input
        // can also be recompressed by the assembler. Test the actual
        // displacement, including nonmultiples of the architectural scale.
        "vcvtps2phx" => {
            let Operand::Mem(m) = i.operands[1] else {
                return false;
            };
            let scale = i64::from(m.width / 16);
            m.target.is_some()
                || (m.base != 0 || m.index != 0 && m.scale <= 1)
                    && matches!(m.width, 128 | 256 | 512)
                    && m.displacement != 0
                    && m.displacement % scale == 0
                    && i8::try_from(m.displacement / scale).is_ok()
        }
        // W=1 VCVTUSI2SH is encoded as VCVTUSI2SS. Exact spelling
        // also needs protection when ML64 rejects or narrows W=1.
        n if n == "vcvtusi2sh" || no_aliases && dword_alias(n) => {
            i.operands().iter().any(|op| match op {
                Operand::Reg(id) => Register::from_id(*id).is_ok_and(|r| r.bits() == 64),
                Operand::Mem(m) => i.mnemonic == "vcvtusi2sh" && m.width == 64,
                _ => false,
            })
        }
        "vp4dpwssd" | "vp4dpwssds" | "v4fmaddps" | "v4fmaddss" | "v4fnmaddps" | "v4fnmaddss" => {
            true
        }
        _ => false,
    }
}

// Keep the mnemonic and all semantic operand tokens in a trailing comment.
// No byte directive for a relative reference, unavailable form, edited
// record with stale bytes, or construction without a verified source span.
fn masm_bytes<'s, O: Out<'s>>(i: &Instruction<'_>, c: &Ctx<'_, '_>, out: &mut O) {
    if !i.available
        || i.operands().iter().any(|op| {
            matches!(op, Operand::Target(_)) || matches!(op, Operand::Mem(m) if m.target.is_some())
        })
        || !decode_fields(i.profile, i.bytes, i.ip, true).is_ok_and(|(source, _)| {
            // Effects are derived data. An expanded packed record has none.
            Instruction {
                effects: i.effects,
                ..source
            } == *i
        })
    {
        out.token(Role::Decorator, "{unsupported}");
        return out.byte(b' ');
    }
    out.token(
        Role::Keyword,
        if c.f.uppercase_mnemonics { "DB" } else { "db" },
    );
    for (n, byte) in i.bytes.iter().enumerate() {
        out.clear_operand();
        out.raw(if n == 0 { " " } else { ", " });
        out.open(Role::Bytes);
        let digits = *b"0123456789abcdef";
        let text = [
            b'0',
            digits[usize::from(byte >> 4)],
            digits[usize::from(byte & 15)],
            b'h',
        ];
        match core::str::from_utf8(&text) {
            Ok(s) => out.raw(s),
            Err(_) => out.fail(),
        }
        out.close();
    }
    out.raw(" ; ")
}

// The separator before an operand. The first one pads the mnemonic to the
// selected column.
#[inline]
fn separator<'s, O: Out<'s>>(out: &mut O, c: &Ctx<'_, '_>, first: bool, start: usize) {
    out.clear_operand();
    if first && c.f.first_operand_char_index == 0 {
        out.byte(b' ');
    } else if first {
        pad(out, c, start);
    } else if c.f.space_after_operand_separator {
        out.raw(", ");
    } else {
        out.byte(b',');
    }
}

// A separator that is not the first one before an operand.
fn comma<'s, O: Out<'s>>(out: &mut O, c: &Ctx<'_, '_>) {
    if c.f.space_after_operand_separator {
        out.raw(", ");
    } else {
        out.byte(b',');
    }
}

#[inline(never)]
fn pad<'s, O: Out<'s>>(out: &mut O, c: &Ctx<'_, '_>, start: usize) {
    let column = c.f.first_operand_char_index as usize;
    let used = out.column() - start;
    if column <= used + 1 {
        return out.byte(b' ');
    }
    if c.f.tab_size > 0 {
        let tab = c.f.tab_size as usize;
        let mut at = used;
        while at < column {
            out.byte(b'\t');
            at = (at / tab + 1) * tab;
        }
    } else {
        for _ in used..column {
            out.byte(b' ');
        }
    }
}

fn suffix(n: u16) -> &'static str {
    match n {
        8 => "b",
        16 => "w",
        32 => "l",
        64 => "q",
        _ => "",
    }
}

// The bits of the immediate field, for sign and padding options.
fn immediate_bits(i: &Instruction<'_>, slot: usize, size: u16) -> u32 {
    if let Ok((_, fields)) = decode_fields(i.profile, i.bytes, i.ip, true) {
        let second = slot > 0
            && matches!(i.operands[slot - 1], Operand::Imm(_) | Operand::Signed(_))
            && fields.immediate2.is_some();
        let span = if second {
            fields.immediate2
        } else {
            fields.immediate
        };
        if let Some(s) = span {
            return u32::from(s.len) * 8;
        }
    }
    if (8..=64).contains(&size) {
        u32::from(size)
    } else {
        64
    }
}

fn immediate<'s, 'a, O: Out<'s>, V: View<'a>>(
    out: &mut O,
    c: &Ctx<'_, '_>,
    i: &V,
    slot: usize,
    a: Operand<'_>,
) {
    let size = c.size;
    let f = c.f;
    let needs_bits = f.leading_zeros || f.immediates == Immediates::Signed;
    let bits = if !needs_bits {
        0
    } else if matches!(a, Operand::Signed(_)) && (8..=64).contains(&size) {
        // A sign-extended field is shown at the operation width.
        u32::from(size)
    } else {
        i.with_record(|i| immediate_bits(i, slot, size))
    };
    let pad = Pad::Immediate(bits);
    match a {
        Operand::Imm(v) if f.immediates == Immediates::Signed && (1..=64).contains(&bits) => {
            // Read the field as a two's-complement value of its width.
            let shift = 64 - bits;
            let value = ((v << shift) as i64) >> shift;
            if value < 0 && v >> (bits - 1) == 1 {
                out.token(Role::Operator, "-");
                return number::number(out, f, Role::Immediate, value.unsigned_abs(), pad);
            }
            number::number(out, f, Role::Immediate, v, pad)
        }
        Operand::Imm(v) => number::number(out, f, Role::Immediate, v, pad),
        Operand::Signed(v) if f.immediates == Immediates::Unsigned && (1..=64).contains(&size) => {
            number::number(
                out,
                f,
                Role::Immediate,
                v as u64 & (u64::MAX >> (64 - size)),
                pad,
            )
        }
        Operand::Signed(v) => {
            if v < 0 {
                out.token(Role::Operator, "-");
            }
            number::number(out, f, Role::Immediate, v.unsigned_abs(), pad)
        }
        _ => {}
    }
}

// A sign-extended immediate whose encoded field is narrower than the operation.
fn sign_extended_size(i: &Instruction<'_>, c: &Ctx<'_, '_>, slot: usize) -> Option<&'static str> {
    if !matches!(i.operands[slot], Operand::Signed(_)) {
        return None;
    }
    let bits = immediate_bits(i, slot, c.size);
    if bits >= u32::from(c.size) && !matches!(c.key, 0x68 | 0x6a) {
        return None;
    }
    Some(match bits {
        8 => "byte ",
        16 => "word ",
        // NASM reads the size of a PUSH as the operation size and has no
        // 32-bit PUSH in long mode. As in iced, name the extended width.
        32 if c.key == 0x68 && c.size == 64 => "qword ",
        32 => "dword ",
        _ => return None,
    })
}

#[inline(never)]
fn useless_prefixes<'s, O: Out<'s>>(
    out: &mut O,
    c: &Ctx<'_, '_>,
    i: &Instruction<'_>,
    implicit: bool,
) {
    // A segment prefix without a memory operand or implicit address.
    let segment = (i.modifiers & SEGMENT_MASK) >> 8;
    let memory = i.operands().iter().any(|o| matches!(o, Operand::Mem(_)));
    let branch_hint =
        matches!(c.key, 0x70..=0x7f | 0x180..=0x18f) && matches!(segment, 0x2e | 0x3e);
    if segment != 0
        && !memory
        && !implicit
        && !branch_hint
        && !notrack(i)
        && i.mnemonic != "umonitor"
    {
        prefix(out, segment_name(segment));
    }
    // An address-size prefix with no address. UMONITOR's register is one.
    if i.modifiers & ADDR_OVERRIDE != 0
        && i.mnemonic != "umonitor"
        && !memory
        && !implicit
        && !matches!(c.key, 0xe0..=0xe3)
        && !fixed01::contains(c.key, c.group)
        && !matches!(c.key, 0x2f7 | 0x3f7)
    {
        prefix(
            out,
            match (c.nasm, address_bits(i.profile, i.modifiers) == 16) {
                (true, true) => "a16",
                (true, false) => "a32",
                (false, true) => "addr16",
                (false, false) => "addr32",
            },
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn mnemonic<'s, O: Out<'s>>(
    out: &mut O,
    c: &Ctx<'_, '_>,
    i: &Instruction<'_>,
    alias: Option<(&'static str, &'static str, &'static str)>,
    push_override: bool,
    masm_string: bool,
    implicit: bool,
    far: bool,
    compact_aliases: bool,
) {
    let (gas, fast, masm, nasm) = (c.gas, c.fast, c.masm, c.nasm);
    let (key, size, group) = (c.key, c.size, c.group);
    out.open(Role::Mnemonic);
    if matches!(key, 0x9c | 0x9d) {
        out.raw(i.mnemonic);
        out.raw(match (size, gas) {
            (16, true) => "w",
            (32, true) => "l",
            (32, false) => "d",
            (64, _) => "q",
            _ => "",
        });
    } else if masm && push_override {
        out.raw(if size == 16 { "pushw" } else { "pushd" });
    } else if fast && key == 0xd7 {
        out.raw("xlat");
    } else if let Some((base, predicate, kind)) = alias {
        out.raw(base);
        out.raw(predicate);
        out.raw(kind);
    } else if compact_aliases
        && i.mnemonic == "reservednop"
        && (i.code >> 27) & 7 == u32::from(hints::FORCED)
    {
        out.raw("nop");
    } else if masm_string && !implicit {
        out.raw(i.mnemonic.trim_end_matches(['b', 'w', 'd', 'q']));
    } else if fast && far && key == 0xff {
        out.raw(i.mnemonic);
        out.byte(b'f');
    } else if x87::is_opcode(key) {
        x87_mnemonic(i, c, out);
    } else if (fast || nasm)
        && let Some(
            op @ (HistoricalOp::Cmpxchg486 | HistoricalOp::Loadall286 | HistoricalOp::Loadall386),
        ) = historical_op(i)
        && (fast || op != HistoricalOp::Loadall386)
    {
        out.raw(op.mnemonic());
    } else if gas && far {
        out.byte(b'l');
        out.raw(i.mnemonic);
        out.raw(suffix(size));
    } else if matches!(key, 0xca | 0xcb) {
        if gas {
            out.raw("lret");
            out.raw(suffix(size));
        } else {
            out.raw(if size == 64 { "retfq" } else { "retf" });
        }
    } else if gas && key == 0xcf {
        out.raw("iret");
        out.raw(suffix(size));
    } else if nasm && key == 0xcf && size == 16 && i.profile.mode != 16 {
        // NASM's IRET takes the mode's width, IRETQ in 64-bit code.
        out.raw("iretw");
    } else if nasm && matches!(i.mnemonic, "sysretq" | "sysexitq") {
        out.raw(i.mnemonic.trim_end_matches('q'));
    } else if matches!(key, 0x60 | 0x61) && (gas || size == 16 && c.syntax == Syntax::Intel) {
        out.raw(if key == 0x60 { "pusha" } else { "popa" });
        out.raw(suffix(size));
    } else if gas && strings::opcode(key) && size == 32 {
        out.raw(i.mnemonic.trim_end_matches('d'));
        out.byte(b'l');
    } else if gas && matches!(i.mnemonic.as_bytes(), b"movsx" | b"movzx" | b"movsxd") {
        let src = match i.operands[1] {
            Operand::Reg(r) => Register::from_id(r).map_or(0, Register::bits),
            Operand::Mem(m) => m.width,
            _ => 0,
        };
        out.raw("mov");
        out.byte(if i.mnemonic == "movzx" { b'z' } else { b's' });
        out.raw(suffix(src));
        out.raw(suffix(size));
    } else {
        if c.f.conditions.is_default() {
            out.raw(i.mnemonic);
        } else {
            pseudo::condition(out, c.f, i.mnemonic, key);
        }
        if gas {
            gas_suffix(out, c, i);
        }
    }
    if gas && conditional_compare(i).is_some() {
        out.raw(suffix(width(i)));
    }
    let _ = group;
    out.close();
}

// Operations whose AT&T mnemonic always carries the data width. The
// first byte selects a short list, so a lookup costs a few comparisons.
fn gas_sized(name: &[u8]) -> bool {
    match name {
        [b'a', ..] => matches!(name, b"add" | b"adc" | b"and" | b"adcx" | b"adox"),
        [b'b', ..] => matches!(name, b"bsf" | b"bsr"),
        [b'c', ..] => matches!(name, b"cmp"),
        [b'd', ..] => matches!(name, b"div" | b"dec"),
        [b'i', ..] => matches!(name, b"imul" | b"imulzu" | b"idiv" | b"inc"),
        [b'l', ..] => matches!(name, b"lea"),
        [b'm', ..] => matches!(name, b"mov" | b"mul" | b"movbe" | b"movrs"),
        [b'n', ..] => matches!(name, b"neg" | b"not"),
        [b'o', ..] => matches!(name, b"or"),
        [b'p', ..] => matches!(name, b"push" | b"pop"),
        [b'r', ..] => matches!(name, b"rol" | b"ror" | b"rcl" | b"rcr"),
        [b's', ..] => matches!(
            name,
            b"sub" | b"sbb" | b"shl" | b"sal" | b"shr" | b"sar" | b"shld" | b"shrd"
        ),
        [b't', ..] => matches!(name, b"test"),
        [b'x', ..] => matches!(name, b"xor" | b"xchg"),
        _ => false,
    }
}

fn gas_suffix<'s, 'a, O: Out<'s>, V: View<'a>>(out: &mut O, c: &Ctx<'_, '_>, i: &V) {
    let (key, size, group) = (c.key, c.size, c.group);
    let name = i.mnemonic();
    // The name rules below are gated on the first letter.
    let first = name.as_bytes().first().copied().unwrap_or(0);
    let before = out.column();
    // LLVM can truncate the A0..A3 offset to disp32 without MOVABS.
    // The data suffix below is independent of the address width.
    if matches!(key, 0xa0..=0xa3) && view_address_bits(i) == 64 {
        out.raw("abs");
    }
    // No register spells the operation width in these memory forms.
    // A legacy GDTR/IDTR operand occupies six bytes in *both* sizes.
    if key == 0x11f && name == "nop"
        || key == 0x1ba && matches!(i.operand(0), Operand::Mem(_))
        || key == 0x101
            && i.mode() != 64
            && matches!(name.as_bytes(), b"sgdt" | b"sidt" | b"lgdt" | b"lidt")
    {
        out.raw(suffix(size));
    }
    // A mask or narrow vector destination can leave the vector length
    // ambiguous. A broadcast already names VL.
    if first == b'v' {
        if gas_vector_length(i)
            && matches!(i.operand(1), Operand::Mem(_))
            && i.modifiers() & BROADCAST == 0
        {
            out.raw(match size {
                128 => "x",
                256 => "y",
                512 => "z",
                _ => "",
            });
        }
        if matches!(
            name.as_bytes(),
            b"vcvtsi2sh"
                | b"vcvtusi2sh"
                | b"vcvtsi2ss"
                | b"vcvtsi2sd"
                | b"vcvtusi2ss"
                | b"vcvtusi2sd"
        ) && let Operand::Mem(m) = i.operand(2)
        {
            out.raw(suffix(m.width));
        }
    }
    if key == 0x22a
        && size == 128
        && let Operand::Mem(m) = i.operand(1)
    {
        out.raw(suffix(m.width));
    }
    if first == b'c' && name == "crc32" {
        let bits = match i.operand(1) {
            Operand::Reg(id) => Register::from_id(id).map_or(0, Register::bits),
            Operand::Mem(m) => m.width,
            _ => 0,
        };
        out.raw(suffix(bits));
    }
    if first == b'p' && name == "ptwrite" && matches!(i.operand(0), Operand::Mem(_)) {
        out.raw(suffix(size));
    }
    if apx::move_cc(key, group) {
        out.raw(suffix(size));
    }
    if gas_sized(name.as_bytes()) {
        let selector = matches!(key, 0x8c | 0x8e)
            && (0..i.count()).any(|k| matches!(i.operand(k), Operand::Mem(_)));
        out.raw(suffix(if selector { 16 } else { size }));
    }
    if c.f.gas_show_mnemonic_size_suffix && out.column() == before {
        i.with_record(|i| pseudo::forced_suffix(out, c, i));
    }
}

fn body<'s, O: Out<'s>>(i: &Instruction<'_>, f: &FormatOptions<'_>, out: &mut O) {
    if !plain::plain(i, f, out) {
        general(i, f, out, Listing)
    }
}

#[inline(never)]
fn general<'s, 'a, O: Out<'s>, H: Hook<'a>>(
    i: &Instruction<'_>,
    f: &FormatOptions<'a>,
    out: &mut O,
    hook: H,
) {
    let syntax = f.syntax;
    let start = out.column();
    let c = Ctx {
        f,
        syntax,
        gas: syntax == Syntax::Gas,
        fast: syntax == Syntax::Fast,
        masm: syntax == Syntax::Masm,
        nasm: syntax == Syntax::Nasm,
        key: forms::key(i.code),
        group: ((i.code >> 10) & 15) as u8,
        size: width(i),
    };
    let (gas, fast, masm, nasm) = (c.gas, c.fast, c.masm, c.nasm);
    let key = c.key;
    let group = c.group;
    let size = c.size;
    let far = far_offset_bits(i).is_some();
    if masm && needs_masm_bytes(i, f.no_aliases) {
        masm_bytes(i, &c, out);
    }
    let compact_aliases = fast && !f.no_aliases;
    let mut alias = if compact_aliases && knc::contains(key) {
        knc_comparison(i)
    } else {
        None
    };
    if alias.is_none() && f.use_pseudo_ops {
        alias = pseudo::comparison(i, key);
    }
    let attached = fast || masm;
    let masm_string = masm && strings::opcode(key);
    let implicit = key == 0xd7 && !fast
        || padlock::opcode(key)
        || strings::opcode(key) && nasm
        || masm_string && i.modifiers & (SEGMENT_MASK | ADDR_OVERRIDE) == 0;
    let maskmovq = !fast && matches!(key, 0x2f7 | 0x3f7);
    let fixed = fixed01::contains(key, group);
    let segment = (i.modifiers & SEGMENT_MASK) >> 8;
    if f.show_useless_prefixes {
        useless_prefixes(out, &c, i, implicit || maskmovq || fixed);
    }
    if (matches!(key,0x70..=0x7f | 0x180..=0x18f)
        || fast && matches!(i.mnemonic.as_bytes(), b"jkzd" | b"jknzd"))
        && matches!(segment, 0x2e | 0x3e)
    {
        // The literal prefix spellings work with LLVM in both Intel and AT&T mode.
        prefix(
            out,
            match (syntax, segment) {
                (Syntax::Masm, 0x2e) => "hnt",
                (Syntax::Masm, _) => "ht",
                _ => segment_name(segment),
            },
        );
    }
    if notrack(i) {
        prefix(out, "notrack");
    }
    // NASM's own spellings, tested only in NASM listings. A key set and an
    // out-of-line function keep the other listings' code as it was.
    if nasm && plain::NASM.has(key) && nasm_spelling(out, &c, i, start) {
        return;
    }
    if matches!(key, 0xca | 0xcb) && !gas && !fast && size == 16 && i.profile.mode != 16 {
        prefix(out, if nasm { "o16" } else { "data16" });
    }
    if key == 0x101 && i.modifiers & HINT_66 != 0 {
        prefix(
            out,
            match (nasm, i.profile.mode == 16) {
                (true, true) => "o32",
                (true, false) => "o16",
                (false, true) => "data32",
                (false, false) => "data16",
            },
        );
    }
    // PUSH imm8 sign-extends to the stack operand width. Its value alone
    // cannot distinguish a word push from a dword or qword push. This also
    // applies to 68h, including values which happen to fit a smaller field.
    let push_override = matches!(key, 0x68 | 0x6a) && size != i.profile.mode as u16;
    let implicit_width = matches!(key, 0xe8 | 0xe9 | 0xc2 | 0xc3 | 0xc8 | 0xc9 | 0x180..=0x18f)
        || is_xbegin(i)
        || !gas && !nasm && matches!(key, 0x9a | 0xea)
        || !gas && segments::stack_register(key).is_some()
        || gas && key == 0xff && matches!(group, 2 | 4) && matches!(i.operands[0], Operand::Mem(_));
    if push_override && !gas && !masm && !nasm
        || !fast
            && (i.modifiers & REL_IP_OVERRIDE != 0
                || implicit_width && (i.profile.mode == 16) != (size == 16))
    {
        prefix(
            out,
            match (nasm, i.profile.mode == 16) {
                (true, false) => "o16",
                (true, true) => "o32",
                (false, false) => "data16",
                (false, true) => "data32",
            },
        );
    }
    if i.modifiers & ADDR_OVERRIDE != 0
        && (implicit
            || maskmovq
            || fixed
            || matches!(key, 0xe0..=0xe2)
            || gas && i.operands().iter().any(address_size_hidden))
    {
        prefix(
            out,
            match (nasm, address_bits(i.profile, i.modifiers) == 16) {
                (true, true) => "a16",
                (true, false) => "a32",
                (false, true) => "addr16",
                (false, false) => "addr32",
            },
        );
    }
    // UMONITOR's register supplies the offset. A segment prefix still
    // contributes to the monitored linear address (Intel SDM, UMONITOR).
    if (implicit || maskmovq || fixed || i.mnemonic == "umonitor")
        && i.modifiers & SEGMENT_MASK != 0
    {
        prefix(out, segment_name((i.modifiers & SEGMENT_MASK) >> 8));
    }
    if i.modifiers & (HINT_F2 | HINT_F3) != 0 && !padlock::sm2(key, group) {
        let label = match hle(i) {
            Some(Hle::Xacquire) => "xacquire",
            Some(Hle::Xrelease) => "xrelease",
            None if has_bnd_prefix(i) => "bnd",
            None if i.modifiers & HINT_F2 != 0 => "repne",
            None if strings::comparing(key) => "repe",
            None => "rep",
        };
        let label = match label {
            "repe" | "repne" if !f.conditions.is_default() => pseudo::repeat(f, label),
            other => other,
        };
        prefix(out, label);
    }
    if i.modifiers & LOCK != 0 {
        prefix(out, "lock");
    }
    if i.modifiers & NF != 0 {
        prefix(out, "{nf}");
    }
    // LLVM and NASM 3.01 default to EVEX for these overloaded packed
    // operations. A VEX encoding has different CPUID requirements.
    if matches!(
        (key, group),
        (0x750..=0x753, 1) | (0x772, 2) | (0x7b4..=0x7b5, 5)
    ) && matches!(syntax, Syntax::Intel | Syntax::Gas | Syntax::Nasm)
    {
        prefix(out, "{vex}");
    }
    // EVEX forms that an assembler would otherwise give REX2 or VEX.
    // LLVM MC, GNU as and NASM 3.01 accept the prefix.
    if i.modifiers & (EVEX | NF | NDD | ZU) == EVEX
        && (!vector::is_vector(key)
            || size < 512
                && (key == 0x7da
                    || key == 0xb42 && group == 10
                    || matches!(key, 0x750 | 0x751 | 0x7d2 | 0x7d3) && avx10::version2(key, group)))
        && !forms::stack_pair(key, group, i.modifiers)
        && !apx::move_cc(key, group)
        && !conditional::applies(key, group, i.modifiers)
        && matches!(syntax, Syntax::Intel | Syntax::Gas | Syntax::Nasm)
    {
        prefix(out, "{evex}");
    }
    if !fast && x87::is_opcode(key) && matches!(size, 112 | 224 | 752 | 864) {
        let short = matches!(size, 112 | 752);
        if short != (i.profile.mode == 16) {
            prefix(
                out,
                match (nasm, short) {
                    (true, true) => "o16",
                    (true, false) => "o32",
                    (false, true) => "data16",
                    (false, false) => "data32",
                },
            );
        }
    }
    mnemonic(
        out,
        &c,
        i,
        alias,
        push_override,
        masm_string,
        implicit,
        far,
        compact_aliases,
    );
    if let Some((_, dfv)) = conditional_compare(i) {
        out.byte(b' ');
        out.open(Role::Decorator);
        out.raw("{dfv=");
        let mut sep = "";
        for (flag, name) in [(OF, "of"), (SF, "sf"), (ZF, "zf"), (CF, "cf")] {
            if dfv & flag != 0 {
                out.raw(sep);
                out.raw(name);
                sep = ",";
            }
        }
        out.byte(b'}');
        out.close();
    }
    if implicit || f.use_pseudo_ops && pseudo::bare_x87(i) {
        return;
    }
    operands(
        out,
        &c,
        i,
        alias.is_some(),
        push_override,
        masm_string,
        maskmovq,
        far,
        attached,
        start,
        hook,
    );
}

/// NASM's own spellings of the forms in `plain::NASM`. Returns true when
/// the listing is complete. Out of line, so that the other listings keep
/// their code.
#[inline(never)]
fn nasm_spelling<'s, O: Out<'s>>(
    out: &mut O,
    c: &Ctx<'_, '_>,
    i: &Instruction<'_>,
    start: usize,
) -> bool {
    match (c.key, c.group) {
        // NASM spells the 64-bit SYSRET and SYSEXIT with an operand-size
        // prefix.
        (0x107 | 0x135, _) if matches!(i.mnemonic, "sysretq" | "sysexitq") => prefix(out, "o64"),
        // NASM 3.01 picks the AVX10.2 EVEX form of the AVX-VNNI-INT8 and
        // AVX-VNNI-INT16 dot products, where LLVM MC and GNU as keep VEX.
        // AVX-VNNI's own forms take `{vex}` later in every syntax that
        // assembles.
        (0x750 | 0x751, 0 | 2 | 3) | (0x7d2 | 0x7d3, _) if i.modifiers & EVEX == 0 => {
            prefix(out, "{vex}")
        }
        // NASM drops a REX.W that MOV to or from a segment register,
        // SLDT, STR, LAR, LSL and CRC32 with a byte source ignore or only
        // zero-extend with, unless the listing asks for it.
        (0x8c | 0x8e | 0x102 | 0x103, _) | (0x100, 0 | 1) if c.size == 64 => prefix(out, "o64"),
        (0x4f0, 0) if c.size == 64 && i.modifiers & EVEX == 0 => prefix(out, "o64"),
        // NASM encodes the first register of XCHG in ModRM.reg, so the
        // register in ModRM.rm, the instruction's first operand, comes
        // second.
        (0x86 | 0x87, _)
            if i.modifiers == 0 && matches!(i.operands(), [Operand::Reg(_), Operand::Reg(_)]) =>
        {
            out.token(Role::Mnemonic, i.mnemonic);
            for (k, slot) in [1, 0].into_iter().enumerate() {
                separator(out, c, k == 0, start);
                out.operand(slot);
                if let Operand::Reg(id) = i.operands()[slot] {
                    register(out, c, id, false);
                }
            }
            return true;
        }
        _ => {}
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn operands<'s, 'a, O: Out<'s>, H: Hook<'a>>(
    out: &mut O,
    c: &Ctx<'_, 'a>,
    i: &Instruction<'_>,
    alias: bool,
    push_override: bool,
    masm_string: bool,
    maskmovq: bool,
    far: bool,
    attached: bool,
    start: usize,
    mut hook: H,
) {
    let (gas, fast, nasm) = (c.gas, c.fast, c.nasm);
    let (key, size) = (c.key, c.size);
    let syntax = c.syntax;
    let mut ops = i.operands();
    if alias {
        ops = &ops[..ops.len() - 1];
    }
    let mut first_slot = 0;
    if masm_string && ops.len() == 2 {
        match key {
            0xaa | 0xab => ops = &ops[..1],
            0xac..=0xaf => {
                ops = &ops[1..];
                first_slot = 1;
            }
            _ => (),
        }
    }
    if maskmovq && ops.len() == 3 {
        // MASKMOVQ writes DS:(E/R)DI but has two assembly operands.
        ops = &ops[1..];
        first_slot = 1;
    }
    if !fast
        && ops.len() == 2
        && matches!(
            i.mnemonic.as_bytes(),
            b"fxch" | b"fcom" | b"fcomp" | b"fucom" | b"fucomp"
        )
    {
        // The record includes ST(0) for data flow. Assembly spells only ST(i).
        ops = &ops[1..];
        first_slot = 1;
    }
    let mut options = evex_options(i).unwrap_or_default();
    let mvex = mvex_options(i);
    if let Some(m) = mvex {
        options.mask = m.mask;
    }
    let rc = match options.rounding {
        Some(Rounding::Nearest) => "{rn-sae}",
        Some(Rounding::Down) => "{rd-sae}",
        Some(Rounding::Up) => "{ru-sae}",
        Some(Rounding::TowardZero) => "{rz-sae}",
        Some(Rounding::Sae) => "{sae}",
        None => "",
    };
    let map3a = map3a::contains(key);
    // A pseudo-op drops the immediate, so rounding follows the last operand.
    // NASM 3.01 reads the rounding of VCVTSI2SS, VCVTSI2SD and VCVTSI2SH
    // only after the GPR source, and that of VCVTUSI2SS and VCVTUSI2SD
    // only before it. It accepts both places on VCVTUSI2SH. The NASM test
    // runs only for these names, so other listings execute as before.
    let before_last = !alias
        && (map3a
            || matches!(
                i.mnemonic.as_bytes(),
                b"vcvtsi2sh"
                    | b"vcvtusi2sh"
                    | b"vcvtsi2ss"
                    | b"vcvtsi2sd"
                    | b"vcvtusi2ss"
                    | b"vcvtusi2sd"
                    | b"vcmpps"
                    | b"vcmppd"
                    | b"vcmpss"
                    | b"vcmpsd"
            ) && !(nasm
                && matches!(
                    i.mnemonic.as_bytes(),
                    b"vcvtsi2sh" | b"vcvtsi2ss" | b"vcvtsi2sd"
                )));
    if gas && !rc.is_empty() && !before_last {
        out.byte(b' ');
        out.token(Role::Decorator, rc);
        out.byte(b',');
    }
    for k in 0..ops.len() {
        let index = if gas && !matches!(key, 0x62 | 0xc8) {
            ops.len() - 1 - k
        } else {
            k
        };
        let a = ops[index];
        separator(out, c, k == 0, start);
        if !attached
            && before_last
            && !rc.is_empty()
            && if gas { k == 1 } else { k + 1 == ops.len() }
        {
            out.clear_operand();
            out.token(Role::Decorator, rc);
            comma(out, c);
        }
        out.operand(first_slot + index);
        // A provider's options apply from here to the end of the operand.
        let own;
        let scoped;
        let c = if H::ACTIVE && !matches!(a, Operand::Reg(_)) {
            own = hook.options(i, first_slot + index, c.f);
            scoped = Ctx { f: &own, ..*c };
            &scoped
        } else {
            c
        };
        let f = c.f;
        if push_override && nasm {
            out.token(Role::Keyword, if size == 16 { "word" } else { "dword" });
            out.byte(b' ');
        }
        if far {
            if let Some(pointer) = far_pointer(i) {
                out.keyword(match syntax {
                    Syntax::Gas => "$",
                    Syntax::Nasm if size == 16 => "word ",
                    Syntax::Nasm => "dword ",
                    Syntax::Masm => "far ptr ",
                    Syntax::Fast => "",
                    _ => "far ",
                });
                let selector = u64::from(pointer.selector());
                let offset = u64::from(pointer.offset());
                number::number(out, f, Role::Immediate, selector, Pad::Immediate(16));
                if gas {
                    separator(out, c, false, start);
                    out.operand(0);
                    out.byte(b'$');
                } else {
                    out.byte(b':');
                }
                number::number(
                    out,
                    f,
                    Role::Immediate,
                    offset,
                    Pad::Immediate(u32::from(size)),
                );
                continue;
            }
            if !gas && !fast && !nasm {
                out.keyword("far ");
            }
        }
        if gas && (matches!(a, Operand::Imm(_) | Operand::Signed(_)) || is_jmpabs(i)) {
            out.byte(b'$');
        }
        if gas
            && matches!(i.mnemonic.as_bytes(), b"jmp" | b"call")
            && !matches!(a, Operand::Target(_))
        {
            out.byte(b'*');
        }
        match a {
            Operand::Reg(id) if Register::from_id(id).is_ok_and(Register::is_st) => {
                out.open(Role::Register);
                let n = (id - Register::ST0.id()) as u8;
                if gas && !f.gas_naked_registers {
                    out.byte(b'%');
                }
                let fixed_top =
                    ops.len() == 2 && index == usize::from(matches!(i.code & 0x3ff, 0xdc | 0xde));
                if nasm {
                    out.raw("st");
                    out.byte(b'0' + n);
                } else if !f.prefer_st0 && fixed_top && n == 0 {
                    out.raw("st");
                } else {
                    out.raw("st(");
                    out.byte(b'0' + n);
                    out.byte(b')');
                }
                out.close();
            }
            Operand::Reg(id)
                if !fast
                    && descriptor_op(i)
                        .is_some_and(|op| op.reads_selector() || op == DescriptorOp::Lmsw) =>
            {
                match Register::from_id(id).and_then(|r| Register::gpr(r.index(), 16)) {
                    Ok(word) => register(out, c, word.id(), gas),
                    Err(_) => return out.fail(),
                }
            }
            Operand::Reg(id) => {
                let mut id = id;
                if !fast && !f.no_aliases {
                    // ARPL always uses word selectors, regardless of 66.
                    let bits = match id {
                        65..=96 if key == forms::ARPL && i.mnemonic == "arpl" => Some(16),
                        97..=128 if dword_alias(i.mnemonic) => Some(32),
                        _ => None,
                    };
                    if let Some(bits) = bits {
                        match Register::from_id(id).and_then(|r| Register::gpr(r.index(), bits)) {
                            Ok(r) => id = r.id(),
                            Err(_) => return out.fail(),
                        }
                    }
                }
                register(out, c, id, gas)
            }
            Operand::Mem(mut m) => {
                // XLAT's implicit byte index is fixed to AL.
                if key == 0xd7 {
                    m.index = 0;
                }
                memory(out, c, i, m);
                if fast && mvex.is_some_and(|o| o.eviction) {
                    out.token(Role::Decorator, "{eh}");
                }
            }
            Operand::Imm(_) | Operand::Signed(_) => {
                if nasm
                    && f.nasm_show_sign_extended_immediate_size
                    && !push_override
                    && let Some(kw) = sign_extended_size(i, c, first_slot + index)
                {
                    out.keyword(kw);
                }
                immediate(out, c, i, first_slot + index, a)
            }
            Operand::Index(rm) if key == cyrix::OP && i.modifiers & INVALID_ENCODING != 0 => {
                out.open(Role::Index);
                out.raw("r/m");
                number::decimal_raw(out, u64::from(rm));
                out.close();
            }
            Operand::Target(v) => {
                let pad = Pad::Branch(u32::from(address_bits(i.profile, i.modifiers)).max(16));
                if f.show_branch_size && !gas {
                    branch_size(out, c, i);
                }
                if let Some(s) = out.resolve(ReferenceKind::Target, v) {
                    symbol(out, c, s, v, pad)
                } else {
                    number::number(out, f, Role::Address, v, pad)
                }
            }
            _ => out.byte(b'?'),
        }
        if index == 0 && options.mask != 0 {
            out.byte(b'{');
            out.open(Role::Register);
            if gas && !f.gas_naked_registers {
                out.byte(b'%');
            }
            out.byte(b'k');
            out.byte(b'0' + options.mask);
            out.close();
            out.byte(b'}');
        }
        if index == 0 && options.zeroing {
            out.token(Role::Decorator, "{z}");
        }
        if attached
            && !rc.is_empty()
            && index + 1 + usize::from(fast && matches!(ops.last(), Some(Operand::Imm(_))))
                == ops.len()
        {
            out.token(Role::Decorator, rc);
        }
        if options.broadcast
            && let Operand::Mem(m) = a
            && (!attached || compact_vector_length(i))
        {
            let g = (i.code >> 10) as u8 & 7;
            let divisor = if map56::contains(key) {
                u16::from(map56::widening(key, g))
            } else if map1::widens(key, g)
                || !map3a && !map38::contains(key) && vector::widens(i.code as u8, g)
            {
                2
            } else {
                1
            };
            let count = width(i) / divisor / m.width.max(1);
            out.open(Role::Decorator);
            out.raw("{1to");
            number::decimal_raw(out, u64::from(count));
            out.byte(b'}');
            out.close();
        }
        if let Some(m) = mvex {
            let last_data =
                index + 1 + usize::from(matches!(ops.last(), Some(Operand::Imm(_)))) == ops.len();
            let control = matches!(m.transform, MvexTransform::Control { .. });
            let attach = if fast && control {
                // Rounding and SAE apply to the entire MVEX instruction.
                index + 1 == ops.len()
            } else if fast {
                // Intel 327364 describes down-conversion on a store's
                // source vector, and up-conversion on a load's memory.
                // Unpublished forms have no established SSS conversion.
                last_data && i.mnemonic != "undoc"
            } else {
                matches!(a, Operand::Mem(_))
                    || last_data && !ops.iter().any(|o| matches!(o, Operand::Mem(_)))
            };
            if attach {
                let decoration = m.decorator(knc_form(i).is_some_and(KncForm::wide_element));
                if !decoration.is_empty() {
                    if fast && control {
                        out.clear_operand();
                    }
                    out.token(Role::Decorator, decoration);
                }
                if m.eviction && !fast {
                    out.token(Role::Decorator, "{eh}");
                }
            }
        }
    }
    if !gas && !attached && !rc.is_empty() && !before_last {
        out.clear_operand();
        comma(out, c);
        out.token(Role::Decorator, rc);
    }
}

// As in iced: `short` on JMP and Jcc with an 8-bit displacement. MASM
// spells a wider JMP or Jcc `near ptr`, NASM a wider Jcc `near`. These are
// the forms whose size an assembler would otherwise choose by itself.
fn branch_size<'s, O: Out<'s>>(out: &mut O, c: &Ctx<'_, '_>, i: &Instruction<'_>) {
    let jcc = matches!(c.key, 0x70..=0x7f | 0x180..=0x18f);
    let jmp = matches!(c.key, 0xe9 | 0xeb);
    if c.fast || c.gas || !(jcc || jmp) {
        return;
    }
    let field = decode_fields(i.profile, i.bytes, i.ip, true)
        .ok()
        .and_then(|(_, f)| f.immediate.or(f.displacement))
        .map_or(0, |s| s.len);
    let short = field == 1 || i.bytes.is_empty() && forms::short_relative(c.key);
    if short {
        out.keyword("short ");
    } else if c.masm {
        out.keyword("near ptr ");
    } else if c.nasm && jcc {
        out.keyword("near ");
    }
}
