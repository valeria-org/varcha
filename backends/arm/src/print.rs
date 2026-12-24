use super::*;
use core::fmt::{Result as Fmt, Write};
use out::{Out, Piece};
use varcha_core::printing::{Printer, ReferenceKind, Role};
mod alias32;
mod aliases;
mod fast32;
mod layout;
pub(crate) mod out;
mod specialized;
pub(super) const COND: [&str; 16] = [
    "eq", "ne", "hs", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le", "al", "nv",
];
const GPR32: [&str; 16] = [
    "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "sp", "lr",
    "pc",
];
const QREG: [&str; 16] = [
    "q0", "q1", "q2", "q3", "q4", "q5", "q6", "q7", "q8", "q9", "q10", "q11", "q12", "q13", "q14",
    "q15",
];
const SREG: [&str; 32] = [
    "s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11", "s12", "s13", "s14",
    "s15", "s16", "s17", "s18", "s19", "s20", "s21", "s22", "s23", "s24", "s25", "s26", "s27",
    "s28", "s29", "s30", "s31",
];
const DREG: [&str; 32] = [
    "d0", "d1", "d2", "d3", "d4", "d5", "d6", "d7", "d8", "d9", "d10", "d11", "d12", "d13", "d14",
    "d15", "d16", "d17", "d18", "d19", "d20", "d21", "d22", "d23", "d24", "d25", "d26", "d27",
    "d28", "d29", "d30", "d31",
];
pub(super) fn reg<O: Out>(o: &mut O, n: u16, a64: bool) -> Fmt {
    if a64 && let Some(r) = o.register(n) {
        return r;
    }
    let aliases = !o.options().no_aliases;
    o.group(Role::Register, |o| {
        if a64 {
            let numbered = |o: &mut O::Group, bank: &str, k: u16| {
                o.write_str(bank)?;
                o.digits(k.into())
            };
            match n {
                0..=30 => numbered(o, "w", n),
                WZR => o.write_str("wzr"),
                32..=62 => numbered(o, "x", n - 32),
                XZR => o.write_str("xzr"),
                SP => o.write_str("sp"),
                WSP => o.write_str("wsp"),
                96..=127 => numbered(o, "z", n - 96),
                128..=143 => numbered(o, "p", n - 128),
                _ => {
                    let (view, k) = fp_register(n).ok_or(core::fmt::Error)?;
                    o.fp(view, k)
                }
            }
        } else {
            match n {
                0..=15 => o.write_str(GPR32[n as usize]),
                160..=175 => o.write_str(QREG[(n - 160) as usize]),
                256..=287 => o.write_str(SREG[(n - 256) as usize]),
                288..=319 => o.write_str(DREG[(n - 288) as usize]),
                vfp::APSR_NZCV => o.write_str("apsr_nzcv"),
                status::FIRST..=status::LAST => {
                    o.write_str(status::register_name(n, aliases).ok_or(core::fmt::Error)?)
                }
                _ => {
                    o.write_char('r')?;
                    o.digits(n.into())
                }
            }
        }
    })
}
// Logical immediates from the form ID, mnemonic and operands, which the
// layout printer passes without a record.
fn logical<O: Out>(code: u32, mnemonic: &str, ops: &[Operand<'_>; 5], o: &mut O) -> Fmt {
    let [Reg(d), Reg(n), Imm(mask), ..] = *ops else {
        return Err(core::fmt::Error);
    };
    let wide = code >> 31 != 0;
    let zr = if wide { XZR } else { WZR };
    let width_mask = if wide { u64::MAX } else { u32::MAX as u64 };
    // An ORR from the zero register is printed as MOV unless MOVZ or MOVN
    // can express the value in one aligned halfword.
    if !o.options().no_aliases && mnemonic == "ands" && d == zr {
        out::text(o, Role::Mnemonic, "tst")?;
        o.write_char(' ')?;
        o.operand(1);
        reg(o, n, true)?;
    } else if !o.options().no_aliases
        && mnemonic == "orr"
        && n == zr
        && integer::wide_halfword(mask).is_none()
        && integer::wide_halfword(!mask & width_mask).is_none()
    {
        out::text(o, Role::Mnemonic, "mov")?;
        o.write_char(' ')?;
        o.operand(0);
        reg(o, d, true)?;
    } else {
        out::text(o, Role::Mnemonic, mnemonic)?;
        o.write_char(' ')?;
        o.operand(0);
        reg(o, d, true)?;
        o.separator(false)?;
        o.operand(1);
        reg(o, n, true)?;
    }
    o.separator(false)?;
    o.operand(2);
    o.write_char('#')?;
    out::hex(o, mask)
}

// Bitfield aliases from the form ID and operands, as for logical.
fn bitfield<O: Out>(code: u32, ops: &[Operand<'_>; 5], o: &mut O) -> Fmt {
    let [Reg(d), Reg(n), Imm(r), Imm(s), _] = *ops else {
        return Err(core::fmt::Error);
    };
    let width = if code >> 31 != 0 { 64 } else { 32 };
    if r >= width || s >= width {
        return Err(core::fmt::Error);
    }
    let kind = (code >> 29 & 3) as usize;
    let left = s < r;
    let name = match (kind, r, s) {
        (0, _, _) if s + 1 == width => "asr",
        (2, _, _) if s + 1 == width => "lsr",
        (2, _, _) if s + 1 == r => "lsl",
        (0, 0, 7) => "sxtb",
        (0, 0, 15) => "sxth",
        (0, 0, 31) => "sxtw",
        (2, 0, 7) if width == 32 => "uxtb",
        (2, 0, 15) if width == 32 => "uxth",
        (1, _, _) if left && matches!(n, WZR | XZR) => "bfc",
        (0..=2, _, _) if left => ["sbfiz", "bfi", "ubfiz"][kind],
        (0..=2, _, _) => ["sbfx", "bfxil", "ubfx"][kind],
        _ => return Err(core::fmt::Error),
    };
    out::text(o, Role::Mnemonic, name)?;
    o.write_char(' ')?;
    o.operand(0);
    reg(o, d, true)?;
    o.separator(false)?;
    o.operand(1);
    if matches!(name, "sxtb" | "sxth" | "sxtw" | "uxtb" | "uxth") {
        return reg(o, n & 31, true);
    }
    if name != "bfc" {
        reg(o, n, true)?;
        o.write_str(", ")?;
    }
    let shift = if left { width - r } else { r };
    o.operand(2);
    o.write_char('#')?;
    out::unsigned(o, shift)?;
    if !matches!(name, "asr" | "lsl" | "lsr") {
        let bits = if left { s + 1 } else { s + 1 - r };
        o.separator(false)?;
        o.operand(3);
        o.write_char('#')?;
        out::unsigned(o, bits)?;
    }
    Ok(())
}

fn lane<O: Out>(o: &mut O, id: u16, k: u64, index_slot: usize) -> Fmt {
    let (view, n) = fp_register(id).ok_or(core::fmt::Error)?;
    let size = match view.element_bits() {
        8 => 'b',
        16 => 'h',
        32 => 's',
        64 => 'd',
        _ => return Err(core::fmt::Error),
    };
    o.group(Role::Register, |o| {
        o.write_char('v')?;
        o.digits(n.into())?;
        o.write_char('.')?;
        o.write_char(size)
    })?;
    o.operand(index_slot);
    o.write_char('[')?;
    out::index(o, Role::Index, k)?;
    o.write_char(']')
}

fn copy_lane<O: Out>(i: &Instruction<'_>, o: &mut O) -> Fmt {
    let [Reg(d), Reg(n), Imm(k), other, _] = i.operands else {
        return Err(core::fmt::Error);
    };
    let insertion = i.mnemonic == "ins" || i.mnemonic == "fmov" && fp_register(d).is_some();
    let name = if o.options().no_aliases {
        i.mnemonic
    } else {
        match i.mnemonic {
            "ins" => "mov",
            "dup" if i.code >> 28 & 1 != 0 => "mov",
            "umov" if fp_register(n).is_some_and(|(v, _)| v.element_bits() >= 32) => "mov",
            name => name,
        }
    };
    out::text(o, Role::Mnemonic, name)?;
    o.write_char(' ')?;
    o.operand(0);
    if insertion {
        lane(o, d, k, 2)?
    } else {
        reg(o, d, true)?
    }
    o.separator(false)?;
    o.operand(1);
    if let Imm(src) = other {
        lane(o, n, src, 3)
    } else if insertion {
        reg(o, n, true)
    } else {
        lane(o, n, k, 2)
    }
}

fn shift32<O: Out>(kind: Operand<'_>, value: Operand<'_>, slot: usize, o: &mut O) -> Fmt {
    if kind == Operand::None {
        return Ok(());
    }
    let Imm(k) = kind else {
        return Err(core::fmt::Error);
    };
    o.separator(false)?;
    o.operand(slot);
    if k == 3 && value == Imm(0) {
        return out::text(o, Role::Decorator, "rrx");
    }
    let name = ["lsl", "lsr", "asr", "ror"]
        .get(k as usize)
        .ok_or(core::fmt::Error)?;
    out::text(o, Role::Decorator, name)?;
    o.write_char(' ')?;
    o.operand(slot + 1);
    match value {
        Imm(v) => {
            o.write_char('#')?;
            out::unsigned(o, v)
        }
        Reg(r) => reg(o, r, false),
        _ => Err(core::fmt::Error),
    }
}

/// Write the listing of an A64 instruction with default options. A64 has
/// one assembly syntax, so `syntax` does not change the text. Errors as
/// [`render`].
pub fn format(i: &Instruction<'_>, syntax: varcha_core::Syntax, o: &mut dyn Write) -> Fmt {
    if i.profile.mode != 64 {
        return render(i, &mut Printer::plain(o, syntax));
    }
    let _ = syntax;
    if i.profile.target != Target::Arm || i.profile.mode != 64 {
        return Err(core::fmt::Error);
    }
    let mut text = out::Text::new(o);
    let r = body(i, &mut text);
    text.finish(r)
}
/// Write the listing of an owned Arm record with default options. For A64
/// this formats directly without expanding to the general record. `profile`
/// names system registers and selects the mode, as for
/// [`Inst::to_instruction`]. The text and result equal those of [`format`]
/// for `inst.to_instruction(profile, source)` with any source. A profile of
/// another target or mismatched mode returns an error.
pub fn format_inst(inst: &Inst, profile: Profile, out: &mut dyn Write) -> Fmt {
    if profile.target != Target::Arm || profile.mode != inst.mode() {
        return Err(core::fmt::Error);
    }
    if profile.mode != 64 {
        return format_inst_legacy(inst, profile, out);
    }
    inst.with_view(&profile, |v| {
        let mut text = out::Text::new(out);
        let w = v.a64_word();
        let r = match layout::common(v.kind(), w, v.ip(), v.modifiers(), &mut text) {
            Some(r) => r,
            None => listing(v, &mut text),
        };
        text.finish(r)
    })
}

#[inline(never)]
fn format_inst_legacy(inst: &Inst, profile: Profile, out: &mut dyn Write) -> Fmt {
    let fast_profile = profile.extensions == 0
        && profile.extensions_1 == 0
        && profile.extensions_2 == 0
        && profile.options & !(BIG_ENDIAN | NEON_EXT | CRC32 | FP16 | BF16 | JSCVT) == 0;
    if !fast_profile {
        check_profile(profile).map_err(|_| core::fmt::Error)?;
    }
    if inst.state() == State::default()
        && profile.options & M_PROFILE == 0
        && profile.extensions_1 == 0
        && let Some(r) = fast32::try_format(inst, profile, out)
    {
        return r;
    }
    format_inst_legacy_slow(inst, profile, out)
}

#[inline(never)]
fn format_inst_legacy_slow(inst: &Inst, profile: Profile, out: &mut dyn Write) -> Fmt {
    let (bytes, len) = pack_word(profile, inst.word(), inst.len());
    let mut i = Instruction::new(profile, inst.ip(), &bytes[..len], 0, "");
    if legacy(&mut i, inst.word(), inst.state()).is_err() {
        inst.replay_legacy_fields(&mut i);
    }
    i.advance = len as u64;
    i.available = inst.is_available();
    let mut printer = Printer::plain(out, varcha_core::Syntax::Default);
    printer.begin(profile.target);
    render32(&i, &mut printer)
}

/// The text of a view, from its layout without the expansion's effects
/// where the layout allows.
fn listing(v: &CompactInstruction<'_>, o: &mut out::Text<'_>) -> Fmt {
    use a64::base::Kind;
    let w = v.a64_word();
    match v.kind() {
        Kind::Scalable => sve::listing(w, o),
        Kind::Matrix => sme::listing(w, o),
        _ => listing_expanded(v, o),
    }
}

/// Expanded fallback for views outside the SVE/SME direct printers.
/// Kept out of line with one `Instruction` slot so both `Extended` and general
/// forms share a single frame outside `format_inst`'s fast path.
#[inline(never)]
fn listing_expanded(v: &CompactInstruction<'_>, o: &mut out::Text<'_>) -> Fmt {
    use a64::base::{Head, Kind};
    let w = v.a64_word();
    let kind = v.kind();
    let mut i = Instruction::new(*v.profile(), v.ip(), v.bytes(), 0, "");
    if matches!(kind, Kind::Extended) {
        a64::extended(&mut i, w).map_err(|_| core::fmt::Error)?;
        return body(&i, o);
    }
    Head::of(kind, v.code(), v.modifiers(), v.flow(), v.is_available())
        .fill(&mut i, w)
        .map_err(|_| core::fmt::Error)?;
    if matches!(kind, Kind::Simd | Kind::FpScalar)
        && let Some(r) = layout::vector(&i, o)
    {
        return r;
    }
    body(&i, o)
}

/// Render through a printer with the shared options. Spans, operand slots
/// and symbol resolution follow the printing contract. Radix, case and
/// alias options apply; the syntax option applies only to x86. Returns an
/// error for another target or mode, for an operand the form cannot
/// print, or when the output fails.
pub fn render(i: &Instruction<'_>, o: &mut Printer<'_, '_>) -> Fmt {
    if i.profile.target != Target::Arm {
        return Err(core::fmt::Error);
    }
    o.begin(i.profile.target);
    if i.profile.mode == 64 {
        body(i, o)
    } else {
        render32(i, o)
    }
}

/// The top-level A64 encoding group of a form ID, bits 28:25. Each
/// mnemonic-dependent rule of the printer applies to forms of one or two
/// groups, so the printer skips the comparisons for the other groups.
#[derive(Clone, Copy)]
pub(super) struct Group {
    /// Loads and stores, x1x0.
    loads: bool,
    /// Data processing with an immediate, 100x.
    immediate: bool,
    /// Branches, exception generation and system instructions, 101x.
    system: bool,
    /// Data processing with registers, x101.
    register: bool,
    /// Scalar floating point and Advanced SIMD, x111.
    vector: bool,
}

impl Group {
    #[inline]
    fn of(code: u32) -> Self {
        let g = code >> 25 & 15;
        Self {
            loads: g & 5 == 4,
            immediate: g & 14 == 8,
            system: g & 14 == 10,
            register: g & 7 == 5,
            vector: g & 7 == 7,
        }
    }
}

// The text of an Arm instruction, after the target check.
fn body<O: Out>(i: &Instruction<'_>, o: &mut O) -> Fmt {
    let aliases = !o.options().no_aliases;
    let group = Group::of(i.code);
    // By reference: a copy would read the operands back in wide pieces
    // that do not forward from the decoder's stores.
    let [a, b, c, d, e] = &i.operands;
    if group.loads
        && let Some(form) = mops::Form::of(i)
    {
        return mops::render(form, i, o);
    }
    if i.modifiers & MATRIX != 0 {
        return sme::render(i, o);
    }
    if sve::matches(i.code) {
        return sve::render(i, o);
    }
    if aliases && let Some(result) = aliases::render(i, group, o) {
        return result;
    }
    if let Some(result) = specialized::format(i, group, o) {
        return result;
    }
    if group.vector
        && matches!(c, Imm(_))
        && matches!(i.mnemonic, "ins" | "dup" | "smov" | "umov" | "fmov")
    {
        return copy_lane(i, o);
    }
    if aliases && i.code & 0xbfe0_fc00 == 0x0ea0_1c00 && b == c {
        let (&Reg(rd), &Reg(rn)) = (a, b) else {
            return Err(core::fmt::Error);
        };
        out::text(o, Role::Mnemonic, "mov")?;
        o.write_char(' ')?;
        o.operand(0);
        reg(o, rd, true)?;
        o.separator(false)?;
        o.operand(1);
        return reg(o, rn, true);
    }
    match i.code & 0x1f800000 {
        0x12000000 => return logical(i.code, i.mnemonic, &i.operands, o),
        0x13000000 if aliases => return bitfield(i.code, &i.operands, o),
        0x13800000 if aliases && matches!(i.code, 0x1380_0000 | 0x93c0_0000) && b == c => {
            let (&Reg(rd), &Reg(rn), &Imm(lsb)) = (a, b, d) else {
                return Err(core::fmt::Error);
            };
            out::text(o, Role::Mnemonic, "ror")?;
            o.write_char(' ')?;
            o.operand(0);
            reg(o, rd, true)?;
            o.separator(false)?;
            o.operand(1);
            reg(o, rn, true)?;
            o.separator(false)?;
            o.operand(3);
            o.write_char('#')?;
            return out::unsigned(o, lsb);
        }
        _ => (),
    }
    let tail_cond = (group.register || group.vector)
        && matches!(
            i.mnemonic,
            "fcsel" | "fccmp" | "fccmpe" | "ccmp" | "ccmn" | "csel" | "csinc" | "csinv" | "csneg"
        );
    let mut name = i.mnemonic;
    if aliases && (group.register || group.vector) {
        name = match name {
            "lslv" => "lsl",
            "lsrv" => "lsr",
            "asrv" => "asr",
            "rorv" => "ror",
            "not" => "mvn",
            _ => name,
        };
    }
    let omitted = if aliases
        && (group.register || group.immediate)
        && let Some((alias, n)) = aliases::omit_zero(i)
    {
        name = alias;
        Some(n)
    } else {
        None
    };
    let store_alias = if aliases && group.loads {
        atomic::store_alias(i).or_else(|| lsui::store_alias(i))
    } else {
        None
    };
    if let Some(alias) = store_alias {
        name = alias;
    }
    o.group(Role::Mnemonic, |o| {
        o.write_str(name)?;
        if let Some(cond) = condition(i)
            && !tail_cond
        {
            o.write_char('.')?;
            o.write_str(COND[cond as usize])?;
        }
        Ok(())
    })?;
    if aliases && i.code == 0xd65f0000 && *a == Reg(62) {
        return Ok(());
    }
    for (n, op) in i.operands().iter().enumerate() {
        if omitted == Some(n) || n == 1 && store_alias.is_some() {
            continue;
        }
        o.operand(n);
        if n == 2 && i.code & 0x9ff8_0400 == 0x0f00_0400 {
            let &Imm(shift) = c else {
                return Err(core::fmt::Error);
            };
            if shift != 0 {
                let kind = if i.code >> 12 & 15 == 12 {
                    "msl"
                } else {
                    "lsl"
                };
                o.write_str(", ")?;
                o.write_str(kind)?;
                o.write_str(" #")?;
                out::unsigned(o, shift)?;
            }
            break;
        }
        if n == 3 && i.code & 0x1fe0_0000 == 0x0b20_0000 {
            let (&Imm(option), &Imm(shift)) = (d, e) else {
                return Err(core::fmt::Error);
            };
            let stack_lsl = aliases
                && (matches!(a, Reg(SP | WSP)) || matches!(b, Reg(SP | WSP)))
                && option == 2 + u64::from(i.code >> 31);
            if stack_lsl && shift == 0 {
                break;
            }
            let extend = [
                "uxtb", "uxth", "uxtw", "uxtx", "sxtb", "sxth", "sxtw", "sxtx",
            ]
            .get(option as usize)
            .ok_or(core::fmt::Error)?;
            o.separator(false)?;
            o.operand(3);
            out::text(o, Role::Decorator, if stack_lsl { "lsl" } else { extend })?;
            if shift != 0 {
                o.write_str(" #")?;
                o.operand(4);
                out::unsigned(o, shift)?;
            }
            break;
        }
        if n == 3 && matches!(d, Imm(_)) && matches!(e, Imm(_)) {
            let (&Imm(kind), &Imm(shift)) = (d, e) else {
                return Err(core::fmt::Error);
            };
            if kind != 0 || shift != 0 {
                write!(
                    o,
                    ", {} #",
                    ["lsl", "lsr", "asr", "ror"][(kind & 3) as usize]
                )?;
                o.operand(4);
                out::unsigned(o, shift)?;
            }
            break;
        }
        if n == 2 && i.code & 0x1f800000 == 0x12800000
            || n == 3
                && (i.code & 0x1f800000 == 0x11000000
                    || matches!(i.code, 0x9a00_2000 | 0xda00_2000))
        {
            if let Imm(v) = op
                && *v != 0
            {
                o.write_str(", lsl #")?;
                out::unsigned(o, *v)?;
            }
            break;
        }
        o.separator(n == usize::from(omitted == Some(0)))?;
        o.operand(n);
        match *op {
            Reg(r) => reg(o, r, true)?,
            Imm(hint) if group.loads && name == "rprfm" => {
                let keyword = match hint {
                    0 => Some("pldkeep"),
                    1 => Some("pstkeep"),
                    4 => Some("pldstrm"),
                    5 => Some("pststrm"),
                    _ => None,
                };
                if let Some(word) = keyword.filter(|_| !o.options().no_aliases) {
                    out::text(o, Role::Keyword, word)?;
                } else {
                    o.write_char('#')?;
                    out::unsigned(o, hint)?;
                }
            }
            Imm(hint) if group.loads && matches!(name, "prfm" | "prfum") => {
                specialized::prefetch(o, hint)?
            }
            Imm(mask) if i.code & 0xbff8_fc00 == 0x2f00_e400 => {
                o.write_char('#')?;
                out::hex(o, mask)?
            }
            Imm(_) if group.vector && i.mnemonic == "fmov" => {
                let value = fp_immediate(i).ok_or(core::fmt::Error)?;
                o.write_char('#')?;
                o.tag(Role::Immediate, format_args!("{value:?}"))?
            }
            Imm(0)
                if group.vector
                    && matches!(
                        i.mnemonic,
                        "fcmp" | "fcmpe" | "fcmeq" | "fcmgt" | "fcmge" | "fcmlt" | "fcmle"
                    ) =>
            {
                o.write_char('#')?;
                out::text(o, Role::Immediate, "0.0")?
            }
            Imm(v) => {
                o.write_char('#')?;
                out::unsigned(o, v)?;
            }
            Operand::Signed(v) => {
                o.write_char('#')?;
                out::signed(o, Role::Immediate, v, false)?;
            }
            To(t) => out::address(o, t, ReferenceKind::Target)?,
            Mem(m) => {
                if let Some(t) = m.target {
                    out::address(o, t, ReferenceKind::Memory)?;
                    continue;
                }
                o.write_char('[')?;
                reg(o, m.base, true)?;
                let post = i.modifiers & POST_INDEX != 0;
                if post || m.displacement != 0 || i.modifiers & WRITEBACK != 0 {
                    o.write_str(if post { "], #" } else { ", #" })?;
                    out::signed(o, Role::Displacement, m.displacement, false)?;
                }
                if !post {
                    o.write_char(']')?;
                    if i.modifiers & WRITEBACK != 0 {
                        o.write_char('!')?;
                    }
                }
            }
            _ => return Err(core::fmt::Error),
        }
    }
    if tail_cond {
        o.clear_operand();
        let cond = condition(i).ok_or(core::fmt::Error)?;
        o.write_str(", ")?;
        o.write_str(COND[cond as usize])?;
    }
    Ok(())
}

fn render32(i: &Instruction<'_>, o: &mut Printer<'_, '_>) -> Fmt {
    if let Some(op) = mstate::Op::of(i) {
        return mstate::render(i, op, o, COND);
    }
    if let Some(op) = cde::Op::of(i) {
        return op.render(i, o, COND);
    }
    if let Some(op) = mcp::Op::of(i) {
        return op.render(i, o, COND);
    }
    if let Some(op) = mve::Op::of(i) {
        return mve::render(i, op, o);
    }
    let aliases = !o.options().no_aliases;
    let a64 = false;
    let group = Group::of(i.code);
    // By reference: a copy would read the operands back in wide pieces
    // that do not forward from the decoder's stores.
    let [a, b, c, d, e] = &i.operands;
    {
        if matches!(
            (i.profile.mode, i.code),
            (32, 0x028f0000) | (16, 0xf20f0000)
        ) && let Some(result) = arm32::render_adr(i, o, COND)
        {
            return result;
        }
        if aliases && let Some(alias) = thumb_mem::stack(i) {
            let &Reg(rt) = a else {
                return Err(core::fmt::Error);
            };
            let name = match alias {
                thumb_mem::Stack::Push => "push",
                thumb_mem::Stack::Pop => "pop",
            };
            o.group(Role::Mnemonic, |o| {
                o.write_str(name)?;
                if let Some(cc) = condition(i) {
                    o.write_str(COND[cc as usize])?;
                }
                o.write_str(".w")
            })?;
            o.separator(true)?;
            o.operand(0);
            o.write_char('{')?;
            reg(o, rt, false)?;
            return o.write_char('}');
        }
        if prefetch::matches(i.profile, i.code) {
            return prefetch::render(i, o, COND);
        }
        if structure::matches(i.profile, i.code) {
            return structure::render(i, o, COND);
        }
        if !a64 && let Some(result) = neon::render(i, o, COND) {
            return result;
        }
        if !a64 && let Some(result) = vfp::render(i, o, COND) {
            return result;
        }
    }
    if a64
        && group.loads
        && let Some(form) = mops::Form::of(i)
    {
        return mops::render(form, i, o);
    }
    if a64 && i.modifiers & MATRIX != 0 {
        return sme::render(i, o);
    }
    if a64 && sve::matches(i.code) {
        return sve::render(i, o);
    }
    if a64
        && aliases
        && let Some(result) = aliases::render(i, group, o)
    {
        return result;
    }
    if let Some(result) = specialized::format(i, group, o) {
        return result;
    }
    if a64 {
        if group.vector
            && matches!(c, Imm(_))
            && matches!(i.mnemonic, "ins" | "dup" | "smov" | "umov" | "fmov")
        {
            return copy_lane(i, o);
        }
        if aliases && i.code & 0xbfe0_fc00 == 0x0ea0_1c00 && b == c {
            let (&Reg(rd), &Reg(rn)) = (a, b) else {
                return Err(core::fmt::Error);
            };
            out::text(o, Role::Mnemonic, "mov")?;
            o.write_char(' ')?;
            o.operand(0);
            reg(o, rd, true)?;
            o.separator(false)?;
            o.operand(1);
            return reg(o, rn, true);
        }
        match i.code & 0x1f800000 {
            0x12000000 => return logical(i.code, i.mnemonic, &i.operands, o),
            0x13000000 if aliases => return bitfield(i.code, &i.operands, o),
            0x13800000 if aliases && matches!(i.code, 0x1380_0000 | 0x93c0_0000) && b == c => {
                let (&Reg(rd), &Reg(rn), &Imm(lsb)) = (a, b, d) else {
                    return Err(core::fmt::Error);
                };
                out::text(o, Role::Mnemonic, "ror")?;
                o.write_char(' ')?;
                o.operand(0);
                reg(o, rd, true)?;
                o.separator(false)?;
                o.operand(1);
                reg(o, rn, true)?;
                o.separator(false)?;
                o.operand(3);
                o.write_char('#')?;
                return out::unsigned(o, lsb);
            }
            _ => (),
        }
    }
    if i.profile.mode == 16 && i.code == 0xbf01 {
        let (&Imm(cond), &Imm(mask)) = (a, b) else {
            return Err(core::fmt::Error);
        };
        o.group(Role::Mnemonic, |o| {
            o.write_str("it")?;
            let mut state = arm32::advance_it(((cond & 15) as u32) << 4 | mask as u32 & 15);
            while state != 0 {
                o.write_char(if state >> 4 == cond as u32 { 't' } else { 'e' })?;
                state = arm32::advance_it(state)
            }
            Ok(())
        })?;
        o.operand(0);
        o.write_char(' ')?;
        return out::text(o, Role::Keyword, COND[(cond & 15) as usize]);
    }
    let tail_cond = a64
        && (group.register || group.vector)
        && matches!(
            i.mnemonic,
            "fcsel" | "fccmp" | "fccmpe" | "ccmp" | "ccmn" | "csel" | "csinc" | "csinv" | "csneg"
        );
    // Only A32 and T32 mnemonics carry a dotted suffix.
    let (mut name, mut suffix) = if a64 {
        (i.mnemonic, "")
    } else {
        i.mnemonic.split_once('.').unwrap_or((i.mnemonic, ""))
    };
    if !a64 && let Some(result) = alias32::render(i, o) {
        return result;
    }
    // Under IT a low-register MUL with an overlapping destination can
    // silently assemble as T1. Preserve the T2 width even on assemblers
    // that diagnose this explicit spelling instead of accepting it.
    if i.profile.mode == 16
        && i.code == 0xfb00_f000
        && i.modifiers & IN_IT != 0
        && let (&Reg(rd @ 0..=7), &Reg(rn @ 0..=7), &Reg(rm @ 0..=7)) = (a, b, c)
        && (rd == rm || rd == rn)
    {
        suffix = "w";
    }
    if a64 && aliases && (group.register || group.vector) {
        name = match name {
            "lslv" => "lsl",
            "lsrv" => "lsr",
            "asrv" => "asr",
            "rorv" => "ror",
            "not" => "mvn",
            _ => name,
        };
    }
    // Narrow PUSH/POP have their own encodings. For the multiple-transfer
    // aliases expose SP on request. A32 singleton PUSH/POP would assemble
    // as a different, single-register transfer, so always spell those out.
    let explicit_stack = !a64
        && i.code > 65535
        && matches!(name, "push" | "pop")
        && (!aliases || matches!(a,Imm(list) if list.count_ones()==1));
    if explicit_stack {
        if name == "push" {
            name = "stmdb";
            suffix = "";
        } else {
            name = "ldm";
        }
    }
    let omitted = if aliases
        && a64
        && (group.register || group.immediate)
        && let Some((alias, n)) = aliases::omit_zero(i)
    {
        name = alias;
        Some(n)
    } else {
        None
    };
    let store_alias = if aliases && a64 && group.loads {
        atomic::store_alias(i).or_else(|| lsui::store_alias(i))
    } else {
        None
    };
    if let Some(alias) = store_alias {
        name = alias;
    }
    let shifted = !a64
        && (i.profile.mode == 32 && i.code & 0x0e00_0080 == 0 && i.code & 15 == 0
            || i.profile.mode == 16 && i.code & 0xfe00_0000 == 0xea00_0000);
    let shift_alias = aliases && shifted && matches!(name, "mov" | "movs") && matches!(c, Imm(_));
    if shift_alias {
        let &Imm(kind) = c else {
            return Err(core::fmt::Error);
        };
        let op = if kind == 3 && *d == Imm(0) {
            4
        } else {
            kind as usize
        };
        name = if name == "movs" {
            ["lsls", "lsrs", "asrs", "rors", "rrxs"]
        } else {
            ["lsl", "lsr", "asr", "ror", "rrx"]
        }
        .get(op)
        .ok_or(core::fmt::Error)?;
    }
    let block = !a64 && (name.starts_with("ldm") || name.starts_with("stm"));
    o.group(Role::Mnemonic, |o| {
        o.write_str(name)?;
        if let Some(cond) = condition(i)
            && (i.profile.mode != 16 || cond != 14)
            && !tail_cond
        {
            if a64 {
                o.write_char('.')?
            }
            o.write_str(COND[cond as usize])?
        }
        if let Some(then) = vector_then(i) {
            o.write_char(if then { 't' } else { 'e' })?
        }
        let implicit_wide = i.profile.mode == 16
            && (matches!(name, "rrx" | "rrxs") || i.code & 0xfe00_0800 == 0xf800_0800);
        if !suffix.is_empty() && !implicit_wide {
            o.write_char('.')?;
            o.write_str(suffix)?
        }
        Ok(())
    })?;
    if !a64 && let Some(op) = coprocessor::Op::of(i) {
        return coprocessor::render(i, op, o);
    }
    if !a64 && name == "clrm" {
        return control32::mainline::list(i, o);
    }
    if !a64 && name == "tsb" {
        o.separator(true)?;
        return out::text(o, Role::Keyword, "csync");
    }
    if aliases && a64 && i.code == 0xd65f0000 && *a == Reg(62) {
        return Ok(());
    }
    if explicit_stack {
        o.clear_operand();
        o.separator(true)?;
        reg(o, 13, false)?;
        o.write_char('!')?;
    }
    for (n, op) in i.operands().iter().enumerate() {
        if omitted == Some(n) || n == 1 && store_alias.is_some() {
            continue;
        }
        o.operand(n);
        if shifted && n >= 2 && matches!(op, Imm(_)) && n + 2 == i.operands().len() {
            if shift_alias {
                if matches!(name, "rrx" | "rrxs") {
                    break;
                }
                o.write_str(", ")?;
                o.operand(3);
                match *d {
                    Imm(v) => {
                        o.write_char('#')?;
                        out::unsigned(o, v)
                    }?,
                    Reg(id) => reg(o, id, false)?,
                    _ => return Err(core::fmt::Error),
                }
            } else {
                shift32(*op, i.operands[n + 1], n, o)?;
            }
            break;
        }
        if !a64 && n == 3 && matches!(name, "ssat" | "usat") {
            if (*d, *e) != (Imm(0), Imm(0)) {
                shift32(*d, *e, n, o)?;
            }
            break;
        }
        if !a64
            && n == 3
            && matches!(name, "pkhbt" | "pkhtb")
            && let Imm(amount) = *op
        {
            if amount != 0 {
                o.write_str(if name == "pkhtb" {
                    ", asr #"
                } else {
                    ", lsl #"
                })?;
                out::unsigned(o, amount)?;
            }
            break;
        }
        if (i.profile.mode == 32 && i.code & 0x0f80_03f0 == 0x0680_0070
            || i.profile.mode == 16 && i.code & 0xff80_f0c0 == 0xfa00_f080)
            && let Imm(rot) = op
        {
            if *rot != 0 {
                o.write_str(", ror #")?;
                out::unsigned(o, *rot)?
            }
            break;
        }
        if a64 && n == 2 && i.code & 0x9ff8_0400 == 0x0f00_0400 {
            let &Imm(shift) = c else {
                return Err(core::fmt::Error);
            };
            if shift != 0 {
                let kind = if i.code >> 12 & 15 == 12 {
                    "msl"
                } else {
                    "lsl"
                };
                o.write_str(", ")?;
                o.write_str(kind)?;
                o.write_str(" #")?;
                out::unsigned(o, shift)?;
            }
            break;
        }
        if a64 && n == 3 && i.code & 0x1fe0_0000 == 0x0b20_0000 {
            let (&Imm(option), &Imm(shift)) = (d, e) else {
                return Err(core::fmt::Error);
            };
            let stack_lsl = aliases
                && (matches!(a, Reg(SP | WSP)) || matches!(b, Reg(SP | WSP)))
                && option == 2 + u64::from(i.code >> 31);
            if stack_lsl && shift == 0 {
                break;
            }
            let extend = [
                "uxtb", "uxth", "uxtw", "uxtx", "sxtb", "sxth", "sxtw", "sxtx",
            ]
            .get(option as usize)
            .ok_or(core::fmt::Error)?;
            o.separator(false)?;
            o.operand(3);
            out::text(o, Role::Decorator, if stack_lsl { "lsl" } else { extend })?;
            if shift != 0 {
                o.write_str(" #")?;
                o.operand(4);
                out::unsigned(o, shift)?;
            }
            break;
        }
        if a64 && n == 3 && matches!(d, Imm(_)) && matches!(e, Imm(_)) {
            let (&Imm(kind), &Imm(shift)) = (d, e) else {
                return Err(core::fmt::Error);
            };
            if kind != 0 || shift != 0 {
                write!(
                    o,
                    ", {} #",
                    ["lsl", "lsr", "asr", "ror"][(kind & 3) as usize]
                )?;
                o.operand(4);
                out::unsigned(o, shift)?
            }
            break;
        }
        if a64
            && (n == 2 && i.code & 0x1f800000 == 0x12800000
                || n == 3
                    && (i.code & 0x1f800000 == 0x11000000
                        || matches!(i.code, 0x9a00_2000 | 0xda00_2000)))
        {
            if let Imm(v) = op
                && *v != 0
            {
                o.write_str(", lsl #")?;
                out::unsigned(o, *v)?
            }
            break;
        }
        o.separator(n == usize::from(omitted == Some(0)) && !explicit_stack)?;
        o.operand(n);
        match *op {
            Imm(list) if !a64 && (block || matches!(name, "pop" | "push")) => {
                let mut first = true;
                o.write_char('{')?;
                for r in 0..16 {
                    if list & (1 << r) != 0 {
                        if !first {
                            o.write_str(", ")?
                        }
                        reg(o, r, false)?;
                        first = false
                    }
                }
                o.write_char('}')?;
                if i.modifiers & (USER_BANK | EXCEPTION_RETURN) != 0 {
                    o.write_char('^')?;
                }
            }
            Reg(r) => {
                reg(o, r, a64)?;
                if (block || i.modifiers & (EXCEPTION_RETURN | BANKED_SP) != 0)
                    && n == 0
                    && i.modifiers & WRITEBACK != 0
                {
                    o.write_char('!')?
                }
            }
            Imm(cc @ 0..=15) if !a64 && n == 3 && i.code == loops::Op::Bfcsel.code() => {
                out::text(o, Role::Keyword, COND[cc as usize])?;
            }
            Imm(hint) if a64 && group.loads && name == "rprfm" => {
                let keyword = match hint {
                    0 => Some("pldkeep"),
                    1 => Some("pstkeep"),
                    4 => Some("pldstrm"),
                    5 => Some("pststrm"),
                    _ => None,
                };
                if let Some(word) = keyword.filter(|_| !o.options().no_aliases) {
                    out::text(o, Role::Keyword, word)?;
                } else {
                    o.write_char('#')?;
                    out::unsigned(o, hint)?;
                }
            }
            Imm(hint) if a64 && group.loads && matches!(name, "prfm" | "prfum") => {
                specialized::prefetch(o, hint)?
            }
            Imm(mask) if a64 && i.code & 0xbff8_fc00 == 0x2f00_e400 => {
                o.write_char('#')?;
                out::hex(o, mask)?
            }
            Imm(_) if a64 && group.vector && i.mnemonic == "fmov" => {
                let value = fp_immediate(i).ok_or(core::fmt::Error)?;
                o.write_char('#')?;
                o.tag(Role::Immediate, format_args!("{value:?}"))?
            }
            Imm(0)
                if a64
                    && group.vector
                    && matches!(
                        i.mnemonic,
                        "fcmp" | "fcmpe" | "fcmeq" | "fcmgt" | "fcmge" | "fcmlt" | "fcmle"
                    ) =>
            {
                o.write_char('#')?;
                out::text(o, Role::Immediate, "0.0")?
            }
            Imm(v @ 1..=7) if !a64 && n == 0 && matches!(name, "cpsie" | "cpsid") => {
                out::text(
                    o,
                    Role::Keyword,
                    ["", "f", "i", "if", "a", "af", "ai", "aif"][v as usize],
                )?;
            }
            Imm(v) if !a64 && name == "setend" && v <= 1 => {
                out::text(o, Role::Keyword, if v == 0 { "le" } else { "be" })?;
            }
            Imm(v) => {
                o.write_char('#')?;
                out::unsigned(o, v)
            }?,
            Operand::Signed(v) if a64 => {
                o.write_char('#')?;
                out::signed(o, Role::Immediate, v, false)?
            }
            To(t) => out::address(o, t, ReferenceKind::Target)?,
            Mem(m) => {
                if let Some(t) = m.target {
                    if !a64
                        && !aliases
                        && m.base == 15
                        && (name.starts_with("str") || name.starts_with("ldr"))
                    {
                        alias32::literal(i, t, o)?;
                        continue;
                    }
                    out::address(o, t, ReferenceKind::Memory)?;
                    continue;
                }
                o.write_char('[')?;
                reg(o, m.base, a64)?;
                if !a64 && i.modifiers & INDEXED != 0 {
                    let post = i.modifiers & POST_INDEX != 0;
                    if post {
                        o.write_char(']')?
                    }
                    o.write_str(", ")?;
                    if i.modifiers & SUBTRACT_INDEX != 0 {
                        o.write_char('-')?
                    }
                    reg(o, m.index, false)?;
                    if name == "tbh" {
                        o.write_str(", lsl #")?;
                        out::unsigned(o, 1)?;
                    }
                    if n + 2 < i.operands.len() {
                        shift32(i.operands[n + 1], i.operands[n + 2], n + 1, o)?
                    }
                    if !post {
                        o.write_char(']')?;
                        if i.modifiers & WRITEBACK != 0 {
                            o.write_char('!')?
                        }
                    }
                    break;
                }
                let post = i.modifiers & POST_INDEX != 0;
                let negative_zero = m.displacement == 0 && thumb_mem::negative_zero(i);
                if post || negative_zero || m.displacement != 0 || i.modifiers & WRITEBACK != 0 {
                    o.write_str(if post { "], #" } else { ", #" })?;
                    if negative_zero {
                        out::text(o, Role::Displacement, "-0")?;
                    } else {
                        out::signed(o, Role::Displacement, m.displacement, false)?;
                    }
                }
                if !post {
                    o.write_char(']')?;
                    if i.modifiers & WRITEBACK != 0 {
                        o.write_char('!')?
                    }
                }
            }
            _ => return Err(core::fmt::Error),
        }
    }
    if tail_cond {
        o.clear_operand();
        let cond = condition(i).ok_or(core::fmt::Error)?;
        o.write_str(", ")?;
        o.write_str(COND[cond as usize])?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    use varcha_core::printing::SliceWriter;

    // The plain line's register table spells every ID as the printer does.
    #[test]
    fn register_names_follow_the_printer() {
        for id in 0..800u16 {
            let mut spelled_raw = [0u8; 32];
            let mut spelled = SliceWriter::new(&mut spelled_raw);
            let r = reg(
                &mut Printer::plain(&mut spelled, varcha_core::Syntax::Default),
                id,
                true,
            );
            let mut plain_raw = [0u8; 32];
            let mut plain = SliceWriter::new(&mut plain_raw);
            let mut text = out::Text::new(&mut plain);
            let rt = reg(&mut text, id, true);
            let rt = text.finish(rt);
            assert_eq!(rt, r, "{id}");
            assert_eq!(plain.as_str(), spelled.as_str(), "{id}");
        }
    }

    #[test]
    fn legacy_register_tables_match_expected_names() {
        for (id, expected) in [
            (0u16, "r0"),
            (12, "r12"),
            (13, "sp"),
            (14, "lr"),
            (15, "pc"),
            (16, "r16"),
            (160, "q0"),
            (175, "q15"),
            (256, "s0"),
            (287, "s31"),
            (288, "d0"),
            (319, "d31"),
        ] {
            let mut spelled_raw = [0u8; 32];
            let mut spelled = SliceWriter::new(&mut spelled_raw);
            let r = reg(
                &mut Printer::plain(&mut spelled, varcha_core::Syntax::Default),
                id,
                false,
            );
            assert!(r.is_ok(), "{id}");
            assert_eq!(spelled.as_str(), expected, "{id}");
        }
        for n in 0..16u16 {
            let mut b_raw = [0u8; 32];
            let mut exp_raw = [0u8; 32];
            let mut b = SliceWriter::new(&mut b_raw);
            let mut exp = SliceWriter::new(&mut exp_raw);
            reg(
                &mut Printer::plain(&mut b, varcha_core::Syntax::Default),
                160 + n,
                false,
            )
            .unwrap();
            write!(&mut exp, "q{n}").unwrap();
            assert_eq!(b.as_str(), exp.as_str());
        }
        for n in 0..32u16 {
            let mut bs_raw = [0u8; 32];
            let mut es_raw = [0u8; 32];
            let mut bs = SliceWriter::new(&mut bs_raw);
            let mut es = SliceWriter::new(&mut es_raw);
            reg(
                &mut Printer::plain(&mut bs, varcha_core::Syntax::Default),
                256 + n,
                false,
            )
            .unwrap();
            write!(&mut es, "s{n}").unwrap();
            assert_eq!(bs.as_str(), es.as_str());
            let mut bd_raw = [0u8; 32];
            let mut ed_raw = [0u8; 32];
            let mut bd = SliceWriter::new(&mut bd_raw);
            let mut ed = SliceWriter::new(&mut ed_raw);
            reg(
                &mut Printer::plain(&mut bd, varcha_core::Syntax::Default),
                288 + n,
                false,
            )
            .unwrap();
            write!(&mut ed, "d{n}").unwrap();
            assert_eq!(bd.as_str(), ed.as_str());
        }
    }
}
