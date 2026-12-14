use super::*;
use core::fmt::{self, Write};
use varcha_core::{
    Syntax,
    printing::{Printer, ReferenceKind, Role},
};

fn register(out: &mut Printer<'_, '_>, id: u16, gas: bool) -> fmt::Result {
    out.group(Role::Register, |w| register_name(w, id, gas))
}
fn register_name(out: &mut dyn Write, id: u16, gas: bool) -> fmt::Result {
    let Ok(r) = Register::from_id(id) else {
        return out.write_str("?");
    };
    if gas {
        out.write_char('%')?
    }
    let k = r.index() as usize;
    if r.segment_field() {
        out.write_str(["es", "cs", "ss", "ds", "fs", "gs", "sreg6", "sreg7"][k])
    } else if r.is_cr() {
        write!(out, "cr{k}")
    } else if r.is_dr() {
        write!(out, "dr{k}")
    } else if r.is_tr() {
        write!(out, "tr{k}")
    } else if r.is_bnd() {
        write!(out, "bnd{k}")
    } else if r.is_tmm() {
        write!(out, "tmm{k}")
    } else if r == Register::BSR0 {
        out.write_str("bsr0")
    } else if r.is_mm() {
        write!(out, "mm{k}")
    } else if r.is_opmask() {
        write!(out, "k{k}")
    } else if r.bits() == 128 {
        write!(out, "xmm{k}")
    } else if r.bits() == 256 {
        write!(out, "ymm{k}")
    } else if r.bits() == 512 {
        write!(out, "zmm{k}")
    } else if r.high_byte() {
        out.write_str(["ah", "ch", "dh", "bh"][k])
    } else if k < 8 {
        let names = match r.bits() {
            8 => ["al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil"],
            16 => ["ax", "cx", "dx", "bx", "sp", "bp", "si", "di"],
            32 => ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"],
            _ => ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi"],
        };
        out.write_str(names[k])
    } else {
        let suffix = match r.bits() {
            8 => "b",
            16 => "w",
            32 => "d",
            _ => "",
        };
        write!(out, "r{k}{suffix}")
    }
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
fn fast_width(i: &Instruction<'_>, key: u16) -> bool {
    if matches!(i.mnemonic, "fldcw" | "fnstcw" | "fnstsw") {
        return false;
    }
    if compact_vector_length(i)
        || matches!(
            i.mnemonic,
            "movsx"
                | "movzx"
                | "crc32"
                | "ptwrite"
                | "jmpe"
                | "nop"
                | "cvtsi2sd"
                | "cvtsi2ss"
                | "vcvtsi2sd"
                | "vcvtsi2ss"
                | "vcvtsi2sh"
                | "vcvtusi2sd"
                | "vcvtusi2ss"
                | "vcvtusi2sh"
        )
    {
        return true;
    }
    matches!(key,0x80..=0x83 | 0x8f | 0xc0..=0xc1 | 0xc6..=0xc7 | 0xd0..=0xd3
        | 0xd8..=0xdf | 0xf6..=0xf7 | 0xfe..=0xff | 0x1ba)
        && i.modifiers & NDD == 0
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
fn needs_vector_length(i: &Instruction<'_>) -> bool {
    match i.mnemonic {
        "vfpclassph" | "vfpclassps" | "vfpclasspd" | "vcvtpd2ph" | "vcvtqq2ph" | "vcvtuqq2ph" => {
            true
        }
        "vcvtpd2ps" | "vcvtqq2ps" | "vcvttpd2dq" | "vcvtpd2dq" | "vcvtneps2bf16" | "vcvtdq2ph"
        | "vcvtudq2ph" | "vcvtps2phx" | "vcvttpd2udq" | "vcvtpd2udq" | "vcvtuqq2ps" => {
            width(i) < 512
        }
        _ => satcvtds::contains(forms::key(i.code)) && (i.code >> 10) & 15 == 4 && width(i) < 512,
    }
}

// For AVX10.2/3 single-source conversions to FP8, only the ZMM input
// has a YMM result. FP4/INT4 always writes XMM for a single source.
// Paired and biased inputs have another full-width register in the text.
fn compact_vector_length(i: &Instruction<'_>) -> bool {
    needs_vector_length(i)
        || i.mnemonic == "vfpclassbf16"
        || i.modifiers & EVEX != 0
            && matches!(i.operands(), [Operand::Reg(_), Operand::Mem(_)])
            && (Int4Convert::of(i).is_some()
                || width(i) < 512 && AvxConvert::of(i).is_some_and(AvxConvert::narrow))
}

fn notrack(i: &Instruction<'_>) -> bool {
    forms::key(i.code) == 0xff
        && matches!((i.code >> 10) & 15, 2 | 4)
        && (i.modifiers & SEGMENT_MASK) >> 8 == 0x3e
}

fn memory(
    out: &mut Printer<'_, '_>,
    i: &Instruction<'_>,
    m: Memory,
    syntax: Syntax,
) -> fmt::Result {
    let gas = syntax == Syntax::Gas;
    let fast = syntax == Syntax::Fast;
    let nasm = syntax == Syntax::Nasm;
    let key = forms::key(i.code);
    let bcst = matches!(syntax, Syntax::Masm | Syntax::Fast)
        && i.modifiers & BROADCAST != 0
        && evex_options(i).is_some_and(|o| o.broadcast);
    let ip = if address_bits(i.profile, i.modifiers) == 32 {
        "eip"
    } else {
        "rip"
    };
    let seg = if strings::opcode(key) && Register::from_id(m.base).is_ok_and(|r| r.index() == 7) {
        if matches!(syntax, Syntax::Fast | Syntax::Masm) && i.modifiers & SEGMENT_MASK == 0 {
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
    if fast && x87::is_opcode(key) && matches!(m.width, 112 | 224 | 752 | 864) {
        // The size in the type name carries the operand-size selection.
        out.write_str(match m.width {
            112 => "fpuenv14 ptr ",
            224 => "fpuenv28 ptr ",
            752 => "fpustate94 ptr ",
            _ => "fpustate108 ptr ",
        })?;
    } else if syntax == Syntax::Nasm && far_offset_bits(i).is_some() {
        out.write_str(match m.width {
            32 => "word far ",
            48 => "dword far ",
            80 => "qword far ",
            _ => "? far ",
        })?;
    } else if !gas
        && m.width != 0
        && (!fast || bcst || fast_width(i, key))
        && !is_amx(i)
        && !mpx_op(i).is_some_and(|k| k != MpxOp::Bndmov)
        && !(matches!(m.width, 0 | 4096) && is_state(i))
        && key_locker_op(i).is_none()
        && !descriptor_op(i).is_some_and(|_| {
            descriptor::memory_only(forms::key(i.code), ((i.code >> 10) & 15) as u8)
        })
        && !(nasm && matches!(i.mnemonic, "cmpxchg8b" | "cmpxchg16b" | "lds" | "les"))
        && !matches!(
            i.mnemonic,
            "lea"
                | "bound"
                | "fldenv"
                | "fnstenv"
                | "frstor"
                | "fnsave"
                | "lfs"
                | "lgs"
                | "lss"
                | "clrssbsy"
        )
    {
        out.write_str(match m.width {
            8 => "byte",
            16 => "word",
            32 => "dword",
            48 => "fword",
            64 if syntax == Syntax::Masm && i.operands().iter().any(|o|
                matches!(o,Operand::Reg(id) if Register::from_id(*id).is_ok_and(Register::is_mm))) => "mmword",
            64 => "qword",
            80 if syntax == Syntax::Nasm => "tword",
            80 => "tbyte",
            128 if nasm => "oword",
            256 if nasm => "yword",
            512 if nasm => "zword",
            128 => "xmmword",
            256 => "ymmword",
            512 => "zmmword",
            _ => "?",
        })?;
        out.write_str(if nasm {
            " "
        } else if bcst {
            " bcst "
        } else {
            " ptr "
        })?;
    }
    // NASM places the segment override inside the effective address.
    if nasm {
        out.write_char('[')?;
    }
    if !seg.is_empty() {
        out.tag(
            Role::Register,
            format_args!("{}{seg}", if gas { "%" } else { "" }),
        )?;
        out.write_char(':')?
    }
    if let Some(target) = m.target
        && let Some(s) = out.resolve(ReferenceKind::Memory, target, None)
    {
        if gas {
            out.symbol(s)?;
            out.write_char('(')?;
            out.tag(Role::Register, format_args!("%{ip}"))?;
            return out.write_char(')');
        }
        if !nasm {
            out.write_char('[')?;
        }
        if nasm {
            out.write_str("rel ")?;
        } else if syntax != Syntax::Masm && !fast {
            out.tag(Role::Register, ip)?;
            out.write_str(" + ")?;
        }
        out.symbol(s)?;
        return out.write_char(']');
    }
    // Unplaced instructions have an absolute destination but no usable
    // displacement yet. Never treat a template's old displacement as current.
    if let Some(target) = m.target
        && fast
    {
        out.write_char('[')?;
        out.numeric(Role::Address, target, true)?;
        return out.write_char(']');
    }
    if let Some(target) = m.target
        && i.bytes.is_empty()
    {
        out.write_str(if gas {
            "rel("
        } else if nasm {
            "rel "
        } else {
            "[rel "
        })?;
        out.numeric(Role::Address, target, target >= 10)?;
        return out.write_char(if gas { ')' } else { ']' });
    }
    if matches!(forms::key(i.code), 0xa0..=0xa3) {
        if !gas && !nasm {
            out.write_char('[')?
        }
        if nasm && (i.profile.mode == 64 || i.modifiers & ADDR_OVERRIDE != 0) {
            out.write_str(match address_bits(i.profile, i.modifiers) {
                16 => "word ",
                32 => "dword ",
                _ => "qword ",
            })?;
        }
        out.numeric(
            Role::Displacement,
            m.displacement as u64,
            m.displacement as u64 >= 10,
        )?;
        if !gas {
            out.write_char(']')?
        }
        return Ok(());
    }
    if gas {
        if m.displacement != 0 || (m.base == 0 && m.index == 0 && m.target.is_none()) {
            out.signed(
                Role::Displacement,
                m.displacement,
                m.displacement.unsigned_abs() >= 10,
            )?
        }
        if m.target.is_some() {
            out.write_char('(')?;
            out.tag(Role::Register, format_args!("%{ip}"))?;
            return out.write_char(')');
        }
        if m.base != 0 || m.index != 0 {
            out.write_char('(')?;
            if m.base != 0 {
                register(out, m.base, true)?
            }
            if m.index != 0 {
                out.write_char(',')?;
                register(out, m.index, true)?;
                out.write_char(',')?;
                out.tag(Role::Scale, m.scale.max(1))?
            }
            out.write_char(')')?
        }
        return Ok(());
    }
    if !nasm {
        out.write_char('[')?;
    }
    let mut term = m.target.is_some() || m.base != 0;
    if let Some(target) = m.target
        && syntax == Syntax::Nasm
    {
        out.write_str("rel ")?;
        out.numeric(Role::Address, target, target >= 10)?;
        return out.write_char(']');
    }
    if m.target.is_some() {
        out.tag(Role::Register, ip)?
    } else if m.base != 0 {
        register(out, m.base, false)?
    }
    let split_mib = syntax == Syntax::Nasm && mpx_op(i).is_some_and(MpxOp::uses_mib);
    if m.index != 0 && !split_mib {
        if term {
            out.write_str(if fast { "+" } else { " + " })?
        }
        register(out, m.index, false)?;
        // Preserve the difference between an index-only and a base-only
        // expression. MIB and BNDMK assign different roles to the two.
        if m.scale > 1
            || fast && m.base == 0
            || m.base == 0 && mpx_op(i).is_some_and(|k| k.uses_mib() || k == MpxOp::Bndmk)
        {
            out.write_char('*')?;
            out.tag(Role::Scale, m.scale.max(1))?
        }
        term = true;
    }
    if m.displacement != 0 || !term {
        if term {
            out.write_str(match (fast, m.displacement < 0) {
                (true, true) => "-",
                (true, false) => "+",
                (false, true) => " - ",
                (false, false) => " + ",
            })?
        } else if m.displacement < 0 {
            out.write_char('-')?
        }
        out.numeric(
            Role::Displacement,
            m.displacement.unsigned_abs(),
            m.displacement.unsigned_abs() >= 10,
        )?
    }
    if split_mib && m.index != 0 {
        out.write_str(", ")?;
        register(out, m.index, false)?;
    }
    out.write_char(']')
}
fn x87_mnemonic(i: &Instruction<'_>, syntax: Syntax, out: &mut dyn Write) -> fmt::Result {
    let gas = syntax == Syntax::Gas;
    let op = i.code & 0x3ff;
    let size = width(i);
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
    out.write_str(name)?;
    if gas && matches!(i.operands[0], Operand::Mem(_)) {
        let suffix = if name.starts_with("fi") {
            match size {
                16 => "s",
                32 => "l",
                64 => "ll",
                _ => "",
            }
        } else if matches!(
            name,
            "fld"
                | "fst"
                | "fstp"
                | "fadd"
                | "fmul"
                | "fcom"
                | "fcomp"
                | "fsub"
                | "fsubr"
                | "fdiv"
                | "fdivr"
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
        out.write_str(suffix)?;
    }
    Ok(())
}
pub fn format(i: &Instruction<'_>, syntax: Syntax, out: &mut dyn Write) -> fmt::Result {
    render(i, &mut Printer::plain(out, syntax))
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
        name,
        "tpause"
            | "umwait"
            | "vmovw"
            | "pinsrb"
            | "vpinsrb"
            | "pinsrw"
            | "vpinsrw"
            | "pextrb"
            | "vpextrb"
            | "pextrw"
            | "vpextrw"
            | "extractps"
            | "vextractps"
            | "movmskps"
            | "vmovmskps"
            | "movmskpd"
            | "vmovmskpd"
            | "pmovmskb"
            | "vpmovmskb"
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
        return needs_vector_length(i) || matches!(i.mnemonic, "vpackssdw" | "vpackusdw");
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
fn masm_bytes(i: &Instruction<'_>, out: &mut Printer<'_, '_>) -> fmt::Result {
    if !i.available
        || i.operands().iter().any(|op| {
            matches!(op, Operand::Target(_)) || matches!(op, Operand::Mem(m) if m.target.is_some())
        })
        || !decode_fields(i.profile, i.bytes, i.ip, true).is_ok_and(|(source, _)| source == *i)
    {
        out.tag(Role::Decorator, "{unsupported}")?;
        return out.write_char(' ');
    }
    out.tag(
        Role::Keyword,
        if out.options.uppercase_mnemonics {
            "DB"
        } else {
            "db"
        },
    )?;
    for (n, byte) in i.bytes.iter().enumerate() {
        out.separator(n == 0)?;
        out.tag(Role::Bytes, format_args!("0{byte:02x}h"))?;
    }
    out.write_str(" ; ")
}

pub fn render(i: &Instruction<'_>, out: &mut Printer<'_, '_>) -> fmt::Result {
    out.begin(i.profile.target);
    let syntax = out.options.syntax;
    let gas = syntax == Syntax::Gas;
    let key = forms::key(i.code);
    let far = far_offset_bits(i).is_some();
    let fast = syntax == Syntax::Fast;
    let masm = syntax == Syntax::Masm;
    if masm && needs_masm_bytes(i, out.options.no_aliases) {
        masm_bytes(i, out)?;
    }
    let compact_aliases = fast && !out.options.no_aliases;
    let knc_cmp = if compact_aliases && knc::contains(key) {
        knc_comparison(i)
    } else {
        None
    };
    let attached = fast || masm;
    let masm_string = masm && strings::opcode(key);
    let implicit = key == 0xd7 && !fast
        || padlock::opcode(key)
        || strings::opcode(key) && syntax == Syntax::Nasm
        || masm_string && i.modifiers & (SEGMENT_MASK | ADDR_OVERRIDE) == 0;
    let maskmovq = !fast && matches!(key, 0x2f7 | 0x3f7);
    let fixed = fixed01::contains(key, ((i.code >> 10) & 15) as u8);
    let segment = (i.modifiers & SEGMENT_MASK) >> 8;
    if (matches!(key,0x70..=0x7f | 0x180..=0x18f) || fast && matches!(i.mnemonic, "jkzd" | "jknzd"))
        && matches!(segment, 0x2e | 0x3e)
    {
        // The literal prefix spellings work with LLVM in both Intel and AT&T mode.
        out.tag(
            Role::Prefix,
            match (syntax, segment) {
                (Syntax::Masm, 0x2e) => "hnt",
                (Syntax::Masm, _) => "ht",
                _ => segment_name(segment),
            },
        )?;
        out.write_char(' ')?;
    }
    if notrack(i) {
        out.tag(Role::Prefix, "notrack")?;
        out.write_char(' ')?;
    }
    if matches!(key, 0xca | 0xcb) && !gas && !fast && width(i) == 16 && i.profile.mode != 16 {
        out.tag(
            Role::Prefix,
            if syntax == Syntax::Nasm {
                "o16"
            } else {
                "data16"
            },
        )?;
        out.write_char(' ')?;
    }
    if key == 0x101 && i.modifiers & HINT_66 != 0 {
        out.tag(
            Role::Prefix,
            match (syntax == Syntax::Nasm, i.profile.mode == 16) {
                (true, true) => "o32",
                (true, false) => "o16",
                (false, true) => "data32",
                (false, false) => "data16",
            },
        )?;
        out.write_char(' ')?;
    }
    // PUSH imm8 sign-extends to the stack operand width. Its value alone
    // cannot distinguish a word push from a dword or qword push. This also
    // applies to 68h, including values which happen to fit a smaller field.
    let push_override = matches!(key, 0x68 | 0x6a) && width(i) != i.profile.mode as u16;
    let implicit_width = matches!(key, 0xe8 | 0xe9 | 0xc2 | 0xc3 | 0xc8 | 0xc9 | 0x180..=0x18f)
        || is_xbegin(i)
        || !gas && syntax != Syntax::Nasm && matches!(key, 0x9a | 0xea)
        || !gas && segments::stack_register(key).is_some()
        || gas
            && key == 0xff
            && matches!((i.code >> 10) & 15, 2 | 4)
            && matches!(i.operands[0], Operand::Mem(_));
    if push_override && !gas && !masm && syntax != Syntax::Nasm
        || !fast
            && (i.modifiers & REL_IP_OVERRIDE != 0
                || implicit_width && (i.profile.mode == 16) != (width(i) == 16))
    {
        out.tag(
            Role::Prefix,
            match (syntax == Syntax::Nasm, i.profile.mode == 16) {
                (true, false) => "o16",
                (true, true) => "o32",
                (false, false) => "data16",
                (false, true) => "data32",
            },
        )?;
        out.write_char(' ')?;
    }
    if i.modifiers & ADDR_OVERRIDE != 0
        && (implicit
            || maskmovq
            || fixed
            || matches!(key, 0xe0..=0xe2)
            || gas && i.operands().iter().any(address_size_hidden))
    {
        out.tag(
            Role::Prefix,
            match (
                syntax == Syntax::Nasm,
                address_bits(i.profile, i.modifiers) == 16,
            ) {
                (true, true) => "a16",
                (true, false) => "a32",
                (false, true) => "addr16",
                (false, false) => "addr32",
            },
        )?;
        out.write_char(' ')?;
    }
    // UMONITOR's register supplies the offset. A segment prefix still
    // contributes to the monitored linear address (Intel SDM, UMONITOR).
    if (implicit || maskmovq || fixed || i.mnemonic == "umonitor")
        && i.modifiers & SEGMENT_MASK != 0
    {
        out.tag(
            Role::Prefix,
            segment_name((i.modifiers & SEGMENT_MASK) >> 8),
        )?;
        out.write_char(' ')?;
    }
    if i.modifiers & (HINT_F2 | HINT_F3) != 0 && !padlock::sm2(key, ((i.code >> 10) & 15) as u8) {
        let label = match hle(i) {
            Some(Hle::Xacquire) => "xacquire",
            Some(Hle::Xrelease) => "xrelease",
            None if has_bnd_prefix(i) => "bnd",
            None if i.modifiers & HINT_F2 != 0 => "repne",
            None if strings::comparing(key) => "repe",
            None => "rep",
        };
        out.tag(Role::Prefix, label)?;
        out.write_char(' ')?;
    }
    if i.modifiers & LOCK != 0 {
        out.tag(Role::Prefix, "lock")?;
        out.write_char(' ')?;
    }
    if i.modifiers & NF != 0 {
        out.tag(Role::Prefix, "{nf}")?;
        out.write_char(' ')?;
    }
    let group = ((i.code >> 10) & 15) as u8;
    // LLVM defaults to EVEX for these overloaded packed operations.
    // A VEX encoding has different CPUID requirements.
    if matches!(
        (key, group),
        (0x750..=0x753, 1) | (0x772, 2) | (0x7b4..=0x7b5, 5)
    ) && matches!(syntax, Syntax::Intel | Syntax::Gas)
    {
        out.tag(Role::Prefix, "{vex}")?;
        out.write_char(' ')?;
    }
    if i.modifiers & (EVEX | NF | NDD | ZU) == EVEX
        && (!vector::is_vector(key)
            || width(i) < 512
                && (key == 0x7da
                    || key == 0xb42 && group == 10
                    || matches!(key, 0x750 | 0x751 | 0x7d2 | 0x7d3) && avx10::version2(key, group)))
        && !forms::stack_pair(key, group, i.modifiers)
        && !apx::move_cc(key, group)
        && !conditional::applies(key, group, i.modifiers)
        && matches!(syntax, Syntax::Intel | Syntax::Gas)
    {
        out.tag(Role::Prefix, "{evex}")?;
        out.write_char(' ')?;
    }
    let size = width(i);
    if !fast && x87::is_opcode(key) && matches!(size, 112 | 224 | 752 | 864) {
        let short = matches!(size, 112 | 752);
        if short != (i.profile.mode == 16) {
            out.tag(
                Role::Prefix,
                match (syntax == Syntax::Nasm, short) {
                    (true, true) => "o16",
                    (true, false) => "o32",
                    (false, true) => "data16",
                    (false, false) => "data32",
                },
            )?;
            out.write_char(' ')?;
        }
    }

    out.group(Role::Mnemonic, |out| {
        let suffix = |n| match n {
            8 => "b",
            16 => "w",
            32 => "l",
            64 => "q",
            _ => "",
        };
        if matches!(key, 0x9c | 0x9d) {
            out.write_str(i.mnemonic)?;
            out.write_str(match (size, gas) {
                (16, true) => "w",
                (32, true) => "l",
                (32, false) => "d",
                (64, _) => "q",
                _ => "",
            })?;
        } else if masm && push_override {
            out.write_str(if size == 16 { "pushw" } else { "pushd" })?;
        } else if fast && key == 0xd7 {
            out.write_str("xlat")?;
        } else if let Some((base, predicate, kind)) = knc_cmp {
            write!(out, "{base}{predicate}{kind}")?;
        } else if compact_aliases
            && i.mnemonic == "reservednop"
            && (i.code >> 27) & 7 == u32::from(hints::FORCED)
        {
            out.write_str("nop")?;
        } else if masm_string && !implicit {
            out.write_str(i.mnemonic.trim_end_matches(['b', 'w', 'd', 'q']))?;
        } else if fast && far && key == 0xff {
            write!(out, "{}f", i.mnemonic)?;
        } else if x87::is_opcode(key) {
            x87_mnemonic(i, syntax, out)?;
        } else if (fast || syntax == Syntax::Nasm)
            && let Some(
                op @ (HistoricalOp::Cmpxchg486
                | HistoricalOp::Loadall286
                | HistoricalOp::Loadall386),
            ) = historical_op(i)
            && (fast || op != HistoricalOp::Loadall386)
        {
            out.write_str(op.name())?;
        } else if gas && far {
            write!(out, "l{}{}", i.mnemonic, suffix(size))?;
        } else if matches!(key, 0xca | 0xcb) {
            if gas {
                write!(out, "lret{}", suffix(size))?;
            } else {
                out.write_str(if size == 64 { "retfq" } else { "retf" })?;
            }
        } else if gas && key == 0xcf {
            write!(out, "iret{}", suffix(size))?;
        } else if matches!(key, 0x60 | 0x61) && (gas || size == 16 && syntax == Syntax::Intel) {
            write!(
                out,
                "{}{}",
                if key == 0x60 { "pusha" } else { "popa" },
                suffix(size)
            )?;
        } else if gas && strings::opcode(key) && size == 32 {
            out.write_str(i.mnemonic.trim_end_matches('d'))?;
            out.write_char('l')?;
        } else if gas && matches!(i.mnemonic, "movsx" | "movzx" | "movsxd") {
            let src = match i.operands[1] {
                Operand::Reg(r) => Register::from_id(r).map_or(0, Register::bits),
                Operand::Mem(m) => m.width,
                _ => 0,
            };
            write!(
                out,
                "mov{}{}{}",
                if i.mnemonic == "movzx" { "z" } else { "s" },
                suffix(src),
                suffix(width(i))
            )?;
        } else {
            out.write_str(i.mnemonic)?;
            // LLVM can truncate the A0..A3 offset to disp32 without MOVABS.
            // The data suffix below is independent of the address width.
            if gas && matches!(key, 0xa0..=0xa3) && address_bits(i.profile, i.modifiers) == 64 {
                out.write_str("abs")?;
            }
            // No register spells the operation width in these memory forms.
            // A legacy GDTR/IDTR operand occupies six bytes in *both* sizes.
            if gas
                && (key == 0x11f && i.mnemonic == "nop"
                    || key == 0x1ba && matches!(i.operands[0], Operand::Mem(_))
                    || key == 0x101
                        && i.profile.mode != 64
                        && matches!(i.mnemonic, "sgdt" | "sidt" | "lgdt" | "lidt"))
            {
                out.write_str(suffix(size))?;
            }
            // A mask or narrow vector destination can leave the vector length
            // ambiguous. A broadcast already names VL.
            if gas
                && needs_vector_length(i)
                && matches!(i.operands[1], Operand::Mem(_))
                && i.modifiers & BROADCAST == 0
            {
                out.write_str(match width(i) {
                    128 => "x",
                    256 => "y",
                    512 => "z",
                    _ => "",
                })?;
            }
            if gas
                && matches!(
                    i.mnemonic,
                    "vcvtsi2sh"
                        | "vcvtusi2sh"
                        | "vcvtsi2ss"
                        | "vcvtsi2sd"
                        | "vcvtusi2ss"
                        | "vcvtusi2sd"
                )
                && let Operand::Mem(m) = i.operands[2]
            {
                out.write_str(suffix(m.width))?;
            }
            if gas
                && key == 0x22a
                && width(i) == 128
                && let Operand::Mem(m) = i.operands[1]
            {
                out.write_str(suffix(m.width))?;
            }
            if gas && i.mnemonic == "crc32" {
                let bits = match i.operands[1] {
                    Operand::Reg(id) => Register::from_id(id).map_or(0, Register::bits),
                    Operand::Mem(m) => m.width,
                    _ => 0,
                };
                out.write_str(suffix(bits))?;
            }
            if gas && i.mnemonic == "ptwrite" && matches!(i.operands[0], Operand::Mem(_)) {
                out.write_str(suffix(width(i)))?;
            }
            if gas && apx::move_cc(key, group) {
                out.write_str(suffix(width(i)))?;
            }
            if gas
                && matches!(
                    i.mnemonic,
                    "add"
                        | "adc"
                        | "and"
                        | "or"
                        | "sub"
                        | "sbb"
                        | "xor"
                        | "cmp"
                        | "test"
                        | "lea"
                        | "mov"
                        | "xchg"
                        | "push"
                        | "pop"
                        | "shl"
                        | "sal"
                        | "shr"
                        | "sar"
                        | "rol"
                        | "ror"
                        | "rcl"
                        | "rcr"
                        | "neg"
                        | "not"
                        | "mul"
                        | "imul"
                        | "imulzu"
                        | "shld"
                        | "shrd"
                        | "adcx"
                        | "adox"
                        | "movbe"
                        | "movrs"
                        | "div"
                        | "idiv"
                        | "inc"
                        | "dec"
                        | "bsf"
                        | "bsr"
                )
            {
                let selector = matches!(key, 0x8c | 0x8e)
                    && i.operands().iter().any(|a| matches!(a, Operand::Mem(_)));
                out.write_str(suffix(if selector { 16 } else { width(i) }))?;
            }
        }
        if gas && conditional_compare(i).is_some() {
            out.write_str(suffix(width(i)))?;
        }
        Ok(())
    })?;
    if let Some((_, dfv)) = conditional_compare(i) {
        out.write_char(' ')?;
        out.group(Role::Decorator, |out| {
            out.write_str("{dfv=")?;
            let mut sep = "";
            for (flag, name) in [(OF, "of"), (SF, "sf"), (ZF, "zf"), (CF, "cf")] {
                if dfv & flag != 0 {
                    out.write_str(sep)?;
                    out.write_str(name)?;
                    sep = ",";
                }
            }
            out.write_char('}')
        })?;
    }
    if implicit {
        return Ok(());
    }
    let mut ops = i.operands();
    if knc_cmp.is_some() {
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
        && matches!(i.mnemonic, "fxch" | "fcom" | "fcomp" | "fucom" | "fucomp")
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
    let map3a = map3a::contains(forms::key(i.code));
    let before_last = map3a
        || matches!(
            i.mnemonic,
            "vcvtsi2sh"
                | "vcvtusi2sh"
                | "vcvtsi2ss"
                | "vcvtsi2sd"
                | "vcvtusi2ss"
                | "vcvtusi2sd"
                | "vcmpps"
                | "vcmppd"
                | "vcmpss"
                | "vcmpsd"
        );
    if gas && !rc.is_empty() && !before_last {
        out.write_char(' ')?;
        out.tag(Role::Decorator, rc)?;
        out.write_char(',')?
    }
    for k in 0..ops.len() {
        let index = if gas && !matches!(key, 0x62 | 0xc8) {
            ops.len() - 1 - k
        } else {
            k
        };
        let a = ops[index];
        out.separator(k == 0)?;
        if !attached
            && before_last
            && !rc.is_empty()
            && if gas { k == 1 } else { k + 1 == ops.len() }
        {
            out.clear_operand();
            out.tag(Role::Decorator, rc)?;
            out.write_str(", ")?;
        }
        out.operand(first_slot + index);
        if push_override && syntax == Syntax::Nasm {
            out.tag(Role::Keyword, if size == 16 { "word" } else { "dword" })?;
            out.write_char(' ')?;
        }
        if far {
            if let Some(pointer) = far_pointer(i) {
                out.write_str(match syntax {
                    Syntax::Gas => "$",
                    Syntax::Nasm if size == 16 => "word ",
                    Syntax::Nasm => "dword ",
                    Syntax::Masm => "far ptr ",
                    Syntax::Fast => "",
                    _ => "far ",
                })?;
                let selector = u64::from(pointer.selector());
                let offset = u64::from(pointer.offset());
                out.numeric(Role::Immediate, selector, selector >= 10)?;
                if gas {
                    out.separator(false)?;
                    out.operand(0);
                    out.write_char('$')?;
                } else {
                    out.write_char(':')?;
                }
                out.numeric(Role::Immediate, offset, offset >= 10)?;
                continue;
            }
            if !gas && !fast && syntax != Syntax::Nasm {
                out.write_str("far ")?;
            }
        }
        if gas && (matches!(a, Operand::Imm(_) | Operand::Signed(_)) || is_jmpabs(i)) {
            out.write_char('$')?
        }
        if gas && matches!(i.mnemonic, "jmp" | "call") && !matches!(a, Operand::Target(_)) {
            out.write_char('*')?
        }
        match a {
            Operand::Reg(id) if Register::from_id(id).is_ok_and(Register::is_st) => {
                out.group(Role::Register, |out| {
                    let n = id - Register::ST0.id();
                    if gas {
                        out.write_char('%')?;
                    }
                    let fixed_top = ops.len() == 2
                        && index == usize::from(matches!(i.code & 0x3ff, 0xdc | 0xde));
                    if syntax == Syntax::Nasm {
                        write!(out, "st{n}")?;
                    } else if !fast && fixed_top && n == 0 {
                        out.write_str("st")?;
                    } else {
                        write!(out, "st({n})")?;
                    }
                    Ok(())
                })?;
            }
            Operand::Reg(id)
                if !fast
                    && descriptor_op(i)
                        .is_some_and(|op| op.reads_selector() || op == DescriptorOp::Lmsw) =>
            {
                let word = Register::from_id(id)
                    .and_then(|r| Register::gpr(r.index(), 16))
                    .map_err(|_| fmt::Error)?;
                register(out, word.id(), gas)?
            }
            Operand::Reg(id) => {
                let mut id = id;
                if !fast && !out.options.no_aliases {
                    // ARPL always uses word selectors, regardless of 66.
                    let bits = match id {
                        65..=96 if key == forms::ARPL && i.mnemonic == "arpl" => Some(16),
                        97..=128 if dword_alias(i.mnemonic) => Some(32),
                        _ => None,
                    };
                    if let Some(bits) = bits {
                        id = Register::from_id(id)
                            .and_then(|r| Register::gpr(r.index(), bits))
                            .map_err(|_| fmt::Error)?
                            .id();
                    }
                }
                register(out, id, gas)?
            }
            Operand::Mem(mut m) => {
                // XLAT's implicit byte index is fixed to AL.
                if key == 0xd7 {
                    m.index = 0;
                }
                memory(out, i, m, syntax)?;
                if fast && mvex.is_some_and(|o| o.eviction) {
                    out.tag(Role::Decorator, "{eh}")?;
                }
            }
            Operand::Imm(v) => out.numeric(Role::Immediate, v, v >= 10)?,
            Operand::Index(rm) if key == cyrix::OP && i.modifiers & INVALID_ENCODING != 0 => {
                out.tag(Role::Index, format_args!("r/m{rm}"))?
            }
            Operand::Target(v) => {
                if let Some(s) = out.resolve(ReferenceKind::Target, v, None) {
                    out.symbol(s)?
                } else {
                    out.numeric(Role::Address, v, v >= 10)?
                }
            }
            Operand::Signed(v)
                if fast
                    && out.options.radix == varcha_core::printing::Radix::Native
                    && (1..=64).contains(&size) =>
            {
                out.numeric(Role::Immediate, v as u64 & (u64::MAX >> (64 - size)), true)?
            }
            Operand::Signed(v) => out.signed(Role::Immediate, v, v.unsigned_abs() >= 10)?,
            _ => out.write_char('?')?,
        }
        if index == 0 && options.mask != 0 {
            out.write_char('{')?;
            out.tag(
                Role::Register,
                format_args!("{}k{}", if gas { "%" } else { "" }, options.mask),
            )?;
            out.write_char('}')?;
        }
        if index == 0 && options.zeroing {
            out.tag(Role::Decorator, "{z}")?
        }
        if attached
            && !rc.is_empty()
            && index + 1 + usize::from(fast && matches!(ops.last(), Some(Operand::Imm(_))))
                == ops.len()
        {
            out.tag(Role::Decorator, rc)?;
        }
        if options.broadcast
            && let Operand::Mem(m) = a
            && (!attached || compact_vector_length(i))
        {
            let g = (i.code >> 10) as u8 & 7;
            let divisor = if map56::contains(forms::key(i.code)) {
                u16::from(map56::widening(forms::key(i.code), g))
            } else if map1::widens(forms::key(i.code), g)
                || !map3a && !map38::contains(forms::key(i.code)) && vector::widens(i.code as u8, g)
            {
                2
            } else {
                1
            };
            let count = width(i) / divisor / m.width.max(1);
            out.tag(Role::Decorator, format_args!("{{1to{count}}}"))?;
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
                    out.tag(Role::Decorator, decoration)?;
                }
                if m.eviction && !fast {
                    out.tag(Role::Decorator, "{eh}")?;
                }
            }
        }
    }
    if !gas && !attached && !rc.is_empty() && !before_last {
        out.clear_operand();
        out.write_str(", ")?;
        out.tag(Role::Decorator, rc)?
    }
    Ok(())
}
