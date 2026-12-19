//! The common case: no prefixes, decorators or form-specific spelling.
//! Compiled code is almost entirely made of such instructions. Anything
//! else, and every option this path does not model, takes the general
//! body. The key sets below are deliberately conservative supersets.
use super::number::Pad;
use super::out::Out;
use super::view::View;
use super::*;

/// A set of 12-bit form keys built at compile time from inclusive ranges.
pub(super) struct Keys([u64; 64]);

impl Keys {
    pub const fn of(ranges: &[(u16, u16)]) -> Self {
        let mut bits = [0u64; 64];
        let mut r = 0;
        while r < ranges.len() {
            let (first, last) = ranges[r];
            let mut k = first;
            while k <= last {
                bits[(k >> 6) as usize & 63] |= 1 << (k & 63);
                k += 1;
            }
            r += 1;
        }
        Self(bits)
    }
    #[inline]
    pub fn has(&self, key: u16) -> bool {
        self.0[usize::from(key >> 6) & 63] >> (key & 63) & 1 != 0
    }
}

/// Keys where any operand-width, size-keyword or spelling rule of the
/// general body may apply to an unprefixed instruction.
pub(super) static SPECIAL: Keys = Keys::of(&[
    (0x06, 0x07), // PUSH/POP ES
    (0x0e, 0x0f), // PUSH/POP CS
    (0x16, 0x17), // PUSH/POP SS
    (0x1e, 0x1f), // PUSH/POP DS
    (0x60, 0x62), // PUSHA, POPA, BOUND
    (0x68, 0x68), // PUSH imm
    (0x6a, 0x6a),
    (0x6c, 0x6f), // string I/O
    (0x86, 0x87), // XCHG, NASM operand order
    (0x8c, 0x8c), // MOV from and to a segment register, NASM o64
    (0x8e, 0x8e),
    (0x9a, 0x9d), // far CALL, FWAIT, PUSHF, POPF
    (0xa0, 0xa7), // moffs and strings
    (0xaa, 0xaf),
    (0xc4, 0xc5),   // LES, LDS
    (0xc8, 0xc8),   // ENTER keeps its order in AT&T
    (0xca, 0xcb),   // far RET
    (0xcf, 0xcf),   // IRET
    (0xd7, 0xdf),   // XLAT and x87
    (0xea, 0xea),   // far JMP
    (0x100, 0x103), // descriptor tables, fixed 0F01 forms, LAR, LSL
    (0x104, 0x104), // historical
    (0x107, 0x107), // SYSRET, NASM o64
    (0x118, 0x11f), // hint NOPs and MPX
    (0x135, 0x135), // SYSEXIT, NASM o64
    (0x136, 0x136), // Cyrix
    (0x1a0, 0x1a1), // PUSH/POP FS
    (0x1a6, 0x1a9), // PadLock, PUSH/POP GS
    (0x1ae, 0x1ae), // state, fences, PTWRITE
    (0x1b2, 0x1b2), // LSS
    (0x1b4, 0x1b5), // LFS, LGS
    (0x1c7, 0x1c7), // CMPXCHG8B and state
    (0x263, 0x263), // ARPL
    (0x2f7, 0x2f7), // MASKMOVQ
    (0x4f0, 0x4f0), // CRC32 with a byte source (NASM o64) and INVEPT
    (0x3f7, 0x3f7),
    (0x6d8, 0x6d8), // Key Locker
    (0x6dc, 0x6df),
    (0x6fa, 0x6fb),
    (0x750, 0x753), // VEX-only forms with an explicit {vex}
    (0x772, 0x772),
    (0x7b4, 0x7b5),
    (0x7d2, 0x7d3), // AVX-VNNI-INT16, with an explicit {vex} for NASM
    (0xc00, 0xdff), // AMX and Knights Corner
]);

/// Keys with a spelling of NASM's own, which only NASM listings test.
pub(super) static NASM: Keys = Keys::of(&[
    (0x86, 0x87), // XCHG operand order
    (0x8c, 0x8c), // MOV from and to a segment register, o64
    (0x8e, 0x8e),
    (0x100, 0x100), // SLDT and STR, o64
    (0x102, 0x103), // LAR and LSL, o64
    (0x107, 0x107), // SYSRET, o64
    (0x135, 0x135), // SYSEXIT, o64
    (0x4f0, 0x4f0), // CRC32 with a byte source, o64 (and INVEPT)
    (0x750, 0x751), // AVX-VNNI-INT8, {vex}
    (0x7d2, 0x7d3), // AVX-VNNI-INT16, {vex}
]);

/// Near branches and returns whose width is implied by the mode.
pub(super) static IMPLICIT: Keys = Keys::of(&[
    (0xc2, 0xc3),
    (0xc7, 0xc7),
    (0xc9, 0xc9),
    (0xe8, 0xe9),
    (0xff, 0xff),
    (0x180, 0x18f),
]);

/// Keys whose memory operand may hide its size keyword.
pub(super) static SIZE_RULES: Keys = Keys::of(&[
    (0x62, 0x62),
    (0x8d, 0x8d),
    (0x9b, 0x9b),
    (0xc4, 0xc5),
    (0xd8, 0xdf),
    (0x100, 0x101),
    (0x11a, 0x11b),
    (0x1ae, 0x1ae),
    (0x1b2, 0x1b2),
    (0x1b4, 0x1b5),
    (0x1c7, 0x1c7),
    (0x6d8, 0x6d8),
    (0x6dc, 0x6df),
    (0x6fa, 0x6fb),
    (0xc00, 0xcff),
]);

/// Options the plain path implements. Everything else is general.
fn simple(f: &FormatOptions<'_>) -> bool {
    !(f.show_useless_prefixes
        | f.use_pseudo_ops
        | f.show_branch_size
        | f.always_show_segment_register
        | f.gas_show_mnemonic_size_suffix
        | f.nasm_show_sign_extended_immediate_size)
        && f.conditions.is_default()
}

/// What the plain path spells from the form alone: its name, key and
/// group. The packed listing caches these per form, so that a plain form
/// without operand-dependent AT&T rules skips `gas_suffix`. A general
/// record derives the name facts on every call and runs every rule.
pub(super) mod facts {
    /// The AT&T suffix needs the operand rules of `gas_suffix`.
    pub const RULES: u8 = 1;
    /// Otherwise, the number of data-width suffixes in bits 1 and 2.
    pub const SUFFIXES: u8 = 2;
    /// JMP or CALL, whose indirect operands AT&T marks with `*`.
    pub const BRANCH: u8 = 8;
    /// MOVSX, MOVZX or MOVSXD, which AT&T spells with both widths.
    pub const EXTEND: u8 = 16;
    /// A form whose 64-bit register operands are spelled as 32-bit.
    pub const ALIAS: u8 = 32;
}

/// The [`facts`] of a plain form: [`gas_facts`] and the alias.
pub(super) fn facts(name: &str, key: u16, group: u8) -> u8 {
    gas_facts(name, key, group) | if dword_alias(name) { facts::ALIAS } else { 0 }
}

/// The [`facts`] of a plain form that AT&T listings read.
pub(super) fn gas_facts(name: &str, key: u16, group: u8) -> u8 {
    let bytes = name.as_bytes();
    // Every name rule of `gas_suffix` that reads operands, the address
    // width or a non-plain option; see there.
    let rules = matches!(key, 0xa0..=0xa3 | 0x11f | 0x1ba | 0x101 | 0x22a)
        || bytes.first() == Some(&b'v')
        || matches!(bytes, b"crc32" | b"ptwrite")
        || gas_sized(bytes) && matches!(key, 0x8c | 0x8e);
    let suffixes = u8::from(apx::move_cc(key, group)) + u8::from(gas_sized(bytes));
    let f = if rules {
        facts::RULES
    } else {
        suffixes * facts::SUFFIXES
    };
    f | name_facts(bytes)
}

/// The [`facts`] that the name alone gives.
#[inline(always)]
pub(super) fn name_facts(name: &[u8]) -> u8 {
    let mut f = 0;
    if matches!(name, b"jmp" | b"call") {
        f |= facts::BRANCH;
    }
    if matches!(name, b"movsx" | b"movzx" | b"movsxd") {
        f |= facts::EXTEND;
    }
    f
}

/// Whether an unprefixed instruction takes a plain path. Returns the
/// form key, operation width and group.
#[inline(always)]
pub(super) fn eligible<'a, V: View<'a>>(i: &V) -> Option<(u16, u16, u8)> {
    let code = i.code();
    // Forced hint encodings can have a display alias.
    if i.modifiers() != 0 || !i.x86() || (code >> 27) & 7 == u32::from(hints::FORCED) {
        return None;
    }
    let key = forms::key(code);
    let group = ((code >> 10) & 15) as u8;
    if SPECIAL.has(key) && !(key == 0x11f && group == 0) {
        return None;
    }
    let size = code_width(code);
    if IMPLICIT.has(key)
        && ((i.mode() == 16) != (size == 16) || key == 0xff && matches!(group, 3 | 5))
    {
        return None;
    }
    Some((key, size, group))
}

/// Format an unprefixed common instruction, or return false without
/// writing anything.
#[inline]
pub(super) fn plain<'s, 'a, O: Out<'s>, V: View<'a>>(
    i: &V,
    f: &FormatOptions<'_>,
    out: &mut O,
) -> bool {
    let Some((key, size, group)) = i.eligible() else {
        return false;
    };
    if !i.plain_operands() || !simple(f) {
        return false;
    }
    let count = i.count();
    let syntax = f.syntax;
    let c = Ctx {
        f,
        syntax,
        gas: syntax == Syntax::Gas,
        fast: syntax == Syntax::Fast,
        masm: syntax == Syntax::Masm,
        nasm: syntax == Syntax::Nasm,
        key,
        group,
        size,
    };
    let start = out.column();
    let mnemonic = i.mnemonic();
    let facts = if c.gas { i.gas_facts(key, group) } else { 0 };
    out.open(Role::Mnemonic);
    if c.gas {
        let name = mnemonic.as_bytes();
        if facts & facts::EXTEND != 0 {
            let src = match i.operand(1) {
                Operand::Reg(r) => Register::from_id(r).map_or(0, Register::bits),
                Operand::Mem(m) => m.width,
                _ => 0,
            };
            out.raw("mov");
            out.byte(if name == b"movzx" { b'z' } else { b's' });
            out.raw(suffix(src));
            out.raw(suffix(size));
        } else {
            out.raw(mnemonic);
            if facts & facts::RULES != 0 {
                gas_suffix(out, &c, i);
            } else {
                // `simple` excludes the forced suffix option.
                for _ in 0..(facts / facts::SUFFIXES) & 3 {
                    out.raw(suffix(size));
                }
            }
        }
    } else {
        out.raw(mnemonic);
    }
    out.close();
    let alias = !c.fast && !f.no_aliases;
    let branch = facts & facts::BRANCH != 0;
    for k in 0..count {
        let index = if c.gas { count - 1 - k } else { k };
        separator(out, &c, k == 0, start);
        operand(out, &c, i, index, alias, branch);
    }
    true
}

/// One operand of a plain listing. Out of line: inlined into the operand
/// loop, the option reads of every operand kind were hoisted in front of
/// the loop and paid for by every instruction.
#[inline(never)]
fn operand<'s, 'a, O: Out<'s>, V: View<'a>>(
    out: &mut O,
    c: &Ctx<'_, '_>,
    i: &V,
    index: usize,
    alias: bool,
    branch: bool,
) {
    let a = i.operand(index);
    out.operand(index);
    if c.gas && matches!(a, Operand::Imm(_) | Operand::Signed(_)) {
        out.byte(b'$');
    }
    if branch && !matches!(a, Operand::Target(_)) {
        out.byte(b'*');
    }
    match a {
        Operand::Reg(mut id) => {
            if alias && (97..=128).contains(&id) && i.dword_alias() {
                match Register::from_id(id).and_then(|r| Register::gpr(r.index(), 32)) {
                    Ok(r) => id = r.id(),
                    Err(_) => out.fail(),
                }
            }
            register(out, c, id, c.gas)
        }
        Operand::Mem(m) => memory_plain(out, c, i, m),
        Operand::Target(v) => {
            let pad = Pad::Branch(u32::from(view_address_bits(i)).max(16));
            if let Some(s) = out.resolve(ReferenceKind::Target, v) {
                symbol(out, c, s, v, pad)
            } else {
                number::number(out, c.f, Role::Address, v, pad)
            }
        }
        _ => immediate(out, c, i, index, a),
    }
}
