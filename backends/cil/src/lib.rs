#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]
//! ECMA-335 instructions and method bodies. Metadata-aware checks are opt-in.
use varcha_core::*;
#[cfg(feature = "asm")]
pub mod asm;
pub mod container;
mod metadata;
pub mod method;
pub mod mono;
mod operators;
pub use operators::{Argument, Operator, named, operator, operators};
mod signature;
#[cfg(feature = "info")]
pub use metadata::effects_with;
pub use metadata::{Token, TokenKind, TokenSite, token_sites, tokens};
#[cfg(feature = "info")]
pub use method::VerifyMode;
pub use signature::{
    LocalSignature, Signature, parse_method_spec_arity, validate_field_signature,
    validate_type_spec,
};
/// Default ECMA-335 profile (mode `335`, grouped prefixes, strict rules).
pub const DEFAULT: Profile = Profile::new(Target::Cil, 335);
/// Emit and decode ECMA-335 prefix opcodes as standalone records instead of
/// grouping them onto the following opcode.
pub const RAW_PREFIXES: u64 = 1;
/// .NET's ECMA-335 augmentation for static virtual interface calls. The
/// caller resolves metadata to establish method and implementor legality.
pub const STATIC_VIRTUAL: u64 = 2;

/// CIL option bits in [`varcha_core::Profile::options`].
///
/// Mirrors `varcha_x86::opt` and `varcha_arm::opt` so callers can discover
/// accepted option bits without mixing constants across targets.
pub mod opt {
    pub use crate::{RAW_PREFIXES, STATIC_VIRTUAL};

    /// The `Profile::options` bits of [`crate::DEFAULT`]: none.
    pub const DEFAULT: u64 = 0;

    /// Every accepted CIL bit of `Profile::options`.
    pub const MASK: u64 = RAW_PREFIXES | STATIC_VIRTUAL;
}
/// Mono private F0 opcodes as of dotnet/runtime v9.0.0.
pub const MONO: Profile = Profile::new(Target::Cil, 900);
/// Older Mono uses the same identities through mono_get_sp.
pub const MONO_612: Profile = Profile::new(Target::Cil, 612);
/// dotnet/runtime b9bafb9d, including mono_ldvirtftn_delegate.
pub const MONO_RUNTIME: Profile = Profile::new(Target::Cil, 1000);
/// mono/mono e9af8130, before PROC2.
pub const MONO_JUL_2002: Profile = Profile::new(Target::Cil, 200207);
/// mono/mono 6d80e780, before FUNC2.
pub const MONO_MAR_2004: Profile = Profile::new(Target::Cil, 200403);
/// mono/mono f284ad8d, before ICALL replaced the conversion helpers.
pub const MONO_MAY_2004: Profile = Profile::new(Target::Cil, 200405);
/// mono/mono 832e3122, with JIT_ATTACH and JIT_DETACH.
pub const MONO_JUN_2018: Profile = Profile::new(Target::Cil, 201806);
/// mono/mono 2cee7211, after their retirement and before SAVE_LAST_ERROR.
pub const MONO_SEP_2018: Profile = Profile::new(Target::Cil, 201809);

fn dialect(p: Profile, code: u32) -> Result<()> {
    if (0xf000..=0xf0ff).contains(&code) && (p.mode == 335 || (p.mode == 612 && code > 0xf020)) {
        return Err(Error::Unsupported);
    }
    Ok(())
}

/// Legacy lookup for standard names and the original .NET 9 private table.
/// Use name_for when inspecting a specific Mono profile.
pub fn name(code: u32) -> Option<&'static str> {
    lookup(MONO, code)
}

/// Wire IDs are profile-local. Only F0 assignments vary by producer.
pub fn name_for(p: Profile, code: u32) -> Option<&'static str> {
    check(p).ok()?;
    lookup(p, code)
}

fn lookup(p: Profile, code: u32) -> Option<&'static str> {
    if code < 0x100 {
        let s = SINGLE_NAMES[code as usize];
        return (!s.is_empty()).then_some(s);
    }
    let (start, names): (u32, &[&str]) = match code {
        0xfe00..=0xfe07 => (
            0xfe00,
            &[
                "arglist",
                "ceq",
                "cgt",
                "cgt.un",
                "clt",
                "clt.un",
                "ldftn",
                "ldvirtftn",
            ],
        ),
        0xfe09..=0xfe0f => (
            0xfe09,
            &[
                "ldarg", "ldarga", "starg", "ldloc", "ldloca", "stloc", "localloc",
            ],
        ),
        0xfe11..=0xfe1a => (
            0xfe11,
            &[
                "endfilter",
                "unaligned.",
                "volatile.",
                "tail.",
                "initobj",
                "constrained.",
                "cpblk",
                "initblk",
                "no.",
                "rethrow",
            ],
        ),
        0xfe1c..=0xfe1e => (0xfe1c, &["sizeof", "refanytype", "readonly."]),
        0xf000..=0xf0ff => return Some(mono::operator(p, code as u8)?.name),
        _ => return None,
    };
    names.get((code - start) as usize).copied()
}

#[rustfmt::skip]
const SINGLE_NAMES: [&str; 256] = [
    // 0x00..=0x0f
    "nop", "break", "ldarg.0", "ldarg.1", "ldarg.2", "ldarg.3", "ldloc.0", "ldloc.1",
    "ldloc.2", "ldloc.3", "stloc.0", "stloc.1", "stloc.2", "stloc.3", "ldarg.s", "ldarga.s",
    // 0x10..=0x1f
    "starg.s", "ldloc.s", "ldloca.s", "stloc.s", "ldnull", "ldc.i4.m1", "ldc.i4.0", "ldc.i4.1",
    "ldc.i4.2", "ldc.i4.3", "ldc.i4.4", "ldc.i4.5", "ldc.i4.6", "ldc.i4.7", "ldc.i4.8", "ldc.i4.s",
    // 0x20..=0x2f
    "ldc.i4", "ldc.i8", "ldc.r4", "ldc.r8", "", "dup", "pop", "jmp",
    "call", "calli", "ret", "br.s", "brfalse.s", "brtrue.s", "beq.s", "bge.s",
    // 0x30..=0x3f
    "bgt.s", "ble.s", "blt.s", "bne.un.s", "bge.un.s", "bgt.un.s", "ble.un.s", "blt.un.s",
    "br", "brfalse", "brtrue", "beq", "bge", "bgt", "ble", "blt",
    // 0x40..=0x4f
    "bne.un", "bge.un", "bgt.un", "ble.un", "blt.un", "switch", "ldind.i1", "ldind.u1",
    "ldind.i2", "ldind.u2", "ldind.i4", "ldind.u4", "ldind.i8", "ldind.i", "ldind.r4", "ldind.r8",
    // 0x50..=0x5f
    "ldind.ref", "stind.ref", "stind.i1", "stind.i2", "stind.i4", "stind.i8", "stind.r4", "stind.r8",
    "add", "sub", "mul", "div", "div.un", "rem", "rem.un", "and",
    // 0x60..=0x6f
    "or", "xor", "shl", "shr", "shr.un", "neg", "not", "conv.i1",
    "conv.i2", "conv.i4", "conv.i8", "conv.r4", "conv.r8", "conv.u4", "conv.u8", "callvirt",
    // 0x70..=0x7f
    "cpobj", "ldobj", "ldstr", "newobj", "castclass", "isinst", "conv.r.un", "",
    "", "unbox", "throw", "ldfld", "ldflda", "stfld", "ldsfld", "ldsflda",
    // 0x80..=0x8f
    "stsfld", "stobj", "conv.ovf.i1.un", "conv.ovf.i2.un", "conv.ovf.i4.un", "conv.ovf.i8.un", "conv.ovf.u1.un", "conv.ovf.u2.un",
    "conv.ovf.u4.un", "conv.ovf.u8.un", "conv.ovf.i.un", "conv.ovf.u.un", "box", "newarr", "ldlen", "ldelema",
    // 0x90..=0x9f
    "ldelem.i1", "ldelem.u1", "ldelem.i2", "ldelem.u2", "ldelem.i4", "ldelem.u4", "ldelem.i8", "ldelem.i",
    "ldelem.r4", "ldelem.r8", "ldelem.ref", "stelem.i", "stelem.i1", "stelem.i2", "stelem.i4", "stelem.i8",
    // 0xa0..=0xaf
    "stelem.r4", "stelem.r8", "stelem.ref", "ldelem", "stelem", "unbox.any", "", "",
    "", "", "", "", "", "", "", "",
    // 0xb0..=0xbf
    "", "", "", "conv.ovf.i1", "conv.ovf.u1", "conv.ovf.i2", "conv.ovf.u2", "conv.ovf.i4",
    "conv.ovf.u4", "conv.ovf.i8", "conv.ovf.u8", "", "", "", "", "",
    // 0xc0..=0xcf
    "", "", "refanyval", "ckfinite", "", "", "mkrefany", "",
    "", "", "", "", "", "", "", "",
    // 0xd0..=0xdf
    "ldtoken", "conv.u2", "conv.u1", "conv.i", "conv.ovf.i", "conv.ovf.u", "add.ovf", "add.ovf.un",
    "mul.ovf", "mul.ovf.un", "sub.ovf", "sub.ovf.un", "endfinally", "leave", "leave.s", "stind.i",
    // 0xe0..=0xef
    "conv.u", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "",
    // 0xf0..=0xff
    "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "",
];

const SINGLE_WIDTH: [u8; 256] = {
    let mut t = [0u8; 256];
    let mut i = 0x0e;
    while i <= 0x13 {
        t[i] = 1;
        i += 1;
    }
    t[0x1f] = 1;
    i = 0x2b;
    while i <= 0x37 {
        t[i] = 1;
        i += 1;
    }
    t[0xde] = 1;
    t[0x21] = 8;
    t[0x23] = 8;
    t[0x20] = 4;
    t[0x22] = 4;
    i = 0x27;
    while i <= 0x29 {
        t[i] = 4;
        i += 1;
    }
    i = 0x38;
    while i <= 0x45 {
        t[i] = 4;
        i += 1;
    }
    i = 0x6f;
    while i <= 0x75 {
        t[i] = 4;
        i += 1;
    }
    t[0x79] = 4;
    i = 0x7b;
    while i <= 0x81 {
        t[i] = 4;
        i += 1;
    }
    t[0x8c] = 4;
    t[0x8d] = 4;
    t[0x8f] = 4;
    i = 0xa3;
    while i <= 0xa5 {
        t[i] = 4;
        i += 1;
    }
    t[0xc2] = 4;
    t[0xc6] = 4;
    t[0xd0] = 4;
    t[0xdd] = 4;
    t
};

const SINGLE_FLOW: [Flow; 256] = {
    let mut t = [Flow::Next; 256];
    t[0x2b] = Flow::Branch;
    t[0x38] = Flow::Branch;
    t[0xdd] = Flow::Branch;
    t[0xde] = Flow::Branch;
    let mut i = 0x2c;
    while i <= 0x37 {
        t[i] = Flow::Conditional;
        i += 1;
    }
    i = 0x39;
    while i <= 0x45 {
        t[i] = Flow::Conditional;
        i += 1;
    }
    t[0x27] = Flow::Indirect;
    t[0x28] = Flow::Call;
    t[0x29] = Flow::Call;
    t[0x6f] = Flow::Call;
    t[0x73] = Flow::Call;
    t[0x2a] = Flow::Return;
    t[0xdc] = Flow::Return;
    t[0x7a] = Flow::Trap;
    t
};

#[cfg(feature = "info")]
const STACK_NONE: u8 = 0xff;

#[cfg(feature = "info")]
const SINGLE_STACK: [(u8, u8); 256] = {
    let mut t = [(STACK_NONE, STACK_NONE); 256];
    // (0, 0)
    t[0x00] = (0, 0);
    t[0x01] = (0, 0);
    t[0x27] = (0, 0);
    t[0x2b] = (0, 0);
    t[0x38] = (0, 0);
    t[0xdc] = (0, 0);
    // (0, 1)
    let mut i = 0x02;
    while i <= 0x09 {
        t[i] = (0, 1);
        i += 1;
    }
    t[0x0e] = (0, 1);
    t[0x0f] = (0, 1);
    t[0x11] = (0, 1);
    t[0x12] = (0, 1);
    i = 0x14;
    while i <= 0x23 {
        t[i] = (0, 1);
        i += 1;
    }
    t[0x72] = (0, 1);
    t[0x7e] = (0, 1);
    t[0x7f] = (0, 1);
    t[0xd0] = (0, 1);
    // (1, 0)
    i = 0x0a;
    while i <= 0x0d {
        t[i] = (1, 0);
        i += 1;
    }
    t[0x10] = (1, 0);
    t[0x13] = (1, 0);
    t[0x26] = (1, 0);
    t[0x2c] = (1, 0);
    t[0x2d] = (1, 0);
    t[0x39] = (1, 0);
    t[0x3a] = (1, 0);
    t[0x45] = (1, 0);
    t[0x7a] = (1, 0);
    t[0x80] = (1, 0);
    // (1, 2)
    t[0x25] = (1, 2);
    // (2, 0)
    i = 0x2e;
    while i <= 0x37 {
        t[i] = (2, 0);
        i += 1;
    }
    i = 0x3b;
    while i <= 0x44 {
        t[i] = (2, 0);
        i += 1;
    }
    i = 0x51;
    while i <= 0x57 {
        t[i] = (2, 0);
        i += 1;
    }
    t[0x70] = (2, 0);
    t[0x7d] = (2, 0);
    t[0x81] = (2, 0);
    t[0xdf] = (2, 0);
    // (1, 1)
    i = 0x46;
    while i <= 0x50 {
        t[i] = (1, 1);
        i += 1;
    }
    i = 0x65;
    while i <= 0x6e {
        t[i] = (1, 1);
        i += 1;
    }
    t[0x71] = (1, 1);
    i = 0x74;
    while i <= 0x76 {
        t[i] = (1, 1);
        i += 1;
    }
    t[0x79] = (1, 1);
    t[0x7b] = (1, 1);
    t[0x7c] = (1, 1);
    i = 0x82;
    while i <= 0x8e {
        t[i] = (1, 1);
        i += 1;
    }
    t[0xa5] = (1, 1);
    i = 0xb3;
    while i <= 0xba {
        t[i] = (1, 1);
        i += 1;
    }
    t[0xc2] = (1, 1);
    t[0xc3] = (1, 1);
    t[0xc6] = (1, 1);
    i = 0xd1;
    while i <= 0xd5 {
        t[i] = (1, 1);
        i += 1;
    }
    t[0xe0] = (1, 1);
    // (2, 1)
    i = 0x58;
    while i <= 0x64 {
        t[i] = (2, 1);
        i += 1;
    }
    i = 0x8f;
    while i <= 0x9a {
        t[i] = (2, 1);
        i += 1;
    }
    t[0xa3] = (2, 1);
    i = 0xd6;
    while i <= 0xdb {
        t[i] = (2, 1);
        i += 1;
    }
    // (3, 0)
    i = 0x9b;
    while i <= 0xa2 {
        t[i] = (3, 0);
        i += 1;
    }
    t[0xa4] = (3, 0);
    // Variable pop, fixed push
    t[0x2a] = (STACK_NONE, 0);
    t[0xdd] = (STACK_NONE, 0);
    t[0xde] = (STACK_NONE, 0);
    t[0x73] = (STACK_NONE, 1);
    t
};
/// Validate a CIL profile independently of any input bytes.
pub fn check_profile(p: Profile) -> Result<()> {
    check(p)
}
fn check(p: Profile) -> Result<()> {
    if p.target == Target::Cil
        && p.extensions == 0
        && p.extensions_1 == 0
        && p.extensions_2 == 0
        && matches!(
            p.mode,
            335 | 612 | 900 | 1000 | 200207 | 200403 | 200405 | 201806 | 201809
        )
        && p.options & !opt::MASK == 0
    {
        Ok(())
    } else {
        Err(Error::Profile)
    }
}
fn width(p: Profile, code: u32) -> usize {
    if code < 0x100 {
        return usize::from(SINGLE_WIDTH[code as usize]);
    }
    match code {
        0xfe12 | 0xfe19 => 1,
        0xfe09..=0xfe0e => 2,
        0xfe06 | 0xfe07 | 0xfe15 | 0xfe16 | 0xfe1c => 4,
        0xf000..=0xf0ff => mono::operator(p, code as u8).map_or(0, mono::Operator::width),
        _ => 0,
    }
}
fn prefix(c: u32) -> bool {
    matches!(c, 0xfe12..=0xfe14 | 0xfe16 | 0xfe19 | 0xfe1e)
}
fn header(p: Profile, b: &[u8], f: bool) -> Result<(u32, usize)> {
    require(b, 1, f)?;
    if b[0] == 0xf0 && p.mode == 335 {
        return Err(Error::Unsupported);
    }
    let (c, n, w) = if matches!(b[0], 0xf0 | 0xfe) {
        require(b, 2, f)?;
        let c = (b[0] as u32) << 8 | b[1] as u32;
        dialect(p, c)?;
        let w = if b[0] == 0xf0 {
            mono::operator(p, c as u8).ok_or(Error::Invalid)?.width()
        } else {
            lookup(p, c).ok_or(Error::Invalid)?;
            width(p, c)
        };
        (c, 2, w)
    } else {
        let idx = b[0] as usize;
        if SINGLE_NAMES[idx].is_empty() {
            return Err(Error::Invalid);
        }
        (b[0] as u32, 1, usize::from(SINGLE_WIDTH[idx]))
    };
    let end = n + w;
    require(b, end, f)?;
    if (c == 0xfe12 && !matches!(b[n], 1 | 2 | 4)) || (c == 0xfe19 && b[n] & !7 != 0) {
        return Err(Error::Invalid);
    }
    Ok((c, end))
}
fn check_prefixes(profile: Profile, mut b: &[u8], code: u32) -> Result<()> {
    let mut seen = 0u32;
    while !b.is_empty() {
        let (p, n) = header(DEFAULT, b, true)?;
        if !prefix(p) {
            return Err(Error::Invalid);
        }
        let bit = 1 << (p & 31);
        if seen & bit != 0 {
            return Err(Error::Invalid);
        }
        seen |= bit;
        let valid = match p {
            0xfe12 => matches!(
                code,
                0x46..=0x57 | 0x71 | 0x7b | 0x7d | 0x81 | 0xdf | 0xfe17 | 0xfe18
            ),
            0xfe13 => matches!(
                code,
                0x46..=0x57 | 0x71 | 0x7b | 0x7d | 0x7e | 0x80 | 0x81 | 0xdf | 0xfe17 | 0xfe18
            ),
            0xfe14 => matches!(code, 0x28 | 0x29 | 0x6f),
            0xfe16 => {
                code == 0x6f
                    || (profile.options & STATIC_VIRTUAL != 0 && matches!(code, 0x28 | 0xfe06))
            }
            0xfe1e => matches!(code, 0x8f | 0x28 | 0x6f),
            0xfe19 => {
                // III.2.2. The requested checks must all apply to this opcode.
                let allowed = match code {
                    0x74 | 0x79 => 1,
                    0x6f | 0x7b | 0x7d | 0xfe07 => 4,
                    0x8f | 0xa2 | 0xa4 => 7,
                    0x90..=0xa1 | 0xa3 => 6,
                    _ => 0,
                };
                b[2] != 0 && b[2] & !allowed == 0
            }
            _ => false,
        };
        if !valid {
            return Err(Error::Invalid);
        }
        b = &b[n..];
    }
    Ok(())
}

/// Construct a standard ECMA-335 instruction under [`DEFAULT`].
pub fn instruction(code: u32, operand: Operand<'_>) -> Result<Instruction<'_>> {
    construct(DEFAULT, code, operand)
}
#[cfg(feature = "info")]
fn read_mask(i: &Instruction<'_>) -> u8 {
    (1 << i.operands().len()) - 1
}
pub(crate) fn profile_tag(p: Profile) -> u8 {
    let mode = match p.mode {
        335 => 0,
        612 => 1,
        900 => 2,
        1000 => 3,
        200207 => 4,
        200403 => 5,
        200405 => 6,
        201806 => 7,
        201809 => 8,
        _ => unreachable!("validated CIL profile mode"),
    };
    let opts = ((p.options & opt::MASK) as u8) << 4;
    mode | opts
}
pub(crate) const fn profile_from_tag(tag: u8) -> Profile {
    let mode = match tag & 0x0f {
        0 => 335,
        1 => 612,
        2 => 900,
        3 => 1000,
        4 => 200207,
        5 => 200403,
        6 => 200405,
        7 => 201806,
        _ => 201809,
    };
    let options = ((tag >> 4) & 3) as u64;
    Profile::new(Target::Cil, mode).with_options(options)
}
pub(crate) fn flow_of(p: Profile, code: u32) -> Flow {
    if code < 0x100 {
        return SINGLE_FLOW[code as usize];
    }
    if (0xf000..=0xf0ff).contains(&code) {
        return mono::operator(p, code as u8).map_or(Flow::Next, |d| d.flow);
    }
    match code {
        0xfe11 => Flow::Return,
        0xfe1a => Flow::Trap,
        _ => Flow::Next,
    }
}
pub(crate) fn decode_raw(p: Profile, b: &[u8], f: bool) -> Result<(usize, usize, u32, usize, u64)> {
    check(p)?;
    let mut off = 0;
    let (c, n) = loop {
        let (c, n) = header(p, &b[off..], f)?;
        if !prefix(c) || p.options & RAW_PREFIXES != 0 {
            break (c, n);
        }
        off += n;
        if off > 20 {
            return Err(Error::Invalid);
        }
    };
    if off != 0 {
        check_prefixes(p, &b[..off], c)?;
    }
    let mut len = off + n;
    let w = n - 1 - usize::from(c > 255);
    let mut v = [0; 8];
    v[..w].copy_from_slice(&b[len - w..len]);
    let value = u64::from_le_bytes(v);
    if c == 0x45 {
        len = (value as usize)
            .checked_mul(4)
            .and_then(|v| len.checked_add(v))
            .ok_or(Error::Overflow)?;
        require(b, len, f)?;
    }
    Ok((len, off, c, w, value))
}
pub(crate) fn operand_of<'a>(
    b: &'a [u8],
    ip: u64,
    len: usize,
    off: usize,
    c: u32,
    w: usize,
    value: u64,
) -> Operand<'a> {
    match c {
        0x45 => Operand::Bytes(&b[off + 5..len]),
        0x2b..=0x37 | 0xde => Operand::Target(
            ip.wrapping_add(len as u64)
                .wrapping_add_signed(value as i8 as i64),
        ),
        0x38..=0x44 | 0xdd => Operand::Target(
            ip.wrapping_add(len as u64)
                .wrapping_add_signed(value as i32 as i64),
        ),
        0x1f => Operand::Signed(value as i8 as i64),
        0x20 => Operand::Signed(value as i32 as i64),
        0x21 => Operand::Signed(value as i64),
        0x22 | 0x23 | 0xfe12 | 0xfe19 => Operand::Imm(value),
        0xf000..=0xf0ff if w == 1 => Operand::Imm(value),
        _ if w != 0 => Operand::Index(value as u32),
        _ => Operand::None,
    }
}
pub(crate) fn encode_scalar(c: u32, w: usize, op: Operand<'_>) -> Result<u64> {
    match (c, op) {
        (0x1f..=0x21, Operand::Signed(v)) => {
            if (w == 1 && i8::try_from(v).is_err()) || (w == 4 && i32::try_from(v).is_err()) {
                return Err(Error::Range);
            }
            Ok(v as u64)
        }
        (0x22 | 0x23 | 0xfe12 | 0xfe19, Operand::Imm(v)) => {
            if (c == 0xfe12 && !matches!(v, 1 | 2 | 4))
                || (c == 0xfe19 && v > 7)
                || (c == 0x22 && v > u32::MAX as u64)
            {
                return Err(Error::Range);
            }
            Ok(v)
        }
        (0x1f..=0x23 | 0x2b..=0x45 | 0xdd | 0xde | 0xfe12 | 0xfe19, _) => Err(Error::Operand),
        (0xf000..=0xf0ff, Operand::Imm(v)) if w == 1 => {
            u8::try_from(v).map_err(|_| Error::Range)?;
            Ok(v)
        }
        (0xf000..=0xf0ff, _) if w == 1 => Err(Error::Operand),
        (_, Operand::Index(v)) if w > 0 => {
            if (w == 1 && v > 255) || (w == 2 && v > 65535) {
                return Err(Error::Range);
            }
            Ok(v as u64)
        }
        (_, Operand::None) if w == 0 => Ok(0),
        _ => Err(Error::Operand),
    }
}
/// Construct an instruction record for `code` and `operand` in `p`.
pub fn construct(p: Profile, code: u32, operand: Operand<'_>) -> Result<Instruction<'_>> {
    check(p)?;
    dialect(p, code)?;
    if (0xf000..=0xf0ff).contains(&code) {
        let desc = mono::operator(p, code as u8).ok_or(Error::Invalid)?;
        let mut i = Instruction::new(p, 0, &[], code, desc.name);
        i.operands[0] = operand;
        i.flow = desc.flow;
        #[cfg(feature = "info")]
        {
            i.effects.reads = read_mask(&i);
        }
        #[cfg(feature = "info")]
        if let Some((pop, push)) = desc.stack {
            i.effects.pop = Some(pop);
            i.effects.push = Some(push);
        }
        return Ok(i);
    }
    let mut i = Instruction::new(p, 0, &[], code, lookup(p, code).ok_or(Error::Invalid)?);
    i.operands[0] = operand;
    i.flow = flow_of(p, code);
    #[cfg(feature = "info")]
    {
        i.effects.reads = read_mask(&i);
        apply_stack_effects(&mut i, code);
    }
    Ok(i)
}

#[cfg(feature = "info")]
#[inline]
fn apply_stack_effects(i: &mut Instruction<'_>, code: u32) {
    if code < 0x100 {
        let (pop, push) = SINGLE_STACK[code as usize];
        if pop != STACK_NONE {
            i.effects.pop = Some(u16::from(pop));
        }
        if push != STACK_NONE {
            i.effects.push = Some(u16::from(push));
        }
        return;
    }
    let pair = match code {
        0xfe1a => Some((0, 0)),
        0xfe00 | 0xfe06 | 0xfe09 | 0xfe0a | 0xfe0c | 0xfe0d | 0xfe1c => Some((0, 1)),
        0xfe0b | 0xfe0e | 0xfe11 | 0xfe15 => Some((1, 0)),
        0xfe07 | 0xfe0f | 0xfe1d => Some((1, 1)),
        0xfe01..=0xfe05 => Some((2, 1)),
        0xfe17 | 0xfe18 => Some((3, 0)),
        _ if prefix(code) => Some((0, 0)),
        _ => None,
    };
    if let Some((pop, push)) = pair {
        i.effects.pop = Some(pop);
        i.effects.push = Some(push);
    }
}
/// Decode one CIL instruction from `b` at instruction address `ip`.
///
/// When `f` is false, incomplete inputs return [`Error::NeedMore`]; when true,
/// they return [`Error::Truncated`]. By default valid prefixes are grouped onto
/// the following opcode unless [`RAW_PREFIXES`] is set.
pub fn decode(
    p: Profile,
    b: &[u8],
    ip: u64,
    s: State,
    f: bool,
) -> Result<(Instruction<'_>, State)> {
    let (len, off, c, w, value) = decode_raw(p, b, f)?;
    let op = operand_of(b, ip, len, off, c, w, value);
    let mut i = if c < 0x100 {
        let mut i = Instruction::new(p, ip, &b[..len], c, SINGLE_NAMES[c as usize]);
        i.operands[0] = op;
        i.flow = SINGLE_FLOW[c as usize];
        #[cfg(feature = "info")]
        {
            let (pop, push) = SINGLE_STACK[c as usize];
            if pop != STACK_NONE {
                i.effects.pop = Some(u16::from(pop));
            }
            if push != STACK_NONE {
                i.effects.push = Some(u16::from(push));
            }
        }
        i
    } else if (0xf000..=0xf0ff).contains(&c) {
        let desc = mono::operator(p, c as u8).ok_or(Error::Invalid)?;
        let mut i = Instruction::new(p, ip, &b[..len], c, desc.name);
        i.operands[0] = op;
        i.flow = desc.flow;
        #[cfg(feature = "info")]
        if let Some((pop, push)) = desc.stack {
            i.effects.pop = Some(pop);
            i.effects.push = Some(push);
        }
        i
    } else {
        let mut i = Instruction::new(p, ip, &b[..len], c, lookup(p, c).ok_or(Error::Invalid)?);
        i.operands[0] = op;
        i.flow = flow_of(p, c);
        #[cfg(feature = "info")]
        apply_stack_effects(&mut i, c);
        i
    };
    i.advance = len as u64;
    i.opcode_offset = off;
    if off != 0 {
        i.operands[usize::from(w != 0)] = Operand::Bytes(&b[..off]);
    }
    #[cfg(feature = "info")]
    {
        i.effects.reads = read_mask(&i);
    }
    Ok((i, s))
}
/// Resolve every `switch` arm to its absolute target address relative to the table end.
pub fn switch_targets<'a>(i: &Instruction<'a>) -> Result<impl ExactSizeIterator<Item = u64> + 'a> {
    check(i.profile)?;
    let Operand::Bytes(b) = i.operands[0] else {
        return Err(Error::Operand);
    };
    if i.code != 0x45
        || b.len() % 4 != 0
        || i.modifiers != 0
        || i.operands[1..].iter().any(|o| *o != Operand::None)
    {
        return Err(Error::Operand);
    }
    let base = i.ip.wrapping_add(5).wrapping_add(b.len() as u64);
    Ok(b.as_chunks::<4>()
        .0
        .iter()
        .map(move |d| base.wrapping_add_signed(i32::from_le_bytes(*d) as i64)))
}
/// Widen a short branch or `leave.s` to its four-byte displacement form.
#[cfg(feature = "encode")]
pub fn promote(i: &mut Instruction<'_>) -> bool {
    i.code = match i.code {
        0x2b..=0x37 => i.code + 13,
        0xde => 0xdd,
        _ => return false,
    };
    i.mnemonic = name(i.code).unwrap_or("");
    true
}
/// Encode `i` at address `ip` into `out`, returning the number of bytes written.
#[cfg(feature = "encode")]
pub fn encode(i: &Instruction<'_>, ip: u64, out: &mut [u8]) -> Result<usize> {
    encode_mapped(i, ip, out, Ok)
}
/// Encode `i` at address `ip`, remapping direct and `switch` targets via `resolve`.
#[cfg(feature = "encode")]
pub fn encode_mapped(
    i: &Instruction<'_>,
    ip: u64,
    out: &mut [u8],
    resolve: impl Fn(u64) -> Result<u64>,
) -> Result<usize> {
    check(i.profile)?;
    let c = i.code;
    dialect(i.profile, c)?;
    if lookup(i.profile, c).is_none()
        || i.modifiers != 0
        || (prefix(c) && i.profile.options & RAW_PREFIXES == 0)
    {
        return Err(Error::Invalid);
    }
    let w = width(i.profile, c);
    let prefix_slot = usize::from(w != 0);
    let pre = metadata::prefixes(i)?;
    if i.operands[prefix_slot + 1..]
        .iter()
        .any(|o| *o != Operand::None)
    {
        return Err(Error::Operand);
    }
    let head = pre.len() + 1 + usize::from(c > 255);
    let mut len = head + w;
    let op = if w == 0 { Operand::None } else { i.operands[0] };
    let v = match (c, op) {
        (0x45, Operand::Bytes(b)) => {
            len = len.checked_add(b.len()).ok_or(Error::Overflow)?;
            let count = u32::try_from(b.len() / 4).map_err(|_| Error::Overflow)?;
            for t in switch_targets(i)? {
                i32::try_from(resolve(t)?.wrapping_sub(ip.wrapping_add(len as u64)) as i64)
                    .map_err(|_| Error::Range)?;
            }
            count as u64
        }
        (0x2b..=0x44 | 0xdd | 0xde, Operand::Target(t)) => {
            let d = t.wrapping_sub(ip.wrapping_add(len as u64)) as i64;
            if (w == 1 && i8::try_from(d).is_err()) || i32::try_from(d).is_err() {
                return Err(Error::Range);
            }
            d as u64
        }
        _ => encode_scalar(c, w, op)?,
    };
    if out.len() < len {
        return Err(Error::Capacity(len));
    }
    out[..pre.len()].copy_from_slice(pre);
    if c > 255 {
        out[pre.len()] = (c >> 8) as u8
    }
    out[head - 1] = c as u8;
    out[head..head + w].copy_from_slice(&v.to_le_bytes()[..w]);
    if c == 0x45 {
        for (dst, t) in out[head + w..len]
            .as_chunks_mut::<4>()
            .0
            .iter_mut()
            .zip(switch_targets(i)?)
        {
            let d = resolve(t)?.wrapping_sub(ip.wrapping_add(len as u64)) as i64;
            dst.copy_from_slice(&i32::try_from(d).map_err(|_| Error::Range)?.to_le_bytes())
        }
    }
    Ok(len)
}
#[cfg(feature = "encode")]
pub(crate) fn rebuild<'a>(i: &Instruction<'a>, keep_bytes: bool) -> Result<Instruction<'a>> {
    if !i.available {
        return Err(Error::Profile);
    }
    let mut rebuilt = construct(i.profile, i.code, i.operands[0])?;
    let probe_ip = match i.operands[0] {
        Operand::Target(t) => t,
        _ => i.ip,
    };
    let len = match encode(i, probe_ip, &mut []) {
        Err(Error::Capacity(n)) => n,
        Err(e) => return Err(e),
        Ok(_) => return Err(Error::Invalid),
    };
    let pre = metadata::prefixes(i)?;
    rebuilt.operands = i.operands;
    rebuilt.ip = i.ip;
    rebuilt.bytes = if keep_bytes { i.bytes } else { &[] };
    rebuilt.opcode_offset = pre.len();
    rebuilt.advance = len as u64;
    #[cfg(feature = "info")]
    {
        rebuilt.effects.reads = read_mask(&rebuilt);
    }
    Ok(rebuilt)
}
/// Validate `i` against its effective profile, opcode, operands, prefixes and
/// metadata tokens, refresh derived fields, and detach `bytes`.
///
/// Returns [`Error::Profile`] when `i.available` is `false` or the profile is
/// invalid. Direct branch range is checked at the target address so unplaced
/// instructions validate independently of `ip`.
#[cfg(feature = "encode")]
pub fn exact<'a>(i: &Instruction<'a>) -> Result<Instruction<'a>> {
    let rebuilt = rebuild(i, false)?;
    let _ = tokens(&rebuilt)?;
    Ok(rebuilt)
}
#[cfg(feature = "format")]
pub(crate) struct StackBuf<'a, const N: usize> {
    out: &'a mut dyn core::fmt::Write,
    buf: [u8; N],
    len: usize,
}

#[cfg(feature = "format")]
impl<'a, const N: usize> StackBuf<'a, N> {
    #[inline]
    pub(crate) fn new(out: &'a mut dyn core::fmt::Write) -> Self {
        Self {
            out,
            buf: [0; N],
            len: 0,
        }
    }

    #[inline]
    fn flush(&mut self) -> core::fmt::Result {
        if self.len != 0 {
            let s = core::str::from_utf8(&self.buf[..self.len]).map_err(|_| core::fmt::Error)?;
            self.out.write_str(s)?;
            self.len = 0;
        }
        Ok(())
    }

    #[inline]
    pub(crate) fn finish(mut self) -> core::fmt::Result {
        self.flush()
    }

    #[inline]
    pub(crate) fn push_bytes(&mut self, s: &[u8]) -> core::fmt::Result {
        if self.len + s.len() <= N {
            self.buf[self.len..self.len + s.len()].copy_from_slice(s);
            self.len += s.len();
            return Ok(());
        }
        self.flush()?;
        if s.len() <= N {
            self.buf[..s.len()].copy_from_slice(s);
            self.len = s.len();
            Ok(())
        } else {
            let text = core::str::from_utf8(s).map_err(|_| core::fmt::Error)?;
            self.out.write_str(text)
        }
    }

    #[inline]
    pub(crate) fn push_str(&mut self, s: &str) -> core::fmt::Result {
        self.push_bytes(s.as_bytes())
    }

    #[inline]
    pub(crate) fn push_byte(&mut self, b: u8) -> core::fmt::Result {
        if self.len == N {
            self.flush()?;
        }
        self.buf[self.len] = b;
        self.len += 1;
        Ok(())
    }

    #[inline]
    pub(crate) fn push_u64_dec(&mut self, mut v: u64) -> core::fmt::Result {
        let mut tmp = [0u8; 20];
        let mut i = 20;
        loop {
            i -= 1;
            tmp[i] = b'0' + (v % 10) as u8;
            v /= 10;
            if v == 0 {
                break;
            }
        }
        self.push_bytes(&tmp[i..])
    }

    #[inline]
    pub(crate) fn push_i64_dec(&mut self, v: i64) -> core::fmt::Result {
        if v < 0 {
            self.push_byte(b'-')?;
        }
        self.push_u64_dec(v.unsigned_abs())
    }

    #[inline]
    pub(crate) fn push_u64_hex(&mut self, mut v: u64) -> core::fmt::Result {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut tmp = [0u8; 18];
        let mut i = 18;
        loop {
            i -= 1;
            tmp[i] = HEX[(v & 15) as usize];
            v >>= 4;
            if v == 0 {
                break;
            }
        }
        i -= 2;
        tmp[i] = b'0';
        tmp[i + 1] = b'x';
        self.push_bytes(&tmp[i..])
    }

    #[inline]
    pub(crate) fn push_u32_hex8(&mut self, mut v: u32) -> core::fmt::Result {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut tmp = [b'0'; 10];
        tmp[1] = b'x';
        let mut i = 10;
        while i > 2 {
            i -= 1;
            tmp[i] = HEX[(v & 15) as usize];
            v >>= 4;
        }
        self.push_bytes(&tmp)
    }

    #[inline]
    pub(crate) fn push_il_addr(&mut self, mut v: u64) -> core::fmt::Result {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut tmp = [b'0'; 19];
        let mut i = 19;
        while v != 0 || 19 - i < 4 {
            i -= 1;
            tmp[i] = HEX[(v & 15) as usize];
            v >>= 4;
        }
        let start = i - 3;
        tmp[start] = b'I';
        tmp[start + 1] = b'L';
        tmp[start + 2] = b'_';
        self.push_bytes(&tmp[start..])
    }
}

#[cfg(feature = "format")]
impl<const N: usize> core::fmt::Write for StackBuf<'_, N> {
    #[inline]
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        self.push_str(s)
    }
}

/// Format `i` as plain text according to `syntax`.
#[cfg(feature = "format")]
pub fn format(
    i: &Instruction<'_>,
    syntax: Syntax,
    out: &mut dyn core::fmt::Write,
) -> core::fmt::Result {
    let mut buf = StackBuf::<192>::new(out);
    let w = width(i.profile, i.code);
    let slot = usize::from(w != 0);
    if !matches!(i.operands[slot], Operand::Bytes(_)) {
        let mnem = name_for(i.profile, i.code).ok_or(core::fmt::Error)?;
        if w == 0 || matches!(i.operands[0], Operand::None) {
            buf.push_str(mnem)?;
            return buf.finish();
        }
        let fast = match i.operands[0] {
            Operand::Index(v) if w == 4 => {
                buf.push_str(mnem)?;
                buf.push_byte(b' ')?;
                buf.push_u32_hex8(v)?;
                true
            }
            Operand::Index(v) => {
                buf.push_str(mnem)?;
                buf.push_byte(b' ')?;
                buf.push_u64_dec(u64::from(v))?;
                true
            }
            Operand::Imm(v) => {
                buf.push_str(mnem)?;
                buf.push_byte(b' ')?;
                buf.push_u64_hex(v)?;
                true
            }
            Operand::Signed(v) => {
                buf.push_str(mnem)?;
                buf.push_byte(b' ')?;
                buf.push_i64_dec(v)?;
                true
            }
            Operand::Target(t) => {
                buf.push_str(mnem)?;
                buf.push_byte(b' ')?;
                buf.push_il_addr(t)?;
                true
            }
            _ => false,
        };
        if fast {
            return buf.finish();
        }
    }
    render(
        i,
        &mut varcha_core::printing::Printer::plain(&mut buf, syntax),
    )?;
    buf.finish()
}

/// Render `i` into a structured [`varcha_core::printing::Printer`].
#[cfg(feature = "format")]
pub fn render(
    i: &Instruction<'_>,
    out: &mut varcha_core::printing::Printer<'_, '_>,
) -> core::fmt::Result {
    render_with_tokens(i, out, |_| None)
}

/// Render optional metadata names as symbols, retaining the original hex
/// spelling on a missing or invalid token. Addresses still use the printer's
/// independent address resolver. The callback sees constrained. first.
#[cfg(feature = "format")]
pub fn render_with_tokens<'s>(
    i: &Instruction<'_>,
    out: &mut varcha_core::printing::Printer<'_, '_>,
    mut resolve: impl FnMut(Token) -> Option<&'s str>,
) -> core::fmt::Result {
    use core::fmt::Write;
    out.begin(i.profile.target);
    use varcha_core::printing::Role;
    let slot = usize::from(width(i.profile, i.code) != 0);
    if let Operand::Bytes(mut b) = i.operands[slot] {
        while !b.is_empty() {
            let (p, _) = decode(
                DEFAULT.with_options(RAW_PREFIXES),
                b,
                0,
                State::default(),
                true,
            )
            .map_err(|_| core::fmt::Error)?;
            out.operand(slot);
            out.tag(Role::Prefix, p.mnemonic)?;
            if width(p.profile, p.code) != 0 {
                out.write_char(' ')?;
                argument(&p, out, &mut resolve)?;
            }
            out.clear_operand();
            out.write_char(' ')?;
            b = &b[p.bytes.len()..]
        }
    }
    out.tag(
        if prefix(i.code) {
            Role::Prefix
        } else {
            Role::Mnemonic
        },
        name_for(i.profile, i.code).ok_or(core::fmt::Error)?,
    )?;
    if width(i.profile, i.code) == 0 || matches!(i.operands[0], Operand::None) {
        return Ok(());
    }
    out.write_char(' ')?;
    out.operand(0);
    argument(i, out, &mut resolve)
}

#[cfg(feature = "format")]
fn argument<'s>(
    i: &Instruction<'_>,
    out: &mut varcha_core::printing::Printer<'_, '_>,
    resolve: &mut impl FnMut(Token) -> Option<&'s str>,
) -> core::fmt::Result {
    use core::fmt::Write;
    use varcha_core::printing::{ReferenceKind, Role};
    let address =
        |out: &mut varcha_core::printing::Printer<'_, '_>, t: u64, element: Option<usize>| {
            let kind = if element.is_some() {
                ReferenceKind::Switch
            } else {
                ReferenceKind::Target
            };
            if let Some(s) = out.resolve(kind, t, element) {
                out.symbol(s)
            } else {
                out.tag(Role::Address, format_args!("IL_{t:04x}"))
            }
        };
    match i.operands[0] {
        Operand::Index(v) if width(i.profile, i.code) == 4 => {
            if let Some(kind) = metadata::kind(i.code)
                && let Ok(token) = Token::new(kind, v)
                && let Some(symbol) = resolve(token)
            {
                return out.tag(Role::Symbol, symbol);
            }
            out.tag(Role::Index, format_args!("0x{v:08x}"))
        }
        Operand::Index(v) => out.tag(Role::Index, v),
        Operand::Imm(v) if matches!(i.code, 0x22 | 0x23) => {
            out.tag(Role::Bytes, format_args!("0x{v:x}"))
        }
        Operand::Imm(v) => out.hex(v),
        Operand::Signed(v) => out.integer(v),
        Operand::Target(t) => address(out, t, None),
        Operand::Bytes(_) => {
            out.write_char('(')?;
            for (n, t) in switch_targets(i).map_err(|_| core::fmt::Error)?.enumerate() {
                if n > 0 {
                    out.write_str(", ")?;
                }
                address(out, t, Some(n))?;
            }
            out.write_char(')')
        }
        _ => Err(core::fmt::Error),
    }
}

mod compact;
mod inst;
pub use compact::{CompactDecoder, CompactInstruction};
pub use inst::Inst;
#[cfg(feature = "encode")]
pub use inst::encode_inst;
#[cfg(feature = "format")]
pub use inst::format_inst;

#[cfg(test)]
mod opt_tests {
    use super::*;

    #[test]
    fn opt_module_matches_profile_check() {
        assert_eq!(opt::DEFAULT, DEFAULT.options);
        assert_eq!(opt::RAW_PREFIXES, RAW_PREFIXES);
        assert_eq!(opt::STATIC_VIRTUAL, STATIC_VIRTUAL);
        assert_eq!(opt::MASK, RAW_PREFIXES | STATIC_VIRTUAL);
        assert!(check(DEFAULT.with_options(opt::DEFAULT)).is_ok());
        assert!(check(DEFAULT.with_options(opt::MASK)).is_ok());
        assert_eq!(check(DEFAULT.with_options(1 << 2)), Err(Error::Profile));
    }
}
