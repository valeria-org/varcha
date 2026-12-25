//! Typed construction of ECMA operations. The compact forms for constants
//! and slots are automatic. Branch width is a layout choice. For exact form
//! selection including Mono-private operations, use [select].
use crate::{RAW_PREFIXES, Token, TokenKind, construct, metadata, width};
use varcha_core::{Error, Instruction, Operand, Profile, Result};

/// Operand-free operations, excluding compact forms covered by variable and constant.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u32)]
pub enum Simple {
    /// ECMA-335 `nop`.
    Nop = 0x00,
    /// ECMA-335 `break`.
    Break,
    /// ECMA-335 `ldnull`.
    Ldnull = 0x14,
    /// ECMA-335 `dup`.
    Dup = 0x25,
    /// ECMA-335 `pop`.
    Pop,
    /// ECMA-335 `ret`.
    Ret = 0x2a,
    /// ECMA-335 `ldind.i1`.
    LdindI1 = 0x46,
    /// ECMA-335 `ldind.u1`.
    LdindU1,
    /// ECMA-335 `ldind.i2`.
    LdindI2,
    /// ECMA-335 `ldind.u2`.
    LdindU2,
    /// ECMA-335 `ldind.i4`.
    LdindI4,
    /// ECMA-335 `ldind.u4`.
    LdindU4,
    /// ECMA-335 `ldind.i8`.
    LdindI8,
    /// ECMA-335 `ldind.i`.
    LdindI,
    /// ECMA-335 `ldind.r4`.
    LdindR4,
    /// ECMA-335 `ldind.r8`.
    LdindR8,
    /// ECMA-335 `ldind.ref`.
    LdindRef,
    /// ECMA-335 `stind.ref`.
    StindRef,
    /// ECMA-335 `stind.i1`.
    StindI1,
    /// ECMA-335 `stind.i2`.
    StindI2,
    /// ECMA-335 `stind.i4`.
    StindI4,
    /// ECMA-335 `stind.i8`.
    StindI8,
    /// ECMA-335 `stind.r4`.
    StindR4,
    /// ECMA-335 `stind.r8`.
    StindR8,
    /// ECMA-335 `add`.
    Add,
    /// ECMA-335 `sub`.
    Sub,
    /// ECMA-335 `mul`.
    Mul,
    /// ECMA-335 `div`.
    Div,
    /// ECMA-335 `div.un`.
    DivUn,
    /// ECMA-335 `rem`.
    Rem,
    /// ECMA-335 `rem.un`.
    RemUn,
    /// ECMA-335 `and`.
    And,
    /// ECMA-335 `or`.
    Or,
    /// ECMA-335 `xor`.
    Xor,
    /// ECMA-335 `shl`.
    Shl,
    /// ECMA-335 `shr`.
    Shr,
    /// ECMA-335 `shr.un`.
    ShrUn,
    /// ECMA-335 `neg`.
    Neg,
    /// ECMA-335 `not`.
    Not,
    /// ECMA-335 `conv.i1`.
    ConvI1,
    /// ECMA-335 `conv.i2`.
    ConvI2,
    /// ECMA-335 `conv.i4`.
    ConvI4,
    /// ECMA-335 `conv.i8`.
    ConvI8,
    /// ECMA-335 `conv.r4`.
    ConvR4,
    /// ECMA-335 `conv.r8`.
    ConvR8,
    /// ECMA-335 `conv.u4`.
    ConvU4,
    /// ECMA-335 `conv.u8`.
    ConvU8,
    /// ECMA-335 `conv.r.un`.
    ConvRUn = 0x76,
    /// ECMA-335 `throw`.
    Throw = 0x7a,
    /// ECMA-335 `conv.ovf.i1.un`.
    ConvOvfI1Un = 0x82,
    /// ECMA-335 `conv.ovf.i2.un`.
    ConvOvfI2Un,
    /// ECMA-335 `conv.ovf.i4.un`.
    ConvOvfI4Un,
    /// ECMA-335 `conv.ovf.i8.un`.
    ConvOvfI8Un,
    /// ECMA-335 `conv.ovf.u1.un`.
    ConvOvfU1Un,
    /// ECMA-335 `conv.ovf.u2.un`.
    ConvOvfU2Un,
    /// ECMA-335 `conv.ovf.u4.un`.
    ConvOvfU4Un,
    /// ECMA-335 `conv.ovf.u8.un`.
    ConvOvfU8Un,
    /// ECMA-335 `conv.ovf.i.un`.
    ConvOvfIUn,
    /// ECMA-335 `conv.ovf.u.un`.
    ConvOvfUUn,
    /// ECMA-335 `ldlen`.
    Ldlen = 0x8e,
    /// ECMA-335 `ldelem.i1`.
    LdelemI1 = 0x90,
    /// ECMA-335 `ldelem.u1`.
    LdelemU1,
    /// ECMA-335 `ldelem.i2`.
    LdelemI2,
    /// ECMA-335 `ldelem.u2`.
    LdelemU2,
    /// ECMA-335 `ldelem.i4`.
    LdelemI4,
    /// ECMA-335 `ldelem.u4`.
    LdelemU4,
    /// ECMA-335 `ldelem.i8`.
    LdelemI8,
    /// ECMA-335 `ldelem.i`.
    LdelemI,
    /// ECMA-335 `ldelem.r4`.
    LdelemR4,
    /// ECMA-335 `ldelem.r8`.
    LdelemR8,
    /// ECMA-335 `ldelem.ref`.
    LdelemRef,
    /// ECMA-335 `stelem.i`.
    StelemI,
    /// ECMA-335 `stelem.i1`.
    StelemI1,
    /// ECMA-335 `stelem.i2`.
    StelemI2,
    /// ECMA-335 `stelem.i4`.
    StelemI4,
    /// ECMA-335 `stelem.i8`.
    StelemI8,
    /// ECMA-335 `stelem.r4`.
    StelemR4,
    /// ECMA-335 `stelem.r8`.
    StelemR8,
    /// ECMA-335 `stelem.ref`.
    StelemRef,
    /// ECMA-335 `conv.ovf.i1`.
    ConvOvfI1 = 0xb3,
    /// ECMA-335 `conv.ovf.u1`.
    ConvOvfU1,
    /// ECMA-335 `conv.ovf.i2`.
    ConvOvfI2,
    /// ECMA-335 `conv.ovf.u2`.
    ConvOvfU2,
    /// ECMA-335 `conv.ovf.i4`.
    ConvOvfI4,
    /// ECMA-335 `conv.ovf.u4`.
    ConvOvfU4,
    /// ECMA-335 `conv.ovf.i8`.
    ConvOvfI8,
    /// ECMA-335 `conv.ovf.u8`.
    ConvOvfU8,
    /// ECMA-335 `ckfinite`.
    Ckfinite = 0xc3,
    /// ECMA-335 `conv.u2`.
    ConvU2 = 0xd1,
    /// ECMA-335 `conv.u1`.
    ConvU1,
    /// ECMA-335 `conv.i`.
    ConvI,
    /// ECMA-335 `conv.ovf.i`.
    ConvOvfI,
    /// ECMA-335 `conv.ovf.u`.
    ConvOvfU,
    /// ECMA-335 `add.ovf`.
    AddOvf,
    /// ECMA-335 `add.ovf.un`.
    AddOvfUn,
    /// ECMA-335 `mul.ovf`.
    MulOvf,
    /// ECMA-335 `mul.ovf.un`.
    MulOvfUn,
    /// ECMA-335 `sub.ovf`.
    SubOvf,
    /// ECMA-335 `sub.ovf.un`.
    SubOvfUn,
    /// ECMA-335 `endfinally`.
    Endfinally,
    /// ECMA-335 `stind.i`.
    StindI = 0xdf,
    /// ECMA-335 `conv.u`.
    ConvU,
    /// ECMA-335 `arglist`.
    Arglist = 0xfe00,
    /// ECMA-335 `ceq`.
    Ceq,
    /// ECMA-335 `cgt`.
    Cgt,
    /// ECMA-335 `cgt.un`.
    CgtUn,
    /// ECMA-335 `clt`.
    Clt,
    /// ECMA-335 `clt.un`.
    CltUn,
    /// ECMA-335 `localloc`.
    Localloc = 0xfe0f,
    /// ECMA-335 `endfilter`.
    Endfilter = 0xfe11,
    /// ECMA-335 `cpblk`.
    Cpblk = 0xfe17,
    /// ECMA-335 `initblk`.
    Initblk,
    /// ECMA-335 `rethrow`.
    Rethrow = 0xfe1a,
    /// ECMA-335 `refanytype`.
    Refanytype = 0xfe1d,
}

/// Use f32::to_bits / f64::to_bits for an exact floating representation.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Constant {
    /// 32-bit signed integer (`ldc.i4.m1`..`ldc.i4.8`, `ldc.i4.s`, or `ldc.i4`).
    I4(i32),
    /// 64-bit signed integer (`ldc.i8`).
    I8(i64),
    /// Exact IEEE-754 single-precision bit pattern (`ldc.r4`).
    R4(u32),
    /// Exact IEEE-754 double-precision bit pattern (`ldc.r8`).
    R8(u64),
}

/// Argument and local-variable access family.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Variable {
    /// Load argument (`ldarg.0`..`ldarg.3`, `ldarg.s`, or `ldarg`).
    Ldarg,
    /// Load argument address (`ldarga.s` or `ldarga`).
    Ldarga,
    /// Store argument (`starg.s` or `starg`).
    Starg,
    /// Load local (`ldloc.0`..`ldloc.3`, `ldloc.s`, or `ldloc`).
    Ldloc,
    /// Load local address (`ldloca.s` or `ldloca`).
    Ldloca,
    /// Store local (`stloc.0`..`stloc.3`, `stloc.s`, or `stloc`).
    Stloc,
}

/// Direct branch and `leave` instruction family.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Branch {
    /// Unconditional branch (`br.s` / `br`).
    Br = 0x2b,
    /// Branch if zero/false/null (`brfalse.s` / `brfalse`).
    Brfalse,
    /// Branch if non-zero/true/non-null (`brtrue.s` / `brtrue`).
    Brtrue,
    /// Branch if equal (`beq.s` / `beq`).
    Beq,
    /// Branch if greater than or equal (`bge.s` / `bge`).
    Bge,
    /// Branch if greater than (`bgt.s` / `bgt`).
    Bgt,
    /// Branch if less than or equal (`ble.s` / `ble`).
    Ble,
    /// Branch if less than (`blt.s` / `blt`).
    Blt,
    /// Branch if not equal or unordered (`bne.un.s` / `bne.un`).
    BneUn,
    /// Branch if unsigned greater than or equal (`bge.un.s` / `bge.un`).
    BgeUn,
    /// Branch if unsigned greater than (`bgt.un.s` / `bgt.un`).
    BgtUn,
    /// Branch if unsigned less than or equal (`ble.un.s` / `ble.un`).
    BleUn,
    /// Branch if unsigned less than (`blt.un.s` / `blt.un`).
    BltUn,
    /// Exit a protected region (`leave.s` / `leave`).
    Leave = 0xde,
}

/// Displacement width requested when constructing a [`Branch`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BranchWidth {
    /// One-byte signed relative displacement.
    Short,
    /// Four-byte signed relative displacement.
    Long,
}

/// Metadata-token-bearing instruction family (excluding `constrained.`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u32)]
pub enum Reference {
    /// ECMA-335 `jmp`.
    Jmp = 0x27,
    /// ECMA-335 `call`.
    Call,
    /// ECMA-335 `calli`.
    Calli,
    /// ECMA-335 `callvirt`.
    Callvirt = 0x6f,
    /// ECMA-335 `cpobj`.
    Cpobj,
    /// ECMA-335 `ldobj`.
    Ldobj,
    /// ECMA-335 `ldstr`.
    Ldstr,
    /// ECMA-335 `newobj`.
    Newobj,
    /// ECMA-335 `castclass`.
    Castclass,
    /// ECMA-335 `isinst`.
    Isinst,
    /// ECMA-335 `unbox`.
    Unbox = 0x79,
    /// ECMA-335 `ldfld`.
    Ldfld = 0x7b,
    /// ECMA-335 `ldflda`.
    Ldflda,
    /// ECMA-335 `stfld`.
    Stfld,
    /// ECMA-335 `ldsfld`.
    Ldsfld,
    /// ECMA-335 `ldsflda`.
    Ldsflda,
    /// ECMA-335 `stsfld`.
    Stsfld,
    /// ECMA-335 `stobj`.
    Stobj,
    /// ECMA-335 `box`.
    Box = 0x8c,
    /// ECMA-335 `newarr`.
    Newarr,
    /// ECMA-335 `ldelema`.
    Ldelema = 0x8f,
    /// ECMA-335 `ldelem`.
    Ldelem = 0xa3,
    /// ECMA-335 `stelem`.
    Stelem,
    /// ECMA-335 `unbox.any`.
    UnboxAny,
    /// ECMA-335 `refanyval`.
    Refanyval = 0xc2,
    /// ECMA-335 `mkrefany`.
    Mkrefany = 0xc6,
    /// ECMA-335 `ldtoken`.
    Ldtoken = 0xd0,
    /// ECMA-335 `ldftn`.
    Ldftn = 0xfe06,
    /// ECMA-335 `ldvirtftn`.
    Ldvirtftn,
    /// ECMA-335 `initobj`.
    Initobj = 0xfe15,
    /// ECMA-335 `sizeof`.
    Sizeof = 0xfe1c,
}

/// ECMA-335 instruction prefix.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Prefix {
    /// `unaligned.` with alignment `1`, `2`, or `4`.
    Unaligned(u8),
    /// `volatile.` memory access modifier.
    Volatile,
    /// `tail.` call modifier.
    Tail,
    /// `constrained.` with a `TypeDef`, `TypeRef`, or `TypeSpec` token.
    Constrained(u32),
    /// `no.` check-omission mask (`1..=7`, ECMA-335 III.2.2).
    No(u8),
    /// `readonly.` address-load modifier.
    Readonly,
}

fn build(p: Profile, code: u32, op: Operand<'static>) -> Result<Instruction<'static>> {
    let mut i = construct(p, code, op)?;
    i.advance = 1 + u64::from(code > 255) + width(p, code) as u64;
    Ok(i)
}

/// Construct an operand-free ECMA-335 instruction from [`Simple`].
pub fn simple(p: Profile, op: Simple) -> Result<Instruction<'static>> {
    build(p, op as u32, Operand::None)
}

/// Numeric entry point for the Simple family. Compact loads, stores and
/// constants are selected by variable and constant, respectively.
pub fn simple_code(p: Profile, code: u32) -> Result<Instruction<'static>> {
    let i = build(p, code, Operand::None)?;
    if width(p, code) != 0
        || crate::prefix(code)
        || matches!(code, 2..=0xd | 0x15..=0x1e | 0xf000..=0xf0ff)
    {
        return Err(Error::Operand);
    }
    Ok(i)
}

/// Construct a constant-load instruction using the smallest applicable encoding.
pub fn constant(p: Profile, value: Constant) -> Result<Instruction<'static>> {
    match value {
        Constant::I4(n @ -1..=8) => build(p, (0x16 + n) as u32, Operand::None),
        Constant::I4(n) => {
            let code = if i8::try_from(n).is_ok() { 0x1f } else { 0x20 };
            build(p, code, Operand::Signed(n.into()))
        }
        Constant::I8(n) => build(p, 0x21, Operand::Signed(n)),
        Constant::R4(bits) => build(p, 0x22, Operand::Imm(bits.into())),
        Constant::R8(bits) => build(p, 0x23, Operand::Imm(bits)),
    }
}

/// Construct an argument or local access using the smallest applicable encoding.
pub fn variable(p: Profile, op: Variable, slot: u16) -> Result<Instruction<'static>> {
    if slot < 4 {
        let start = match op {
            Variable::Ldarg => Some(0x02),
            Variable::Ldloc => Some(0x06),
            Variable::Stloc => Some(0x0a),
            _ => None,
        };
        if let Some(first) = start {
            return build(p, first + u32::from(slot), Operand::None);
        }
    }
    let base = if slot <= 255 { 0x0e } else { 0xfe09 };
    build(p, base + op as u32, Operand::Index(slot.into()))
}

/// An absolute target, checked for reachability when placed. Short forms can
/// be widened by crate::promote or the shared layout engine.
pub fn branch(
    p: Profile,
    op: Branch,
    size: BranchWidth,
    target: u64,
) -> Result<Instruction<'static>> {
    let mut i = build(p, op as u32, Operand::Target(target))?;
    if size == BranchWidth::Long {
        crate::promote(&mut i);
        i.advance = 5;
    }
    Ok(i)
}

/// Construct a metadata-token-bearing instruction after checking the token tag.
pub fn token(p: Profile, op: Reference, value: u32) -> Result<Instruction<'static>> {
    token_code(p, op as u32, value)
}

/// Numeric entry point for the Reference family. The constrained. token
/// is a prefix and must use the prefix builders.
pub fn token_code(p: Profile, code: u32, value: u32) -> Result<Instruction<'static>> {
    if crate::prefix(code) {
        return Err(Error::Operand);
    }
    Token::new(metadata::kind(code).ok_or(Error::Invalid)?, value)?;
    build(p, code, Operand::Index(value))
}

/// A standalone prefix for raw-prefix profiles. For grouped prefixes use prefixed.
pub fn prefix(p: Profile, op: Prefix) -> Result<Instruction<'static>> {
    if p.options & RAW_PREFIXES == 0 {
        return Err(Error::Profile);
    }
    let (code, operand) = match op {
        Prefix::Unaligned(n @ (1 | 2 | 4)) => (0xfe12, Operand::Imm(n.into())),
        Prefix::Volatile => (0xfe13, Operand::None),
        Prefix::Tail => (0xfe14, Operand::None),
        Prefix::Constrained(value) => {
            Token::new(TokenKind::Type, value)?;
            (0xfe16, Operand::Index(value))
        }
        Prefix::No(n @ 1..=7) => (0xfe19, Operand::Imm(n.into())),
        Prefix::Readonly => (0xfe1e, Operand::None),
        _ => return Err(Error::Range),
    };
    build(p, code, operand)
}

/// Attach typed grouped prefixes in the supplied order to an unprefixed
/// instruction. Storage is borrowed until the instruction is dropped. A
/// failed operation leaves storage untouched.
pub fn prefixed<'a>(
    mut i: Instruction<'a>,
    prefixes: &[Prefix],
    storage: &'a mut [u8],
) -> Result<Instruction<'a>> {
    if i.profile.options & RAW_PREFIXES != 0 {
        return Err(Error::Profile);
    }
    let slot = usize::from(width(i.profile, i.code) != 0);
    if prefixes.is_empty() || i.operands[slot] != Operand::None || i.opcode_offset != 0 {
        return Err(Error::Operand);
    }
    let p = i.profile.with_options(i.profile.options | RAW_PREFIXES);
    let mut tmp = [0; 20];
    let mut n = 0;
    for &op in prefixes {
        let item = prefix(p, op)?;
        if n + item.advance as usize > tmp.len() {
            return Err(Error::Invalid);
        }
        n += crate::encode(&item, 0, &mut tmp[n..])?;
    }
    crate::check_prefixes(i.profile, &tmp[..n], i.code)?;
    let _ = crate::tokens(&i)?;
    let len = match crate::encode(&i, i.ip, &mut []) {
        Err(Error::Capacity(len)) => len,
        Err(e) => return Err(e),
        Ok(_) => return Err(Error::Invalid),
    };
    let bytes = storage.get_mut(..n).ok_or(Error::Capacity(n))?;
    bytes.copy_from_slice(&tmp[..n]);
    i.operands[slot] = Operand::Bytes(bytes);
    i.bytes = &[];
    i.opcode_offset = n;
    i.advance = (n + len) as u64;
    #[cfg(feature = "info")]
    {
        i.effects.reads = crate::read_mask(&i);
    }
    Ok(i)
}

/// Convert absolute targets to the relative payload borrowed by the instruction.
/// Allocate four bytes per target. The opcode and count are written by encode.
/// Validate all targets before modifying storage.
pub fn switch<'a>(
    p: Profile,
    ip: u64,
    targets: &[u64],
    storage: &'a mut [u8],
) -> Result<Instruction<'a>> {
    build_switch(p, ip, targets.iter().copied().map(Ok), storage)
}

fn build_switch(
    p: Profile,
    ip: u64,
    targets: impl ExactSizeIterator<Item = Result<u64>> + Clone,
    storage: &mut [u8],
) -> Result<Instruction<'_>> {
    crate::check(p)?;
    u32::try_from(targets.len()).map_err(|_| Error::Overflow)?;
    let n = targets.len().checked_mul(4).ok_or(Error::Overflow)?;
    let len = n.checked_add(5).ok_or(Error::Overflow)?;
    let end = ip.wrapping_add(len as u64);
    let delta = |t: u64| i32::try_from(t.wrapping_sub(end) as i64).map_err(|_| Error::Range);
    for target in targets.clone() {
        delta(target?)?;
    }
    let bytes = storage.get_mut(..n).ok_or(Error::Capacity(n))?;
    for (dst, target) in bytes.as_chunks_mut::<4>().0.iter_mut().zip(targets) {
        *dst = delta(target?)?.to_le_bytes();
    }
    let mut i = construct(p, 0x45, Operand::Bytes(bytes))?;
    i.ip = ip;
    i.advance = len as u64;
    Ok(i)
}

/// Assemble exactly the named identity. Use an empty argument list for
/// compact forms, one absolute Target for a direct branch, and zero or more
/// absolute Targets for a switch. Storage is used only for the switch table,
/// four bytes per arm. Direct branch range is checked at placement.
pub fn select<'a>(
    p: Profile,
    ip: u64,
    mnemonic: &str,
    args: &[Operand<'_>],
    storage: &'a mut [u8],
) -> Result<Instruction<'a>> {
    use crate::Argument as A;
    let op = crate::named(p, mnemonic)?;
    if !op.standalone {
        return Err(Error::Profile);
    }
    let value = match (op.argument, args) {
        (A::Switch, _) => {
            return build_switch(
                p,
                ip,
                args.iter().map(|arg| match arg {
                    Operand::Target(t) => Ok(*t),
                    _ => Err(Error::Operand),
                }),
                storage,
            );
        }
        (A::None, []) => Operand::None,
        (A::Variable | A::RuntimeIndex, [Operand::Index(n)]) => Operand::Index(*n),
        (A::Token, [Operand::Index(n)]) => {
            Token::new(op.token.ok_or(Error::Invalid)?, *n)?;
            Operand::Index(*n)
        }
        (A::Checks, [Operand::Imm(0)]) => return Err(Error::Range),
        (A::Alignment | A::Checks | A::Conversion | A::FloatBits, [Operand::Imm(n)]) => {
            Operand::Imm(*n)
        }
        (A::Signed, [Operand::Signed(n)]) => Operand::Signed(*n),
        (A::Target, [Operand::Target(n)]) => Operand::Target(*n),
        _ => return Err(Error::Operand),
    };
    let mut i = construct(p, op.code, value)?;
    i.ip = ip;
    checked(&i)
}

/// Select a standalone non-`switch` CIL instruction without caller table storage.
///
/// For `switch`, returns [`Error::Capacity`] with the required table byte length
/// (`args.len() * 4`) when all arguments are targets; use [`select`] with storage.
pub(crate) fn select_static(
    p: Profile,
    ip: u64,
    mnemonic: &str,
    args: &[Operand<'_>],
) -> Result<Instruction<'static>> {
    use crate::Argument as A;
    let op = crate::named(p, mnemonic)?;
    if !op.standalone {
        return Err(Error::Profile);
    }
    let value = match (op.argument, args) {
        (A::Switch, _) => {
            for arg in args {
                if !matches!(arg, Operand::Target(_)) {
                    return Err(Error::Operand);
                }
            }
            let bytes = args.len().checked_mul(4).ok_or(Error::Overflow)?;
            return Err(Error::Capacity(bytes));
        }
        (A::None, []) => Operand::None,
        (A::Variable | A::RuntimeIndex, [Operand::Index(n)]) => Operand::Index(*n),
        (A::Token, [Operand::Index(n)]) => {
            Token::new(op.token.ok_or(Error::Invalid)?, *n)?;
            Operand::Index(*n)
        }
        (A::Checks, [Operand::Imm(0)]) => return Err(Error::Range),
        (A::Alignment | A::Checks | A::Conversion | A::FloatBits, [Operand::Imm(n)]) => {
            Operand::Imm(*n)
        }
        (A::Signed, [Operand::Signed(n)]) => Operand::Signed(*n),
        (A::Target, [Operand::Target(n)]) => Operand::Target(*n),
        _ => return Err(Error::Operand),
    };
    let mut i = construct(p, op.code, value)?;
    i.ip = ip;
    let out = checked(&i)?;
    Ok(Instruction {
        bytes: &[],
        operands: match out.operands {
            [Operand::Bytes(_), ..] => return Err(Error::Operand),
            [a, b, c, d, e] => [
                static_op(a)?,
                static_op(b)?,
                static_op(c)?,
                static_op(d)?,
                static_op(e)?,
            ],
        },
        ..out
    })
}

fn static_op(o: Operand<'_>) -> Result<Operand<'static>> {
    Ok(match o {
        Operand::None => Operand::None,
        Operand::Reg(r) => Operand::Reg(r),
        Operand::Imm(v) => Operand::Imm(v),
        Operand::Signed(v) => Operand::Signed(v),
        Operand::Target(t) => Operand::Target(t),
        Operand::Mem(m) => Operand::Mem(m),
        Operand::Index(x) => Operand::Index(x),
        Operand::Depth(d) => Operand::Depth(d),
        Operand::Bytes(_) => return Err(Error::Operand),
    })
}

/// Validate current operands and refresh derived fields without changing
/// the original span. A direct branch is checked for range at placement.
pub fn checked<'a>(i: &Instruction<'a>) -> Result<Instruction<'a>> {
    crate::rebuild(i, true)
}

/// Typed prefix records in wire order. A standalone raw prefix contributes
/// one record. Other raw instructions and unprefixed operations contribute none.
pub fn prefixes(i: &Instruction<'_>) -> Result<impl ExactSizeIterator<Item = Prefix> + use<>> {
    fn one(code: u32, op: Operand<'_>) -> Result<Prefix> {
        Ok(match (code, op) {
            (0xfe12, Operand::Imm(v)) => Prefix::Unaligned(v as u8),
            (0xfe13, Operand::None) => Prefix::Volatile,
            (0xfe14, Operand::None) => Prefix::Tail,
            (0xfe16, Operand::Index(v)) => Prefix::Constrained(v),
            (0xfe19, Operand::Imm(v)) => Prefix::No(v as u8),
            (0xfe1e, Operand::None) => Prefix::Readonly,
            _ => return Err(Error::Invalid),
        })
    }
    let i = checked(i)?;
    let mut rows = [Prefix::Tail; 6];
    let mut n = 0;
    if crate::prefix(i.code) {
        rows[0] = one(i.code, i.operands[0])?;
        n = 1;
    } else {
        let mut bytes = metadata::prefixes(&i)?;
        let p = i.profile.with_options(i.profile.options | RAW_PREFIXES);
        while !bytes.is_empty() {
            let (item, _) = crate::decode(p, bytes, 0, Default::default(), true)?;
            *rows.get_mut(n).ok_or(Error::Invalid)? = one(item.code, item.operands[0])?;
            n += 1;
            bytes = &bytes[item.bytes.len()..];
        }
    }
    Ok(rows.into_iter().take(n))
}

/// Replace or remove a prefix group on a non-switch instruction.
/// Preserve the source span for relocation.
/// The returned instruction borrows the new prefix data from storage.
pub fn with_prefixes<'a>(
    i: &Instruction<'a>,
    prefixes: &[Prefix],
    storage: &'a mut [u8],
) -> Result<Instruction<'a>> {
    if i.code == 0x45 {
        return Err(Error::Operand);
    }
    let mut base = checked(i)?;
    if i.profile.options & RAW_PREFIXES != 0 {
        return Err(Error::Profile);
    }
    let slot = usize::from(width(i.profile, i.code) != 0);
    base.operands[slot] = Operand::None;
    base.advance -= base.opcode_offset as u64;
    base.opcode_offset = 0;
    #[cfg(feature = "info")]
    {
        base.effects.reads = crate::read_mask(&base);
    }
    if prefixes.is_empty() {
        return Ok(base);
    }
    let mut result = prefixed(base, prefixes, storage)?;
    result.bytes = i.bytes;
    Ok(result)
}

/// Replace the ECMA tokens of a reference-bearing instruction in wire order.
/// A grouped constrained. token comes before the opcode's own reference.
/// Preserve original source provenance. Storage holds all grouped prefixes.
pub fn with_tokens<'a>(
    i: &Instruction<'a>,
    values: &[u32],
    storage: &'a mut [u8],
) -> Result<Instruction<'a>> {
    let mut result = checked(i)?;
    if values.is_empty() {
        return Err(Error::Operand);
    }
    let pre = metadata::prefixes(&result)?;
    let mut constraint = None;
    let mut replacements = values.iter();
    for site in crate::token_sites(&result)? {
        let value = *replacements.next().ok_or(Error::Operand)?;
        Token::new(site.token.kind, value)?;
        if site.offset < pre.len() {
            constraint = Some((site.offset, value));
        } else {
            result.operands[0] = Operand::Index(value);
        }
    }
    if replacements.next().is_some() {
        return Err(Error::Operand);
    }
    if !pre.is_empty() {
        let bytes = storage
            .get_mut(..pre.len())
            .ok_or(Error::Capacity(pre.len()))?;
        bytes.copy_from_slice(pre);
        if let Some((at, value)) = constraint {
            bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
        }
        result.operands[1] = Operand::Bytes(bytes);
    }
    Ok(result)
}

/// Change switch arms at the original IP, including table length changes.
/// The source span still identifies the original instruction during layout.
pub fn with_switch_targets<'a>(
    i: &Instruction<'a>,
    targets: &[u64],
    storage: &'a mut [u8],
) -> Result<Instruction<'a>> {
    if i.code != 0x45 {
        return Err(Error::Operand);
    }
    checked(i)?;
    let mut result = switch(i.profile, i.ip, targets, storage)?;
    result.bytes = i.bytes;
    Ok(result)
}
