//! Typed construction of ECMA operations. The compact forms for constants
//! and slots are automatic. Branch width is a layout choice. For exact form
//! selection including Mono-private operations, use [select].
use crate::{RAW_PREFIXES, Token, TokenKind, construct, metadata, width};
use varcha_core::{Error, Instruction, Operand, Profile, Result};

/// Operand-free operations, excluding compact forms covered by variable and constant.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u32)]
pub enum Simple {
    Nop = 0x00,
    Break,
    Ldnull = 0x14,
    Dup = 0x25,
    Pop,
    Ret = 0x2a,
    LdindI1 = 0x46,
    LdindU1,
    LdindI2,
    LdindU2,
    LdindI4,
    LdindU4,
    LdindI8,
    LdindI,
    LdindR4,
    LdindR8,
    LdindRef,
    StindRef,
    StindI1,
    StindI2,
    StindI4,
    StindI8,
    StindR4,
    StindR8,
    Add,
    Sub,
    Mul,
    Div,
    DivUn,
    Rem,
    RemUn,
    And,
    Or,
    Xor,
    Shl,
    Shr,
    ShrUn,
    Neg,
    Not,
    ConvI1,
    ConvI2,
    ConvI4,
    ConvI8,
    ConvR4,
    ConvR8,
    ConvU4,
    ConvU8,
    ConvRUn = 0x76,
    Throw = 0x7a,
    ConvOvfI1Un = 0x82,
    ConvOvfI2Un,
    ConvOvfI4Un,
    ConvOvfI8Un,
    ConvOvfU1Un,
    ConvOvfU2Un,
    ConvOvfU4Un,
    ConvOvfU8Un,
    ConvOvfIUn,
    ConvOvfUUn,
    Ldlen = 0x8e,
    LdelemI1 = 0x90,
    LdelemU1,
    LdelemI2,
    LdelemU2,
    LdelemI4,
    LdelemU4,
    LdelemI8,
    LdelemI,
    LdelemR4,
    LdelemR8,
    LdelemRef,
    StelemI,
    StelemI1,
    StelemI2,
    StelemI4,
    StelemI8,
    StelemR4,
    StelemR8,
    StelemRef,
    ConvOvfI1 = 0xb3,
    ConvOvfU1,
    ConvOvfI2,
    ConvOvfU2,
    ConvOvfI4,
    ConvOvfU4,
    ConvOvfI8,
    ConvOvfU8,
    Ckfinite = 0xc3,
    ConvU2 = 0xd1,
    ConvU1,
    ConvI,
    ConvOvfI,
    ConvOvfU,
    AddOvf,
    AddOvfUn,
    MulOvf,
    MulOvfUn,
    SubOvf,
    SubOvfUn,
    Endfinally,
    StindI = 0xdf,
    ConvU,
    Arglist = 0xfe00,
    Ceq,
    Cgt,
    CgtUn,
    Clt,
    CltUn,
    Localloc = 0xfe0f,
    Endfilter = 0xfe11,
    Cpblk = 0xfe17,
    Initblk,
    Rethrow = 0xfe1a,
    Refanytype = 0xfe1d,
}

/// Use f32::to_bits / f64::to_bits for an exact floating representation.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Constant {
    I4(i32),
    I8(i64),
    R4(u32),
    R8(u64),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Variable {
    Ldarg,
    Ldarga,
    Starg,
    Ldloc,
    Ldloca,
    Stloc,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Branch {
    Br = 0x2b,
    Brfalse,
    Brtrue,
    Beq,
    Bge,
    Bgt,
    Ble,
    Blt,
    BneUn,
    BgeUn,
    BgtUn,
    BleUn,
    BltUn,
    Leave = 0xde,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BranchWidth {
    Short,
    Long,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u32)]
pub enum Reference {
    Jmp = 0x27,
    Call,
    Calli,
    Callvirt = 0x6f,
    Cpobj,
    Ldobj,
    Ldstr,
    Newobj,
    Castclass,
    Isinst,
    Unbox = 0x79,
    Ldfld = 0x7b,
    Ldflda,
    Stfld,
    Ldsfld,
    Ldsflda,
    Stsfld,
    Stobj,
    Box = 0x8c,
    Newarr,
    Ldelema = 0x8f,
    Ldelem = 0xa3,
    Stelem,
    UnboxAny,
    Refanyval = 0xc2,
    Mkrefany = 0xc6,
    Ldtoken = 0xd0,
    Ldftn = 0xfe06,
    Ldvirtftn,
    Initobj = 0xfe15,
    Sizeof = 0xfe1c,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Prefix {
    Unaligned(u8),
    Volatile,
    Tail,
    Constrained(u32),
    No(u8),
    Readonly,
}

fn build(p: Profile, code: u32, op: Operand<'static>) -> Result<Instruction<'static>> {
    let mut i = construct(p, code, op)?;
    i.advance = 1 + u64::from(code > 255) + width(p, code) as u64;
    Ok(i)
}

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
    mnemonic: &str,
    ip: u64,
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

/// Validate current operands and refresh derived fields without changing
/// the original span. A direct branch is checked for range at placement.
pub fn checked<'a>(i: &Instruction<'a>) -> Result<Instruction<'a>> {
    if !i.available {
        return Err(Error::Profile);
    }
    let mut rebuilt = construct(i.profile, i.code, i.operands[0])?;
    let probe_ip = match i.operands[0] {
        Operand::Target(t) => t,
        _ => i.ip,
    };
    let len = match crate::encode(i, probe_ip, &mut []) {
        Err(Error::Capacity(n)) => n,
        Err(e) => return Err(e),
        Ok(_) => return Err(Error::Invalid),
    };
    let pre = metadata::prefixes(i)?;
    rebuilt.operands = i.operands;
    rebuilt.ip = i.ip;
    rebuilt.bytes = i.bytes;
    rebuilt.opcode_offset = pre.len();
    rebuilt.advance = len as u64;
    #[cfg(feature = "info")]
    {
        rebuilt.effects.reads = crate::read_mask(&rebuilt);
    }
    Ok(rebuilt)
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
