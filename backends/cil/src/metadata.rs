//! ECMA-335 I.9.2, II.22, III.4. Operand uses constrain the tag of a token.
//! Whether a referenced row exists, and what it describes, is module-specific.
use crate::{RAW_PREFIXES, check, check_prefixes, dialect, header, lookup, width};
use varcha_core::{Error, Instruction, Operand, Result};
#[cfg(feature = "info")]
use {crate::Signature, varcha_core::Effects};

/// Expected use at this reference. A MemberRef can name a method or a field.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum TokenKind {
    /// `TypeDef`, `TypeRef`, or `TypeSpec` token.
    Type = 1,
    /// `MethodDef`, `MemberRef`, or `MethodSpec` token.
    Method,
    /// `Field` or `MemberRef` token.
    Field,
    /// User-string (`#US`) heap token.
    String,
    /// StandAloneSig at a calli site.
    Signature,
    /// ldtoken accepts type, method and field references.
    Handle,
    /// StandAloneSig in a fat method header.
    LocalSignature,
}

/// Validated metadata token paired with its operand-implied [`TokenKind`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Token {
    /// Raw 32-bit metadata token or `#US` offset.
    pub value: u32,
    /// Expected token category implied by the referencing site.
    pub kind: TokenKind,
}

/// Offset of the token's first byte in the effective instruction, or in the
/// complete method body for [crate::method::MethodBody::visit_token_sites].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct TokenSite {
    /// Byte offset of the token's first byte from the instruction or method start.
    pub offset: usize,
    /// Metadata token at `offset`.
    pub token: Token,
}

impl Token {
    /// Check table tags and non-nil row IDs. User strings use heap offsets.
    pub fn new(kind: TokenKind, value: u32) -> Result<Self> {
        let table = value >> 24;
        let ty = matches!(table, 0x01 | 0x02 | 0x1b);
        let method = matches!(table, 0x06 | 0x0a | 0x2b);
        let field = matches!(table, 0x04 | 0x0a);
        let fits = match kind {
            TokenKind::Type => ty,
            TokenKind::Method => method,
            TokenKind::Field => field,
            TokenKind::Handle => ty || method || field,
            TokenKind::String => table == 0x70,
            TokenKind::Signature | TokenKind::LocalSignature => table == 0x11,
        };
        if !fits || (kind != TokenKind::String && value & 0x00ff_ffff == 0) {
            return Err(Error::Invalid);
        }
        Ok(Self { value, kind })
    }
}

/// ECMA metadata operands. Mono-private operands belong to their runtime.
pub(crate) fn kind(code: u32) -> Option<TokenKind> {
    Some(match code {
        0x27 | 0x28 | 0x6f | 0x73 | 0xfe06 | 0xfe07 => TokenKind::Method,
        0x29 => TokenKind::Signature,
        0x70
        | 0x71
        | 0x74
        | 0x75
        | 0x79
        | 0x81
        | 0x8c
        | 0x8d
        | 0x8f
        | 0xa3..=0xa5
        | 0xc2
        | 0xc6
        | 0xfe15
        | 0xfe16
        | 0xfe1c => TokenKind::Type,
        0x72 => TokenKind::String,
        0x7b..=0x80 => TokenKind::Field,
        0xd0 => TokenKind::Handle,
        _ => return None,
    })
}

pub(crate) fn prefixes<'a>(i: &Instruction<'a>) -> Result<&'a [u8]> {
    let pre = match i.operands[usize::from(width(i.profile, i.code) != 0)] {
        // An omitted prefix list has no operand. An explicit empty Bytes
        // operand is only meaningful in the primary slot of a switch.
        Operand::Bytes(b) if !b.is_empty() && i.profile.options & RAW_PREFIXES == 0 => b,
        Operand::None => &[],
        _ => return Err(Error::Operand),
    };
    check_prefixes(i.profile, pre, i.code)?;
    Ok(pre)
}

/// Check and enumerate ECMA references in wire order, including a grouped
/// constrained. prefix. Apply a caller-supplied resolver to the returned tokens
/// to validate row existence, MemberRef kind, accessibility or display names.
pub fn tokens(i: &Instruction<'_>) -> Result<impl Iterator<Item = Token> + use<>> {
    Ok(token_sites(i)?.map(|s| s.token))
}

/// Effective instruction-relative locations, in [tokens] order. Grouped
/// prefixes can move the opcode relative to its original source bytes.
pub fn token_sites(i: &Instruction<'_>) -> Result<impl Iterator<Item = TokenSite> + use<>> {
    check(i.profile)?;
    dialect(i.profile, i.code)?;
    lookup(i.profile, i.code).ok_or(Error::Invalid)?;
    let mut pre = prefixes(i)?;
    let opcode_offset = pre.len();
    let mut constraint = None;
    while !pre.is_empty() {
        let (op, n) = header(i.profile, pre, true)?;
        if op == 0xfe16 {
            let bytes = pre[2..n].try_into().map_err(|_| Error::Operand)?;
            constraint = Some(TokenSite {
                offset: opcode_offset - pre.len() + 2,
                token: Token::new(TokenKind::Type, u32::from_le_bytes(bytes))?,
            });
        }
        pre = &pre[n..];
    }
    let operand = if let Some(k) = kind(i.code) {
        let Operand::Index(value) = i.operands[0] else {
            return Err(Error::Operand);
        };
        Some(TokenSite {
            offset: opcode_offset + 1 + usize::from(i.code > 255),
            token: Token::new(k, value)?,
        })
    } else {
        None
    };
    Ok(constraint.into_iter().chain(operand))
}

/// Normal-path arities, starting with the opcode's own effects. Resolve the
/// actual call-site signature, including any optional arguments. Returning
/// Ok(None) or omitting the owner/height keeps only the known halves. Missing
/// context is different from a resolver error. No metadata is loaded here.
#[cfg(feature = "info")]
pub fn effects_with(
    i: &Instruction<'_>,
    owner: Option<Signature>,
    height: Option<u16>,
    mut resolve: impl FnMut(Token) -> Result<Option<Signature>>,
) -> Result<Effects> {
    let mut e = crate::construct(i.profile, i.code, i.operands[0])?.effects;
    e.reads = crate::read_mask(i);
    let refs = tokens(i)?;
    match i.code {
        0x28 | 0x29 | 0x6f | 0x73 => {
            let target = refs.last().ok_or(Error::Operand)?;
            if let Some(callee) = resolve(target)? {
                callee.check()?;
                if (callee.explicit_this && i.code != 0x29)
                    || (matches!(i.code, 0x6f | 0x73) && !callee.has_this)
                    || (i.code == 0x73 && callee.returns_value)
                {
                    return Err(Error::Invalid);
                }
                let receiver = callee.has_this && !callee.explicit_this && i.code != 0x73;
                let extra = u16::from(receiver) + u16::from(i.code == 0x29);
                e.pop = Some(
                    callee
                        .parameters
                        .checked_add(extra)
                        .ok_or(Error::Overflow)?,
                );
                e.push = Some(u16::from(callee.returns_value || i.code == 0x73));
            }
        }
        0x2a => {
            if let Some(sig) = owner {
                sig.check()?;
                e.pop = Some(u16::from(sig.returns_value));
            }
        }
        0xdd | 0xde => e.pop = height,
        _ => {}
    }
    Ok(e)
}
