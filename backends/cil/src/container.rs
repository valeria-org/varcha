//! Zero-heap PE32/PE32+ CLI container and ECMA-335 II.24.2 metadata reader.
use crate::{
    LocalSignature, Signature, Token, TokenKind, parse_method_spec_arity,
    signature::method_generic_arity, validate_field_signature, validate_type_spec,
};
use varcha_core::{Error, Result};

#[cfg(feature = "info")]
use crate::method::{
    CallSite, FieldSite, Header, ReceiverKind, StackMap, StackType, VerifyEnv, VerifyMode,
    verify_body,
};
#[cfg(feature = "info")]
use crate::signature::{TypeSig, generic_type_arg, method_spec_arg, type_arg_sig, type_spec_type};
#[cfg(feature = "info")]
use varcha_core::Profile;

use crate::method::MethodBody;

const CLI_DIR_INDEX: usize = 14;
const CLI_HEADER_MIN: usize = 72;
const BSJB_MAGIC: u32 = 0x424a_5342;
const TABLE_COUNT: usize = 64;

const T_MODULE: u8 = 0x00;
const T_TYPEREF: u8 = 0x01;
const T_TYPEDEF: u8 = 0x02;
const T_FIELD_PTR: u8 = 0x03;
const T_FIELD: u8 = 0x04;
const T_METHOD_PTR: u8 = 0x05;
const T_METHODDEF: u8 = 0x06;
const T_PARAM_PTR: u8 = 0x07;
const T_PARAM: u8 = 0x08;
const T_INTERFACEIMPL: u8 = 0x09;
const T_MEMBERREF: u8 = 0x0a;
const T_DECLSECURITY: u8 = 0x0e;
const T_STANDALONESIG: u8 = 0x11;
const T_EVENT_PTR: u8 = 0x13;
const T_EVENT: u8 = 0x14;
const T_PROPERTY_PTR: u8 = 0x16;
const T_PROPERTY: u8 = 0x17;
const T_MODULEREF: u8 = 0x1a;
const T_TYPESPEC: u8 = 0x1b;
const T_ENC_LOG: u8 = 0x1e;
const T_ENC_MAP: u8 = 0x1f;
const T_ASSEMBLY: u8 = 0x20;
const T_ASSEMBLYREF: u8 = 0x23;
const T_FILE: u8 = 0x26;
const T_EXPORTEDTYPE: u8 = 0x27;
const T_MANIFESTRESOURCE: u8 = 0x28;
const T_GENERICPARAM: u8 = 0x2a;
const T_METHODSPEC: u8 = 0x2b;
const T_GENERICPARAMCONSTRAINT: u8 = 0x2c;
const T_DOCUMENT: u8 = 0x30;
const T_LOCALSCOPE: u8 = 0x32;
const T_LOCALVARIABLE: u8 = 0x33;
const T_LOCALCONSTANT: u8 = 0x34;
const T_IMPORTSCOPE: u8 = 0x35;

const TYPE_DEF_OR_REF: &[u8] = &[T_TYPEDEF, T_TYPEREF, T_TYPESPEC];
const HAS_CONSTANT: &[u8] = &[T_FIELD, T_PARAM, T_PROPERTY];
const HAS_CUSTOM_ATTRIBUTE: &[u8] = &[
    T_METHODDEF,
    T_FIELD,
    T_TYPEREF,
    T_TYPEDEF,
    T_PARAM,
    T_INTERFACEIMPL,
    T_MEMBERREF,
    T_MODULE,
    T_DECLSECURITY,
    T_PROPERTY,
    T_EVENT,
    T_STANDALONESIG,
    T_MODULEREF,
    T_TYPESPEC,
    T_ASSEMBLY,
    T_ASSEMBLYREF,
    T_FILE,
    T_EXPORTEDTYPE,
    T_MANIFESTRESOURCE,
    T_GENERICPARAM,
    T_GENERICPARAMCONSTRAINT,
    T_METHODSPEC,
];
const HAS_FIELD_MARSHAL: &[u8] = &[T_FIELD, T_PARAM];
const HAS_DECL_SECURITY: &[u8] = &[T_TYPEDEF, T_METHODDEF, T_ASSEMBLY];
const MEMBER_REF_PARENT: &[u8] = &[T_TYPEDEF, T_TYPEREF, T_MODULEREF, T_METHODDEF, T_TYPESPEC];
const HAS_SEMANTICS: &[u8] = &[T_EVENT, T_PROPERTY];
const METHOD_DEF_OR_REF: &[u8] = &[T_METHODDEF, T_MEMBERREF];
const MEMBER_FORWARDED: &[u8] = &[T_FIELD, T_METHODDEF];
const IMPLEMENTATION: &[u8] = &[T_FILE, T_ASSEMBLYREF, T_EXPORTEDTYPE];
const CUSTOM_ATTRIBUTE_TYPE: &[u8] = &[T_METHODDEF, T_MEMBERREF];
const RESOLUTION_SCOPE: &[u8] = &[T_MODULE, T_MODULEREF, T_ASSEMBLYREF, T_TYPEREF];
const TYPE_OR_METHOD_DEF: &[u8] = &[T_TYPEDEF, T_METHODDEF];
const HAS_CUSTOM_DEBUG_INFO: &[u8] = &[
    T_METHODDEF,
    T_FIELD,
    T_TYPEREF,
    T_TYPEDEF,
    T_PARAM,
    T_INTERFACEIMPL,
    T_MEMBERREF,
    T_MODULE,
    T_DECLSECURITY,
    T_PROPERTY,
    T_EVENT,
    T_STANDALONESIG,
    T_MODULEREF,
    T_TYPESPEC,
    T_ASSEMBLY,
    T_ASSEMBLYREF,
    T_FILE,
    T_EXPORTEDTYPE,
    T_MANIFESTRESOURCE,
    T_GENERICPARAM,
    T_GENERICPARAMCONSTRAINT,
    T_METHODSPEC,
    T_DOCUMENT,
    T_LOCALSCOPE,
    T_LOCALVARIABLE,
    T_LOCALCONSTANT,
    T_IMPORTSCOPE,
];

fn u16_at(b: &[u8], off: usize) -> Result<u16> {
    let s = b
        .get(off..off.checked_add(2).ok_or(Error::Overflow)?)
        .ok_or(Error::Truncated)?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn u32_at(b: &[u8], off: usize) -> Result<u32> {
    let s = b
        .get(off..off.checked_add(4).ok_or(Error::Overflow)?)
        .ok_or(Error::Truncated)?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn u64_at(b: &[u8], off: usize) -> Result<u64> {
    let s = b
        .get(off..off.checked_add(8).ok_or(Error::Overflow)?)
        .ok_or(Error::Truncated)?;
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn read_index(b: &[u8], off: &mut usize, width: u8) -> Result<u32> {
    let v = match width {
        2 => u32::from(u16_at(b, *off)?),
        4 => u32_at(b, *off)?,
        _ => return Err(Error::Invalid),
    };
    *off = off.checked_add(usize::from(width)).ok_or(Error::Overflow)?;
    Ok(v)
}

fn simple_width(rows: &[u32; TABLE_COUNT], table: u8) -> u8 {
    if rows[usize::from(table)] < 65_536 {
        2
    } else {
        4
    }
}

fn coded_width(rows: &[u32; TABLE_COUNT], tag_bits: u32, tables: &[u8]) -> u8 {
    let limit = 1u32 << (16 - tag_bits);
    let mut max_rows = 0u32;
    for &t in tables {
        max_rows = max_rows.max(rows[usize::from(t)]);
    }
    if max_rows < limit { 2 } else { 4 }
}

fn decode_coded(raw: u32, tag_bits: u32, map: &[Option<u8>]) -> Result<u32> {
    let mask = (1u32 << tag_bits) - 1;
    let tag = (raw & mask) as usize;
    let rid = raw >> tag_bits;
    if rid == 0 {
        return Ok(0);
    }
    let table = map.get(tag).copied().flatten().ok_or(Error::Invalid)?;
    if rid > 0x00ff_ffff {
        return Err(Error::Range);
    }
    Ok((u32::from(table) << 24) | rid)
}

fn decode_type_def_or_ref(raw: u32) -> Result<u32> {
    decode_coded(
        raw,
        2,
        &[Some(T_TYPEDEF), Some(T_TYPEREF), Some(T_TYPESPEC)],
    )
}

fn decode_resolution_scope(raw: u32) -> Result<u32> {
    decode_coded(
        raw,
        2,
        &[
            Some(T_MODULE),
            Some(T_MODULEREF),
            Some(T_ASSEMBLYREF),
            Some(T_TYPEREF),
        ],
    )
}

fn decode_member_ref_parent(raw: u32) -> Result<u32> {
    decode_coded(
        raw,
        3,
        &[
            Some(T_TYPEDEF),
            Some(T_TYPEREF),
            Some(T_MODULEREF),
            Some(T_METHODDEF),
            Some(T_TYPESPEC),
        ],
    )
}

fn decode_method_def_or_ref(raw: u32) -> Result<u32> {
    decode_coded(raw, 1, &[Some(T_METHODDEF), Some(T_MEMBERREF)])
}

fn blob_at(heap: &[u8], offset: u32) -> Result<&[u8]> {
    let tail = heap.get(offset as usize..).ok_or(Error::Range)?;
    let (&b0, _) = tail.split_first().ok_or(Error::Truncated)?;
    let (hdr, len) = match b0 {
        0..=0x7f => (1usize, usize::from(b0)),
        0x80..=0xbf => {
            let b1 = *tail.get(1).ok_or(Error::Truncated)?;
            (2usize, usize::from(u16::from_be_bytes([b0 & 0x3f, b1])))
        }
        0xc0..=0xdf => {
            let rest = tail.get(1..4).ok_or(Error::Truncated)?;
            let val = u32::from_be_bytes([b0 & 0x1f, rest[0], rest[1], rest[2]]);
            (4usize, usize::try_from(val).map_err(|_| Error::Overflow)?)
        }
        _ => return Err(Error::Invalid),
    };
    let end = hdr.checked_add(len).ok_or(Error::Overflow)?;
    tail.get(hdr..end).ok_or(Error::Truncated)
}

fn table_stride(table: u8, rows: &[u32; TABLE_COUNT], s: u8, g: u8, b: u8) -> Result<u8> {
    let sw = |t: u8| simple_width(rows, t);
    let cw = |bits: u32, ts: &[u8]| coded_width(rows, bits, ts);
    let width: u16 = match table {
        0x00 => u16::from(2 + s + g + g + g),
        0x01 => u16::from(cw(2, RESOLUTION_SCOPE) + s + s),
        0x02 => u16::from(4 + s + s + cw(2, TYPE_DEF_OR_REF) + sw(T_FIELD) + sw(T_METHODDEF)),
        0x04 => u16::from(2 + s + b),
        0x06 => u16::from(4 + 2 + 2 + s + b + sw(T_PARAM)),
        0x08 => u16::from(2 + 2 + s),
        0x09 => u16::from(sw(T_TYPEDEF) + cw(2, TYPE_DEF_OR_REF)),
        0x0a => u16::from(cw(3, MEMBER_REF_PARENT) + s + b),
        0x0b => u16::from(2 + cw(2, HAS_CONSTANT) + b),
        0x0c => u16::from(cw(5, HAS_CUSTOM_ATTRIBUTE) + cw(3, CUSTOM_ATTRIBUTE_TYPE) + b),
        0x0d => u16::from(cw(1, HAS_FIELD_MARSHAL) + b),
        0x0e => u16::from(2 + cw(2, HAS_DECL_SECURITY) + b),
        0x0f => u16::from(2 + 4 + sw(T_TYPEDEF)),
        0x10 => u16::from(4 + sw(T_FIELD)),
        0x11 => u16::from(b),
        0x12 => u16::from(sw(T_TYPEDEF) + sw(T_EVENT)),
        0x14 => u16::from(2 + s + cw(2, TYPE_DEF_OR_REF)),
        0x15 => u16::from(sw(T_TYPEDEF) + sw(T_PROPERTY)),
        0x17 => u16::from(2 + s + b),
        0x18 => u16::from(2 + sw(T_METHODDEF) + cw(1, HAS_SEMANTICS)),
        0x19 => u16::from(sw(T_TYPEDEF) + cw(1, METHOD_DEF_OR_REF) + cw(1, METHOD_DEF_OR_REF)),
        0x1a => u16::from(s),
        0x1b => u16::from(b),
        0x1c => u16::from(2 + cw(1, MEMBER_FORWARDED) + s + sw(T_MODULEREF)),
        0x1d => u16::from(4 + sw(T_FIELD)),
        0x20 => u16::from(16 + b + s + s),
        0x21 => 4,
        0x22 => 12,
        0x23 => u16::from(12 + b + s + s + b),
        0x24 => u16::from(4 + sw(T_ASSEMBLYREF)),
        0x25 => u16::from(12 + sw(T_ASSEMBLYREF)),
        0x26 => u16::from(4 + s + b),
        0x27 => u16::from(4 + 4 + s + s + cw(2, IMPLEMENTATION)),
        0x28 => u16::from(4 + 4 + s + cw(2, IMPLEMENTATION)),
        0x29 => u16::from(sw(T_TYPEDEF) + sw(T_TYPEDEF)),
        0x2a => u16::from(2 + 2 + cw(1, TYPE_OR_METHOD_DEF) + s),
        0x2b => u16::from(cw(1, METHOD_DEF_OR_REF) + b),
        0x2c => u16::from(sw(T_GENERICPARAM) + cw(2, TYPE_DEF_OR_REF)),
        // Portable PDB II.22 tables.
        0x30 => u16::from(b + g + b + g),
        0x31 => u16::from(sw(T_DOCUMENT) + b),
        0x32 => u16::from(
            sw(T_METHODDEF) + sw(T_IMPORTSCOPE) + sw(T_LOCALVARIABLE) + sw(T_LOCALCONSTANT) + 8,
        ),
        0x33 => u16::from(2 + 2 + s),
        0x34 => u16::from(s + b),
        0x35 => u16::from(sw(T_IMPORTSCOPE) + b),
        0x36 => u16::from(sw(T_METHODDEF) + sw(T_METHODDEF)),
        0x37 => u16::from(cw(5, HAS_CUSTOM_DEBUG_INFO) + g + b),
        _ => return Err(Error::Unsupported),
    };
    u8::try_from(width).map_err(|_| Error::Overflow)
}

/// Decoded ECMA-335 `TypeRef` (`0x01`) row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TypeRef<'a> {
    /// Decoded `ResolutionScope` metadata token, or `0` for nil.
    pub resolution_scope: u32,
    /// Type name from `#Strings`.
    pub name: &'a str,
    /// Type namespace from `#Strings`.
    pub namespace: &'a str,
}

/// Decoded ECMA-335 `TypeDef` (`0x02`) row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TypeDef<'a> {
    /// `TypeAttributes` bitmask.
    pub flags: u32,
    /// Type name from `#Strings`.
    pub name: &'a str,
    /// Type namespace from `#Strings`.
    pub namespace: &'a str,
    /// Decoded `TypeDefOrRef` token (`0x02`, `0x01`, `0x1b`), or `0` for nil.
    pub extends: u32,
    /// 1-based starting row index into the `Field` (`0x04`) table.
    pub field_list: u32,
    /// 1-based starting row index into the `MethodDef` (`0x06`) table.
    pub method_list: u32,
}

/// Decoded ECMA-335 `Field` (`0x04`) row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FieldDef<'a> {
    /// `FieldAttributes` bitmask.
    pub flags: u16,
    /// Field name from `#Strings`.
    pub name: &'a str,
    /// Raw field signature blob contents (excluding length prefix).
    pub signature: &'a [u8],
}

/// Decoded ECMA-335 `MethodDef` (`0x06`) row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MethodDef<'a> {
    /// Relative virtual address of the method body, or `0` if absent.
    pub rva: u32,
    /// `MethodImplAttributes` bitmask.
    pub impl_flags: u16,
    /// `MethodAttributes` bitmask.
    pub flags: u16,
    /// Method name from `#Strings`.
    pub name: &'a str,
    /// Raw method signature blob contents (excluding length prefix).
    pub signature: &'a [u8],
    /// 1-based starting row index into the `Param` (`0x08`) table.
    pub param_list: u32,
}

/// Decoded ECMA-335 `MemberRef` (`0x0a`) row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemberRef<'a> {
    /// Decoded `MemberRefParent` metadata token, or `0` for nil.
    pub parent: u32,
    /// Member name from `#Strings`.
    pub name: &'a str,
    /// Raw method or field signature blob contents (excluding length prefix).
    pub signature: &'a [u8],
}

/// Decoded ECMA-335 `MethodSpec` (`0x2b`) row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MethodSpec<'a> {
    /// Decoded `MethodDefOrRef` token (`0x06` or `0x0a`), or `0` for nil.
    pub method: u32,
    /// Raw `MethodSpec` instantiation blob contents (excluding length prefix).
    pub instantiation: &'a [u8],
}

/// Borrowed ECMA-335 II.24.2 metadata root and `#~` compressed table stream.
#[derive(Clone, Copy, Debug)]
pub struct Metadata<'a> {
    rows: [u32; TABLE_COUNT],
    offsets: [usize; TABLE_COUNT],
    strides: [u8; TABLE_COUNT],
    heap_sizes: u8,
    tables: &'a [u8],
    strings: &'a [u8],
    us: &'a [u8],
    guid: &'a [u8],
    blob: &'a [u8],
}

impl<'a> Metadata<'a> {
    /// Parse an ECMA-335 metadata root starting with the `BSJB` signature.
    pub fn parse(bytes: &'a [u8]) -> Result<Self> {
        if u32_at(bytes, 0)? != BSJB_MAGIC {
            return Err(Error::Invalid);
        }
        let ver_len = usize::try_from(u32_at(bytes, 12)?).map_err(|_| Error::Overflow)?;
        if !ver_len.is_multiple_of(4) {
            return Err(Error::Invalid);
        }
        let hdr_end = 16usize.checked_add(ver_len).ok_or(Error::Overflow)?;
        let stream_count = usize::from(u16_at(
            bytes,
            hdr_end.checked_add(2).ok_or(Error::Overflow)?,
        )?);
        let mut cursor = hdr_end.checked_add(4).ok_or(Error::Overflow)?;

        let mut seen = 0u8;
        let mut tables: Option<&'a [u8]> = None;
        let mut strings: &'a [u8] = &[];
        let mut us: &'a [u8] = &[];
        let mut guid: &'a [u8] = &[];
        let mut blob: &'a [u8] = &[];
        let mut has_uncompressed = false;

        for _ in 0..stream_count {
            let off = usize::try_from(u32_at(bytes, cursor)?).map_err(|_| Error::Overflow)?;
            let size = usize::try_from(u32_at(bytes, cursor + 4)?).map_err(|_| Error::Overflow)?;
            let end = off.checked_add(size).ok_or(Error::Overflow)?;
            let span = bytes.get(off..end).ok_or(Error::Range)?;
            cursor = cursor.checked_add(8).ok_or(Error::Overflow)?;
            let name_tail = bytes.get(cursor..).ok_or(Error::Truncated)?;
            let nul = name_tail
                .iter()
                .position(|&b| b == 0)
                .ok_or(Error::Invalid)?;
            let name = core::str::from_utf8(&name_tail[..nul]).map_err(|_| Error::Invalid)?;
            let padded = (nul + 1).checked_add(3).ok_or(Error::Overflow)? & !3;
            if padded > name_tail.len() {
                return Err(Error::Truncated);
            }
            cursor = cursor.checked_add(padded).ok_or(Error::Overflow)?;
            match name {
                "#~" => {
                    if seen & 1 != 0 {
                        return Err(Error::Invalid);
                    }
                    seen |= 1;
                    tables = Some(span);
                }
                "#-" => {
                    if seen & 2 != 0 {
                        return Err(Error::Invalid);
                    }
                    seen |= 2;
                    has_uncompressed = true;
                }
                "#Strings" => {
                    if seen & 4 != 0 {
                        return Err(Error::Invalid);
                    }
                    seen |= 4;
                    strings = span;
                }
                "#US" => {
                    if seen & 8 != 0 {
                        return Err(Error::Invalid);
                    }
                    seen |= 8;
                    us = span;
                }
                "#GUID" => {
                    if seen & 16 != 0 {
                        return Err(Error::Invalid);
                    }
                    seen |= 16;
                    guid = span;
                }
                "#Blob" => {
                    if seen & 32 != 0 {
                        return Err(Error::Invalid);
                    }
                    seen |= 32;
                    blob = span;
                }
                _ => {}
            }
        }

        let Some(tables) = tables else {
            return Err(if has_uncompressed {
                Error::Unsupported
            } else {
                Error::Invalid
            });
        };

        if tables.len() < 24 {
            return Err(Error::Truncated);
        }
        if tables[4] != 2 {
            return Err(Error::Unsupported);
        }
        let heap_sizes = tables[6];
        if heap_sizes & 0x40 != 0 {
            return Err(Error::Unsupported);
        }
        let valid = u64_at(tables, 8)?;
        let _sorted = u64_at(tables, 16)?;
        let mut pos = 24usize;
        let mut rows = [0u32; TABLE_COUNT];
        for (t, slot) in rows.iter_mut().enumerate() {
            if (valid >> t) & 1 != 0 {
                *slot = u32_at(tables, pos)?;
                pos = pos.checked_add(4).ok_or(Error::Overflow)?;
            }
        }

        for ptr_table in [
            T_FIELD_PTR,
            T_METHOD_PTR,
            T_PARAM_PTR,
            T_EVENT_PTR,
            T_PROPERTY_PTR,
            T_ENC_LOG,
            T_ENC_MAP,
        ] {
            if rows[usize::from(ptr_table)] != 0 {
                return Err(Error::Unsupported);
            }
        }

        let s_w = if heap_sizes & 1 != 0 { 4 } else { 2 };
        let g_w = if heap_sizes & 2 != 0 { 4 } else { 2 };
        let b_w = if heap_sizes & 4 != 0 { 4 } else { 2 };

        let mut offsets = [0usize; TABLE_COUNT];
        let mut strides = [0u8; TABLE_COUNT];
        for t in 0..TABLE_COUNT {
            let count = rows[t];
            if count == 0 {
                continue;
            }
            let stride = table_stride(t as u8, &rows, s_w, g_w, b_w)?;
            let byte_len = (count as usize)
                .checked_mul(usize::from(stride))
                .ok_or(Error::Overflow)?;
            let next = pos.checked_add(byte_len).ok_or(Error::Overflow)?;
            if next > tables.len() {
                return Err(Error::Truncated);
            }
            offsets[t] = pos;
            strides[t] = stride;
            pos = next;
        }

        Ok(Self {
            rows,
            offsets,
            strides,
            heap_sizes,
            tables,
            strings,
            us,
            guid,
            blob,
        })
    }

    fn string_w(&self) -> u8 {
        if self.heap_sizes & 1 != 0 { 4 } else { 2 }
    }

    fn blob_w(&self) -> u8 {
        if self.heap_sizes & 4 != 0 { 4 } else { 2 }
    }

    fn row_bytes(&self, table: u8, rid: u32) -> Result<&'a [u8]> {
        let t = usize::from(table);
        let count = *self.rows.get(t).ok_or(Error::Range)?;
        if rid == 0 || rid > count {
            return Err(Error::Range);
        }
        let stride = usize::from(self.strides[t]);
        let start = self.offsets[t]
            .checked_add(
                ((rid - 1) as usize)
                    .checked_mul(stride)
                    .ok_or(Error::Overflow)?,
            )
            .ok_or(Error::Overflow)?;
        let end = start.checked_add(stride).ok_or(Error::Overflow)?;
        self.tables.get(start..end).ok_or(Error::Truncated)
    }

    /// Number of rows present in metadata table `table` (`0x00..=0x3f`).
    pub fn table_rows(&self, table: u8) -> u32 {
        self.rows.get(usize::from(table)).copied().unwrap_or(0)
    }

    /// Read a NUL-terminated UTF-8 string from `#Strings`.
    pub fn string(&self, offset: u32) -> Result<&'a str> {
        if offset == 0 && self.strings.is_empty() {
            return Ok("");
        }
        let tail = self.strings.get(offset as usize..).ok_or(Error::Range)?;
        let end = tail.iter().position(|&b| b == 0).ok_or(Error::Invalid)?;
        core::str::from_utf8(&tail[..end]).map_err(|_| Error::Invalid)
    }

    /// Read a length-prefixed slice from `#Blob`, excluding its length prefix.
    pub fn blob(&self, offset: u32) -> Result<&'a [u8]> {
        if offset == 0 && self.blob.is_empty() {
            return Ok(&[]);
        }
        blob_at(self.blob, offset)
    }

    /// Read a user string payload (UTF-16LE bytes plus trailing byte) from `#US`.
    /// Accepts either a `0x70xx_xxxx` token or a raw `#US` heap offset.
    pub fn user_string(&self, token_or_offset: u32) -> Result<&'a [u8]> {
        let offset = match token_or_offset >> 24 {
            0x70 => token_or_offset & 0x00ff_ffff,
            0 => token_or_offset,
            _ => return Err(Error::Invalid),
        };
        let payload = blob_at(self.us, offset)?;
        if !payload.is_empty() && !(payload.len() - 1).is_multiple_of(2) {
            return Err(Error::Invalid);
        }
        Ok(payload)
    }

    /// Read a 1-based 16-byte GUID entry from `#GUID`.
    pub fn guid(&self, index: u32) -> Result<[u8; 16]> {
        if index == 0 {
            return Err(Error::Range);
        }
        let start = ((index - 1) as usize)
            .checked_mul(16)
            .ok_or(Error::Overflow)?;
        let end = start.checked_add(16).ok_or(Error::Overflow)?;
        let slice = self.guid.get(start..end).ok_or(Error::Range)?;
        slice.try_into().map_err(|_| Error::Range)
    }

    /// Decode a 1-based `TypeRef` (`0x01`) row.
    pub fn type_ref(&self, rid: u32) -> Result<TypeRef<'a>> {
        let row = self.row_bytes(T_TYPEREF, rid)?;
        let mut off = 0;
        let scope = read_index(row, &mut off, coded_width(&self.rows, 2, RESOLUTION_SCOPE))?;
        let name = read_index(row, &mut off, self.string_w())?;
        let namespace = read_index(row, &mut off, self.string_w())?;
        Ok(TypeRef {
            resolution_scope: decode_resolution_scope(scope)?,
            name: self.string(name)?,
            namespace: self.string(namespace)?,
        })
    }

    /// Decode a 1-based `TypeDef` (`0x02`) row.
    pub fn type_def(&self, rid: u32) -> Result<TypeDef<'a>> {
        let row = self.row_bytes(T_TYPEDEF, rid)?;
        let flags = u32_at(row, 0)?;
        let mut off = 4;
        let name = read_index(row, &mut off, self.string_w())?;
        let namespace = read_index(row, &mut off, self.string_w())?;
        let extends = read_index(row, &mut off, coded_width(&self.rows, 2, TYPE_DEF_OR_REF))?;
        let field_list = read_index(row, &mut off, simple_width(&self.rows, T_FIELD))?;
        let method_list = read_index(row, &mut off, simple_width(&self.rows, T_METHODDEF))?;
        Ok(TypeDef {
            flags,
            name: self.string(name)?,
            namespace: self.string(namespace)?,
            extends: decode_type_def_or_ref(extends)?,
            field_list,
            method_list,
        })
    }

    /// Decode a 1-based `Field` (`0x04`) row.
    pub fn field_def(&self, rid: u32) -> Result<FieldDef<'a>> {
        let row = self.row_bytes(T_FIELD, rid)?;
        let flags = u16_at(row, 0)?;
        let mut off = 2;
        let name = read_index(row, &mut off, self.string_w())?;
        let sig = read_index(row, &mut off, self.blob_w())?;
        Ok(FieldDef {
            flags,
            name: self.string(name)?,
            signature: self.blob(sig)?,
        })
    }

    /// Decode a 1-based `MethodDef` (`0x06`) row.
    pub fn method_def(&self, rid: u32) -> Result<MethodDef<'a>> {
        let row = self.row_bytes(T_METHODDEF, rid)?;
        let rva = u32_at(row, 0)?;
        let impl_flags = u16_at(row, 4)?;
        let flags = u16_at(row, 6)?;
        let mut off = 8;
        let name = read_index(row, &mut off, self.string_w())?;
        let sig = read_index(row, &mut off, self.blob_w())?;
        let param_list = read_index(row, &mut off, simple_width(&self.rows, T_PARAM))?;
        Ok(MethodDef {
            rva,
            impl_flags,
            flags,
            name: self.string(name)?,
            signature: self.blob(sig)?,
            param_list,
        })
    }

    /// Decode a 1-based `MemberRef` (`0x0a`) row.
    pub fn member_ref(&self, rid: u32) -> Result<MemberRef<'a>> {
        let row = self.row_bytes(T_MEMBERREF, rid)?;
        let mut off = 0;
        let parent = read_index(row, &mut off, coded_width(&self.rows, 3, MEMBER_REF_PARENT))?;
        let name = read_index(row, &mut off, self.string_w())?;
        let sig = read_index(row, &mut off, self.blob_w())?;
        Ok(MemberRef {
            parent: decode_member_ref_parent(parent)?,
            name: self.string(name)?,
            signature: self.blob(sig)?,
        })
    }

    /// Decode a 1-based `MethodSpec` (`0x2b`) row.
    pub fn method_spec(&self, rid: u32) -> Result<MethodSpec<'a>> {
        let row = self.row_bytes(T_METHODSPEC, rid)?;
        let mut off = 0;
        let method = read_index(row, &mut off, coded_width(&self.rows, 1, METHOD_DEF_OR_REF))?;
        let inst = read_index(row, &mut off, self.blob_w())?;
        Ok(MethodSpec {
            method: decode_method_def_or_ref(method)?,
            instantiation: self.blob(inst)?,
        })
    }

    /// Read the raw signature blob for a 1-based `StandAloneSig` (`0x11`) row.
    pub fn stand_alone_sig(&self, rid: u32) -> Result<&'a [u8]> {
        let row = self.row_bytes(T_STANDALONESIG, rid)?;
        let mut off = 0;
        let sig = read_index(row, &mut off, self.blob_w())?;
        self.blob(sig)
    }

    /// Read the raw signature blob for a 1-based `TypeSpec` (`0x1b`) row.
    pub fn type_spec(&self, rid: u32) -> Result<&'a [u8]> {
        let row = self.row_bytes(T_TYPESPEC, rid)?;
        let mut off = 0;
        let sig = read_index(row, &mut off, self.blob_w())?;
        self.blob(sig)
    }

    fn resolve_method_spec_signature(&self, rid: u32) -> Result<Signature> {
        let spec = self.method_spec(rid)?;
        let spec_arity = parse_method_spec_arity(spec.instantiation)?;
        let parent_table = (spec.method >> 24) as u8;
        let parent_rid = spec.method & 0x00ff_ffff;
        let parent_sig = match parent_table {
            T_METHODDEF => self.method_def(parent_rid)?.signature,
            T_MEMBERREF => {
                let mr = self.member_ref(parent_rid)?;
                if mr.signature.first() == Some(&0x06) {
                    return Err(Error::Invalid);
                }
                mr.signature
            }
            _ => return Err(Error::Invalid),
        };
        let parent_arity = method_generic_arity(parent_sig)?;
        if parent_arity == 0 || parent_arity != spec_arity {
            return Err(Error::Invalid);
        }
        Signature::parse(parent_sig)
    }

    /// Validate that `token` names an existing row or `#US` entry whose
    /// signature matches `token.kind`.
    pub fn validate_token(&self, token: Token) -> Result<()> {
        let token = Token::new(token.kind, token.value)?;
        let table = (token.value >> 24) as u8;
        let rid = token.value & 0x00ff_ffff;
        match table {
            T_TYPEREF => {
                self.type_ref(rid)?;
                Ok(())
            }
            T_TYPEDEF => {
                self.type_def(rid)?;
                Ok(())
            }
            T_FIELD => {
                let f = self.field_def(rid)?;
                validate_field_signature(f.signature)
            }
            T_METHODDEF => {
                let m = self.method_def(rid)?;
                Signature::parse(m.signature)?;
                Ok(())
            }
            T_MEMBERREF => {
                let mr = self.member_ref(rid)?;
                if mr.parent != 0 {
                    let pt = (mr.parent >> 24) as u8;
                    let prid = mr.parent & 0x00ff_ffff;
                    if prid == 0 || prid > self.table_rows(pt) {
                        return Err(Error::Range);
                    }
                    if pt == T_TYPESPEC {
                        validate_type_spec(self.type_spec(prid)?)?;
                    }
                }
                if mr.signature.first() == Some(&0x06) {
                    if token.kind == TokenKind::Method {
                        return Err(Error::Invalid);
                    }
                    validate_field_signature(mr.signature)
                } else {
                    if token.kind == TokenKind::Field {
                        return Err(Error::Invalid);
                    }
                    Signature::parse(mr.signature)?;
                    Ok(())
                }
            }
            T_STANDALONESIG => {
                let sig = self.stand_alone_sig(rid)?;
                match token.kind {
                    TokenKind::LocalSignature => {
                        LocalSignature::parse(sig)?;
                        Ok(())
                    }
                    TokenKind::Signature => {
                        Signature::parse(sig)?;
                        Ok(())
                    }
                    _ => Err(Error::Invalid),
                }
            }
            T_TYPESPEC => validate_type_spec(self.type_spec(rid)?),
            T_METHODSPEC => {
                self.resolve_method_spec_signature(rid)?;
                Ok(())
            }
            0x70 => {
                self.user_string(token.value)?;
                Ok(())
            }
            _ => Err(Error::Invalid),
        }
    }

    /// Resolve the call-site [`Signature`] for a `MethodDef`, method
    /// `MemberRef`, `MethodSpec`, or call-site `StandAloneSig` token.
    pub fn resolve_call_signature(&self, token: Token) -> Result<Signature> {
        let token = Token::new(token.kind, token.value)?;
        let table = (token.value >> 24) as u8;
        let rid = token.value & 0x00ff_ffff;
        match table {
            T_METHODDEF if token.kind == TokenKind::Method => {
                Signature::parse(self.method_def(rid)?.signature)
            }
            T_MEMBERREF if token.kind == TokenKind::Method => {
                let mr = self.member_ref(rid)?;
                if mr.signature.first() == Some(&0x06) {
                    return Err(Error::Invalid);
                }
                Signature::parse(mr.signature)
            }
            T_METHODSPEC if token.kind == TokenKind::Method => {
                self.resolve_method_spec_signature(rid)
            }
            T_STANDALONESIG if token.kind == TokenKind::Signature => {
                Signature::parse(self.stand_alone_sig(rid)?)
            }
            _ => Err(Error::Invalid),
        }
    }

    /// Resolve the declared local-variable count for a fat method header's
    /// `local_signature` token (`0` yields `Ok(0)`).
    pub fn resolve_local_count(&self, local_signature_token: u32) -> Result<u16> {
        if local_signature_token == 0 {
            return Ok(0);
        }
        let token = Token::new(TokenKind::LocalSignature, local_signature_token)?;
        let sig = self.stand_alone_sig(token.value & 0x00ff_ffff)?;
        Ok(LocalSignature::parse(sig)?.count)
    }

    /// Return the unqualified `#Strings` name for a type, field, method,
    /// `MemberRef`, or `MethodSpec` token, if present and valid.
    pub fn token_name(&self, token: Token) -> Option<&'a str> {
        let token = Token::new(token.kind, token.value).ok()?;
        let rid = token.value & 0x00ff_ffff;
        match (token.value >> 24) as u8 {
            T_TYPEREF => self.type_ref(rid).ok().map(|r| r.name),
            T_TYPEDEF => self.type_def(rid).ok().map(|r| r.name),
            T_FIELD => self.field_def(rid).ok().map(|r| r.name),
            T_METHODDEF => self.method_def(rid).ok().map(|r| r.name),
            T_MEMBERREF => self.member_ref(rid).ok().map(|r| r.name),
            T_METHODSPEC => {
                let spec = self.method_spec(rid).ok()?;
                let prid = spec.method & 0x00ff_ffff;
                match (spec.method >> 24) as u8 {
                    T_METHODDEF => self.method_def(prid).ok().map(|r| r.name),
                    T_MEMBERREF => self.member_ref(prid).ok().map(|r| r.name),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    /// Binary-search `TypeDef.method_list` to locate the owning `TypeDef` RID
    /// for a 1-based `MethodDef` RID in O(log N) with zero heap allocation.
    #[cfg(feature = "info")]
    fn find_owner_typedef(&self, method_def_rid: u32) -> Result<Option<u32>> {
        let total_methods = self.table_rows(T_METHODDEF);
        if method_def_rid == 0 || method_def_rid > total_methods {
            return Err(Error::Range);
        }
        let type_count = self.table_rows(T_TYPEDEF);
        if type_count == 0 {
            return Ok(None);
        }
        let mut lo = 1u32;
        let mut hi = type_count;
        while lo <= hi {
            let mid = lo + (hi - lo) / 2;
            let td = self.type_def(mid)?;
            let next_start = if mid < type_count {
                self.type_def(mid + 1)?.method_list
            } else {
                total_methods.saturating_add(1)
            };
            if method_def_rid < td.method_list {
                hi = mid - 1;
            } else if method_def_rid >= next_start {
                lo = mid + 1;
            } else {
                return Ok(Some(mid));
            }
        }
        Ok(None)
    }

    #[cfg(feature = "info")]
    fn is_system_type(&self, token: u32, target_name: &str) -> Result<bool> {
        let table = (token >> 24) as u8;
        let rid = token & 0x00ff_ffff;
        match table {
            T_TYPEREF => {
                let tr = self.type_ref(rid)?;
                Ok(tr.namespace == "System" && tr.name == target_name)
            }
            T_TYPEDEF => {
                let td = self.type_def(rid)?;
                Ok(td.namespace == "System" && td.name == target_name)
            }
            _ => Ok(false),
        }
    }

    #[cfg(feature = "info")]
    fn enum_underlying_type(&self, typedef_rid: u32, td: &TypeDef<'a>) -> Result<StackType> {
        let total_types = self.table_rows(T_TYPEDEF);
        let next_field = if typedef_rid < total_types {
            self.type_def(typedef_rid + 1)?.field_list
        } else {
            self.table_rows(T_FIELD).saturating_add(1)
        };
        let mut fid = td.field_list;
        while fid < next_field {
            let f = self.field_def(fid)?;
            if f.flags & 0x0010 == 0 {
                let ty = crate::signature::field_type(f.signature)?;
                return match ty {
                    TypeSig::Int32 => Ok(StackType::INT32),
                    TypeSig::Int64 => Ok(StackType::INT64),
                    TypeSig::NativeInt => Ok(StackType::NATIVE_INT),
                    _ => Err(Error::Invalid),
                };
            }
            fid += 1;
        }
        Err(Error::Invalid)
    }

    #[cfg(feature = "info")]
    fn classify_type_def(&self, rid: u32) -> Result<StackType> {
        let td = self.type_def(rid)?;
        if let Some(prim) = primitive_by_name(td.namespace, td.name) {
            return Ok(prim);
        }
        if td.namespace == "System" && matches!(td.name, "Enum" | "ValueType") {
            return Ok(StackType::OBJ_REF);
        }
        if td.extends == 0 {
            return Ok(StackType::OBJ_REF);
        }
        if self.is_system_type(td.extends, "Enum")? {
            return self.enum_underlying_type(rid, &td);
        }
        if self.is_system_type(td.extends, "ValueType")? {
            return Ok(StackType::value_type_def(rid));
        }
        Ok(StackType::OBJ_REF)
    }

    #[cfg(feature = "info")]
    fn find_system_handle(&self, name: &str) -> Result<StackType> {
        let typedefs = self.table_rows(T_TYPEDEF);
        for rid in 1..=typedefs {
            let td = self.type_def(rid)?;
            if td.namespace == "System" && td.name == name {
                return Ok(StackType::value_type_def(rid));
            }
        }
        let typerefs = self.table_rows(T_TYPEREF);
        for rid in 1..=typerefs {
            let tr = self.type_ref(rid)?;
            if tr.namespace == "System" && tr.name == name {
                return Ok(StackType::external_value(rid));
            }
        }
        Ok(StackType::value_type_def(0))
    }

    /// Validate all tokens and verify ECMA-335 Partition III evaluation-stack
    /// types for `body` in the context of `owner_typedef_rid` and `method_sig`.
    #[cfg(feature = "info")]
    pub fn verify_method_body<'s>(
        &self,
        p: Profile,
        owner_typedef_rid: Option<u32>,
        method_sig: &[u8],
        body: MethodBody<'_>,
        mode: VerifyMode,
        scratch: &'s mut [u8],
    ) -> Result<StackMap<'s>> {
        let (local_sig_blob, local_count) = match body.header() {
            Header::Tiny
            | Header::Fat {
                local_signature: 0, ..
            } => (None, 0u16),
            Header::Fat {
                local_signature, ..
            } => {
                let token = Token::new(TokenKind::LocalSignature, local_signature)?;
                let blob = self.stand_alone_sig(token.value & 0x00ff_ffff)?;
                let count = LocalSignature::parse(blob)?.count;
                (Some(blob), count)
            }
        };
        body.visit_tokens(p, |t| self.validate_token(t))?;
        let mut env = MetadataVerifyEnv {
            meta: self,
            handles: [None; 4],
        };
        verify_body(
            p,
            body,
            owner_typedef_rid,
            method_sig,
            local_sig_blob,
            local_count,
            mode,
            &mut env,
            scratch,
        )
    }
}

#[cfg(feature = "info")]
fn primitive_by_name(namespace: &str, name: &str) -> Option<StackType> {
    if namespace != "System" {
        return None;
    }
    Some(match name {
        "Boolean" | "Char" | "SByte" | "Byte" | "Int16" | "UInt16" | "Int32" | "UInt32" => {
            StackType::INT32
        }
        "Int64" | "UInt64" => StackType::INT64,
        "IntPtr" | "UIntPtr" => StackType::NATIVE_INT,
        "Single" | "Double" => StackType::FLOAT,
        "TypedReference" => StackType::TYPED_BY_REF,
        _ => return None,
    })
}

#[cfg(feature = "info")]
fn is_known_ref_system_type(namespace: &str, name: &str) -> bool {
    namespace == "System"
        && matches!(
            name,
            "Object"
                | "String"
                | "Array"
                | "Delegate"
                | "MulticastDelegate"
                | "Enum"
                | "ValueType"
                | "Exception"
                | "Type"
        )
}

#[cfg(feature = "info")]
const HANDLE_TYPE: usize = 0;
#[cfg(feature = "info")]
const HANDLE_METHOD: usize = 1;
#[cfg(feature = "info")]
const HANDLE_FIELD: usize = 2;
#[cfg(feature = "info")]
const HANDLE_ARG: usize = 3;

#[cfg(feature = "info")]
struct MetadataVerifyEnv<'m, 'a> {
    meta: &'m Metadata<'a>,
    handles: [Option<StackType>; 4],
}

#[cfg(feature = "info")]
impl<'a> MetadataVerifyEnv<'_, 'a> {
    fn handle(&mut self, slot: usize, name: &str) -> Result<StackType> {
        if let Some(st) = self.handles[slot] {
            return Ok(st);
        }
        let st = self.meta.find_system_handle(name)?;
        self.handles[slot] = Some(st);
        Ok(st)
    }

    fn receiver_for_typedef(&self, rid: Option<u32>) -> Result<ReceiverKind> {
        let Some(rid) = rid else {
            return Ok(ReceiverKind::Any);
        };
        let st = self.meta.classify_type_def(rid)?;
        Ok(if st.is_value_category() {
            ReceiverKind::ValueType
        } else {
            ReceiverKind::ObjRef
        })
    }

    fn resolve_parent_type_spec(&self, ts_rid: u32) -> Result<(&'a [u8], ReceiverKind, StackType)> {
        let ts = self.meta.type_spec(ts_rid)?;
        let st = self.resolve_type_sig(type_spec_type(ts)?, None, None, 0)?;
        let receiver = if st.is_value_category() || st.is_external_value() {
            ReceiverKind::ValueType
        } else if st == StackType::OBJ_REF {
            ReceiverKind::ObjRef
        } else {
            ReceiverKind::Any
        };
        Ok((ts, receiver, st))
    }

    fn resolve_call_inner(
        &self,
        table: u8,
        rid: u32,
        method_args: Option<&'a [u8]>,
    ) -> Result<CallSite<'a>> {
        match table {
            T_METHODDEF => {
                let md = self.meta.method_def(rid)?;
                let owner_td = self.meta.find_owner_typedef(rid)?;
                let receiver = self.receiver_for_typedef(owner_td)?;
                let newobj_result = match owner_td {
                    Some(td_rid) => Some(self.meta.classify_type_def(td_rid)?),
                    None => Some(StackType::OBJ_REF),
                };
                Ok(CallSite {
                    sig: md.signature,
                    type_args: None,
                    method_args,
                    receiver,
                    newobj_result,
                })
            }
            T_MEMBERREF => {
                let mr = self.meta.member_ref(rid)?;
                if mr.signature.first() == Some(&0x06) {
                    return Err(Error::Invalid);
                }
                let pt = (mr.parent >> 24) as u8;
                let prid = mr.parent & 0x00ff_ffff;
                let (type_args, receiver, newobj_result) = match pt {
                    T_TYPEDEF => (
                        None,
                        self.receiver_for_typedef(Some(prid))?,
                        Some(self.meta.classify_type_def(prid)?),
                    ),
                    T_TYPEREF => {
                        let tr = self.meta.type_ref(prid)?;
                        if let Some(prim) = primitive_by_name(tr.namespace, tr.name) {
                            (None, ReceiverKind::ValueType, Some(prim))
                        } else if is_known_ref_system_type(tr.namespace, tr.name) {
                            (None, ReceiverKind::ObjRef, Some(StackType::OBJ_REF))
                        } else {
                            (
                                None,
                                ReceiverKind::ExternalTypeRef(prid),
                                Some(StackType::constructed_ref(prid)),
                            )
                        }
                    }
                    T_TYPESPEC => {
                        let (ts, rx, st) = self.resolve_parent_type_spec(prid)?;
                        (Some(ts), rx, Some(st))
                    }
                    _ => (None, ReceiverKind::Any, Some(StackType::OBJ_REF)),
                };
                Ok(CallSite {
                    sig: mr.signature,
                    type_args,
                    method_args,
                    receiver,
                    newobj_result,
                })
            }
            T_METHODSPEC => {
                self.meta.resolve_method_spec_signature(rid)?;
                let ms = self.meta.method_spec(rid)?;
                let mt = (ms.method >> 24) as u8;
                let mrid = ms.method & 0x00ff_ffff;
                if !matches!(mt, T_METHODDEF | T_MEMBERREF) {
                    return Err(Error::Invalid);
                }
                self.resolve_call_inner(mt, mrid, Some(ms.instantiation))
            }
            T_STANDALONESIG => Ok(CallSite {
                sig: self.meta.stand_alone_sig(rid)?,
                type_args: None,
                method_args: None,
                receiver: ReceiverKind::Any,
                newobj_result: None,
            }),
            _ => Err(Error::Invalid),
        }
    }
}

#[cfg(feature = "info")]
impl VerifyEnv for MetadataVerifyEnv<'_, '_> {
    fn owner_this_type(&self, typedef_rid: Option<u32>) -> Result<StackType> {
        let Some(rid) = typedef_rid else {
            return Ok(StackType::OBJ_REF);
        };
        let st = self.meta.classify_type_def(rid)?;
        Ok(if st.is_value_category() {
            StackType::BY_REF
        } else {
            StackType::OBJ_REF
        })
    }

    fn resolve_type_sig(
        &self,
        sig: TypeSig,
        type_args: Option<&[u8]>,
        method_args: Option<&[u8]>,
        depth: u8,
    ) -> Result<StackType> {
        if depth > 16 {
            return Err(Error::Unsupported);
        }
        match sig {
            TypeSig::Void => Err(Error::Invalid),
            TypeSig::Int32 => Ok(StackType::INT32),
            TypeSig::Int64 => Ok(StackType::INT64),
            TypeSig::NativeInt => Ok(StackType::NATIVE_INT),
            TypeSig::Float => Ok(StackType::FLOAT),
            TypeSig::Ptr => Ok(StackType::PTR),
            TypeSig::ByRef => Ok(StackType::BY_REF),
            TypeSig::ObjRef => Ok(StackType::OBJ_REF),
            TypeSig::TypedByRef => Ok(StackType::TYPED_BY_REF),
            TypeSig::ValueType(token) => {
                let table = (token >> 24) as u8;
                let rid = token & 0x00ff_ffff;
                match table {
                    T_TYPEDEF => self.meta.classify_type_def(rid),
                    T_TYPEREF => {
                        let tr = self.meta.type_ref(rid)?;
                        if let Some(prim) = primitive_by_name(tr.namespace, tr.name) {
                            Ok(prim)
                        } else if is_known_ref_system_type(tr.namespace, tr.name) {
                            Ok(StackType::OBJ_REF)
                        } else {
                            Ok(StackType::external_value(rid))
                        }
                    }
                    T_TYPESPEC => {
                        let ts = self.meta.type_spec(rid)?;
                        self.resolve_type_sig(
                            type_spec_type(ts)?,
                            type_args,
                            method_args,
                            depth + 1,
                        )
                    }
                    _ => Err(Error::Invalid),
                }
            }
            TypeSig::Var(n) => {
                if let Some(blob) = type_args
                    && let Some(arg) = generic_type_arg(blob, n)?
                {
                    return self.resolve_type_sig(type_arg_sig(arg)?, None, None, depth + 1);
                }
                Ok(StackType::type_var(n))
            }
            TypeSig::MVar(m) => {
                if let Some(blob) = method_args
                    && let Some(arg) = method_spec_arg(blob, m)?
                {
                    return self.resolve_type_sig(type_arg_sig(arg)?, None, None, depth + 1);
                }
                Ok(StackType::method_var(m))
            }
        }
    }

    fn resolve_type_token(&self, token: u32) -> Result<StackType> {
        let table = (token >> 24) as u8;
        let rid = token & 0x00ff_ffff;
        match table {
            T_TYPEDEF => self.meta.classify_type_def(rid),
            T_TYPEREF => {
                let tr = self.meta.type_ref(rid)?;
                if let Some(prim) = primitive_by_name(tr.namespace, tr.name) {
                    Ok(prim)
                } else if is_known_ref_system_type(tr.namespace, tr.name) {
                    Ok(StackType::OBJ_REF)
                } else {
                    Ok(StackType::constructed_ref(rid))
                }
            }
            T_TYPESPEC => {
                let ts = self.meta.type_spec(rid)?;
                self.resolve_type_sig(type_spec_type(ts)?, None, None, 0)
            }
            _ => Err(Error::Invalid),
        }
    }

    fn resolve_call_site(&self, token: Token) -> Result<CallSite<'_>> {
        let table = (token.value >> 24) as u8;
        let rid = token.value & 0x00ff_ffff;
        self.resolve_call_inner(table, rid, None)
    }

    fn resolve_field_site(&self, token: Token) -> Result<FieldSite> {
        let table = (token.value >> 24) as u8;
        let rid = token.value & 0x00ff_ffff;
        match table {
            T_FIELD => {
                let f = self.meta.field_def(rid)?;
                let ft = crate::signature::field_type(f.signature)?;
                Ok(FieldSite {
                    field_type: self.resolve_type_sig(ft, None, None, 0)?,
                    owner: ReceiverKind::Any,
                })
            }
            T_MEMBERREF => {
                let mr = self.meta.member_ref(rid)?;
                if mr.signature.first() != Some(&0x06) {
                    return Err(Error::Invalid);
                }
                let pt = (mr.parent >> 24) as u8;
                let prid = mr.parent & 0x00ff_ffff;
                let (type_args, owner) = match pt {
                    T_TYPEDEF => (None, self.receiver_for_typedef(Some(prid))?),
                    T_TYPEREF => {
                        let tr = self.meta.type_ref(prid)?;
                        if primitive_by_name(tr.namespace, tr.name).is_some() {
                            (None, ReceiverKind::ValueType)
                        } else if is_known_ref_system_type(tr.namespace, tr.name) {
                            (None, ReceiverKind::ObjRef)
                        } else {
                            (None, ReceiverKind::ExternalTypeRef(prid))
                        }
                    }
                    T_TYPESPEC => {
                        let (ts, rx, _) = self.resolve_parent_type_spec(prid)?;
                        (Some(ts), rx)
                    }
                    _ => (None, ReceiverKind::Any),
                };
                let ft = crate::signature::field_type(mr.signature)?;
                Ok(FieldSite {
                    field_type: self.resolve_type_sig(ft, type_args, None, 0)?,
                    owner,
                })
            }
            _ => Err(Error::Invalid),
        }
    }

    fn runtime_handle(&mut self, token: Token) -> Result<StackType> {
        let table = (token.value >> 24) as u8;
        let rid = token.value & 0x00ff_ffff;
        match table {
            T_TYPEDEF | T_TYPEREF | T_TYPESPEC => self.handle(HANDLE_TYPE, "RuntimeTypeHandle"),
            T_METHODDEF | T_METHODSPEC => self.handle(HANDLE_METHOD, "RuntimeMethodHandle"),
            T_FIELD => self.handle(HANDLE_FIELD, "RuntimeFieldHandle"),
            T_MEMBERREF => {
                let mr = self.meta.member_ref(rid)?;
                if mr.signature.first() == Some(&0x06) {
                    self.handle(HANDLE_FIELD, "RuntimeFieldHandle")
                } else {
                    self.handle(HANDLE_METHOD, "RuntimeMethodHandle")
                }
            }
            _ => Err(Error::Invalid),
        }
    }

    fn runtime_type_handle(&mut self) -> Result<StackType> {
        self.handle(HANDLE_TYPE, "RuntimeTypeHandle")
    }

    fn runtime_arg_handle(&mut self) -> Result<StackType> {
        self.handle(HANDLE_ARG, "RuntimeArgumentHandle")
    }
}

/// Borrowed PE32/PE32+ image containing an ECMA-335 CLI header and metadata.
#[derive(Clone, Copy, Debug)]
pub struct PeImage<'a> {
    bytes: &'a [u8],
    sections: &'a [u8],
    is_pe32_plus: bool,
    cli_flags: u32,
    entry_point_token: u32,
    metadata: Metadata<'a>,
}

impl<'a> PeImage<'a> {
    /// Parse a PE32 or PE32+ image and its CLI metadata directory.
    pub fn parse(bytes: &'a [u8]) -> Result<Self> {
        if bytes.len() < 64 || &bytes[0..2] != b"MZ" {
            return Err(Error::Invalid);
        }
        let pe_off = usize::try_from(u32_at(bytes, 0x3c)?).map_err(|_| Error::Overflow)?;
        if u32_at(bytes, pe_off)? != u32::from_le_bytes(*b"PE\0\0") {
            return Err(Error::Invalid);
        }
        let coff = pe_off.checked_add(4).ok_or(Error::Overflow)?;
        let num_sections = usize::from(u16_at(bytes, coff.checked_add(2).ok_or(Error::Overflow)?)?);
        let opt_size = usize::from(u16_at(bytes, coff.checked_add(16).ok_or(Error::Overflow)?)?);
        let opt = coff.checked_add(20).ok_or(Error::Overflow)?;
        let opt_end = opt.checked_add(opt_size).ok_or(Error::Overflow)?;
        let opt_bytes = bytes.get(opt..opt_end).ok_or(Error::Truncated)?;

        let magic = u16_at(opt_bytes, 0)?;
        let (is_pe32_plus, num_dirs_off, dirs_off) = match magic {
            0x010b => (false, 92usize, 96usize),
            0x020b => (true, 108usize, 112usize),
            _ => return Err(Error::Unsupported),
        };
        let num_dirs =
            usize::try_from(u32_at(opt_bytes, num_dirs_off)?).map_err(|_| Error::Overflow)?;
        if num_dirs <= CLI_DIR_INDEX {
            return Err(Error::Invalid);
        }
        let dir_off = dirs_off
            .checked_add(CLI_DIR_INDEX * 8)
            .ok_or(Error::Overflow)?;
        let cli_rva = u32_at(opt_bytes, dir_off)?;
        let cli_size = u32_at(opt_bytes, dir_off + 4)?;
        if cli_rva == 0 || (cli_size as usize) < CLI_HEADER_MIN {
            return Err(Error::Invalid);
        }

        let sec_len = num_sections.checked_mul(40).ok_or(Error::Overflow)?;
        let sec_end = opt_end.checked_add(sec_len).ok_or(Error::Overflow)?;
        let sections = bytes.get(opt_end..sec_end).ok_or(Error::Truncated)?;

        let cli_off = rva_to_offset_in(bytes, sections, cli_rva)?;
        let cli_end = cli_off
            .checked_add(cli_size as usize)
            .ok_or(Error::Overflow)?;
        let cli = bytes.get(cli_off..cli_end).ok_or(Error::Truncated)?;
        let cb = u32_at(cli, 0)? as usize;
        if cb < CLI_HEADER_MIN || cb > cli.len() {
            return Err(Error::Invalid);
        }
        let meta_rva = u32_at(cli, 8)?;
        let meta_size = u32_at(cli, 12)?;
        let cli_flags = u32_at(cli, 16)?;
        let entry_point_token = u32_at(cli, 20)?;

        let meta_slice = slice_at_rva_in(bytes, sections, meta_rva)?
            .get(..meta_size as usize)
            .ok_or(Error::Truncated)?;
        let metadata = Metadata::parse(meta_slice)?;

        Ok(Self {
            bytes,
            sections,
            is_pe32_plus,
            cli_flags,
            entry_point_token,
            metadata,
        })
    }

    /// Raw bytes of the underlying PE image.
    pub fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// Parsed CLI metadata tables and heaps.
    pub fn metadata(&self) -> &Metadata<'a> {
        &self.metadata
    }

    /// `Flags` field of the CLI header (`COMIMAGE_FLAGS_*`).
    pub fn cli_flags(&self) -> u32 {
        self.cli_flags
    }

    /// `EntryPointToken` (or `EntryPointRVA`) field of the CLI header.
    pub fn entry_point_token(&self) -> u32 {
        self.entry_point_token
    }

    /// Whether the image uses the PE32+ (`0x20b`) optional header format.
    pub fn is_pe32_plus(&self) -> bool {
        self.is_pe32_plus
    }

    /// Map a relative virtual address to a file byte offset within a COFF section.
    pub fn rva_to_offset(&self, rva: u32) -> Result<usize> {
        rva_to_offset_in(self.bytes, self.sections, rva)
    }

    /// Borrow the remaining raw bytes of the section containing `rva`.
    pub fn slice_at_rva(&self, rva: u32) -> Result<&'a [u8]> {
        slice_at_rva_in(self.bytes, self.sections, rva)
    }

    /// Parse the CIL [`MethodBody`] located at `rva`, enforcing 4-byte alignment
    /// for fat method headers.
    pub fn method_body(&self, rva: u32) -> Result<MethodBody<'a>> {
        let slice = self.slice_at_rva(rva)?;
        let first = *slice.first().ok_or(Error::Truncated)?;
        if first & 3 == 3 && !rva.is_multiple_of(4) {
            return Err(Error::Alignment);
        }
        MethodBody::parse(slice)
    }

    /// Parse the CIL body for a 1-based `MethodDef` row, returning `Ok(None)`
    /// for abstract/PInvoke/non-IL methods (`rva == 0` or `impl_flags & 3 != 0`).
    pub fn method_def_body(&self, rid: u32) -> Result<Option<MethodBody<'a>>> {
        let method = self.metadata.method_def(rid)?;
        if method.rva == 0 || method.impl_flags & 3 != 0 {
            return Ok(None);
        }
        Ok(Some(self.method_body(method.rva)?))
    }

    /// Validate all tokens and analyze evaluation-stack heights (including
    /// declared local-slot bounds) for a 1-based `MethodDef` row.
    #[cfg(feature = "info")]
    pub fn analyze_method<'s>(
        &self,
        p: Profile,
        rid: u32,
        scratch: &'s mut [u8],
    ) -> Result<Option<StackMap<'s>>> {
        let method = self.metadata.method_def(rid)?;
        let Some(body) = self.method_def_body(rid)? else {
            return Ok(None);
        };
        let owner = Signature::parse(method.signature)?;
        let locals = match body.header() {
            Header::Tiny => Some(0),
            Header::Fat {
                local_signature, ..
            } => Some(self.metadata.resolve_local_count(local_signature)?),
        };
        body.visit_tokens(p, |t| self.metadata.validate_token(t))?;
        let map = body.analyze_stack_with_locals(
            p,
            owner,
            locals,
            |t| self.metadata.resolve_call_signature(t).map(Some),
            scratch,
        )?;
        Ok(Some(map))
    }

    /// Validate all tokens and verify ECMA-335 Partition III evaluation-stack
    /// types for a 1-based `MethodDef` row, returning `Ok(None)` for methods
    /// without a CIL body.
    #[cfg(feature = "info")]
    pub fn verify_method<'s>(
        &self,
        p: Profile,
        rid: u32,
        mode: VerifyMode,
        scratch: &'s mut [u8],
    ) -> Result<Option<StackMap<'s>>> {
        let method = self.metadata.method_def(rid)?;
        let Some(body) = self.method_def_body(rid)? else {
            return Ok(None);
        };
        let owner_typedef_rid = self.metadata.find_owner_typedef(rid)?;
        let map = self.metadata.verify_method_body(
            p,
            owner_typedef_rid,
            method.signature,
            body,
            mode,
            scratch,
        )?;
        Ok(Some(map))
    }
}

fn find_section_span(bytes: &[u8], sections: &[u8], rva: u32) -> Result<(usize, usize)> {
    let (chunks, _) = sections.as_chunks::<40>();
    for s in chunks {
        let vsize = u32::from_le_bytes([s[8], s[9], s[10], s[11]]);
        let va = u32::from_le_bytes([s[12], s[13], s[14], s[15]]);
        let raw_size = u32::from_le_bytes([s[16], s[17], s[18], s[19]]);
        let raw_ptr = u32::from_le_bytes([s[20], s[21], s[22], s[23]]);
        if rva < va {
            continue;
        }
        let span = if vsize == 0 {
            raw_size
        } else {
            vsize.min(raw_size)
        };
        let delta = rva - va;
        if delta < span {
            let start = (raw_ptr as usize)
                .checked_add(delta as usize)
                .ok_or(Error::Overflow)?;
            let end = (raw_ptr as usize)
                .checked_add(span as usize)
                .ok_or(Error::Overflow)?;
            if start >= bytes.len() || end > bytes.len() {
                return Err(Error::Range);
            }
            return Ok((start, end));
        }
    }
    Err(Error::Range)
}

fn rva_to_offset_in(bytes: &[u8], sections: &[u8], rva: u32) -> Result<usize> {
    Ok(find_section_span(bytes, sections, rva)?.0)
}

fn slice_at_rva_in<'a>(bytes: &'a [u8], sections: &[u8], rva: u32) -> Result<&'a [u8]> {
    let (start, end) = find_section_span(bytes, sections, rva)?;
    bytes.get(start..end).ok_or(Error::Range)
}
