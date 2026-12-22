//! Zero-heap PEP 552 `.pyc` header and marshal v4 code-object reader.
//!
//! Supports CPython 3.11 and 3.12 `.pyc` files without allocation. Reference
//! tracking (`FLAG_REF` / `TYPE_REF`) uses a caller-supplied `&mut [RefEntry]`
//! buffer.
use crate::{PY311, PY312};
use varcha_core::{Error, Profile, Result, require};

/// Length in bytes of a PEP 552 `.pyc` header.
pub const HEADER_LEN: usize = 16;

/// PEP 552 magic bytes for CPython 3.11 (`3495` LE followed by `\r\n`).
pub const MAGIC_PY311_BYTES: [u8; 4] = [0xa7, 0x0d, 0x0d, 0x0a];

/// PEP 552 magic bytes for CPython 3.12 (`3531` LE followed by `\r\n`).
pub const MAGIC_PY312_BYTES: [u8; 4] = [0xcb, 0x0d, 0x0d, 0x0a];

/// `co_localspluskinds` flag marking a fast-local variable slot (`CO_FAST_LOCAL`).
pub const CO_FAST_LOCAL: u8 = 0x20;

const FLAG_REF: u8 = 0x80;
const MAX_DEPTH: usize = 64;

const REF_EMPTY: u8 = 0;
const REF_BYTES: u8 = 1;
const REF_STR: u8 = 2;
const REF_CODE: u8 = 3;
const REF_TUPLE: u8 = 4;
const REF_OTHER: u8 = 5;

/// PEP 552 validation metadata stored in bytes `4..16` of a `.pyc` header.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PycValidation {
    /// Timestamp-based invalidation (bitfield `0`).
    Timestamp {
        /// Source modification timestamp in seconds, truncated to `u32`.
        mtime: u32,
        /// Source file size in bytes, truncated to `u32`.
        source_size: u32,
    },
    /// Hash-based invalidation (bitfield bit 0 set).
    Hash {
        /// Whether Python validates the source file hash on load (bitfield bit 1).
        check_source: bool,
        /// Truncated 64-bit SipHash-1-3 digest of the source file.
        source_hash: [u8; 8],
    },
}

/// Parsed 16-byte PEP 552 `.pyc` file header.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PycHeader {
    /// Baseline CPython profile matching [`Self::magic`] (`PY311` or `PY312`).
    pub profile: Profile,
    /// Raw 4-byte magic number from bytes `0..4`.
    pub magic: [u8; 4],
    /// Raw PEP 552 bitfield from bytes `4..8`.
    pub flags: u32,
    /// Timestamp or SipHash validation record.
    pub validation: PycValidation,
}

/// One slot in the caller-supplied zero-heap marshal v4 reference table.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RefEntry {
    start: u32,
    end: u32,
    kind: u8,
}

/// A borrowed CPython 3.11 or 3.12 code object decoded from marshal v4.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CodeObject<'a> {
    /// Baseline CPython profile matching the enclosing `.pyc` header.
    pub profile: Profile,
    /// Positional and non-keyword-only argument count (`co_argcount`).
    pub argcount: u32,
    /// Positional-only argument count (`co_posonlyargcount`).
    pub posonlyargcount: u32,
    /// Keyword-only argument count (`co_kwonlyargcount`).
    pub kwonlyargcount: u32,
    /// Fast-local variable count derived from `co_localspluskinds` (`co_nlocals`).
    pub nlocals: u32,
    /// Compiler-reported maximum evaluation stack depth (`co_stacksize`).
    pub stacksize: u32,
    /// Code object flags bitmask (`co_flags`).
    pub flags: u32,
    /// First source line number (`co_firstlineno`).
    pub firstlineno: u32,
    /// Raw bytecode slice (`co_code`).
    pub code: &'a [u8],
    /// Raw compact exception handler table (`co_exceptiontable`).
    pub exceptiontable: &'a [u8],
    /// Raw source location table (`co_linetable`).
    pub linetable: &'a [u8],
    /// Source filename (`co_filename`).
    pub filename: &'a str,
    /// Function, class, or module name (`co_name`).
    pub name: &'a str,
    /// Qualified name (`co_qualname`).
    pub qualname: &'a str,
}

impl<'a> CodeObject<'a> {
    /// Borrow the bytecode and side tables as a [`crate::metadata::CodeObject`].
    #[cfg(feature = "relocate")]
    #[inline]
    pub const fn as_metadata(&self) -> crate::metadata::CodeObject<'a> {
        crate::metadata::CodeObject {
            profile: self.profile,
            code: self.code,
            exceptions: Some(self.exceptiontable),
            locations: Some(self.linetable),
            first_line: self.firstlineno,
        }
    }
}

/// Parsed PEP 552 `.pyc` file and its resolved marshal v4 reference table.
#[derive(Debug)]
pub struct Pyc<'a, 'r> {
    header: PycHeader,
    marshal: &'a [u8],
    refs: &'r [RefEntry],
    ref_count: usize,
}

/// Parse only the 16-byte PEP 552 header of a `.pyc` file.
///
/// Maps magic `3495` (`a70d0d0a`) to [`PY311`] and magic `3531` (`cb0d0d0a`)
/// to [`PY312`]. Unknown magic bytes return [`Error::Unsupported`], truncated
/// headers return [`Error::Truncated`], and reserved bitfield bits return
/// [`Error::Invalid`].
pub fn parse_header(bytes: &[u8]) -> Result<PycHeader> {
    require(bytes, HEADER_LEN, true)?;
    let magic: [u8; 4] = bytes[0..4].try_into().expect("header length checked");
    let profile = match magic {
        MAGIC_PY311_BYTES => PY311,
        MAGIC_PY312_BYTES => PY312,
        _ => return Err(Error::Unsupported),
    };
    let flags = u32::from_le_bytes(bytes[4..8].try_into().expect("header length checked"));
    if flags & !3 != 0 {
        return Err(Error::Invalid);
    }
    let validation = if flags & 1 == 0 {
        if flags & 2 != 0 {
            return Err(Error::Invalid);
        }
        PycValidation::Timestamp {
            mtime: u32::from_le_bytes(bytes[8..12].try_into().expect("header length checked")),
            source_size: u32::from_le_bytes(
                bytes[12..16].try_into().expect("header length checked"),
            ),
        }
    } else {
        PycValidation::Hash {
            check_source: flags & 2 != 0,
            source_hash: bytes[8..16].try_into().expect("header length checked"),
        }
    };
    Ok(PycHeader {
        profile,
        magic,
        flags,
        validation,
    })
}

/// Parse a PEP 552 `.pyc` file and validate its entire marshal v4 payload
/// using caller-supplied `refs` storage.
///
/// Returns [`Error::Scratch`] if `refs` is too small to hold every `FLAG_REF`
/// entry in the stream. The root object must be a `TYPE_CODE` record.
pub fn parse<'a, 'r>(bytes: &'a [u8], refs: &'r mut [RefEntry]) -> Result<Pyc<'a, 'r>> {
    let header = parse_header(bytes)?;
    let marshal = &bytes[HEADER_LEN..];
    if marshal.len() > u32::MAX as usize {
        return Err(Error::Range);
    }
    refs.fill(RefEntry::default());
    let mut reader = Validator {
        data: marshal,
        pos: 0,
        refs,
        ref_count: 0,
        profile: header.profile,
    };
    let root_kind = reader.read_object(0)?;
    if root_kind != REF_CODE {
        return Err(Error::Invalid);
    }
    if reader.pos != marshal.len() {
        return Err(Error::Invalid);
    }
    let ref_count = reader.ref_count;
    Ok(Pyc {
        header,
        marshal,
        refs,
        ref_count,
    })
}

impl<'a, 'r> Pyc<'a, 'r> {
    /// Return the parsed PEP 552 header.
    #[inline]
    pub const fn header(&self) -> PycHeader {
        self.header
    }

    /// Return the number of marshal v4 reference entries populated during parsing.
    #[inline]
    pub const fn ref_count(&self) -> usize {
        self.ref_count
    }

    /// Decode and return the top-level module [`CodeObject`].
    pub fn root(&self) -> Result<CodeObject<'a>> {
        let mut cursor = Decoder {
            data: self.marshal,
            pos: 0,
            refs: &self.refs[..self.ref_count],
            profile: self.header.profile,
        };
        cursor.read_code_object()
    }

    /// Visit the root [`CodeObject`] and every nested [`CodeObject`] definition
    /// in marshal stream pre-order without heap allocation.
    ///
    /// Returns the total number of code objects visited.
    pub fn visit_codes(
        &self,
        mut visit: impl FnMut(CodeObject<'a>) -> Result<()>,
    ) -> Result<usize> {
        let mut cursor = Decoder {
            data: self.marshal,
            pos: 0,
            refs: &self.refs[..self.ref_count],
            profile: self.header.profile,
        };
        let mut count = 0usize;
        cursor.visit_object(0, &mut count, &mut visit)?;
        Ok(count)
    }
}

struct Validator<'a, 'r> {
    data: &'a [u8],
    pos: usize,
    refs: &'r mut [RefEntry],
    ref_count: usize,
    profile: Profile,
}

impl<'a, 'r> Validator<'a, 'r> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.pos.checked_add(n).ok_or(Error::Overflow)?;
        if end > self.data.len() {
            return Err(Error::Truncated);
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn read_i32(&mut self) -> Result<i32> {
        let raw: [u8; 4] = self.take(4)?.try_into().expect("slice length checked");
        Ok(i32::from_le_bytes(raw))
    }

    fn read_nonneg_i32(&mut self) -> Result<u32> {
        let v = self.read_i32()?;
        if v < 0 {
            return Err(Error::Invalid);
        }
        Ok(v as u32)
    }

    fn reserve_ref(&mut self, flag: bool) -> Result<Option<usize>> {
        if !flag {
            return Ok(None);
        }
        let idx = self.ref_count;
        let next = idx.checked_add(1).ok_or(Error::Overflow)?;
        if idx >= self.refs.len() {
            return Err(Error::Scratch(next));
        }
        self.refs[idx] = RefEntry {
            start: 0,
            end: 0,
            kind: REF_EMPTY,
        };
        self.ref_count = next;
        Ok(Some(idx))
    }

    fn fill_ref(&mut self, slot: Option<usize>, entry: RefEntry) {
        if let Some(idx) = slot {
            self.refs[idx] = entry;
        }
    }

    fn read_bytes_payload(&mut self, len: usize) -> Result<(u32, u32)> {
        let start = self.pos as u32;
        let _ = self.take(len)?;
        Ok((start, self.pos as u32))
    }

    fn read_str_payload(&mut self, len: usize, ascii_only: bool) -> Result<(u32, u32)> {
        let start = self.pos as u32;
        let slice = self.take(len)?;
        if ascii_only {
            if !slice.is_ascii() {
                return Err(Error::Invalid);
            }
        } else if core::str::from_utf8(slice).is_err() {
            return Err(Error::Invalid);
        }
        Ok((start, self.pos as u32))
    }

    fn read_tuple_items(&mut self, count: usize, depth: usize) -> Result<()> {
        for _ in 0..count {
            self.read_object(depth + 1)?;
        }
        Ok(())
    }

    fn read_code(&mut self, depth: usize) -> Result<usize> {
        let _argcount = self.read_nonneg_i32()?;
        let _posonlyargcount = self.read_nonneg_i32()?;
        let _kwonlyargcount = self.read_nonneg_i32()?;
        let _stacksize = self.read_nonneg_i32()?;
        let _flags = self.read_i32()?;

        if self.read_object(depth + 1)? != REF_BYTES {
            return Err(Error::Invalid);
        }
        if self.read_object(depth + 1)? != REF_TUPLE {
            return Err(Error::Invalid);
        }
        if self.read_object(depth + 1)? != REF_TUPLE {
            return Err(Error::Invalid);
        }
        if self.read_object(depth + 1)? != REF_TUPLE {
            return Err(Error::Invalid);
        }
        if self.read_object(depth + 1)? != REF_BYTES {
            return Err(Error::Invalid);
        }
        if self.read_object(depth + 1)? != REF_STR {
            return Err(Error::Invalid);
        }
        if self.read_object(depth + 1)? != REF_STR {
            return Err(Error::Invalid);
        }
        if self.read_object(depth + 1)? != REF_STR {
            return Err(Error::Invalid);
        }
        let _firstlineno = self.read_nonneg_i32()?;
        if self.read_object(depth + 1)? != REF_BYTES {
            return Err(Error::Invalid);
        }
        if self.read_object(depth + 1)? != REF_BYTES {
            return Err(Error::Invalid);
        }
        let _ = self.profile;
        Ok(self.pos)
    }

    fn read_object(&mut self, depth: usize) -> Result<u8> {
        if depth > MAX_DEPTH {
            return Err(Error::Range);
        }
        let obj_start = self.pos as u32;
        let raw = self.read_u8()?;
        let flag = raw & FLAG_REF != 0;
        let kind = raw & !FLAG_REF;
        if kind == b'r' {
            if flag {
                return Err(Error::Invalid);
            }
            let idx = self.read_nonneg_i32()? as usize;
            let entry = self.refs.get(idx).copied().ok_or(Error::Invalid)?;
            if entry.kind == REF_EMPTY {
                return Err(Error::Invalid);
            }
            return Ok(entry.kind);
        }
        if kind == b'0' {
            return Err(Error::Invalid);
        }
        let slot = self.reserve_ref(flag)?;
        let entry = match kind {
            b'N' | b'F' | b'T' | b'S' | b'.' => RefEntry {
                start: obj_start,
                end: self.pos as u32,
                kind: REF_OTHER,
            },
            b'i' => {
                let _ = self.read_i32()?;
                RefEntry {
                    start: obj_start,
                    end: self.pos as u32,
                    kind: REF_OTHER,
                }
            }
            b'I' | b'g' => {
                let _ = self.take(8)?;
                RefEntry {
                    start: obj_start,
                    end: self.pos as u32,
                    kind: REF_OTHER,
                }
            }
            b'y' => {
                let _ = self.take(16)?;
                RefEntry {
                    start: obj_start,
                    end: self.pos as u32,
                    kind: REF_OTHER,
                }
            }
            b'f' => {
                let len = usize::from(self.read_u8()?);
                let _ = self.take(len)?;
                RefEntry {
                    start: obj_start,
                    end: self.pos as u32,
                    kind: REF_OTHER,
                }
            }
            b'x' => {
                let rlen = usize::from(self.read_u8()?);
                let _ = self.take(rlen)?;
                let ilen = usize::from(self.read_u8()?);
                let _ = self.take(ilen)?;
                RefEntry {
                    start: obj_start,
                    end: self.pos as u32,
                    kind: REF_OTHER,
                }
            }
            b'l' => {
                let digits = self.read_i32()?.unsigned_abs() as usize;
                let byte_len = digits.checked_mul(2).ok_or(Error::Overflow)?;
                let _ = self.take(byte_len)?;
                RefEntry {
                    start: obj_start,
                    end: self.pos as u32,
                    kind: REF_OTHER,
                }
            }
            b's' => {
                let len = self.read_nonneg_i32()? as usize;
                let (start, end) = self.read_bytes_payload(len)?;
                RefEntry {
                    start,
                    end,
                    kind: REF_BYTES,
                }
            }
            b't' | b'u' => {
                let len = self.read_nonneg_i32()? as usize;
                let (start, end) = self.read_str_payload(len, false)?;
                RefEntry {
                    start,
                    end,
                    kind: REF_STR,
                }
            }
            b'a' | b'A' => {
                let len = self.read_nonneg_i32()? as usize;
                let (start, end) = self.read_str_payload(len, true)?;
                RefEntry {
                    start,
                    end,
                    kind: REF_STR,
                }
            }
            b'z' | b'Z' => {
                let len = usize::from(self.read_u8()?);
                let (start, end) = self.read_str_payload(len, true)?;
                RefEntry {
                    start,
                    end,
                    kind: REF_STR,
                }
            }
            b'(' => {
                let count = self.read_nonneg_i32()? as usize;
                self.read_tuple_items(count, depth)?;
                RefEntry {
                    start: obj_start,
                    end: self.pos as u32,
                    kind: REF_TUPLE,
                }
            }
            b')' => {
                let count = usize::from(self.read_u8()?);
                self.read_tuple_items(count, depth)?;
                RefEntry {
                    start: obj_start,
                    end: self.pos as u32,
                    kind: REF_TUPLE,
                }
            }
            b'[' | b'<' | b'>' => {
                let count = self.read_nonneg_i32()? as usize;
                self.read_tuple_items(count, depth)?;
                RefEntry {
                    start: obj_start,
                    end: self.pos as u32,
                    kind: REF_OTHER,
                }
            }
            b'{' => {
                loop {
                    let next = *self.data.get(self.pos).ok_or(Error::Truncated)?;
                    if next == b'0' {
                        self.pos += 1;
                        break;
                    }
                    self.read_object(depth + 1)?;
                    self.read_object(depth + 1)?;
                }
                RefEntry {
                    start: obj_start,
                    end: self.pos as u32,
                    kind: REF_OTHER,
                }
            }
            b'c' => {
                let body_start = self.pos as u32;
                let end = self.read_code(depth)? as u32;
                RefEntry {
                    start: body_start,
                    end,
                    kind: REF_CODE,
                }
            }
            _ => return Err(Error::Unsupported),
        };
        let out_kind = entry.kind;
        self.fill_ref(slot, entry);
        Ok(out_kind)
    }
}

struct Decoder<'a, 'r> {
    data: &'a [u8],
    pos: usize,
    refs: &'r [RefEntry],
    profile: Profile,
}

impl<'a, 'r> Decoder<'a, 'r> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.pos.checked_add(n).ok_or(Error::Overflow)?;
        if end > self.data.len() {
            return Err(Error::Truncated);
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn read_i32(&mut self) -> Result<i32> {
        let raw: [u8; 4] = self.take(4)?.try_into().expect("slice length checked");
        Ok(i32::from_le_bytes(raw))
    }

    fn read_nonneg_i32(&mut self) -> Result<u32> {
        let v = self.read_i32()?;
        if v < 0 {
            return Err(Error::Invalid);
        }
        Ok(v as u32)
    }

    fn read_bytes(&mut self) -> Result<&'a [u8]> {
        let raw = self.read_u8()?;
        let kind = raw & !FLAG_REF;
        match kind {
            b's' => {
                let len = self.read_nonneg_i32()? as usize;
                self.take(len)
            }
            b'r' => {
                let idx = self.read_nonneg_i32()? as usize;
                let entry = self.refs.get(idx).copied().ok_or(Error::Invalid)?;
                if entry.kind != REF_BYTES {
                    return Err(Error::Invalid);
                }
                Ok(&self.data[entry.start as usize..entry.end as usize])
            }
            _ => Err(Error::Invalid),
        }
    }

    fn read_str(&mut self) -> Result<&'a str> {
        let raw = self.read_u8()?;
        let kind = raw & !FLAG_REF;
        let bytes = match kind {
            b't' | b'u' | b'a' | b'A' => {
                let len = self.read_nonneg_i32()? as usize;
                self.take(len)?
            }
            b'z' | b'Z' => {
                let len = usize::from(self.read_u8()?);
                self.take(len)?
            }
            b'r' => {
                let idx = self.read_nonneg_i32()? as usize;
                let entry = self.refs.get(idx).copied().ok_or(Error::Invalid)?;
                if entry.kind != REF_STR {
                    return Err(Error::Invalid);
                }
                &self.data[entry.start as usize..entry.end as usize]
            }
            _ => return Err(Error::Invalid),
        };
        core::str::from_utf8(bytes).map_err(|_| Error::Invalid)
    }

    fn skip_object(&mut self, depth: usize) -> Result<()> {
        if depth > MAX_DEPTH {
            return Err(Error::Range);
        }
        let raw = self.read_u8()?;
        let kind = raw & !FLAG_REF;
        match kind {
            b'N' | b'F' | b'T' | b'S' | b'.' => Ok(()),
            b'i' | b'r' => {
                let _ = self.take(4)?;
                Ok(())
            }
            b'I' | b'g' => {
                let _ = self.take(8)?;
                Ok(())
            }
            b'y' => {
                let _ = self.take(16)?;
                Ok(())
            }
            b'f' | b'z' | b'Z' => {
                let len = usize::from(self.read_u8()?);
                let _ = self.take(len)?;
                Ok(())
            }
            b'x' => {
                let rlen = usize::from(self.read_u8()?);
                let _ = self.take(rlen)?;
                let ilen = usize::from(self.read_u8()?);
                let _ = self.take(ilen)?;
                Ok(())
            }
            b'l' => {
                let digits = self.read_i32()?.unsigned_abs() as usize;
                let byte_len = digits.checked_mul(2).ok_or(Error::Overflow)?;
                let _ = self.take(byte_len)?;
                Ok(())
            }
            b's' | b't' | b'u' | b'a' | b'A' => {
                let len = self.read_nonneg_i32()? as usize;
                let _ = self.take(len)?;
                Ok(())
            }
            b'(' | b'[' | b'<' | b'>' => {
                let count = self.read_nonneg_i32()? as usize;
                for _ in 0..count {
                    self.skip_object(depth + 1)?;
                }
                Ok(())
            }
            b')' => {
                let count = usize::from(self.read_u8()?);
                for _ in 0..count {
                    self.skip_object(depth + 1)?;
                }
                Ok(())
            }
            b'{' => {
                loop {
                    let next = *self.data.get(self.pos).ok_or(Error::Truncated)?;
                    if next == b'0' {
                        self.pos += 1;
                        break;
                    }
                    self.skip_object(depth + 1)?;
                    self.skip_object(depth + 1)?;
                }
                Ok(())
            }
            b'c' => {
                let _ = self.take(20)?;
                for _ in 0..8 {
                    self.skip_object(depth + 1)?;
                }
                let _ = self.take(4)?;
                self.skip_object(depth + 1)?;
                self.skip_object(depth + 1)
            }
            _ => Err(Error::Invalid),
        }
    }

    fn read_code_fields(&mut self) -> Result<CodeObject<'a>> {
        let argcount = self.read_nonneg_i32()?;
        let posonlyargcount = self.read_nonneg_i32()?;
        let kwonlyargcount = self.read_nonneg_i32()?;
        let stacksize = self.read_nonneg_i32()?;
        let flags = self.read_i32()? as u32;
        let code = self.read_bytes()?;
        self.skip_object(0)?; // co_consts
        self.skip_object(0)?; // co_names
        self.skip_object(0)?; // co_localsplusnames
        let localspluskinds = self.read_bytes()?;
        let nlocals = localspluskinds
            .iter()
            .filter(|&&b| b & CO_FAST_LOCAL != 0)
            .count() as u32;
        let filename = self.read_str()?;
        let name = self.read_str()?;
        let qualname = self.read_str()?;
        let firstlineno = self.read_nonneg_i32()?;
        let linetable = self.read_bytes()?;
        let exceptiontable = self.read_bytes()?;
        Ok(CodeObject {
            profile: self.profile,
            argcount,
            posonlyargcount,
            kwonlyargcount,
            nlocals,
            stacksize,
            flags,
            firstlineno,
            code,
            exceptiontable,
            linetable,
            filename,
            name,
            qualname,
        })
    }

    fn read_code_object(&mut self) -> Result<CodeObject<'a>> {
        let raw = self.read_u8()?;
        if raw & !FLAG_REF != b'c' {
            return Err(Error::Invalid);
        }
        self.read_code_fields()
    }

    fn visit_object(
        &mut self,
        depth: usize,
        count: &mut usize,
        visit: &mut impl FnMut(CodeObject<'a>) -> Result<()>,
    ) -> Result<()> {
        if depth > MAX_DEPTH {
            return Err(Error::Range);
        }
        let raw = self.read_u8()?;
        let kind = raw & !FLAG_REF;
        match kind {
            b'c' => {
                let body_start = self.pos;
                let code_obj = self.read_code_fields()?;
                *count += 1;
                visit(code_obj)?;
                let body_end = self.pos;
                // Re-read only co_consts in stream order to visit nested code definitions.
                self.pos = body_start + 20;
                self.skip_object(depth + 1)?; // co_code
                self.visit_object(depth + 1, count, visit)?; // co_consts
                self.pos = body_end;
                Ok(())
            }
            b'(' | b'[' | b'<' | b'>' => {
                let items = self.read_nonneg_i32()? as usize;
                for _ in 0..items {
                    self.visit_object(depth + 1, count, visit)?;
                }
                Ok(())
            }
            b')' => {
                let items = usize::from(self.read_u8()?);
                for _ in 0..items {
                    self.visit_object(depth + 1, count, visit)?;
                }
                Ok(())
            }
            b'{' => {
                loop {
                    let next = *self.data.get(self.pos).ok_or(Error::Truncated)?;
                    if next == b'0' {
                        self.pos += 1;
                        break;
                    }
                    self.visit_object(depth + 1, count, visit)?;
                    self.visit_object(depth + 1, count, visit)?;
                }
                Ok(())
            }
            _ => {
                self.pos -= 1;
                self.skip_object(depth)
            }
        }
    }
}
