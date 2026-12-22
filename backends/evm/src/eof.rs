//! Zero-heap EOF v1 container parser and validator (EIP-3540, EIP-4200,
//! EIP-4750, and EIP-5450).
//!
//! Parsing borrows all section slices directly from the input buffer.
//! Validation uses caller-supplied `u16` scratch storage with zero allocation.

use crate::{Fork, opcode};
use varcha_core::Error;

/// First two bytes of every EOF container (`0xEF, 0x00`).
pub const MAGIC: [u8; 2] = [0xef, 0x00];
/// Supported EOF container version (`1`).
pub const VERSION: u8 = 0x01;
/// Section kind byte for the type section.
pub const KIND_TYPE: u8 = 0x01;
/// Section kind byte for the code section header.
pub const KIND_CODE: u8 = 0x02;
/// Section kind byte for the optional container section header.
pub const KIND_CONTAINER: u8 = 0x03;
/// Section kind byte for the data section header.
pub const KIND_DATA: u8 = 0x04;
/// Header terminator byte (`0x00`).
pub const TERMINATOR: u8 = 0x00;

/// Type-section `outputs` sentinel marking a non-returning function (EIP-4750).
pub const NON_RETURNING_FUNCTION: u8 = 0x80;
/// Maximum allowed `inputs` or returning `outputs` count in a type entry.
pub const MAX_TYPE_IO: u8 = 127;
/// Maximum allowed operand stack height inside an EOF code section (EIP-5450).
pub const MAX_STACK_HEIGHT: u16 = 1023;
/// Maximum number of code sections in an EOF v1 container.
pub const MAX_CODE_SECTIONS: usize = 1024;
/// Maximum number of subcontainer sections in an EOF v1 container.
pub const MAX_CONTAINER_SECTIONS: usize = 256;

/// EOF opcode `RJUMP` (EIP-4200).
pub const OP_RJUMP: u8 = 0xe0;
/// EOF opcode `RJUMPI` (EIP-4200).
pub const OP_RJUMPI: u8 = 0xe1;
/// EOF opcode `RJUMPV` (EIP-4200).
pub const OP_RJUMPV: u8 = 0xe2;
/// EOF opcode `CALLF` (EIP-4750).
pub const OP_CALLF: u8 = 0xe3;
/// EOF opcode `RETF` (EIP-4750).
pub const OP_RETF: u8 = 0xe4;
/// EOF opcode `JUMPF` (EIP-4750).
pub const OP_JUMPF: u8 = 0xe5;

const UNVISITED: u16 = u16::MAX;
const HEIGHT_MASK: u16 = 0x03ff;
const DONE_BIT: u16 = 0x4000;
const BOUNDARY_BIT: u16 = 0x8000;

/// Errors returned while parsing or validating an EOF v1 container.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EofError {
    /// Input ended before the header or declared section body completed.
    Truncated,
    /// Bytes remain past the end declared by the header.
    TrailingBytes,
    /// First two bytes are not [`MAGIC`].
    BadMagic,
    /// Container version byte is not [`VERSION`].
    BadVersion(u8),
    /// Header section kind is missing, duplicated, unknown, or out of order.
    BadSectionOrder,
    /// Type section size is zero, not a multiple of 4, or exceeds `4 * MAX_CODE_SECTIONS`.
    BadTypesSize,
    /// Code section count is zero, exceeds [`MAX_CODE_SECTIONS`], or mismatches the type section.
    BadCodeCount,
    /// A code section declares size zero.
    ZeroCodeSize,
    /// Container section count is zero or exceeds [`MAX_CONTAINER_SECTIONS`].
    BadContainerCount,
    /// A subcontainer section declares size zero.
    ZeroContainerSize,
    /// A type entry violates EIP-4750 bounds (`inputs`, `outputs`, or `max_stack_height`).
    BadTypeEntry(usize),
    /// Section 0 does not have `inputs == 0` and `outputs == NON_RETURNING_FUNCTION`.
    BadFirstSectionType,
    /// Caller-supplied `u16` scratch slice is shorter than the reported length.
    ScratchTooSmall(usize),
    /// An instruction opcode is unassigned or disallowed in EOF v1 code sections.
    InvalidOpcode(u8),
    /// An instruction immediate extends past the end of its code section.
    TruncatedImmediate(usize),
    /// Code execution can fall off the end of a code section without a terminator.
    MissingTerminator(usize),
    /// An `RJUMP`, `RJUMPI`, or `RJUMPV` target is out of bounds or mid-instruction.
    BadRelativeJump(usize),
    /// `CALLF` targets an invalid section index or a non-returning section.
    BadCallfTarget(usize),
    /// `JUMPF` targets an invalid section index or mismatches returning semantics.
    BadJumpfTarget(usize),
    /// `RETF` appears in a non-returning section.
    InvalidReturn(usize),
    /// Stack height dropped below the instruction or call requirement.
    StackUnderflow(usize),
    /// Stack height exceeded [`MAX_STACK_HEIGHT`].
    StackOverflow(usize),
    /// Incoming edges disagreed on stack height, or `RETF`/`JUMPF` exited at the wrong height.
    StackHeightMismatch(usize),
    /// Observed peak stack height differs from the section's declared `max_stack_height`.
    MaxStackHeightMismatch(usize),
    /// At least one decoded instruction in a code section is unreachable from PC `0`.
    UnreachableCode(usize),
}

impl core::fmt::Display for EofError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Truncated => f.write_str("truncated EOF container"),
            Self::TrailingBytes => f.write_str("trailing bytes after EOF container"),
            Self::BadMagic => f.write_str("invalid EOF magic"),
            Self::BadVersion(v) => write!(f, "unsupported EOF version {v}"),
            Self::BadSectionOrder => f.write_str("invalid EOF section kind or order"),
            Self::BadTypesSize => f.write_str("invalid EOF type section size"),
            Self::BadCodeCount => f.write_str("invalid EOF code section count"),
            Self::ZeroCodeSize => f.write_str("empty EOF code section"),
            Self::BadContainerCount => f.write_str("invalid EOF container section count"),
            Self::ZeroContainerSize => f.write_str("empty EOF subcontainer section"),
            Self::BadTypeEntry(i) => write!(f, "invalid EOF type entry {i}"),
            Self::BadFirstSectionType => f.write_str("EOF section 0 must be 0 -> non-returning"),
            Self::ScratchTooSmall(n) => {
                write!(f, "EOF validation requires {n} u16 scratch entries")
            }
            Self::InvalidOpcode(b) => write!(f, "disallowed EOF opcode 0x{b:02x}"),
            Self::TruncatedImmediate(pc) => write!(f, "truncated EOF immediate at pc {pc}"),
            Self::MissingTerminator(s) => write!(f, "EOF section {s} lacks a terminator"),
            Self::BadRelativeJump(pc) => write!(f, "invalid EOF relative jump at pc {pc}"),
            Self::BadCallfTarget(pc) => write!(f, "invalid EOF CALLF target at pc {pc}"),
            Self::BadJumpfTarget(pc) => write!(f, "invalid EOF JUMPF target at pc {pc}"),
            Self::InvalidReturn(pc) => write!(f, "RETF in non-returning section at pc {pc}"),
            Self::StackUnderflow(pc) => write!(f, "EOF stack underflow at pc {pc}"),
            Self::StackOverflow(pc) => write!(f, "EOF stack overflow at pc {pc}"),
            Self::StackHeightMismatch(pc) => write!(f, "EOF stack height mismatch at pc {pc}"),
            Self::MaxStackHeightMismatch(s) => {
                write!(f, "EOF section {s} max_stack_height mismatch")
            }
            Self::UnreachableCode(pc) => write!(f, "unreachable EOF instruction at pc {pc}"),
        }
    }
}

impl core::error::Error for EofError {}

impl From<EofError> for Error {
    fn from(err: EofError) -> Self {
        match err {
            EofError::Truncated | EofError::TruncatedImmediate(_) => Self::Truncated,
            EofError::BadVersion(_) => Self::Unsupported,
            EofError::ScratchTooSmall(n) => Self::Scratch(n),
            EofError::BadRelativeJump(_)
            | EofError::BadCallfTarget(_)
            | EofError::BadJumpfTarget(_) => Self::Range,
            _ => Self::Invalid,
        }
    }
}

/// Decoded 4-byte entry from an EOF v1 type section (EIP-4750).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TypeSection {
    /// Number of stack items consumed on entry (`0..=127`).
    pub inputs: u8,
    /// Number of stack items returned (`0..=127`), or [`NON_RETURNING_FUNCTION`].
    pub outputs: u8,
    /// Declared maximum stack height reached within the function (`<= 1023`).
    pub max_stack_height: u16,
}

impl TypeSection {
    /// Return `true` when [`Self::outputs`] equals [`NON_RETURNING_FUNCTION`].
    #[inline]
    pub const fn is_non_returning(self) -> bool {
        self.outputs == NON_RETURNING_FUNCTION
    }
}

/// Parsed EOF v1 container borrowing section slices directly from the input.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EofContainer<'a> {
    bytes: &'a [u8],
    types_offset: usize,
    types_len: usize,
    code_sizes_offset: usize,
    code_count: usize,
    code_body_offset: usize,
    container_sizes_offset: usize,
    container_count: usize,
    container_body_offset: usize,
    data_offset: usize,
    data_len: usize,
}

fn read_u16_be(bytes: &[u8], offset: usize) -> core::result::Result<u16, EofError> {
    let slice = bytes.get(offset..offset + 2).ok_or(EofError::Truncated)?;
    Ok(u16::from_be_bytes([slice[0], slice[1]]))
}

/// Parse an EOF v1 container header and body boundaries with zero allocation.
///
/// Validates EIP-3540 structure (magic, version, section ordering, non-zero
/// sizes, matching counts, and exact total length). Call [`validate_eof`] to
/// verify EIP-3670/4200/4750/5450 code-section rules.
pub fn parse_eof(bytes: &[u8]) -> core::result::Result<EofContainer<'_>, EofError> {
    if bytes.len() < 3 {
        return Err(EofError::Truncated);
    }
    if bytes[0..2] != MAGIC {
        return Err(EofError::BadMagic);
    }
    if bytes[2] != VERSION {
        return Err(EofError::BadVersion(bytes[2]));
    }

    let mut pos = 3usize;
    let kind_type = *bytes.get(pos).ok_or(EofError::Truncated)?;
    if kind_type != KIND_TYPE {
        return Err(EofError::BadSectionOrder);
    }
    pos += 1;
    let types_len = usize::from(read_u16_be(bytes, pos)?);
    pos += 2;
    if types_len == 0 || !types_len.is_multiple_of(4) || types_len > 4 * MAX_CODE_SECTIONS {
        return Err(EofError::BadTypesSize);
    }

    let kind_code = *bytes.get(pos).ok_or(EofError::Truncated)?;
    if kind_code != KIND_CODE {
        return Err(EofError::BadSectionOrder);
    }
    pos += 1;
    let code_count = usize::from(read_u16_be(bytes, pos)?);
    pos += 2;
    if code_count == 0 || code_count > MAX_CODE_SECTIONS || code_count != types_len / 4 {
        return Err(EofError::BadCodeCount);
    }
    let code_sizes_offset = pos;
    let mut code_total = 0usize;
    for _ in 0..code_count {
        let size = usize::from(read_u16_be(bytes, pos)?);
        if size == 0 {
            return Err(EofError::ZeroCodeSize);
        }
        code_total = code_total.checked_add(size).ok_or(EofError::Truncated)?;
        pos += 2;
    }

    let mut next_kind = *bytes.get(pos).ok_or(EofError::Truncated)?;
    let (container_sizes_offset, container_count, container_total) = if next_kind == KIND_CONTAINER
    {
        pos += 1;
        let count = usize::from(read_u16_be(bytes, pos)?);
        pos += 2;
        if count == 0 || count > MAX_CONTAINER_SECTIONS {
            return Err(EofError::BadContainerCount);
        }
        let sizes_off = pos;
        let mut total = 0usize;
        for _ in 0..count {
            let size = usize::from(read_u16_be(bytes, pos)?);
            if size == 0 {
                return Err(EofError::ZeroContainerSize);
            }
            total = total.checked_add(size).ok_or(EofError::Truncated)?;
            pos += 2;
        }
        next_kind = *bytes.get(pos).ok_or(EofError::Truncated)?;
        (sizes_off, count, total)
    } else {
        (0, 0, 0)
    };

    if next_kind != KIND_DATA {
        return Err(EofError::BadSectionOrder);
    }
    pos += 1;
    let data_len = usize::from(read_u16_be(bytes, pos)?);
    pos += 2;

    let terminator = *bytes.get(pos).ok_or(EofError::Truncated)?;
    if terminator != TERMINATOR {
        return Err(EofError::BadSectionOrder);
    }
    pos += 1;

    let types_offset = pos;
    let code_body_offset = types_offset
        .checked_add(types_len)
        .ok_or(EofError::Truncated)?;
    let container_body_offset = code_body_offset
        .checked_add(code_total)
        .ok_or(EofError::Truncated)?;
    let data_offset = container_body_offset
        .checked_add(container_total)
        .ok_or(EofError::Truncated)?;
    let total_len = data_offset
        .checked_add(data_len)
        .ok_or(EofError::Truncated)?;

    if bytes.len() < total_len {
        return Err(EofError::Truncated);
    }
    if bytes.len() > total_len {
        return Err(EofError::TrailingBytes);
    }

    Ok(EofContainer {
        bytes,
        types_offset,
        types_len,
        code_sizes_offset,
        code_count,
        code_body_offset,
        container_sizes_offset,
        container_count,
        container_body_offset,
        data_offset,
        data_len,
    })
}

impl<'a> EofContainer<'a> {
    /// Return the raw container bytes.
    #[inline]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// Return the number of code sections (equal to the number of type entries).
    #[inline]
    pub const fn code_count(&self) -> usize {
        self.code_count
    }

    /// Return the number of embedded subcontainer sections.
    #[inline]
    pub const fn container_count(&self) -> usize {
        self.container_count
    }

    /// Return the raw type-section bytes (`code_count() * 4` bytes).
    #[inline]
    pub fn types_bytes(&self) -> &'a [u8] {
        &self.bytes[self.types_offset..self.types_offset + self.types_len]
    }

    /// Return type entry `index`, or `None` if out of range.
    pub fn type_entry(&self, index: usize) -> Option<TypeSection> {
        if index >= self.code_count {
            return None;
        }
        let off = self.types_offset + index * 4;
        Some(TypeSection {
            inputs: self.bytes[off],
            outputs: self.bytes[off + 1],
            max_stack_height: u16::from_be_bytes([self.bytes[off + 2], self.bytes[off + 3]]),
        })
    }

    /// Iterate over every [`TypeSection`] entry in order.
    pub fn types(&self) -> impl ExactSizeIterator<Item = TypeSection> + '_ {
        (0..self.code_count).map(move |i| self.type_entry(i).unwrap())
    }

    /// Return the size in bytes of code section `index`.
    pub fn code_size(&self, index: usize) -> Option<usize> {
        if index >= self.code_count {
            return None;
        }
        let off = self.code_sizes_offset + index * 2;
        Some(usize::from(u16::from_be_bytes([
            self.bytes[off],
            self.bytes[off + 1],
        ])))
    }

    /// Return code section `index`, or `None` if out of range.
    pub fn code_section(&self, index: usize) -> Option<&'a [u8]> {
        if index >= self.code_count {
            return None;
        }
        let mut off = self.code_body_offset;
        for i in 0..index {
            off += self.code_size(i)?;
        }
        let len = self.code_size(index)?;
        Some(&self.bytes[off..off + len])
    }

    /// Return embedded subcontainer `index`, or `None` if out of range.
    pub fn container_section(&self, index: usize) -> Option<&'a [u8]> {
        if index >= self.container_count {
            return None;
        }
        let mut off = self.container_body_offset;
        for i in 0..index {
            let s_off = self.container_sizes_offset + i * 2;
            off += usize::from(u16::from_be_bytes([
                self.bytes[s_off],
                self.bytes[s_off + 1],
            ]));
        }
        let s_off = self.container_sizes_offset + index * 2;
        let len = usize::from(u16::from_be_bytes([
            self.bytes[s_off],
            self.bytes[s_off + 1],
        ]));
        Some(&self.bytes[off..off + len])
    }

    /// Return the data section slice.
    #[inline]
    pub fn data_section(&self) -> &'a [u8] {
        &self.bytes[self.data_offset..self.data_offset + self.data_len]
    }
}

/// Return the minimum `u16` scratch length required by [`validate_eof`].
pub fn scratch_len(container: &EofContainer<'_>) -> usize {
    let mut max_code = 0usize;
    for i in 0..container.code_count() {
        if let Some(sz) = container.code_size(i) {
            max_code = max_code.max(sz);
        }
    }
    max_code * 2
}

fn is_banned_legacy(byte: u8) -> bool {
    matches!(
        byte,
        0x38 | 0x39
            | 0x3b
            | 0x3c
            | 0x3f
            | 0x56
            | 0x57
            | 0x58
            | 0x5a
            | 0xf0
            | 0xf1
            | 0xf2
            | 0xf4
            | 0xf5
            | 0xfa
            | 0xff
    )
}

fn inst_len(code: &[u8], pc: usize) -> core::result::Result<usize, EofError> {
    let byte = code[pc];
    let len = match byte {
        0x60..=0x7f => 2 + usize::from(byte - 0x60),
        OP_RJUMP | OP_RJUMPI | OP_CALLF | OP_JUMPF => 3,
        OP_RJUMPV => {
            let max_index = *code.get(pc + 1).ok_or(EofError::TruncatedImmediate(pc))?;
            2 + (usize::from(max_index) + 1) * 2
        }
        OP_RETF => 1,
        _ => {
            if is_banned_legacy(byte) || opcode(byte, Fork::Osaka).is_none() {
                return Err(EofError::InvalidOpcode(byte));
            }
            1
        }
    };
    if pc + len > code.len() {
        return Err(EofError::TruncatedImmediate(pc));
    }
    Ok(len)
}

fn resolve_rel(
    next_pc: usize,
    raw: &[u8],
    section_len: usize,
    src_pc: usize,
) -> core::result::Result<usize, EofError> {
    let rel = i16::from_be_bytes([raw[0], raw[1]]);
    let target = (next_pc as isize)
        .checked_add(isize::from(rel))
        .ok_or(EofError::BadRelativeJump(src_pc))?;
    if target < 0 || target as usize >= section_len {
        return Err(EofError::BadRelativeJump(src_pc));
    }
    Ok(target as usize)
}

fn push_height(
    min_h: &mut [u16],
    max_h: &mut [u16],
    target: usize,
    height: u16,
    src_pc: usize,
) -> core::result::Result<bool, EofError> {
    if target >= min_h.len() || (max_h[target] & BOUNDARY_BIT) == 0 {
        return Err(EofError::BadRelativeJump(src_pc));
    }
    if min_h[target] == UNVISITED {
        min_h[target] = height;
        max_h[target] = (max_h[target] & (BOUNDARY_BIT | DONE_BIT)) | height;
        return Ok(true);
    }
    let cur = max_h[target] & HEIGHT_MASK;
    if min_h[target] != height || cur != height {
        return Err(EofError::StackHeightMismatch(target));
    }
    Ok(false)
}

/// Validate every code section and type entry in `container` according to
/// EIP-3670 (opcode subset), EIP-4200 (relative jumps), EIP-4750 (function
/// calls/returns), and EIP-5450 (stack height verification).
///
/// Subcontainer bytes are exposed via [`EofContainer::container_section`] so
/// callers can invoke [`parse_eof`] and [`validate_eof`] iteratively with
/// bounded stack depth.
///
/// Requires `scratch.len() >= scratch_len(container)`.
pub fn validate_eof(
    container: &EofContainer<'_>,
    scratch: &mut [u16],
) -> core::result::Result<(), EofError> {
    let needed = scratch_len(container);
    if scratch.len() < needed {
        return Err(EofError::ScratchTooSmall(needed));
    }

    // Validate type entries (EIP-4750).
    for i in 0..container.code_count() {
        let ty = container.type_entry(i).ok_or(EofError::BadTypeEntry(i))?;
        if ty.inputs > MAX_TYPE_IO
            || (ty.outputs > MAX_TYPE_IO && ty.outputs != NON_RETURNING_FUNCTION)
            || ty.max_stack_height > MAX_STACK_HEIGHT
            || u16::from(ty.inputs) > ty.max_stack_height
        {
            return Err(EofError::BadTypeEntry(i));
        }
    }
    let first = container
        .type_entry(0)
        .ok_or(EofError::BadFirstSectionType)?;
    if first.inputs != 0 || first.outputs != NON_RETURNING_FUNCTION {
        return Err(EofError::BadFirstSectionType);
    }

    // Validate each code section.
    for sec_idx in 0..container.code_count() {
        let code = container.code_section(sec_idx).unwrap();
        let sec_ty = container.type_entry(sec_idx).unwrap();
        let n = code.len();
        let (min_h, rest) = scratch.split_at_mut(n);
        let max_h = &mut rest[..n];
        min_h.fill(UNVISITED);
        max_h.fill(0);

        // Pass 1: opcode validity, immediate bounds, and instruction boundaries.
        let mut pc = 0usize;
        while pc < n {
            max_h[pc] |= BOUNDARY_BIT;
            let len = inst_len(code, pc)?;
            pc += len;
        }

        // Pass 2: EIP-4200/4750/5450 control-flow & stack validation.
        min_h[0] = u16::from(sec_ty.inputs);
        max_h[0] = BOUNDARY_BIT | u16::from(sec_ty.inputs);
        let mut observed_max = u16::from(sec_ty.inputs);

        loop {
            let mut progress = false;
            let mut cur = 0usize;
            while cur < n {
                if (max_h[cur] & BOUNDARY_BIT) == 0 {
                    cur += 1;
                    continue;
                }
                let len = inst_len(code, cur)?;
                if min_h[cur] != UNVISITED && (max_h[cur] & DONE_BIT) == 0 {
                    max_h[cur] |= DONE_BIT;
                    progress = true;
                    let h = min_h[cur];
                    let next_pc = cur + len;
                    let byte = code[cur];
                    match byte {
                        OP_RJUMP => {
                            let target = resolve_rel(next_pc, &code[cur + 1..cur + 3], n, cur)?;
                            push_height(min_h, max_h, target, h, cur)?;
                        }
                        OP_RJUMPI => {
                            if h < 1 {
                                return Err(EofError::StackUnderflow(cur));
                            }
                            let target = resolve_rel(next_pc, &code[cur + 1..cur + 3], n, cur)?;
                            let nh = h - 1;
                            push_height(min_h, max_h, target, nh, cur)?;
                            if next_pc >= n {
                                return Err(EofError::MissingTerminator(sec_idx));
                            }
                            push_height(min_h, max_h, next_pc, nh, cur)?;
                        }
                        OP_RJUMPV => {
                            if h < 1 {
                                return Err(EofError::StackUnderflow(cur));
                            }
                            let count = usize::from(code[cur + 1]) + 1;
                            let nh = h - 1;
                            for arm in 0..count {
                                let off = cur + 2 + arm * 2;
                                let target = resolve_rel(next_pc, &code[off..off + 2], n, cur)?;
                                push_height(min_h, max_h, target, nh, cur)?;
                            }
                            if next_pc >= n {
                                return Err(EofError::MissingTerminator(sec_idx));
                            }
                            push_height(min_h, max_h, next_pc, nh, cur)?;
                        }
                        OP_CALLF => {
                            let tgt =
                                usize::from(u16::from_be_bytes([code[cur + 1], code[cur + 2]]));
                            let Some(tgt_ty) = container.type_entry(tgt) else {
                                return Err(EofError::BadCallfTarget(cur));
                            };
                            if tgt_ty.is_non_returning() {
                                return Err(EofError::BadCallfTarget(cur));
                            }
                            if h < u16::from(tgt_ty.inputs) {
                                return Err(EofError::StackUnderflow(cur));
                            }
                            let peak = u32::from(h - u16::from(tgt_ty.inputs))
                                + u32::from(tgt_ty.max_stack_height);
                            if peak > u32::from(MAX_STACK_HEIGHT) {
                                return Err(EofError::StackOverflow(cur));
                            }
                            observed_max = observed_max.max(peak as u16);
                            let nh = h - u16::from(tgt_ty.inputs) + u16::from(tgt_ty.outputs);
                            if nh > MAX_STACK_HEIGHT {
                                return Err(EofError::StackOverflow(cur));
                            }
                            observed_max = observed_max.max(nh);
                            if next_pc >= n {
                                return Err(EofError::MissingTerminator(sec_idx));
                            }
                            push_height(min_h, max_h, next_pc, nh, cur)?;
                        }
                        OP_RETF => {
                            if sec_ty.is_non_returning() {
                                return Err(EofError::InvalidReturn(cur));
                            }
                            if h != u16::from(sec_ty.outputs) {
                                return Err(EofError::StackHeightMismatch(cur));
                            }
                        }
                        OP_JUMPF => {
                            let tgt =
                                usize::from(u16::from_be_bytes([code[cur + 1], code[cur + 2]]));
                            let Some(tgt_ty) = container.type_entry(tgt) else {
                                return Err(EofError::BadJumpfTarget(cur));
                            };
                            if h < u16::from(tgt_ty.inputs) {
                                return Err(EofError::StackUnderflow(cur));
                            }
                            let peak = u32::from(h - u16::from(tgt_ty.inputs))
                                + u32::from(tgt_ty.max_stack_height);
                            if peak > u32::from(MAX_STACK_HEIGHT) {
                                return Err(EofError::StackOverflow(cur));
                            }
                            observed_max = observed_max.max(peak as u16);
                            if tgt_ty.is_non_returning() {
                                if !sec_ty.is_non_returning() {
                                    return Err(EofError::BadJumpfTarget(cur));
                                }
                            } else {
                                if sec_ty.is_non_returning() || tgt_ty.outputs > sec_ty.outputs {
                                    return Err(EofError::BadJumpfTarget(cur));
                                }
                                let expected = u16::from(sec_ty.outputs)
                                    - u16::from(tgt_ty.outputs)
                                    + u16::from(tgt_ty.inputs);
                                if h != expected {
                                    return Err(EofError::StackHeightMismatch(cur));
                                }
                            }
                        }
                        0x00 | 0xf3 | 0xfd | 0xfe => {
                            let op = opcode(byte, Fork::Osaka).unwrap();
                            if h < u16::from(op.depth) {
                                return Err(EofError::StackUnderflow(cur));
                            }
                        }
                        _ => {
                            let op = opcode(byte, Fork::Osaka).unwrap();
                            if h < u16::from(op.depth) {
                                return Err(EofError::StackUnderflow(cur));
                            }
                            let nh = u32::from(h) + u32::from(op.push) - u32::from(op.pop);
                            if nh > u32::from(MAX_STACK_HEIGHT) {
                                return Err(EofError::StackOverflow(cur));
                            }
                            let nh = nh as u16;
                            observed_max = observed_max.max(nh);
                            if next_pc >= n {
                                return Err(EofError::MissingTerminator(sec_idx));
                            }
                            push_height(min_h, max_h, next_pc, nh, cur)?;
                        }
                    }
                }
                cur += len;
            }
            if !progress {
                break;
            }
        }

        // Pass 3: reject unreachable instructions and verify declared max stack height.
        let mut cur = 0usize;
        while cur < n {
            if (max_h[cur] & BOUNDARY_BIT) != 0 && min_h[cur] == UNVISITED {
                return Err(EofError::UnreachableCode(cur));
            }
            cur += inst_len(code, cur)?;
        }
        if observed_max != sec_ty.max_stack_height {
            return Err(EofError::MaxStackHeightMismatch(sec_idx));
        }
    }
    Ok(())
}
