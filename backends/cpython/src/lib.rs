#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]
//! CPython 3.11.9 and 3.12.10 baseline and adaptive wordcode. Positions and branch targets use bytes.
#[cfg(feature = "format")]
use varcha_core::Syntax;
use varcha_core::{Error, Flow, Instruction, Operand, Profile, Result, State, Target, require};
/// CPython 3.11.9 baseline bytecode profile (`mode` 311, zero options).
pub const PY311: Profile = Profile::new(Target::CPython, 311);
/// CPython 3.12.10 baseline bytecode profile (`mode` 312, zero options).
pub const PY312: Profile = Profile::new(Target::CPython, 312);
/// Decode a runtime snapshot including specialized opcodes and opaque inline caches.
pub const ADAPTIVE: u64 = 1;
/// Include 3.12.10 monitoring opcodes in an adaptive runtime snapshot.
pub const MONITORING: u64 = 2;
/// CPython 3.11.9 adaptive runtime snapshot profile (`_co_code_adaptive`).
pub const PY311_ADAPTIVE: Profile = PY311.with_options(ADAPTIVE);
/// CPython 3.12.10 adaptive runtime snapshot profile (`_co_code_adaptive`).
pub const PY312_ADAPTIVE: Profile = PY312.with_options(ADAPTIVE);
/// CPython 3.12.10 adaptive snapshot profile with `sys.monitoring` opcodes enabled.
pub const PY312_MONITORED: Profile = PY312.with_options(ADAPTIVE | MONITORING);
/// Default CPython profile ([`PY311`]).
pub const DEFAULT: Profile = PY311;

/// CPython option bits in [`varcha_core::Profile::options`].
pub mod opt {
    pub use crate::{ADAPTIVE, MONITORING};

    /// The `Profile::options` bits of [`crate::DEFAULT`]: none.
    pub const DEFAULT: u64 = 0;

    /// Every accepted CPython bit of `Profile::options`.
    pub const MASK: u64 = ADAPTIVE | MONITORING;
}

mod adaptive;
pub use adaptive::{CacheField, baseline_opcode, cache_layout, deoptimize, deoptimize_stream};
mod compact;
pub use compact::{CompactDecoder, CompactInstruction};
mod inst;
#[cfg(feature = "encode")]
pub use inst::encode_inst;
#[cfg(feature = "format")]
pub use inst::format_inst;
pub use inst::{Inst, effects_inst};
pub mod metadata;
mod monitoring;
pub use monitoring::{Event, monitoring_event, resolve_monitoring};
mod py312;
pub mod pyc;
pub use py312::intrinsic_name;
mod operands;
#[cfg(feature = "encode")]
pub use operands::canonical;
#[cfg(feature = "asm")]
pub use operands::select;
pub use operands::{OperandKind, OperandSpec, compiler_window, operand_spec};

/// Validate a CPython profile independently of any input bytes.
///
/// Returns [`Error::Unsupported`] for a non-CPython target and
/// [`Error::Profile`] for unsupported modes, extensions, or option
/// combinations.
pub fn check_profile(profile: Profile) -> Result<()> {
    if profile.target != Target::CPython {
        return Err(Error::Unsupported);
    }
    check(profile)
}

pub(crate) fn profile_tag(profile: Profile) -> u8 {
    match profile {
        PY311 => 0,
        PY312 => 1,
        PY311_ADAPTIVE => 2,
        PY312_ADAPTIVE => 3,
        PY312_MONITORED => 4,
        _ => unreachable!("validated CPython profile"),
    }
}

pub(crate) const fn profile_from_tag(tag: u8) -> Profile {
    match tag {
        0 => PY311,
        1 => PY312,
        2 => PY311_ADAPTIVE,
        3 => PY312_ADAPTIVE,
        _ => PY312_MONITORED,
    }
}

pub(crate) fn check(profile: Profile) -> Result<()> {
    if matches!(
        profile,
        PY311 | PY312 | PY311_ADAPTIVE | PY312_ADAPTIVE | PY312_MONITORED
    ) {
        Ok(())
    } else {
        Err(Error::Profile)
    }
}

#[cfg(feature = "encode")]
fn editable(profile: Profile) -> Result<()> {
    check(profile)?;
    if profile.options & ADAPTIVE != 0 {
        return Err(Error::Context);
    }
    Ok(())
}

/// One physical word. CACHE and EXTENDED_ARG are named in this view.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Word {
    /// Physical opcode byte.
    pub opcode: u8,
    /// Raw single-byte argument accompanying the opcode.
    pub argument: u8,
    /// Physical slot name in the selected profile.
    pub name: &'static str,
}

/// Read one physical word under [`DEFAULT`] (CPython 3.11 baseline).
pub fn word(bytes: &[u8], final_input: bool) -> Result<Word> {
    word_for(DEFAULT, bytes, final_input)
}

/// Read one physical word without grouping prefixes or skipping caches.
pub fn word_for(profile: Profile, bytes: &[u8], final_input: bool) -> Result<Word> {
    check(profile)?;
    require(bytes, 2, final_input)?;
    Ok(Word {
        opcode: bytes[0],
        argument: bytes[1],
        name: name_for(profile, bytes[0]).ok_or(Error::Unsupported)?,
    })
}

/// Physical names. Specialized slots require the matching adaptive profile.
pub const fn name_for(profile: Profile, code: u8) -> Option<&'static str> {
    match adaptive::physical(profile, code) {
        Some((_, name)) => Some(name),
        None => monitoring::wrapper(profile, code),
    }
}

/// Physical opcode names in the default (3.11) profile.
pub const fn name(code: u8) -> Option<&'static str> {
    Some(match code {
        0 => "CACHE",
        1 => "POP_TOP",
        2 => "PUSH_NULL",
        9 => "NOP",
        10 => "UNARY_POSITIVE",
        11 => "UNARY_NEGATIVE",
        12 => "UNARY_NOT",
        15 => "UNARY_INVERT",
        25 => "BINARY_SUBSCR",
        30 => "GET_LEN",
        31 => "MATCH_MAPPING",
        32 => "MATCH_SEQUENCE",
        33 => "MATCH_KEYS",
        35 => "PUSH_EXC_INFO",
        36 => "CHECK_EXC_MATCH",
        37 => "CHECK_EG_MATCH",
        49 => "WITH_EXCEPT_START",
        50 => "GET_AITER",
        51 => "GET_ANEXT",
        52 => "BEFORE_ASYNC_WITH",
        53 => "BEFORE_WITH",
        54 => "END_ASYNC_FOR",
        60 => "STORE_SUBSCR",
        61 => "DELETE_SUBSCR",
        68 => "GET_ITER",
        69 => "GET_YIELD_FROM_ITER",
        70 => "PRINT_EXPR",
        71 => "LOAD_BUILD_CLASS",
        74 => "LOAD_ASSERTION_ERROR",
        75 => "RETURN_GENERATOR",
        82 => "LIST_TO_TUPLE",
        83 => "RETURN_VALUE",
        84 => "IMPORT_STAR",
        85 => "SETUP_ANNOTATIONS",
        86 => "YIELD_VALUE",
        87 => "ASYNC_GEN_WRAP",
        88 => "PREP_RERAISE_STAR",
        89 => "POP_EXCEPT",
        90 => "STORE_NAME",
        91 => "DELETE_NAME",
        92 => "UNPACK_SEQUENCE",
        93 => "FOR_ITER",
        94 => "UNPACK_EX",
        95 => "STORE_ATTR",
        96 => "DELETE_ATTR",
        97 => "STORE_GLOBAL",
        98 => "DELETE_GLOBAL",
        99 => "SWAP",
        100 => "LOAD_CONST",
        101 => "LOAD_NAME",
        102 => "BUILD_TUPLE",
        103 => "BUILD_LIST",
        104 => "BUILD_SET",
        105 => "BUILD_MAP",
        106 => "LOAD_ATTR",
        107 => "COMPARE_OP",
        108 => "IMPORT_NAME",
        109 => "IMPORT_FROM",
        110 => "JUMP_FORWARD",
        111 => "JUMP_IF_FALSE_OR_POP",
        112 => "JUMP_IF_TRUE_OR_POP",
        114 => "POP_JUMP_FORWARD_IF_FALSE",
        115 => "POP_JUMP_FORWARD_IF_TRUE",
        116 => "LOAD_GLOBAL",
        117 => "IS_OP",
        118 => "CONTAINS_OP",
        119 => "RERAISE",
        120 => "COPY",
        122 => "BINARY_OP",
        123 => "SEND",
        124 => "LOAD_FAST",
        125 => "STORE_FAST",
        126 => "DELETE_FAST",
        128 => "POP_JUMP_FORWARD_IF_NOT_NONE",
        129 => "POP_JUMP_FORWARD_IF_NONE",
        130 => "RAISE_VARARGS",
        131 => "GET_AWAITABLE",
        132 => "MAKE_FUNCTION",
        133 => "BUILD_SLICE",
        134 => "JUMP_BACKWARD_NO_INTERRUPT",
        135 => "MAKE_CELL",
        136 => "LOAD_CLOSURE",
        137 => "LOAD_DEREF",
        138 => "STORE_DEREF",
        139 => "DELETE_DEREF",
        140 => "JUMP_BACKWARD",
        142 => "CALL_FUNCTION_EX",
        144 => "EXTENDED_ARG",
        145 => "LIST_APPEND",
        146 => "SET_ADD",
        147 => "MAP_ADD",
        148 => "LOAD_CLASSDEREF",
        149 => "COPY_FREE_VARS",
        151 => "RESUME",
        152 => "MATCH_CLASS",
        155 => "FORMAT_VALUE",
        156 => "BUILD_CONST_KEY_MAP",
        157 => "BUILD_STRING",
        160 => "LOAD_METHOD",
        162 => "LIST_EXTEND",
        163 => "SET_UPDATE",
        164 => "DICT_MERGE",
        165 => "DICT_UPDATE",
        166 => "PRECALL",
        171 => "CALL",
        172 => "KW_NAMES",
        173 => "POP_JUMP_BACKWARD_IF_NOT_NONE",
        174 => "POP_JUMP_BACKWARD_IF_NONE",
        175 => "POP_JUMP_BACKWARD_IF_FALSE",
        176 => "POP_JUMP_BACKWARD_IF_TRUE",
        _ => return None,
    })
}

/// Number of cache words following a physical opcode. Zero for unknown words.
pub const fn cache_words_for(profile: Profile, code: u8) -> usize {
    let code = if profile.options & ADAPTIVE != 0 {
        match baseline_opcode(profile, code) {
            Some(base) => base,
            None => return 0,
        }
    } else {
        code
    };
    match profile {
        PY311 | PY311_ADAPTIVE => cache_words(code),
        PY312 | PY312_ADAPTIVE | PY312_MONITORED => py312::cache_words(code),
        _ => 0,
    }
}
/// Number of inline cache words following a CPython 3.11 baseline opcode.
pub const fn cache_words(code: u8) -> usize {
    match code {
        25 | 95 | 106 | 171 => 4,
        60 | 92 | 122 | 166 => 1,
        107 => 2,
        116 => 5,
        160 => 10,
        _ => 0,
    }
}
pub(crate) const fn flow(profile: Profile, code: u8) -> Flow {
    if profile.mode == 312 {
        match code {
            3 | 121 => return Flow::Return,
            173 | 174 => return Flow::Call,
            175 | 176 => return Flow::Next,
            _ => (),
        }
    }
    match code {
        75 | 83 => Flow::Return,
        110 | 134 | 140 => Flow::Branch,
        93 | 111 | 112 | 114 | 115 | 123 | 128 | 129 | 173..=176 => Flow::Conditional,
        119 | 130 => Flow::Trap,
        142 | 171 => Flow::Call,
        _ => Flow::Next,
    }
}
pub(crate) const fn jump(profile: Profile, code: u8) -> bool {
    matches!(flow(profile, code), Flow::Branch | Flow::Conditional)
}
pub(crate) const fn back(code: u8) -> bool {
    matches!(code, 134 | 140 | 173..=176)
}
pub(crate) const fn index(profile: Profile, code: u8) -> bool {
    matches!(
        operands::kind(profile, code),
        OperandKind::Constant | OperandKind::Name | OperandKind::Local | OperandKind::Free
    )
}

// Each low flag bit of a packed name reference gets a separate operand.
pub(crate) const fn name_flags(profile: Profile, code: u8) -> usize {
    match (profile.mode, code) {
        (_, 116) | (312, 106) => 1,
        (312, 141) => 2,
        _ => 0,
    }
}

/// Stack transport under the compiler's convention for the selected release.
pub fn stack_io_for(
    profile: Profile,
    code: u8,
    arg: u32,
    taken: Option<bool>,
) -> Option<(u16, u16)> {
    let base = baseline_opcode(profile, code)?;
    transport(profile.with_options(0), base, arg, taken)
}

pub(crate) fn transport(
    profile: Profile,
    code: u8,
    arg: u32,
    taken: Option<bool>,
) -> Option<(u16, u16)> {
    match profile {
        PY311 => stack_io(code, arg, taken),
        PY312 => py312::stack_io(code, arg, taken),
        _ => None,
    }
}

/// Stack transport for a given edge, using CPython's compiler convention for PRECALL/CALL.
/// None means that the edge is needed, the opcode is unknown or counts exceed the representation.
pub fn stack_io(code: u8, arg: u32, taken: Option<bool>) -> Option<(u16, u16)> {
    let (pop, push) = match code {
        0 | 9 | 75 | 85 | 91 | 98 | 99 | 110 | 126 | 134 | 135 | 139 | 140 | 144 | 149 | 151
        | 172 => (0, 0),
        1
        | 70
        | 83
        | 84
        | 89
        | 90
        | 96
        | 97
        | 114
        | 115
        | 119
        | 125
        | 128
        | 129
        | 138
        | 145
        | 146
        | 162..=165
        | 173..=176 => (1, 0),
        2 | 30..=33 | 49 | 51 | 71 | 74 | 100 | 101 | 109 | 120 | 124 | 136 | 137 | 148 => (0, 1),
        10..=12 | 15 | 36 | 50 | 68 | 69 | 82 | 86 | 87 | 106 | 131 => (1, 1),
        25 | 88 | 107 | 108 | 117 | 118 | 122 | 171 => (2, 1),
        35 | 52 | 53 | 160 => (1, 2),
        37 => (2, 2),
        54 | 61 | 95 | 147 => (2, 0),
        60 => (3, 0),
        92 => (1, arg),
        93 => {
            if taken? {
                (1, 0)
            } else {
                (0, 1)
            }
        }
        94 => (1, (arg & 255) + (arg >> 8) + 1),
        102..=104 | 157 => (arg, 1),
        105 => (arg.checked_mul(2)?, 1),
        111 | 112 => {
            if taken? {
                (0, 0)
            } else {
                (1, 0)
            }
        }
        116 => (0, 1 + (arg & 1)),
        123 => {
            if taken? {
                (2, 1)
            } else {
                (1, 1)
            }
        }
        130 | 166 => (arg, 0),
        132 => (1 + (arg & 15).count_ones(), 1),
        133 => (if arg == 3 { 3 } else { 2 }, 1),
        142 => (3 + (arg & 1), 1),
        152 => (3, 1),
        155 => (1 + ((arg >> 2) & 1), 1),
        156 => (arg.checked_add(1)?, 1),
        _ => return None,
    };
    Some((u16::try_from(pop).ok()?, u16::try_from(push).ok()?))
}

#[cfg(feature = "encode")]
fn logical_name(profile: Profile, code: u8) -> Result<&'static str> {
    if matches!(code, 0 | 144) || profile == PY312 && code == 17 {
        return Err(Error::Invalid);
    }
    name_for(profile, code).ok_or(Error::Unsupported)
}

pub(crate) fn record<'a>(
    profile: Profile,
    ip: u64,
    bytes: &'a [u8],
    code: u8,
    mnemonic: &'static str,
    arg: u32,
    target: Option<u64>,
) -> Result<Instruction<'a>> {
    let mut i = Instruction::new(profile, ip, bytes, code.into(), mnemonic);
    i.flow = flow(profile, code);
    if let Some((pop, push)) = transport(profile, code, arg, None) {
        i.effects.pop = Some(pop);
        i.effects.push = Some(push);
    } else {
        // Keep the side independent of the branch edge or an oversized
        // count even when the pair cannot fit in the compact effects view.
        match code {
            92 | 94 => i.effects.pop = Some(1),
            111 | 112 | 130 | 166 => i.effects.push = Some(0),
            102..=105 | 123 | 156 | 157 | 171 => i.effects.push = Some(1),
            _ => {}
        }
    }
    if code >= 90 {
        i.operands[0] = if jump(profile, code) {
            Operand::Target(target.ok_or(Error::Operand)?)
        } else if index(profile, code) {
            let flags = name_flags(profile, code);
            for n in 0..flags {
                i.operands[n + 1] = Operand::Imm(((arg >> n) & 1).into());
            }
            Operand::Index(arg >> flags)
        } else if profile == PY312 && code == 107 {
            i.operands[1] = Operand::Imm((arg & 15).into());
            Operand::Imm((arg >> 4).into())
        } else {
            Operand::Imm(arg.into())
        };
        i.effects.reads = (1 << i.operands().len()) - 1;
    } else {
        // Reserved argument byte is kept for bit-preserving reconstruction.
        i.modifiers = (arg as u64) << 8;
    }
    Ok(i)
}

pub(crate) struct Parsed {
    pub(crate) code: u8,
    pub(crate) mnemonic: &'static str,
    pub(crate) arg: u32,
    pub(crate) target: Option<u64>,
    pub(crate) offset: usize,
    pub(crate) end: usize,
}

pub(crate) fn parse(profile: Profile, bytes: &[u8], ip: u64, final_input: bool) -> Result<Parsed> {
    check(profile)?;
    require(bytes, 2, final_input)?;
    if ip & 1 != 0 {
        return Err(Error::Alignment);
    }
    let mut offset = 0;
    let mut arg = 0u32;
    let raw = loop {
        require(&bytes[offset..], 2, final_input)?;
        arg = (arg << 8) | u32::from(bytes[offset + 1]);
        if bytes[offset] != 144 && !(profile == PY311_ADAPTIVE && bytes[offset] == 34) {
            break bytes[offset];
        }
        if offset == 6 {
            return Err(Error::Range);
        }
        offset += 2;
    };
    let (code, mnemonic) =
        adaptive::physical(profile, raw).ok_or_else(|| adaptive::unresolved(profile, raw))?;
    let baseline = profile.with_options(0);
    if code == 0 || baseline == PY312 && code == 17 {
        return Err(Error::Invalid);
    }
    if code < 90 && offset != 0 {
        return Err(Error::Invalid);
    }
    if arg > i32::MAX as u32 {
        return Err(Error::Range);
    }
    let end = offset + 2 + cache_words_for(baseline, code) * 2;
    require(bytes, end, final_input)?;
    if profile.options & ADAPTIVE == 0 && bytes[offset + 2..end].iter().any(|b| *b != 0) {
        return Err(Error::Unsupported);
    }
    let next = ip.checked_add(end as u64).ok_or(Error::Overflow)?;
    let target = if jump(profile, code) {
        let delta = 2 * arg as u64;
        Some(
            if back(code) {
                next.checked_sub(delta)
            } else {
                next.checked_add(delta)
            }
            .ok_or(Error::Overflow)?,
        )
    } else {
        None
    };
    Ok(Parsed {
        code,
        mnemonic,
        arg,
        target,
        offset,
        end,
    })
}

/// Decode one logical instruction (grouping `EXTENDED_ARG` prefixes and inline
/// `CACHE` words) from `bytes` at byte address `ip`.
///
/// Returns [`Error::NeedMore`] when `final_input` is `false` and more bytes
/// are required, or [`Error::Truncated`] when `final_input` is `true`.
pub fn decode(
    profile: Profile,
    bytes: &[u8],
    ip: u64,
    state: State,
    final_input: bool,
) -> Result<(Instruction<'_>, State)> {
    let Parsed {
        code,
        mnemonic,
        arg,
        target,
        offset,
        end,
    } = parse(profile, bytes, ip, final_input)?;
    let mut i = record(
        profile.with_options(0),
        ip,
        &bytes[..end],
        code,
        mnemonic,
        arg,
        target,
    )?;
    i.profile = profile;
    i.code = u32::from(bytes[offset]);
    i.opcode_offset = offset;
    i.modifiers |= (offset / 2) as u64;
    Ok((i, state))
}

#[cfg(feature = "encode")]
fn arguments(i: &Instruction<'_>, ip: Option<u64>, code: u8) -> Result<(u32, usize)> {
    if ip.is_some_and(|at| at & 1 != 0) {
        return Err(Error::Alignment);
    }
    let flags = name_flags(i.profile, code);
    let compare = i.profile == PY312 && code == 107;
    let count = usize::from(code >= 90) + flags + usize::from(compare);
    if i.operands[count..].iter().any(|o| *o != Operand::None) {
        return Err(Error::Operand);
    }
    if count == 0 {
        if i.modifiers & !0xff00 != 0 {
            return Err(Error::Operand);
        }
        return Ok(((i.modifiers >> 8) as u32, 0));
    }
    if i.modifiers > 3 {
        return Err(Error::Range);
    }
    let minimum = i.modifiers as usize;
    if jump(i.profile, code) {
        let Operand::Target(target) = i.operands[0] else {
            return Err(Error::Operand);
        };
        if target & 1 != 0 {
            return Err(Error::Alignment);
        }
        let Some(ip) = ip else {
            // A label can move before its placement is known.
            return Ok((0, minimum));
        };
        // A wider displacement shifts the branch's origin too.
        for n in minimum..=3 {
            let units = n + 1 + cache_words_for(i.profile, code);
            let next = ip.checked_add(units as u64 * 2).ok_or(Error::Overflow)?;
            let distance = if back(code) {
                next.checked_sub(target)
            } else {
                target.checked_sub(next)
            };
            if let Some(bytes) = distance {
                let words = bytes / 2;
                if words <= i32::MAX as u64 && words < 1u64 << (8 * (1 + n)) {
                    return Ok((words as u32, n));
                }
            }
        }
        return Err(Error::Range);
    }
    let raw = match i.operands[0] {
        Operand::Index(n) if index(i.profile, code) => {
            let mut raw = (n as u64) << flags;
            for k in 0..flags {
                let Operand::Imm(flag @ 0..=1) = i.operands[k + 1] else {
                    return Err(Error::Operand);
                };
                raw |= flag << k;
            }
            raw
        }
        Operand::Imm(n) if compare => {
            let Operand::Imm(mask @ 0..=15) = i.operands[1] else {
                return Err(Error::Operand);
            };
            n.checked_mul(16).ok_or(Error::Range)? | mask
        }
        Operand::Imm(n) if !index(i.profile, code) => n,
        _ => return Err(Error::Operand),
    };
    if raw > i32::MAX as u64 {
        return Err(Error::Range);
    }
    Ok((raw as u32, prefix_count(raw as u32).max(minimum)))
}

#[cfg(feature = "encode")]
fn prefix_count(raw: u32) -> usize {
    match raw {
        0..=255 => 0,
        256..=65535 => 1,
        65536..=0xffffff => 2,
        _ => 3,
    }
}

/// Encode a baseline instruction `i` at byte address `ip` into `out`.
///
/// Returns the number of bytes written, [`Error::Capacity`] when `out` is too
/// small, or [`Error::Context`] for adaptive or monitored records.
#[cfg(feature = "encode")]
pub fn encode(i: &Instruction<'_>, ip: u64, out: &mut [u8]) -> Result<usize> {
    editable(i.profile)?;
    let code = u8::try_from(i.code).map_err(|_| Error::Invalid)?;
    if logical_name(i.profile, code).is_err() {
        return Err(Error::Invalid);
    }
    if !i.available {
        return Err(Error::Profile);
    }
    let (arg, n) = arguments(i, Some(ip), code)?;
    let size = (n + 1 + cache_words_for(i.profile, code)) * 2;
    ip.checked_add(size as u64).ok_or(Error::Overflow)?;
    let dest = out.get_mut(..size).ok_or(Error::Capacity(size))?;
    dest.fill(0);
    for p in 0..n {
        dest[2 * p] = 144;
        dest[2 * p + 1] = (arg >> (8 * (n - p))) as u8;
    }
    dest[2 * n] = code;
    dest[2 * n + 1] = arg as u8;
    Ok(size)
}

/// Operand supplied to [`assemble`] or [`assemble_for`].
#[cfg(feature = "asm")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Argument {
    /// No argument (for opcodes `< 90`).
    None,
    /// Packed CPython argument value (for non-branch opcodes `>= 90`).
    Oparg(u32),
    /// Absolute byte destination (for branch opcodes).
    Target(u64),
}
/// CPython's six rich comparison predicates in opcode order.
#[cfg(feature = "asm")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Comparison {
    /// Less-than (`<`, ordinal 0).
    Less,
    /// Less-than-or-equal (`<=`, ordinal 1).
    LessEqual,
    /// Equal (`==`, ordinal 2).
    Equal,
    /// Not-equal (`!=`, ordinal 3).
    NotEqual,
    /// Greater-than (`>`, ordinal 4).
    Greater,
    /// Greater-than-or-equal (`>=`, ordinal 5).
    GreaterEqual,
}

/// Build COMPARE_OP with the release's canonical specialization mask.
#[cfg(feature = "asm")]
pub fn compare(profile: Profile, predicate: Comparison) -> Result<Instruction<'static>> {
    let value = predicate as u32;
    let arg = if profile == PY312 {
        (value << 4) | operands::MASKS[value as usize]
    } else {
        value
    };
    assemble_for(profile, 107, Argument::Oparg(arg))
}

/// Choose the source of the attribute receiver. Explicit super takes
/// two arguments. Implicit super uses the current class and first local.
#[cfg(feature = "asm")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Receiver {
    /// Ordinary attribute or method lookup on an object on top of stack.
    Object,
    /// Zero-argument `super()` lookup using the current class and first local.
    ImplicitSuper,
    /// Explicit two-argument `super(cls, self)` lookup.
    ExplicitSuper,
}

/// Build LOAD_ATTR, LOAD_METHOD or LOAD_SUPER_ATTR for the selected release.
#[cfg(feature = "asm")]
pub fn load_attr(
    profile: Profile,
    index: u32,
    method: bool,
    receiver: Receiver,
) -> Result<Instruction<'static>> {
    use Receiver::*;
    editable(profile)?;
    let (opcode, bits, flags) = match (profile, receiver) {
        (PY311, Object) => (if method { 160 } else { 106 }, 0, 0),
        (PY312, Object) => (106, 1, method as u32),
        (PY312, ImplicitSuper) => (141, 2, method as u32),
        (PY312, ExplicitSuper) => (141, 2, 2 | method as u32),
        _ => return Err(Error::Unsupported),
    };
    if index > i32::MAX as u32 >> bits {
        return Err(Error::Range);
    }
    assemble_for(profile, opcode, Argument::Oparg((index << bits) | flags))
}
/// A complete logical instruction. Oparg uses CPython's packed representation.
#[cfg(feature = "asm")]
pub fn assemble(code: u8, arg: Argument) -> Result<Instruction<'static>> {
    assemble_for(DEFAULT, code, arg)
}

/// Construct a complete logical instruction in the selected profile.
#[cfg(feature = "asm")]
pub fn assemble_for(profile: Profile, code: u8, arg: Argument) -> Result<Instruction<'static>> {
    editable(profile)?;
    let mnemonic = logical_name(profile, code)?;
    let (value, target) = match arg {
        Argument::None if code < 90 => (0, None),
        Argument::Oparg(n) if code >= 90 && !jump(profile, code) => {
            if n > i32::MAX as u32 {
                return Err(Error::Range);
            }
            (n, None)
        }
        Argument::Target(t) if jump(profile, code) => {
            if t & 1 != 0 {
                return Err(Error::Alignment);
            }
            (0, Some(t))
        }
        _ => return Err(Error::Operand),
    };
    let mut i = record(profile, 0, &[], code, mnemonic, value, target)?;
    let argument_words = (32 - value.leading_zeros()).div_ceil(8).max(1);
    i.opcode_offset = 2 * (argument_words - 1) as usize;
    i.advance = 2 * (u64::from(argument_words) + cache_words_for(profile, code) as u64);
    Ok(i)
}

/// Validate `i` against its effective baseline profile, opcode, operands, and
/// modifiers, refresh derived fields, and detach `bytes`.
///
/// Returns [`Error::Profile`] when `i.available` is `false` or the profile is
/// invalid, and [`Error::Context`] for adaptive or monitored records.
#[cfg(feature = "encode")]
pub fn exact<'a>(i: &Instruction<'a>) -> Result<Instruction<'a>> {
    if !i.available {
        return Err(Error::Profile);
    }
    checked(i)
}

/// Validate the effective operands and recompute metadata before placement.
/// The returned instruction owns no source bytes. Branch width is the
/// requested minimum until the actual destination IP is available to encode.
#[cfg(feature = "encode")]
pub fn checked(i: &Instruction<'_>) -> Result<Instruction<'static>> {
    editable(i.profile)?;
    let code = u8::try_from(i.code).map_err(|_| Error::Invalid)?;
    let mnemonic = logical_name(i.profile, code)?;
    let (arg, n) = arguments(i, None, code)?;
    let target = match i.operands[0] {
        Operand::Target(t) => Some(t),
        _ => None,
    };
    let mut out = record(i.profile, i.ip, &[], code, mnemonic, arg, target)?;
    out.modifiers = i.modifiers;
    out.opcode_offset = 2 * n;
    out.advance = 2 * (n + 1 + cache_words_for(i.profile, code)) as u64;
    Ok(out)
}

/// Format `i` as plain text according to `syntax`.
#[cfg(feature = "format")]
pub fn format(
    i: &Instruction<'_>,
    syntax: Syntax,
    out: &mut dyn core::fmt::Write,
) -> core::fmt::Result {
    render(i, &mut varcha_core::printing::Printer::plain(out, syntax))
}

/// Render `i` into a structured [`varcha_core::printing::Printer`].
#[cfg(feature = "format")]
pub fn render(
    i: &Instruction<'_>,
    out: &mut varcha_core::printing::Printer<'_, '_>,
) -> core::fmt::Result {
    use core::fmt::Write;
    out.begin(i.profile.target);
    use varcha_core::printing::Role;
    let code = u8::try_from(i.code)
        .ok()
        .and_then(|code| baseline_opcode(i.profile, code))
        .ok_or(core::fmt::Error)?;
    out.tag(Role::Mnemonic, i.mnemonic)?;
    out.operand(0);
    match i.operands[0] {
        Operand::Index(n) => {
            if code == 116 && i.operands[1] == Operand::Imm(1) {
                out.operand(1);
                out.write_str(" NULL +")?;
            } else if i.profile.mode == 312
                && matches!(code, 106 | 141)
                && i.operands[1] == Operand::Imm(1)
            {
                out.operand(1);
                out.write_str(" NULL|self +")?;
            }
            out.operand(0);
            out.write_str(" #")?;
            out.tag(Role::Index, n)?;
            if i.profile.mode == 312 && code == 141 {
                out.operand(2);
                match i.operands[2] {
                    Operand::Imm(0) => out.write_str(" (super, 0 args)")?,
                    Operand::Imm(1) => out.write_str(" (super, 2 args)")?,
                    _ => return Err(core::fmt::Error),
                }
            }
            Ok(())
        }
        Operand::Target(t) => {
            out.write_char(' ')?;
            out.address(t, varcha_core::printing::ReferenceKind::Target)
        }
        Operand::Imm(n) if i.profile.mode == 312 && code == 107 => {
            let Operand::Imm(mask) = i.operands[1] else {
                return Err(core::fmt::Error);
            };
            out.write_char(' ')?;
            out.unsigned(n)?;
            if let Some(symbol) = usize::try_from(n)
                .ok()
                .and_then(|k| ["<", "<=", "==", "!=", ">", ">="].get(k))
            {
                write!(out, " ({symbol})")?;
            }
            out.separator(false)?;
            out.operand(1);
            out.write_str("mask ")?;
            out.hex(mask)
        }
        Operand::Imm(n) if i.profile.mode == 312 && matches!(code, 173 | 174) => {
            out.write_char(' ')?;
            out.unsigned(n)?;
            if let Some(name) = u32::try_from(n).ok().and_then(|k| intrinsic_name(code, k)) {
                write!(out, " ({name})")?;
            }
            Ok(())
        }
        Operand::Imm(n) => {
            out.write_char(' ')?;
            out.unsigned(n)
        }
        Operand::None => Ok(()),
        _ => Err(core::fmt::Error),
    }
}
