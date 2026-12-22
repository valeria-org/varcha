//! Physical specialized slots in CPython 3.11.9 and 3.12.10. The operand
//! and cache layout always come from the corresponding baseline opcode.
use super::{PY311, PY311_ADAPTIVE, PY312, PY312_ADAPTIVE, PY312_MONITORED, monitoring, parse};
use varcha_core::{Error, Instruction, Profile, Result};

// CPython Lib/opcode.py and Lib/dis.py. The leading word of a superinstruction
// maps to its first operation. The second word is still present in the stream.
const fn specialized311(code: u8) -> Option<(u8, &'static str)> {
    Some(match code {
        3 => (122, "BINARY_OP_ADAPTIVE"),
        4 => (122, "BINARY_OP_ADD_FLOAT"),
        5 => (122, "BINARY_OP_ADD_INT"),
        6 => (122, "BINARY_OP_ADD_UNICODE"),
        7 => (122, "BINARY_OP_INPLACE_ADD_UNICODE"),
        8 => (122, "BINARY_OP_MULTIPLY_FLOAT"),
        13 => (122, "BINARY_OP_MULTIPLY_INT"),
        14 => (122, "BINARY_OP_SUBTRACT_FLOAT"),
        16 => (122, "BINARY_OP_SUBTRACT_INT"),
        17 => (25, "BINARY_SUBSCR_ADAPTIVE"),
        18 => (25, "BINARY_SUBSCR_DICT"),
        19 => (25, "BINARY_SUBSCR_GETITEM"),
        20 => (25, "BINARY_SUBSCR_LIST_INT"),
        21 => (25, "BINARY_SUBSCR_TUPLE_INT"),
        22 => (171, "CALL_ADAPTIVE"),
        23 => (171, "CALL_PY_EXACT_ARGS"),
        24 => (171, "CALL_PY_WITH_DEFAULTS"),
        26 => (107, "COMPARE_OP_ADAPTIVE"),
        27 => (107, "COMPARE_OP_FLOAT_JUMP"),
        28 => (107, "COMPARE_OP_INT_JUMP"),
        29 => (107, "COMPARE_OP_STR_JUMP"),
        34 => (144, "EXTENDED_ARG_QUICK"),
        38 => (140, "JUMP_BACKWARD_QUICK"),
        39 => (106, "LOAD_ATTR_ADAPTIVE"),
        40 => (106, "LOAD_ATTR_INSTANCE_VALUE"),
        41 => (106, "LOAD_ATTR_MODULE"),
        42 => (106, "LOAD_ATTR_SLOT"),
        43 => (106, "LOAD_ATTR_WITH_HINT"),
        44 => (100, "LOAD_CONST__LOAD_FAST"),
        45 => (124, "LOAD_FAST__LOAD_CONST"),
        46 => (124, "LOAD_FAST__LOAD_FAST"),
        47 => (116, "LOAD_GLOBAL_ADAPTIVE"),
        48 => (116, "LOAD_GLOBAL_BUILTIN"),
        55 => (116, "LOAD_GLOBAL_MODULE"),
        56 => (160, "LOAD_METHOD_ADAPTIVE"),
        57 => (160, "LOAD_METHOD_CLASS"),
        58 => (160, "LOAD_METHOD_MODULE"),
        59 => (160, "LOAD_METHOD_NO_DICT"),
        62 => (160, "LOAD_METHOD_WITH_DICT"),
        63 => (160, "LOAD_METHOD_WITH_VALUES"),
        64 => (166, "PRECALL_ADAPTIVE"),
        65 => (166, "PRECALL_BOUND_METHOD"),
        66 => (166, "PRECALL_BUILTIN_CLASS"),
        67 => (166, "PRECALL_BUILTIN_FAST_WITH_KEYWORDS"),
        72 => (166, "PRECALL_METHOD_DESCRIPTOR_FAST_WITH_KEYWORDS"),
        73 => (166, "PRECALL_NO_KW_BUILTIN_FAST"),
        76 => (166, "PRECALL_NO_KW_BUILTIN_O"),
        77 => (166, "PRECALL_NO_KW_ISINSTANCE"),
        78 => (166, "PRECALL_NO_KW_LEN"),
        79 => (166, "PRECALL_NO_KW_LIST_APPEND"),
        80 => (166, "PRECALL_NO_KW_METHOD_DESCRIPTOR_FAST"),
        81 => (166, "PRECALL_NO_KW_METHOD_DESCRIPTOR_NOARGS"),
        113 => (166, "PRECALL_NO_KW_METHOD_DESCRIPTOR_O"),
        121 => (166, "PRECALL_NO_KW_STR_1"),
        127 => (166, "PRECALL_NO_KW_TUPLE_1"),
        141 => (166, "PRECALL_NO_KW_TYPE_1"),
        143 => (166, "PRECALL_PYFUNC"),
        150 => (151, "RESUME_QUICK"),
        153 => (95, "STORE_ATTR_ADAPTIVE"),
        154 => (95, "STORE_ATTR_INSTANCE_VALUE"),
        158 => (95, "STORE_ATTR_SLOT"),
        159 => (95, "STORE_ATTR_WITH_HINT"),
        161 => (125, "STORE_FAST__LOAD_FAST"),
        167 => (125, "STORE_FAST__STORE_FAST"),
        168 => (60, "STORE_SUBSCR_ADAPTIVE"),
        169 => (60, "STORE_SUBSCR_DICT"),
        170 => (60, "STORE_SUBSCR_LIST_INT"),
        177 => (92, "UNPACK_SEQUENCE_ADAPTIVE"),
        178 => (92, "UNPACK_SEQUENCE_LIST"),
        179 => (92, "UNPACK_SEQUENCE_TUPLE"),
        180 => (92, "UNPACK_SEQUENCE_TWO_TUPLE"),
        _ => return None,
    })
}

const fn specialized312(code: u8) -> Option<(u8, &'static str)> {
    Some(match code {
        6 => (122, "BINARY_OP_ADD_FLOAT"),
        7 => (122, "BINARY_OP_ADD_INT"),
        8 => (122, "BINARY_OP_ADD_UNICODE"),
        10 => (122, "BINARY_OP_INPLACE_ADD_UNICODE"),
        13 => (122, "BINARY_OP_MULTIPLY_FLOAT"),
        14 => (122, "BINARY_OP_MULTIPLY_INT"),
        16 => (122, "BINARY_OP_SUBTRACT_FLOAT"),
        18 => (122, "BINARY_OP_SUBTRACT_INT"),
        19 => (25, "BINARY_SUBSCR_DICT"),
        20 => (25, "BINARY_SUBSCR_GETITEM"),
        21 => (25, "BINARY_SUBSCR_LIST_INT"),
        22 => (25, "BINARY_SUBSCR_TUPLE_INT"),
        23 => (171, "CALL_PY_EXACT_ARGS"),
        24 => (171, "CALL_PY_WITH_DEFAULTS"),
        28 => (171, "CALL_BOUND_METHOD_EXACT_ARGS"),
        29 => (171, "CALL_BUILTIN_CLASS"),
        34 => (171, "CALL_BUILTIN_FAST_WITH_KEYWORDS"),
        38 => (171, "CALL_METHOD_DESCRIPTOR_FAST_WITH_KEYWORDS"),
        39 => (171, "CALL_NO_KW_BUILTIN_FAST"),
        40 => (171, "CALL_NO_KW_BUILTIN_O"),
        41 => (171, "CALL_NO_KW_ISINSTANCE"),
        42 => (171, "CALL_NO_KW_LEN"),
        43 => (171, "CALL_NO_KW_LIST_APPEND"),
        44 => (171, "CALL_NO_KW_METHOD_DESCRIPTOR_FAST"),
        45 => (171, "CALL_NO_KW_METHOD_DESCRIPTOR_NOARGS"),
        46 => (171, "CALL_NO_KW_METHOD_DESCRIPTOR_O"),
        47 => (171, "CALL_NO_KW_STR_1"),
        48 => (171, "CALL_NO_KW_TUPLE_1"),
        56 => (171, "CALL_NO_KW_TYPE_1"),
        57 => (107, "COMPARE_OP_FLOAT"),
        58 => (107, "COMPARE_OP_INT"),
        59 => (107, "COMPARE_OP_STR"),
        62 => (93, "FOR_ITER_LIST"),
        63 => (93, "FOR_ITER_TUPLE"),
        64 => (93, "FOR_ITER_RANGE"),
        65 => (93, "FOR_ITER_GEN"),
        66 => (141, "LOAD_SUPER_ATTR_ATTR"),
        67 => (141, "LOAD_SUPER_ATTR_METHOD"),
        70 => (106, "LOAD_ATTR_CLASS"),
        72 => (106, "LOAD_ATTR_GETATTRIBUTE_OVERRIDDEN"),
        73 => (106, "LOAD_ATTR_INSTANCE_VALUE"),
        76 => (106, "LOAD_ATTR_MODULE"),
        77 => (106, "LOAD_ATTR_PROPERTY"),
        78 => (106, "LOAD_ATTR_SLOT"),
        79 => (106, "LOAD_ATTR_WITH_HINT"),
        80 => (106, "LOAD_ATTR_METHOD_LAZY_DICT"),
        81 => (106, "LOAD_ATTR_METHOD_NO_DICT"),
        82 => (106, "LOAD_ATTR_METHOD_WITH_VALUES"),
        84 => (100, "LOAD_CONST__LOAD_FAST"),
        86 => (124, "LOAD_FAST__LOAD_CONST"),
        88 => (124, "LOAD_FAST__LOAD_FAST"),
        111 => (116, "LOAD_GLOBAL_BUILTIN"),
        112 => (116, "LOAD_GLOBAL_MODULE"),
        113 => (95, "STORE_ATTR_INSTANCE_VALUE"),
        148 => (95, "STORE_ATTR_SLOT"),
        153 => (95, "STORE_ATTR_WITH_HINT"),
        154 => (125, "STORE_FAST__LOAD_FAST"),
        158 => (125, "STORE_FAST__STORE_FAST"),
        159 => (60, "STORE_SUBSCR_DICT"),
        160 => (60, "STORE_SUBSCR_LIST_INT"),
        161 => (92, "UNPACK_SEQUENCE_LIST"),
        166 => (92, "UNPACK_SEQUENCE_TUPLE"),
        167 => (92, "UNPACK_SEQUENCE_TWO_TUPLE"),
        168 => (123, "SEND_GEN"),
        _ => return None,
    })
}

pub(super) const fn physical(profile: Profile, code: u8) -> Option<(u8, &'static str)> {
    let name = match profile {
        PY311 | PY311_ADAPTIVE => super::name(code),
        PY312 | PY312_ADAPTIVE | PY312_MONITORED => super::py312::name(code),
        _ => return None,
    };
    if let Some(name) = name {
        return Some((code, name));
    }
    match profile {
        PY311_ADAPTIVE => specialized311(code),
        PY312_MONITORED if code >= 237 => monitoring::fixed(code),
        PY312_ADAPTIVE | PY312_MONITORED => specialized312(code),
        _ => None,
    }
}

/// Return the baseline family of an assigned physical opcode. Includes the
/// structural words CACHE, EXTENDED_ARG and 3.12 RESERVED. LINE and INSTRUCTION
/// wrappers need resolve_monitoring first. Unknown slots have no family.
pub const fn baseline_opcode(profile: Profile, code: u8) -> Option<u8> {
    match physical(profile, code) {
        Some((base, _)) => Some(base),
        None => None,
    }
}

/// One inline cache field in CPython's disassembly order. Width is in
/// two-byte code units. Values are runtime data in the source machine's
/// byte order and may include pointers. No cache payload is dereferenced.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CacheField {
    /// Field name in CPython disassembly order.
    pub name: &'static str,
    /// Field width in two-byte code units.
    pub words: u8,
}

const fn field(name: &'static str, words: u8) -> CacheField {
    CacheField { name, words }
}

const COUNTER: CacheField = field("counter", 1);
const INDEX: CacheField = field("index", 1);
const VERSION: CacheField = field("version", 2);
const TYPE_VERSION: CacheField = field("type_version", 2);
const FUNC_VERSION: CacheField = field("func_version", 2);
const KEYS_VERSION: CacheField = field("keys_version", 2);
const BUILTIN_KEYS: CacheField = field("builtin_keys_version", 1);
const DESCR: CacheField = field("descr", 4);

/// Field widths for a physical opcode, including all its specialized aliases.
/// The first field starts at instruction.opcode_offset + 2. A known opcode
/// without caches returns an empty slice. Unknown opcodes return None.
pub const fn cache_layout(profile: Profile, code: u8) -> Option<&'static [CacheField]> {
    let Some(base) = baseline_opcode(profile, code) else {
        return None;
    };
    const GLOBAL311: &[CacheField] = &[
        COUNTER,
        INDEX,
        field("module_keys_version", 2),
        BUILTIN_KEYS,
    ];
    const GLOBAL312: &[CacheField] = &[
        COUNTER,
        INDEX,
        field("module_keys_version", 1),
        BUILTIN_KEYS,
    ];
    const METHOD: &[CacheField] = &[
        COUNTER,
        TYPE_VERSION,
        field("dict_offset", 1),
        KEYS_VERSION,
        DESCR,
    ];
    const SUBSCR: &[CacheField] = &[COUNTER, TYPE_VERSION, field("func_version", 1)];
    const COMPARE: &[CacheField] = &[COUNTER, field("mask", 1)];
    const CALL: &[CacheField] = &[COUNTER, FUNC_VERSION, field("min_args", 1)];
    Some(match (profile.mode, base) {
        (311, 116) => GLOBAL311,
        (312, 116) => GLOBAL312,
        (311, 160) => METHOD,
        (311, 25) => SUBSCR,
        (311, 107) => COMPARE,
        (311, 171) => CALL,
        (312, 171) => &[COUNTER, FUNC_VERSION],
        (_, 95) | (311, 106) => &[COUNTER, VERSION, INDEX],
        (312, 106) => &[COUNTER, VERSION, KEYS_VERSION, DESCR],
        (_, 60 | 92 | 122) | (311, 166) | (312, 25 | 93 | 107 | 123 | 141) => &[COUNTER],
        _ => &[],
    })
}

fn check_snapshot(profile: Profile) -> Result<()> {
    match profile {
        PY311_ADAPTIVE | PY312_ADAPTIVE | PY312_MONITORED => Ok(()),
        _ => Err(Error::Profile),
    }
}

pub(super) fn unresolved(profile: Profile, code: u8) -> Error {
    if monitoring::wrapper(profile, code).is_some() {
        Error::Context
    } else {
        Error::Unsupported
    }
}

// CPython's fused dispatch reads the very next code unit, including its
// argument. It cannot consume a prefix instead. The second word may itself
// be the first member of a fused pair, so match its baseline family.
// Check this only for a complete snapshot, never a partial disassembly.
pub(super) fn check_companion(profile: Profile, code: u8, tail: &[u8]) -> Result<()> {
    let next = || {
        let raw = *tail.first().ok_or(Error::Truncated)?;
        if monitoring::wrapper(profile, raw).is_some() {
            return Err(Error::Context);
        }
        Ok(raw)
    };
    let base = || baseline_opcode(profile, next()?).ok_or(Error::Unsupported);
    let valid = match (profile.with_options(super::ADAPTIVE), code) {
        (PY311_ADAPTIVE, 44 | 46 | 161) | (PY312_ADAPTIVE, 84 | 88 | 154) => base()? == 124,
        (PY311_ADAPTIVE, 45) | (PY312_ADAPTIVE, 86) => base()? == 100,
        (PY311_ADAPTIVE, 167) | (PY312_ADAPTIVE, 158) => base()? == 125,
        // The in-place Unicode specialization consumes only these store forms.
        (PY311_ADAPTIVE, 7) => matches!(next()?, 125 | 161),
        (PY312_ADAPTIVE, 10) => matches!(next()?, 125 | 154),
        (PY311_ADAPTIVE, 27..=29) => matches!(base()?, 114 | 115 | 175 | 176),
        // These PRECALL paths skip the adjacent CALL plus its cache. A
        // list-append specialization additionally skips the following POP_TOP.
        (PY311_ADAPTIVE, 66 | 67 | 72 | 73 | 76..=81 | 113 | 121 | 127 | 141) => {
            let after_call = 2 * (1 + super::cache_words(171));
            base()? == 171 && (code != 79 || *tail.get(after_call).ok_or(Error::Truncated)? == 1)
        }
        (PY312_ADAPTIVE, 43) => next()? == 1,
        _ => true,
    };
    if valid { Ok(()) } else { Err(Error::Invalid) }
}

/// Convert one unedited adaptive record to an owned baseline instruction.
/// The converted instruction has no replay bytes. It retains the original
/// width, including redundant prefixes, and the original absolute target.
/// Edit or move the converted instruction using the normal baseline API.
pub fn deoptimize(i: &Instruction<'_>) -> Result<Instruction<'static>> {
    check_snapshot(i.profile)?;
    let source = parse(i.profile, i.bytes, i.ip, true)?;
    if source.end != i.bytes.len()
        || source.end as u64 != i.advance
        || source.offset != i.opcode_offset
        || u32::from(i.bytes[source.offset]) != i.code
    {
        return Err(Error::Context);
    }
    let profile = i.profile.with_options(0);
    let name = super::name_for(profile, source.code).ok_or(Error::Unsupported)?;
    let mut out = super::record(
        profile,
        i.ip,
        &[],
        source.code,
        name,
        source.arg,
        source.target,
    )?;
    out.modifiers |= (source.offset / 2) as u64;
    if out.modifiers != i.modifiers || out.operands != i.operands {
        return Err(Error::Context);
    }
    out.opcode_offset = source.offset;
    out.advance = source.end as u64;
    Ok(out)
}

/// Convert all complete logical instructions in an adaptive stream to
/// baseline form. Specializations and quick prefixes become their baseline
/// opcodes and every cache word is zeroed. All offsets are unchanged.
/// Validate framing and target arithmetic before writing any output. As
/// with decode, targets may lie outside the supplied slice. For a whole
/// code object use metadata::validate_code_object to also check boundaries.
pub fn deoptimize_stream(profile: Profile, bytes: &[u8], ip: u64, out: &mut [u8]) -> Result<usize> {
    check_snapshot(profile)?;
    if ip & 1 != 0 {
        return Err(Error::Alignment);
    }
    let scan = |mut dest: Option<&mut [u8]>| -> Result<()> {
        let mut offset = 0;
        while offset < bytes.len() {
            let at = ip.checked_add(offset as u64).ok_or(Error::Overflow)?;
            let i = parse(profile, &bytes[offset..], at, true)?;
            let end = offset + i.end;
            if let Some(buf) = dest.as_deref_mut() {
                let record = &mut buf[offset..end];
                record[..i.offset + 2].copy_from_slice(&bytes[offset..offset + i.offset + 2]);
                for p in (0..i.offset).step_by(2) {
                    record[p] = 144;
                }
                record[i.offset] = i.code;
                record[i.offset + 2..].fill(0);
            }
            offset = end;
        }
        Ok(())
    };
    scan(None)?;
    let buf = out
        .get_mut(..bytes.len())
        .ok_or(Error::Capacity(bytes.len()))?;
    scan(Some(buf))?;
    Ok(bytes.len())
}
