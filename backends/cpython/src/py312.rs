//! Changes from CPython 3.11 to the 3.12.10 baseline. The public opcode
//! map also contains monitoring and compiler-only forms, excluded here.

pub(super) const fn name(code: u8) -> Option<&'static str> {
    Some(match code {
        10 | 70 | 82 | 84 | 86 | 88 | 111 | 112 | 148 | 160 | 166 => return None,
        3 => "INTERPRETER_EXIT",
        4 => "END_FOR",
        5 => "END_SEND",
        17 => "RESERVED",
        26 => "BINARY_SLICE",
        27 => "STORE_SLICE",
        55 => "CLEANUP_THROW",
        87 => "LOAD_LOCALS",
        114 => "POP_JUMP_IF_FALSE",
        115 => "POP_JUMP_IF_TRUE",
        121 => "RETURN_CONST",
        127 => "LOAD_FAST_CHECK",
        128 => "POP_JUMP_IF_NOT_NONE",
        129 => "POP_JUMP_IF_NONE",
        141 => "LOAD_SUPER_ATTR",
        143 => "LOAD_FAST_AND_CLEAR",
        150 => "YIELD_VALUE",
        173 => "CALL_INTRINSIC_1",
        174 => "CALL_INTRINSIC_2",
        175 => "LOAD_FROM_DICT_OR_GLOBALS",
        176 => "LOAD_FROM_DICT_OR_DEREF",
        _ => return super::name(code),
    })
}

pub(super) const fn cache_words(code: u8) -> usize {
    match code {
        25 | 60 | 92 | 93 | 107 | 122 | 123 | 141 => 1,
        95 | 116 => 4,
        106 => 9,
        171 => 3,
        _ => 0,
    }
}

pub(super) fn stack_io(code: u8, arg: u32, taken: Option<bool>) -> Option<(u16, u16)> {
    Some(match code {
        3 => (1, 0),
        4 => (2, 0),
        5 | 174 => (2, 1),
        17 | 121 => (0, 0),
        26 => (3, 1),
        27 => (4, 0),
        55 => (3, 2),
        87 | 127 | 143 => (0, 1),
        // The compiler accounts for iterator/receiver cleanup at END_FOR
        // and END_SEND. Both taken and fallthrough have the same net effect.
        93 => (0, 1),
        106 => (1, 1 + (arg & 1) as u16),
        123 | 150 | 173 | 175 | 176 => (1, 1),
        141 => (3, 1 + (arg & 1) as u16),
        171 => (u16::try_from(arg).ok()?.checked_add(2)?, 1),
        _ => return super::stack_io(code, arg, taken),
    })
}

/// Resolve a `CALL_INTRINSIC_1` or `CALL_INTRINSIC_2` selector for CPython 3.12.
///
/// Selector zero names a diagnostic marker that is never emitted as a valid call.
pub const fn intrinsic_name(code: u8, selector: u32) -> Option<&'static str> {
    Some(match (code, selector) {
        (173, 0) => "INTRINSIC_1_INVALID",
        (173, 1) => "INTRINSIC_PRINT",
        (173, 2) => "INTRINSIC_IMPORT_STAR",
        (173, 3) => "INTRINSIC_STOPITERATION_ERROR",
        (173, 4) => "INTRINSIC_ASYNC_GEN_WRAP",
        (173, 5) => "INTRINSIC_UNARY_POSITIVE",
        (173, 6) => "INTRINSIC_LIST_TO_TUPLE",
        (173, 7) => "INTRINSIC_TYPEVAR",
        (173, 8) => "INTRINSIC_PARAMSPEC",
        (173, 9) => "INTRINSIC_TYPEVARTUPLE",
        (173, 10) => "INTRINSIC_SUBSCRIPT_GENERIC",
        (173, 11) => "INTRINSIC_TYPEALIAS",
        (174, 0) => "INTRINSIC_2_INVALID",
        (174, 1) => "INTRINSIC_PREP_RERAISE_STAR",
        (174, 2) => "INTRINSIC_TYPEVAR_WITH_BOUND",
        (174, 3) => "INTRINSIC_TYPEVAR_WITH_CONSTRAINTS",
        (174, 4) => "INTRINSIC_SET_FUNCTION_TYPE_PARAMS",
        _ => return None,
    })
}
