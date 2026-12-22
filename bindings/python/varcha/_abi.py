"""ctypes bindings for the Varcha C ABI. Pointers stay inside private calls."""
from __future__ import annotations

import ctypes as C
from functools import lru_cache
import os
from pathlib import Path
import sys

U8, U16, U32, U64 = C.c_uint8, C.c_uint16, C.c_uint32, C.c_uint64
I32, I64, Size, Ptr = C.c_int32, C.c_int64, C.c_size_t, C.c_void_p
P = C.POINTER
ABI_VERSION = 10
LIBRARY = {"win32": "varcha.dll", "darwin": "libvarcha.dylib"}.get(sys.platform, "libvarcha.so")


class Profile(C.Structure):
    _fields_ = [("target", U16), ("reserved", U16), ("mode", U32), ("options", U64),
                ("extensions", U64), ("extensions_1", U64), ("extensions_2", U64)]


class Name(C.Structure):
    _fields_ = [("data", Ptr), ("len", Size)]


class EvexOptions(C.Structure):
    _fields_ = [("mask", U8), ("zeroing", U8), ("broadcast", U8), ("rounding", U8)]


class VectorCandidate(C.Structure):
    _fields_ = [("name", Name), ("code", U32), ("bits", U16), ("prefix", U8), ("reserved", U8)]


class VectorOptions(C.Structure):
    _fields_ = [("address", U64), ("evex", EvexOptions), ("bits", U16),
                ("prefix", U8), ("reserved", U8)]


class VectorInfo(C.Structure):
    _fields_ = [("name", Name), ("code", U32), ("bits", U16), ("avx10_version", U8),
                ("opcode_map", U8), ("opcode", U8), ("pp", U8), ("w", U8),
                ("options", EvexOptions), ("bsr_access", U8), ("group_a", U8), ("group_b", U8),
                ("butterfly", U8), ("twiddle_select", U8), ("pair_select", U8),
                ("gentleman_sande", U8), ("reserved_control", U8),
                ("scale_format", U8), ("reserved_scale", U8), ("source_pair", U16 * 2),
                ("mxcsr_read", U16), ("mxcsr_written", U16)]


class MvexOptions(C.Structure):
    _fields_ = [("mask", U8), ("transform", U8), ("eviction", U8), ("reserved", U8)]


class KncInfo(C.Structure):
    _fields_ = [("name", Name), ("code", U32), ("opcode_map", U8), ("opcode", U8),
                ("pp", U8), ("w", U8), ("group", U8), ("mvex", U8),
                ("requires_mask", U8), ("writes_mask", U8), ("options", MvexOptions)]


class X86Processor(C.Structure):
    _fields_ = [("name", Name), ("vendor", Name), ("archive", Name),
                ("profile", Profile), ("flags", U32)]


class X86GenerationInfo(C.Structure):
    _fields_ = [("name", Name), ("excluded_by", U64), ("profile_bits", U64)]


class X86GenerationModel(C.Structure):
    _fields_ = [("name", Name), ("profile", Profile), ("generation", U32)]


class X86PadLockInfo(C.Structure):
    _fields_ = [("extensions", U64), ("operation", U8), ("repeat", U8),
                ("address_bits", U8), ("known_access", U8), ("gpr_read", U8),
                ("gpr_written", U8), ("memory_read", U8), ("memory_written", U8)]


class X86D3NowInfo(C.Structure):
    _fields_ = [("extensions", U64), ("selector", U8), ("reserved", U8)]


class X86Legacy38Info(C.Structure):
    _fields_ = [("reads_eax", U8), ("xmm_reads", U8), ("xmm_writes", U8)]


class X86StringInfo(C.Structure):
    _fields_ = [("minimum", U64), ("maximum", U64), ("source_index", U16),
                ("destination_index", U16), ("counter", U16), ("operation", U8),
                ("repeat", U8), ("element_bits", U8), ("address_bits", U8),
                ("source_segment", U8), ("step", C.c_int8), ("known_bounds", U8)]


class X86PrivilegeState(C.Structure):
    _fields_ = [("monitor_user", U8), ("vmx", U8), ("in_smm", U8), ("rsm_cpl0_only", U8)]


class X86CpuidTest(C.Structure):
    _fields_ = [("leaf", U32), ("subleaf", U32), ("mask", U32), ("value", U32),
                ("register", U8), ("at_least", U8), ("group", U8), ("reserved", U8)]


class X86Diagnostics(C.Structure):
    _fields_ = [("lock", U8), ("hint", U8), ("hle", U8), ("requires_ring0", U8), ("fault", U8),
                ("invalid_operand", U8), ("invalid_mode", U8)]


class Span(C.Structure):
    _fields_ = [("data", Ptr), ("len", Size)]


class CilPrefix(C.Structure):
    _fields_ = [("code", U32), ("value", U32)]


class CilMonoInfo(C.Structure):
    _fields_ = [("name", Span), ("pop", I32), ("push", I32),
                ("declared_pop", I32), ("declared_push", I32),
                ("width", U8), ("flow", U8), ("declared_flow", U8)]


class CilToken(C.Structure):
    _fields_ = [("value", U32), ("kind", U8)]


class CilTokenSite(C.Structure):
    _fields_ = [("offset", Size), ("token", CilToken)]


class CilOperator(C.Structure):
    _fields_ = [("name", Name), ("code", U32), ("argument", U8), ("width", U8),
                ("token", U8), ("prefix", U8), ("standalone", U8)]


class CilSignature(C.Structure):
    _fields_ = [("parameters", U16), ("has_this", U8), ("explicit_this", U8),
                ("returns_value", U8)]


class CilResolution(C.Structure):
    _fields_ = [("token", U32), ("signature", CilSignature)]


class CilEntry(C.Structure):
    _fields_ = [("offset", U32), ("height", U16)]


class CilStack(C.Structure):
    _fields_ = [("reachable", Size), ("maximum", U16)]


class CilMethod(C.Structure):
    _fields_ = [
        ("size", U32), ("local_signature", U32), ("len", Size), ("code_offset", Size),
        ("code_len", Size), ("instructions", Size), ("sections", Size), ("clauses", Size),
        ("max_stack", U16), ("fat", U8), ("init_locals", U8),
    ]


class CilSection(C.Structure):
    _fields_ = [("offset", Size), ("len", Size), ("first_clause", Size),
                ("clauses", Size), ("fat", U8)]


class CilClause(C.Structure):
    _fields_ = [(name, U32) for name in
                ("try_start", "try_end", "handler_start", "handler_end", "kind", "data")]


class CilMethodDef(C.Structure):
    _fields_ = [("token", U32), ("rva", U32), ("impl_flags", U16), ("method_flags", U16),
                ("name", Name), ("signature", Span)]


class Offset(C.Structure):
    _fields_ = [("old_offset", U64), ("new_offset", U64)]


class Token(C.Structure):
    _fields_ = [("offset", Size), ("len", Size), ("role", U8), ("operand", C.c_int8)]


class AddressName(C.Structure):
    _fields_ = [("address", U64), ("addend", I64), ("name", Span)]


class FormatOptions(C.Structure):
    _fields_ = [
        ("size", U32), ("syntax", U32), ("radix", U32), ("flags", U32),
        ("names", P(AddressName)), ("name_count", Size),
    ]


class X86FormatOptions(C.Structure):
    _fields_ = [
        ("size", U32), ("syntax", U32), ("flags", U64),
        ("first_operand_char_index", U32), ("tab_size", U32),
        ("hex_prefix", Span), ("hex_suffix", Span), ("decimal_prefix", Span),
        ("decimal_suffix", Span), ("octal_prefix", Span), ("octal_suffix", Span),
        ("binary_prefix", Span), ("binary_suffix", Span), ("digit_separator", Span),
        ("hex_group", U8), ("decimal_group", U8), ("octal_group", U8), ("binary_group", U8),
        ("number_base", U8), ("immediates", U8), ("memory_size", U8), ("reserved", U8),
        ("conditions", U8 * 12), ("reserved_tail", U32),
    ]


class RenderCounts(C.Structure):
    _fields_ = [("bytes", Size), ("tokens", Size)]


class X87Condition(C.Structure):
    _fields_ = [("read", U16), ("written", U16), ("cleared", U16), ("undefined", U16),
                ("if_complete", U16), ("c1", U8), ("reserved", U8)]


class X86Observation(C.Structure):
    _fields_ = [
        ("source", Name), ("set", U32), ("cleared", U32),
        ("from_prior", U32), ("from_product", U32), ("width", U8), ("guard_mask", U8),
    ]


class X86ResultObservation(C.Structure):
    _fields_ = [("flags", X86Observation), ("from_result", U32)]


class X86OperandObservation(C.Structure):
    _fields_ = [("result", X86ResultObservation), ("overflow_operand_mask", U64),
                ("overflow_carry", U8), ("overflow_invert", U8), ("reserved", U8),
                ("carry_operand_mask", U8)]


class X86Detail(C.Structure):
    _fields_ = [
        ("read", U32), ("written", U32), ("cleared", U32), ("set", U32),
        ("undefined_flags", U32), ("may_preserve", U32), ("definitely_overwritten", U32),
        ("observed_set", U32), ("observed_clear", U32), ("guard_mask", U8),
        ("prefix_len", U8), ("opcode_offset", U8), ("opcode_len", U8),
        ("modrm", U8), ("sib", U8), ("displacement", U8), ("displacement_len", U8),
        ("immediate", U8), ("immediate_len", U8), ("immediate2", U8), ("immediate2_len", U8),
        ("source", Ptr), ("source_len", Size)
    ]


class Cursor(C.Structure):
    _fields_ = [("ip", U64), ("a", U64), ("b", U64), ("position", Size)]


class ArmLoopInfo(C.Structure):
    _fields_ = [("gpr_read", U16), ("gpr_written", U16), ("conditional_gpr_write", U16),
                ("cache", U8), ("cache_read", U8), ("ltpsize_read", U8), ("ltpsize_write", U8),
                ("conditional_ltpsize_write", U8), ("link_bytes", U8), ("set_bti", U8),
                ("constrained", U8), ("element_bits", U8), ("needs_mve", U8),
                ("allows_it", U8), ("reserved", U8)]


class ArmMstateInfo(C.Structure):
    _fields_ = [("s_read", U32), ("s_written", U32), ("fpscr_read", U32), ("fpscr_written", U32),
                ("vpr_read", U32), ("vpr_written", U32), ("gpr_read", U16), ("gpr_written", U16),
                ("memory_bytes", U16), ("selector", U8), ("sfpa_read", U8), ("sfpa_written", U8),
                ("fpdscr_ns_read", U8), ("memory_read", U8), ("memory_written", U8),
                ("secure_only", U8), ("privileged", U8), ("requires_v81", U8),
                ("context_dependent", U8), ("inactive_nop", U8), ("constrained", U8), ("reserved", U8 * 2)]


class ArmMcpInfo(C.Structure):
    _fields_ = [
        ("gpr_read", U16), ("gpr_written", U16), ("coprocessor", U8),
        ("kind", U8), ("address", U8), ("second", U8), ("long_transfer", U8),
        ("writeback", U8), ("constrained", U8), ("reserved_cp", U8),
    ]


class ArmCdeInfo(C.Structure):
    _fields_ = [("s_read", U32), ("s_written", U32), ("gpr_read", U16), ("gpr_written", U16),
                ("immediate", U16), ("coprocessor", U8), ("bank", U8), ("class_id", U8),
                ("accumulate", U8), ("immediate_bits", U8), ("mask_before", U8), ("mask_after", U8),
                ("constrained", U8), ("p0_read", U8), ("reserved", U8)]


class ArmPredicateInfo(C.Structure):
    _fields_ = [("next", Cursor), ("kind", U8), ("slots_after", U8), ("condition", U8),
                ("vector_then", U8), ("invert_p0", U8), ("reserved", U8 * 3)]


class ArmMveInfo(C.Structure):
    _fields_ = [("gpr_read", U16), ("gpr_written", U16), ("q_read", U8), ("q_written", U8),
                ("p0_read", U8), ("p0_written", U8), ("may_set_qc", U8), ("floating_point", U8),
                ("mask_before", U8), ("mask_after", U8), ("constrained", U8), ("element_bits", U8)]


class ArmVfpInfo(C.Structure):
    _fields_ = [("options", U64), ("immediate", C.c_double), ("writeback", C.c_int16),
                ("predicable", U8), ("has_immediate", U8), ("has_list", U8), ("reserved", U8 * 3)]


class ArmNeonInfo(C.Structure):
    _fields_ = [("suffix", Name), ("options", U64), ("immediate", C.c_double),
                ("a32_code", U32), ("t32_code", U32), ("undefined_registers", U32),
                ("allows_it", U8), ("has_immediate", U8), ("reserved", U8 * 2)]


class ArmStructureForm(C.Structure):
    _fields_ = [("alignment_bits", U16), ("kind", U8), ("update", U8), ("load", U8),
                ("fields", U8), ("element_bits", U8), ("registers", U8), ("stride", U8),
                ("reserved", U8 * 3)]


class ArmStructureInfo(C.Structure):
    _fields_ = [("form", ArmStructureForm), ("a32_code", U32), ("t32_code", U32),
                ("register_mask", U32), ("transfer_bytes", U8), ("reserved", U8 * 3)]


class ArmStatusForm(C.Structure):
    _fields_ = [("name", Name), ("code", U32), ("register_id", U16),
                ("action", U8), ("bank", U8), ("selector", U8), ("mask", U8),
                ("requires_dsp", U8), ("requires_security", U8), ("requires_pacbti", U8),
                ("reserved", U8 * 3)]


class ArmThumbImmForm(C.Structure):
    _fields_ = [("name", Name), ("code", U32), ("reserved", U32)]


class ArmRBarrier(C.Structure):
    _fields_ = [("kind", U8), ("option", U8), ("reserved_option", U8), ("optional", U8),
                ("domain", U8), ("access", U8), ("scope", U8)]


class ArmControl32Form(C.Structure):
    _fields_ = [("name", Name), ("code", U32), ("arity", U8),
                ("allows_predicate", U8), ("available", U8), ("no_effect", U8)]


class ArmThumbMemOp(C.Structure):
    _fields_ = [("kind", U8), ("address", U8), ("rt", U8), ("rt2", U8), ("base", U8),
                ("index", U8), ("lsl", U8), ("reserved", U8), ("displacement", I32), ("target", U32)]


class ArmThumbMemInfo(C.Structure):
    _fields_ = [("op", ArmThumbMemOp), ("gpr_read", U16), ("gpr_written", U16), ("writeback", I32),
                ("bytes", U8), ("load", U8), ("signed_load", U8), ("stack", U8),
                ("negative_zero", U8), ("updates_base", U8), ("constrained", U8), ("reserved", U8)]


class ArmPrefetchOp(C.Structure):
    _fields_ = [("hint", U8), ("address", U8), ("base", U8), ("index", U8),
                ("subtract", U8), ("shift", U8), ("amount", U8), ("reserved", U8),
                ("displacement", I32), ("target", U32)]


class ArmPrefetchInfo(C.Structure):
    _fields_ = [("op", ArmPrefetchOp), ("gpr_read", U16), ("negative_zero", U8), ("reserved", U8)]


class ArmMediaForm(C.Structure):
    _fields_ = [("name", Name), ("a32_code", U32), ("t32_code", U32),
                ("requires_dsp", U8), ("reserved", U8 * 3)]


class ArmTransferInfo(C.Structure):
    _fields_ = [(name, U16) for name in (
        "gpr_read", "gpr_written", "user_read", "user_written", "unknown_store",
    )] + [(name, U8) for name in (
        "addressing", "base", "banked_sp", "load", "reads_spsr", "restores_cpsr", "bytes",
    )] + [("first_offset", C.c_int8), ("writeback", C.c_int8), ("reserved", U8)]




class Operand(C.Structure):
    _fields_ = [
        ("value", U64), ("displacement", I64), ("data", Ptr), ("len", Size),
        ("base", U16), ("index", U16), ("width", U16), ("kind", U8),
        ("scale", U8), ("has_target", U8),
    ]


class Effects(C.Structure):
    _fields_ = [
        ("read", U32), ("written", U32), ("cleared", U32), ("set", U32),
        ("undefined_flags", U32), ("pop", I32), ("push", I32), ("reads", U8), ("writes", U8),
    ]


class X86Use(C.Structure):
    _fields_ = [
        ("location", Operand), ("segment", U16), ("zero_extends_to", U16),
        ("access", U8), ("role", U8), ("slot", U8), ("address_bits", U8),
        ("vsib_bits", U8), ("reserved", U8 * 7),
    ]


class X86AddressValue(C.Structure):
    _fields_ = [("reg", U16), ("element", U8), ("element_bits", U8),
                ("reserved", U32), ("value", U64)]


class X86UsageInfo(C.Structure):
    _fields_ = [("effects", Effects), ("stack_delta", I64), ("unknown", U32),
                ("has_stack_delta", U8), ("reserved", U8 * 3)]


class Conditional(C.Structure):
    _fields_ = [("effects", Effects), ("default_flags", U32), ("condition", U8), ("taken", U8)]


class ArmVector(C.Structure):
    _fields_ = [(name, U32) for name in ("vector_read", "vector_written", "gpr_read", "gpr_written")]


class ArmSystemOp(C.Structure):
    _fields_ = [("name", Name), ("option", Name), ("code", U32),
                ("arguments", U8), ("nxs", U8), ("reserved", U16)]


class ArmSystem(C.Structure):
    _fields_ = [("name", Name), ("id", U16), ("fields", U8 * 5)]


class ArmMopsForm(C.Structure):
    _fields_ = [("name", Name), ("options", U64), ("extensions", U64), ("code", U32),
                ("operation", U8), ("stage", U8), ("read_access", U8), ("write_access", U8)]


class ArmMopsRegisters(C.Structure):
    _fields_ = [("destination", U8), ("count", U8), ("source", U8), ("reserved", U8)]


class ArmMopsInfo(C.Structure):
    _fields_ = [("form", ArmMopsForm), ("gpr_read", U32), ("gpr_written", U32),
                ("option_b_only", U32), ("registers", ArmMopsRegisters),
                ("reads_data", U8), ("writes_data", U8), ("writes_tags", U8),
                ("granule", U8), ("constrained", U8), ("reserved", U8 * 3)]


class ArmMteForm(C.Structure):
    _fields_ = [("name", Name), ("options", U64), ("code", U32),
                ("operation", U8), ("address", U8), ("reserved", U8 * 2)]


class ArmMteResolvedAddress(C.Structure):
    _fields_ = [("address", U64), ("writeback", U64), ("writeback_reg", U16),
                ("written_bytes", U16), ("granules", U8), ("reserved", U8 * 3)]


class ArmMteInfo(C.Structure):
    _fields_ = [("form", ArmMteForm), ("gpr_read", U32), ("gpr_written", U32),
                ("tags", U8), ("block", U8), ("data_write", U8), ("reads_exclude", U8),
                ("privileged", U8), ("constrained", U8), ("granules", U8), ("written_bytes", U8)]


class ArmFpAtomicInfo(C.Structure):
    _fields_ = [("extensions", U64), ("code", U32), ("gpr_read", U32), ("v_read", U32),
                ("v_written", U32), ("operation", U8), ("precision", U8), ("access", U8),
                ("order", U8), ("element_bits", U8), ("returns_old", U8), ("tagchecked", U8),
                ("reads_fpcr", U8), ("writes_fpsr", U8), ("reserved", U8 * 7)]


class ArmOrderedInfo(C.Structure):
    _fields_ = [("gpr_read", U32), ("gpr_written", U32),
                ("vector_read", U32), ("vector_written", U32),
                ("order", U8), ("effective_order", U8), ("element_bits", U8),
                ("elements", U8), ("writeback", U8), ("constrained", U8),
                ("tagchecked", U8), ("reserved", U8)]


class ArmLsuiInfo(C.Structure):
    _fields_ = [("extensions", U64), ("gpr_read", U32), ("gpr_written", U32),
                ("vector_read", U32), ("vector_written", U32),
                ("operation", U8), ("order", U8), ("effective_order", U8),
                ("element_bits", U8), ("elements", U8), ("read_bytes", U8),
                ("written_bytes", U8), ("address", U8), ("vector", U8),
                ("writeback", U8), ("non_temporal", U8), ("conditional_write", U8),
                ("constrained", U8), ("tagchecked", U8), ("reserved", U8 * 2)]


class ArmRcwInfo(C.Structure):
    _fields_ = [("extensions", U64), ("gpr_read", U32), ("gpr_written", U32),
                ("operation", U8), ("order", U8), ("effective_order", U8),
                ("element_bits", U8), ("elements", U8), ("conditional_write", U8),
                ("constrained", U8), ("tagchecked", U8), ("soft", U8), ("reserved", U8 * 7)]


class ArmResolvedAddress(C.Structure):
    _fields_ = [("address", U64), ("writeback", U64), ("writeback_reg", U16),
                ("reserved", U8 * 6)]


class ArmLoadInfo(C.Structure):
    _fields_ = [("gpr_read", U32), ("gpr_written", U32),
                ("read_bytes", U8), ("written_bytes", U8),
                ("prefetch", U8), ("constrained", U8)]


class ArmBranch64Form(C.Structure):
    _fields_ = [("name", Name), ("options", U64), ("code", U32),
                ("uses_condition", U8), ("compare_bits", U8), ("reserved", U8 * 2)]


class ArmPAuthForm(C.Structure):
    _fields_ = [("name", Name), ("options", U64), ("code", U32),
                ("arity", U8), ("is_load", U8), ("writeback", U8), ("has_label", U8)]


class ArmPAuthHint(C.Structure):
    _fields_ = [("name", Name), ("selector", U8), ("reserved", U8 * 7)]


class ArmPAuthInfo(C.Structure):
    _fields_ = [("options", U64), ("gpr_read", U32), ("gpr_written", U32),
                ("gpr_read_if_pacm", U32), ("read_bytes", U8), ("pc_read", U8),
                ("pc_read_if_pacm", U8), ("pacm_written", U8), ("exception_return", U8),
                ("inactive_hint", U8), ("reserved", U8 * 6)]


class ArmIntegerForm(C.Structure):
    _fields_ = [("name", Name), ("options", U64), ("code", U32),
                ("conditional", U8), ("reserved", U8 * 3)]


class ArmFpRef(C.Structure):
    _fields_ = [("view", U8), ("index", U8)]


class ArmSaturation(C.Structure):
    _fields_ = [("options", U64), ("registers", ArmVector), ("fpsr_may_set", U32),
                ("source_bits", U8), ("result_bits", U8), ("lanes", U8), ("source_start", U8),
                ("result_start", U8), ("indexed_lane", U8), ("accumulator", U8), ("available", U8),
                ("reserved", U32)]


class ArmFpStatus(C.Structure):
    _fields_ = [("options", U64), ("available", U8), ("fpcr_read", U8), ("fpsr_may_set", U8),
                ("merge_operand", U8), ("reserved", U8 * 4)]


class ArmFpControls(C.Structure):
    _fields_ = [("options", U64), ("extensions", U64), ("fpmr_read", U64),
                ("available", U8), ("fpcr_read", U8), ("fpsr_known", U8),
                ("fpsr_may_set", U8), ("merge_operand", U8), ("reserved", U8 * 3)]


class ArmFpLaneInputs(C.Structure):
    _fields_ = [("vd", U8), ("vn", U8), ("vm", U8)]


class ArmFpBf16(C.Structure):
    _fields_ = [("status", ArmFpStatus), ("registers", ArmVector), ("operation", U8),
                ("result_lanes", U8), ("indexed_lane", U8), ("reserved", U8),
                ("inputs", ArmFpLaneInputs * 4)]


class ArmFpComplex(C.Structure):
    _fields_ = [("status", ArmFpStatus), ("registers", ArmVector), ("rotation", U16),
                ("element_bits", U8), ("result_lanes", U8), ("indexed_lane", U8),
                ("accumulator", U8), ("reserved", U8 * 2), ("inputs", ArmFpLaneInputs * 8)]


class ArmFpArithmetic(C.Structure):
    _fields_ = [("status", ArmFpStatus), ("registers", ArmVector), ("layout", U8),
                ("element_bits", U8), ("source_lanes", U8), ("result_lanes", U8),
                ("indexed_lane", U8), ("accumulator", U8), ("compare_zero", U8), ("reserved", U8)]


class ArmFpConversion(C.Structure):
    _fields_ = [("status", ArmFpStatus), ("registers", ArmVector), ("rounding", U8),
                ("source_bits", U8), ("result_bits", U8), ("lanes", U8), ("source_start", U8),
                ("result_start", U8), ("indexed_lane", U8), ("accumulator", U8), ("scale", U8),
                ("integer_limit", U8), ("reserved", U8 * 6)]


class ArmFpInfo(C.Structure):
    _fields_ = [("registers", ArmVector), ("effects", Effects), ("condition", U8),
                ("condition_known", U8), ("condition_passed", U8), ("reserved", U8)]


class ArmMixedForm(C.Structure):
    _fields_ = [("name", Name), ("options", U64), ("code", U32),
                ("operation", U8), ("shape", U8), ("dst", U8), ("src", U8),
                ("destination", U8), ("uses_fpcr", U8), ("uses_fpmr", U8),
                ("element_bytes", U8), ("table_count", U8), ("segments", U8),
                ("reserved", U8 * 2)]


class ArmMixedRegisters(C.Structure):
    _fields_ = [("shape", U8), ("d", U8), ("n", U8), ("m", U8),
                ("index", U8), ("reserved", U8 * 3)]


class ArmSmeInfo(C.Structure):
    _fields_ = [
        ("options", U64), ("byte_offset", I64),
        ("vector_read", U32), ("vector_written", U32), ("gpr_read", U32), ("gpr_written", U32),
        ("transfer_bytes", U32), ("predicate_read", U16), ("predicate_written", U16),
        ("za_read", U16), ("za_written", U16), ("element_bits", U16 * 5), ("za_bits", U16),
        ("memory_bits", U16), ("registers", U8 * 5), ("stride", U8 * 5),
        ("zt0_read", U8), ("zt0_written", U8), ("state_required", U8),
        ("state_written", U8), ("state_value", U8), ("orientation", U8),
        ("za_slices", U8), ("vgx", U8), ("memory_vectors", U8), ("scaled", U8),
        ("non_temporal", U8), ("reserved", U8),
    ]


class ArmSmeInfoEx(C.Structure):
    _fields_ = [("info", ArmSmeInfo), ("extensions", U64)]


class ArmSmeTileForm(C.Structure):
    _fields_ = [("name", Name), ("code", U32), ("za_bits", U16), ("orientation", U8),
                ("count", U8), ("shape", U8), ("reserved", U8 * 7)]


class ArmSmeOuterForm(C.Structure):
    _fields_ = [("name", Name), ("options", U64), ("extensions", U64),
                ("code", U32), ("tile_bits", U16), ("source_bits", U16),
                ("layout", U8), ("left_count", U8), ("right_count", U8), ("reserved", U8 * 5)]


class ArmSmeArrayForm(C.Structure):
    _fields_ = [("name", Name), ("code", U32), ("za_bits", U16), ("source_bits", U16),
                ("vgx", U8), ("shape", U8), ("slices", U8), ("left_count", U8),
                ("right_count", U8), ("lanes", U8), ("left_aligned", U8), ("reserved", U8)]


class ArmSmeTransferForm(C.Structure):
    _fields_ = [("name", Name), ("code", U32), ("element_bits", U16),
                ("count", U8), ("stride", U8), ("address", U8),
                ("store", U8), ("non_temporal", U8), ("reserved", U8 * 5)]


class ArmSmeOuterArgs(C.Structure):
    _fields_ = [("layout", U8), ("za", U8), ("zn", U8), ("zm", U8),
                ("pn", U8), ("pm", U8), ("zk", U8), ("index", U8)]


class ArmSmeChange(C.Structure):
    _fields_ = [("state", U8), ("reset_sve", U8), ("zero_za", U8), ("invalidate_za", U8)]


class ArmSveFpForm(C.Structure):
    _fields_ = [("name", Name), ("options", U64), ("extensions", U64),
                ("streaming_options", U64), ("streaming_extensions", U64), ("code", U32),
                ("element_bits", U16 * 5), ("fields", U8 * 5), ("policy", U8),
                ("reads", U8), ("writes", U8), ("lanes", U8), ("reads_fpmr", U8)]


class ArmMovprfxKind(C.Structure):
    _fields_ = [("element_bits", U16), ("policy", U8), ("predicate", U8)]


class ArmMovprfxInfo(C.Structure):
    _fields_ = [("verdict", U8), ("violation", U8), ("operand", U8), ("reserved", U8)]


class ArmSveInfo(C.Structure):
    _fields_ = [
        ("options", U64), ("byte_offset", I64), ("footprint", U32),
        ("vector_read", U32), ("vector_written", U32),
        ("gpr_read", U32), ("gpr_written", U32),
        ("predicate_read", U16), ("predicate_written", U16),
        ("element_bits", U16 * 4), ("memory_bits", U16),
        ("immediate_shift", U8), ("policy", U8), ("ffr_read", U8),
        ("ffr_written", U8), ("first_fault", U8), ("address", U8),
        ("registers", U8), ("divisor", U8), ("transfer_bytes", U16),
        ("address_bits", U8), ("extend", U8), ("signed_load", U8), ("non_temporal", U8),
    ]


class ArmSveInfoEx(C.Structure):
    _fields_ = [("info", ArmSveInfo), ("extensions", U64), ("streaming_options", U64),
                ("streaming_extensions", U64), ("prefetch", U8), ("replicate_bytes", U8),
                ("minimum_vl", U16), ("reserved", U8 * 4)]


class ArmSveArithmetic(C.Structure):
    _fields_ = [("element_bits", U16), ("shape", U8), ("policy", U8),
                ("tied", U8), ("reserved", U8 * 3)]


class ArmSvePerm(C.Structure):
    _fields_ = [("alternative_extensions", U64), ("element_bits", U16),
                ("minimum_vl_bits", U16), ("shape", U8), ("reserved", U8 * 3)]


class ArmSveShape(C.Structure):
    _fields_ = [("element_bits", U16), ("address", U8), ("address_bits", U8),
                ("extend", U8), ("scale", U8), ("predicate", U8), ("reserved", U8)]


class ArmScalar64Info(C.Structure):
    _fields_ = [
        ("link", U64), ("effects", Effects), ("w_read", U32), ("x_read", U32),
        ("w_written", U32), ("x_written", U32), ("implicit_x_written", U32),
        ("gpr_read", U32), ("gpr_written", U32), ("flow", U8), ("has_link", U8),
        ("pc_relative", U8), ("pc_read", U8), ("condition_known", U8),
        ("condition_passed", U8), ("reserved", U8 * 2),
    ]


class ArmAtomicInfo(C.Structure):
    _fields_ = [(name, U8) for name in (
        "operation", "order", "effective_order", "element_bits", "elements",
        "conditional_write", "constrained", "reserved",
    )] + [("options", U64)]


class ArmAmx(C.Structure):
    _fields_ = [(name, U8) for name in ("reads", "writes", "undefined", "memory")]


class ArmAmxMemory(C.Structure):
    _fields_ = [("address", U64)] + [(name, U8) for name in (
        "bytes", "access", "bank", "first", "second", "half"
    )]


class Summary(C.Structure):
    _fields_ = [
        ("size", U32), ("code", U32), ("position", Size), ("len", Size),
        ("ip", U64), ("advance", U64), ("flow", U8), ("available", U8),
    ]


class X86FieldSummary(C.Structure):
    _fields_ = [
        ("size", U32), ("code", U32), ("position", Size), ("ip", U64), ("modifiers", U64),
        ("len", U8), ("advance", U8), ("flow", U8), ("available", U8),
        ("prefix_len", U8), ("opcode_offset", U8), ("opcode_len", U8), ("modrm", U8),
        ("sib", U8), ("displacement", U8), ("displacement_len", U8),
        ("immediate", U8), ("immediate_len", U8), ("immediate2", U8), ("immediate2_len", U8),
    ]


class X86Inst(C.Structure):
    _fields_ = [("opaque", U64 * 6)]


class ArmInst(C.Structure):
    _fields_ = [("bits", U64 * 4)]


class ArmHeader(C.Structure):
    _fields_ = [
        ("size", U32), ("code", U32), ("ip", U64), ("modifiers", U64), ("word", U32),
        ("flow", U8), ("available", U8), ("operand_count", U8), ("reserved", U8),
    ]


class CilInst(C.Structure):
    _fields_ = [("words", U64 * 4)]


class CilHeader(C.Structure):
    _fields_ = [
        ("size", U32), ("code", U32), ("ip", U64), ("advance", U64),
        ("len", U8), ("opcode_offset", U8), ("flow", U8), ("available", U8),
        ("operand_count", U8), ("reserved", U8 * 3),
    ]


class X86Header(C.Structure):
    _fields_ = [
        ("size", U32), ("code", U32), ("ip", U64), ("modifiers", U64),
        ("len", U8), ("opcode_offset", U8), ("flow", U8), ("available", U8),
        ("mode", U8), ("operand_count", U8),
    ]


class ArmHint(C.Structure):
    _fields_ = [("name", Name), ("keyword", Name), ("selector", U8), ("assigned", U8),
                ("reserved", U8 * 6)]


class ArmCryptoForm(C.Structure):
    _fields_ = [("name", Name), ("options", U64), ("code", U32), ("reserved", U32)]


class ArmAddressing(C.Structure):
    _fields_ = [("kind", U8), ("extend", U8), ("shifted", U8), ("reserved", U8)]


class ArmEffectAudit(C.Structure):
    _fields_ = [("coverage", U8 * 6), ("detail", U8 * 6), ("complete", U8), ("reserved", U8 * 3)]


class X86Coverage(C.Structure):
    _fields_ = [("kind", U8), ("detail", U8)]


class X86EffectAudit(C.Structure):
    _fields_ = [("registers", X86Coverage), ("memory", X86Coverage), ("stack", X86Coverage),
                ("flags", X86Coverage), ("x87", X86Coverage), ("mxcsr", X86Coverage),
                ("complete", U8), ("reserved", U8 * 3)]


class X86Mxcsr(C.Structure):
    _fields_ = [("rounding", U8), ("daz", U8), ("ftz", U8), ("exceptions", U8), ("image", U8)]


class X87State(C.Structure):
    _fields_ = [("control", U8), ("tags", U8), ("status", U8), ("top_reset", U8)]


class X86Traits(C.Structure):
    _fields_ = [("far_offset", U64), ("far_selector", U16), ("far_offset_bits", U16),
                ("loaded_segment", U16), ("amx_pair", U16 * 2), ("operand_bits", U16),
                ("condition_reads", U32), ("address_bits", U8), ("condition", U8),
                ("far_pointer", U8), ("jmpabs", U8), ("xbegin", U8), ("xop", U8),
                ("simd0f", U8), ("amx", U8)]


class X86Register(C.Structure):
    _fields_ = [("bits", U16), ("register_class", U8), ("index", U8), ("high_byte", U8),
                ("reserved", U8 * 3)]


class X86Address(C.Structure):
    _fields_ = [("address", U64), ("field", U8), ("reserved", U8 * 7)]


class ArmArrangement(C.Structure):
    _fields_ = [("element_bits", U16 * 5), ("za_bits", U16), ("registers", U8 * 5),
                ("stride", U8 * 5), ("require", U8), ("uniform", U8), ("predicate", U8),
                ("shift", U8), ("vgx", U8), ("slices", U8), ("orientation", U8),
                ("extend", U8), ("address_bits", U8), ("reserved", U8 * 3)]


class X86OpKind(C.Structure):
    _fields_ = [("reg", U16), ("kind", U8), ("register_class", U8), ("field", U8),
                ("width", U8), ("reserved", U8 * 2)]


class X86OpInfo(C.Structure):
    _fields_ = [
        ("size", U32), ("code", U32), ("profile", Profile), ("query", U64), ("mnemonic", Name),
        ("flags", U32), ("memory_bits", U16), ("broadcast_bits", U16),
        ("mode", U8), ("modes", U8), ("encoding", U8), ("map", U8), ("prefix", U8),
        ("opcode", U8), ("group", U8), ("rm_group", U8), ("modrm", U8), ("has_modrm", U8),
        ("operand_size", U8), ("address_size", U8), ("w", U8), ("l", U8),
        ("operand_count", U8), ("shape", U8), ("operands", X86OpKind * 5),
    ]


class Instruction(C.Structure):
    _fields_ = [
        ("size", U32), ("code", U32), ("profile", Profile), ("origin", Cursor),
        ("advance", U64), ("modifiers", U64), ("bytes", Ptr), ("len", Size),
        ("opcode_offset", Size), ("operands", Operand * 5), ("effects", Effects),
        ("flow", U8), ("available", U8), ("mnemonic", C.c_char * 48),
    ]


class Item(C.Structure):
    _fields_ = [
        ("kind", U32), ("label", U32), ("operand", U32), ("alignment", U32),
        ("fill", U8), ("instruction", P(Instruction)), ("data", Ptr), ("len", Size),
    ]


class Block(C.Structure):
    _fields_ = [("base", U64), ("items", P(Item)), ("count", Size)]


class CodeBlock(C.Structure):
    _fields_ = [("profile", Profile), ("bytes", Ptr), ("len", Size), ("ip", U64), ("base", U64)]


class Mapping(C.Structure):
    _fields_ = [
        ("ip", U64), ("source_ip", U64), ("block", Size), ("index", Size),
        ("offset", Size), ("len", Size), ("source_len", Size), ("label", U32),
        ("has_label", U8), ("widened", U8), ("group_len", U8), ("group_index", U8),
    ]


class Result(C.Structure):
    _fields_ = [("size", Size), ("statement", Size), ("mappings", Size)]


class Symbol(C.Structure):
    _fields_ = [("label", U32), ("address", U64)]


class A64Veneer(C.Structure):
    _fields_ = [("return_ip", U64), ("gpr_written", U32), ("scratch", U8),
                ("guard_words", U8), ("address_words", U8), ("btype", U8)]


class PagePair(C.Structure):
    _fields_ = [("statement", Size), ("kind", U32), ("label", U32),
                ("address", U64), ("addend", I64)]


class Record(C.Structure):
    _fields_ = [
        ("statement", Size), ("offset", Size), ("len", Size),
        ("ip", U64), ("target", U64), ("label", U32), ("kind", U8),
        ("has_label", U8), ("expansion", U8), ("address_bits", U8),
    ]


class LayoutOptions(C.Structure):
    _fields_ = [
        ("size", U32), ("branches", U32), ("symbols", P(Symbol)), ("symbol_count", Size),
        ("records", P(Record)), ("record_capacity", Size), ("record_count", Size),
    ]


class EvmOp(C.Structure):
    _fields_ = [("name", Name), ("introduced", U32), ("available", U8), ("depth", U8), ("pop", U8), ("push", U8)]


class EvmStaticJump(C.Structure):
    _fields_ = [("push_offset", Size), ("jump_offset", Size), ("target", Size), ("raw_target", U8 * 32), ("kind", U8), ("has_target", U8), ("status", U8), ("pad", U8)]


class EvmStackAnalysis(C.Structure):
    _fields_ = [("block_count", Size), ("may_underflow", U8), ("may_overflow", U8), ("has_dynamic_jump", U8), ("evm_analysis_pad", U8)]


class EvmBlockState(C.Structure):
    _fields_ = [("block_start", Size), ("reachable", U8), ("entry_min", U16), ("entry_max", U16), ("underflow", U8), ("overflow", U8), ("joined", U8), ("evm_state_pad", U8)]


class EvmEofType(C.Structure):
    _fields_ = [("eof_inputs", U8), ("eof_outputs", U8), ("max_stack_height", U16)]


class EvmEofInfo(C.Structure):
    _fields_ = [("eof_types", Size), ("eof_codes", Size), ("eof_containers", Size), ("eof_data_offset", Size), ("eof_data_len", Size)]


class PythonCode(C.Structure):
    _fields_ = [("profile", Profile), ("code", Span), ("exceptions", Span), ("locations", Span), ("first_line", U32)]


class PythonHandler(C.Structure):
    _fields_ = [("start", U64), ("end", U64), ("target", U64), ("depth", U32), ("lasti", U8)]


class PythonPosition(C.Structure):
    _fields_ = [("start", U64), ("end", U64), ("line", I32), ("end_line", I32), ("column", I32), ("end_column", I32)]


class PythonCounts(C.Structure):
    _fields_ = [("instructions", Size), ("handlers", Size), ("positions", Size)]


class PythonCacheField(C.Structure):
    _fields_ = [("name", Name), ("words", U8)]


class PythonOpcode(C.Structure):
    _fields_ = [("code", U32), ("baseline", U32), ("name", Name), ("baseline_name", Name), ("cache_words", Size), ("cache_count", Size), ("fields", PythonCacheField * 5)]


class PythonOperands(C.Structure):
    _fields_ = [("kind", U8), ("flags", U8), ("comparison_mask", U8)]


class PythonWindow(C.Structure):
    _fields_ = [("inputs", U32), ("outputs", U32)]


class PythonStack(C.Structure):
    _fields_ = [("pop", U16), ("push", U16)]


class PythonSizes(C.Structure):
    _fields_ = [("exceptions", Size), ("locations", Size)]


class PythonSpliceSizes(C.Structure):
    _fields_ = [("code", Size), ("exceptions", Size), ("locations", Size)]


class PythonPycInfo(C.Structure):
    _fields_ = [("pyc_profile", Profile), ("pyc_magic", U8 * 4), ("pyc_flags", U32), ("mtime", U32), ("source_size", U32), ("check_source", U8), ("is_hash", U8), ("hash_bytes", U8 * 8)]


class PythonCodeObject(C.Structure):
    _fields_ = [("co_profile", Profile), ("co_argcount", U32), ("co_posonlyargcount", U32), ("co_kwonlyargcount", U32), ("co_nlocals", U32), ("co_stacksize", U32), ("co_flags", U32), ("co_firstlineno", U32), ("co_code", Span), ("co_exceptions", Span), ("co_locations", Span), ("co_filename", Span), ("co_name", Span), ("co_qualname", Span)]


class PythonStackEntry(C.Structure):
    _fields_ = [("py_offset", U64), ("py_height", U32)]


class PythonStackSummary(C.Structure):
    _fields_ = [("py_max_stack", U32), ("py_reachable", Size), ("py_total", Size)]


class WasmModule(C.Structure):
    _fields_ = [("size", U32), ("sections", Size), ("bodies", Size)]


class WasmSection(C.Structure):
    _fields_ = [("offset", Size), ("len", Size), ("payload_offset", Size), ("payload_len", Size), ("id", U8)]


class WasmBody(C.Structure):
    _fields_ = [("offset", Size), ("len", Size), ("locals_offset", Size), ("locals_len", Size), ("expression_offset", Size), ("expression_len", Size), ("index", U32)]


class WasmDiagnostic(C.Structure):
    _fields_ = [("offset", Size), ("function", U32), ("section", U8), ("has_function", U8), ("replacement", U8), ("valid", U8)]


class WasmOperator(C.Structure):
    _fields_ = [("name", Name), ("code", U32), ("available", U8), ("max_align", C.c_int8), ("lanes", U8), ("count", U8), ("arguments", U8 * 4)]


class WasmIndexEdit(C.Structure):
    _fields_ = [("space", U32), ("old_index", U32), ("new_index", U32)]


class WasmGcOperator(C.Structure):
    _fields_ = [("name", Name), ("code", U32), ("shape", U32), ("pop", I32), ("push", I32)]


class WasmHeap(C.Structure):
    _fields_ = [("abstract_type", U32), ("index", U32), ("nullable", U32)]


class WasmGcImmediate(C.Structure):
    _fields_ = [("shape", U32), ("type_index", U32), ("field", U32), ("count", U32), ("data", U32), ("element", U32), ("source_type", U32), ("depth", U32), ("source", WasmHeap), ("target", WasmHeap)]


class WasmCatch(C.Structure):
    _fields_ = [("kind", U32), ("tag", U32), ("depth", U32)]


class SimdOperator(C.Structure):
    _fields_ = [("name", Name), ("code", U32), ("inputs", U8 * 3), ("result", U8), ("shape", U8), ("lanes", U8), ("max_align", U8)]


class AtomicOperator(C.Structure):
    _fields_ = [("name", Name), ("code", U32), ("inputs", U8 * 3), ("result", U8), ("kind", U8), ("align", U8)]


class LuaConstant(C.Structure):
    _fields_ = [("integer", I64), ("number", C.c_double), ("text", Span), ("kind", U8)]


class LuaLocal(C.Structure):
    _fields_ = [("name", Span), ("start", Size), ("end", Size)]


class LuaRow(C.Structure):
    _fields_ = [("instruction", Instruction), ("line", Size), ("has_line", U8)]


class LuaCapture(C.Structure):
    _fields_ = [("in_stack", U8), ("index", U8), ("kind", U8)]


class LuaProto(C.Structure):
    _fields_ = [("size", U32), ("profile", Profile), ("source", Span), ("prototypes", Size), ("parent", Size), ("first_line", Size), ("last_line", Size), ("code_offset", Size), ("code_len", Size), ("constants", Size), ("children", Size), ("upvalues", Size), ("names", Size), ("locals", Size), ("rows", Size), ("parameters", U8), ("vararg", U8), ("stack_size", U8)]


class LuaTables(C.Structure):
    _fields_ = [("constants", P(LuaConstant)), ("constant_capacity", Size), ("children", P(Size)), ("child_capacity", Size), ("names", P(Span)), ("name_capacity", Size), ("locals", P(LuaLocal)), ("local_capacity", Size), ("rows", P(LuaRow)), ("row_capacity", Size)]


class LuaInput(C.Structure):
    _fields_ = [("kind", U32), ("value", I32)]


class LuaArithmeticInfo(C.Structure):
    _fields_ = [("metamethod", Name), ("left", LuaInput), ("right", LuaInput), ("event", U8), ("destination", U8)]


class LuaForLoopInfo(C.Structure):
    _fields_ = [("prep", Size), ("body", Size), ("step", Size), ("exit", Size), ("mode", U32), ("register_end", U16), ("base", U8), ("results", U8)]


class JitValue(C.Structure):
    _fields_ = [("integer", I64), ("uinteger", U64), ("number", C.c_double), ("imag", C.c_double), ("text", Span), ("child", Size), ("first", Size), ("array_count", Size), ("hash_count", Size), ("kind", U8)]


class JitUpvalue(C.Structure):
    _fields_ = [("name", Span), ("in_stack", U8), ("immutable", U8), ("index", U8)]


class JitProto(C.Structure):
    _fields_ = [("size", U32), ("profile", Profile), ("source", Span), ("prototypes", Size), ("index", Size), ("parent", Size), ("first_line", Size), ("last_line", Size), ("code_offset", Size), ("code_len", Size), ("gc_count", Size), ("numbers", Size), ("entries", Size), ("children", Size), ("upvalues", Size), ("locals", Size), ("rows", Size), ("flags", U8), ("proto_flags", U8), ("parameters", U8), ("stack_size", U8), ("has_debug", U8)]


class JitTables(C.Structure):
    _fields_ = [("gc", P(JitValue)), ("gc_capacity", Size), ("numbers", P(JitValue)), ("number_capacity", Size), ("entries", P(JitValue)), ("entry_capacity", Size), ("children", P(Size)), ("child_capacity", Size), ("upvalues", P(JitUpvalue)), ("upvalue_capacity", Size), ("locals", P(LuaLocal)), ("local_capacity", Size), ("rows", P(LuaRow)), ("row_capacity", Size)]


class JitTraceStart(C.Structure):
    _fields_ = [("pc", Size), ("trace", U32), ("word", U32)]


class JitPatchInfo(C.Structure):
    _fields_ = [("original", U32), ("trace", U16), ("kind", U8), ("header", U8)]


class JitForLoopInfo(C.Structure):
    _fields_ = [("prep", Size), ("body", Size), ("step", Size), ("exit", Size), ("register_end", U16), ("base", U8), ("results", U8), ("specialized", U8), ("fr2", U8)]


class JitDebugLocal(C.Structure):
    _fields_ = [("name", Span), ("start_pc", Size), ("end_pc", Size), ("special", U8)]


class JitDebugInfo(C.Structure):
    _fields_ = [("first_line", Size), ("line_span", Size), ("lines", P(Size)), ("line_count", Size), ("upvalue_names", P(Span)), ("upvalue_count", Size), ("locals", P(JitDebugLocal)), ("local_count", Size)]


class RiscvEffect(C.Structure):
    _fields_ = [("gpr_read", U32), ("gpr_write", U32), ("fpr_read", U32), ("fpr_write", U32), ("mem_bits", U16), ("mem_read", U8), ("mem_write", U8), ("atomic", U8), ("ordering", U8), ("csr_id", U16), ("has_csr", U8), ("csr_read", U8), ("csr_write", U8), ("reads_fcsr", U8), ("writes_fcsr", U8), ("fence", U8), ("rv_flow", U8)]


class RiscvFields(C.Structure):
    _fields_ = [("rv_word", U32), ("is_compressed", U8), ("rv_rd", U16), ("has_rd", U8), ("raw_rs1", U8), ("has_rs1", U8), ("raw_rs2", U8), ("has_rs2", U8), ("raw_rs3", U8), ("has_rs3", U8), ("rv_csr", U16), ("has_rv_csr", U8), ("rv_imm", I64), ("has_imm", U8)]


class EvmInst(C.Structure):
    _fields_ = [("evm_words", U64 * 4)]


class EvmHeader(C.Structure):
    _fields_ = [("evm_size", U32), ("evm_code", U32), ("evm_ip", U64), ("evm_advance", U64), ("evm_len", U8), ("evm_raw_len", U8), ("evm_fork", U8), ("evm_flow", U8), ("evm_available", U8), ("evm_short", U8), ("evm_operand_count", U8), ("evm_reserved", U8)]


class LuaInst(C.Structure):
    _fields_ = [("lua_words", U64 * 4)]


class LuaHeader(C.Structure):
    _fields_ = [("lua_size", U32), ("lua_code", U32), ("lua_ip", U64), ("lua_advance", U64), ("lua_modifiers", U64), ("lua_len", U8), ("lua_opcode", U8), ("lua_flow", U8), ("lua_available", U8), ("lua_operand_count", U8), ("lua_extra_words", U8), ("lua_reserved", U8 * 2)]


class CpythonInst(C.Structure):
    _fields_ = [("cpython_words", U64 * 4)]


class CpythonHeader(C.Structure):
    _fields_ = [("cpython_size", U32), ("cpython_code", U32), ("cpython_baseline", U32), ("cpython_ip", U64), ("cpython_advance", U64), ("cpython_modifiers", U64), ("cpython_len", U8), ("cpython_opcode_offset", U8), ("cpython_flow", U8), ("cpython_available", U8), ("cpython_operand_count", U8), ("cpython_reserved", U8 * 3), ("cpython_cache_words", Size)]


class WasmInst(C.Structure):
    _fields_ = [("wasm_words", U64 * 4)]


class WasmHeader(C.Structure):
    _fields_ = [("wasm_size", U32), ("wasm_code", U32), ("wasm_ip", U64), ("wasm_advance", U64), ("wasm_modifiers", U64), ("wasm_len", U8), ("wasm_opcode_offset", U8), ("wasm_flow", U8), ("wasm_available", U8), ("wasm_operand_count", U8), ("wasm_reserved", U8 * 3)]


class RiscvInst(C.Structure):
    _fields_ = [("riscv_words", U64 * 4)]


class RiscvHeader(C.Structure):
    _fields_ = [("riscv_size", U32), ("riscv_code", U32), ("riscv_ip", U64), ("riscv_advance", U64), ("riscv_modifiers", U64), ("riscv_word", U32), ("riscv_len", U8), ("riscv_flow", U8), ("riscv_available", U8), ("riscv_operand_count", U8), ("riscv_compressed", U8), ("riscv_reserved", U8 * 3)]


class MipsFp(C.Structure):
    _fields_ = [("fpr_read", U32), ("fpr_written", U32), ("gpr_read", U32), ("gpr_written", U32),
                ("control_read", U32), ("control_written", U32), ("fcc_read", U8), ("fcc_written", U8)]


class MipsRegister(C.Structure):
    _fields_ = [("name", Name), ("id", U16), ("kind", U8), ("index", U8)]


class MipsFcsr(C.Structure):
    _fields_ = [("read", U32), ("written", U32), ("conditional", U32),
                ("exceptions", U8), ("rounding", U8), ("reserved", U8 * 2)]


class MipsMicroAccess(C.Structure):
    _fields_ = [("gpr_read", U32), ("gpr_written", U32), ("register_mask", U32),
                ("memory_bits", U16), ("element_bits", U16), ("count", U8),
                ("memory_read", U8), ("memory_written", U8), ("partial", U8),
                ("unpredictable", U8), ("reserved", U8 * 3)]


class Mips16FormInfo(C.Structure):
    _fields_ = [("name", Name), ("code", U32), ("extended_code", U32), ("size", U8), ("reserved", U8 * 3)]


class Mips16Frame(C.Structure):
    _fields_ = [("arguments", U32), ("registers", U32), ("bytes", U16), ("reserved", U16)]


class Mips16Transfer(C.Structure):
    _fields_ = [("offset", C.c_int16), ("reg", U8), ("reserved", U8)]


class Mips16Access(C.Structure):
    _fields_ = [("gpr_read", U32), ("gpr_written", U32), ("link", U32), ("slot_origin", U32),
                ("stack_adjustment", C.c_int16), ("hi_read", U8), ("lo_read", U8),
                ("hi_written", U8), ("lo_written", U8), ("memory_read", U8),
                ("memory_written", U8), ("reads_pc", U8), ("exchange", U8),
                ("mode_from_register", U8), ("has_link", U8), ("has_slot_origin", U8),
                ("has_stack_adjustment", U8), ("has_frame", U8), ("transfer_count", U8),
                ("frame", Mips16Frame), ("transfers", Mips16Transfer * 14)]


class Mips16e2FormInfo(C.Structure):
    _fields_ = [("name", Name), ("code", U32), ("requires_mt", U8), ("reserved", U8 * 3)]


class Mips16e2Detail(C.Structure):
    _fields_ = [("conditional_gpr", U32), ("condition", U8), ("condition_register", U8),
                ("control", U8), ("register_id", U8), ("select", U8), ("reservation", U8),
                ("merge", U8), ("merge_bytes", U8 * 4), ("address_use", U8), ("hint", U8),
                ("barrier", U8), ("sync_type", U8), ("minimum_read", U8), ("minimum_written", U8),
                ("reserved", U8 * 3)]


class PowerFp(C.Structure):
    _fields_ = [("gpr_read", U32), ("gpr_written", U32), ("fpr_read", U32), ("fpr_written", U32),
                ("fpscr_read", U64), ("fpscr_written", U64), ("fpscr_undefined", U64)]


class PowerInteger(C.Structure):
    _fields_ = [("gpr_read", U32), ("gpr_written", U32), ("gpr_undefined", U32), ("byte_count_from_xer", U8)]


class PowerBranchInfo(C.Structure):
    _fields_ = [("link_address", U64), ("destination", U8), ("cr_test", U8),
                ("ctr_test", U8), ("prediction", U8), ("bh", U8),
                ("reserved_hint", U8), ("return_hint", U8), ("link", U8)]


class PowerAluInfo(C.Structure):
    _fields_ = [("result_undefined", U64), ("xer_read", U32), ("xer_written", U32),
                ("may_be_undefined", U8), ("overflow_enabled", U8), ("record", U8),
                ("reserved", U8 * 5)]


class PowerExtendedInfo(C.Structure):
    _fields_ = [("vsr_read", U64), ("vsr_written", U64), ("fpscr_read", U64),
                ("fpscr_written", U64), ("fpscr_undefined", U64), ("ctr_undefined", U64),
                ("fpr_read", U32), ("fpr_written", U32),
                ("special_read", U32), ("special_written", U32),
                ("family", U8), ("pair_operands", U8), ("round_to_odd", U8),
                ("conditional_trap", U8), ("reserved_hint", U8), ("reserved", U8 * 3)]


class PowerSystemInfo(C.Structure):
    _fields_ = [("special_read", U32), ("special_written", U32), ("spr", U16),
                ("privilege", U8), ("spr_read", U8), ("spr_written", U8),
                ("no_op", U8), ("conditional_trap", U8), ("address_only", U8),
                ("conditional_store", U8), ("undefined_hint", U8),
                ("implementation_specific", U8), ("requires_sf", U8), ("reserved", U8 * 4)]


class PowerSpr(C.Structure):
    _fields_ = [("name", Name), ("number", U16), ("bits", U8),
                ("read_privilege", U8), ("write_privilege", U8),
                ("read_alias", U8), ("write_alias", U8), ("reserved", U8)]


class PowerVector(C.Structure):
    _fields_ = [("gpr_read", U32), ("gpr_written", U32), ("vsr_read", U64), ("vsr_written", U64),
                ("vscr_read", U32), ("vscr_written", U32),
                ("fpscr_read", U64), ("fpscr_written", U64), ("fpscr_undefined", U64)]


class PowerVleContext(C.Structure):
    _fields_ = [("group", U8), ("load", U8)]


class PowerAtomicInfo(C.Structure):
    _fields_ = [("implicit_read", U32), ("operation", U16), ("element_bits", U16),
                ("function", U8), ("fc", U8), ("returns_value", U8), ("read_offset", C.c_int8),
                ("read_bytes", U8), ("write_bytes", U8), ("conditional_write", U8)]


class PowerMmaMasks(C.Structure):
    _fields_ = [("x", U8), ("y", U8), ("products", U8), ("has_products", U8)]


class PowerMmaInfo(C.Structure):
    _fields_ = [("vsr_read", U64), ("vsr_written", U64), ("vsr_undefined", U64),
                ("accumulator", U8), ("acc_read", U8), ("acc_written", U8), ("acc_undefined", U8),
                ("operation", U8), ("is_move", U8), ("rank", U8), ("columns", U8),
                ("saturates", U8), ("accumulates", U8), ("floating_point", U8),
                ("masked", U8), ("masks", PowerMmaMasks)]


class MipsInst(C.Structure):
    _fields_ = [("mips_words", U64 * 4)]


class MipsHeader(C.Structure):
    _fields_ = [("mips_size", U32), ("mips_code", U32), ("mips_ip", U64), ("mips_advance", U64),
                ("mips_modifiers", U64), ("mips_next_ip", U64), ("mips_state_a", U64), ("mips_state_b", U64),
                ("mips_len", U8), ("mips_flow", U8), ("mips_available", U8),
                ("mips_operand_count", U8), ("mips_wire", U8 * 4)]


class PowerInst(C.Structure):
    _fields_ = [("power_words", U64 * 4)]


class PowerHeader(C.Structure):
    _fields_ = [("power_size", U32), ("power_code", U32), ("power_ip", U64), ("power_advance", U64),
                ("power_modifiers", U64), ("power_next_ip", U64),
                ("power_len", U8), ("power_flow", U8), ("power_available", U8),
                ("power_operand_count", U8), ("power_reserved", U8 * 4), ("power_wire", U8 * 8)]


# Every entry in this SDK's C header must be present, even when a previous
# preview used the same ABI number. tools/check_native_abi.py checks parity.
REQUIRED_SYMBOLS = (
    "va_version",
    "va_instruction_size", "va_default", "va_check_profile", "va_preset_at",
    "va_option_at", "va_extension_at", "va_extension_1_at", "va_extension_2_at",
    "va_layout", "va_layout_ex", "va_diagnose", "va_seek", "va_step", "va_batch", "va_scan", "va_x86_scan_fields",
    "va_x86_scan_lengths",
    "va_x86_decode", "va_x86_inst_header", "va_x86_inst_operands", "va_x86_inst_mnemonic",
    "va_x86_inst_expand", "va_x86_form_name", "va_arm_decode", "va_arm_inst_header",
    "va_arm_inst_operands", "va_arm_inst_mnemonic", "va_arm_inst_expand", "va_arm_inst_format",
    "va_x86_forms", "va_x86_op_info_from_code", "va_x86_op_info_for", "va_x86_op_code_string",
    "va_x86_instruction_string", "va_x86_op_cpuid", "va_x86_representative",
    "va_format", "va_encode", "va_x86_details", "va_x86_conditional", "va_x86_observe",
    "va_x87_stack", "va_x87_condition", "va_x86_select", "va_x86_gpr", "va_x86_high8", "va_x86_segment", "va_x86_mnemonic_at",
    "va_x86_processor_at", "va_x86_processor_at_mode", "va_x86_cpuid", "va_x86_cpuid_for", "va_x86_diagnose", "va_x86_string_query", "va_x86_usage",
    "va_x86_usage_with_stack", "va_x86_virtual_address", "va_x86_bit_string_use",
    "va_x86_st", "va_x86_mm", "va_x86_padlock_query", "va_x86_d3now_query",
    "va_x86_padlock_query_for", "va_x86_padlock_features",
    "va_x86_legacy38_implicit", "va_x86_tmm",
    "va_x86_xmm", "va_x86_ymm", "va_x86_bsr0",
    "va_x86_push_flags", "va_x86_pop_flags", "va_x86_retf", "va_x86_mov_moffs",
    "va_x86_reserved_nop", "va_x86_vector_lookup",
    "va_x86_vector_candidates", "va_x86_select_vector", "va_x86_vector_options_query",
    "va_x86_vector_at", "va_x86_vector_query", "va_x86_vector_make",
    "va_x86_cr", "va_x86_dr", "va_x86_tr", "va_x86_bnd",
    "va_x86_zmm", "va_x86_opmask", "va_x86_knc_at", "va_x86_knc_query", "va_x86_knc_make",
    "va_render", "va_x86_format_defaults", "va_format_with", "va_x86_inst_format_with",
    "va_arm_vector_effects",
    "va_arm_fp_register", "va_arm_fp_identify", "va_arm_mixed_at",
    "va_arm_mixed_from_code", "va_arm_mixed_extensions", "va_arm_mixed_select", "va_arm_mixed_query",
    "va_arm_mixed_make", "va_arm_mixed_assemble",
    "va_arm_system_id", "va_arm_system_register",
    "va_arm_system_pair_register", "va_arm_system_register_named",
    "va_arm_system_register_for", "va_arm_amx_effects", "va_arm_amx_transfer",
    "va_arm_atomic_query", "va_arm_sve_query",
    "va_arm_branch64_at", "va_arm_branch64_make", "va_arm_compare_branch",
    "va_arm_pauth_at", "va_arm_pauth_from_code", "va_arm_pauth_named",
    "va_arm_pauth_hint_at", "va_arm_pauth_example", "va_arm_pauth_make",
    "va_arm_pauth_query",
    "va_arm_integer_at", "va_arm_integer_make", "va_arm_hint_make",
    "va_arm_system_op_at", "va_arm_system_op_query", "va_arm_system_op_make",
    "va_arm_system64_at", "va_arm_system64_make",
    "va_arm_load_at", "va_arm_load_make", "va_arm_load_query", "va_arm_load_address",
    "va_arm_ordered_at", "va_arm_ordered_make", "va_arm_ordered_query",
    "va_arm_atomic_at", "va_arm_atomic_select", "va_arm_atomic_make",
    "va_arm_lsui_at", "va_arm_lsui_select", "va_arm_lsui_make", "va_arm_lsui_query",
    "va_arm_rcw_at", "va_arm_rcw_make", "va_arm_rcw_registers", "va_arm_rcw_query",
    "va_arm_fpatomic_at", "va_arm_fpatomic_select", "va_arm_fpatomic_registers",
    "va_arm_fpatomic_make", "va_arm_fpatomic_query",
    "va_arm_mte_at", "va_arm_mte_make", "va_arm_mte_query", "va_arm_mte_resolve",
    "va_arm_mte_select", "va_arm_mte_from_code", "va_arm_mte_memory",
    "va_arm_mops_at", "va_arm_mops_select", "va_arm_mops_named",
    "va_arm_mops_from_code", "va_arm_mops_query", "va_arm_mops_make",
    "va_arm_mops_build", "va_arm_mops_sequence", "va_arm_mops_decode_group",
    "va_arm_mops_check_group", "va_arm_mops_encode_group", "va_arm_mops_scan",
    "va_arm_sme_query", "va_arm_sme_transition", "va_arm_sme_tile", "va_arm_sme_make",
    "va_arm_sme_query_ex", "va_arm_sme_minimum_svl",
    "va_arm_sme_tile_at", "va_arm_sme_tile_from_code", "va_arm_sme_tile_query",
    "va_arm_sme_tile_select", "va_arm_sme_tile_example",
    "va_arm_sme_outer_at", "va_arm_sme_outer_from_code",
    "va_arm_sme_outer_query", "va_arm_sme_outer_make",
    "va_arm_sme_array_at", "va_arm_sme_array_from_code",
    "va_arm_sme_array_query", "va_arm_sme_array_select",
    "va_arm_sme_transfer_at", "va_arm_sme_transfer_from_code", "va_arm_sme_transfer_query",
    "va_arm_sme_transfer_select", "va_arm_sme_transfer_memory", "va_arm_sme_transfer_build",
    "va_arm_sve_extra_at", "va_arm_sve_unary_at", "va_arm_sve_unary_select",
    "va_arm_sve_query_ex", "va_arm_sve_transfer_at", "va_arm_sve_transfer_select",
    "va_arm_sve_arithmetic_at", "va_arm_sve_arithmetic_select", "va_arm_sve_arithmetic_info",
    "va_arm_sve_perm_at", "va_arm_sve_perm_select", "va_arm_sve_perm_info",
    "va_arm_sve_memory", "va_arm_sve_transfer_build",
    "va_arm_sve_intx_at", "va_arm_sve_intx_select",
    "va_arm_sve_register", "va_arm_sve_form", "va_arm_sve_make",
    "va_arm_sve_fp_at", "va_arm_sve_fp_from_code",
    "va_arm_sve_fp_query", "va_arm_sve_fp_make",
    "va_x86_conditional_move", "va_x86_usage_with_repeat", "va_x86_diagnose_with",
    "va_x86_double_shift_overflow", "va_x86_double_shift_overflow_cl",
    "va_x86_masked_memory_use", "va_x86_mvex_masked_memory_use",
    "va_x86_observe_operand", "va_x86_observe_result",
    "va_exact", "va_check_item", "va_layout_pairs", "va_a64_veneer_info",
    "va_arm_select", "va_arm_condition_holds", "va_arm_crypto_make", "va_arm_simd_make",
    "va_arm_fp_assemble", "va_arm_fp_constant", "va_arm_fp_query", "va_arm_fp_controls_query",
    "va_arm_fp_status_query", "va_arm_fp_arithmetic_query", "va_arm_fp_bf16_query",
    "va_arm_fp_complex_query", "va_arm_fp_conversion_make", "va_arm_fp_conversion_query",
    "va_arm_movprfx_make", "va_arm_movprfx_encode_pair", "va_arm_movprfx_prepend",
    "va_arm_movprfx_query", "va_arm_saturation_make", "va_arm_saturation_query",
    "va_arm_scalar64_query",
    "va_arm_select_with", "va_arm_audit", "va_arm_sve_fp_controls_query",
    "va_arm_sme_fp_controls_query", "va_arm_streaming_query",
    "va_x86_inst_pack", "va_arm_inst_pack", "va_x86_shorten", "va_x86_promote", "va_x86_set_relative_ip_width",
    "va_arm_crypto_at", "va_arm_crypto_from_code", "va_arm_integer_from_code",
    "va_arm_branch64_from_code", "va_arm_branch64_example", "va_arm_condition",
    "va_map_offset", "va_stream_map_offset",
    "va_arm_hint_at", "va_arm_hint_query", "va_arm_amx_query", "va_arm_amx_make",
    "va_x86_select_knc", "va_x86_select_query", "va_x86_operation", "va_x86_traits_query",
    "va_x86_relative_target_bits", "va_x86_register_query", "va_x86_encode_fields",
    "va_x86_audit", "va_x86_mxcsr_query", "va_x87_state_query", "va_render_with",
    "va_arm_select_arranged", "va_arm_arrangement_query", "va_arm_scalable_forms",
    "va_arm_sme_accepts_length", "va_arm_sme_tile_index", "va_relocate", "va_x86_inst_usage",
    "va_x86_generation_at", "va_x86_generation_query", "va_x86_form_generation",
    "va_x86_profile_generation", "va_x86_generation_model_at",
    "va_x86_address_operand", "va_x86_set_address", "va_x86_address_span",
    "va_arm_transfer_query", "va_arm_table_target",
    "va_arm_coprocessor_at", "va_arm_coprocessor_make",
    "va_arm_mstate_at", "va_arm_mstate_make", "va_arm_mstate_query",
    "va_arm_mve_at", "va_arm_mve_make", "va_arm_mve_query",
    "va_arm_loop_at", "va_arm_loop_make", "va_arm_loop_query",
    "va_arm_thumb16_at", "va_arm_thumb16_make",
    "va_arm_branch32_make", "va_arm_predicate_query",
    "va_arm_predicate_with_state", "va_arm_predicate_encode_group",
    "va_arm_cde_at", "va_arm_cde_select", "va_arm_cde_make", "va_arm_cde_query",
    "va_arm_mcp_at", "va_arm_mcp_select", "va_arm_mcp_make", "va_arm_mcp_query",
    "va_arm_vfp_at", "va_arm_vfp_query", "va_arm_vfp_register", "va_arm_vfp_make",
    "va_arm_neon_at", "va_arm_neon_query", "va_arm_neon_register", "va_arm_neon_make",
    "va_arm_structure_at", "va_arm_structure_select", "va_arm_structure_memory",
    "va_arm_structure_make", "va_arm_structure_query",
    "va_arm_thumb_imm_at", "va_arm_thumb_imm_make",
    "va_arm_thumb_shift_at", "va_arm_thumb_shift_make",
    "va_arm_thumb_mem_make", "va_arm_thumb_mem_query",
    "va_arm_status_at", "va_arm_status_make", "va_arm_status_query",
    "va_arm_media_at", "va_arm_media_make",
    "va_arm_control32_at", "va_arm_control32_named", "va_arm_control32_from_code",
    "va_arm_control32_query", "va_arm_control32_make", "va_arm_r_barrier_query",
    "va_arm_adr32", "va_arm_prefetch_select", "va_arm_prefetch_query", "va_arm_prefetch_make",
    "va_cil_mono_operator", "va_cil_operators", "va_cil_select", "va_cil_simple", "va_cil_constant", "va_cil_variable", "va_cil_reference", "va_cil_branch", "va_cil_raw_prefix", "va_cil_switch", "va_cil_with_switch_targets", "va_cil_with_prefixes", "va_cil_with_tokens", "va_cil_switch_targets", "va_cil_prefixes", "va_cil_parse_signature", "va_cil_parse_local_signature", "va_cil_pe_methods", "va_cil_pe_method_body", "va_cil_pe_token_name", "va_cil_pe_analyze_method", "va_cil_pe_verify_method", "va_cil_decode", "va_cil_inst_header", "va_cil_inst_operands", "va_cil_inst_mnemonic", "va_cil_inst_expand", "va_cil_inst_pack", "va_cil_inst_format", "va_cil_inst_encode", "va_cil_tokens", "va_cil_method_tokens", "va_cil_token_sites", "va_cil_method_token_sites", "va_cil_method_replace_tokens", "va_cil_analyze_stack", "va_cil_analyze_stack_locals", "va_cil_effects", "va_cil_read", "va_cil_replace",
    "va_evm_opcode", "va_evm_make", "va_evm_dependency", "va_evm_declare_jump", "va_evm_push", "va_evm_value",
    "va_evm_is_jumpdest", "va_evm_select", "va_evm_build_jumpdests", "va_evm_validate_jumps", "va_evm_analyze_stack", "va_evm_parse_eof",
    "va_evm_validate_eof", "va_python_opcode_info", "va_python_monitoring_event", "va_python_resolve_monitoring", "va_python_make", "va_python_operand_spec",
    "va_python_select", "va_python_canonical", "va_python_compiler_window", "va_python_compare", "va_python_load_attr", "va_python_stack_io",
    "va_python_deoptimize", "va_python_deoptimize_stream", "va_python_read", "va_python_remap", "va_python_splice", "va_python_pyc_header",
    "va_python_pyc_codes", "va_python_analyze_stack", "va_wasm_from_encoding", "va_wasm_operators", "va_wasm_select", "va_wasm_depths",
    "va_wasm_br_table", "va_wasm_with_depths", "va_wasm_with_labels", "va_wasm_remap", "va_wasm_read", "va_wasm_check_body",
    "va_wasm_validate", "va_wasm_replace", "va_wasm_gc", "va_wasm_gc_immediate_of", "va_wasm_gc_make", "va_wasm_ref_eq",
    "va_wasm_catches", "va_wasm_exception", "va_wasm_tag_types", "va_wasm_replace_tags", "va_wasm_atomic", "va_wasm_simd",
    "va_lua_read", "va_lua_capture_at", "va_lua_arithmetic", "va_lua_for_loop", "va_lua_word_lines", "va_lua_splice",
    "va_lua_splice_with_debug", "va_lua_rewrite_with_debug", "va_lua_select", "va_lua_verify", "va_jit_read", "va_jit_patch",
    "va_jit_recover_snapshot", "va_jit_snapshot_for", "va_jit_for_loop", "va_jit_debug_locals", "va_jit_splice", "va_jit_splice_with_debug",
    "va_jit_rewrite_with_debug", "va_jit_verify", "va_riscv_select", "va_riscv_auipc_addi", "va_riscv_auipc_jalr", "va_riscv_reg_name",
    "va_riscv_csr_name", "va_riscv_effects", "va_evm_decode", "va_evm_inst_header", "va_evm_inst_operands", "va_evm_inst_mnemonic",
    "va_evm_inst_expand", "va_evm_inst_pack", "va_evm_inst_to_bits", "va_evm_inst_from_bits", "va_evm_inst_effects", "va_evm_inst_format",
    "va_evm_inst_encode", "va_evm_inst_push_value", "va_evm_inst_is_short", "va_lua_decode", "va_lua_inst_header", "va_lua_inst_operands",
    "va_lua_inst_mnemonic", "va_lua_inst_expand", "va_lua_inst_pack", "va_lua_inst_to_bits", "va_lua_inst_from_bits", "va_lua_inst_effects",
    "va_lua_inst_format", "va_lua_inst_encode", "va_lua_inst_capture_bytes", "va_lua_inst_companion_word", "va_cpython_decode", "va_cpython_inst_header",
    "va_cpython_inst_operands", "va_cpython_inst_mnemonic", "va_cpython_inst_expand", "va_cpython_inst_pack", "va_cpython_inst_to_bits", "va_cpython_inst_from_bits",
    "va_cpython_inst_effects", "va_cpython_inst_format", "va_cpython_inst_encode", "va_cpython_inst_cache_bytes", "va_cpython_inst_reconstruct_bytes", "va_cpython_inst_arg",
    "va_cpython_inst_target", "va_wasm_decode", "va_wasm_inst_header", "va_wasm_inst_operands", "va_wasm_inst_mnemonic", "va_wasm_inst_expand",
    "va_wasm_inst_pack", "va_wasm_inst_to_bits", "va_wasm_inst_from_bits", "va_wasm_inst_effects", "va_wasm_inst_format", "va_wasm_inst_encode",
    "va_riscv_decode", "va_riscv_inst_header", "va_riscv_inst_fields", "va_riscv_inst_operands", "va_riscv_inst_mnemonic", "va_riscv_inst_expand",
    "va_riscv_inst_pack", "va_riscv_inst_to_bits", "va_riscv_inst_from_bits", "va_riscv_inst_effects", "va_riscv_inst_format", "va_riscv_inst_encode",
    "va_mips_fp_effects", "va_mips_fcsr_effects", "va_mips_fp_register", "va_mips_fpr",
    "va_mips_standard_effects", "va_mips_micro_effects", "va_mips_micro_make", "va_mips_micro_multiple",
    "va_mips_standard_make", "va_mips_pc_relative", "va_mips_bank_id", "va_mips_bank_register",
    "va_mips16_form_at", "va_mips16_make", "va_mips16_branch", "va_mips16_jump",
    "va_mips16_register_jump", "va_mips16_stack", "va_mips16_with_slot", "va_mips16_effects",
    "va_mips16e2_form_at", "va_mips16e2_example", "va_mips16e2_effects",
    "va_power_integer_effects", "va_power_fp_effects", "va_power_vector_effects",
    "va_power_classic_at", "va_power_classic_select", "va_power_classic_make", "va_power_branch_query",
    "va_power_alu_at", "va_power_alu_select", "va_power_alu_make", "va_power_alu_query",
    "va_power_extended_at", "va_power_extended_select", "va_power_extended_make", "va_power_extended_query",
    "va_power_system_at", "va_power_system_select", "va_power_system_make", "va_power_system_query",
    "va_power_spr_at", "va_power_spr_query", "va_power_spr_select", "va_power_spr_make",
    "va_power_vle_make", "va_power_vle_branch", "va_power_vle_context_query",
    "va_power_atomic_query", "va_power_mma_query", "va_power_atomic", "va_power_move_acc", "va_power_ger",
    "va_mips_select", "va_mips_decode", "va_mips_decode_state", "va_mips_inst_header", "va_mips_inst_profile",
    "va_mips_inst_next_ip", "va_mips_inst_operand_count", "va_mips_inst_operands", "va_mips_inst_mnemonic",
    "va_mips_inst_expand", "va_mips_inst_pack", "va_mips_inst_to_bits", "va_mips_inst_from_bits",
    "va_mips_inst_effects", "va_mips_inst_format", "va_mips_inst_encode",
    "va_power_select", "va_power_decode", "va_power_inst_header", "va_power_inst_profile",
    "va_power_inst_next_ip", "va_power_inst_operand_count", "va_power_inst_operands", "va_power_inst_mnemonic",
    "va_power_inst_expand", "va_power_inst_pack", "va_power_inst_to_bits", "va_power_inst_from_bits",
    "va_power_inst_effects", "va_power_inst_format", "va_power_inst_encode",
)


def _load_error(message: str) -> ImportError:
    if os.environ.get("VARCHA_LIBRARY"):
        return ImportError(f"{message}. Update or unset VARCHA_LIBRARY to use the matching library.")
    return ImportError(f"{message}. Install the matching platform wheel or rebuild the native library.")


def library_path() -> Path:
    if override := os.environ.get("VARCHA_LIBRARY"):
        try:
            return Path(override).resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            raise _load_error(f"Cannot resolve VARCHA_LIBRARY={override!r}") from exc
    package = Path(__file__).resolve().parent
    if (package / LIBRARY).is_file():
        return package / LIBRARY
    if (package / "../../c/include/varcha.h").is_file():
        return (package / "../../../target/release" / LIBRARY).resolve()
    raise _load_error(f"The Varcha package at {package} does not contain {LIBRARY}")


@lru_cache(maxsize=1)
def lib() -> C.CDLL:
    path = library_path()
    try:
        dll = C.CDLL(str(path))
    except OSError as exc:
        raise _load_error(f"Unable to load Varcha at {path} ({exc})") from exc
    if not hasattr(dll, "va_version"):
        raise _load_error(f"Varcha library at {path} lacks the required va_version entry point")
    dll.va_version.argtypes, dll.va_version.restype = [], U32
    actual = dll.va_version()
    if actual != ABI_VERSION:
        raise _load_error(f"Incompatible Varcha ABI at {path}. Expected {ABI_VERSION}, got {actual}")
    missing = [symbol for symbol in REQUIRED_SYMBOLS if not hasattr(dll, symbol)]
    if missing:
        raise _load_error(f"Varcha ABI {actual} at {path} lacks required exports {', '.join(missing)}")
    dll.va_instruction_size.argtypes, dll.va_instruction_size.restype = [], Size
    size = dll.va_instruction_size()
    if size != C.sizeof(Instruction):
        raise _load_error(f"Incompatible Varcha instruction layout at {path}. "
                          f"Expected {C.sizeof(Instruction)} bytes, got {size}")
    dll.va_default.argtypes = [U16, P(Profile)]
    dll.va_check_profile.argtypes = [Profile]
    dll.va_check_profile.restype = I32
    dll.va_render.argtypes = [P(Instruction), P(FormatOptions), Ptr, Size, P(Token), Size, P(RenderCounts)]
    dll.va_render.restype = I32
    dll.va_preset_at.argtypes = [U16, Size, P(Name), P(Profile)]
    dll.va_preset_at.restype = I32
    dll.va_option_at.argtypes = [U16, Size, P(Name), P(U64)]
    dll.va_option_at.restype = I32
    dll.va_extension_at.argtypes = [U16, Size, P(Name), P(U64)]
    dll.va_extension_at.restype = I32
    dll.va_extension_1_at.argtypes = [U16, Size, P(Name), P(U64)]
    dll.va_extension_1_at.restype = I32
    dll.va_extension_2_at.argtypes = [U16, Size, P(Name), P(U64)]
    dll.va_extension_2_at.restype = I32
    dll.va_x86_processor_at.argtypes = [Size, P(X86Processor)]
    dll.va_x86_processor_at.restype = I32
    dll.va_x86_processor_at_mode.argtypes = [Size, U32, P(X86Processor)]
    dll.va_x86_processor_at_mode.restype = I32
    dll.va_x86_usage.argtypes = [P(Instruction), P(X86UsageInfo), P(X86Use), Size, P(Size)]
    dll.va_x86_usage.restype = I32
    dll.va_x86_usage_with_stack.argtypes = [P(Instruction), U32, P(X86UsageInfo), P(X86Use), Size, P(Size)]
    dll.va_x86_usage_with_stack.restype = I32
    dll.va_x86_usage_with_repeat.argtypes = [
        P(Instruction), U32, U64, P(X86UsageInfo), P(X86Use), Size, P(Size)]
    dll.va_x86_usage_with_repeat.restype = I32
    dll.va_x86_virtual_address.argtypes = [P(X86Use), U8, P(X86AddressValue), Size, P(U64)]
    dll.va_x86_virtual_address.restype = I32
    dll.va_x86_bit_string_use.argtypes = [P(Instruction), U64, P(X86Use), P(U8)]
    dll.va_x86_bit_string_use.restype = I32
    dll.va_x86_masked_memory_use.argtypes = [P(Instruction), U64, P(X86Use), P(U8), P(U64)]
    dll.va_x86_masked_memory_use.restype = I32
    dll.va_x86_mvex_masked_memory_use.argtypes = [
        P(Instruction), U64, U32, U64, P(X86Use), P(U8), P(U64)]
    dll.va_x86_mvex_masked_memory_use.restype = I32
    dll.va_x86_cpuid.argtypes = [P(Instruction), P(X86CpuidTest), Size, P(Size)]
    dll.va_x86_cpuid.restype = I32
    dll.va_x86_cpuid_for.argtypes = [P(Instruction), U32, P(X86CpuidTest), Size, P(Size)]
    dll.va_x86_cpuid_for.restype = I32
    dll.va_x86_diagnose.argtypes = [P(Instruction), I32, P(X86Diagnostics)]
    dll.va_x86_diagnose.restype = I32
    dll.va_x86_diagnose_with.argtypes = [P(Instruction), I32, X86PrivilegeState, P(X86Diagnostics)]
    dll.va_x86_diagnose_with.restype = I32
    dll.va_x86_string_query.argtypes = [P(Instruction), U64, U32, P(X86StringInfo)]
    dll.va_x86_string_query.restype = I32
    dll.va_x86_st.argtypes = [U8, P(Operand)]
    dll.va_x86_st.restype = I32
    dll.va_x86_mm.argtypes = [U8, P(Operand)]
    dll.va_x86_mm.restype = I32
    dll.va_x86_tmm.argtypes = [U8, P(Operand)]
    dll.va_x86_tmm.restype = I32
    dll.va_x86_cr.argtypes = [U8, U16, P(Operand)]
    dll.va_x86_cr.restype = I32
    dll.va_x86_dr.argtypes = [U8, U16, P(Operand)]
    dll.va_x86_dr.restype = I32
    dll.va_x86_tr.argtypes = [U8, P(Operand)]
    dll.va_x86_tr.restype = I32
    dll.va_x86_bnd.argtypes = [U8, P(Operand)]
    dll.va_x86_bnd.restype = I32
    dll.va_x86_zmm.argtypes = [U8, P(Operand)]
    dll.va_x86_zmm.restype = I32
    dll.va_x86_opmask.argtypes = [U8, P(Operand)]
    dll.va_x86_opmask.restype = I32
    for func in (dll.va_x86_xmm, dll.va_x86_ymm):
        func.argtypes = [U8, P(Operand)]
        func.restype = I32
    dll.va_x86_bsr0.argtypes = [P(Operand)]
    dll.va_x86_bsr0.restype = I32
    for fn in (dll.va_x86_push_flags, dll.va_x86_pop_flags):
        fn.argtypes = [Profile, U8, P(Instruction)]
        fn.restype = I32
    dll.va_x86_retf.argtypes = [Profile, U8, P(U16), P(Instruction)]
    dll.va_x86_retf.restype = I32
    for fn in (dll.va_x86_mov_moffs, dll.va_x86_reserved_nop):
        fn.argtypes = [Profile, U8, P(Operand), P(Operand), P(Instruction)]
        fn.restype = I32
    dll.va_x86_vector_lookup.argtypes = [Name, P(VectorCandidate), Size, P(Size), P(U16)]
    dll.va_x86_vector_lookup.restype = I32
    dll.va_x86_vector_candidates.argtypes = [P(VectorCandidate), Size, P(Size)]
    dll.va_x86_vector_candidates.restype = I32
    dll.va_x86_select_vector.argtypes = [Profile, Name, P(Operand), Size, VectorOptions, P(Instruction)]
    dll.va_x86_select_vector.restype = I32
    dll.va_x86_vector_options_query.argtypes = [P(Instruction), P(VectorOptions)]
    dll.va_x86_vector_options_query.restype = I32
    dll.va_x86_vector_at.argtypes = [Size, P(VectorInfo)]
    dll.va_x86_vector_at.restype = I32
    dll.va_x86_vector_query.argtypes = [P(Instruction), P(VectorInfo)]
    dll.va_x86_vector_query.restype = I32
    dll.va_x86_vector_make.argtypes = [Profile, U32, P(Operand), Size, EvexOptions, P(Instruction)]
    dll.va_x86_vector_make.restype = I32
    dll.va_x86_knc_at.argtypes = [Size, P(KncInfo)]
    dll.va_x86_knc_at.restype = I32
    dll.va_x86_knc_query.argtypes = [P(Instruction), P(KncInfo)]
    dll.va_x86_knc_query.restype = I32
    dll.va_x86_knc_make.argtypes = [Profile, U32, P(Operand), Size, MvexOptions, P(Instruction)]
    dll.va_x86_knc_make.restype = I32
    dll.va_x86_legacy38_implicit.argtypes = [P(Instruction), P(X86Legacy38Info)]
    dll.va_x86_legacy38_implicit.restype = I32
    dll.va_x86_d3now_query.argtypes = [P(Instruction), P(X86D3NowInfo)]
    dll.va_x86_d3now_query.restype = I32
    dll.va_x86_padlock_query.argtypes = [P(Instruction), P(X86PadLockInfo)]
    dll.va_x86_padlock_query.restype = I32
    dll.va_x86_padlock_query_for.argtypes = [P(Instruction), U32, P(X86PadLockInfo)]
    dll.va_x86_padlock_query_for.restype = I32
    dll.va_x86_padlock_features.argtypes = [U32, U32, P(U64), P(U64)]
    dll.va_x86_padlock_features.restype = I32
    dll.va_x86_details.argtypes = [P(Instruction), U32, I32, P(X86Detail)]
    dll.va_x86_details.restype = I32
    dll.va_x86_gpr.argtypes = [U8, U16, P(Operand)]
    dll.va_x86_gpr.restype = I32
    dll.va_x86_high8.argtypes = [U8, P(Operand)]
    dll.va_x86_high8.restype = I32
    dll.va_x86_segment.argtypes = [U8, P(Operand)]
    dll.va_x86_segment.restype = I32
    dll.va_x86_mnemonic_at.argtypes = [Size, P(Name)]
    dll.va_x86_mnemonic_at.restype = I32
    dll.va_x86_select.argtypes = [Profile, Name, P(Operand), Size, U32, P(Instruction)]
    dll.va_x86_select.restype = I32
    dll.va_x86_observe.argtypes = [P(Instruction), U32, I32, P(U32), P(U64), P(X86Observation)]
    dll.va_x86_observe.restype = I32
    dll.va_x86_observe_result.argtypes = [P(Instruction), U32, I32, P(U32), P(U64), P(U64),
                                          P(X86ResultObservation)]
    dll.va_x86_observe_result.restype = I32
    dll.va_x86_observe_operand.argtypes = [P(Instruction), U32, I32, P(U32), P(U64), P(U64),
                                           P(U64), P(X86OperandObservation)]
    dll.va_x86_observe_operand.restype = I32
    dll.va_x86_double_shift_overflow.argtypes = [P(Instruction), U32, U64, U64, P(U8)]
    dll.va_x86_double_shift_overflow.restype = I32
    dll.va_x86_double_shift_overflow_cl.argtypes = [P(Instruction), U32, U64, U64, U8, P(U8)]
    dll.va_x86_double_shift_overflow_cl.restype = I32
    dll.va_x87_stack.argtypes = [P(Instruction), P(U32)]
    dll.va_x87_stack.restype = I32
    dll.va_x87_condition.argtypes = [P(Instruction), P(X87Condition)]
    dll.va_x87_condition.restype = I32
    dll.va_x86_conditional.argtypes = [P(Instruction), U32, P(Conditional)]
    dll.va_x86_conditional.restype = I32
    dll.va_x86_conditional_move.argtypes = [P(Instruction), U32, P(Effects)]
    dll.va_x86_conditional_move.restype = I32
    dll.va_arm_vector_effects.argtypes = [P(Instruction), P(ArmVector)]
    dll.va_arm_vector_effects.restype = I32
    dll.va_arm_fp_register.argtypes = [U8, U8, P(Operand)]
    dll.va_arm_fp_register.restype = I32
    dll.va_arm_fp_identify.argtypes = [U16, P(ArmFpRef)]
    dll.va_arm_fp_identify.restype = I32
    dll.va_arm_fp_constant.argtypes = [U8, C.c_double, P(Operand)]
    dll.va_arm_fp_constant.restype = I32
    dll.va_arm_fp_assemble.argtypes = [Profile, U64, Name, I32, P(Operand), Size, P(Instruction)]
    dll.va_arm_fp_assemble.restype = I32
    dll.va_arm_fp_query.argtypes = [P(Instruction), I32, P(ArmFpInfo)]
    dll.va_arm_fp_query.restype = I32
    dll.va_arm_saturation_query.argtypes = [P(Instruction), P(ArmSaturation)]
    dll.va_arm_saturation_query.restype = I32
    for make in (dll.va_arm_simd_make, dll.va_arm_crypto_make):
        make.argtypes = [Profile, U64, U32, P(Operand), Size, P(Instruction)]
        make.restype = I32
    dll.va_arm_saturation_make.argtypes = [Profile, U64, U32, P(Operand), Size, P(Instruction)]
    dll.va_arm_saturation_make.restype = I32
    dll.va_arm_fp_bf16_query.argtypes = [P(Instruction), P(ArmFpBf16)]
    dll.va_arm_fp_bf16_query.restype = I32
    dll.va_arm_fp_complex_query.argtypes = [P(Instruction), P(ArmFpComplex)]
    dll.va_arm_fp_complex_query.restype = I32
    dll.va_arm_fp_arithmetic_query.argtypes = [P(Instruction), P(ArmFpArithmetic)]
    dll.va_arm_fp_arithmetic_query.restype = I32
    dll.va_arm_fp_conversion_query.argtypes = [P(Instruction), P(ArmFpConversion)]
    dll.va_arm_fp_conversion_query.restype = I32
    dll.va_arm_fp_conversion_make.argtypes = [Profile, U64, U32, P(Operand), Size, P(Instruction)]
    dll.va_arm_fp_conversion_make.restype = I32
    dll.va_arm_fp_controls_query.argtypes = [P(Instruction), I32, P(ArmFpControls)]
    dll.va_arm_fp_controls_query.restype = I32
    dll.va_arm_fp_status_query.argtypes = [P(Instruction), I32, P(ArmFpStatus)]
    dll.va_arm_fp_status_query.restype = I32
    dll.va_arm_mixed_at.argtypes = [Size, P(ArmMixedForm)]
    dll.va_arm_mixed_at.restype = I32
    dll.va_arm_mixed_from_code.argtypes = [U32, P(ArmMixedForm)]
    dll.va_arm_mixed_from_code.restype = I32
    dll.va_arm_mixed_extensions.argtypes = [U32, P(U64)]
    dll.va_arm_mixed_extensions.restype = I32
    dll.va_arm_mixed_select.argtypes = [U8, U8, U8, U8, P(ArmMixedForm)]
    dll.va_arm_mixed_select.restype = I32
    dll.va_arm_mixed_query.argtypes = [P(Instruction), P(ArmMixedForm)]
    dll.va_arm_mixed_query.restype = I32
    dll.va_arm_mixed_assemble.argtypes = [Profile, U64, U32, ArmMixedRegisters, P(Instruction)]
    dll.va_arm_mixed_assemble.restype = I32
    dll.va_arm_mixed_make.argtypes = [Profile, U64, U32, P(Operand), Size, P(Instruction)]
    dll.va_arm_mixed_make.restype = I32
    dll.va_arm_sve_query.argtypes = [P(Instruction), U16, P(ArmSveInfo)]
    dll.va_arm_sve_query.restype = I32
    dll.va_arm_sve_query_ex.argtypes = [P(Instruction), U16, P(ArmSveInfoEx)]
    dll.va_arm_sve_query_ex.restype = I32
    dll.va_arm_sve_extra_at.argtypes = [Size, P(Instruction)]
    dll.va_arm_sve_extra_at.restype = I32
    dll.va_arm_sve_unary_at.argtypes = [Size, P(Instruction)]
    dll.va_arm_sve_unary_at.restype = I32
    dll.va_arm_sve_unary_select.argtypes = [Name, U16, U16, U8, P(U32)]
    dll.va_arm_sve_unary_select.restype = I32
    dll.va_arm_sve_arithmetic_info.argtypes = [U32, P(ArmSveArithmetic)]
    dll.va_arm_sve_arithmetic_info.restype = I32
    dll.va_arm_sve_arithmetic_at.argtypes = [Size, P(Instruction)]
    dll.va_arm_sve_arithmetic_at.restype = I32
    dll.va_arm_sve_arithmetic_select.argtypes = [Name, U16, U8, P(U32)]
    dll.va_arm_sve_arithmetic_select.restype = I32
    dll.va_arm_sve_perm_info.argtypes = [U32, P(ArmSvePerm)]
    dll.va_arm_sve_perm_info.restype = I32
    dll.va_arm_sve_perm_at.argtypes = [Size, P(Instruction)]
    dll.va_arm_sve_perm_at.restype = I32
    dll.va_arm_sve_perm_select.argtypes = [Name, U16, U8, P(U32)]
    dll.va_arm_sve_perm_select.restype = I32
    dll.va_arm_sve_transfer_at.argtypes = [Size, P(Instruction)]
    dll.va_arm_sve_transfer_at.restype = I32
    dll.va_arm_sve_transfer_select.argtypes = [Name, ArmSveShape, P(U32)]
    dll.va_arm_sve_transfer_select.restype = I32
    dll.va_arm_sve_memory.argtypes = [U32, U16, U16, I64, P(Operand)]
    dll.va_arm_sve_memory.restype = I32
    dll.va_arm_sve_transfer_build.argtypes = [Profile, U64, U32, U8, U8, P(Operand), P(Instruction)]
    dll.va_arm_sve_transfer_build.restype = I32
    dll.va_arm_sve_intx_at.argtypes = [Size, P(Instruction)]
    dll.va_arm_sve_intx_at.restype = I32
    dll.va_arm_sve_intx_select.argtypes = [Name, U16, U16, U8, P(U32)]
    dll.va_arm_sve_intx_select.restype = I32
    dll.va_arm_sve_register.argtypes = [U8, U8, P(Operand)]
    dll.va_arm_sve_register.restype = I32
    dll.va_arm_sve_form.argtypes = [U8, U16, P(U32)]
    dll.va_arm_sve_form.restype = I32
    dll.va_arm_sve_make.argtypes = [Profile, U64, U32, P(Operand), Size, P(Instruction)]
    dll.va_arm_sve_make.restype = I32
    dll.va_arm_sve_fp_at.argtypes = [Size, P(ArmSveFpForm)]
    dll.va_arm_sve_fp_at.restype = I32
    dll.va_arm_sve_fp_from_code.argtypes = [U32, P(ArmSveFpForm)]
    dll.va_arm_sve_fp_from_code.restype = I32
    dll.va_arm_sve_fp_query.argtypes = [P(Instruction), P(ArmSveFpForm)]
    dll.va_arm_sve_fp_query.restype = I32
    dll.va_arm_sve_fp_make.argtypes = [Profile, U64, U32, P(U64), Size, P(Instruction)]
    dll.va_arm_sve_fp_make.restype = I32
    dll.va_arm_hint_make.argtypes = [Profile, U64, U8, P(Instruction)]
    dll.va_arm_hint_make.restype = I32
    dll.va_arm_select.argtypes = [Profile, U64, Name, I32, P(Operand), Size, P(Instruction)]
    dll.va_arm_select.restype = I32
    dll.va_arm_select_with.argtypes = [Profile, U64, Name, I32, P(Operand), Size, ArmAddressing,
                                       P(Instruction)]
    dll.va_arm_select_with.restype = I32
    dll.va_arm_audit.argtypes = [P(Instruction), P(ArmEffectAudit)]
    dll.va_arm_audit.restype = I32
    for fn in (dll.va_arm_sve_fp_controls_query, dll.va_arm_sme_fp_controls_query):
        fn.argtypes = [P(Instruction), P(ArmFpControls)]
        fn.restype = I32
    dll.va_arm_streaming_query.argtypes = [P(Instruction), P(U32)]
    dll.va_arm_streaming_query.restype = I32
    dll.va_x86_inst_pack.argtypes = [P(Instruction), P(X86Inst)]
    dll.va_arm_inst_pack.argtypes = [P(Instruction), P(ArmInst)]
    for fn in (dll.va_x86_shorten, dll.va_x86_promote):
        fn.argtypes = [P(Instruction), P(Instruction)]
    dll.va_x86_set_relative_ip_width.argtypes = [P(Instruction), U8, P(Instruction)]
    dll.va_arm_crypto_at.argtypes = [Size, P(ArmCryptoForm)]
    dll.va_arm_crypto_from_code.argtypes = [U32, P(ArmCryptoForm)]
    dll.va_arm_integer_from_code.argtypes = [U32, P(ArmIntegerForm)]
    dll.va_arm_branch64_from_code.argtypes = [U32, P(ArmBranch64Form)]
    dll.va_arm_branch64_example.argtypes = [U32, P(Instruction)]
    dll.va_arm_condition.argtypes = [P(Instruction), P(U32)]
    dll.va_map_offset.argtypes = [P(Mapping), Size, Size, U64, U64, U64, P(U64)]
    dll.va_stream_map_offset.argtypes = [Profile, Ptr, Size, U64, U64, P(Mapping), Size, Size, U64,
                                         P(U64)]
    dll.va_arm_hint_at.argtypes = [U8, P(ArmHint)]
    dll.va_arm_hint_query.argtypes = [P(Instruction), P(ArmHint)]
    dll.va_arm_amx_query.argtypes = [P(Instruction), P(U32)]
    dll.va_arm_amx_make.argtypes = [Profile, U64, U32, I32, P(Instruction)]
    for fn in (dll.va_arm_hint_at, dll.va_arm_hint_query, dll.va_arm_amx_query,
               dll.va_arm_amx_make):
        fn.restype = I32
    for fn in (dll.va_x86_inst_pack, dll.va_arm_inst_pack, dll.va_x86_shorten, dll.va_x86_promote,
               dll.va_x86_set_relative_ip_width, dll.va_arm_crypto_at, dll.va_arm_crypto_from_code,
               dll.va_arm_integer_from_code, dll.va_arm_branch64_from_code,
               dll.va_arm_branch64_example, dll.va_arm_condition, dll.va_map_offset,
               dll.va_stream_map_offset):
        fn.restype = I32
    dll.va_arm_integer_at.argtypes = [Size, P(ArmIntegerForm)]
    dll.va_arm_integer_at.restype = I32
    dll.va_arm_integer_make.argtypes = [Profile, U64, U32, I32, P(Operand), Size, P(Instruction)]
    dll.va_arm_integer_make.restype = I32
    dll.va_arm_branch64_at.argtypes = [Size, P(ArmBranch64Form)]
    dll.va_arm_branch64_at.restype = I32
    dll.va_arm_branch64_make.argtypes = dll.va_arm_integer_make.argtypes
    dll.va_arm_branch64_make.restype = I32
    dll.va_arm_compare_branch.argtypes = [Profile, U64, Name, U16, Operand, U64, P(Instruction)]
    dll.va_arm_compare_branch.restype = I32
    dll.va_arm_load_at.argtypes = [Size, P(Instruction)]
    dll.va_arm_load_at.restype = I32
    dll.va_arm_load_make.argtypes = dll.va_arm_sve_make.argtypes
    dll.va_arm_load_make.restype = I32
    dll.va_arm_ordered_at.argtypes = dll.va_arm_load_at.argtypes
    dll.va_arm_ordered_at.restype = I32
    dll.va_arm_ordered_make.argtypes = dll.va_arm_load_make.argtypes
    dll.va_arm_ordered_make.restype = I32
    dll.va_arm_ordered_query.argtypes = [P(Instruction), P(ArmOrderedInfo)]
    dll.va_arm_ordered_query.restype = I32
    dll.va_arm_atomic_at.argtypes = dll.va_arm_load_at.argtypes
    dll.va_arm_atomic_at.restype = I32
    dll.va_arm_atomic_select.argtypes = [U8, U8, U8, U8, P(U32)]
    dll.va_arm_atomic_select.restype = I32
    dll.va_arm_atomic_make.argtypes = dll.va_arm_load_make.argtypes
    dll.va_arm_atomic_make.restype = I32
    dll.va_arm_lsui_at.argtypes = dll.va_arm_load_at.argtypes
    dll.va_arm_lsui_at.restype = I32
    dll.va_arm_lsui_select.argtypes = [U8, U8, U8, U8, U8, P(U32)]
    dll.va_arm_lsui_select.restype = I32
    dll.va_arm_lsui_make.argtypes = dll.va_arm_load_make.argtypes
    dll.va_arm_lsui_make.restype = I32
    dll.va_arm_lsui_query.argtypes = [P(Instruction), P(ArmLsuiInfo)]
    dll.va_arm_lsui_query.restype = I32
    dll.va_arm_rcw_at.argtypes = dll.va_arm_load_at.argtypes
    dll.va_arm_rcw_at.restype = I32
    dll.va_arm_rcw_make.argtypes = dll.va_arm_load_make.argtypes
    dll.va_arm_rcw_make.restype = I32
    dll.va_arm_rcw_registers.argtypes = [Profile, U64, U32, U8, U8, U8, P(Instruction)]
    dll.va_arm_rcw_registers.restype = I32
    dll.va_arm_rcw_query.argtypes = [P(Instruction), P(ArmRcwInfo)]
    dll.va_arm_rcw_query.restype = I32
    dll.va_arm_fpatomic_at.argtypes = dll.va_arm_load_at.argtypes
    dll.va_arm_fpatomic_at.restype = I32
    dll.va_arm_fpatomic_select.argtypes = [U8, U8, U8, P(U32)]
    dll.va_arm_fpatomic_select.restype = I32
    dll.va_arm_fpatomic_registers.argtypes = [Profile, U64, U32, U8, I32, U8, P(Instruction)]
    dll.va_arm_fpatomic_registers.restype = I32
    dll.va_arm_fpatomic_make.argtypes = dll.va_arm_load_make.argtypes
    dll.va_arm_fpatomic_make.restype = I32
    dll.va_arm_fpatomic_query.argtypes = [P(Instruction), P(ArmFpAtomicInfo)]
    dll.va_arm_fpatomic_query.restype = I32
    dll.va_arm_mte_at.argtypes = dll.va_arm_load_at.argtypes
    dll.va_arm_mte_at.restype = I32
    dll.va_arm_mte_select.argtypes = [U8, U8, P(ArmMteForm)]
    dll.va_arm_mte_select.restype = I32
    dll.va_arm_mte_from_code.argtypes = [U32, P(ArmMteForm)]
    dll.va_arm_mte_from_code.restype = I32
    dll.va_arm_mte_memory.argtypes = [U32, U16, I64, P(Operand)]
    dll.va_arm_mte_memory.restype = I32
    dll.va_arm_mte_make.argtypes = dll.va_arm_load_make.argtypes
    dll.va_arm_mte_make.restype = I32
    dll.va_arm_mte_query.argtypes = [P(Instruction), P(ArmMteInfo)]
    dll.va_arm_mte_query.restype = I32
    dll.va_arm_mte_resolve.argtypes = [P(Instruction), U64, P(U8), P(ArmMteResolvedAddress)]
    dll.va_arm_mte_resolve.restype = I32
    dll.va_arm_movprfx_make.argtypes = [Profile, U64, ArmMovprfxKind, U8, U8, P(Instruction)]
    dll.va_arm_movprfx_make.restype = I32
    dll.va_arm_movprfx_prepend.argtypes = [ArmMovprfxKind, U8, P(Instruction), P(Instruction)]
    dll.va_arm_movprfx_prepend.restype = I32
    dll.va_arm_movprfx_query.argtypes = [P(Instruction), P(Instruction), P(ArmMovprfxInfo)]
    dll.va_arm_movprfx_query.restype = I32
    dll.va_arm_movprfx_encode_pair.argtypes = [P(Instruction), P(Instruction), Ptr, Size, P(Size)]
    dll.va_arm_movprfx_encode_pair.restype = I32
    dll.va_arm_mops_at.argtypes = dll.va_arm_load_at.argtypes
    dll.va_arm_mops_at.restype = I32
    dll.va_arm_mops_select.argtypes = [U8, U8, U8, U8, P(ArmMopsForm)]
    dll.va_arm_mops_select.restype = I32
    dll.va_arm_mops_named.argtypes = [Name, P(ArmMopsForm)]
    dll.va_arm_mops_named.restype = I32
    dll.va_arm_mops_from_code.argtypes = [U32, P(ArmMopsForm)]
    dll.va_arm_mops_from_code.restype = I32
    dll.va_arm_mops_query.argtypes = [P(Instruction), P(ArmMopsInfo)]
    dll.va_arm_mops_query.restype = I32
    dll.va_arm_mops_make.argtypes = dll.va_arm_load_make.argtypes
    dll.va_arm_mops_make.restype = I32
    dll.va_arm_mops_build.argtypes = [Profile, U64, U32, ArmMopsRegisters, P(Instruction)]
    dll.va_arm_mops_build.restype = I32
    dll.va_arm_mops_sequence.argtypes = dll.va_arm_mops_build.argtypes
    dll.va_arm_mops_sequence.restype = I32
    dll.va_arm_mops_decode_group.argtypes = [Profile, U64, Ptr, Size, U8, P(Instruction), P(Size)]
    dll.va_arm_mops_decode_group.restype = I32
    dll.va_arm_mops_check_group.argtypes = [P(Instruction), Size]
    dll.va_arm_mops_check_group.restype = I32
    dll.va_arm_mops_encode_group.argtypes = [P(Instruction), Size, U64, Ptr, Size, P(Size)]
    dll.va_arm_mops_encode_group.restype = I32
    dll.va_arm_mops_scan.argtypes = [P(Instruction), Size, U8, P(U64), P(U32)]
    dll.va_arm_mops_scan.restype = I32
    dll.va_arm_system_op_at.argtypes = [Size, P(ArmSystemOp)]
    dll.va_arm_system_op_at.restype = I32
    dll.va_arm_system_op_query.argtypes = [P(Instruction), P(ArmSystemOp)]
    dll.va_arm_system_op_query.restype = I32
    dll.va_arm_system_op_make.argtypes = [Profile, U64, U32, U8, P(Instruction)]
    dll.va_arm_system_op_make.restype = I32
    dll.va_arm_system64_at.argtypes = dll.va_arm_load_at.argtypes
    dll.va_arm_system64_at.restype = I32
    dll.va_arm_system64_make.argtypes = dll.va_arm_load_make.argtypes
    dll.va_arm_system64_make.restype = I32
    dll.va_arm_load_query.argtypes = [P(Instruction), P(ArmLoadInfo)]
    dll.va_arm_load_query.restype = I32
    dll.va_arm_load_address.argtypes = [P(Instruction), P(U64), P(U64), P(ArmResolvedAddress)]
    dll.va_arm_load_address.restype = I32
    dll.va_arm_pauth_at.argtypes = [Size, P(ArmPAuthForm)]
    dll.va_arm_pauth_at.restype = I32
    dll.va_arm_pauth_from_code.argtypes = [U32, P(ArmPAuthForm)]
    dll.va_arm_pauth_from_code.restype = I32
    dll.va_arm_pauth_named.argtypes = [Name, U8, P(ArmPAuthForm)]
    dll.va_arm_pauth_named.restype = I32
    dll.va_arm_pauth_hint_at.argtypes = [Size, P(ArmPAuthHint)]
    dll.va_arm_pauth_hint_at.restype = I32
    dll.va_arm_pauth_example.argtypes = [U32, P(Instruction)]
    dll.va_arm_pauth_example.restype = I32
    dll.va_arm_pauth_make.argtypes = dll.va_arm_load_make.argtypes
    dll.va_arm_pauth_make.restype = I32
    dll.va_arm_pauth_query.argtypes = [P(Instruction), P(ArmPAuthInfo)]
    dll.va_arm_pauth_query.restype = I32
    dll.va_arm_sme_make.argtypes = dll.va_arm_sve_make.argtypes
    dll.va_arm_sme_make.restype = I32
    dll.va_arm_sme_query.argtypes = [P(Instruction), U16, P(ArmSmeInfo)]
    dll.va_arm_sme_query.restype = I32
    dll.va_arm_sme_query_ex.argtypes = [P(Instruction), U16, P(ArmSmeInfoEx)]
    dll.va_arm_sme_query_ex.restype = I32
    dll.va_arm_sme_minimum_svl.argtypes = [P(Instruction), P(U16)]
    dll.va_arm_sme_minimum_svl.restype = I32
    dll.va_arm_sme_tile_at.argtypes = [Size, P(ArmSmeTileForm)]
    dll.va_arm_sme_tile_at.restype = I32
    dll.va_arm_sme_tile_from_code.argtypes = [U32, P(ArmSmeTileForm)]
    dll.va_arm_sme_tile_from_code.restype = I32
    dll.va_arm_sme_tile_query.argtypes = [P(Instruction), P(ArmSmeTileForm)]
    dll.va_arm_sme_tile_query.restype = I32
    dll.va_arm_sme_tile_select.argtypes = [Name, U16, U8, U8, U8, P(ArmSmeTileForm)]
    dll.va_arm_sme_tile_select.restype = I32
    dll.va_arm_sme_tile_example.argtypes = [U32, P(Instruction)]
    dll.va_arm_sme_tile_example.restype = I32
    dll.va_arm_sme_outer_at.argtypes = [Size, P(ArmSmeOuterForm)]
    dll.va_arm_sme_outer_at.restype = I32
    dll.va_arm_sme_outer_from_code.argtypes = [U32, P(ArmSmeOuterForm)]
    dll.va_arm_sme_outer_from_code.restype = I32
    dll.va_arm_sme_outer_query.argtypes = [P(Instruction), P(ArmSmeOuterForm)]
    dll.va_arm_sme_outer_query.restype = I32
    dll.va_arm_sme_outer_make.argtypes = [Profile, U64, U32, ArmSmeOuterArgs, P(Instruction)]
    dll.va_arm_sme_outer_make.restype = I32
    dll.va_arm_sme_array_at.argtypes = [Size, P(ArmSmeArrayForm)]
    dll.va_arm_sme_array_at.restype = I32
    dll.va_arm_sme_array_from_code.argtypes = [U32, P(ArmSmeArrayForm)]
    dll.va_arm_sme_array_from_code.restype = I32
    dll.va_arm_sme_array_query.argtypes = [P(Instruction), P(ArmSmeArrayForm)]
    dll.va_arm_sme_array_query.restype = I32
    dll.va_arm_sme_array_select.argtypes = [Name, U16, U16, U8, U8, P(ArmSmeArrayForm)]
    dll.va_arm_sme_array_select.restype = I32
    dll.va_arm_sme_transfer_at.argtypes = [Size, P(ArmSmeTransferForm)]
    dll.va_arm_sme_transfer_at.restype = I32
    dll.va_arm_sme_transfer_from_code.argtypes = [U32, P(ArmSmeTransferForm)]
    dll.va_arm_sme_transfer_from_code.restype = I32
    dll.va_arm_sme_transfer_query.argtypes = [P(Instruction), P(ArmSmeTransferForm)]
    dll.va_arm_sme_transfer_query.restype = I32
    dll.va_arm_sme_transfer_select.argtypes = [Name, U8, U8, U8, P(ArmSmeTransferForm)]
    dll.va_arm_sme_transfer_select.restype = I32
    dll.va_arm_sme_transfer_memory.argtypes = [U32, U16, U16, I64, P(Operand)]
    dll.va_arm_sme_transfer_memory.restype = I32
    dll.va_arm_sme_transfer_build.argtypes = [
        Profile, U64, U32, U8, U8, P(Operand), P(Instruction)]
    dll.va_arm_sme_transfer_build.restype = I32
    dll.va_arm_sme_transition.argtypes = [P(Instruction), U8, P(ArmSmeChange)]
    dll.va_arm_sme_transition.restype = I32
    dll.va_arm_sme_tile.argtypes = [U8, P(Operand)]
    dll.va_arm_sme_tile.restype = I32
    dll.va_arm_scalar64_query.argtypes = [P(Instruction), I32, P(ArmScalar64Info)]
    dll.va_arm_scalar64_query.restype = I32
    dll.va_arm_condition_holds.argtypes = [U32, U32, P(U8)]
    dll.va_arm_condition_holds.restype = I32
    dll.va_arm_atomic_query.argtypes = [P(Instruction), P(ArmAtomicInfo)]
    dll.va_arm_atomic_query.restype = I32
    dll.va_arm_system_register.argtypes = [U16, U8, P(ArmSystem)]
    dll.va_arm_system_register.restype = I32
    dll.va_arm_system_pair_register.argtypes = [U16, P(ArmSystem)]
    dll.va_arm_system_pair_register.restype = I32
    dll.va_arm_system_register_named.argtypes = [Profile, U8, Name, P(ArmSystem)]
    dll.va_arm_system_register_named.restype = I32
    dll.va_arm_system_register_for.argtypes = [Profile, U16, U8, P(ArmSystem)]
    dll.va_arm_system_register_for.restype = I32
    dll.va_arm_amx_effects.argtypes = [P(Instruction), P(ArmAmx)]
    dll.va_arm_amx_effects.restype = I32
    dll.va_arm_amx_transfer.argtypes = [P(Instruction), U64, P(ArmAmxMemory)]
    dll.va_arm_amx_transfer.restype = I32
    dll.va_arm_system_id.argtypes = [U8, U8, U8, U8, U8, P(U16)]
    dll.va_arm_system_id.restype = I32
    dll.va_diagnose.argtypes = [Profile, Ptr, Size, U8, P(Cursor), P(Size), P(Size)]
    dll.va_diagnose.restype = I32
    dll.va_seek.argtypes = [Profile, Ptr, Size, U8, U64, Size, P(Cursor), P(Size), P(Size)]
    dll.va_seek.restype = I32
    dll.va_step.argtypes = [Profile, Ptr, Size, U8, P(Cursor), P(Instruction), P(Size)]
    for fn, row in ((dll.va_scan, Summary), (dll.va_batch, Instruction),
                    (dll.va_x86_scan_fields, X86FieldSummary), (dll.va_x86_decode, X86Inst),
                    (dll.va_arm_decode, ArmInst), (dll.va_cil_decode, CilInst)):
        fn.argtypes = [Profile, Ptr, Size, U8, P(Cursor), P(row), Size, Size, P(Size), P(Size)]
        fn.restype = I32
    dll.va_x86_scan_lengths.argtypes = [Profile, Ptr, Size, U8, P(Cursor), P(U8), Size, P(Size), P(Size)]
    dll.va_x86_scan_lengths.restype = I32
    dll.va_x86_inst_header.argtypes = [P(X86Inst), P(X86Header)]
    dll.va_x86_inst_header.restype = I32
    dll.va_x86_inst_operands.argtypes = [P(X86Inst), P(Operand), Size, P(Size)]
    dll.va_x86_inst_operands.restype = I32
    dll.va_x86_inst_mnemonic.argtypes = [P(X86Inst), P(Name)]
    dll.va_x86_inst_mnemonic.restype = I32
    dll.va_x86_inst_expand.argtypes = [Profile, P(X86Inst), Ptr, Size, P(Cursor), P(Instruction)]
    dll.va_x86_inst_expand.restype = I32
    dll.va_arm_inst_header.argtypes = [P(ArmInst), P(ArmHeader)]
    dll.va_arm_inst_header.restype = I32
    dll.va_arm_inst_operands.argtypes = [P(ArmInst), P(Operand), Size, P(Size)]
    dll.va_arm_inst_operands.restype = I32
    dll.va_arm_inst_mnemonic.argtypes = [P(ArmInst), P(Name)]
    dll.va_arm_inst_mnemonic.restype = I32
    dll.va_arm_inst_expand.argtypes = [Profile, P(ArmInst), Ptr, Size, P(Cursor), P(Instruction)]
    dll.va_arm_inst_expand.restype = I32
    dll.va_arm_inst_format.argtypes = [Profile, P(ArmInst), Ptr, Size, P(Size)]
    dll.va_arm_inst_format.restype = I32
    dll.va_cil_inst_header.argtypes = [P(CilInst), P(CilHeader)]
    dll.va_cil_inst_header.restype = I32
    dll.va_cil_inst_operands.argtypes = [P(CilInst), P(Operand), Size, P(Size)]
    dll.va_cil_inst_operands.restype = I32
    dll.va_cil_inst_mnemonic.argtypes = [P(CilInst), P(Name)]
    dll.va_cil_inst_mnemonic.restype = I32
    dll.va_cil_inst_expand.argtypes = [Profile, P(CilInst), Ptr, Size, P(Cursor), P(Instruction)]
    dll.va_cil_inst_expand.restype = I32
    dll.va_cil_inst_pack.argtypes = [P(Instruction), P(CilInst)]
    dll.va_cil_inst_pack.restype = I32
    dll.va_cil_inst_format.argtypes = [P(CilInst), Ptr, Size, P(Size)]
    dll.va_cil_inst_format.restype = I32
    dll.va_cil_inst_encode.argtypes = [P(CilInst), U64, Ptr, Size, P(Size)]
    dll.va_cil_inst_encode.restype = I32
    dll.va_x86_form_name.argtypes = [Profile, U32, U64, P(Name)]
    dll.va_x86_forms.argtypes = [Profile, P(U32), Size, P(Size)]
    dll.va_x86_op_info_from_code.argtypes = [Profile, U32, P(X86OpInfo)]
    dll.va_x86_op_info_for.argtypes = [P(Instruction), P(X86OpInfo)]
    for fn in (dll.va_x86_op_code_string, dll.va_x86_instruction_string):
        fn.argtypes = [P(X86OpInfo), Ptr, Size, P(Size)]
    dll.va_x86_op_cpuid.argtypes = [P(X86OpInfo), P(X86CpuidTest), Size, P(Size)]
    dll.va_x86_representative.argtypes = [Profile, U32, U32, P(Instruction)]
    for fn in (dll.va_x86_form_name, dll.va_x86_forms, dll.va_x86_op_info_from_code,
               dll.va_x86_op_info_for, dll.va_x86_op_code_string, dll.va_x86_instruction_string,
               dll.va_x86_op_cpuid, dll.va_x86_representative):
        fn.restype = I32
    dll.va_format.argtypes = [P(Instruction), U32, Ptr, Size, P(Size)]
    dll.va_x86_format_defaults.argtypes = [U32, P(X86FormatOptions)]
    dll.va_x86_format_defaults.restype = I32
    dll.va_format_with.argtypes = [P(Instruction), P(X86FormatOptions), Ptr, Size, P(Size)]
    dll.va_format_with.restype = I32
    dll.va_x86_inst_format_with.argtypes = [
        P(X86Inst), Ptr, Size, P(X86FormatOptions), Ptr, Size, P(Size)]
    dll.va_x86_inst_format_with.restype = I32
    dll.va_encode.argtypes = [P(Instruction), U64, Ptr, Size, P(Size)]
    dll.va_exact.argtypes = [P(Instruction), P(Instruction)]
    dll.va_exact.restype = I32
    dll.va_check_item.argtypes = [Profile, P(Item)]
    dll.va_check_item.restype = I32
    dll.va_layout.argtypes = [P(Block), Size, P(Mapping), Size, Ptr, Size, P(Result)]
    dll.va_layout_ex.argtypes = [*dll.va_layout.argtypes, P(LayoutOptions)]
    dll.va_layout_ex.restype = I32
    dll.va_a64_veneer_info.argtypes = [P(Instruction), U64, U32, P(A64Veneer)]
    dll.va_a64_veneer_info.restype = I32
    dll.va_layout_pairs.argtypes = [*dll.va_layout_ex.argtypes, P(PagePair), Size]
    dll.va_layout_pairs.restype = I32
    dll.va_relocate.argtypes = [P(CodeBlock), Size, P(Mapping), Size, Ptr, Size, P(Result),
                                P(LayoutOptions), P(PagePair), Size]
    dll.va_relocate.restype = I32
    dll.va_x86_select_knc.argtypes = [Profile, Name, P(Operand), Size, MvexOptions, P(Instruction)]
    dll.va_x86_select_knc.restype = I32
    dll.va_x86_select_query.argtypes = [P(Instruction), P(Name), P(U32)]
    dll.va_x86_select_query.restype = I32
    dll.va_x86_operation.argtypes = [P(Instruction), U32, P(Name)]
    dll.va_x86_operation.restype = I32
    dll.va_x86_traits_query.argtypes = [P(Instruction), P(X86Traits)]
    dll.va_x86_traits_query.restype = I32
    dll.va_x86_relative_target_bits.argtypes = [P(Instruction), U8, P(U8)]
    dll.va_x86_relative_target_bits.restype = I32
    dll.va_x86_register_query.argtypes = [U16, P(X86Register)]
    dll.va_x86_register_query.restype = I32
    dll.va_x86_encode_fields.argtypes = [P(Instruction), U64, Ptr, Size, P(Size), P(X86FieldSummary)]
    dll.va_x86_encode_fields.restype = I32
    dll.va_x86_audit.argtypes = [P(Instruction), P(X86EffectAudit)]
    dll.va_x86_audit.restype = I32
    dll.va_x86_mxcsr_query.argtypes = [P(Instruction), P(X86Mxcsr)]
    dll.va_x86_mxcsr_query.restype = I32
    dll.va_x87_state_query.argtypes = [P(Instruction), P(X87State)]
    dll.va_x87_state_query.restype = I32
    dll.va_render_with.argtypes = [P(Instruction), P(FormatOptions), P(X86FormatOptions), Ptr, Size,
                                   P(Token), Size, P(RenderCounts)]
    dll.va_render_with.restype = I32
    dll.va_arm_select_arranged.argtypes = [Profile, U64, Name, P(Operand), Size, P(ArmArrangement),
                                           P(Instruction)]
    dll.va_arm_select_arranged.restype = I32
    dll.va_arm_arrangement_query.argtypes = [P(Instruction), P(ArmArrangement)]
    dll.va_arm_arrangement_query.restype = I32
    dll.va_arm_scalable_forms.argtypes = [P(Name), P(U32), Size, P(Size)]
    dll.va_arm_scalable_forms.restype = I32
    dll.va_arm_sme_accepts_length.argtypes = [P(Instruction), U16, P(U8)]
    dll.va_arm_sme_accepts_length.restype = I32
    dll.va_arm_sme_tile_index.argtypes = [U16, P(U8)]
    dll.va_arm_sme_tile_index.restype = I32
    dll.va_x86_inst_usage.argtypes = [Profile, P(X86Inst), U32, P(X86UsageInfo), P(X86Use), Size,
                                      P(Size)]
    dll.va_x86_inst_usage.restype = I32
    dll.va_x86_generation_at.argtypes = [U32, P(X86GenerationInfo)]
    dll.va_x86_generation_at.restype = I32
    dll.va_x86_generation_query.argtypes = [P(Instruction), P(U32)]
    dll.va_x86_generation_query.restype = I32
    dll.va_x86_form_generation.argtypes = [Profile, U32, P(U32)]
    dll.va_x86_form_generation.restype = I32
    dll.va_x86_profile_generation.argtypes = [Profile, P(U32)]
    dll.va_x86_profile_generation.restype = I32
    dll.va_x86_generation_model_at.argtypes = [Size, U32, P(X86GenerationModel)]
    dll.va_x86_generation_model_at.restype = I32
    dll.va_x86_address_operand.argtypes = [P(Instruction), Size, P(X86Address)]
    dll.va_x86_address_operand.restype = I32
    dll.va_x86_set_address.argtypes = [P(Instruction), Size, U64, P(Instruction)]
    dll.va_x86_set_address.restype = I32
    dll.va_x86_address_span.argtypes = [P(Instruction), P(X86FieldSummary), Size, P(U8), P(U8)]
    dll.va_x86_address_span.restype = I32
    for fn in (dll.va_default, dll.va_step, dll.va_format, dll.va_encode, dll.va_layout):
        fn.restype = I32
    dll.va_arm_media_at.argtypes = [Size, P(ArmMediaForm)]
    dll.va_arm_media_at.restype = I32
    dll.va_arm_media_make.argtypes = [Profile, Cursor, U32, U8, P(Operand), Size, P(Instruction)]
    dll.va_arm_media_make.restype = I32
    dll.va_arm_vfp_make.argtypes = dll.va_arm_media_make.argtypes
    dll.va_arm_vfp_make.restype = I32
    dll.va_arm_vfp_at.argtypes = [U32, Size, P(Instruction)]
    dll.va_arm_vfp_at.restype = I32
    dll.va_arm_coprocessor_at.argtypes = dll.va_arm_vfp_at.argtypes
    dll.va_arm_coprocessor_at.restype = I32
    dll.va_arm_coprocessor_make.argtypes = dll.va_arm_media_make.argtypes
    dll.va_arm_coprocessor_make.restype = I32
    dll.va_arm_vfp_register.argtypes = [U8, U8, P(Operand)]
    dll.va_arm_vfp_register.restype = I32
    dll.va_arm_vfp_query.argtypes = [P(Instruction), P(ArmVfpInfo)]
    dll.va_arm_vfp_query.restype = I32
    dll.va_arm_neon_at.argtypes = dll.va_arm_vfp_at.argtypes
    dll.va_arm_neon_at.restype = I32
    dll.va_arm_neon_register.argtypes = dll.va_arm_vfp_register.argtypes
    dll.va_arm_neon_register.restype = I32
    dll.va_arm_neon_make.argtypes = [Profile, Cursor, U32, P(Operand), Size, P(Instruction)]
    dll.va_arm_neon_make.restype = I32
    dll.va_arm_mstate_at.argtypes = [Size, P(Instruction)]
    dll.va_arm_mstate_at.restype = I32
    dll.va_arm_mstate_make.argtypes = dll.va_arm_neon_make.argtypes
    dll.va_arm_mstate_make.restype = I32
    dll.va_arm_mstate_query.argtypes = [P(Instruction), P(ArmMstateInfo)]
    dll.va_arm_mstate_query.restype = I32
    dll.va_arm_mve_at.argtypes = [Size, P(Instruction)]
    dll.va_arm_mve_at.restype = I32
    dll.va_arm_mve_make.argtypes = dll.va_arm_neon_make.argtypes
    dll.va_arm_mve_make.restype = I32
    dll.va_arm_mve_query.argtypes = [P(Instruction), P(ArmMveInfo)]
    dll.va_arm_mve_query.restype = I32
    dll.va_arm_loop_at.argtypes = [Size, P(Instruction)]
    dll.va_arm_loop_at.restype = I32
    dll.va_arm_loop_make.argtypes = dll.va_arm_neon_make.argtypes
    dll.va_arm_loop_make.restype = I32
    dll.va_arm_loop_query.argtypes = [P(Instruction), P(ArmLoopInfo)]
    dll.va_arm_loop_query.restype = I32
    dll.va_arm_thumb16_at.argtypes = [Profile, Size, P(Instruction)]
    dll.va_arm_thumb16_at.restype = I32
    dll.va_arm_thumb16_make.argtypes = dll.va_arm_vfp_make.argtypes
    dll.va_arm_thumb16_make.restype = I32
    dll.va_arm_branch32_make.argtypes = dll.va_arm_vfp_make.argtypes
    dll.va_arm_branch32_make.restype = I32
    dll.va_arm_predicate_query.argtypes = [P(Instruction), P(ArmPredicateInfo)]
    dll.va_arm_predicate_query.restype = I32
    dll.va_arm_predicate_with_state.argtypes = [P(Instruction), U64, U64, P(Instruction)]
    dll.va_arm_predicate_with_state.restype = I32
    dll.va_arm_predicate_encode_group.argtypes = [P(Instruction), Size, U64, Ptr, Size, P(Size)]
    dll.va_arm_predicate_encode_group.restype = I32
    dll.va_arm_cde_at.argtypes = [Size, P(Instruction)]
    dll.va_arm_cde_at.restype = I32
    dll.va_arm_cde_select.argtypes = [U8, U8, U8, P(U32)]
    dll.va_arm_cde_select.restype = I32
    dll.va_arm_cde_make.argtypes = dll.va_arm_neon_make.argtypes
    dll.va_arm_cde_make.restype = I32
    dll.va_arm_cde_query.argtypes = [P(Instruction), P(ArmCdeInfo)]
    dll.va_arm_cde_query.restype = I32
    dll.va_arm_mcp_at.argtypes = [Size, P(Instruction)]
    dll.va_arm_mcp_at.restype = I32
    dll.va_arm_mcp_select.argtypes = [U8, U8, U8, U8, P(U32)]
    dll.va_arm_mcp_select.restype = I32
    dll.va_arm_mcp_make.argtypes = dll.va_arm_neon_make.argtypes
    dll.va_arm_mcp_make.restype = I32
    dll.va_arm_mcp_query.argtypes = [P(Instruction), P(ArmMcpInfo)]
    dll.va_arm_mcp_query.restype = I32
    dll.va_arm_neon_query.argtypes = [P(Instruction), P(ArmNeonInfo)]
    dll.va_arm_neon_query.restype = I32
    dll.va_arm_structure_at.argtypes = dll.va_arm_neon_at.argtypes
    dll.va_arm_structure_at.restype = I32
    dll.va_arm_structure_select.argtypes = [U32, P(ArmStructureForm), P(U32)]
    dll.va_arm_structure_select.restype = I32
    dll.va_arm_structure_memory.argtypes = [U32, U8, I32, P(Operand)]
    dll.va_arm_structure_memory.restype = I32
    dll.va_arm_structure_make.argtypes = dll.va_arm_neon_make.argtypes
    dll.va_arm_structure_make.restype = I32
    dll.va_arm_structure_query.argtypes = [P(Instruction), P(ArmStructureInfo)]
    dll.va_arm_structure_query.restype = I32
    dll.va_arm_thumb_imm_at.argtypes = [Size, P(ArmThumbImmForm)]
    dll.va_arm_thumb_imm_at.restype = I32
    dll.va_arm_thumb_imm_make.argtypes = dll.va_arm_neon_make.argtypes
    dll.va_arm_thumb_imm_make.restype = I32
    dll.va_arm_thumb_shift_at.argtypes = dll.va_arm_thumb_imm_at.argtypes
    dll.va_arm_thumb_shift_at.restype = I32
    dll.va_arm_thumb_shift_make.argtypes = dll.va_arm_thumb_imm_make.argtypes
    dll.va_arm_thumb_shift_make.restype = I32
    dll.va_arm_control32_at.argtypes = [Profile, Size, P(ArmControl32Form)]
    dll.va_arm_control32_at.restype = I32
    dll.va_arm_control32_named.argtypes = [Profile, Name, Size, P(ArmControl32Form)]
    dll.va_arm_control32_named.restype = I32
    dll.va_arm_control32_from_code.argtypes = [Profile, U32, P(ArmControl32Form)]
    dll.va_arm_control32_from_code.restype = I32
    dll.va_arm_control32_query.argtypes = [P(Instruction), P(ArmControl32Form)]
    dll.va_arm_control32_query.restype = I32
    dll.va_arm_r_barrier_query.argtypes = [P(Instruction), U8, U8, U8, P(ArmRBarrier)]
    dll.va_arm_r_barrier_query.restype = I32
    dll.va_arm_control32_make.argtypes = dll.va_arm_vfp_make.argtypes
    dll.va_arm_control32_make.restype = I32
    dll.va_arm_adr32.argtypes = [Profile, Cursor, U8, U8, U32, P(Instruction)]
    dll.va_arm_adr32.restype = I32
    dll.va_arm_prefetch_select.argtypes = [Profile, P(ArmPrefetchOp), P(U32)]
    dll.va_arm_prefetch_select.restype = I32
    dll.va_arm_prefetch_query.argtypes = [P(Instruction), P(ArmPrefetchInfo)]
    dll.va_arm_prefetch_query.restype = I32
    dll.va_arm_prefetch_make.argtypes = [Profile, Cursor, P(ArmPrefetchOp), P(Instruction)]
    dll.va_arm_prefetch_make.restype = I32
    dll.va_arm_thumb_mem_make.argtypes = [Profile, Cursor, P(ArmThumbMemOp), P(Instruction)]
    dll.va_arm_thumb_mem_make.restype = I32
    dll.va_arm_thumb_mem_query.argtypes = [P(Instruction), P(ArmThumbMemInfo)]
    dll.va_arm_thumb_mem_query.restype = I32
    dll.va_arm_status_at.argtypes = [Profile, Size, P(ArmStatusForm)]
    dll.va_arm_status_at.restype = I32
    dll.va_arm_status_make.argtypes = dll.va_arm_vfp_make.argtypes
    dll.va_arm_status_make.restype = I32
    dll.va_arm_status_query.argtypes = [P(Instruction), P(ArmStatusForm)]
    dll.va_arm_status_query.restype = I32
    dll.va_arm_transfer_query.argtypes = [P(Instruction), P(ArmTransferInfo)]
    dll.va_arm_transfer_query.restype = I32
    dll.va_arm_table_target.argtypes = [P(Instruction), U16, P(U32)]
    dll.va_arm_table_target.restype = I32
    from ._vmabi import configure as configure_vm
    configure_vm(dll, path)
    return dll


class Buffers:
    """Hold references for every borrowed byte pointer through the native call."""

    def __init__(self) -> None:
        self._refs: list[C.c_char_p] = []

    def address(self, data: bytes, offset: int = 0) -> int:
        if not isinstance(data, bytes):
            raise TypeError("expected immutable bytes")
        if not 0 <= offset <= len(data):
            raise ValueError("invalid input offset")
        if offset == len(data):
            return 0
        ref = C.c_char_p(data)
        self._refs.append(ref)
        address = C.cast(ref, Ptr).value
        if not address:
            raise MemoryError("missing byte storage")
        return address + offset
