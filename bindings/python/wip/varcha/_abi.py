"""Inactive ctypes records and native binding declarations. See ../README.md."""
from __future__ import annotations

import ctypes as C
from functools import lru_cache
import os
from pathlib import Path
import sys

U8, U16, U32, U64 = C.c_uint8, C.c_uint16, C.c_uint32, C.c_uint64
I32, I64, Size, Ptr = C.c_int32, C.c_int64, C.c_size_t, C.c_void_p
P = C.POINTER


class PowerInteger(C.Structure):
    _fields_ = [("gpr_read", U32), ("gpr_written", U32), ("gpr_undefined", U32),
                ("byte_count_from_xer", U8)]


class EvmOp(C.Structure):
    _fields_ = [("name", Name), ("introduced", U32), ("available", U8),
                ("depth", U8), ("pop", U8), ("push", U8)]


class PythonCacheField(C.Structure):
    _fields_ = [("name", Name), ("words", U8)]


class PythonOpcode(C.Structure):
    _fields_ = [
        ("code", U32), ("baseline", U32), ("name", Name), ("baseline_name", Name),
        ("cache_words", Size), ("cache_count", Size), ("fields", PythonCacheField * 5),
    ]


class PythonStack(C.Structure):
    _fields_ = [("pop", U16), ("push", U16)]


class PythonOperands(C.Structure):
    _fields_ = [("kind", U8), ("flags", U8), ("comparison_mask", U8)]


class PythonWindow(C.Structure):
    _fields_ = [("inputs", U32), ("outputs", U32)]


class PythonCode(C.Structure):
    _fields_ = [
        ("profile", Profile), ("code", Span), ("exceptions", Span), ("locations", Span),
        ("first_line", U32),
    ]


class PythonHandler(C.Structure):
    _fields_ = [("start", U64), ("end", U64), ("target", U64), ("depth", U32), ("lasti", U8)]


class PythonPosition(C.Structure):
    _fields_ = [
        ("start", U64), ("end", U64), ("line", I32), ("end_line", I32),
        ("column", I32), ("end_column", I32),
    ]


class PythonCounts(C.Structure):
    _fields_ = [("instructions", Size), ("handlers", Size), ("positions", Size)]


class Offset(C.Structure):
    _fields_ = [("old_offset", U64), ("new_offset", U64)]


class PythonSizes(C.Structure):
    _fields_ = [("exceptions", Size), ("locations", Size)]


class PythonSpliceSizes(C.Structure):
    _fields_ = [("code", Size), ("exceptions", Size), ("locations", Size)]


class MipsFcsr(C.Structure):
    _fields_ = [("read", U32), ("written", U32), ("conditional", U32),
                ("exceptions", U8), ("rounding", U8), ("reserved", U8 * 2)]


class MipsFp(C.Structure):
    _fields_ = [(name, U32) for name in (
        "fpr_read", "fpr_written", "gpr_read", "gpr_written", "control_read", "control_written"
    )] + [("fcc_read", U8), ("fcc_written", U8)]


class MipsRegister(C.Structure):
    _fields_ = [("name", Name), ("id", U16), ("kind", U8), ("index", U8)]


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
    _fields_ = [("feature", U64), ("immediate", C.c_double), ("writeback", C.c_int16),
                ("predicable", U8), ("has_immediate", U8), ("has_list", U8), ("reserved", U8 * 3)]


class ArmNeonInfo(C.Structure):
    _fields_ = [("suffix", Name), ("feature", U64), ("immediate", C.c_double),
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


class PowerVector(C.Structure):
    _fields_ = [
        ("gpr_read", U32), ("gpr_written", U32), ("vsr_read", U64), ("vsr_written", U64),
        ("vscr_read", U32), ("vscr_written", U32),
        ("fpscr_read", U64), ("fpscr_written", U64), ("fpscr_undefined", U64),
    ]


class PowerFp(C.Structure):
    _fields_ = [
        ("gpr_read", U32), ("gpr_written", U32), ("fpr_read", U32), ("fpr_written", U32),
        ("fpscr_read", U64), ("fpscr_written", U64), ("fpscr_undefined", U64),
    ]


class SimdOperator(C.Structure):
    _fields_ = [
        ("name", Name), ("code", U32), ("inputs", U8 * 3), ("result", U8),
        ("shape", U8), ("lanes", U8), ("max_align", U8),
    ]


class AtomicOperator(C.Structure):
    _fields_ = [
        ("name", Name), ("code", U32), ("inputs", U8 * 3), ("result", U8),
        ("kind", U8), ("align", U8),
    ]


def configure(dll, path):
    required = (
        "va_power_integer_effects",
        "va_python_opcode_info", "va_python_deoptimize", "va_python_deoptimize_stream",
        "va_python_monitoring_event", "va_python_resolve_monitoring",
        "va_python_make", "va_python_compare", "va_python_load_attr", "va_python_stack_io",
        "va_python_operand_spec", "va_python_compiler_window", "va_python_select",
        "va_python_canonical",
        "va_python_read", "va_python_remap", "va_python_splice", "va_power_fp_effects", "va_wasm_simd",
        "va_wasm_atomic",
        "va_power_vector_effects",
        "va_mips_fp_effects", "va_mips_fcsr_effects",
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
        "va_mips_fp_register", "va_mips_fpr",
        "va_evm_make", "va_evm_opcode", "va_evm_push", "va_evm_value", "va_evm_is_jumpdest",
        "va_evm_dependency", "va_evm_declare_jump",
    )
    for symbol in required:
        if not hasattr(dll, symbol):
            raise ImportError(f"Varcha library at {path} lacks the required {symbol} entry point")
    dll.va_evm_opcode.argtypes = [Profile, U8, P(EvmOp)]
    dll.va_evm_make.argtypes = [Profile, U32, U64, U8, P(Instruction)]
    dll.va_evm_push.argtypes = [Profile, Ptr, Size, U8, P(Instruction)]
    dll.va_evm_value.argtypes = [P(Instruction), P(U8)]
    dll.va_evm_is_jumpdest.argtypes = [Ptr, Size, Size, P(U8)]
    dll.va_evm_dependency.argtypes = [P(Instruction), P(U8)]
    dll.va_evm_declare_jump.argtypes = [P(Instruction), U8, P(Instruction)]
    for fn in (dll.va_evm_opcode, dll.va_evm_make, dll.va_evm_push,
               dll.va_evm_value, dll.va_evm_is_jumpdest, dll.va_evm_dependency,
               dll.va_evm_declare_jump):
        fn.restype = I32
    dll.va_python_opcode_info.argtypes = [Profile, U32, P(PythonOpcode)]
    dll.va_python_opcode_info.restype = I32
    dll.va_python_monitoring_event.argtypes = [Profile, U32, U32, P(U32)]
    dll.va_python_monitoring_event.restype = I32
    dll.va_python_resolve_monitoring.argtypes = [Profile, Span, Span, U64, Ptr, Size, P(Size)]
    dll.va_python_resolve_monitoring.restype = I32
    dll.va_python_make.argtypes = [Profile, U32, U32, U64, P(Instruction)]
    dll.va_python_make.restype = I32
    dll.va_python_operand_spec.argtypes = [Profile, U32, P(PythonOperands)]
    dll.va_python_operand_spec.restype = I32
    dll.va_python_compiler_window.argtypes = [Profile, U32, U32, P(PythonWindow)]
    dll.va_python_compiler_window.restype = I32
    dll.va_python_select.argtypes = [Profile, Name, P(Operand), Size, P(Instruction)]
    dll.va_python_select.restype = I32
    dll.va_python_canonical.argtypes = [P(Instruction), P(Instruction)]
    dll.va_python_canonical.restype = I32
    dll.va_python_compare.argtypes = [Profile, U32, P(Instruction)]
    dll.va_python_compare.restype = I32
    dll.va_python_load_attr.argtypes = [Profile, U32, U32, U32, P(Instruction)]
    dll.va_python_load_attr.restype = I32
    dll.va_python_stack_io.argtypes = [Profile, U32, U32, I32, P(PythonStack)]
    dll.va_python_stack_io.restype = I32
    dll.va_python_deoptimize.argtypes = [P(Instruction), Ptr, Size, P(Size)]
    dll.va_python_deoptimize.restype = I32
    dll.va_python_deoptimize_stream.argtypes = [Profile, Span, U64, Ptr, Size, P(Size)]
    dll.va_python_deoptimize_stream.restype = I32
    dll.va_python_read.argtypes = [
        P(PythonCode), P(PythonHandler), Size, P(PythonPosition), Size, P(PythonCounts),
    ]
    dll.va_python_read.restype = I32
    dll.va_python_remap.argtypes = [
        P(PythonCode), Span, P(Offset), Size, Ptr, Size, Ptr, Size, P(PythonSizes),
    ]
    dll.va_python_remap.restype = I32
    dll.va_python_splice.argtypes = [
        P(PythonCode), Size, Size, Span, Ptr, Size, Ptr, Size, Ptr, Size, P(PythonSpliceSizes),
    ]
    dll.va_python_splice.restype = I32
    dll.va_power_integer_effects.argtypes = [P(Instruction), P(PowerInteger)]
    dll.va_power_integer_effects.restype = I32
    dll.va_mips_fp_effects.argtypes = [P(Instruction), P(MipsFp)]
    dll.va_mips_fp_effects.restype = I32
    dll.va_mips_fcsr_effects.argtypes = [P(Instruction), P(MipsFcsr)]
    dll.va_mips_fcsr_effects.restype = I32
    dll.va_mips_fp_register.argtypes = [U16, P(MipsRegister)]
    dll.va_mips_fp_register.restype = I32
    dll.va_mips_fpr.argtypes = [Profile, U8, U16, P(U16)]
    dll.va_mips_fpr.restype = I32
    dll.va_power_fp_effects.argtypes = [P(Instruction), P(PowerFp)]
    dll.va_power_fp_effects.restype = I32
    dll.va_power_vector_effects.argtypes = [P(Instruction), P(PowerVector)]
    dll.va_power_vector_effects.restype = I32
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
    dll.va_wasm_simd.argtypes = [U32, P(SimdOperator)]
    dll.va_wasm_simd.restype = I32
    dll.va_wasm_atomic.argtypes = [U32, P(AtomicOperator)]
    dll.va_wasm_atomic.restype = I32
    from ._vmabi import configure
    configure(dll, path)
