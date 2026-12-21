"""Private container records, argument types and output-size queries."""
from __future__ import annotations

import ctypes as C
from pathlib import Path
from ._abi import Name, Operand, CilPrefix, CilMonoInfo, CilToken, CilTokenSite, CilOperator, CilSignature, CilResolution, CilEntry, CilStack, CilMethod, CilSection, CilClause, CilMethodDef
from ._abi import Buffers, Effects, Instruction, Offset, P, Ptr, Profile, Size, Span, U8, U16, U32, U64, I32
from ._engine import Status, VarchaError


def configure(dll: C.CDLL, path: Path) -> None:
    payload = [Ptr, Size, P(Size), P(Instruction)]
    for fn, args in (
        ("va_cil_mono_operator", [Profile, U8, P(CilMonoInfo)]),
        ("va_cil_operators", [Profile, P(CilOperator), Size, P(Size)]),
        ("va_cil_select", [Profile, Name, U64, P(Operand), Size, *payload]),
        ("va_cil_simple", [Profile, U32, P(Instruction)]),
        ("va_cil_constant", [Profile, U32, U64, P(Instruction)]),
        ("va_cil_variable", [Profile, U32, U32, P(Instruction)]),
        ("va_cil_reference", [Profile, U32, U32, P(Instruction)]),
        ("va_cil_branch", [Profile, U32, U32, U64, P(Instruction)]),
        ("va_cil_raw_prefix", [Profile, CilPrefix, P(Instruction)]),
        ("va_cil_switch", [Profile, U64, P(U64), Size, *payload]),
        ("va_cil_with_switch_targets", [P(Instruction), P(U64), Size, *payload]),
        ("va_cil_with_prefixes", [P(Instruction), P(CilPrefix), Size, *payload]),
        ("va_cil_with_tokens", [P(Instruction), P(U32), Size, *payload]),
        ("va_cil_switch_targets", [P(Instruction), P(U64), Size, P(Size)]),
        ("va_cil_prefixes", [P(Instruction), P(CilPrefix), Size, P(Size)]),
        ("va_cil_parse_signature", [Span, P(CilSignature)]),
        ("va_cil_parse_local_signature", [Span, P(U16)]),
        ("va_cil_pe_methods", [Span, P(CilMethodDef), Size, P(Size)]),
        ("va_cil_pe_method_body", [Span, U32, P(Span)]),
        ("va_cil_pe_token_name", [Span, CilToken, P(Name)]),
        ("va_cil_pe_analyze_method", [Profile, Span, U32, P(CilEntry), Size, P(CilStack)]),
        ("va_cil_pe_verify_method", [Profile, Span, U32, U8, P(CilEntry), Size, P(CilStack)]),
        ("va_cil_tokens", [P(Instruction), P(CilToken), Size, P(Size)]),
        ("va_cil_method_tokens", [Profile, Span, P(CilToken), Size, P(Size)]),
        ("va_cil_token_sites", [P(Instruction), P(CilTokenSite), Size, P(Size)]),
        ("va_cil_method_token_sites", [Profile, Span, P(CilTokenSite), Size, P(Size)]),
        ("va_cil_method_replace_tokens", [Profile, Span, P(U32), Size, Ptr, Size, P(Size)]),
        ("va_cil_analyze_stack", [Profile, Span, P(CilSignature), P(CilResolution), Size,
                                  P(CilEntry), Size, P(CilStack)]),
        ("va_cil_analyze_stack_locals", [Profile, Span, P(CilSignature), I32, P(CilResolution), Size,
                                         P(CilEntry), Size, P(CilStack)]),
        ("va_cil_effects", [P(Instruction), P(CilSignature), P(CilSignature), I32, P(Effects)]),
        ("va_cil_read", [Profile, Span, P(CilMethod), P(CilSection), Size, P(CilClause), Size]),
        ("va_cil_replace", [Profile, Span, Span, P(Offset), Size, U32, Ptr, Size, P(Size)]),
    ):
        if not hasattr(dll, fn):
            raise ImportError(f"Varcha library at {path} lacks the required {fn} entry point")
        entry = getattr(dll, fn)
        entry.argtypes = args
        entry.restype = I32


def span(data: bytes, buffers: Buffers) -> Span:
    return Span(buffers.address(data), len(data))


def check(rc: int) -> None:
    if rc:
        raise VarchaError(Status(rc))


def replacement(fn, *args, check_status=check) -> bytes:
    needed = Size()
    rc = fn(*args, None, 0, needed)
    if rc != Status.CAPACITY:
        check_status(rc)
        return b""
    dst = (U8 * needed.value)()
    check_status(fn(*args, dst, len(dst), needed))
    if needed.value != len(dst):
        raise VarchaError(Status.CONTEXT)
    return bytes(dst)
