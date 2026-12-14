"""Private container records, argument types and output-size queries."""
from __future__ import annotations

import ctypes as C
from pathlib import Path
from ._abi import Name, Operand
from ._abi import Buffers, Effects, Instruction, Offset, P, Ptr, Profile, Size, Span, U8, U16, U32, U64, I32
from ._engine import Status, VarchaError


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


def configure(dll: C.CDLL, path: Path) -> None:
    from ._wasm import configure as configure_wasm
    from ._lua import configure as configure_lua
    from ._jit import configure as configure_jit
    configure_jit(dll, path)
    configure_lua(dll, path)
    configure_wasm(dll, path)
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
        ("va_cil_tokens", [P(Instruction), P(CilToken), Size, P(Size)]),
        ("va_cil_method_tokens", [Profile, Span, P(CilToken), Size, P(Size)]),
        ("va_cil_token_sites", [P(Instruction), P(CilTokenSite), Size, P(Size)]),
        ("va_cil_method_token_sites", [Profile, Span, P(CilTokenSite), Size, P(Size)]),
        ("va_cil_method_replace_tokens", [Profile, Span, P(U32), Size, Ptr, Size, P(Size)]),
        ("va_cil_analyze_stack", [Profile, Span, P(CilSignature), P(CilResolution), Size,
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
