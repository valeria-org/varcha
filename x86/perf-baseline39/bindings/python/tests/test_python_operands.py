"""Independent static wordcode oracles. No constructed bytecode is run."""
import dis
import opcode
import sys
import unittest

from varcha import (Operand as O, Profile, PythonOperandKind as K, PythonOperandSpec as Spec,
                    Status, Target, VarchaError, decode, python_canonical, python_compiler_window,
                    python_deoptimize, python_make, python_opcode, python_operand_spec, python_select,
                    python_stack_io)

P311 = Profile(Target.CPYTHON, 311)
P312 = Profile(Target.CPYTHON, 312)
PINNED = sys.implementation.name == "cpython" and sys.version_info[:3] in ((3, 11, 9), (3, 12, 10))
IP = 0x200000


def wire(op, arg, *, leading=False):
    """Write a big-endian argument into physical two-byte little-endian words."""
    size = max(1, (arg.bit_length() + 7) // 8) + int(leading)
    data = arg.to_bytes(size, "big")
    prefixes = b"".join(bytes((opcode.EXTENDED_ARG, b)) for b in data[:-1])
    return prefixes + bytes((op, data[-1])) + bytes(2 * dis._inline_cache_entries[op])


def shape(op, name):
    flags = 0
    mask = False
    if op in dis.hasjrel:
        kind = K.TARGET
    elif op in dis.hasconst:
        kind = K.CONSTANT
    elif op in dis.hasname:
        kind = K.NAME
        flags = int(name == "LOAD_GLOBAL")
        if sys.version_info.minor == 12:
            flags += {"LOAD_ATTR": 1, "LOAD_SUPER_ATTR": 2}.get(name, 0)
    elif op in dis.hasfree:
        kind = K.FREE
    elif op in dis.haslocal:
        kind = K.LOCAL
    elif (op in opcode.hasarg if sys.version_info.minor == 12 else op >= opcode.HAVE_ARGUMENT):
        kind = K.IMMEDIATE
        mask = name == "COMPARE_OP" and sys.version_info.minor == 12
    else:
        kind = K.NONE
    return Spec(kind, flags, mask)


def sample(name, shape):
    if shape.kind == K.NONE:
        return 0
    if shape.kind == K.TARGET:
        return 3
    if shape.kind in (K.CONSTANT, K.NAME, K.FREE, K.LOCAL):
        return (258 << shape.flags) + (1 << shape.flags) - 1
    if name == "COMPARE_OP":
        code = compile("result = left != right", "<comparison>", "exec")
        return next(i.arg for i in dis.get_instructions(code) if i.opname == name)
    return {"BINARY_OP": 25, "GET_AWAITABLE": 2, "FORMAT_VALUE": 7, "BUILD_SLICE": 3,
            "IS_OP": 1, "CONTAINS_OP": 1, "RAISE_VARARGS": 2, "RESUME": 3,
            "MAKE_FUNCTION": 15, "CALL_FUNCTION_EX": 1, "CALL_INTRINSIC_1": 11,
            "CALL_INTRINSIC_2": 4, "YIELD_VALUE": 1}.get(name, 258)


def expected(spec, arg, row):
    if spec.kind == K.NONE:
        return ()
    if spec.kind == K.TARGET:
        return (O.target(IP + row.argval),)
    if spec.kind == K.IMMEDIATE:
        return (O.imm(arg >> 4), O.imm(arg & 15)) if spec.comparison_mask else (O.imm(arg),)
    flags = tuple(O.imm((arg >> bit) & 1) for bit in range(spec.flags))
    return (O.index(arg >> spec.flags), *flags)


class PythonOperands(unittest.TestCase):
    def rejects(self, status, fn, *args):
        with self.assertRaises(VarchaError) as err:
            fn(*args)
        self.assertEqual(err.exception.status, status)

    def test_strict_selection_preserves_the_raw_escape_hatch(self):
        for p in (P311, P312):
            for op, value in ((99, 0), (117, 2), (118, 2), (120, 0), (122, 26),
                              (130, 3), (131, 3), (132, 16), (133, 1), (142, 2),
                              (145, 0), (146, 0), (147, 0), (151, 4), (155, 8),
                              (162, 0), (163, 0), (164, 0), (165, 0)):
                raw = python_make(p, op, value)
                item = decode(p, raw.encode())
                self.assertEqual(item.encode(), item.replay())
                self.rejects(Status.OPERAND, python_select, p, item.mnemonic, *item.operands)
                self.rejects(Status.OPERAND, python_canonical, item)
            self.rejects(Status.OPERAND, python_select, p, "LOAD_FAST", O.imm(1))
            self.rejects(Status.OPERAND, python_select, p, "LOAD_GLOBAL", O.index(3), O.imm(2))
            self.rejects(Status.RANGE, python_select, p, "LOAD_GLOBAL", O.index(1 << 30), O.imm(0))
            self.rejects(Status.ALIGNMENT, python_select, p, "JUMP_FORWARD", O.target(3))
            self.rejects(Status.UNSUPPORTED, python_select, p, "load const")
            self.rejects(Status.UNSUPPORTED, python_select, p, "LOAD_CONST\0")
        for op, arg in ((99, 1), (107, 0), (107, 0x60), (173, 0), (173, 12), (174, 0), (174, 5)):
            self.rejects(Status.OPERAND, python_canonical, python_make(P312, op, arg))
        self.assertEqual(python_select(P311, "SWAP", O.imm(1)).encode(), b"\x63\x01")
        self.rejects(Status.OPERAND, python_select, P311, "COMPARE_OP", O.imm(6))
        self.rejects(Status.UNSUPPORTED, python_select, P312, "LOAD_METHOD", O.index(1))
        self.rejects(Status.UNSUPPORTED, python_select, P311, "RETURN_CONST", O.index(1))
        self.rejects(Status.PROFILE, python_select, Profile.default(Target.EVM), "NOP")
        self.rejects(Status.INVALID, python_select, P312, "RESERVED")
        self.rejects(Status.CONTEXT, python_select, Profile(Target.CPYTHON, 312, 1), "NOP")
        self.rejects(Status.CONTEXT, python_operand_spec, Profile(Target.CPYTHON, 312, 3), 254)
        self.assertEqual(python_select(P312, "compare_op", O.imm(2)).operands, (O.imm(2), O.imm(8)))

    def test_transport_and_compiler_windows_are_distinct(self):
        self.assertEqual(python_stack_io(P312, 120, 10), (0, 1))
        self.assertEqual(python_compiler_window(P312, 120, 10), (10, 11))
        self.assertEqual(python_compiler_window(P312, 105, (1 << 31) - 1), ((1 << 32) - 2, 1))
        self.rejects(Status.RANGE, python_compiler_window, P312, 9, 1 << 31)
        self.rejects(Status.UNSUPPORTED, python_compiler_window, P311, 120, 10)
        self.rejects(Status.CONTEXT, python_compiler_window, Profile(Target.CPYTHON, 312, 3), 253)
        self.assertEqual(python_compiler_window(Profile(Target.CPYTHON, 312, 3), 248, 1), (1, 2))

    @unittest.skipUnless(PINNED, "requires CPython 3.11.9 or 3.12.10")
    def test_every_baseline_slot_and_edited_form(self):
        p = P311 if sys.version_info.minor == 11 else P312
        logical = holes = markers = 0
        for op in range(256):
            name = dis.opname[op]
            with self.subTest(op=op, name=name):
                if name.startswith(("<", "INSTRUMENTED_")):
                    holes += 1
                    self.assertIsNone(python_opcode(p, op))
                    self.rejects(Status.UNSUPPORTED, python_operand_spec, p, op)
                    self.rejects(Status.UNSUPPORTED, python_select, p, name)
                    self.rejects(Status.UNSUPPORTED, decode, p, bytes([op, 0]))
                    continue
                if name in ("CACHE", "EXTENDED_ARG", "RESERVED"):
                    markers += 1
                    self.rejects(Status.INVALID, python_operand_spec, p, op)
                    self.rejects(Status.INVALID, python_select, p, name)
                    continue
                spec = shape(op, name)
                self.assertEqual(python_operand_spec(p, op), spec)
                arg = sample(name, spec)
                raw = wire(op, arg)
                rows = list(dis._get_instructions_bytes(raw, varname_from_oparg=str, show_caches=True))
                row, = [r for r in rows if r.opcode == op]
                self.assertEqual((row.opname, row.arg), (name, None if spec.kind == K.NONE else arg))
                self.assertEqual(len(rows) * 2, len(raw))
                args = expected(spec, arg, row)
                result = python_select(p, name.lower(), *args)
                self.assertEqual((result.code, result.mnemonic, result.operands), (op, name, args))
                self.assertFalse(result.bytes)
                self.assertEqual(result.encode(IP), raw)
                self.assertEqual(result.effects.reads, (1 << len(args)) - 1)
                self.assertEqual(result.effects.writes, 0)
                view = decode(p, raw, IP)
                self.assertEqual(view.operands, args)
                self.assertEqual(view.opcode_offset, row.offset)
                self.assertEqual(result.effects, view.effects)
                self.assertEqual(view.format().split()[0], name)
                for edge in (False, True):
                    pop, push = python_stack_io(p, op, arg, taken=edge)
                    self.assertEqual(push - pop, dis.stack_effect(op, row.arg, jump=edge))
                if spec.kind == K.NONE:
                    padded = bytes([op, 0xa5]) + raw[2:]
                else:
                    shifted = arg
                    if spec.kind == K.TARGET:
                        shifted += 1 if "BACKWARD" in name else -1
                    padded = wire(op, shifted, leading=True)
                exact = decode(p, padded, IP)
                self.assertEqual(exact.replay(), padded)
                self.assertEqual(exact.encode(), padded)
                canonical = python_canonical(exact)
                self.assertEqual(canonical.ip, IP)
                self.assertFalse(canonical.bytes)
                self.assertEqual(canonical.encode(), raw)
                self.assertEqual(canonical.operands, args)
                self.rejects(Status.CONTEXT, canonical.replay)
                self.rejects(Status.OPERAND, python_select, p, name, *args, O.imm(1))
                self.rejects(Status.OPERAND, python_canonical, exact.edit(operands=(*args, O.imm(1))))
                edited = exact.edit(code=9, modifiers=0, operands=())
                self.assertEqual(python_canonical(edited).encode(), b"\x09\x00")
                logical += 1
        self.assertEqual((logical, markers, holes), (108, 2, 146) if p == P311 else (108, 3, 145))

    @unittest.skipUnless(PINNED, "requires CPython 3.11.9 or 3.12.10")
    def test_specialized_argument_shapes_and_adaptive_cache_effects(self):
        p = P311 if sys.version_info.minor == 11 else P312
        adaptive = Profile(Target.CPYTHON, p.mode, 1)
        total = 0
        for physical in range(256):
            family = dis._deoptop(physical)
            if family == physical:
                continue
            with self.subTest(op=physical, name=dis._all_opname[physical]):
                if family == opcode.EXTENDED_ARG:
                    self.rejects(Status.INVALID, python_operand_spec, adaptive, physical)
                    raw = bytes([physical, 1, opcode.opmap["LOAD_CONST"], 17])
                    self.assertEqual(python_deoptimize(decode(adaptive, raw)).encode(),
                                     bytes([opcode.EXTENDED_ARG]) + raw[1:])
                    total += 1
                    continue
                spec = shape(family, dis.opname[family])
                self.assertEqual(python_operand_spec(adaptive, physical), spec)
                arg = sample(dis.opname[family], spec)
                baseline = wire(family, arg)
                width = dis._inline_cache_entries[family]
                offset = len(baseline) - 2 - 2 * width
                raw = baseline[:offset] + bytes([physical, baseline[offset + 1]]) + b"\x90\xfd" * width
                row, = [i for i in dis._get_instructions_bytes(raw, varname_from_oparg=str)
                        if i.offset == offset]
                view = decode(adaptive, raw, IP)
                self.assertEqual((view.code, view.mnemonic), (physical, row.opname))
                self.assertEqual(view.operands, expected(spec, arg, row))
                self.assertEqual(view.effects, decode(p, baseline, IP).effects)
                self.assertEqual(view.replay(), raw)
                self.assertEqual(python_deoptimize(view).encode(), baseline)
                self.rejects(Status.CONTEXT, python_canonical, view)
                self.rejects(Status.CONTEXT, view.encode)
                self.rejects(Status.UNSUPPORTED, python_select, p, row.opname, *view.operands)
                if width:
                    self.rejects(Status.UNSUPPORTED, decode, p, baseline[:offset + 2] + raw[offset + 2:], IP)
                total += 1
        self.assertEqual(total, 71 if p == P311 else 64)

    def test_monitored_312_shapes(self):
        monitored = Profile(Target.CPYTHON, 312, 3)
        for physical in range(237, 253):
            op = python_opcode(monitored, physical)
            self.assertEqual(python_operand_spec(monitored, physical),
                             python_operand_spec(P312, op.baseline))
            self.assertEqual(python_compiler_window(monitored, physical, 3),
                             python_compiler_window(P312, op.baseline, 3))
            self.rejects(Status.CONTEXT, python_select, monitored, op.name)
        for physical in (253, 254):
            self.rejects(Status.CONTEXT, python_operand_spec, monitored, physical)
            self.rejects(Status.CONTEXT, python_compiler_window, monitored, physical)
        self.rejects(Status.UNSUPPORTED, python_operand_spec, monitored, 255)
