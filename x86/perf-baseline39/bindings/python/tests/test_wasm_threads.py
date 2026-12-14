"""Atomic signatures, structural decode and checked edits without instantiation."""
import unittest
from varcha import (AtomicKind, Flow, Instruction, Operand, Profile, StackType, Status,
                    Target, VarchaError, WasmModule, WasmValidationError, decode, wasm_atomic)


THREADS = Profile(Target.WASM, 2, 8)
TAIL = Profile(Target.WASM, 2, 16)
HEADER = b"\0asm\x01\0\0\0"
# (i32) -> i32 with one shared memory, using i32.atomic.load.
SAMPLE = HEADER + bytes.fromhex("01060160017f017f 03020100 050401030102 0a0a0108002000fe1002000b")


class WasmThreads(unittest.TestCase):
    def test_descriptor_catalogue(self):
        self.assertEqual(THREADS, Profile.named(Target.WASM, "wasm-threads"))
        self.assertEqual(TAIL, Profile.named(Target.WASM, "wasm-tail-call"))
        count = 0
        for sub in range(256):
            op = wasm_atomic(sub)
            if sub > 0x4e or 4 <= sub < 0x10:
                self.assertIsNone(op)
                continue
            self.assertEqual(op.code, 0xfe00 + sub)
            if sub == 3:
                self.assertEqual((op.kind, op.inputs, op.result, op.align),
                                 (AtomicKind.FENCE, (), None, None))
                wire = bytes([0xfe, 3, 0])
            else:
                self.assertEqual(op.inputs[0], StackType.ADDRESS)
                wire = bytes([0xfe, sub, op.align, 5])
            i = decode(THREADS, wire)
            self.assertTrue(i.available)
            self.assertEqual((i.code, i.mnemonic), (op.code, op.name))
            self.assertEqual((i.effects.pop, i.effects.push), (len(op.inputs), int(op.result is not None)))
            self.assertEqual(i.encode(), wire)
            self.assertFalse(decode(TAIL, wire).available)
            self.assertEqual(Instruction.build(THREADS, op.code, *i.operands).encode(), wire)
            count += 1
        self.assertEqual(count, 67)
        self.assertIsNone(wasm_atomic(0x10000))
        with self.assertRaises(OverflowError):
            wasm_atomic(1 << 32)
        cmpxchg = wasm_atomic(0x4e)
        self.assertEqual(cmpxchg.kind, AtomicKind.CMPXCHG)
        self.assertEqual(cmpxchg.inputs, (StackType.ADDRESS, StackType.I64, StackType.I64))
        self.assertEqual((cmpxchg.align, cmpxchg.result), (2, StackType.I64))

    def test_widths_memory_indices_and_invalid_edits(self):
        p = Profile(Target.WASM, 2, 8 | 2 | 1)
        op = wasm_atomic(2)
        i = Instruction.build(p, op.code, Operand.imm(op.align), Operand.index(2), Operand.imm(1 << 32))
        self.assertEqual(i.encode(), bytes.fromhex("fe0243028080808010"))
        self.assertEqual(str(decode(p, i.encode())), "memory.atomic.wait64 2 offset=4294967296 align=8")
        with self.assertRaises(VarchaError) as err:
            i.with_operand(0, Operand.imm(2)).encode()
        self.assertEqual(err.exception.status, Status.RANGE)
        with self.assertRaises(VarchaError) as err:
            decode(THREADS, b"\xfe\x03\x80\x00")
        self.assertEqual(err.exception.status, Status.INVALID)

    def test_module_checked_replacement(self):
        m = WasmModule.parse(SAMPLE, THREADS)
        self.assertIsNone(m.validate())
        self.assertEqual([i.mnemonic for i in m.bodies[0].instructions()],
                         ["local.get", "i32.atomic.load", "end"])
        self.assertIsNone(m.replace_checked(0, bytes.fromhex("2000fe1200010b")).validate())
        with self.assertRaises(WasmValidationError) as err:
            m.replace_checked(0, bytes.fromhex("2000fe1001000b"))
        self.assertTrue(err.exception.diagnostic.replacement)
        self.assertEqual(err.exception.diagnostic.offset, 2)
        with self.assertRaises(WasmValidationError):
            WasmModule.parse(SAMPLE, TAIL).validate()
        self.assertEqual(m.data, SAMPLE)

    def test_tail_profiles_and_validation(self):
        module = HEADER + bytes.fromhex("010401600000 03020100 0a0601040012000b")
        m = WasmModule.parse(module, TAIL)
        self.assertIsNone(m.validate())
        i = next(iter(m.bodies[0].instructions()))
        self.assertEqual((i.mnemonic, i.flow), ("return_call", Flow.RETURN))
        self.assertFalse(decode(THREADS, i.bytes).available)
        with self.assertRaises(WasmValidationError):
            m.replace_checked(0, bytes.fromhex("1300000b"))
