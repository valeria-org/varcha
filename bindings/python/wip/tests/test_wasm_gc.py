"""GC wire shapes, effective fields and profile-aware static validation."""
import unittest
from dataclasses import replace

from varcha import (Instruction, Operand, Profile, Status, Target, VarchaError, WasmGcImmediate,
                    WasmGcShape, WasmHeap, WasmModule, WasmReference, WasmValidationError,
                    decode, profile_options, wasm_gc, wasm_gc_make, wasm_ref_eq)


class WasmGc(unittest.TestCase):
    def setUp(self):
        self.p = Profile.named(Target.WASM, "wasm-gc")
        self.base = Profile.named(Target.WASM, "wasm-function-references")

    def test_operator_inventory(self):
        options = profile_options(Target.WASM)
        self.assertEqual(self.p.options, options["function-references"] | options["gc"])
        self.assertEqual(self.p.options, 320)
        # One canonical instruction per slot using each shape's wire grammar.
        for sub in range(31):
            s = WasmGcShape
            if sub in (0, 1, 6, 7, 11, 12, 13, 14, 16):
                arg, tail = WasmGcImmediate(s.TYPE, type_index=64), "40"
            elif 2 <= sub <= 5:
                arg, tail = WasmGcImmediate(s.FIELD, type_index=64, field=128), "408001"
            elif sub == 8:
                arg, tail = WasmGcImmediate(s.FIXED, type_index=64, count=128), "408001"
            elif sub in (9, 18):
                arg, tail = WasmGcImmediate(s.DATA, type_index=64, data=128), "408001"
            elif sub in (10, 19):
                arg, tail = WasmGcImmediate(s.ELEMENT, type_index=64, element=128), "408001"
            elif sub == 17:
                arg, tail = WasmGcImmediate(s.COPY, type_index=64, source_type=128), "408001"
            elif 20 <= sub <= 23:
                arg, tail = WasmGcImmediate(s.HEAP, target=WasmHeap(64)), "c000"
            elif sub in (24, 25):
                arg = WasmGcImmediate(s.BRANCH, depth=128, source=WasmHeap(WasmReference.ANYREF, True),
                                      target=WasmHeap(64))
                tail = "0180016ec000"
            else:
                arg, tail = WasmGcImmediate(), ""
            op = wasm_gc(sub)
            self.assertEqual((op.code, op.shape), (0xfb00 | sub, arg.shape))
            raw = bytes([0xfb, sub]) + bytes.fromhex(tail)
            item = wasm_gc_make(sub, arg)
            self.assertEqual((item.profile, item.mnemonic), (self.p, op.name))
            self.assertEqual(item.wasm_gc_immediate(), arg)
            self.assertEqual((item.bytes, item.advance), (b"", len(raw)))
            with self.assertRaises(VarchaError) as err:
                item.replay()
            self.assertEqual(err.exception.status, Status.CONTEXT)
            self.assertEqual(item.encode(), raw)
            self.assertEqual(item.effects.pop, 128 if sub == 8 else op.pop)
            self.assertEqual(item.effects.push, op.push)
            generic = Instruction.build(self.p, op.code, *item.operands)
            self.assertEqual(generic.wasm_gc_immediate(), arg)
            self.assertEqual(generic.encode(), raw)
            disabled = decode(self.base, raw)
            self.assertFalse(disabled.available)
            self.assertEqual(disabled.wasm_gc_immediate(), arg)
            with self.assertRaises(VarchaError) as err:
                wasm_gc_make(sub, arg, self.base)
            self.assertEqual(err.exception.status, Status.PROFILE)
        self.assertEqual(wasm_ref_eq().encode(), b"\xd3")
        with self.assertRaises(VarchaError):
            wasm_ref_eq(self.base)
        for sub in (31, 255, 0xfb18, 0xffffffff):
            self.assertIsNone(wasm_gc(sub))
        with self.assertRaises(OverflowError):
            wasm_gc(1 << 32)

    def test_abstract_and_concrete_heaps(self):
        both = replace(self.p, options=self.p.options | profile_options(Target.WASM)["exceptions"])
        for ref in WasmReference:
            abstract = WasmGcImmediate(WasmGcShape.HEAP, target=WasmHeap(ref))
            concrete = replace(abstract, target=WasmHeap(int(ref)))
            self.assertNotEqual(abstract, concrete)
            self.assertEqual(wasm_gc_make(20, abstract, both).encode(), bytes([0xfb, 20, ref]))
            self.assertEqual(wasm_gc_make(20, concrete, both).encode(), bytes([0xfb, 20, ref | 128, 0]))
        exn = WasmGcImmediate(WasmGcShape.HEAP, target=WasmHeap(WasmReference.EXNREF))
        with self.assertRaises(VarchaError) as err:
            wasm_gc_make(21, exn)
        self.assertEqual(err.exception.status, Status.PROFILE)

    def test_edited_snapshot_and_errors(self):
        raw = bytearray.fromhex("fb98000180006ec000")
        i = decode(self.p, raw)
        raw[:] = bytes(len(raw))
        self.assertEqual(i.replay().hex(), "fb98000180006ec000")
        self.assertEqual(i.encode().hex(), "fb1801006ec000")
        edited = i.with_operand(3, Operand.index(0xffffffff))
        arg = edited.wasm_gc_immediate()
        self.assertEqual(arg.target, WasmHeap(0xffffffff))
        self.assertEqual(wasm_gc_make(24, arg).encode(), edited.encode())
        self.assertEqual(edited.bytes, i.replay())
        with self.assertRaises(VarchaError) as err:
            edited.replay()
        self.assertEqual(err.exception.status, Status.CONTEXT)
        for bad in (i.with_operand(0, Operand.imm(4)), i.with_operand(1, Operand.index(1)),
                    i.edit(modifiers=1), wasm_ref_eq()):
            with self.assertRaises(VarchaError):
                bad.wasm_gc_immediate()
        with self.assertRaises(OverflowError):
            WasmGcImmediate(WasmGcShape.FIELD, field=1 << 32)
        with self.assertRaises(OverflowError):
            WasmHeap(-1)
        with self.assertRaises(ValueError):
            WasmGcImmediate(WasmGcShape.BRANCH, source=WasmHeap(1))
        with self.assertRaises(TypeError):
            WasmHeap(1, 2)
        for arg in (WasmGcImmediate(WasmGcShape.FIELD, field=1),
                    WasmGcImmediate(WasmGcShape.FIXED, field=1)):
            with self.assertRaises(VarchaError) as err:
                wasm_gc_make(8, arg)
            self.assertEqual(err.exception.status, Status.OPERAND)

    def test_checked_edit(self):
        # Type 0 is an empty struct and type 1 is () -> ().
        m = WasmModule.parse(bytes.fromhex("0061736d01000000 0106025f00600000 "
                                           "03020101 0a040102000b"), self.p)
        m.validate()
        arg = WasmGcImmediate(WasmGcShape.TYPE, type_index=0)
        first = wasm_gc_make(0, arg).encode()
        edited = m.replace_checked(0, first + b"\x1a\x0b")
        self.assertIsNone(edited.validate())
        self.assertEqual(next(iter(edited.bodies[0].instructions())).wasm_gc_immediate(), arg)
        with self.assertRaises(WasmValidationError) as err:
            edited.replace_checked(0, wasm_gc_make(0, replace(arg, type_index=1)).encode() + b"\x1a\x0b")
        self.assertTrue(err.exception.diagnostic.replacement)
        self.assertEqual(err.exception.diagnostic.offset, 0)
        self.assertEqual(m.bodies[0].expression, b"\x0b")
