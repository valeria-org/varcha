"""GC wire shapes, effective fields and profile-aware static validation."""
import unittest
from dataclasses import replace

from varcha import (
    Instruction, Profile, Status, Target, VarchaError, WasmCheck, WasmGcImmediate,
    WasmGcShape, WasmHeap, WasmReference, decode, profile_options, wasm_from_encoding,
    wasm_gc, wasm_gc_immediate_of, wasm_gc_make, wasm_ref_eq, wasm_replace, wasm_validate,
)


class WasmGc(unittest.TestCase):
    def setUp(self):
        self.p = Profile.named(Target.WASM, "wasm-gc")
        self.base = Profile.named(Target.WASM, "wasm-function-references")

    def test_operator_inventory(self):
        options = profile_options(Target.WASM)
        self.assertEqual(self.p.options, options["function-references"] | options["gc"])
        self.assertEqual(self.p.options, 320)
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
                arg, tail = WasmGcImmediate(s.HEAP, target=WasmHeap(index=64)), "c000"
            elif sub in (24, 25):
                arg = WasmGcImmediate(
                    s.BRANCH, depth=128,
                    source=WasmHeap(WasmReference.ANYREF, nullable=True),
                    target=WasmHeap(index=64),
                )
                tail = "0180016ec000"
            else:
                arg, tail = WasmGcImmediate(s.NONE), ""
            op = wasm_gc(sub)
            self.assertEqual((op.code, op.shape), (0xfb00 | sub, arg.shape))
            raw = bytes([0xfb, sub]) + bytes.fromhex(tail)
            wire = wasm_gc_make(self.p, sub, arg)
            self.assertEqual(wire, raw)
            item = wasm_from_encoding(self.p, wire)
            self.assertEqual((item.profile, item.mnemonic), (self.p, op.name))
            self.assertEqual(wasm_gc_immediate_of(item), arg)
            self.assertEqual(item.encode(), raw)
            self.assertEqual(item.effects.pop, 128 if sub == 8 else (None if op.pop == -1 else op.pop))
            self.assertEqual(item.effects.push, None if op.push == -1 else op.push)
            generic = Instruction.build(self.p, op.code, *item.operands)
            self.assertEqual(wasm_gc_immediate_of(generic), arg)
            self.assertEqual(generic.encode(), raw)
            disabled = decode(self.base, raw)
            self.assertFalse(disabled.available)
            self.assertEqual(wasm_gc_immediate_of(disabled), arg)
            with self.assertRaises(VarchaError) as err:
                wasm_gc_make(self.base, sub, arg)
            self.assertEqual(err.exception.status, Status.PROFILE)
        self.assertEqual(wasm_ref_eq(self.p), b"\xd3")
        with self.assertRaises(VarchaError):
            wasm_ref_eq(self.base)
        for sub in (31, 255, 0xfb18, 0xffffffff):
            with self.assertRaises(VarchaError):
                wasm_gc(sub)

    def test_abstract_and_concrete_heaps(self):
        both = replace(self.p, options=self.p.options | profile_options(Target.WASM)["exceptions"])
        for ref in WasmReference:
            abstract = WasmGcImmediate(WasmGcShape.HEAP, target=WasmHeap(int(ref), 0, False))
            concrete = replace(abstract, target=WasmHeap(0, int(ref), False))
            self.assertNotEqual(abstract, concrete)
            self.assertEqual(wasm_gc_make(both, 20, abstract), bytes([0xfb, 20, int(ref)]))
            self.assertEqual(wasm_gc_make(both, 20, concrete), bytes([0xfb, 20, int(ref) | 128, 0]))
        exn = WasmGcImmediate(WasmGcShape.HEAP, target=WasmHeap(int(WasmReference.EXNREF)))
        with self.assertRaises(VarchaError) as err:
            wasm_gc_make(self.p, 21, exn)
        self.assertEqual(err.exception.status, Status.PROFILE)

    def test_checked_edit(self):
        raw = bytes.fromhex("0061736d01000000 0106025f00600000 03020101 0a040102000b")
        self.assertIsNone(wasm_validate(self.p, raw))
        arg = WasmGcImmediate(WasmGcShape.TYPE, type_index=0)
        first = wasm_gc_make(self.p, 0, arg)
        edited = wasm_replace(self.p, raw, 0, first + b"\x1a\x0b", WasmCheck.TYPED)
        self.assertIsNone(wasm_validate(self.p, edited))
        bad_wire = wasm_gc_make(self.p, 0, replace(arg, type_index=1)) + b"\x1a\x0b"
        with self.assertRaises(VarchaError):
            wasm_replace(self.p, edited, 0, bad_wire, WasmCheck.TYPED)


if __name__ == "__main__":
    unittest.main()
