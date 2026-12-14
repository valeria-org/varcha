"""Fresh Wasm records have no source. Decoded records retain their physical spans."""
import unittest
from varcha import (Block, Decoder, Operand, Profile, Status, Target, VarchaError, WasmCatch,
                    WasmCatchKind, WasmModule, WasmSpace, WasmValidationError, assemble,
                    decode, wasm_br_table, wasm_from_encoding, wasm_gc_make,
                    wasm_ref_eq, wasm_throw, wasm_throw_ref, wasm_try_table)


class WasmLayout(unittest.TestCase):
    def setUp(self):
        self.p = Profile.named(Target.WASM, "wasm-gc")

    def test_assembly_and_replay(self):
        for ops, expected in (
                ((wasm_gc_make(28), wasm_gc_make(29)), "fb1cfb1d"),
                ((wasm_ref_eq(), wasm_ref_eq()), "d3d3"),
                ((wasm_try_table(-64, ()), wasm_throw(0), wasm_throw_ref()), "1f400008000a")):
            packed = assemble([Block(64, ops)])
            self.assertEqual(packed.data.hex(), expected)
            self.assertTrue(all(m.source_ip is None and m.source_len == 0 for m in packed.mappings))
            for i, original in zip(ops, Decoder(ops[0].profile, packed.data), strict=True):
                self.assertEqual(i.bytes, b"")
                self.assertEqual(i.encode(), original.replay())
                self.assertEqual((i.advance, i.flow, i.effects),
                                 (original.len, original.flow, original.effects))
                self.assertEqual(i.render(), original.render())
                self.assertTrue(i.render().tokens)
                with self.assertRaises(VarchaError) as err:
                    i.replay()
                self.assertEqual(err.exception.status, Status.CONTEXT)

    def test_template_lifetime_and_edits(self):
        raw = bytearray.fromhex("fb98000180006ec000")
        i = wasm_from_encoding(self.p, raw)
        source = decode(self.p, raw)
        raw.clear()
        self.assertEqual((i.len, i.advance), (0, 7))
        self.assertEqual(i.encode().hex(), "fb1801006ec000")
        self.assertEqual(source.replay().hex(), "fb98000180006ec000")
        self.assertEqual(i.render(), source.render())
        self.assertEqual(str(i.with_operand(1, Operand.depth(2))),
                         "br_on_cast 2 (ref null any) (ref 64)")
        for raw in (b"", b"\xfb", b"\x01\x01"):
            with self.assertRaises(VarchaError):
                wasm_from_encoding(self.p, raw)
        with self.assertRaises(VarchaError) as err:
            wasm_from_encoding(Profile.named(Target.WASM, "core"), b"\xd3")
        self.assertEqual(err.exception.status, Status.PROFILE)
        wire = bytearray.fromhex("1f646901000301")
        p = Profile.named(Target.WASM, "wasm-exceptions")
        table = wasm_from_encoding(p, wire)
        wire.clear()
        self.assertEqual(table.wasm_catches(), (WasmCatch(WasmCatchKind.CATCH, 1, 3),))
        self.assertEqual(table.encode().hex(), "1f646901000301")

    def test_table_resize_and_layout(self):
        table = wasm_br_table(iter((0, 127, 128)), 2)
        revised = table.with_wasm_depths([0, 128, 0xffffffff])
        self.assertEqual((table.len, table.advance), (0, 7))
        self.assertEqual(table.wasm_depths(), (0, 127, 128, 2))
        self.assertEqual(table.encode().hex(), "0e03007f800102")
        self.assertEqual(revised.encode().hex(), "0e02008001ffffffff0f")
        self.assertEqual(revised.wasm_depths(), (0, 128, 0xffffffff))
        self.assertEqual(str(revised), "br_table 0 128 4294967295")
        packed = assemble([Block(64, (table, revised))])
        self.assertEqual(packed.data, table.encode() + revised.encode())
        self.assertTrue(all(m.source_ip is None for m in packed.mappings))
        source = decode(table.profile, table.encode(), 512)
        short = source.with_wasm_depths([2])
        self.assertEqual(short.encode(), wasm_br_table([], 2).encode())
        self.assertEqual((short.ip, short.bytes, short.len, short.advance),
                         (512, source.bytes, source.len, 3))
        self.assertEqual(short.wasm_depths(), (2,))
        self.assertEqual(source.replay(), table.encode())
        with self.assertRaises(VarchaError):
            short.replay()
        moved = assemble([Block(8192, (short, revised))])
        self.assertEqual(moved.data, short.encode() + revised.encode())
        self.assertEqual((moved.mappings[0].source_ip, moved.mappings[0].source_len), (512, 7))
        with self.assertRaises(VarchaError):
            short.with_wasm_depths([])
        with self.assertRaises(OverflowError):
            wasm_br_table([1 << 32], 0)
        with self.assertRaises(OverflowError):
            table.with_wasm_depths([-1])

    def test_structured_labels_and_module_bounds(self):
        module = WasmModule.parse(bytes.fromhex(
            "0061736d01000000 010401600000 03020100 0a040102000b"))
        table = wasm_br_table([0], 1, module.profile)
        def body(branch):
            return bytes.fromhex("0240 4100") + branch.encode() + b"\x0b\x0b"
        updated = module.replace_checked(0, body(table))
        updated.validate()
        updated.replace_checked(0, body(table.with_wasm_depths([1, 0, 1, 0]))).validate()
        with self.assertRaises(WasmValidationError):
            updated.replace_checked(0, body(table.with_wasm_depths([2])))
        for code in (12, 13, 0xd5, 0xd6):
            i = wasm_from_encoding(self.p, bytes((code, 3)))
            self.assertEqual(i.wasm_depths(), (3,))
            self.assertEqual(i.with_wasm_depths([128]).encode(), bytes((code, 128, 1)))
            with self.assertRaises(VarchaError):
                i.with_wasm_depths([0, 1])
        with self.assertRaises(VarchaError):
            wasm_throw(3).wasm_depths()

    def test_nested_views_survive_repeated_edits(self):
        p = Profile(Target.WASM, 2, 64 | 32 | 256 | 2)
        table = wasm_try_table(bytes.fromhex("6300"),
                               [WasmCatch(WasmCatchKind.CATCH_REF, 1, 1)], p)
        revised = table.wasm_remap({(WasmSpace.TAG, 1): 128, (WasmSpace.TYPE, 0): 64})
        self.assertEqual(revised.encode().hex(), "1f63c0000101800101")
        self.assertEqual(revised.wasm_depths(), (1,))
        revised = revised.with_wasm_depths([255])
        self.assertEqual(revised.encode().hex(), "1f63c00001018001ff01")
        self.assertEqual(revised.wasm_catches(), (WasmCatch(WasmCatchKind.CATCH_REF, 255, 128),))
        self.assertEqual(revised.advance, 10)
        self.assertEqual(table.encode().hex(), "1f630001010101")
        self.assertEqual(revised.wasm_depths(), (255,))
        cast = wasm_from_encoding(p, bytes.fromhex("fb1801016e01"))
        edited = cast.wasm_remap({(WasmSpace.TYPE, 1): 128})
        self.assertEqual(edited.wasm_depths(), (1,))
        self.assertEqual(edited.with_wasm_depths([3]).encode().hex(), "fb1801036e8001")
        with self.assertRaises(VarchaError):
            revised.with_wasm_depths([])

    def test_sparse_index_spaces(self):
        p = Profile(Target.WASM, 2, 64 | 32 | 256 | 2)
        for space, wire, expected in (
                (WasmSpace.TYPE, "0201", "028001"),
                (WasmSpace.TYPE, "110101", "11800101"),
                (WasmSpace.TYPE, "fb020101", "fb02800101"),
                (WasmSpace.TYPE, "1c016301", "1c01638001"),
                (WasmSpace.TYPE, "d001", "d08001"),
                (WasmSpace.FUNCTION, "1001", "108001"),
                (WasmSpace.GLOBAL, "2301", "238001"),
                (WasmSpace.LOCAL, "2001", "208001"),
                (WasmSpace.TABLE, "110101", "11018001"),
                (WasmSpace.TABLE, "fc0e0101", "fc0e80018001"),
                (WasmSpace.MEMORY, "3f01", "3f8001"),
                (WasmSpace.MEMORY, "28420101", "2842800101"),
                (WasmSpace.ELEMENT, "fc0d01", "fc0d8001"),
                (WasmSpace.DATA, "fc0901", "fc098001"),
                (WasmSpace.TAG, "0801", "088001")):
            with self.subTest(wire=wire):
                i = decode(p, bytes.fromhex(wire), 123)
                j = i.wasm_remap({(space, 1): 128})
                self.assertEqual(j.encode().hex(), expected)
                self.assertEqual((j.bytes, j.ip), (i.bytes, i.ip))
                self.assertEqual(j.advance, len(j.encode()))
                self.assertEqual(i.wasm_remap({}).encode(), i.replay())
                with self.assertRaises(VarchaError):
                    j.replay()
        item = wasm_throw(1)
        with self.assertRaises(ValueError):
            item.wasm_remap({(9, 1): 0})
        with self.assertRaises(OverflowError):
            item.wasm_remap({(WasmSpace.TAG, 1): 1 << 32})
        with self.assertRaises(VarchaError):
            wasm_from_encoding(Profile.named(Target.WASM, "core"), b"\x3f\x00").wasm_remap(
                {(WasmSpace.MEMORY, 0): 1})
