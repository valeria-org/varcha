"""Fresh Wasm records have no source. Decoded records retain their physical spans."""
import unittest

from varcha import (
    Block, Decoder, Operand, Profile, Status, Target, VarchaError, WasmCatch, WasmCatchKind,
    WasmCheck, WasmGcImmediate, WasmGcShape, WasmIndexEdit, WasmSpace, assemble, decode,
    wasm_br_table, wasm_catches, wasm_depths, wasm_from_encoding, wasm_gc_make, wasm_ref_eq,
    wasm_remap, wasm_replace, wasm_throw, wasm_throw_ref, wasm_try_table, wasm_validate,
    wasm_with_depths,
)


class WasmLayout(unittest.TestCase):
    def setUp(self):
        self.p = Profile.named(Target.WASM, "wasm-gc")

    def test_assembly_and_replay(self):
        any_new = wasm_from_encoding(self.p, wasm_gc_make(self.p, 28, WasmGcImmediate(WasmGcShape.NONE)))
        i31_get = wasm_from_encoding(self.p, wasm_gc_make(self.p, 29, WasmGcImmediate(WasmGcShape.NONE)))
        ref_eq = wasm_from_encoding(self.p, wasm_ref_eq(self.p))
        exc = Profile.named(Target.WASM, "wasm-exceptions")
        for ops, expected in (
            ((any_new, i31_get), "fb1cfb1d"),
            ((ref_eq, ref_eq), "d3d3"),
            ((wasm_try_table(-64, (), exc), wasm_throw(0, exc), wasm_throw_ref(exc)), "1f400008000a"),
        ):
            packed = assemble([Block(64, ops)])
            self.assertEqual(packed.data.hex(), expected)
            self.assertTrue(all(m.source_ip is None and m.source_len == 0 for m in packed.mappings))
            for i, original in zip(ops, Decoder(ops[0].profile, packed.data), strict=True):
                self.assertEqual(i.bytes, b"")
                self.assertEqual(i.encode(), original.replay())
                self.assertEqual((i.advance, i.flow, i.effects),
                                 (original.len, original.flow, original.effects))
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
        self.assertEqual(str(i.with_operand(1, Operand.depth(2))),
                         "br_on_cast 2 (ref null any) (ref 64)")
        wire = bytearray.fromhex("1f646901000301")
        p = Profile.named(Target.WASM, "wasm-exceptions")
        table = wasm_from_encoding(p, wire)
        wire.clear()
        self.assertEqual(wasm_catches(table), (WasmCatch(WasmCatchKind.CATCH, 3, 1),))
        self.assertEqual(table.encode().hex(), "1f646901000301")

    def test_table_resize_and_layout(self):
        table = wasm_br_table(self.p, (0, 127, 128), 2)
        revised = wasm_with_depths(table, (0, 128, 0xffffffff))
        self.assertEqual(wasm_depths(table), (0, 127, 128, 2))
        self.assertEqual(table.encode().hex(), "0e03007f800102")
        self.assertEqual(revised.encode().hex(), "0e02008001ffffffff0f")
        self.assertEqual(wasm_depths(revised), (0, 128, 0xffffffff))
        self.assertEqual(str(revised), "br_table 0 128 4294967295")
        packed = assemble([Block(64, (table, revised))])
        self.assertEqual(packed.data, table.encode() + revised.encode())

    def test_structured_labels_and_module_bounds(self):
        mvp = Profile(Target.WASM, 1)
        module = bytes.fromhex("0061736d01000000 010401600000 03020100 0a040102000b")
        table = wasm_br_table(mvp, (0,), 1)

        def body(branch):
            return bytes.fromhex("0240 4100") + branch.encode() + b"\x0b\x0b"

        updated = wasm_replace(mvp, module, 0, body(table), WasmCheck.TYPED)
        self.assertIsNone(wasm_validate(mvp, updated))
        rebuilt = wasm_replace(mvp, updated, 0, body(wasm_with_depths(table, (1, 0, 1, 0))), WasmCheck.TYPED)
        self.assertIsNone(wasm_validate(mvp, rebuilt))
        with self.assertRaises(VarchaError):
            wasm_replace(mvp, updated, 0, body(wasm_with_depths(table, (2,))), WasmCheck.TYPED)

    def test_nested_views_and_sparse_remap(self):
        p = Profile(Target.WASM, 2, 64 | 32 | 256 | 2)
        table = wasm_try_table(bytes.fromhex("6300"), [WasmCatch(WasmCatchKind.CATCH_REF, 1, 1)], p)
        revised = wasm_remap(table, (WasmIndexEdit(WasmSpace.TAG, 1, 128), WasmIndexEdit(WasmSpace.TYPE, 0, 64)))
        self.assertEqual(revised.encode().hex(), "1f63c0000101800101")
        revised = wasm_with_depths(revised, (255,))
        self.assertEqual(revised.encode().hex(), "1f63c00001018001ff01")
        self.assertEqual(wasm_catches(revised), (WasmCatch(WasmCatchKind.CATCH_REF, 128, 255),))
        cast = wasm_from_encoding(p, bytes.fromhex("fb1801016e01"))
        edited = wasm_remap(cast, (WasmIndexEdit(WasmSpace.TYPE, 1, 128),))
        self.assertEqual(wasm_with_depths(edited, (3,)).encode().hex(), "fb1801036e8001")


if __name__ == "__main__":
    unittest.main()
