"""Function references and extended constant initializers."""
import unittest
from dataclasses import replace

from varcha import (
    Decoder, Instruction, Operand, Profile, Status, Target, VarchaError, WasmCheck, decode,
    profile_options, wasm_read, wasm_replace, wasm_try_table, wasm_validate,
)


class FunctionReferences(unittest.TestCase):
    def setUp(self):
        self.p = Profile.named(Target.WASM, "wasm-function-references")

    def test_constant_initializer(self):
        data = bytes.fromhex("0061736d01000000 0609017f00410141026a0b")
        profile = Profile.named(Target.WASM, "wasm-extended-const")
        self.assertEqual(profile.options, profile_options(Target.WASM)["extended-const"])
        self.assertIsNone(wasm_validate(profile, data))
        self.assertIsNotNone(wasm_validate(self.p, data))
        header = "0061736d01000000 010401600000 03020100"
        body = "0a040102000b"
        for mutable in (0, 1):
            source = bytes.fromhex(f"{header} 060b027f0{mutable}41010b7f0023000b {body}")
            if mutable:
                with self.assertRaises(VarchaError):
                    wasm_replace(profile, source, 0, b"\x01\x0b", WasmCheck.TYPED)
            else:
                new = wasm_replace(profile, source, 0, b"\x01\x0b", WasmCheck.TYPED)
                self.assertEqual(wasm_read(profile, source).sections[2],
                                 wasm_read(profile, new).sections[2])
                self.assertIsNone(wasm_validate(profile, new))

    def test_operator_availability_ownership_and_typed_encoding(self):
        settings = profile_options(Target.WASM)
        self.assertEqual(self.p.options, settings["function-references"])
        p = replace(self.p, options=self.p.options | settings["tail-call"])
        for raw, operands in (
            ("148001", (Operand.index(128),)),
            ("158001", (Operand.index(128),)),
            ("d4", ()),
            ("d58001", (Operand.depth(128),)),
            ("d601", (Operand.depth(1),)),
            ("d0c000", (Operand.index(64),)),
            ("026400", (Operand.raw(bytes.fromhex("6400")),)),
            ("1c0163c000", (Operand.raw(bytes.fromhex("63c000")),)),
        ):
            source = bytearray.fromhex(raw)
            item = decode(p, source)
            source[:] = bytes(len(source))
            self.assertEqual(item.operands, operands)
            self.assertEqual(item.encode().hex(), raw)
            rebuilt = Instruction.build(p, item.code, *operands)
            self.assertEqual(rebuilt.encode(), item.replay())
        disabled = decode(self.p, bytes.fromhex("1500"))
        self.assertFalse(disabled.available)
        with self.assertRaises(VarchaError) as err:
            disabled.encode()
        self.assertEqual(err.exception.status, Status.PROFILE)
        p = replace(self.p, options=self.p.options | settings["exceptions"])
        for block in ("63c000", "64ffffffff0f"):
            source = bytearray.fromhex(block)
            table = wasm_try_table(source, (), p)
            source[:] = bytes(len(source))
            self.assertEqual(table.encode().hex(), "1f" + block + "00")
            self.assertEqual(table.operands[0], Operand.raw(bytes.fromhex(block)))

    def test_type_index_and_call_signature_survive_checked_edit(self):
        module = bytes.fromhex("0061736d01000000 010401600000 03020100 0a040102000b")
        body = bytes.fromhex("d000 1400 0b")
        edited = wasm_replace(self.p, module, 0, body, WasmCheck.TYPED)
        self.assertIsNone(wasm_validate(self.p, edited))
        b = wasm_read(self.p, edited).bodies[0]
        expr = edited[b.expression_offset:b.expression_offset + b.expression_len]
        self.assertEqual(expr, body)
        self.assertEqual([i.mnemonic for i in Decoder(self.p, expr)], ["ref.null", "call_ref", "end"])
        for invalid in ("d000 1401 0b", "d06f 1400 0b", "1400 0b"):
            with self.assertRaises(VarchaError):
                wasm_replace(self.p, edited, 0, bytes.fromhex(invalid), WasmCheck.TYPED)


if __name__ == "__main__":
    unittest.main()
