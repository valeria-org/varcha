import unittest
from dataclasses import replace

from varcha import (Instruction, Operand, Profile, Status, Target, VarchaError, WasmModule,
                    WasmValidationError, decode, profile_options, wasm_try_table)


class FunctionReferences(unittest.TestCase):
    def test_constant_initializer(self):
        data = bytes.fromhex("0061736d01000000 0609017f00410141026a0b")
        profile = Profile.named(Target.WASM, "wasm-extended-const")
        self.assertEqual(profile.options, profile_options(Target.WASM)["extended-const"])
        self.assertIsNone(WasmModule.parse(data, profile).validate())
        with self.assertRaises(VarchaError):
            WasmModule.parse(data, self.p).validate()
        # A second global may read an earlier immutable definition. Preserve
        # the initializer section verbatim when an unrelated body changes.
        header = "0061736d01000000 010401600000 03020100"
        body = "0a040102000b"
        for mutable in (0, 1):
            source = bytes.fromhex(f"{header} 060b027f0{mutable}41010b7f0023000b {body}")
            old = WasmModule.parse(source, profile)
            if mutable:
                with self.assertRaises(WasmValidationError) as err:
                    old.replace_checked(0, b"\x01\x0b")
                d = err.exception.diagnostic
                self.assertEqual((d.section, d.replacement, source[d.offset]), (6, False, 0x23))
            else:
                new = old.replace_checked(0, b"\x01\x0b")
                self.assertEqual(old.sections[2].data, new.sections[2].data)
                self.assertIsNone(new.validate())

    def setUp(self):
        self.p = Profile.named(Target.WASM, "wasm-function-references")

    def test_operator_availability_ownership_and_typed_encoding(self):
        settings = profile_options(Target.WASM)
        self.assertEqual(self.p.options, settings["function-references"])
        p = replace(self.p, options=self.p.options | settings["tail-call"])
        for raw, operands in (
                ("148001", (Operand.index(128),)), ("158001", (Operand.index(128),)),
                ("d4", ()), ("d58001", (Operand.depth(128),)), ("d601", (Operand.depth(1),)),
                ("d0c000", (Operand.index(64),)), ("026400", (Operand.raw(bytes.fromhex("6400")),)),
                ("1c0163c000", (Operand.raw(bytes.fromhex("63c000")),))):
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
        module = WasmModule.parse(bytes.fromhex(
            "0061736d01000000 010401600000 03020100 0a040102000b"), self.p)
        body = bytes.fromhex("d000 1400 0b")
        edited = module.replace_checked(0, body)
        self.assertIsNone(edited.validate())
        self.assertEqual(edited.bodies[0].expression, body)
        self.assertEqual([i.mnemonic for i in edited.bodies[0].instructions()],
                         ["ref.null", "call_ref", "end"])
        for invalid in ("d000 1401 0b", "d06f 1400 0b", "1400 0b"):
            with self.assertRaises(WasmValidationError):
                edited.replace_checked(0, bytes.fromhex(invalid))
        self.assertEqual(module.bodies[0].expression, b"\x0b")
