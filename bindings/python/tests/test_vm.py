"""PUC Lua and LuaJIT 32-byte LuaInst record and assembler tests."""
import unittest

import varcha as v


class LuaVmTests(unittest.TestCase):
    def test_decode_lua_inst_roundtrip(self):
        p = v.Profile.named(v.Target.LUA, "lua54")
        raw = bytes([0x00, 0x00, 0x01, 0x00])
        rows = v.Decoder(p, raw, 0).decode_lua(2)
        self.assertEqual(len(rows), 1)
        self.assertEqual(v.LuaInst.from_bits(rows[0].to_bits()), rows[0])
        self.assertEqual(rows[0].capture_bytes(), b"")
        self.assertIsNone(rows[0].companion_word())
        self.assertEqual(rows[0].encode(0), raw)
        self.assertEqual(v.LuaInst.pack(rows[0].expand(p, raw)), rows[0])
        asm = v.LuaAssembler(p)
        asm.instruction("MOVE", v.Operand.reg(0), v.Operand.reg(1))
        image = asm.assemble(0)
        self.assertEqual(image.data, raw)


if __name__ == "__main__":
    unittest.main()
