"""PUC Lua 5.1-5.4 instruction pair, selection, and chunk verification tests."""
import unittest

import varcha as v


class LuaPairsTests(unittest.TestCase):
    def test_select_and_verify_rejection(self):
        p = v.Profile.named(v.Target.LUA, "lua54")
        inst = v.lua_select(p, "MOVE", v.Operand.reg(0), v.Operand.reg(1))
        self.assertEqual(inst.encode(0), bytes([0x00, 0x00, 0x01, 0x00]))
        with self.assertRaises(v.VarchaError):
            v.lua_verify(bytes([0x1B, 0x4C, 0x75, 0x61]), 0)
        with self.assertRaises(v.VarchaError):
            v.lua_word_lines(bytes([0x00, 0x00, 0x00, 0x00]), 0)


if __name__ == "__main__":
    unittest.main()
