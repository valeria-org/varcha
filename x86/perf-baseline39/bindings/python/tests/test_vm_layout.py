"""VM dialect compatibility at the public layout boundary."""
import unittest

import varcha as v


class LayoutProfiles(unittest.TestCase):
    def test_lua_cut(self):
        raw = bytes.fromhex("9d000000 3080000d c8000000")
        code = tuple(v.Decoder(v.Target.LUA, raw))
        self.assertEqual(v.assemble([v.Block(32, code)]).data, raw)
        for blocks in ([v.Block(32, code[:1])],
                       [v.Block(32, code[:1]), v.Block(36, code[1:])]):
            with self.assertRaises(v.VarchaError) as err:
                v.assemble(blocks)
            self.assertEqual(err.exception.status, v.Status.CONTEXT)

    def test_incompatible_versions(self):
        for target, old, new, raw in (
                (v.Target.CPYTHON, "cpython311", "cpython312", "ad01"),
                (v.Target.LUA, "luajit21", "luajit21-bitops", "59000000")):
            a = v.decode(v.Profile.named(target, old), bytes.fromhex(raw))
            b = v.decode(v.Profile.named(target, new), bytes.fromhex(raw), 16)
            self.assertNotEqual(a.mnemonic, b.mnemonic)
            for blocks in ([v.Block(0, (a, b))], [v.Block(0, (a,)), v.Block(16, (b,))]):
                with self.assertRaises(v.VarchaError) as err:
                    v.assemble(blocks)
                self.assertEqual((err.exception.status, err.exception.statement), (v.Status.PROFILE, 1))
