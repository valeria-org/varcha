"""Static branch checks for the final placed CIL instruction spans."""
import unittest

from varcha import (Block, CilBranch, Status, Target, VarchaError, assemble, cil_branch,
                    cil_switch, decode)


class PlacedTargets(unittest.TestCase):
    def assert_interior(self, blocks, *, statement=0, **options):
        with self.assertRaises(VarchaError) as error:
            assemble(blocks, **options)
        self.assertEqual(error.exception.status, Status.CONTEXT)
        self.assertEqual(error.exception.statement, statement)

    def test_cil_operands_prefixes_and_switch(self):
        branch = decode(Target.CIL, b"\x2b\x01")
        word = decode(Target.CIL, b"\x20\0\0\0\0", 100)
        self.assert_interior([Block(0, (branch, word))])
        prefix = decode(Target.CIL, b"\xfe\x12\x01\x4a", 100)
        for t in (17, 18, 19):
            self.assert_interior([Block(0, (cil_branch(CilBranch.BR, t),)),
                                  Block(16, (prefix,))])
        table = cil_switch([300] * 63 + [301])
        self.assert_interior([Block(0, (table,)), Block(300, (word,))])
        result = assemble([Block(0, (table,)), Block(300, (b"\x20\0\0\0\0",))])
        self.assertEqual(result.fixups[-1].target, 301)
        near_wrap = (1 << 64) - 12
        self.assert_interior([Block(near_wrap, (cil_switch([1]),)), Block(0, (word,))])
        valid = assemble([Block(near_wrap, (cil_switch([0]),)), Block(0, (word,))])
        self.assertEqual(valid.fixups[0].target, 0)
