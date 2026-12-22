"""Static branch checks for the final placed instruction spans."""
import unittest

from varcha import (Block, CilBranch, Instruction, Label, Operand, Profile, Reference,
                    Status, Target, VarchaError, assemble, cil_branch, cil_switch, decode)


class PlacedTargets(unittest.TestCase):
    def assert_interior(self, blocks, *, statement=0, **options):
        with self.assertRaises(VarchaError) as error:
            assemble(blocks, **options)
        self.assertEqual(error.exception.status, Status.CONTEXT)
        self.assertEqual(error.exception.statement, statement)

    def test_python_extension_and_caches(self):
        for mode in (311, 312):
            p = Profile(Target.CPYTHON, mode)
            branch = decode(p, b"\x6e\x01")
            addition = decode(p, b"\x7a\0\0\0", 100)
            self.assert_interior([Block(0, (branch, addition))])
            self.assertEqual(assemble([Block(0, (branch,)), Block(4, (addition,))]).fixups[0].target, 4)
            extended = decode(p, b"\x90\0\x7a\0\0\0", 100)
            name = Label("entry")
            blocks = (Block(10, (extended,)), Block(0, (Reference(branch, 0, name),)))
            for addr in [12, 14]:
                self.assert_interior(blocks, statement=1, symbols={name: addr})
            for addr in [10, 16, 20]:
                self.assertEqual(assemble(blocks, symbols={name: addr}).fixups[0].target, addr)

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

    def test_lua_typed_groups_allow_real_entry_points(self):
        for endian in (0, 1):
            p = Profile(Target.LUA, 54, endian)
            def word(value, ip):
                return decode(p, value.to_bytes(4, "big" if endian else "little"), ip)
            def jump(target):
                return Instruction.build(p, (54 << 8) | 56, Operand.target(target))
            head, tail = word(0x9d, 100), word(0x0d008030, 104)
            self.assert_interior([Block(0, (jump(8), head, tail))])
            self.assertEqual(assemble([Block(0, (jump(4), head, tail))]).fixups[0].target, 4)
            # LFALSESKIP and LOADTRUE stay adjacent but LOADTRUE is a legal entry.
            result = assemble([Block(0, (jump(8), word(6, 100), word(7, 104)))])
            self.assertEqual(result.fixups[0].target, 8)
