import struct
import unittest

from varcha import CilClause, CilHandler, CilMethod, Profile, Status, Target, VarchaError


class CilMethods(unittest.TestCase):
    def test_tiny(self):
        src = bytearray.fromhex("0e 2b00 2a ff")
        method = CilMethod.parse(src)
        src.clear()
        self.assertEqual((method.max_stack, method.fat, method.code_offset, method.sections),
                         (8, False, 1, ()))
        self.assertEqual(method.data, bytes.fromhex("0e 2b00 2a"))
        self.assertEqual([i.ip for i in method.instructions()], [0, 2])
        moved = method.replace_code(bytes.fromhex("2b00002a"), {0: 0, 2: 3}, remap_branches=True)
        self.assertEqual(moved.data, bytes.fromhex("12 2b01 00 2a"))
        self.assertEqual(moved.instruction_count, 3)
        larger = method.replace_code(bytes(63) + b"\x2a")
        self.assertTrue(larger.fat)
        self.assertEqual(larger.max_stack, 8)
        self.assertEqual(larger.code_offset, 12)
        with self.assertRaises(VarchaError) as err:
            method.replace_code(b"\x2b\xff")
        self.assertEqual(err.exception.status, Status.ALIGNMENT)
        with self.assertRaises(VarchaError):
            method.replace_code(method.code, {0: 0}, remap_branches=True)

    def test_sections(self):
        data = bytes.fromhex("1b300200 07000000 01000011 de0416fe11dc2a00 "
                             "81100000 01000000 02050001 02000000 411c0000")
        data += struct.pack("<6I", 0, 0, 2, 5, 2, 0x01000007)
        m = CilMethod.parse(data)
        self.assertEqual((m.max_stack, m.init_locals, m.local_signature), (2, True, 0x11000001))
        self.assertEqual([(s.offset, s.length, s.fat) for s in m.sections],
                         [(20, 16, False), (36, 28, True)])
        self.assertEqual(m.sections[0].clauses, (CilClause(0, 2, 5, 6, CilHandler.FILTER, 2),))
        new = m.replace_code(b"\0" + m.code, {i: i+1 for i in (0, 2, 5, 6, 7)},
                             remap_branches=True)
        self.assertEqual(new.sections[0].clauses, (CilClause(1, 3, 6, 7, CilHandler.FILTER, 3),))
        self.assertEqual(new.sections[1].clauses, (CilClause(1, 3, 6, 8, CilHandler.CATCH, 0x1000007),))
        for bad in (data[:-1], data[:28] + b"\x01" + data[29:]):
            with self.assertRaises(VarchaError):
                CilMethod.parse(bad)

    def test_dialects(self):
        data = bytes.fromhex("2e fe162b00001b283204000a")
        with self.assertRaises(VarchaError):
            CilMethod.parse(data)
        m = CilMethod.parse(data, Profile.named(Target.CIL, "dotnet-static-virtual"))
        self.assertEqual(m.instruction_count, 1)
        self.assertEqual(m.replace_code(m.code).data, data)
        data = bytes.fromhex("1a f02301020304")
        with self.assertRaises(VarchaError):
            CilMethod.parse(data, Profile.named(Target.CIL, "mono612"))
        self.assertEqual(CilMethod.parse(data, Profile.named(Target.CIL, "mono900")).instruction_count, 1)

    def test_switch(self):
        m = CilMethod.parse(bytes.fromhex("2a 45 01000000 00000000 2a"))
        edited = m.replace_code(m.code[:9] + bytes(3) + m.code[9:],
                                {0: 0, 9: 12}, remap_branches=True)
        self.assertEqual(edited.code[5:9], struct.pack("<i", 3))
        with self.assertRaises(VarchaError):
            m.replace_code(m.code, {0: 0, 9: 1}, remap_branches=True)
