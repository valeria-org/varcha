"""Opt-in A64 large transfers, clobbers, landing checks and records."""
import unittest

import varcha as v

Policy = v.BranchPolicy
Kind = v.Expansion
BASE = 0x200000
PAGE = 0x10001234
WIDE = 0x123456789ABCDE00


class Veneers(unittest.TestCase):
    def setUp(self):
        self.p = v.Profile.named(v.Target.ARM, "a64")
        self.label = v.Label("entry")
        self.jump = self.word("00000014")
        self.call = self.word("00000094")
        self.eq = self.word("00000054")

    def word(self, raw, ip=0):
        return v.decode(self.p, bytes.fromhex(raw), ip)

    def layout(self, ins, target, policy, landing=None):
        blocks = [v.Block(BASE, (v.Reference(ins, len(ins.operands)-1, self.label),))]
        if landing is None:
            return v.assemble(blocks, branches=policy, symbols={self.label: target})
        blocks.append(v.Block(target, (v.Bind(self.label), landing)))
        return v.assemble(blocks, branches=policy)

    def rejected(self, status, *args):
        with self.assertRaises(v.VarchaError) as err:
            self.layout(*args)
        self.assertEqual((err.exception.status, err.exception.statement), (status, 0))

    def test_explicit_authority_and_link_continuation(self):
        for policy in Policy:
            if policy.value < 7:
                self.rejected(v.Status.RANGE, self.call, PAGE, policy)
        image = self.layout(self.call, PAGE, Policy.A64_VENEER_IP0)
        self.assertEqual(image.data.hex(), "10f007b010d2089100023fd6")
        self.assertEqual((len(image.parts), len(image.fixups)), (3, 2))
        self.assertEqual([x.kind for x in image.parts], [v.PartKind.INSTRUCTION] * 3)
        self.assertEqual([x.expansion for x in image.parts], [Kind.A64_PAGE_IP0] * 3)
        self.assertEqual([x.base for x in image.fixups], [BASE, PAGE & ~4095])
        self.assertEqual([x.target for x in image.fixups], [PAGE, PAGE])
        self.assertTrue(all(f.label is self.label for f in image.fixups))
        meta = v.a64_veneer_info(self.call, BASE, image.parts[0].expansion)
        self.assertEqual(meta, v.A64Veneer(16, 0, 2, (1 << 16) | (1 << 30), 2, BASE+12))
        self.assertEqual(meta.length, image.mappings[0].length)
        with self.assertRaises(v.VarchaError) as err:
            v.a64_veneer_info(self.call, BASE, Kind.NONE)
        self.assertEqual(err.exception.status, v.Status.OPERAND)

    def test_guard_masks_and_per_word_fields(self):
        image = self.layout(self.eq, WIDE, Policy.A64_VENEER_IP1)
        self.assertEqual(image.data[:4], bytes.fromhex("c1000054"))
        self.assertEqual(image.data[-4:], bytes.fromhex("20021fd6"))
        self.assertEqual((len(image.parts), len(image.fixups)), (6, 5))
        self.assertEqual([x.offset for x in image.parts], list(range(0, 24, 4)))
        self.assertEqual([x.target for x in image.fixups], [BASE+24]+[WIDE]*4)
        self.assertEqual([x.base for x in image.fixups], [BASE]+[0]*4)
        self.assertEqual([x.label for x in image.fixups], [None]+[self.label]*4)
        meta = v.a64_veneer_info(self.eq, BASE, image.parts[0].expansion)
        self.assertEqual(meta, v.A64Veneer(17, 1, 4, 1 << 17, 1, None))
        self.assertEqual(image.parts[0].expansion, Kind.A64_WIDE_IP1)
        self.assertEqual(image.parts[0].expansion.a64_scratch, 17)
        self.assertEqual(Policy.A64_VENEER_IP1.a64_scratch, 17)
        self.assertIsNone(Policy.INDIRECT.a64_scratch)
        self.assertIsNone(Kind.CALL_INDIRECT.a64_scratch)
        self.assertEqual(meta.length, len(image.data))
        self.rejected(v.Status.ALIGNMENT, self.jump, WIDE+2, Policy.A64_VENEER_IP1)

    def test_landing_policy(self):
        for policy in (Policy.A64_BTI_IP0, Policy.A64_BTI_IP1):
            # Direct targets retain direct semantics.
            direct = self.layout(self.call, BASE+16, policy)
            self.assertEqual(direct.parts[0].expansion, Kind.NONE)
            self.rejected(v.Status.CONTEXT, self.call, PAGE, policy)
            self.rejected(v.Status.CONTEXT, self.jump, PAGE, policy, bytes.fromhex("5f2403d5"))
            for code in ("5f2403d5", "df2403d5"):
                result = self.layout(self.call, PAGE, policy, self.word(code, 4))
                self.assertEqual(result.address(self.label), PAGE)
                self.assertEqual(result.mappings[0].length, 12)
            jump_pad = self.word("9f2403d5", 4)
            self.rejected(v.Status.CONTEXT, self.call, PAGE, policy, jump_pad)
            self.assertEqual(self.layout(self.jump, PAGE, policy, jump_pad).mappings[0].length, 12)
            self.rejected(v.Status.CONTEXT, self.jump, PAGE, policy, self.word("1f2003d5", 4))

    def test_cross_mode_policy_rejection(self):
        p = v.Profile.named(v.Target.ARM, "t32")
        thumb = v.decode(p, bytes.fromhex("00e0"))
        self.rejected(v.Status.PROFILE, thumb, BASE+8, Policy.A64_VENEER_IP0)
        p = v.Profile.named(v.Target.X86, "x86-64")
        with self.assertRaises(v.VarchaError) as err:
            v.assemble([v.Block(0, (v.decode(p, b"\x90"),))], branches=Policy.A64_BTI_IP1)
        self.assertEqual(err.exception.status, v.Status.PROFILE)
