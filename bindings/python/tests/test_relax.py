"""Policy, branch width, label binding and record checks with no external fixtures."""
from dataclasses import replace
import unittest

import varcha as v


class X86Relax(unittest.TestCase):
    def test_default_and_reversible(self):
        for width in (16, 32, 64):
            p = v.Profile.named(v.Target.X86, f"x86-{width}")
            for op in ("e9", "0f81", "0f8e"):
                raw = bytes.fromhex(op) + bytes(2 if width == 16 else 4)
                i = v.decode(p, raw)
                block = v.Block(0, [i])
                self.assertEqual(v.assemble([block]).data, raw)
                for policy in (v.BranchPolicy.RELAX, v.BranchPolicy.RELAX_DIRECT, v.BranchPolicy.RELAX_INDIRECT):
                    out = v.assemble([block], branches=policy)
                    self.assertEqual(len(out.data), 2)
                    self.assertEqual(out.mappings[0].source_len, len(raw))
                    self.assertEqual(out.fixups[0].target, len(raw))
                    self.assertEqual(v.decode(p, out.data).mnemonic, i.mnemonic)
                    far = v.assemble([v.Block(2000, [i])], branches=policy)
                    self.assertEqual(len(far.data), len(raw))
                    self.assertTrue(far.mappings[0].widened)
                    self.assertEqual(far.fixups[0].target, len(raw))

    def test_knc_indirect_predicate_from_form(self):
        p = v.Profile.named(v.Target.X86, "x86-knc")
        for bit in (0, 1):
            raw = bytes([0xc4, 0xe0, 0x50, 0x74 + bit, 2])
            i = v.decode(p, raw)
            for policy in (v.BranchPolicy.INDIRECT, v.BranchPolicy.RELAX_INDIRECT):
                out = v.assemble([v.Block(1 << 63, [i])], branches=policy)
                self.assertEqual(out.data[:5], bytes([0xc4, 0xe0, 0x50, 0x75 - bit, 14]))
                self.assertEqual(out.data[5:11], bytes.fromhex("ff2500000000"))
                self.assertEqual(int.from_bytes(out.data[11:], "little"), 7)
                self.assertEqual(out.fixups[-1].kind, v.FieldKind.ABSOLUTE)
                self.assertEqual(out.parts[-1].kind, v.PartKind.LITERAL)

    def test_truncated_destination(self):
        for width in (32, 64):
            p = v.Profile.named(v.Target.X86, f"x86-{width}")
            if width == 64:
                p = replace(p, options=p.options | v.profile_options(v.Target.X86)["amd-branches"])
            original = list(v.Decoder(p, bytes.fromhex("66700090"), 0x8000))
            for policy in v.BranchPolicy:
                with self.assertRaises(v.VarchaError) as err:
                    v.assemble([v.Block(1 << (width - 1), original)], branches=policy)
                expected = v.Status.PROFILE if policy.a64_scratch is not None else v.Status.RANGE
                self.assertEqual(err.exception.status, expected)
                self.assertEqual(err.exception.statement, 0)

    def test_locked_scalar_with_trailing_immediate(self):
        p = v.Profile.named(v.Target.X86, "x86-64")
        raw = bytes.fromhex("f0 48 81 05 fc ff ff ff ef cd ab 89")
        far = 1 << 60
        source = v.decode(p, raw, 0x1000)
        block = v.Block(far, [source])
        with self.assertRaises(v.VarchaError) as err:
            v.assemble([block])
        self.assertEqual(err.exception.status, v.Status.RANGE)
        for policy in (v.BranchPolicy.RELAX, v.BranchPolicy.RELAX_DIRECT, v.BranchPolicy.RELAX_INDIRECT):
            moved = v.assemble([block], branches=policy)
            self.assertEqual(moved.data, bytes.fromhex("f0 67 48 81 05 fb 0f 00 00 ef cd ab 89"))
            self.assertEqual(len(moved.fixups), 1)
            f = moved.fixups[0]
            self.assertEqual((f.offset, f.length, f.target, f.address_bits), (5, 4, 0x1008, 32))
            restored = v.assemble([v.Block(0x1000, [v.decode(p, moved.data, far)])], branches=policy)
            self.assertEqual(restored.data, raw)

    def test_vector_broadcast_mask_and_trailing_immediate(self):
        p = v.Profile.named(v.Target.X86, "x86-64")
        raw = bytes.fromhex("62 e1 5c d3 c6 1d 04 00 00 00 ac")
        far = 1 << 60
        item = v.decode(p, raw, 0x1000)
        block = v.Block(far, [item])
        with self.assertRaises(v.VarchaError) as err:
            v.assemble([block])
        self.assertEqual(err.exception.status, v.Status.RANGE)
        for policy in (v.BranchPolicy.RELAX, v.BranchPolicy.RELAX_DIRECT, v.BranchPolicy.RELAX_INDIRECT):
            moved = v.assemble([block], branches=policy)
            self.assertEqual(moved.data, bytes.fromhex("67 62 e1 5c d3 c6 1d 03 10 00 00 ac"))
            f, = moved.fixups
            self.assertEqual((f.offset, f.length, f.target, f.address_bits), (7, 4, 0x100f, 32))
            restored = v.assemble([v.Block(0x1000, [v.decode(p, moved.data, far)])], branches=policy)
            self.assertEqual(restored.data, raw)

    def test_explicit_data_labels(self):
        a, b = 0x1000, 1 << 63
        p = v.Profile.named(v.Target.X86, "x86-64")
        data = bytes.fromhex("488b0500000000")
        ins = v.decode(p, data, a)
        with self.assertRaises(v.VarchaError):
            v.assemble([v.Block(b, [ins])])
        fixed = v.assemble([v.Block(b, [ins])], branches=v.BranchPolicy.RELAX)
        self.assertEqual((fixed.fixups[0].target, fixed.fixups[0].address_bits), (a + 7, 32))
        self.assertEqual(fixed.data[0], 0x67)
        label = v.Label()
        linked = v.assemble([v.Block(b, [v.Reference(ins, 1, label)]),
                             v.Block(b + 7, [v.Bind(label), b"abcd"])], branches=v.BranchPolicy.RELAX)
        self.assertEqual((linked.fixups[0].target, linked.fixups[0].address_bits), (b + 7, 64))
        self.assertEqual(linked.data, data + b"abcd")
