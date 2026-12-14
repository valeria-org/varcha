"""A64 page associations and their shared layout records."""
from dataclasses import replace
import unittest

import varcha as v


class PagePairs(unittest.TestCase):
    def setUp(self):
        self.p = v.Profile.named(v.Target.ARM, "a64")
        self.page = v.decode(self.p, bytes.fromhex("03000090"), 0)
        self.add = v.decode(self.p, bytes.fromhex("64000091"), 4)
        self.ldr = v.decode(self.p, bytes.fromhex("640040f9"), 4)
        self.store = v.decode(self.p, bytes.fromhex("6500803d"), 4)
        self.label = v.Label("datum")

    def rejected(self, status, statement, blocks, pairs, **kwargs):
        with self.assertRaises(v.VarchaError) as err:
            v.assemble(blocks, pairs=pairs, **kwargs)
        self.assertEqual((err.exception.status, err.exception.statement), (status, statement))

    def test_external_addend_page_crossing_and_labels(self):
        label = self.label
        builder = v.Assembler()
        builder.emit(self.page)
        builder.emit(self.ldr)
        before = builder.assemble(0xffc)
        self.assertEqual(before.data, self.page.bytes + self.ldr.bytes)
        self.assertEqual(len(before.fixups), 1)
        self.assertEqual(before.mappings[0].group_len, 0)
        result = builder.assemble(0xffc, symbols={label: 0xff8}, pairs=[v.PagePair(0, label, 32)])
        self.assertEqual(result.data, bytes.fromhex("030000b0 640c40f9"))
        self.assertEqual([(m.ip, m.group_len, m.group_index) for m in result.mappings],
                         [(0xffc, 2, 0), (0x1000, 2, 1)])
        self.assertEqual(result.fixups, (
            v.Fixup(0, v.FieldKind.INSTRUCTION, 0, 4, 0, 0x1018, label),
            v.Fixup(1, v.FieldKind.INSTRUCTION, 4, 4, 0x1000, 0x1018, label)))
        self.assertIs(result.fixups[0].label, label)
        self.assertEqual(builder.assemble(0xffc), before)

    def test_internal_label_after_alignment_and_padding(self):
        # Force the C API's second pass for the packed bytes.
        groups = [v.Block(0x200, (bytes(512), self.page, self.store)),
                  v.Block(0xffa, (v.Align(16, 0x55), v.Bind(self.label)))]
        pairs = (v.PagePair(1, self.label, 32) for _ in range(1))
        result = v.assemble(groups, pairs=pairs)
        self.assertEqual(result.address(self.label), 0x1000)
        self.assertEqual(result.block_bytes(0), bytes(512) + bytes.fromhex("030000b0 6508803d"))
        self.assertEqual(result.block_bytes(1), b"\x55" * 6)
        self.assertEqual([f.offset for f in result.fixups], [512, 516])
        self.assertEqual([f.target for f in result.fixups], [0x1020] * 2)
        self.assertEqual([f.label for f in result.fixups], [self.label] * 2)

    def test_source_reference_and_explicit_absolute(self):
        nop = v.decode(self.p, bytes.fromhex("1f2003d5"), 8)
        blocks = [v.Block(0xffc, (self.page, self.add)), v.Block(0x1020, (nop,))]
        moved = v.assemble(blocks, pairs=[v.PagePair.source(0, 8, -8)])
        self.assertEqual(moved.data[:8], bytes.fromhex("030000b0 64600091"))
        self.assertEqual([f.target for f in moved.fixups], [0x1018] * 2)
        fixed = v.assemble(blocks, pairs=[v.PagePair(0, 8, -8)])
        self.assertEqual(fixed.data[:8], self.page.bytes + self.add.bytes)
        self.assertTrue(all(f.label is None and f.target == 0 for f in fixed.fixups))

    def test_failures_identify_member(self):
        blocks = [v.Block(0, (self.page, self.ldr))]
        label = v.PagePair(0, self.label)
        self.rejected(v.Status.UNBOUND, 0, blocks, [label])
        self.rejected(v.Status.OVERLAP, 0, blocks, [label, label])
        self.rejected(v.Status.UNBOUND, 0, blocks, [v.PagePair.source(0, 20)])
        self.rejected(v.Status.CONTEXT, 0, blocks, [v.PagePair.source(0, 4)])
        self.rejected(v.Status.RANGE, 0, blocks, [v.PagePair(0, 1 << 32)])
        self.rejected(v.Status.OVERFLOW, 0, blocks, [v.PagePair(0, (1 << 64) - 1, 1)])
        self.rejected(v.Status.OVERFLOW, 0, blocks, [v.PagePair(0, 0, -1)])
        self.rejected(v.Status.ALIGNMENT, 1, blocks, [v.PagePair(0, 3)])
        self.rejected(v.Status.CONTEXT, 1, [v.Block(0, (self.page,)), v.Block(4, (self.ldr,))], [label])
        self.rejected(v.Status.CONTEXT, 1, [v.Block(0, (self.page, v.Bind(self.label), self.ldr))], [label])
        other = replace(self.add, operands=(self.add.operands[0], v.Operand.reg(36), *self.add.operands[2:]))
        self.rejected(v.Status.OPERAND, 1, [v.Block(0, (self.page, other))], [v.PagePair(0, 0)])

    def test_width_checks_at_python_boundary(self):
        blocks = [v.Block(0, (self.page, self.add))]
        for pair in [v.PagePair(-1, 0), v.PagePair(0, -1), v.PagePair(0, 1 << 64),
                     v.PagePair(0, 0, 1 << 63), v.PagePair(0, 0, -(1 << 63) - 1)]:
            with self.assertRaises(OverflowError):
                v.assemble(blocks, pairs=[pair])
        with self.assertRaises(TypeError):
            v.assemble(blocks, pairs=[v.PagePair.source(0, self.label)])
