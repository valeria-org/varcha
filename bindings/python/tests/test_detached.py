"""Rust Builder::push retains the source. exact and reference_exact detach it."""
from dataclasses import replace
import unittest

import varcha as v


class TestDetached(unittest.TestCase):
    def assert_rejected(self, builder, status, call):
        before = builder.block()
        with self.assertRaises(v.VarchaError) as err:
            call()
        self.assertEqual((err.exception.status, err.exception.statement), (status, len(before.items)))
        self.assertEqual(builder.block(), before)

    def test_edit_preserves_choice_and_refreshes_metadata(self):
        for target, wire, slot, replacement, expected in (
                (v.Target.ARM, "20040091", 2, v.Operand.imm(2), "20080091"),
                (v.Target.X86, "4803c1", 1, v.x86_gpr(2), "4803c2")):
            with self.subTest(target=target):
                raw = bytes.fromhex(wire)
                original = v.decode(target, raw, 0x800)
                edited = replace(original.with_operand(slot, replacement),
                                 mnemonic="stale", flow=v.Flow.RETURN)
                copy = edited.exact()
                self.assertEqual(original.replay(), raw)
                self.assertEqual(copy.bytes, b"")
                self.assertEqual(copy.origin, v.Cursor(0x800 if target == v.Target.ARM else 0))
                self.assertEqual((copy.code, copy.operands), (original.code, edited.operands))
                self.assertEqual((copy.mnemonic, copy.flow, copy.effects),
                                 ("add", v.Flow.NEXT, original.effects))
                self.assertEqual(copy.encode(0x1000), bytes.fromhex(expected))
                self.assertEqual(copy.exact(), copy)
                with self.assertRaises(v.VarchaError) as err:
                    copy.replay()
                self.assertEqual(err.exception.status, v.Status.CONTEXT)

    def test_no_source_collision(self):
        for cls, wire in ((v.ArmAssembler, "1f2003d5"), (v.X86Assembler, "90")):
            builder = cls()
            raw = bytes.fromhex(wire)
            insn = v.decode(builder.profile, raw, 0x400)
            builder.emit(insn)
            builder.exact(insn)
            builder.exact(insn)
            result = builder.assemble(0x1000)
            self.assertEqual(result.data, raw * 3)
            self.assertEqual([m.source_ip for m in result.mappings], [0x400, None, None])
            builder.emit(insn)
            with self.assertRaises(v.VarchaError) as err:
                builder.assemble(0x1000)
            self.assertEqual((err.exception.status, err.exception.statement), (v.Status.OVERLAP, 3))

    def test_reference_preserves_mapping_and_detached_fixups(self):
        for builder, wire, slot, expected in (
                (v.X86Assembler(), "488b05f97fffff", 1, "488b0509000000 488b0502000000 cccc"),
                (v.ArmAssembler(), "01000014", 0, "02000014 01000014"),
                *((v.X86Assembler(v.Profile(v.Target.X86, bits)), "eb00", 0, "eb06 eb04 cccccccc")
                  for bits in (16, 32, 64))):
            with self.subTest(profile=builder.profile, wire=wire):
                insn = v.decode(builder.profile, bytes.fromhex(wire), 0x8000)
                label = builder.label()
                builder.reference(insn, slot, label)
                builder.reference_exact(insn, slot, label)
                builder.align(8, 0xcc)
                builder.bind(label)
                result = builder.assemble(0x1000)
                self.assertEqual(result.data, bytes.fromhex(expected))
                self.assertEqual([m.source_ip for m in result.mappings], [0x8000, None, None, None])
                self.assertEqual([f.label for f in result.fixups], [label, label])
                self.assertEqual([f.target for f in result.fixups], [result.address(label)] * 2)

    def test_errors_leave_no_statement(self):
        for builder, target, bad in (
                (v.ArmAssembler(), v.Target.ARM, v.Target.X86),
                (v.X86Assembler(), v.Target.X86, v.Target.ARM),
                (v.Assembler(), v.Target.X86, None)):
            builder.data(b"")
            label = builder.label()
            wire = "01000014" if target == v.Target.ARM else "eb00"
            branch = v.decode(target, bytes.fromhex(wire))
            for alignment in (0, 3, 0xffffffff):
                self.assert_rejected(builder, v.Status.ALIGNMENT, lambda: builder.align(alignment))
            for call in (lambda: builder.align(1, 256), lambda: builder.align(1 << 32)):
                with self.assertRaises(OverflowError):
                    call()
            for append in (builder.reference, builder.reference_exact):
                for slot in (-1, 1, 5, 1 << 32):
                    self.assert_rejected(builder, v.Status.OPERAND, lambda: append(branch, slot, label))
                with self.assertRaises(TypeError):
                    append(branch, 0, "name")
            with self.assertRaises(TypeError):
                builder.bind("name")
            self.assertEqual(len(builder.block().items), 1)
            inactive = replace(branch, available=False)
            self.assert_rejected(builder, v.Status.PROFILE, lambda: builder.exact(inactive))
            self.assert_rejected(builder, v.Status.PROFILE, lambda: builder.reference_exact(inactive, 1, label))
            self.assert_rejected(builder, v.Status.OPERAND, lambda: builder.exact(branch.edit(operands=())))
            if bad is not None:
                other = v.decode(bad, bytes.fromhex("90" if bad == v.Target.X86 else "1f2003d5"))
                self.assert_rejected(builder, v.Status.PROFILE, lambda: builder.exact(other))
                self.assert_rejected(builder, v.Status.PROFILE, lambda: builder.reference_exact(other, 0, label))
            builder.reference_exact(branch, 0, label)
            with self.assertRaises(v.VarchaError) as err:
                builder.assemble()
            self.assertEqual((err.exception.status, err.exception.statement), (v.Status.UNBOUND, 1))

    def test_memory_needs_a_target(self):
        a = v.X86Assembler()
        load = v.decode(a.profile, bytes.fromhex("488b01"))
        inactive = v.decode(a.profile, bytes.fromhex("f00f0d08"))
        self.assertFalse(inactive.available)
        self.assert_rejected(a, v.Status.PROFILE, lambda: a.exact(inactive))
        a.instruction("nop")
        label = a.label()
        for op in (0, 1):
            self.assert_rejected(a, v.Status.OPERAND, lambda: a.reference(load, op, label))
            self.assert_rejected(a, v.Status.OPERAND, lambda: a.reference_exact(load, op, label))
