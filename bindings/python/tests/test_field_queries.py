"""Source identity, detached operands and placement-dependent field queries."""
import unittest
from dataclasses import replace
from unittest.mock import patch

import varcha as v


class TestFieldQueries(unittest.TestCase):
    def rejected(self, expected, call):
        with self.assertRaises(v.VarchaError) as err:
            call()
        self.assertEqual(err.exception.status, expected)

    def test_normalization_changes_relocation_source(self):
        original, _ = v.step(v.Target.X86, bytes.fromhex("488b4301"), v.Cursor(0x1001, 0, 0, 1))
        memory = replace(original.operands[1].value, displacement=0x4567)
        edited = original.with_operand(1, v.Operand.mem(memory))
        placed = edited.normalized(0x2000)
        self.assertEqual(placed.origin, v.Cursor(0x2000, 0, 0, 1))
        self.assertEqual(placed.replay(), bytes.fromhex("488b8367450000"))
        self.assertEqual(placed.x86_details().displacement, (3, 4))
        self.assertEqual(original.x86_details().displacement, (3, 1))
        self.assertEqual(original.replay(), edited.bytes)
        self.rejected(v.Status.CONTEXT, edited.replay)
        builder = v.X86Assembler()
        builder.emit(edited)
        builder.emit(placed)
        builder.exact(placed)
        out = builder.assemble(0x3000)
        self.assertEqual(out.data, placed.replay() * 3)
        self.assertEqual([(m.source_ip, m.source_len) for m in out.mappings],
                         [(0x1001, 4), (0x2000, 7), (None, 0)])

    def test_normalization_checks_placement(self):
        jump = v.x86_select("jmp", v.Operand.target(0x1030))
        self.rejected(v.Status.RANGE, jump.normalized)
        self.assertEqual(jump.normalized(0x1020).replay(), b"\xeb\x0e")
        origin = v.Cursor(0x1004, 0, 0, 4)
        branch, _ = v.step(v.Target.ARM, bytes.fromhex("01000014"), origin)
        edited = branch.with_operand(0, v.Operand.target(0x1030))
        self.rejected(v.Status.ALIGNMENT, lambda: edited.normalized(0x1021))
        self.rejected(v.Status.PROFILE, replace(edited, available=False).normalized)
        self.assertEqual(edited.normalized().origin, origin)
        placed = edited.normalized(0x1020)
        self.assertEqual(placed.origin, replace(origin, ip=0x1020))
        self.assertEqual(placed.operands, edited.operands)
        self.assertEqual(placed.replay(), bytes.fromhex("04000014"))
        self.assertEqual(branch.replay(), bytes.fromhex("01000014"))

    def test_normalization_requires_exactly_one_instruction(self):
        nop, _ = v.step(v.Target.X86, b"\x90", v.Cursor(position=7))
        for bad in (b"", b"\x90\xc3"):
            with patch.object(v.Instruction, "encode", return_value=bad):
                with self.assertRaises(v.VarchaError) as err:
                    nop.normalized()
                self.assertEqual((err.exception.status, err.exception.offset), (v.Status.INVALID, 7))

    def test_semantics_do_not_require_a_displacement(self):
        for wire in ("eb00", "7500", "e800000000", "488b0500000000", "c5f8580500000000"):
            with self.subTest(wire=wire):
                original = v.decode(v.Target.X86, bytes.fromhex(wire), 0x7fff_0000_0000)
                copy = original.exact()
                self.assertEqual(copy.ip, 0)
                self.assertEqual(copy.x86_usage(), original.x86_usage())
                self.assertEqual(copy.x86_diagnostics(), original.x86_diagnostics())
                self.assertEqual(copy.x86_cpuid(), original.x86_cpuid())
                self.assertEqual(v.VectorOptions.of(copy), v.VectorOptions.of(original))
                self.rejected(v.Status.RANGE, copy.encode)
                self.rejected(v.Status.RANGE, copy.x86_details)
                self.assertEqual(copy.x86_details(ip=original.ip), original.x86_details())
                self.assertEqual(copy.encode(original.ip), original.replay())
        branch = v.x86_select("jmp", v.Operand.target(0x7000_0000_0000))
        self.assertIsNotNone(branch.x86_usage())
        self.rejected(v.Status.RANGE, branch.encode)

    def test_stale_span_and_invalid_edits(self):
        original = v.decode(v.Target.X86, bytes.fromhex("488b0500000000"))
        ref = v.Operand.mem(v.Memory(width=64, scale=1, target=0x7fff_0000_0000))
        edited = original.with_operand(1, ref)
        self.assertEqual(edited.bytes, original.replay())
        self.assertEqual(edited.x86_usage().uses[1].location, ref)
        self.assertEqual(edited.exact().x86_usage(), edited.x86_usage())
        for item in (edited, edited.exact()):
            invalid = item.with_operand(0, v.Operand.reg(0xffff))
            for call in (invalid.x86_cpuid, invalid.x86_usage, invalid.x86_diagnostics):
                self.rejected(v.Status.OPERAND, call)
            self.rejected(v.Status.PROFILE, replace(item, available=False).x86_usage)

    def test_original_catalog_inspection_is_explicit(self):
        p = v.Profile.named(v.Target.X86, "x86-knc")
        raw = v.decode(p, bytes.fromhex("62f1481b58d3"))
        changed = v.decode(p, bytes.fromhex("62f1481958d3"))
        edited = raw.edit(modifiers=changed.modifiers)
        self.assertEqual(v.x86_knc_info(edited)[1].mask, 3)
        self.assertEqual(v.x86_knc_info(edited.exact())[1].mask, 1)
        raw = v.decode(v.Target.X86, bytes.fromhex("62039500dcf47b"))
        edited = raw.with_operand(3, v.Operand.imm(0))
        self.assertEqual(v.x86_vector_info(edited).butterfly.twiddle_select, 3)
        self.assertEqual(v.x86_vector_info(edited.exact()).butterfly.twiddle_select, 0)

    def test_apple_amx_without_source(self):
        p = v.Profile.named(v.Target.ARM, "apple-m1-max")
        original = v.decode(p, bytes.fromhex("07102000"))
        edited = original.with_operand(0, v.Operand.reg(63))
        for i in (original, edited):
            copy = i.exact()
            self.assertEqual(copy.format(), i.format())
            self.assertEqual(copy.render(), i.render())
            self.assertEqual(copy.arm_amx_effects(), i.arm_amx_effects())
            self.assertEqual(copy.arm_amx_transfer(0x1234), i.arm_amx_transfer(0x1234))
        self.assertEqual(original.arm_amx_transfer(0x1234).address, 0x1234)
        self.assertEqual(edited.exact().arm_amx_transfer(0x1234).address, 0)
        invalid = original.exact().with_operand(0, v.Operand.reg(64))
        self.rejected(v.Status.OPERAND, invalid.arm_amx_effects)
        self.rejected(v.Status.OPERAND, invalid.format)
        self.rejected(v.Status.PROFILE, replace(original.exact(), available=False).arm_amx_effects)

    def test_noncanonical_copy_metadata_requires_a_decode(self):
        for wire in ("200c030e", "200c026e"):
            original = v.decode(v.Target.ARM, bytes.fromhex(wire))
            copy = original.exact()
            self.assertEqual(copy.encode(), original.replay())
            self.assertEqual(copy.format(), original.format())
            self.assertEqual(copy.render(), original.render())
            self.rejected(v.Status.OPERAND, copy.arm_vector_effects)
            self.assertEqual(copy.normalized().arm_vector_effects(), original.arm_vector_effects())
