"""Inactive cases from shared Python tests. See ../README.md."""
from __future__ import annotations

import unittest
from varcha import (BranchPolicy, FieldKind, Memory, Operand, Profile, Status, Target, VarchaError,
                    Syntax, X86Assembler, X86Modifiers, decode, x86_gpr, x86_high8, x86_mnemonics, x86_select)


class ScalarSelector(unittest.TestCase):
    def test_scoped_profile(self):
        a = X86Assembler()
        other = decode(Target.EVM, b"\x00")
        for call in (lambda: a.emit(other), lambda: a.reference(other, 0, a.label())):
            with self.assertRaises(VarchaError) as err:
                call()
            self.assertEqual(err.exception.status, Status.PROFILE)
        self.assertEqual(a.assemble().data, b"")
