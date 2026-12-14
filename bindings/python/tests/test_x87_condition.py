"""Status-word conditions via the public Python API and installed C ABI."""
import unittest

import varcha as v
from varcha import X87Condition as C, X87C1Source as Source


class X87ConditionTests(unittest.TestCase):
    def test_completion_and_save(self):
        for mode in (16, 32, 64):
            p = v.Profile.named(v.Target.X86, f"x86-{mode}")
            for raw, expected in (
                ("d9 f5", C(0, C.ALL, 0, 0, C.C0 | C.C3 | C.C1, Source.QUOTIENT)),
                ("d9 ff", C(0, C.C1 | C.C2, 0, C.C0 | C.C3, C.C1, Source.ROUNDING)),
                ("d9 e5", C(0, C.ALL, 0, 0, 0, Source.SIGN)),
                ("da c2", C(0, C.C1, 0, 0x4500, 0, Source.STACK_FAULT)),
                ("dd e1", C(0, 0x4500, C.C1, 0, 0, Source.NONE)),
                ("db 38", C(0, 0, C.C1, 0x4500, 0, Source.NONE)),
                ("dd d9", C(0, C.C1, 0, 0x4500, 0, Source.STACK_FAULT)),
                ("d9 f4", C(0, C.C1, 0, 0x4500, 0, Source.STACK_OVERFLOW)),
                ("dd 20", C(0, C.ALL, 0, 0, 0, Source.RESTORED)),
                ("dd 30", C(C.ALL, 0, C.ALL, 0, 0, Source.NONE)),
                ("df e0", C(C.ALL, 0, 0, C.ALL, 0, Source.NONE)),
                ("d9 db", C(0, C.C1, 0, 0x4500, 0, Source.UNSPECIFIED)),
                ("d9 d0", C(0, 0, 0, C.ALL, 0, Source.NONE)),
                ("9b", C(0, 0, 0, 0, 0, Source.NONE)),
            ):
                ins = v.decode(p, bytes.fromhex(raw))
                self.assertEqual(ins.x87_condition(), expected, (mode, raw))

    def test_selected_and_disabled(self):
        p = v.Profile(v.Target.X86, 64, v.profile_options(v.Target.X86)["no-x87"])
        i = v.decode(p, bytes.fromhex("d9 e8"))
        self.assertFalse(i.available)
        self.assertEqual(i.x87_condition(), C(0, C.C1, 0, 0x4500, 0, Source.STACK_OVERFLOW))
        self.assertEqual(i.x87_condition(), v.x86_select("fld1").x87_condition())
        item = v.x86_select("faddp", v.x86_st(1))
        self.assertEqual(item.with_operand(0, v.x86_st(4)).x87_condition().c1, Source.ROUNDING)
        for raw in ("90", "db e0", "db e1", "db e4", "db e5", "df e1", "df e2"):
            self.assertIsNone(v.decode(v.Target.X86, bytes.fromhex(raw)).x87_condition())
        self.assertIsNone(v.decode(v.Target.ARM, bytes.fromhex("1f2003d5")).x87_condition())
