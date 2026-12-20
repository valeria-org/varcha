import unittest

from varcha import (CilMonoOperator, Flow, Profile, Status, Target, VarchaError,
                    cil_mono_operator, decode)


class MonoEffects(unittest.TestCase):
    def test_jit_and_table(self):
        for mode in (201806, 201809, 612, 900, 1000):
            for options in range(4):
                p = Profile(Target.CIL, mode, options)
                op = cil_mono_operator(15, p)
                self.assertEqual(op, CilMonoOperator("mono_dyn_call", 0, Flow.CALL, 2, 0,
                                                     Flow.NEXT, 0, 1))
                i = decode(p, b"\xf0\x0f\x2a")
                self.assertEqual((i.effects.pop, i.effects.push), (2, 0))
                self.assertEqual(i.cil_effects(), i.effects)
                self.assertEqual(i.encode(), b"\xf0\x0f")
                call = cil_mono_operator(0, p)
                self.assertEqual((call.pop, call.push, call.declared_pop, call.declared_push),
                                 (None, None, None, None))
                load = cil_mono_operator(6, p)
                self.assertEqual((load.flow, load.declared_flow), (Flow.NEXT, Flow.RETURN))

    def test_unassigned_and_invalid(self):
        for mode in (335, 200207, 200403, 200405):
            self.assertIsNone(cil_mono_operator(15, Profile(Target.CIL, mode)))
        for p in (Profile(Target.CIL, 900, 4), Profile(Target.CIL, 999), Profile(Target.LUA, 54)):
            with self.assertRaises(VarchaError) as err:
                cil_mono_operator(15, p)
            self.assertEqual(err.exception.status, Status.PROFILE)
        with self.assertRaises(OverflowError):
            cil_mono_operator(256, Profile(Target.CIL, 900))
