"""Preserve noncanonical Should-Be fields and nominal operands through the ABI."""
from dataclasses import replace
import unittest

import varcha as v


class ShouldBe(unittest.TestCase):
    def test_retention_and_fresh_construction(self):
        full = v.Profile(v.Target.ARM, 64, options=v.profile_options(v.Target.ARM)["fp16"],
                         extensions=v.profile_extensions(v.Target.ARM)["sb"])
        integer = v.arm_integer_forms()
        for code, field, flag in (
            (0xd50330ff, 15 << 8, v.ARM_SYSTEM_SBZ),
            (0x9b427c20, 1 << 10, v.ARM_INTEGER_SBO),
            (0x9bc27c20, 31 << 10, v.ARM_INTEGER_SBO),
            (0x1e202068, 1 << 16, v.ARM_FP_SBZ),
            (0x1e602078, 2 << 16, v.ARM_FP_SBZ),
            (0x1ee02078, 31 << 16, v.ARM_FP_SBZ),
        ):
            canonical = code.to_bytes(4, "little")
            raw = (code ^ field).to_bytes(4, "little")
            decoded = v.decode(full, raw)
            self.assertEqual(decoded.modifiers, flag)
            self.assertFalse(decoded.available)
            self.assertEqual(decoded.replay(), raw)
            if flag == v.ARM_SYSTEM_SBZ:
                fresh = v.arm_system64_make(full, decoded.code)
            elif flag == v.ARM_INTEGER_SBO:
                fresh = integer[decoded.code].make(full, *decoded.operands)
                self.assertEqual(decoded.arm_scalar64_info().x_read, 6)
            else:
                fresh = v.arm_fp_assemble(full, decoded.mnemonic, *decoded.operands)
                self.assertFalse(decoded.arm_fp_status().available)
                self.assertEqual(decoded.arm_fp_info().registers.vector_read, 8)
            self.assertEqual(fresh.encode(), canonical)
            self.assertEqual(decoded.format(), fresh.format())
            self.assertEqual(decoded.effects, fresh.effects)
            for available, status in ((False, v.Status.PROFILE), (True, v.Status.OPERAND)):
                with self.assertRaises(v.VarchaError) as err:
                    replace(decoded, available=available).encode()
                self.assertEqual(err.exception.status, status)
