"""The active Python package exposes all 10 active targets under ABI 10."""

from pathlib import Path
import unittest

import varcha as v


class ArchitectureScope(unittest.TestCase):
    def test_active_targets_and_presets(self):
        self.assertEqual([(t.name, int(t)) for t in v.Target], [
            ("X86", 1), ("ARM", 2), ("MIPS", 3), ("POWER", 4), ("EVM", 5),
            ("LUA", 6), ("CPYTHON", 7), ("WASM", 8), ("CIL", 9), ("RISCV", 10),
        ])
        self.assertEqual({p.mode for p in v.presets(v.Target.X86).values()}, {16, 32, 64})
        self.assertEqual({p.mode for p in v.presets(v.Target.ARM).values()}, {16, 32, 64})
        self.assertEqual({p.mode for p in v.presets(v.Target.MIPS).values()}, {32, 64})
        self.assertEqual({p.mode for p in v.presets(v.Target.POWER).values()}, {32, 64})
        self.assertTrue({"m-profile", "mve", "dsp", "m-fp", "m-fp64"}
                        <= v.profile_options(v.Target.ARM).keys())
        self.assertEqual(len(v.profile_extensions_1(v.Target.ARM)), 15)
        self.assertEqual(len(v.presets(v.Target.CIL)), 10)
        self.assertEqual(len(v.presets(v.Target.MIPS)), 17)
        self.assertEqual(len(v.presets(v.Target.POWER)), 8)

    def test_inactive_profiles_are_rejected(self):
        for reserved in (0, 11):
            with self.assertRaises(ValueError):
                v.Target(reserved)
        for name in ("t32", "a32"):
            self.assertEqual(v.Profile.named(v.Target.ARM, name).target, v.Target.ARM)
        for mode in (8, 24):
            with self.assertRaises(v.VarchaError) as err:
                v.decode(v.Profile(v.Target.ARM, mode), bytes(4))
            self.assertEqual(err.exception.status, v.Status.PROFILE)

    def test_package_surface(self):
        package = Path(v.__file__).resolve().parent
        self.assertEqual({p.name for p in package.glob("*.py")}, {
            "__init__.py", "_abi.py", "_cil.py", "_cpython.py", "_engine.py", "_evm.py",
            "_layout.py", "_lua.py", "_mips.py", "_power.py", "_riscv.py", "_vmabi.py",
            "_wasm.py", "_x86.py", "_arm_mixed.py", "_arm_mops.py", "_arm_movprfx.py",
            "_x86_info.py",
        })
        self.assertTrue((package / "py.typed").is_file())
        self.assertEqual(len(set(v.__all__)), len(v.__all__))
        for name in v.__all__:
            self.assertTrue(hasattr(v, name), name)
        for name in ("PowerMmaInfo", "MipsFpRegister", "MipsInst", "PowerInst"):
            self.assertTrue(hasattr(v, name), name)
        for name in ("mips_fp_effects", "power_integer_effects"):
            self.assertTrue(hasattr(v.Instruction, name), name)
