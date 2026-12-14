"""The active Python package exposes x86 and A64 under their ABI 4 IDs."""

from pathlib import Path
import unittest

import varcha as v


class ArchitectureScope(unittest.TestCase):
    def test_active_targets_and_presets(self):
        self.assertEqual([(t.name, int(t)) for t in v.Target], [("X86", 1), ("ARM", 2)])
        self.assertEqual({p.mode for p in v.presets(v.Target.X86).values()}, {16, 32, 64})
        self.assertEqual({p.mode for p in v.presets(v.Target.ARM).values()}, {64})
        self.assertFalse({"m-profile", "mve", "dsp", "m-fp", "m-fp64"}
                         & v.profile_options(v.Target.ARM).keys())
        self.assertEqual(v.profile_extensions_hi(v.Target.ARM), {})

    def test_inactive_profiles_are_rejected(self):
        for reserved in range(3, 10):
            with self.assertRaises(ValueError):
                v.Target(reserved)
        for name, mode in (("t32", 16), ("a32", 32)):
            with self.assertRaises(v.VarchaError) as err:
                v.Profile.named(v.Target.ARM, name)
            self.assertEqual(err.exception.status, v.Status.PROFILE)
            with self.assertRaises(v.VarchaError) as err:
                v.decode(v.Profile(v.Target.ARM, mode), bytes(4))
            self.assertEqual(err.exception.status, v.Status.PROFILE)

    def test_package_surface(self):
        package = Path(v.__file__).resolve().parent
        self.assertEqual({p.name for p in package.glob("*.py")}, {
            "__init__.py", "_abi.py", "_engine.py", "_layout.py", "_x86.py",
            "_arm_mixed.py", "_arm_mops.py", "_arm_movprfx.py", "_x86_info.py",
        })
        self.assertTrue((package / "py.typed").is_file())
        self.assertEqual(len(set(v.__all__)), len(v.__all__))
        for name in v.__all__:
            self.assertTrue(hasattr(v, name), name)
        for name in ("EvmAssembler", "CilMethod", "PythonCode", "WasmModule", "JitChunk",
                     "LuaChunk", "PowerMmaInfo", "MipsFpRegister", "ArmBranch32",
                     "arm_thumb16_make", "arm_vfp_make", "arm_loop_make"):
            self.assertFalse(hasattr(v, name), name)
        for name in ("evm_value", "cil_tokens", "wasm_catches", "mips_fp_effects",
                     "power_integer_effects", "arm_table_target", "arm_predicate"):
            self.assertFalse(hasattr(v.Instruction, name), name)
