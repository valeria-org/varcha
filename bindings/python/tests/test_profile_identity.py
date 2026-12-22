"""Persist feature identities independently of the order of native enumeration."""
import csv
import ctypes as C
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import varcha as v
from varcha import _abi as abi


class ProfileIdentityTests(unittest.TestCase):
    def test_feature_words(self):
        path = Path(__file__).resolve().parents[3] / "consumers/examples/profile-bits.csv"
        with path.open(encoding="ascii", newline="") as stream:
            header, *rows = csv.reader(stream)
        words = ("options", "extensions", "extensions_1", "extensions_2")
        targets = ("x86", "arm", "mips", "power", "cil", "evm", "lua", "cpython", "wasm", "riscv")
        self.assertEqual(header, ["bit"] + [f"{t}.{w}" for t in targets for w in words])
        self.assertEqual([r[0] for r in rows], list(map(str, range(64))))
        self.assertTrue(all(len(r) == len(header) for r in rows))
        for target, start in ((v.Target.X86, 1), (v.Target.ARM, 5), (v.Target.MIPS, 9),
                              (v.Target.POWER, 13), (v.Target.CIL, 17), (v.Target.EVM, 21),
                              (v.Target.LUA, 25), (v.Target.CPYTHON, 29), (v.Target.WASM, 33),
                              (v.Target.RISCV, 37)):
            seen = set()
            default = v.Profile.default(target)
            for column, word in enumerate(words, start):
                entries = getattr(v, f"profile_{word}")(target)
                expected = {}
                for bit, row in enumerate(rows):
                    key = row[column]
                    if key != "-":
                        self.assertNotIn(key, seen)
                        seen.add(key)
                        expected[key] = 1 << bit
                        continue
                    invalid = replace(default, **{word: getattr(default, word) | (1 << bit)})
                    with self.assertRaises(v.VarchaError) as err:
                        invalid.validate()
                    self.assertEqual(err.exception.status, v.Status.PROFILE)
                self.assertEqual(entries, expected, header[column])

    def test_dialect_and_system_controls_are_independent(self):
        # Iced AMD examples and LLVM 21 MC +d128. Sources in coverage/PRESETS.md.
        x = v.profile_extensions(v.Target.X86)
        a = v.profile_extensions(v.Target.ARM)
        for left, right in ((False, False), (True, False), (False, True), (True, True)):
            with self.subTest(left=left, right=right):
                p = v.Profile(v.Target.X86, 64, extensions=(
                    left * x["alt-mov-cr8"] | right * x["short-ud0"]))
                mov = v.decode(p, bytes.fromhex("f00f20c1"))
                ud = v.decode(p, bytes.fromhex("0fffce"))
                self.assertEqual((mov.code, mov.available, mov.format()),
                                 (139552, left, "mov rcx, cr8" if left else "lock mov rcx, cr0"))
                self.assertEqual((ud.code, ud.replay().hex()),
                                 (16895, "0fff") if right else (74239, "0fffce"))
                p = v.Profile(v.Target.ARM, 64, extensions=(
                    left * a["sysreg128"] | right * a["sysinstr128"]))
                mrrs = v.decode(p, bytes.fromhex("042078d5"))
                sysp = v.decode(p, bytes.fromhex("20044ad5"))
                self.assertEqual((mrrs.code, mrrs.available), (0xd5700000, left))
                self.assertEqual((sysp.code, sysp.available), (0xd5480000, right))

    def test_duplicate_names_and_wrong_profiles(self):
        # Stop after two rows even if a future regression reuses the same index.
        dll = abi.lib()
        for symbol, query, fixed, reason in (
                ("va_option_at", lambda: v.profile_options(v.Target.ARM),
                 (v.Target.ARM, 0), "duplicate feature"),
                ("va_preset_at", lambda: v.presets(v.Target.ARM),
                 (v.Target.ARM, 0), "duplicate preset"),
                ("va_x86_processor_at_mode", v.x86_processors, (0, 64), "duplicate x86 processor"),
                ("va_preset_at", lambda: v.presets(v.Target.ARM),
                 (v.Target.X86, 0), "unexpected target"),
                ("va_x86_processor_at_mode", v.x86_processors, (0, 16), "unexpected x86 processor")):
            calls = iter(range(2))

            def malformed(*args):
                next(calls)
                return getattr(dll, symbol)(*fixed, *args[2:])

            bad = SimpleNamespace(**{symbol: malformed})
            with self.subTest(reason=reason), patch.object(abi, "lib", return_value=bad):
                with self.assertRaisesRegex(ValueError, reason):
                    query()

    def test_invalid_or_reused_bits(self):
        query = abi.lib().va_option_at
        first = next(iter(v.profile_options(v.Target.X86).values()))
        for bit in (0, 3, first):
            def malformed(target, index, name, out):
                rc = query(target, index, name, out)
                if rc == v.Status.OK and index == 1:
                    C.cast(out, C.POINTER(abi.U64))[0] = bit
                return rc

            with patch.object(abi, "lib", return_value=SimpleNamespace(va_option_at=malformed)):
                with self.assertRaisesRegex(ValueError, "invalid or repeated feature bit"):
                    v.profile_options(v.Target.X86)
