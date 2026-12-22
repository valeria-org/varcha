"""Preview ABI v5 layout, native validation and library version negotiation."""
import ctypes as C
from dataclasses import replace
import os
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from varcha import (Decoder, Profile, Status, Target, VarchaError, abi_version,
                    decode, instruction_size, profile_extensions, profile_extensions_1,
                    profile_extensions_2, presets, x86_select)
from varcha import _abi as abi


class ProfileAbiTests(unittest.TestCase):
    def test_native_layout_and_version(self):
        self.assertEqual(abi_version(), 10)
        self.assertEqual(instruction_size(), C.sizeof(abi.Instruction))
        self.assertEqual(C.sizeof(abi.Profile), 40)
        self.assertEqual([getattr(abi.Profile, key).offset for key in
                          ("target", "reserved", "mode", "options", "extensions", "extensions_1",
                           "extensions_2")], [0, 2, 4, 8, 16, 24, 32])
        self.assertEqual(abi.X86D3NowInfo.selector.offset, 8)
        self.assertEqual(abi.X86PadLockInfo.operation.offset, 8)
        for target in Target:
            raw = abi.Profile(reserved=0xffff)
            self.assertEqual(abi.lib().va_default(target, raw), Status.OK)
            self.assertEqual(raw.reserved, 0)
            self.assertEqual(raw.extensions, Profile.default(target).extensions)
            self.assertEqual(raw.extensions_1, Profile.default(target).extensions_1)
            self.assertEqual(raw.extensions_2, Profile.default(target).extensions_2)

    def test_reject_stale_abi_before_calling_any_other_function(self):
        # Earlier releases had different profile layouts, exported target sets or names.
        for version in (1, 2, 3, 4, 5):
            stale = Mock()
            stale.va_version.return_value = version
            with patch.object(abi.C, "CDLL", return_value=stale):
                with self.assertRaisesRegex(ImportError, f"Expected 10, got {version}"):
                    abi.lib.__wrapped__()  # fresh load without changing the cache
            stale.va_instruction_size.assert_not_called()
            stale.va_default.assert_not_called()

    def test_require_every_export_before_exchanging_records(self):
        symbols = abi.REQUIRED_SYMBOLS
        self.assertEqual(len(symbols), len(set(symbols)))
        self.assertTrue({"va_version", "va_instruction_size", "va_check_item",
                         "va_exact", "va_arm_select", "va_x86_scan_fields"}.issubset(symbols))
        for name in symbols:
            with self.subTest(missing=name):
                dll = SimpleNamespace(**dict.fromkeys(symbols, object()))
                dll.va_version = Mock(return_value=abi.ABI_VERSION)
                size = dll.va_instruction_size = Mock(return_value=C.sizeof(abi.Instruction))
                delattr(dll, name)
                with patch.object(abi.C, "CDLL", return_value=dll):
                    with self.assertRaises(ImportError) as caught:
                        abi.lib.__wrapped__()
                self.assertIn(name, str(caught.exception))
                self.assertIn(str(abi.library_path()), str(caught.exception))
                size.assert_not_called()

    def test_incomplete_matching_version_reports_override(self):
        # An older ABI 7 preview can have the correct instruction layout.
        dll = SimpleNamespace(**dict.fromkeys(abi.REQUIRED_SYMBOLS, object()))
        dll.va_version = Mock(return_value=abi.ABI_VERSION)
        dll.va_instruction_size = Mock(return_value=C.sizeof(abi.Instruction))
        del dll.va_exact, dll.va_check_item, dll.va_arm_select, dll.va_x86_scan_fields
        path = str(abi.library_path())
        with patch.dict(os.environ, {"VARCHA_LIBRARY": path}):
            with patch.object(abi.C, "CDLL", return_value=dll):
                with self.assertRaises(ImportError) as caught:
                    abi.lib.__wrapped__()
        for part in ("ABI 10", path, "va_exact", "va_check_item", "va_arm_select",
                     "va_x86_scan_fields", "VARCHA_LIBRARY"):
            self.assertIn(part, str(caught.exception))
        dll.va_instruction_size.assert_not_called()

    def test_reject_wrong_instruction_size_before_other_calls(self):
        dll = Mock()
        dll.va_version.return_value = abi.ABI_VERSION
        dll.va_instruction_size.return_value = 1
        with patch.object(abi.C, "CDLL", return_value=dll):
            with self.assertRaisesRegex(ImportError, f"Expected {C.sizeof(abi.Instruction)} bytes, got 1"):
                abi.lib.__wrapped__()
        dll.va_default.assert_not_called()

    def test_override_failure_does_not_fall_back(self):
        with patch.dict(os.environ, {"VARCHA_LIBRARY": "missing-dir-for-abi-test/varcha.invalid"}):
            with patch.object(abi.C, "CDLL") as loader:
                with self.assertRaisesRegex(ImportError, "VARCHA_LIBRARY=.*varcha.invalid") as caught:
                    abi.lib.__wrapped__()
                self.assertIsInstance(caught.exception.__cause__, OSError)
                loader.assert_not_called()

    def test_load_failure_preserves_cause_and_path(self):
        path = str(abi.library_path())
        failure = OSError("wrong platform")
        with patch.dict(os.environ, {"VARCHA_LIBRARY": ""}):
            with patch.object(abi, "library_path", return_value=path):
                with patch.object(abi.C, "CDLL", side_effect=failure):
                    with self.assertRaises(ImportError) as caught:
                        abi.lib.__wrapped__()
        self.assertIs(caught.exception.__cause__, failure)
        for part in (path, "wrong platform", "matching platform wheel"):
            self.assertIn(part, str(caught.exception))

    def test_independent_extension_words(self):
        extra = profile_extensions_2(Target.X86)
        self.assertEqual(extra["ace-2"], 1)
        early = {extra[name] for name in ("pop-cs", "early-segment", "early-jcc", "early-ret", "early-mov-imm",
                                           "early-lock", "early-push")}
        generations = [extra[name] for name in ("no-80186", "no-80286", "no-80386", "no-80486", "no-cpuid",
                                                "no-cpuid-features")]
        for n in range(len(generations)):
            # Each generation bit needs every later one, and none admits long mode.
            p = Profile(Target.X86, 16, extensions_2=sum(generations[n:]))
            self.assertEqual(decode(p, b"\x90").profile, p)
            with self.assertRaises(VarchaError) as err:
                decode(replace(p, extensions_2=generations[n]) if n < 5 else replace(p, mode=64), b"\x90")
            self.assertEqual(err.exception.status, Status.PROFILE)
        for flag in [0, *extra.values()]:
            if flag in generations:
                continue
            p = Profile(Target.X86, 16 if flag in early else 64, extensions_2=flag)
            self.assertEqual(decode(p, b"\x90").profile, p)
            self.assertEqual(x86_select("nop", profile=p).profile, p)
            if flag in early:
                with self.assertRaises(VarchaError) as err:
                    decode(replace(p, mode=64), b"\x90")
                self.assertEqual(err.exception.status, Status.PROFILE)
        self.assertEqual(Profile.named(Target.X86, "x86-16-early").extensions_2, sum(early))
        high = profile_extensions_1(Target.X86)
        self.assertEqual(high["lkgs"], 1)
        self.assertNotIn("lkgs", profile_extensions(Target.X86))
        self.assertEqual(len(profile_extensions_1(Target.ARM)), 15)
        self.assertEqual(profile_extensions_2(Target.ARM), {})
        self.assertEqual(Profile(Target.X86, 64).extensions_1, 0)
        for name, preset in presets(Target.X86).items():
            if name == "x86-knc":
                self.assertEqual(preset.extensions_1, high["knc"])
            else:
                self.assertEqual(preset.extensions_1 & high["lkgs"], 1)
                self.assertEqual(preset.extensions_1 & high["knc"], 0)
        for lo, hi in ((0, 0), (0, 1), (1, 0), (1, 1)):
            p = Profile(Target.X86, 64, extensions=lo, extensions_1=hi)
            raw = p._raw()
            self.assertEqual((raw.extensions, raw.extensions_1), (lo, hi))
            i = decode(p, b"\x90")
            self.assertEqual(i.profile, p)
            self.assertEqual(i.encode(), b"\x90")
            self.assertEqual(x86_select("nop", profile=p).profile, p)
            # LKGS and RTM occupy bit zero of different words.
            self.assertEqual(decode(p, bytes.fromhex("0f01d5")).available, bool(lo))

    def test_reject_nonzero_reserved_field(self):
        raw = Profile.default(Target.X86)._raw()
        cursor = abi.Cursor()
        result = abi.Instruction(size=instruction_size(), code=99)
        count = abi.Size()
        for value in (1, 0x8000, 0xffff):
            raw.reserved = value
            rc = abi.lib().va_step(raw, b"\x90", 1, 1, cursor, result, count)
            self.assertEqual(rc, Status.PROFILE)
            self.assertEqual((cursor.position, result.code), (0, 99))

    def test_high_extension_reaches_decode_selection_and_descriptor(self):
        bit = profile_extensions(Target.X86)["padlock-ace2"]
        self.assertEqual(bit, 1 << 16)
        p = replace(Profile.named(Target.X86, "x86-64"), extensions=bit)
        source = bytes.fromhex("f30fa7d8")
        item = next(Decoder(p, source))
        self.assertTrue(item.available)
        self.assertEqual(item.profile, p)
        self.assertEqual(item.x86_padlock_info().extensions, bit)
        self.assertEqual(item.encode(), source)
        self.assertEqual(x86_select("xcryptctr", profile=p).encode(), source)
        self.assertFalse(decode(replace(p, extensions=0), source).available)

    def test_mask_range_and_target_validation(self):
        p = Profile.default(Target.X86)
        for value in (-1, 1 << 64):
            with self.assertRaises(OverflowError):
                decode(replace(p, extensions=value), b"\x90")
            with self.assertRaises(OverflowError):
                decode(replace(p, extensions_1=value), b"\x90")
            with self.assertRaises(OverflowError):
                decode(replace(p, extensions_2=value), b"\x90")
        for profile in (replace(p, extensions=1 << 63),
                        replace(p, extensions_2=1 << 63),
                        replace(Profile.default(Target.ARM), extensions_2=1),
                        replace(Profile.default(Target.ARM), extensions_1=1 << 63),
                        replace(Profile.default(Target.ARM), extensions=1 << 63)):
            with self.assertRaises(VarchaError) as caught:
                decode(profile, b"\x00")
            self.assertEqual(caught.exception.status, Status.PROFILE)
