"""Preview ABI v4 layout, native validation and library version negotiation."""
import ctypes as C
from dataclasses import replace
import unittest
from unittest.mock import Mock, patch

from varcha import (Decoder, Profile, Status, Target, VarchaError, abi_version,
                    decode, instruction_size, profile_extensions, profile_extensions_hi,
                    profile_extensions_2, presets, x86_select)
from varcha import _abi as abi


class ProfileAbiTests(unittest.TestCase):
    def test_native_layout_and_version(self):
        self.assertEqual(abi_version(), 4)
        self.assertEqual(instruction_size(), C.sizeof(abi.Instruction))
        self.assertEqual(C.sizeof(abi.Profile), 40)
        self.assertEqual([getattr(abi.Profile, key).offset for key in
                          ("target", "reserved", "mode", "options", "extensions", "extensions_hi",
                           "extensions_2")], [0, 2, 4, 8, 16, 24, 32])
        self.assertEqual(abi.X86D3NowInfo.selector.offset, 8)
        self.assertEqual(abi.X86PadLockInfo.operation.offset, 8)
        for target in Target:
            raw = abi.Profile(reserved=0xffff)
            self.assertEqual(abi.lib().va_default(target, raw), Status.OK)
            self.assertEqual(raw.reserved, 0)
            self.assertEqual(raw.extensions, Profile.default(target).extensions)
            self.assertEqual(raw.extensions_hi, Profile.default(target).extensions_hi)
            self.assertEqual(raw.extensions_2, Profile.default(target).extensions_2)

    def test_reject_stale_abi_before_calling_any_other_function(self):
        # Older libraries can expose the same functions with a smaller profile.
        for version in (1, 2, 3):
            stale = Mock()
            stale.va_version.return_value = version
            with patch.object(abi.C, "CDLL", return_value=stale):
                with self.assertRaisesRegex(ImportError, f"Expected 4, got {version}"):
                    abi.lib.__wrapped__()  # fresh load without changing the cache
            stale.va_instruction_size.assert_not_called()
            stale.va_default.assert_not_called()

    def test_independent_extension_words(self):
        extra = profile_extensions_2(Target.X86)
        self.assertEqual(extra["ace-2"], 1)
        early = {extra[name] for name in ("pop-cs", "early-segment", "early-jcc", "early-ret", "early-mov-imm",
                                           "early-lock", "early-push")}
        for flag in [0, *extra.values()]:
            p = Profile(Target.X86, 16 if flag in early else 64, extensions_2=flag)
            self.assertEqual(decode(p, b"\x90").profile, p)
            self.assertEqual(x86_select("nop", profile=p).profile, p)
            if flag in early:
                with self.assertRaises(VarchaError) as err:
                    decode(replace(p, mode=64), b"\x90")
                self.assertEqual(err.exception.status, Status.PROFILE)
        self.assertEqual(Profile.named(Target.X86, "x86-16-early").extensions_2, sum(early))
        high = profile_extensions_hi(Target.X86)
        self.assertEqual(high["lkgs"], 1)
        self.assertNotIn("lkgs", profile_extensions(Target.X86))
        for target in Target:
            if target != Target.X86:
                self.assertEqual(profile_extensions_hi(target),
                                 {"mve-fp": 1, "v8.1m": 2, "m-security": 4, "m-pacbti": 8, "m-baseline": 16,
                                  "r-profile": 32, "r-sp-only": 64,
                                  **{f"cdecp{cp}": 1 << (cp + 8) for cp in range(8)}} if target == Target.ARM else {})
                self.assertEqual(profile_extensions_2(target), {})
        self.assertEqual(Profile(Target.X86, 64).extensions_hi, 0)
        for name, preset in presets(Target.X86).items():
            if name == "x86-knc":
                self.assertEqual(preset.extensions_hi, high["knc"])
            else:
                self.assertEqual(preset.extensions_hi & high["lkgs"], 1)
                self.assertEqual(preset.extensions_hi & high["knc"], 0)
        for lo, hi in ((0, 0), (0, 1), (1, 0), (1, 1)):
            p = Profile(Target.X86, 64, extensions=lo, extensions_hi=hi)
            raw = p._raw()
            self.assertEqual((raw.extensions, raw.extensions_hi), (lo, hi))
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
        self.assertEqual(item.x86_padlock_info().extension, bit)
        self.assertEqual(item.encode(), source)
        self.assertEqual(x86_select("xcryptctr", profile=p).encode(), source)
        self.assertFalse(decode(replace(p, extensions=0), source).available)

    def test_mask_range_and_target_validation(self):
        p = Profile.default(Target.X86)
        for value in (-1, 1 << 64):
            with self.assertRaises(OverflowError):
                decode(replace(p, extensions=value), b"\x90")
            with self.assertRaises(OverflowError):
                decode(replace(p, extensions_hi=value), b"\x90")
            with self.assertRaises(OverflowError):
                decode(replace(p, extensions_2=value), b"\x90")
        for profile in (replace(p, extensions=1 << 63),
                        replace(p, extensions_2=1 << 63),
                        replace(Profile.default(Target.EVM), extensions_2=1),
                        replace(Profile.default(Target.EVM), extensions_hi=1),
                        replace(Profile.default(Target.EVM), extensions=1 << 16)):
            with self.assertRaises(VarchaError) as caught:
                decode(profile, b"\x00")
            self.assertEqual(caught.exception.status, Status.PROFILE)
