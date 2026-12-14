"""Inactive cases from shared Python tests. See ../README.md."""
from __future__ import annotations

import ctypes as C
from dataclasses import replace
import unittest
from unittest.mock import Mock, patch
from varcha import (Decoder, Profile, Status, Target, VarchaError, abi_version,
                    decode, instruction_size, profile_extensions, profile_extensions_hi,
                    profile_extensions_2, presets, x86_select)
from varcha import _abi as abi


class ProfileAbiTests(unittest.TestCase):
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
