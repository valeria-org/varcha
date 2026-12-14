import unittest

from varcha import (Status, Target, VarchaError, decode, profile_extensions,
                    profile_extensions_hi, x86_processors)


class ProcessorExtensionTests(unittest.TestCase):
    def test_explicit_mode_recomputes_system_call_features(self):
        long = x86_processors()
        self.assertEqual(long, x86_processors(mode=64))
        low = profile_extensions(Target.X86)
        high = profile_extensions_hi(Target.X86)
        for mode in (16, 32, 64):
            entries = x86_processors(mode)
            self.assertEqual(entries.keys(), long.keys())
            for name, cpu in entries.items():
                with self.subTest(model=name, mode=mode):
                    self.assertEqual(cpu.flags, long[name].flags)
                    self.assertEqual(cpu.archive, long[name].archive)
                    p = cpu.profile
                    self.assertEqual(p.mode, mode)
                    self.assertEqual(p.extensions_hi, long[name].profile.extensions_hi)
                    self.assertTrue(p.extensions_hi & high["rdtscp"])
                    self.assertTrue(p.extensions & low["xsave"])
                    self.assertTrue(decode(p, bytes.fromhex("0f01f9")).available)
                    amd = cpu.vendor == "AMD"
                    self.assertEqual(decode(p, b"\x0f\x05").available, amd or mode == 64)
                    self.assertEqual(decode(p, b"\x0f\x34").available, not amd or mode != 64)

    def test_extension_words_are_independent(self):
        entries = x86_processors()
        for model, low, high in [
                ("intel-i7-6850k", False, False),
                ("intel-i9-9980xe", True, False),
                ("intel-xeon-silver-4110", True, True),
                ("amd-ryzen-9-3900x", True, False),
                ("amd-ryzen-7-7700x", True, True)]:
            p = entries[model].profile
            with self.subTest(model=model):
                self.assertEqual(decode(p, bytes.fromhex("660fae30")).available, low)  # CLWB
                self.assertEqual(decode(p, bytes.fromhex("0f01ee")).available, high)  # RDPKRU

    def test_invalid_mode(self):
        with self.assertRaises(VarchaError) as caught:
            x86_processors(8)
        self.assertEqual(caught.exception.status, Status.PROFILE)
        with self.assertRaises(OverflowError):
            x86_processors((1 << 32) + 32)

