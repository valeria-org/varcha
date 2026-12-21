"""Profile validity is independent of buffer contents and instruction support."""
import unittest
from dataclasses import replace

from varcha import Decoder, Profile, Status, Target, VarchaError, presets, profile_options


class ProfileCheck(unittest.TestCase):
    def test_validate_a_whole_preset(self):
        for target in (Target.X86, Target.ARM, Target.CIL):
            for profile in presets(target).values():
                self.assertIsNone(profile.validate())
                self.assertEqual(list(Decoder(profile, b"")), [])

    def test_bad_combination_precedes_empty_input(self):
        x86 = Profile.default(Target.X86)
        arm = Profile.default(Target.ARM)
        options = profile_options(Target.ARM)
        for profile in [
            replace(x86, mode=24),
            replace(x86, extensions_2=1 << 4),  # POP CS in long mode
            replace(arm, mode=24),
            replace(arm, extensions_1=1 << 63),
            replace(arm, options=options["no-fp"] | options["fp16"]),
        ]:
            for get in (profile.validate, lambda: Decoder(profile, b""),
                        lambda: Decoder(profile, b"", final_input=False)):
                with self.subTest(profile=profile), self.assertRaises(VarchaError) as caught:
                    get()
                self.assertEqual(caught.exception.status, Status.PROFILE)
