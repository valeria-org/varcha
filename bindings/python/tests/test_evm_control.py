"""EVM jumpdests, jump validation, stack analysis, EOF, and assembler tests."""
import unittest

import varcha as v


class EvmControlTests(unittest.TestCase):
    def test_control_analysis_and_eof(self):
        p = v.Profile.named(v.Target.EVM, "cancun")
        code = bytes([0x60, 0x04, 0x56, 0x00, 0x5B, 0x00])
        self.assertTrue(v.evm_is_jumpdest(code, 4))
        self.assertFalse(v.evm_is_jumpdest(code, 1))
        bitmap = v.evm_build_jumpdests(code)
        self.assertEqual(bitmap, bytes([0x10]))
        jumps = v.evm_validate_jumps(p, code)
        self.assertEqual(len(jumps), 1)
        self.assertTrue(jumps[0].has_target)
        self.assertEqual(jumps[0].target, 4)
        stack = v.evm_analyze_stack(p, code)
        self.assertGreaterEqual(stack.block_count, 1)
        self.assertFalse(stack.may_underflow)
        eof = bytes([
            0xEF, 0x00, 0x01, 0x01, 0x00, 0x04, 0x02, 0x00, 0x01, 0x00, 0x01,
            0x04, 0x00, 0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00,
        ])
        parsed = v.evm_parse_eof(eof)
        self.assertEqual(len(parsed.codes), 1)
        self.assertIsNone(v.evm_validate_eof(eof))
        asm = v.EvmAssembler(p)
        dst = v.Label("dst")
        asm.jump_to(dst)
        asm.simple(0x56)
        asm.bind(dst)
        asm.simple(0x5B)
        asm.simple(0x00)
        image = asm.assemble(0)
        self.assertTrue(v.evm_is_jumpdest(image.data, image.address(dst)))


if __name__ == "__main__":
    unittest.main()
