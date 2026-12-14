import unittest

from varcha import (Decoder, Status, Syntax, Target, VarchaError, X86FormatOptions,
                    X86Immediates, X86MemorySize, X86NumberBase, decode)

STREAM = bytes.fromhex("488b052d120000" "4883ec28" "e800000000" "62f27e287400" "8b4c2408")


class X86FormatOptionsTests(unittest.TestCase):
    def test_defaults_reproduce_format(self):
        records = list(Decoder(Target.X86, STREAM, 0x1000))
        for syntax in Syntax:
            options = X86FormatOptions(syntax)
            for i in records:
                self.assertEqual(i.format_with(options), i.format(syntax))

    def test_default_fields(self):
        masm = X86FormatOptions(Syntax.MASM)
        self.assertEqual((masm.hex_prefix, masm.hex_suffix, masm.hex_group), ("", "h", 4))
        self.assertTrue(masm.add_leading_zero_to_hex_numbers)
        self.assertEqual(masm.number_base, X86NumberBase.HEX)
        fast = X86FormatOptions(Syntax.FAST)
        self.assertEqual(fast.immediates, X86Immediates.UNSIGNED)
        self.assertEqual(fast.memory_size, X86MemorySize.DEFAULT)
        self.assertFalse(fast.space_after_operand_separator)
        self.assertEqual(X86FormatOptions(Syntax.NASM).octal_prefix, "0o")
        self.assertEqual(X86FormatOptions().conditions, (0,) * 12)

    def test_changed_fields(self):
        i = decode(Target.X86, bytes.fromhex("4883ec28"))
        upper = X86FormatOptions(Syntax.INTEL, uppercase_mnemonics=True, uppercase_registers=True,
                                 number_base=X86NumberBase.DECIMAL)
        self.assertEqual(i.format_with(upper), "SUB RSP, 40")
        spaced = X86FormatOptions(Syntax.INTEL, hex_prefix="", hex_suffix="h",
                                  add_leading_zero_to_hex_numbers=True,
                                  small_hex_numbers_in_decimal=False)
        self.assertEqual(i.format_with(spaced), "sub rsp, 28h")
        memory = decode(Target.X86, bytes.fromhex("8b4c2408"))
        self.assertEqual(memory.format_with(X86FormatOptions(Syntax.INTEL, memory_size=X86MemorySize.DEFAULT)),
                         "mov ecx, [rsp + 8]")
        jcc = decode(Target.X86, bytes.fromhex("7402"))
        alternate = X86FormatOptions(Syntax.INTEL, conditions=(0, 0, 1) + (0,) * 9)
        self.assertTrue(jcc.format_with(alternate).startswith("jz "))
        grouped = X86FormatOptions(Syntax.GAS, digit_separator="’", hex_group=2)
        wide = decode(Target.X86, bytes.fromhex("48b8efcdab8967452301"))
        self.assertEqual(wide.format_with(grouped), "movq $0x1’23’45’67’89’ab’cd’ef, %rax")

    def test_packed_records(self):
        records = Decoder(Target.X86, STREAM, 0x1000).decode_x86()
        general = list(Decoder(Target.X86, STREAM, 0x1000))
        at = 0
        for packed, i in zip(records, general, strict=True):
            source = STREAM[at:at + packed.len]
            at += packed.len
            for syntax in Syntax:
                self.assertEqual(packed.format(syntax, source), i.format(syntax))
            options = X86FormatOptions(Syntax.MASM, uppercase_keywords=True, leading_zeros=True)
            self.assertEqual(packed.format(options, source), i.format_with(options))
        rip = records[0]
        self.assertEqual(rip.format(Syntax.INTEL, STREAM[:7]), "mov rax, qword ptr [rip + 0x122d]")
        # Without the bytes the record lists like a constructed one.
        self.assertEqual(rip.format(Syntax.INTEL), "mov rax, qword ptr [rel 0x2234]")
        self.assertEqual(records[3].format(Syntax.GAS, STREAM[16:22]), "vcvtph2bf8y (%rax), %xmm0")

    def test_invalid_options(self):
        i = decode(Target.X86, bytes.fromhex("90"))
        with self.assertRaises(TypeError):
            X86FormatOptions(Syntax.INTEL, colour=True)
        with self.assertRaises(ValueError):
            i.format_with(X86FormatOptions(conditions=(0,)))
        with self.assertRaises(VarchaError) as err:
            i.format_with(X86FormatOptions(conditions=(3,) + (0,) * 11))
        self.assertEqual(err.exception.status, Status.ARGUMENT)
        packed = Decoder(Target.X86, STREAM, 0x1000).decode_x86()[0]
        with self.assertRaises(VarchaError) as err:
            packed.format(Syntax.INTEL, STREAM[:3])
        self.assertEqual(err.exception.status, Status.TRUNCATED)

    def test_other_targets(self):
        a64 = decode(Target.ARM, bytes.fromhex("c0035fd6"))
        with self.assertRaises(VarchaError) as err:
            a64.format_with(X86FormatOptions())
        self.assertEqual(err.exception.status, Status.UNSUPPORTED)


if __name__ == "__main__":
    unittest.main()
