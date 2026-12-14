import unittest

from varcha import (Align, Bind, Block, BranchPolicy, EvmAssembler, EvmDependency,
                    FieldKind, Label, Reference, Status, Target, VarchaError, assemble,
                    decode, evm_address, evm_declare_jump, evm_dependency, evm_jump_address,
                    evm_simple, presets)


class EvmControl(unittest.TestCase):
    def assert_rejected(self, status, operation, *args, **kwargs):
        with self.assertRaises(VarchaError) as error:
            operation(*args, **kwargs)
        self.assertEqual(error.exception.status, status)

    def test_decoded_across_blocks(self):
        for name, profile in presets(Target.EVM).items():
            with self.subTest(fork=name):
                original = decode(profile, b"\x61\0\x04")
                jump = decode(profile, b"\x57", 3)
                dest = decode(profile, b"\x5b", 4)
                self.assertIsNone(evm_dependency(original))
                self.assertEqual(evm_dependency(jump), EvmDependency.JUMPI)
                marked = evm_declare_jump(original, automatic=True)
                self.assertEqual(evm_dependency(marked), EvmDependency.JUMP_ADDRESS)
                self.assertEqual(marked.bytes, original.replay())
                self.assert_rejected(Status.CONTEXT, marked.replay)
                self.assertEqual(marked.render(symbols={4: "entry"}).text, "PUSH1 entry")
                self.assertEqual(evm_declare_jump(original).encode(), original.bytes)
                self.assertEqual(marked.encode(), b"\x60\x04")
                for policy in BranchPolicy:
                    if policy.a64_scratch is not None:
                        for head in (original, marked):
                            self.assert_rejected(Status.PROFILE, assemble,
                                                 [Block(10, (head, jump)), Block(255, (dest,))],
                                                 branches=policy)
                        continue
                    self.assert_rejected(Status.CONTEXT, assemble,
                                         [Block(10, (original, jump)), Block(255, (dest,))],
                                         branches=policy)
                    result = assemble([Block(10, (marked, jump)), Block(255, (dest,))],
                                      branches=policy)
                    self.assertEqual(result.data, b"\x60\xff\x57\x5b")
                    self.assertEqual(result.mappings[0].source_len, 3)
                    self.assertEqual(result.mappings[0].length, 2)
                    fix, = result.fixups
                    self.assertEqual((fix.kind, fix.target, fix.label, fix.length),
                                     (FieldKind.BIG_ENDIAN, 255, None, 1))

    def test_checked_calls_and_opaque_regions(self):
        a = EvmAssembler()
        entry = a.label()
        a.jump(entry, conditional=True)
        a.jumpdest(entry)
        self.assertEqual(a.assemble(base=252).data, b"\x60\xff\x57\x5b")
        self.assertEqual(a.assemble(base=253).data, b"\x61\x01\x01\x57\x5b")
        caller = Block(10, (Reference(evm_jump_address(0), 0, entry), evm_simple(0x56)))
        target = Block(103, (Bind(entry), evm_simple(0x5b)))
        for interior in (Block(100, (b"\x62", b"\x5b\x5b")),
                         Block(101, (b"\x61", b"\x00")),
                         Block(102, (b"\x60",))):
            self.assert_rejected(Status.CONTEXT, assemble, (target, caller, interior))
        self.assert_rejected(Status.CONTEXT, assemble,
                             (caller, Block(103, (Bind(entry), b"\x5b"))))
        self.assert_rejected(Status.CONTEXT, assemble,
                             (caller, Block(103, (Align(8, 0x60), Bind(entry), evm_simple(0x5b)))))
        self.assert_rejected(Status.UNBOUND, assemble,
                             (caller, Block(103, (Bind(Label(entry.name)), evm_simple(0x5b)))))
        self.assert_rejected(Status.CONTEXT, assemble, (caller,), symbols={entry: 103})
        self.assertEqual(assemble((caller, target)).data, b"\x60\x67\x56\x5b")
        # A plain data address does not assert anything about the referenced bytes.
        data = Block(0, (Reference(evm_address(0), 0, entry), evm_simple(0x56)))
        self.assertEqual(assemble((data,), symbols={entry: 103}).data, b"\x60\x67\x56")

    def test_context_and_range(self):
        for opcode, dep in ((0x38, EvmDependency.CODESIZE), (0x39, EvmDependency.CODECOPY),
                            (0x58, EvmDependency.PC), (0x56, EvmDependency.JUMP),
                            (0x57, EvmDependency.JUMPI)):
            i = decode(Target.EVM, bytes([opcode]))
            self.assertEqual(evm_dependency(i), dep)
            self.assert_rejected(Status.CONTEXT, assemble, (Block(4, (i,)),))
        partial = decode(Target.EVM, b"\x61\x5b")
        self.assertEqual(evm_dependency(partial), EvmDependency.SHORT_PUSH)
        self.assert_rejected(Status.CONTEXT, evm_declare_jump, partial)
        self.assert_rejected(Status.RANGE, evm_declare_jump,
                             decode(Target.EVM, b"\x7f\x01" + bytes(31)))
        self.assert_rejected(Status.RANGE, evm_jump_address, 256, width=1)
        self.assert_rejected(Status.CONTEXT, evm_declare_jump, evm_address(1))
        self.assert_rejected(Status.PROFILE, evm_dependency, decode(Target.X86, b"\x90"))
        self.assert_rejected(Status.CONTEXT, assemble,
                             (Block(5, (partial,)), Block(8, (decode(Target.EVM, b"\x5b", 2),))))
