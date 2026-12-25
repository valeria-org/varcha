"""CIL constructor coverage and source-aware, owning byte operands."""
import gc
import unittest

from varcha import (Assembler, Block, BranchPolicy, CilBranch, CilConstant, CilPrefix,
                    CilPrefixKind as P, CilReference, CilVariable, Decoder, Flow,
                    Operand, Profile, Status, Target, VarchaError, assemble, cil_branch,
                    cil_constant, cil_raw_prefix, cil_simple, cil_switch, cil_token,
                    cil_variable, decode)

RAW = Profile(Target.CIL, 335, 1)


class CilBuilders(unittest.TestCase):
    def test_empty_prefix_operand_never_disappears_during_layout(self):
        table = cil_switch([])
        self.assertEqual(table.encode(), bytes([0x45, 0, 0, 0, 0]))
        for i in (cil_simple(0), cil_constant(CilConstant.I4, 128), table,
                  decode(Profile(Target.CIL, 335), b"\x2a")):
            broken = i.edit(operands=(*i.operands, Operand.raw(b"")))
            self.assert_status(Status.OPERAND, broken.encode)
            self.assert_status(Status.OPERAND, broken.cil_prefixes)
            self.assert_status(Status.OPERAND, assemble, [Block(0, (broken,))])

    def assert_status(self, expected, fn, *args, **kwargs):
        with self.assertRaises(VarchaError) as err:
            fn(*args, **kwargs)
        self.assertEqual(err.exception.status, expected)

    def test_build_every_ecma_identity(self):
        seen = set()

        def check(i, wire):
            self.assertEqual(i.encode(), wire, i)
            self.assertEqual((i.advance, i.bytes), (len(wire), b""))
            again = decode(i.profile, wire)
            self.assertEqual((i.code, i.operands, i.flow, i.effects),
                             (again.code, again.operands, again.flow, again.effects))
            self.assertEqual(str(i), str(again))
            seen.add(i.code)

        for code in (0, 1, 0x14, 0x25, 0x26, 0x2a, *range(0x46, 0x6f), 0x76, 0x7a,
                     *range(0x82, 0x8c), 0x8e, *range(0x90, 0xa3), *range(0xb3, 0xbb), 0xc3,
                     *range(0xd1, 0xdd), 0xdf, 0xe0, *range(0xfe00, 0xfe06), 0xfe0f,
                     0xfe11, 0xfe17, 0xfe18, 0xfe1a, 0xfe1d):
            check(cil_simple(code), code.to_bytes(1 if code <= 255 else 2, "big"))
        for op in CilReference:
            if op in (0x27, 0x28, 0x6f, 0x73, 0xfe06, 0xfe07):
                tag = 6
            elif 0x7b <= op <= 0x80:
                tag = 4
            else:
                tag = {0x29: 0x11, 0x72: 0x70}.get(op, 2)
            token = tag << 24 | 1
            header = int(op).to_bytes(1 if op <= 255 else 2, "big")
            check(cil_token(op, token), header + token.to_bytes(4, "little"))
            self.assert_status(Status.INVALID, cil_token, op, 0)
        for op in CilVariable:
            compact = {CilVariable.LDARG: 2, CilVariable.LDLOC: 6, CilVariable.STLOC: 10}
            for slot in (0, 1, 2, 3, 4, 255, 256, 65535):
                if op in compact and slot < 4:
                    wire = bytes([compact[op] + slot])
                elif slot < 256:
                    wire = bytes([0x0e + op, slot])
                else:
                    wire = bytes([0xfe, 9 + op]) + slot.to_bytes(2, "little")
                check(cil_variable(op, slot), wire)
        for op in CilBranch:
            check(cil_branch(op, 14), bytes([op, 12]))
            check(cil_branch(op, 14, long=True),
                  bytes([0xdd if op == CilBranch.LEAVE else op + 13, 9, 0, 0, 0]))
        for x in (*range(-1, 9), -129, -128, 127, 128, -(1 << 31), (1 << 31) - 1):
            if -1 <= x <= 8:
                wire = bytes([0x16 + x])
            elif -128 <= x <= 127:
                wire = bytes([0x1f, x & 255])
            else:
                wire = b"\x20" + x.to_bytes(4, "little", signed=True)
            check(cil_constant(CilConstant.I4, x), wire)
        check(cil_constant(CilConstant.I8, -(1 << 63)), bytes.fromhex("210000000000000080"))
        check(cil_constant(CilConstant.R4, 0x7f800123), bytes.fromhex("222301807f"))
        check(cil_constant(CilConstant.R8, 0xfff0000000000001), bytes.fromhex("23010000000000f0ff"))
        for op, value, payload in ((P.UNALIGNED, 4, b"\x04"), (P.VOLATILE, 0, b""),
                                   (P.TAIL, 0, b""), (P.CONSTRAINED, 0x02000001, b"\1\0\0\2"),
                                   (P.NO, 4, b"\4"), (P.READONLY, 0, b"")):
            prefix = CilPrefix(op, value)
            i = cil_raw_prefix(prefix, RAW)
            self.assertEqual(i.cil_prefixes(), (prefix,))
            check(i, int(op).to_bytes(2, "big") + payload)
        check(cil_switch([9]), bytes.fromhex("450100000000000000"))
        self.assertEqual(len(seen), 219)

    def test_checked_selectors_and_placement(self):
        for op in (0x02, 0x1f, 0xfe16, 0x45):
            self.assert_status(Status.OPERAND, cil_simple, op)
        self.assert_status(Status.UNSUPPORTED, cil_simple, 0, Profile(Target.X86, 64))
        self.assert_status(Status.RANGE, cil_constant, CilConstant.I4, 1 << 31)
        self.assert_status(Status.RANGE, cil_constant, CilConstant.R4, 1 << 32)
        self.assert_status(Status.RANGE, cil_variable, CilVariable.STARG, 65536)
        self.assert_status(Status.INVALID, cil_token, CilReference.CALL, 0x04000001)
        self.assert_status(Status.OPERAND, cil_simple(0).cil_switch_targets)
        self.assert_status(Status.PROFILE, cil_raw_prefix, CilPrefix(P.TAIL), Profile(Target.CIL, 335))
        with self.assertRaises(OverflowError):
            cil_constant(CilConstant.I8, 1 << 63)
        with self.assertRaises(OverflowError):
            cil_switch([-1])
        direct = cil_branch(CilBranch.BR, 0x10000)
        self.assertEqual((str(direct), direct.flow), ("br.s IL_10000", Flow.BRANCH))
        self.assert_status(Status.RANGE, direct.encode)
        a = Assembler()
        label = a.label()
        a.reference(direct, 0, label)
        a.data(bytes(128))
        a.bind(label)
        a.emit(cil_simple(0x2a))
        self.assert_status(Status.RANGE, a.assemble, branches=BranchPolicy.EXACT)
        placed = a.assemble()
        self.assertTrue(placed.mappings[0].widened)
        self.assertEqual(placed.data[:5], bytes.fromhex("3880000000"))

    def test_prefix_order_edits_and_relocation(self):
        call = cil_token(CilReference.CALLVIRT, 0x06000001)
        constrained = CilPrefix(P.CONSTRAINED, 0x02000001)
        tail = CilPrefix(P.TAIL)
        group = call.with_cil_prefixes(iter([constrained, tail]))
        self.assertEqual(group.cil_prefixes(), (constrained, tail))
        self.assertEqual(group.opcode_offset, 8)
        self.assertEqual(group.encode(), bytes.fromhex("fe1601000002fe146f01000006"))
        self.assertEqual([x.value for x in group.cil_tokens()], [0x02000001, 0x06000001])
        self.assertEqual(group.with_cil_prefixes([]).encode(), call.encode())
        self.assert_status(Status.INVALID, group.with_cil_prefixes, [tail, tail])
        self.assert_status(Status.INVALID, group.with_cil_prefixes, [CilPrefix(P.UNALIGNED, 2)])
        self.assert_status(Status.OPERAND, group.with_cil_prefixes, [CilPrefix(P.TAIL, 3)])
        self.assert_status(Status.RANGE, group.with_cil_prefixes, [CilPrefix(P.NO, 256)])
        self.assert_status(Status.PROFILE, cil_raw_prefix(tail, RAW).with_cil_prefixes, [])
        self.assertEqual(call.cil_prefixes(), ())
        original = bytearray(group.encode())
        decoded = decode(Target.CIL, original, ip=0x100)
        changed = decoded.with_cil_prefixes([tail])
        original[:] = bytes(len(original))
        del decoded
        gc.collect()
        self.assert_status(Status.CONTEXT, changed.replay)
        self.assertEqual(changed.bytes, group.encode())
        self.assertEqual(changed.cil_prefixes(), (tail,))
        self.assertEqual(str(changed), "tail. callvirt 0x06000001")
        result = assemble([Block(0x1000, (changed,))])
        self.assertEqual(result.data, bytes.fromhex("fe146f01000006"))
        self.assertEqual((result.mappings[0].source_len, result.mappings[0].length), (13, 7))

    def test_owned_switch_arms_and_mapped_edits(self):
        targets = [0x1000 + k for k in range(64)]
        i = cil_switch(iter(targets), ip=0x1000)
        targets.clear()
        gc.collect()
        self.assertEqual(i.cil_switch_targets(), tuple(range(0x1000, 0x1040)))
        self.assertEqual(i.advance, 261)
        self.assertEqual(i.encode()[:9], bytes.fromhex("4540000000fbfeffff"))
        self.assertEqual(i.with_cil_switch_targets([]).encode(), b"\x45" + bytes(4))
        self.assert_status(Status.RANGE, i.with_cil_switch_targets, [1 << 35])
        self.assert_status(Status.CONTEXT, i.replay)
        self.assertEqual(cil_switch([0], ip=(1 << 64) - 9).encode(), bytes.fromhex("450100000000000000"))
        table, ret = tuple(Decoder(Target.CIL, bytes.fromhex("4501000000000000002a"), ip=4096))
        edited = table.with_cil_switch_targets([4105, 4105])
        self.assertEqual(table.cil_switch_targets(), (4105,))
        self.assertEqual(edited.cil_switch_targets(), (4105, 4105))
        self.assert_status(Status.CONTEXT, edited.replay)
        moved = assemble([Block(8192, (edited, ret))])
        self.assertEqual(moved.data, bytes.fromhex("450200000000000000000000002a"))
        self.assertEqual((moved.mappings[0].source_len, moved.mappings[0].length), (9, 13))
        self.assertEqual([f.target for f in moved.fixups], [8205, 8205])
        self.assertEqual(decode(Target.CIL, moved.data, ip=8192).cil_switch_targets(), (8205, 8205))
        # A constructed absolute target stays fixed even when it coincides
        # with the source IP of a decoded item that layout moves.
        fresh = cil_switch([4105], ip=4096)
        explicit = assemble([Block(8192, (fresh, ret))])
        self.assertEqual(explicit.fixups[0].target, 4105)
        self.assert_status(Status.CONTEXT, assemble, [Block(8192, (edited.with_cil_switch_targets([4097]), ret))])
