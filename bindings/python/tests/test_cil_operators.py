"""Exact CIL spelling, metadata occurrence edits and independent payload lifetimes."""
from dataclasses import FrozenInstanceError
import ctypes as C
import gc
import unittest

import varcha as v
from varcha import _abi as abi
from varcha import _vmabi as vm

O, P = v.Operand, v.CilPrefixKind
STD = v.Profile(v.Target.CIL, 335)
RAW = v.Profile(v.Target.CIL, 335, 1)


class CilOperators(unittest.TestCase):
    def error(self, status, fn, *args, **kwargs):
        with self.assertRaises(v.VarchaError) as err:
            fn(*args, **kwargs)
        self.assertEqual(err.exception.status, status)

    def test_profiles(self):
        names = set()
        for mode, count in zip((335, 612, 900, 1000, 200207, 200403, 200405, 201806, 201809),
                               (0, 31, 34, 35, 7, 12, 15, 31, 30), strict=True):
            grouped = v.cil_operators(v.Profile(v.Target.CIL, mode))
            self.assertEqual(len(grouped), count+219)
            self.assertEqual(sum(not op.standalone for op in grouped), 6)
            self.assertEqual([o.code for o in grouped], sorted(set(o.code for o in grouped)))
            for op in grouped:
                if op.code >> 8 != 0xf0:
                    continue
                names.add(op.mnemonic)
                data = bytes.fromhex("fba23388")[:op.width]
                args = {0: (), 1: (O.imm(251),), 4: (O.index(0x8833a2fb),)}[op.width]
                made = op.select(*args)
                self.assertEqual(made.encode(), op.code.to_bytes(2, "big") + data)
                self.assertEqual(made.cil_tokens(), ())
                self.assertEqual(made.cil_token_sites(), ())
                self.assertEqual(made.effects.reads, int(bool(op.width)))
                self.error(v.Status.OPERAND, made.with_cil_tokens, [0x02000001])
        self.assertEqual(len(names), 43)
        with self.assertRaises(FrozenInstanceError):
            grouped[0].standalone = False
        for mode, name in [(200207, "mono_proc3"), (200403, "mono_proc2"), (200405, "mono_func2")]:
            p = v.Profile(v.Target.CIL, mode)
            self.assertEqual(v.cil_select(p, name, O.imm(7)).encode(), b"\xf0\x01\x07")
            self.error(v.Status.UNSUPPORTED, v.cil_select, STD, name, O.imm(7))
        self.error(v.Status.PROFILE, v.cil_operators, v.Profile(v.Target.CIL, 335, extensions=1))

    def test_exact_width_and_placement(self):
        self.assertEqual(v.cil_select(STD, "ldc.i4", O.signed(1)).encode(), b"\x20\1\0\0\0")
        self.assertEqual(v.cil_select(STD, "ldarg", O.index(1)).encode(), b"\xfe\x09\1\0")
        self.assertEqual(v.cil_select(STD, "br", O.target(17), ip=19).encode(), b"\x38\xf9\xff\xff\xff")
        self.error(v.Status.OPERAND, v.cil_select, STD, "br.s")
        self.error(v.Status.OPERAND, v.cil_select, STD, "br", O.signed(0))
        self.error(v.Status.OPERAND, v.cil_select, STD, "switch", O.raw(b""))
        self.error(v.Status.UNSUPPORTED, v.cil_select, STD, "nop\0")
        self.error(v.Status.PROFILE, v.cil_select, STD, "volatile.")
        self.error(v.Status.RANGE, v.cil_select, RAW, "no.", O.imm(0))
        self.error(v.Status.INVALID, v.cil_select, RAW, "constrained.", O.index(0x06000001))
        self.error(v.Status.INVALID, v.cil_select, STD, "ldfld", O.index(0x02000001))
        self.error(v.Status.RANGE, v.cil_select, STD, "ldarg.s", O.index(256))
        with self.assertRaises(TypeError):
            v.cil_select(STD, "br", 3)
        far = v.cil_select(STD, "leave.s", O.target(512))
        self.error(v.Status.RANGE, far.encode)
        destination = v.cil_select(STD, "ret")
        blocks = [v.Block(0, (far,)), v.Block(512, (destination,))]
        self.error(v.Status.RANGE, v.assemble, blocks, branches=v.BranchPolicy.EXACT)
        placement = v.assemble(blocks)
        self.assertEqual(placement.data, bytes.fromhex("ddfb0100002a"))
        self.assertTrue(placement.mappings[0].widened)
        arms = tuple(40 + (j % 7) for j in range(64))
        switch = v.cil_select(STD, "switch", *map(O.target, arms), ip=300)
        self.assertEqual((switch.advance, switch.cil_switch_targets()), (261, arms))
        self.assertEqual(switch.encode(), v.cil_switch(arms, ip=300).encode())
        self.error(v.Status.RANGE, v.cil_select, STD, "switch", O.target(1 << 40))

    def test_instruction_sites_and_ownership(self):
        wire = bytearray.fromhex("fe14fe16010000026f02000006")
        old = v.decode(STD, wire, ip=24)
        new = old.with_cil_tokens(iter([0x01000005, 0x0a000003]))
        wire.clear()
        del old
        gc.collect()
        self.assertEqual(new.bytes.hex(), "fe14fe16010000026f02000006")
        self.assertEqual(new.encode().hex(), "fe14fe16050000016f0300000a")
        self.assertEqual(new.cil_prefixes(), (v.CilPrefix(P.TAIL), v.CilPrefix(P.CONSTRAINED, 0x01000005)))
        self.assertEqual([(s.offset, s.token.value) for s in new.cil_token_sites()],
                         [(4, 0x01000005), (9, 0x0a000003)])
        self.assertEqual(new.cil_effects(v.CilSignature(1, has_this=True)).reads, 3)
        self.error(v.Status.CONTEXT, new.replay)
        self.error(v.Status.OPERAND, new.with_cil_tokens, [])
        self.error(v.Status.OPERAND, new.with_cil_tokens, [0x01000001])
        self.error(v.Status.INVALID, new.with_cil_tokens, [0x06000002, 0x06000004])
        self.error(v.Status.INVALID, new.with_cil_tokens, [0x02000002, 0x04000004])
        with self.assertRaises(OverflowError):
            new.with_cil_tokens([1 << 32])
        cleared = new.with_cil_prefixes([])
        self.assertEqual(cleared.effects.reads, 1)
        self.assertEqual(cleared.cil_token_sites()[0].offset, 1)
        changed = cleared.with_cil_tokens([0x06000008])
        placed = v.assemble([v.Block(80, (changed,))])
        self.assertEqual(placed.data.hex(), "6f08000006")
        self.assertEqual((placed.mappings[0].source_ip, placed.mappings[0].source_len), (24, 13))

    def test_method_occurrences(self):
        raw = bytes.fromhex("1b3008000d00000001000011 fe16010000026f01000006262a acadae "
                            "81100000 000000000b0b000101000001 "
                            "411c0000 00000000 00000000 0b000000 0b000000 01000000 02000001")
        m = v.CilMethod.parse(raw + b"extra")
        sites = m.token_sites()
        self.assertEqual(m.tokens(), tuple(s.token for s in sites))
        self.assertEqual([s.offset for s in sites], [8, 40, 68, 14, 19])
        vals = [0x11000002, 0x01000003, 0x1b000004, 0x02000005, 0x06000006]
        new = m.replace_tokens(iter(vals))
        expected = bytearray(raw)
        for site, value in zip(sites, vals, strict=True):
            expected[site.offset:site.offset+4] = value.to_bytes(4, "little")
        self.assertEqual(new.data, expected)
        self.assertEqual(m.data, raw)
        self.assertEqual(new.replace_tokens(t.value for t in m.tokens()), m)
        self.error(v.Status.OPERAND, m.replace_tokens, vals[:-1])
        self.error(v.Status.OPERAND, m.replace_tokens, vals+[7])
        for j in range(len(vals)):
            bad = list(vals)
            bad[j] = 0x04000009
            self.error(v.Status.INVALID, m.replace_tokens, bad)
        tiny = v.CilMethod.parse(bytes.fromhex("22 17 2801000006 26 2a"))
        remapped = tiny.replace_tokens([0x06000002])
        self.error(v.Status.CONTEXT, remapped.analyze_stack, v.CilSignature(0),
                   {0x06000001: v.CilSignature(1, returns_value=True)})
        self.assertEqual(remapped.analyze_stack(v.CilSignature(0), {
            0x06000002: v.CilSignature(1, returns_value=True)}).maximum, 1)

    def test_raw_abi_capacity(self):
        owner = abi.Buffers()
        values = (abi.U32 * 1)(0x06000008)
        method = vm.span(b"\x1a\x28\1\0\0\6\x2a", owner)
        buf = (abi.U8 * 7)(*[91]*7)
        n = abi.Size()
        fn = abi.lib().va_cil_method_replace_tokens
        self.assertEqual(fn(STD._raw(), method, values, 1, buf, 6, n), v.Status.CAPACITY)
        self.assertEqual((n.value, bytes(buf)), (7, b"["*7))
        values[0] = 0
        self.assertEqual(fn(STD._raw(), method, values, 1, buf, 0, n), v.Status.INVALID)
        self.assertEqual(fn(STD._raw(), method, None, 1, buf, 7, n), v.Status.ARGUMENT)
        name = abi.Name(owner.address(b"switch"), 6)
        args = (abi.Operand * 1)(O.target(19)._raw(owner))
        item = abi.Instruction(size=C.sizeof(abi.Instruction), code=99)
        fn = abi.lib().va_cil_select
        self.assertEqual(fn(STD._raw(), name, 12, args, 1, buf, 3, n, item), v.Status.CAPACITY)
        self.assertEqual((item.code, n.value, bytes(buf)), (99, 4, b"["*7))
        self.assertEqual(fn(STD._raw(), name, 12, args, 1, buf, 4, n, item), v.Status.OK)
        self.assertEqual(item.operands[0].data, C.addressof(buf))
