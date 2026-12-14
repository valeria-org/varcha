"""LuaJIT snapshot recovery. All words are inert test data."""
from dataclasses import replace
import unittest

from varcha import (Decoder, JitChunk, JitPatchKind, JitTraceStart, Profile, Status, Target,
                    VarchaError, jit_patch, jit_recover_snapshot)


class JitSnapshots(unittest.TestCase):
    def assert_status(self, expected, fn, *args, **kwargs):
        with self.assertRaises(VarchaError) as err:
            fn(*args, **kwargs)
        self.assertEqual(err.exception.status, expected)

    def test_patches_and_relocation(self):
        for mode, header in ((210, 89), (211, 96)):
            for big in (0, 1):
                runtime = Profile(Target.LUA, mode, big)
                self.assertEqual(jit_patch(runtime, 0x459).header, mode == 210)
                self.assertEqual(jit_patch(runtime, 0x7ffe0050).original, 0x7ffe004f)
                self.assertEqual(jit_patch(runtime, 0x8002004e).kind, JitPatchKind.NUMERIC_SETUP)
                trace = jit_patch(runtime, 0x10757)
                self.assertEqual((trace.trace, trace.kind), (1, JitPatchKind.TRACE))
                self.assertIsNone(trace.original)
                self.assertFalse(trace.header)
                order = "big" if big else "little"

                def pack(*words):
                    return b"".join(w.to_bytes(4, order) for w in words)

                words = [header + 2 + 0x30400, 0x8002004e, 18, 0x20051, 0x10757]
                starts = [JitTraceStart(4, 1, 0x1004b), JitTraceStart(3, 2, 0x7ffe004f),
                          JitTraceStart(0, 3, 0x400 + header)]
                expected = pack(0x8002004d, 18, 0x7ffe004f, 0x1004b)
                data = (b"\x1bLJ\2" + bytes([2 + big, 23, 0, 0, 4, 0, 0, 0, 4])
                        + expected + b"\0")
                p = JitChunk.parse(data).prototype()
                original = bytearray(pack(*words))
                self.assertEqual(jit_recover_snapshot(runtime, original, iter(starts), fr2=False),
                                 expected)
                restored = p.recover_snapshot(runtime, original, starts)
                self.assertEqual(original, pack(*words))
                self.assertEqual(restored, expected)
                self.assertEqual(p.splice(0, 16, restored).data, data)
                self.assert_status(Status.CONTEXT, p.splice, 0, 16, original[4:])
                moved = p.splice(4, 4, pack(18)).prototype()
                self.assertEqual(moved.for_loop(0).exit, 16)
                self.assertEqual(moved.for_loop(12).body, 4)
                self.assertEqual([i.mnemonic for i in Decoder(runtime, restored)],
                                 ["FORI", "MOV", "FORL", "RET0"])
                self.assert_status(Status.CONTEXT, p.recover_snapshot, runtime, original, [])
                self.assert_status(Status.CONTEXT, p.recover_snapshot, runtime, original,
                                   list(reversed(starts)))
                self.assert_status(Status.CONTEXT, p.recover_snapshot, runtime, original,
                                   [replace(starts[0], pc=2), *starts[1:]])
                self.assert_status(Status.CONTEXT, p.recover_snapshot, runtime, original,
                                   [replace(starts[0], word=18), *starts[1:]])
                self.assert_status(Status.CONTEXT, p.recover_snapshot, runtime,
                                   pack(words[0], words[1] - 1, *words[2:]), starts)
                self.assert_status(Status.ALIGNMENT, p.recover_snapshot, runtime, original[:-1], starts)
                with self.assertRaises(OverflowError):
                    p.recover_snapshot(runtime, original, [JitTraceStart(-1, 0, 0)])

    def test_frames_unknowns_and_originals(self):
        p = Profile(Target.LUA, 210)
        self.assert_status(Status.PROFILE, jit_patch, Profile(Target.LUA, 54), 89)
        self.assert_status(Status.UNSUPPORTED, jit_patch, p, 0x1015e)
        self.assert_status(Status.INVALID, jit_patch, p, 255)
        self.assert_status(Status.RANGE, jit_patch, p, 0x157)
        self.assert_status(Status.RANGE, jit_patch, p, 0xffff0157)
        with self.assertRaises(OverflowError):
            jit_patch(p, 1 << 32)
        # ISNEXT, JLOOP covering ITERN, ITERL, RET0.
        words = bytes.fromhex("59060000 48030080 57090500 5203fe7f 4b000100")
        starts = [JitTraceStart(2, 5, 0x3030346)]
        self.assert_status(Status.RANGE, jit_recover_snapshot, p, words, starts, fr2=True)
        recovered = jit_recover_snapshot(p, words, starts, fr2=False)
        self.assertEqual(recovered[4:8], bytes([70, 3, 3, 3]))
        self.assertEqual(recovered[:4], words[4:8])
        # Ordinary iterator despecialization is irreversible.
        plain = bytes.fromhex("59060000 58030080 45030303 5203fe7f 4b000100")
        self.assertEqual(jit_recover_snapshot(p, plain, fr2=False), plain[4:])
        self.assert_status(Status.CONTEXT, jit_recover_snapshot, p, plain, starts, fr2=False)

    def test_pool_and_header_check_requires_prototype(self):
        dump = bytes([27, 76, 74, 2, 10, 15, 2, 0, 8, 0, 0, 0, 2, 18, 0, 0, 0, 75, 0, 1, 0, 0])
        proto = JitChunk.parse(dump).prototype()
        p = Profile(Target.LUA, 211)
        raw = bytes.fromhex("63080000 27000000 4b000100")
        self.assertEqual(jit_recover_snapshot(p, raw, fr2=True), raw[4:])
        self.assert_status(Status.RANGE, proto.recover_snapshot, p, raw)
        raw = bytes.fromhex("63080000 12000000 4b000100")
        self.assertEqual(proto.recover_snapshot(p, raw), proto.code)
        self.assert_status(Status.CONTEXT, proto.recover_snapshot, p, b"\x60" + raw[1:])
        self.assert_status(Status.CONTEXT, proto.recover_snapshot, p, raw[:-4])
