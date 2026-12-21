import struct
import unittest

from varcha import (CilAssembler, CilBranch, CilConstant, CilInst, CilMethod, CilPeImage,
                    CilSignature, CilStack, CilToken, CilTokenKind, CilVariable, Decoder, Flow,
                    Instruction, Operand, Profile, Status, Target, VarchaError,
                    cil_parse_local_signature, decode)


def _minimal_pe32(il: bytes = bytes([0x16, 0x0a, 0x06, 0x26, 0x2a]), init_locals: bool = True) -> bytes:
    strings = b"\x00Test.dll\x00Program\x00Demo\x00Main\x00"
    s_mod, s_prog, s_ns, s_main = 1, 10, 18, 23
    sig_void = b"\x00\x00\x01"
    sig_local = b"\x07\x01\x08"
    blob = b"\x00" + bytes([len(sig_void)]) + sig_void + bytes([len(sig_local)]) + sig_local
    b_void, b_local = 1, 1 + 1 + len(sig_void)

    # Tables: Module (0x00), TypeDef (0x02), MethodDef (0x06), StandAloneSig (0x11).
    valid = (1 << 0x00) | (1 << 0x02) | (1 << 0x06) | (1 << 0x11)
    tables = struct.pack("<IBBBBQ Q", 0, 2, 0, 0, 1, valid, 0)
    tables += struct.pack("<4I", 1, 1, 1, 1)
    # Module: Generation(u16), Name(u16), Mvid(u16), EncId(u16), EncBaseId(u16)
    tables += struct.pack("<5H", 0, s_mod, 1, 0, 0)
    # TypeDef: Flags(u32), Name(u16), Namespace(u16), Extends(u16), FieldList(u16), MethodList(u16)
    tables += struct.pack("<I5H", 0, s_prog, s_ns, 0, 1, 1)
    # MethodDef: RVA(u32), ImplFlags(u16), Flags(u16), Name(u16), Signature(u16), ParamList(u16)
    method_rva = 0x2050
    tables += struct.pack("<I5H", method_rva, 0, 0, s_main, b_void, 1)
    # StandAloneSig: Signature(u16)
    tables += struct.pack("<H", b_local)
    while len(tables) % 4:
        tables += b"\x00"

    us = b"\x00"
    guid = b"\x00" * 16

    def pad4(b: bytes) -> bytes:
        return b + b"\x00" * ((4 - len(b) % 4) % 4)

    streams = [(b"#~\x00\x00", pad4(tables)), (b"#Strings\x00\x00\x00\x00", pad4(strings)),
               (b"#US\x00", pad4(us)), (b"#GUID\x00\x00\x00", pad4(guid)),
               (b"#Blob\x00\x00\x00", pad4(blob))]
    hdr = struct.pack("<IHHII", 0x424a_5342, 1, 1, 0, 12) + b"v4.0.30319\x00\x00" + struct.pack("<HH", 0, len(streams))
    stream_hdr_len = sum(8 + len(name) for name, _ in streams)
    cur = len(hdr) + stream_hdr_len
    body = bytearray()
    meta = bytearray(hdr)
    for name, data in streams:
        meta += struct.pack("<II", cur, len(data)) + name
        body += data
        cur += len(data)
    meta += body

    # Fat method body: 1 local (0x11000001)
    flags = 0x3013 if init_locals else 0x3003
    method = struct.pack("<HHII", flags, 4, len(il), 0x1100_0001) + il
    text_va, text_raw = 0x2000, 0x200
    meta_rva = method_rva + ((len(method) + 3) & ~3)
    text = bytearray((meta_rva - text_va) + len(meta))
    struct.pack_into("<IHHIII", text, 0, 72, 2, 5, meta_rva, len(meta), 1)
    struct.pack_into("<I", text, 20, 0x0600_0001)
    text[method_rva - text_va:method_rva - text_va + len(method)] = method
    text[meta_rva - text_va:meta_rva - text_va + len(meta)] = meta
    raw_size = (len(text) + 0x1ff) & ~0x1ff
    text.extend(b"\x00" * (raw_size - len(text)))

    pe = bytearray(text_raw)
    pe[0:2] = b"MZ"
    struct.pack_into("<I", pe, 0x3c, 0x80)
    pe[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<HH", pe, 0x84, 0x014c, 1)
    struct.pack_into("<H", pe, 0x80 + 20, 0xe0)
    opt = 0x80 + 24
    struct.pack_into("<H", pe, opt, 0x010b)
    struct.pack_into("<I", pe, opt + 92, 16)
    struct.pack_into("<II", pe, opt + 96 + 14 * 8, text_va, 72)
    sec = opt + 0xe0
    pe[sec:sec + 5] = b".text"
    struct.pack_into("<IIII", pe, sec + 8, len(text), text_va, raw_size, text_raw)
    return bytes(pe) + bytes(text)


class CilMetadataTests(unittest.TestCase):
    def test_signature_projection(self):
        for blob, expected in [
            ("000001", CilSignature(0)),
            ("00010808", CilSignature(1, returns_value=True)),
            ("200001", CilSignature(0, has_this=True)),
            ("60010808", CilSignature(1, True, True, True)),
        ]:
            self.assertEqual(CilSignature.parse(bytes.fromhex(blob)), expected)
        for blob in ["", "0000", "00000100", "400001", "070108"]:
            with self.assertRaises(VarchaError):
                CilSignature.parse(bytes.fromhex(blob))

    def test_grouped_tokens_and_context(self):
        def read(text):
            return decode(Target.CIL, bytes.fromhex(text))

        call = read("fe1601000002 6f0100000a")
        self.assertEqual(call.cil_tokens(), (
            CilToken(0x02000001, CilTokenKind.TYPE), CilToken(0x0a000001, CilTokenKind.METHOD)))
        self.assertIsNone(call.cil_effects().pop)
        callee = CilSignature(1, has_this=True)
        for i, pop, push in [(call, 2, 0), (read("2901000011"), 3, 0),
                             (read("7301000006"), 1, 1)]:
            fx = i.cil_effects(callee)
            self.assertEqual((fx.pop, fx.push), (pop, push))
        self.assertEqual(read("2901000011").cil_tokens(),
                         (CilToken(0x11000001, CilTokenKind.SIGNATURE),))
        self.assertIsNone(read("2a").cil_effects().pop)
        self.assertEqual(read("2a").cil_effects(owner=CilSignature(0, returns_value=True)).pop, 1)
        self.assertEqual(read("de00").cil_effects(height=7).pop, 7)
        with self.assertRaises(VarchaError):
            decode(Target.X86, b"\x90").cil_tokens()

    def test_method_stack(self):
        method = CilMethod.parse(bytes.fromhex("22 17 2801000006 26 2a"))
        self.assertEqual(method.tokens(), (CilToken(0x06000001, CilTokenKind.METHOD),))
        owner = CilSignature(0)
        with self.assertRaises(VarchaError) as error:
            method.analyze_stack(owner)
        self.assertEqual(error.exception.status, Status.CONTEXT)
        sig = CilSignature(1, returns_value=True)
        result = method.analyze_stack(owner, {0x06000001: sig})
        self.assertEqual(result, CilStack(1, ((0, 0), (1, 1), (6, 1), (7, 0))))
        self.assertIsNone(result.height(2))
        self.assertEqual(result.height(6), 1)
        self.assertIsNone(result.height(8))
        dead = CilMethod.parse(bytes.fromhex("12 2b01 00 2a"))
        self.assertEqual(dead.tokens(), ())
        self.assertEqual(dead.analyze_stack(owner), CilStack(0, ((0, 0), (3, 0))))
        with self.assertRaises(VarchaError):
            method.analyze_stack(owner, {0x06000001: CilSignature(2, returns_value=True)})

    def test_tokens_after_operand_edits(self):
        instruction = decode(Target.CIL, bytes.fromhex("2801000006"))
        operand = Operand.index(0x06000002)
        for sample in [instruction.with_operand(0, operand),
                       Instruction.build(Target.CIL, 0x28, operand)]:
            self.assertEqual(sample.cil_tokens(), (CilToken(operand.value, CilTokenKind.METHOD),))
            self.assertEqual(sample.cil_effects(CilSignature(1)).pop, 1)
        self.assertEqual(instruction.cil_tokens()[0].value, 0x06000001)

    def test_local_signature_pe_and_assembler(self):
        self.assertEqual(cil_parse_local_signature(bytes.fromhex("0702084508")), 2)
        with self.assertRaises(VarchaError):
            cil_parse_local_signature(bytes.fromhex("000001"))

        pe = CilPeImage.parse(_minimal_pe32())
        methods = pe.methods()
        self.assertEqual(len(methods), 1)
        self.assertEqual((methods[0].token, methods[0].name, methods[0].signature),
                         (0x0600_0001, "Main", b"\x00\x00\x01"))
        self.assertEqual(pe.token_name(CilToken(0x0600_0001, CilTokenKind.METHOD)), "Main")
        self.assertEqual(pe.token_name(CilToken(0x0200_0001, CilTokenKind.TYPE)), "Program")
        method = pe.method(0x0600_0001)
        owner = CilSignature.parse(methods[0].signature)
        self.assertEqual(pe.analyze_method(0x0600_0001), CilStack(1, ((0, 0), (1, 1), (2, 0), (3, 1), (4, 0))))
        with self.assertRaises(VarchaError) as err:
            method.analyze_stack(owner, locals=0)
        self.assertEqual(err.exception.status, Status.RANGE)
        self.assertEqual(method.analyze_stack(owner, locals=1).maximum, 1)
        with self.assertRaises(VarchaError):
            CilPeImage.parse(b"not-a-pe")

        asm = CilAssembler()
        skip = asm.label("skip")
        asm.variable(CilVariable.LDARG, 0)
        asm.branch(CilBranch.BRFALSE, skip)
        for _ in range(130):
            asm.simple(0x00)
        asm.bind(skip)
        asm.constant(CilConstant.I4, 7)
        asm.simple(0x2a)
        built = asm.assemble()
        self.assertEqual(built.data[:2], bytes([0x02, 0x39]))
        self.assertEqual(built.data[-2:], bytes([0x1d, 0x2a]))

    def test_verify_method_and_cil_inst(self):
        pe_init = CilPeImage.parse(_minimal_pe32(init_locals=True))
        self.assertEqual(pe_init.verify_method(0x0600_0001, strict=False).maximum, 1)
        self.assertEqual(pe_init.verify_method(0x0600_0001, strict=True).maximum, 1)

        pe_skip = CilPeImage.parse(_minimal_pe32(init_locals=False))
        self.assertEqual(pe_skip.verify_method(0x0600_0001, strict=False).maximum, 1)
        with self.assertRaises(VarchaError) as err:
            pe_skip.verify_method(0x0600_0001, strict=True)
        self.assertEqual(err.exception.status, Status.INVALID)

        # ldc.i4.1; ldc.r8 1.0; add; pop; ret
        bad_il = bytes([0x17, 0x23]) + struct.pack("<d", 1.0) + bytes([0x58, 0x26, 0x2a])
        pe_bad = CilPeImage.parse(_minimal_pe32(il=bad_il, init_locals=True))
        for strict in (False, True):
            with self.assertRaises(VarchaError) as err:
                pe_bad.verify_method(0x0600_0001, strict=strict)
            self.assertEqual(err.exception.status, Status.INVALID)

        wire = bytes([0xfe, 0x13, 0x4a, 0x45, 0x00, 0x00, 0x00, 0x00])
        dec = Decoder(Target.CIL, wire, 0)
        with self.assertRaises(VarchaError) as err:
            dec.decode_cil()
        self.assertEqual(err.exception.status, Status.UNSUPPORTED)
        self.assertEqual(len(err.exception.partial), 1)
        rec = err.exception.partial[0]
        self.assertIsInstance(rec, CilInst)
        self.assertEqual((rec.ip, rec.len, rec.advance, rec.opcode_offset, rec.code), (0, 3, 3, 2, 0x4a))
        self.assertEqual(rec.flow, Flow.NEXT)
        self.assertEqual(rec.mnemonic, "ldind.i4")
        self.assertEqual(rec.operands, ())
        self.assertEqual(rec.encode(), wire[:3])
        self.assertEqual(rec.format(), "volatile. ldind.i4")
        full = rec.expand(Target.CIL, wire[:3])
        self.assertEqual(full.cil_pack(), rec)
        with self.assertRaises(VarchaError) as err:
            Decoder(Target.X86, b"\x90").decode_cil()
        self.assertEqual(err.exception.status, Status.UNSUPPORTED)
        mono = Profile.named(Target.CIL, "mono900")
        with self.assertRaises(VarchaError) as err:
            rec.expand(mono)
        self.assertEqual(err.exception.status, Status.PROFILE)
