//! Per-form metadata through the public API. The exhaustive round trip of
//! every dialect lives in the crate's unit tests.
#![cfg(feature = "encode")]
use varcha_core::{Profile, State};
use varcha_x86::*;

fn mode(m: u32) -> Profile {
    let mut p = DEFAULT;
    p.mode = m;
    p
}

fn hex(s: &str) -> Vec<u8> {
    let s = s.replace(' ', "");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn info(m: u32, bytes: &str) -> OpInfo {
    let raw = hex(bytes);
    let (i, _) = decode(mode(m), &raw, 0, State::default(), true).unwrap();
    op_info_for(&i).unwrap()
}

#[test]
fn notation() {
    for (m, bytes, opcode, instruction) in [
        (64, "48 8b 03", "o64 8B /r", "MOV r64, r/m64"),
        (64, "8b 03", "o32 8B /r", "MOV r32, r/m32"),
        (32, "66 8b 03", "o16 8B /r", "MOV r16, r/m16"),
        (64, "0f 05", "0F 05", "SYSCALL"),
        (32, "66 0f 58 c1", "66 0F 58 /r", "ADDPD xmm1, xmm2/m128"),
        (32, "d8 c1", "D8 C0+i", "FADD ST(0), ST(i)"),
        (32, "0f 01 c8", "a32 NP 0F 01 C8", "MONITOR"),
        (32, "e3 fe", "a32 o32 E3 cb", "JECXZ rel8"),
        (32, "0f 0f c1 9e", "0F 0F /r 9E", "PFADD mm1, mm2/m64"),
        (64, "83 c0 01", "o32 83 /0 ib", "ADD r/m32, imm8"),
        (
            64,
            "c5 f8 58 c1",
            "VEX.128.0F.WIG 58 /r",
            "VADDPS xmm1, xmm2, xmm3/m128",
        ),
        (
            64,
            "62 f2 7d 48 50 c1",
            "EVEX.512.66.0F38.W0 50 /r",
            "VPDPBUSD zmm1 {k1}{z}, zmm2, zmm3/m512/m32bcst",
        ),
        (
            64,
            "62 f2 7d 49 90 04 0b",
            "EVEX.512.66.0F38.W0 90 /vsib",
            "VPGATHERDD zmm1 {k1}, vm32z",
        ),
        (
            64,
            "8f e8 78 a2 c1 20",
            "XOP.128.X8.W0 A2 /r /is4",
            "VPCMOV xmm1, xmm2, xmm3/m128, xmm4",
        ),
        (
            64,
            "c4 e3 79 4a c1 20",
            "VEX.128.66.0F3A.W0 4A /r /is4",
            "VBLENDVPS xmm1, xmm2, xmm3/m128, xmm4",
        ),
    ] {
        let o = info(m, bytes);
        assert_eq!(o.op_code_string().to_string(), opcode, "{bytes}");
        assert_eq!(o.instruction_string().to_string(), instruction, "{bytes}");
    }
}

#[test]
fn fields() {
    let o = info(64, "62 f2 7d 48 50 c1");
    assert_eq!(
        (o.encoding, o.map, o.prefix, o.opcode, o.w, o.l),
        (
            Encoding::Evex,
            OpcodeMap::Map0F38,
            MandatoryPrefix::P66,
            0x50,
            Some(WBit::W0),
            Some(VectorLength::L512)
        )
    );
    assert_eq!(
        o.operands(),
        [
            OperandKind::Register(RegisterClass::Zmm, Field::Reg),
            OperandKind::Register(RegisterClass::Zmm, Field::Vvvv),
            OperandKind::RegisterOrMemory(RegisterClass::Zmm),
        ]
    );
    assert_eq!((o.memory_bits, o.broadcast_bits, o.modes), (512, 32, 7));
    for flag in [OpFlags::BROADCAST, OpFlags::MASK, OpFlags::ZEROING] {
        assert!(o.flags.contains(flag));
    }
    assert!(!o.flags.contains(OpFlags::ROUNDING));
    // AVX512_VNNI, or AVX10 version 1 or later.
    let cpuid = o.cpuid().unwrap();
    let alternatives: Vec<_> = cpuid.alternatives().map(<[_]>::len).collect();
    assert_eq!(alternatives, [1, 2]);

    let lock = info(64, "f0 01 0b");
    assert!(
        lock.flags
            .contains(OpFlags::LOCK | OpFlags::XACQUIRE | OpFlags::XRELEASE)
    );
    assert_eq!(lock.group, None);
    let rep = info(64, "f3 48 a5");
    assert!(rep.flags.contains(OpFlags::REP));
    assert_eq!(
        (rep.operand_size, rep.w, rep.modes),
        (Some(64), Some(WBit::W1), 4)
    );
    let cr = info(64, "0f 22 c0");
    assert!(cr.flags.contains(OpFlags::PRIVILEGED));
    let jcc = info(32, "0f 84 00 00 00 00");
    assert!(jcc.flags.contains(OpFlags::BND));
    assert_eq!(jcc.operands(), [OperandKind::Relative(32)]);
}

// In APX map 4 EVEX bit 4 is ND, not EVEX.b: an NDD, ZU or paired-stack
// register form keeps L'L = 0 (EVEX.LZ), as the reader requires.
#[test]
fn apx_promoted_length() {
    for (bytes, opcode) in [
        ("62 f4 74 1c 30 da", "EVEX.LZ.MAP4.WIG 30 /r"),
        ("62 f4 74 18 00 da", "EVEX.LZ.MAP4.WIG 00 /r"),
        ("62 f4 7f 18 40 c1", "EVEX.LZ.F2.MAP4.WIG 40 /r"),
        ("62 f4 74 18 8f c2", "EVEX.LZ.MAP4.W0 8F /0"),
    ] {
        let o = info(64, bytes);
        assert_eq!(o.l, Some(VectorLength::L128), "{bytes}");
        assert_eq!(o.op_code_string().to_string(), opcode, "{bytes}");
    }
}

// Every listed form has metadata, including itself among its modes.
#[test]
fn every_default_form() {
    let mut total = 0;
    for (k, m) in [16, 32, 64].into_iter().enumerate() {
        let p = mode(m);
        for code in forms(p) {
            let o = op_info(p, code).unwrap_or_else(|e| panic!("{m} {code} {e:?}"));
            assert_eq!((o.code, o.mode), (code, m as u8));
            assert_ne!(o.modes & (1 << k), 0, "{m} {code} {}", o.mnemonic);
            assert!(!o.op_code_string().to_string().is_empty());
            total += 1;
        }
    }
    assert_eq!(total, 4498 + 4498 + 7862);
}
