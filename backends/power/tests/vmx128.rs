//! Microsoft Xenon (Xbox 360) VMX128 end-to-end verification across all 91 forms.

use std::path::Path;
use varcha_core::{Error, Operand};
use varcha_power::{VR, VR_HIGH, vector, vmx128};
#[cfg(all(feature = "format", feature = "encode", feature = "asm"))]
use {
    std::collections::BTreeSet,
    varcha_core::{Memory, Profile, State, Syntax, Target},
    varcha_power::{
        CR6, CompactDecoder, Inst, LITTLE_ENDIAN, POWER8, POWER9, POWER10, PPC32, PPC64, READ_VSCR,
        RECORD, VLE, VMX, VMX128, VSX, WRITE_VSCR, XENON, ZERO_BASE, check_profile, decode, encode,
        encode_inst, exact, format, format_inst, integer, select,
    },
};

#[cfg(all(feature = "format", feature = "encode", feature = "asm"))]
const VSCR_SAT: u32 = 1;
#[cfg(all(feature = "format", feature = "encode", feature = "asm"))]
const VSCR_NJ: u32 = 1 << 16;

#[derive(Clone, Copy)]
enum Kind {
    V3,
    TiedD,
    TiedC,
    BU5,
    B,
    Addr,
    Mem32,
    Mem128,
    Mem128V32,
    Vsldoi,
    Vperm,
    Vpermwi,
    Vspltisw,
    Vpkd3d,
    Vrlimi,
    Dcbz128,
}

const EXPECTED: &[(u32, u32, &str, Kind, u8)] = &[
    // flag bits: 1 = SAT, 2 = FLOAT, 4 = REC, 8 = STORE
    // Primary 4 (17)
    (0x1000_0010, 0xfc00_0010, "vsldoi128", Kind::Vsldoi, 0),
    (0x1000_0003, 0xfc00_07f3, "lvsl128", Kind::Addr, 0),
    (0x1000_0043, 0xfc00_07f3, "lvsr128", Kind::Addr, 0),
    (0x1000_0083, 0xfc00_07f3, "lvewx128", Kind::Mem32, 0),
    (0x1000_0183, 0xfc00_07f3, "stvewx128", Kind::Mem32, 8),
    (0x1000_00c3, 0xfc00_07f3, "lvx128", Kind::Mem128, 0),
    (0x1000_01c3, 0xfc00_07f3, "stvx128", Kind::Mem128, 8),
    (0x1000_02c3, 0xfc00_07f3, "lvxl128", Kind::Mem128, 0),
    (0x1000_03c3, 0xfc00_07f3, "stvxl128", Kind::Mem128, 8),
    (0x1000_0403, 0xfc00_07f3, "lvlx128", Kind::Mem128, 0),
    (0x1000_0443, 0xfc00_07f3, "lvrx128", Kind::Mem128, 0),
    (0x1000_0503, 0xfc00_07f3, "stvlx128", Kind::Mem128, 8),
    (0x1000_0543, 0xfc00_07f3, "stvrx128", Kind::Mem128, 8),
    (0x1000_0603, 0xfc00_07f3, "lvlxl128", Kind::Mem128, 0),
    (0x1000_0643, 0xfc00_07f3, "lvrxl128", Kind::Mem128, 0),
    (0x1000_0703, 0xfc00_07f3, "stvlxl128", Kind::Mem128, 8),
    (0x1000_0743, 0xfc00_07f3, "stvrxl128", Kind::Mem128, 8),
    // Primary 5 (25)
    (0x1400_0000, 0xfc00_0210, "vperm128", Kind::Vperm, 0),
    (0x1400_0010, 0xfc00_03d0, "vaddfp128", Kind::V3, 2),
    (0x1400_0050, 0xfc00_03d0, "vsubfp128", Kind::V3, 2),
    (0x1400_0090, 0xfc00_03d0, "vmulfp128", Kind::V3, 2),
    (0x1400_00d0, 0xfc00_03d0, "vmaddfp128", Kind::TiedD, 2),
    (0x1400_0110, 0xfc00_03d0, "vmaddcfp128", Kind::TiedC, 2),
    (0x1400_0150, 0xfc00_03d0, "vnmsubfp128", Kind::TiedD, 2),
    (0x1400_0190, 0xfc00_03d0, "vmsum3fp128", Kind::V3, 2),
    (0x1400_01d0, 0xfc00_03d0, "vmsum4fp128", Kind::V3, 2),
    (0x1400_0200, 0xfc00_03d0, "vpkshss128", Kind::V3, 1),
    (0x1400_0210, 0xfc00_03d0, "vand128", Kind::V3, 0),
    (0x1400_0240, 0xfc00_03d0, "vpkshus128", Kind::V3, 1),
    (0x1400_0250, 0xfc00_03d0, "vandc128", Kind::V3, 0),
    (0x1400_0280, 0xfc00_03d0, "vpkswss128", Kind::V3, 1),
    (0x1400_0290, 0xfc00_03d0, "vnor128", Kind::V3, 0),
    (0x1400_02c0, 0xfc00_03d0, "vpkswus128", Kind::V3, 1),
    (0x1400_02d0, 0xfc00_03d0, "vor128", Kind::V3, 0),
    (0x1400_0300, 0xfc00_03d0, "vpkuhum128", Kind::V3, 0),
    (0x1400_0310, 0xfc00_03d0, "vxor128", Kind::V3, 0),
    (0x1400_0340, 0xfc00_03d0, "vpkuhus128", Kind::V3, 1),
    (0x1400_0350, 0xfc00_03d0, "vsel128", Kind::TiedD, 0),
    (0x1400_0380, 0xfc00_03d0, "vpkuwum128", Kind::V3, 0),
    (0x1400_0390, 0xfc00_03d0, "vslo128", Kind::V3, 0),
    (0x1400_03c0, 0xfc00_03d0, "vpkuwus128", Kind::V3, 1),
    (0x1400_03d0, 0xfc00_03d0, "vsro128", Kind::V3, 0),
    // Primary 6 (40)
    (0x1800_0000, 0xfc00_03d0, "vcmpeqfp128", Kind::V3, 2),
    (0x1800_0040, 0xfc00_03d0, "vcmpeqfp128.", Kind::V3, 6),
    (0x1800_0050, 0xfc00_03d0, "vrlw128", Kind::V3, 0),
    (0x1800_0080, 0xfc00_03d0, "vcmpgefp128", Kind::V3, 2),
    (0x1800_00c0, 0xfc00_03d0, "vcmpgefp128.", Kind::V3, 6),
    (0x1800_00d0, 0xfc00_03d0, "vslw128", Kind::V3, 0),
    (0x1800_0100, 0xfc00_03d0, "vcmpgtfp128", Kind::V3, 2),
    (0x1800_0140, 0xfc00_03d0, "vcmpgtfp128.", Kind::V3, 6),
    (0x1800_0150, 0xfc00_03d0, "vsraw128", Kind::V3, 0),
    (0x1800_0180, 0xfc00_03d0, "vcmpbfp128", Kind::V3, 2),
    (0x1800_01c0, 0xfc00_03d0, "vcmpbfp128.", Kind::V3, 6),
    (0x1800_01d0, 0xfc00_03d0, "vsrw128", Kind::V3, 0),
    (0x1800_0200, 0xfc00_03d0, "vcmpequw128", Kind::V3, 0),
    (0x1800_0210, 0xfc00_0630, "vpermwi128", Kind::Vpermwi, 0),
    (0x1800_0230, 0xfc00_07f0, "vcfpsxws128", Kind::BU5, 3),
    (0x1800_0240, 0xfc00_03d0, "vcmpequw128.", Kind::V3, 4),
    (0x1800_0270, 0xfc00_07f0, "vcfpuxws128", Kind::BU5, 3),
    (0x1800_0280, 0xfc00_03d0, "vmaxfp128", Kind::V3, 2),
    (0x1800_02b0, 0xfc00_07f0, "vcsxwfp128", Kind::BU5, 2),
    (0x1800_02c0, 0xfc00_03d0, "vminfp128", Kind::V3, 2),
    (0x1800_02f0, 0xfc00_07f0, "vcuxwfp128", Kind::BU5, 2),
    (0x1800_0300, 0xfc00_03d0, "vmrghw128", Kind::V3, 0),
    (0x1800_0330, 0xfc1f_07f0, "vrfim128", Kind::B, 2),
    (0x1800_0340, 0xfc00_03d0, "vmrglw128", Kind::V3, 0),
    (0x1800_0370, 0xfc1f_07f0, "vrfin128", Kind::B, 2),
    (0x1800_0380, 0xfc1f_07f0, "vupkhsb128", Kind::B, 0),
    (0x1800_03b0, 0xfc1f_07f0, "vrfip128", Kind::B, 2),
    (0x1800_03c0, 0xfc1f_07f0, "vupklsb128", Kind::B, 0),
    (0x1800_03f0, 0xfc1f_07f0, "vrfiz128", Kind::B, 2),
    (0x1800_0610, 0xfc00_0730, "vpkd3d128", Kind::Vpkd3d, 2),
    (0x1800_0630, 0xfc1f_07f0, "vrefp128", Kind::B, 2),
    (0x1800_0670, 0xfc1f_07f0, "vrsqrtefp128", Kind::B, 2),
    (0x1800_06b0, 0xfc1f_07f0, "vexptefp128", Kind::B, 2),
    (0x1800_06f0, 0xfc1f_07f0, "vlogefp128", Kind::B, 2),
    (0x1800_0710, 0xfc00_0730, "vrlimi128", Kind::Vrlimi, 0),
    (0x1800_0730, 0xfc00_07f0, "vspltw128", Kind::BU5, 0),
    (0x1800_0770, 0xfc00_fff3, "vspltisw128", Kind::Vspltisw, 0),
    (0x1800_07a0, 0xfc1f_07f0, "vupkhsh128", Kind::B, 0),
    (0x1800_07e0, 0xfc1f_07f0, "vupklsh128", Kind::B, 0),
    (0x1800_07f0, 0xfc00_07f0, "vupkd3d128", Kind::BU5, 0),
    // Primary 31 (9)
    (0x7c00_040e, 0xfc00_07ff, "lvlx", Kind::Mem128V32, 0),
    (0x7c00_044e, 0xfc00_07ff, "lvrx", Kind::Mem128V32, 0),
    (0x7c00_050e, 0xfc00_07ff, "stvlx", Kind::Mem128V32, 8),
    (0x7c00_054e, 0xfc00_07ff, "stvrx", Kind::Mem128V32, 8),
    (0x7c00_060e, 0xfc00_07ff, "lvlxl", Kind::Mem128V32, 0),
    (0x7c00_064e, 0xfc00_07ff, "lvrxl", Kind::Mem128V32, 0),
    (0x7c00_070e, 0xfc00_07ff, "stvlxl", Kind::Mem128V32, 8),
    (0x7c00_074e, 0xfc00_07ff, "stvrxl", Kind::Mem128V32, 8),
    (0x7c20_07ec, 0xffe0_07ff, "dcbz128", Kind::Dcbz128, 0),
];

#[cfg(all(feature = "format", feature = "encode", feature = "asm"))]
fn enc_d(vd: u8) -> u32 {
    let n = u32::from(vd);
    ((n & 0x1f) << 21) | ((n & 0x60) >> 3)
}
#[cfg(all(feature = "format", feature = "encode", feature = "asm"))]
fn enc_a(va: u8) -> u32 {
    let n = u32::from(va);
    ((n & 0x1f) << 16) | (n & 0x20) | ((n & 0x40) << 4)
}
#[cfg(all(feature = "format", feature = "encode", feature = "asm"))]
fn enc_b(vb: u8) -> u32 {
    let n = u32::from(vb);
    ((n & 0x1f) << 11) | ((n & 0x60) >> 5)
}
#[cfg(all(feature = "format", feature = "encode", feature = "asm"))]
fn mem(base: u16, index: u16, width: u16) -> Operand<'static> {
    Operand::Mem(Memory {
        base,
        index,
        scale: 1,
        width,
        ..Memory::default()
    })
}

#[cfg(all(feature = "format", feature = "encode", feature = "asm"))]
fn sample_for(code: u32, kind: Kind, vd: u8, va: u8, vb: u8) -> (u32, Vec<Operand<'static>>) {
    let v = |n: u8| vmx128::vr(n).unwrap();
    match kind {
        Kind::V3 => (
            code | enc_d(vd) | enc_a(va) | enc_b(vb),
            vec![v(vd), v(va), v(vb)],
        ),
        Kind::TiedD => (
            code | enc_d(vd) | enc_a(va) | enc_b(vb),
            vec![v(vd), v(va), v(vb), v(vd)],
        ),
        Kind::TiedC => (
            code | enc_d(vd) | enc_a(va) | enc_b(vb),
            vec![v(vd), v(va), v(vd), v(vb)],
        ),
        Kind::BU5 => {
            let imm = 19u32;
            (
                code | enc_d(vd) | enc_b(vb) | (imm << 16),
                vec![v(vd), v(vb), Operand::Imm(imm.into())],
            )
        }
        Kind::B => (code | enc_d(vd) | enc_b(vb), vec![v(vd), v(vb)]),
        Kind::Addr => (
            code | enc_d(vd) | (3 << 16) | (5 << 11),
            vec![v(vd), Operand::Reg(3), Operand::Reg(5)],
        ),
        Kind::Mem32 => (
            code | enc_d(vd) | (3 << 16) | (5 << 11),
            vec![v(vd), mem(3, 5, 32)],
        ),
        Kind::Mem128 => (
            code | enc_d(vd) | (3 << 16) | (5 << 11),
            vec![v(vd), mem(3, 5, 128)],
        ),
        Kind::Mem128V32 => {
            let vt = vd & 31;
            (
                code | (u32::from(vt) << 21) | (3 << 16) | (5 << 11),
                vec![Operand::Reg(VR + u16::from(vt)), mem(3, 5, 128)],
            )
        }
        Kind::Vsldoi => (
            code | enc_d(vd) | enc_a(va) | enc_b(vb) | (13 << 6),
            vec![v(vd), v(va), v(vb), Operand::Imm(13)],
        ),
        Kind::Vperm => {
            let vc = vd & 7;
            (
                code | enc_d(vd) | enc_a(va) | enc_b(vb) | (u32::from(vc) << 6),
                vec![v(vd), v(va), v(vb), Operand::Reg(VR + u16::from(vc))],
            )
        }
        Kind::Vpermwi => {
            let imm = 0b1011_0101u32;
            (
                code | enc_d(vd) | enc_b(vb) | ((imm & 0x1f) << 16) | ((imm & 0xe0) << 1),
                vec![v(vd), v(vb), Operand::Imm(imm.into())],
            )
        }
        Kind::Vspltisw => {
            let sim = -11i64;
            (
                code | enc_d(vd) | (((sim as u32) & 0x1f) << 16),
                vec![v(vd), Operand::Signed(sim)],
            )
        }
        Kind::Vpkd3d => (
            code | enc_d(vd) | enc_b(vb) | (5 << 18) | (2 << 16) | (3 << 6),
            vec![
                v(vd),
                v(vb),
                Operand::Imm(5),
                Operand::Imm(2),
                Operand::Imm(3),
            ],
        ),
        Kind::Vrlimi => (
            code | enc_d(vd) | enc_b(vb) | (27 << 16) | (2 << 6),
            vec![v(vd), v(vb), Operand::Imm(27), Operand::Imm(2)],
        ),
        Kind::Dcbz128 => ((code | (3 << 16) | (5 << 11)), vec![mem(3, 5, 1024)]),
    }
}

#[test]
fn register_banks_and_helpers() {
    assert_eq!(VR_HIGH, 200);
    for n in 0..32u8 {
        assert_eq!(vmx128::vr(n), Ok(Operand::Reg(VR + u16::from(n))));
        assert_eq!(vmx128::vr_index(VR + u16::from(n)), Some(n));
    }
    for n in 32..128u8 {
        assert_eq!(vmx128::vr(n), Ok(Operand::Reg(VR_HIGH + u16::from(n - 32))));
        assert_eq!(vmx128::vr_index(VR_HIGH + u16::from(n - 32)), Some(n));
    }
    assert_eq!(vmx128::vr(128), Err(Error::Operand));
    assert_eq!(vmx128::vr_index(128), None);
    assert_eq!(vmx128::vr_index(296), None);
    assert_eq!(vector::vr(32), Err(Error::Operand));
}

#[cfg(all(feature = "format", feature = "encode", feature = "asm"))]
#[test]
fn all_91_forms_round_trip_across_all_banks_and_profiles() {
    assert_eq!(EXPECTED.len(), 91);
    let actual: Vec<_> = vmx128::forms().collect();
    assert_eq!(actual.len(), 91);

    let mut seen = BTreeSet::new();
    for (idx, &(code, mask, name, kind, flags)) in EXPECTED.iter().enumerate() {
        assert_eq!(actual[idx].code(), code);
        assert_eq!(actual[idx].mnemonic(), name);
        assert!(seen.insert(code));
        assert_eq!(vmx128::Op::from_code(code).unwrap().mnemonic(), name);
        assert_eq!(vmx128::Op::select(name).unwrap().code(), code);

        // Pairwise disjointness check.
        for &(c2, m2, n2, _, _) in &EXPECTED[idx + 1..] {
            let common = mask & m2;
            assert_ne!(code & common, c2 & common, "collision {name} vs {n2}");
        }

        // Exercise all 4 register banks across BE/LE and PPC32/PPC64.
        for (p, banks) in [
            (
                XENON,
                [
                    (0u8, 31u8, 63u8),
                    (32, 64, 96),
                    (63, 95, 127),
                    (127, 96, 33),
                ],
            ),
            (
                PPC32.with_options(VMX128 | LITTLE_ENDIAN),
                [(100, 65, 34), (1, 2, 3), (45, 78, 111), (127, 126, 125)],
            ),
        ] {
            let cd = CompactDecoder::new(p).unwrap();
            for (vd, va, vb) in banks {
                let (word, want_ops) = sample_for(code, kind, vd, va, vb);
                let raw = if p.options & LITTLE_ENDIAN != 0 {
                    word.to_le_bytes()
                } else {
                    word.to_be_bytes()
                };
                let ip = 0x1000u64;
                let (i, _) = decode(p, &raw, ip, State::default(), true).unwrap();
                assert_eq!(i.code, code, "{name}");
                assert_eq!(i.mnemonic, name, "{name}");
                assert_eq!(
                    i.operands(),
                    want_ops.as_slice(),
                    "{name} word={word:#010x}"
                );
                assert!(i.available, "{name}");

                let enc_info = vmx128::encoding(&i).unwrap();
                assert_eq!(enc_info.fixed_mask, mask, "{name}");
                assert_eq!(enc_info.fixed_bits, code, "{name}");

                // Modifiers and effects.
                assert_eq!(i.modifiers & RECORD != 0, flags & 4 != 0, "{name}");
                if flags & 4 != 0 {
                    assert_eq!(i.effects.written, CR6, "{name}");
                }
                if flags & 1 != 0 {
                    assert_ne!(i.modifiers & READ_VSCR, 0, "{name}");
                    assert_ne!(i.modifiers & WRITE_VSCR, 0, "{name}");
                } else if flags & 2 != 0 {
                    assert_ne!(i.modifiers & READ_VSCR, 0, "{name}");
                    assert_eq!(i.modifiers & WRITE_VSCR, 0, "{name}");
                } else {
                    assert_eq!(i.modifiers & (READ_VSCR | WRITE_VSCR), 0, "{name}");
                }

                if matches!(kind, Kind::Dcbz128) {
                    assert_eq!(vmx128::effects(&i), None);
                    let ie = integer::effects(&i).unwrap();
                    assert_eq!(ie.gpr_read, (1 << 3) | (1 << 5));
                    assert_eq!(ie.gpr_written, 0);
                    assert_eq!(i.effects.reads, 0);
                    assert_eq!(i.effects.writes, 1);
                } else {
                    assert_eq!(integer::effects(&i), None, "{name}");
                    let ve = vmx128::effects(&i).unwrap();
                    if flags & 1 != 0 {
                        assert_ne!(ve.vscr_read & VSCR_SAT, 0);
                        assert_ne!(ve.vscr_written & VSCR_SAT, 0);
                    }
                    if flags & 2 != 0 {
                        assert_ne!(ve.vscr_read & VSCR_NJ, 0);
                    }
                    if flags & 8 != 0 {
                        assert_eq!(ve.vr_written, 0, "{name}");
                        assert_ne!(ve.vr_read, 0, "{name}");
                    }
                    if matches!(
                        kind,
                        Kind::TiedD | Kind::TiedC | Kind::Vpkd3d | Kind::Vrlimi
                    ) {
                        assert_eq!(ve.vr_written, 1u128 << vd, "{name}");
                        assert_ne!(ve.vr_read & (1u128 << vd), 0, "{name}");
                    }
                }

                // CompactDecoder, Inst, format, encode, exact, select round-trips.
                let (sum, _) = cd.scan(&raw, ip, State::default(), 7, true).unwrap();
                assert_eq!(sum.code, code, "scan {name}");
                let (view, _) = cd.read(&raw, ip, State::default(), true).unwrap();
                assert_eq!(view.expand(), i, "view {name}");
                let inst = cd.decode_inst(&raw, ip, true).unwrap();
                assert_eq!(inst.code(), code, "inst {name}");
                let bits = inst.to_bits();
                assert_eq!(Inst::from_bits(bits), Some(inst), "from_bits {name}");
                assert_eq!(Inst::from_instruction(&i).unwrap(), inst);

                let mut f_full = String::new();
                let mut f_inst = String::new();
                format(&i, Syntax::Default, &mut f_full).unwrap();
                format_inst(&inst, &mut f_inst).unwrap();
                assert_eq!(f_full, f_inst, "format mismatch {name}");

                let mut out = [0u8; 8];
                assert_eq!(encode(&i, ip, &mut out).unwrap(), 4, "encode {name}");
                assert_eq!(&out[..4], &raw, "encode bytes {name}");
                assert_eq!(encode_inst(&inst, ip, &mut out).unwrap(), 4);
                assert_eq!(&out[..4], &raw, "encode_inst bytes {name}");
                assert_eq!(exact(&i).unwrap().operands(), want_ops.as_slice());

                let sel = select(p, ip, name, &want_ops).unwrap();
                assert_eq!(sel.code, code, "select {name}");
                assert_eq!(sel.operands(), want_ops.as_slice(), "select ops {name}");
            }
        }
    }
}

#[cfg(all(feature = "format", feature = "encode", feature = "asm"))]
#[test]
fn aliases_zero_base_classic_vmx_coexistence_and_negative_checks() {
    // 3-operand shorthand for the 4 tied forms.
    let v = |n: u8| vmx128::vr(n).unwrap();
    for (name, expect) in [
        ("vmaddfp128", "vmaddfp128 v100, v65, v34, v100"),
        ("vmaddcfp128", "vmaddcfp128 v100, v65, v100, v34"),
        ("vnmsubfp128", "vnmsubfp128 v100, v65, v34, v100"),
        ("vsel128", "vsel128 v100, v65, v34, v100"),
    ] {
        let sel = select(XENON, 0x1000, name, &[v(100), v(65), v(34)]).unwrap();
        let mut text = String::new();
        format(&sel, Syntax::Default, &mut text).unwrap();
        assert_eq!(text, expect);
    }
    // vmr128 / vnot128 convenience aliases emit canonical vor128 / vnor128.
    let mr = select(XENON, 0x1000, "vmr128", &[v(80), v(40)]).unwrap();
    let mut text = String::new();
    format(&mr, Syntax::Default, &mut text).unwrap();
    assert_eq!(text, "vor128 v80, v40, v40");
    let not = select(XENON, 0x1000, "vnot128", &[v(80), v(40)]).unwrap();
    text.clear();
    format(&not, Syntax::Default, &mut text).unwrap();
    assert_eq!(text, "vnor128 v80, v40, v40");

    // ZERO_BASE on lvsl128, lvsr128, lvx128, and dcbz128 when RA == 0.
    let lvsl0 = select(
        XENON,
        0x1000,
        "lvsl128",
        &[v(64), Operand::Reg(0), Operand::Reg(5)],
    )
    .unwrap();
    assert_ne!(lvsl0.modifiers & ZERO_BASE, 0);
    assert_eq!(vmx128::effects(&lvsl0).unwrap().gpr_read, 1 << 5);
    let dcbz0 = select(XENON, 0x1000, "dcbz128", &[mem(0, 7, 1024)]).unwrap();
    assert_ne!(dcbz0.modifiers & ZERO_BASE, 0);
    assert_eq!(integer::effects(&dcbz0).unwrap().gpr_read, 1 << 7);

    // Classic 32-register AltiVec coexists on XENON and reports via vmx128::effects.
    let vaddfp_raw = 0x1022_180au32.to_be_bytes();
    let vaddfp = decode(XENON, &vaddfp_raw, 0x1000, State::default(), true)
        .unwrap()
        .0;
    assert_eq!(vaddfp.mnemonic, "vaddfp");
    let ve = vmx128::effects(&vaddfp).unwrap();
    assert_eq!(ve.vr_written, 1u128 << 1);
    assert_eq!(ve.vr_read, (1u128 << 2) | (1u128 << 3));

    // Incompatible profiles rejected.
    for bad in [VSX, POWER8, POWER9, POWER10, VLE] {
        assert_eq!(
            check_profile(PPC64.with_options(VMX128 | bad)),
            Err(Error::Profile)
        );
        assert_eq!(
            check_profile(PPC32.with_options(VMX128 | bad)),
            Err(Error::Profile)
        );
    }
    assert_eq!(check_profile(PPC32.with_options(VMX128)), Ok(()));
    assert_eq!(check_profile(PPC32.with_options(VMX128 | VMX)), Ok(()));

    // Gated off without VMX128.
    let vadd128 = 0x1400_0010u32.to_be_bytes();
    assert_eq!(
        decode(PPC64, &vadd128, 0x1000, State::default(), true).unwrap_err(),
        Error::Unsupported
    );
    assert_eq!(
        decode(
            PPC64.with_options(VMX),
            &vadd128,
            0x1000,
            State::default(),
            true
        )
        .unwrap_err(),
        Error::Unsupported
    );
    let lxvp_or_cmpeq = 0x1800_0000u32.to_be_bytes();
    assert_eq!(
        decode(
            PPC64.with_options(POWER10),
            &lxvp_or_cmpeq,
            0x1000,
            State::default(),
            true
        )
        .unwrap()
        .0
        .mnemonic,
        "lxvp"
    );
    assert_eq!(
        select(PPC64, 0x1000, "vaddfp128", &[v(1), v(2), v(3)]).unwrap_err(),
        Error::Profile
    );
    assert_eq!(
        select(
            PPC32.with_options(VLE),
            0x1000,
            "vaddfp128",
            &[v(1), v(2), v(3)]
        )
        .unwrap_err(),
        Error::Profile
    );

    // Invalid operands & reserved bits.
    assert_eq!(
        select(XENON, 0x1000, "vperm128", &[v(1), v(2), v(3), v(8)]).unwrap_err(),
        Error::Operand
    );
    assert_eq!(
        select(XENON, 0x1000, "vmaddfp128", &[v(1), v(2), v(3), v(4)]).unwrap_err(),
        Error::Operand
    );
    assert_eq!(
        select(XENON, 0x1000, "vmaddcfp128", &[v(1), v(2), v(3), v(4)]).unwrap_err(),
        Error::Operand
    );
    for invalid_word in [
        0x1801_0330u32, // vrfim128 with VA != 0
        0x1801_07a0,    // vupkhsh128 with VA != 0
        0x1800_0f70,    // vspltisw128 with VB128 != 0
        0x7c00_040f,    // lvlx with Rc = 1
    ] {
        assert_eq!(
            decode(
                XENON,
                &invalid_word.to_be_bytes(),
                0x1000,
                State::default(),
                true
            )
            .unwrap_err(),
            Error::Invalid,
            "word={invalid_word:#010x}"
        );
    }
    // Check Profile alignment: non-VMX128 target
    assert_eq!(
        check_profile(Profile::new(Target::X86, 64)),
        Err(Error::Unsupported)
    );
}

#[test]
fn cross_check_saved_xenia_xml_if_present() {
    let xml_path = Path::new("/home/claude/projects/refs/xenon-vmx128/xenia-ppc-instructions.xml");
    if !xml_path.exists() {
        return;
    }
    let text = std::fs::read_to_string(xml_path).unwrap();
    let mut matched = 0usize;
    for &(code, _, name, _, _) in EXPECTED {
        let needle = format!("mnem=\"{name}\"");
        let needle_x = if let Some(stem) = name.strip_suffix('.') {
            format!("mnem=\"{stem}x\"")
        } else {
            format!("mnem=\"{name}x\"")
        };
        if let Some(pos) = text.find(&needle).or_else(|| text.find(&needle_x)) {
            let line = &text[pos..text[pos..].find('>').map(|n| pos + n).unwrap_or(text.len())];
            if let Some(op_pos) = line.find("opcode=\"") {
                let hex = &line[op_pos + 8..op_pos + 16];
                let parsed = u32::from_str_radix(hex, 16).unwrap();
                assert_eq!(parsed, code, "Xenia XML mismatch for {name}");
                matched += 1;
            }
        }
    }
    assert!(
        matched >= 84,
        "expected at least 84 Xenia XML matches, got {matched}"
    );
}
