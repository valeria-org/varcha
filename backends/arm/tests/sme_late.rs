//! Handwritten MC examples checked independently of the optional LLVM sweeps.
#[cfg(not(feature = "wip-arm32"))]
include!("common/rejected_profiles.rs");

use varcha_arm::{
    sme::{self, Orientation, SM, ZA_ENABLED},
    *,
};
use varcha_core::{
    Error,
    Operand::{Imm, Reg},
    Profile, State,
};

const P: Profile = A64
    .with_options(SME2 | FP8 | FAMINMAX)
    .with_extensions(ext::SME2P3 | ext::SME_LUTV2 | ext::SME_F8F16);

fn inspect(word: u32, asm: &str) -> sme::Info {
    let bytes = word.to_le_bytes();
    let (i, state) = decode(P, &bytes, 0, State::default(), true).unwrap();
    assert_eq!(state, State::default());
    assert_eq!(i.mnemonic, asm.split_once(' ').unwrap().0);
    assert_eq!(check_move(&i), Ok(()));
    assert!(i.available);
    let meta = sme::info(&i).unwrap();
    assert_eq!(meta.feature & SME2, SME2);
    assert_eq!(meta.transition(0), Err(Error::Context));
    assert_eq!(
        meta.transition(SM | ZA_ENABLED).unwrap().state,
        SM | ZA_ENABLED
    );
    #[cfg(feature = "format")]
    {
        let mut text = String::new();
        format(&i, Default::default(), &mut text).unwrap();
        assert_eq!(text, asm);
    }
    #[cfg(feature = "encode")]
    {
        let mut out = [0; 4];
        assert_eq!(encode(&i, 0x4000, &mut out), Ok(4));
        assert_eq!(out, bytes);
    }
    meta
}

#[test]
fn profile_boundaries() {
    use ext::*;
    let cases = [
        (0xc002_0200u32, 0, SME2P1),
        (0xc00d_0000, 0, SME2P1),
        (0xc09c_4000, 0, SME2P1),
        (0xc1a3_ea1c, 0, SME2P2),
        (0xc0c8_4000, 0, SME2P3),
        (0xc04f_23ec, 0, SME_LUTV2),
        (0xc08b_0000, 0, SME_LUTV2),
        (0xc09b_0000, 0, SME2P1 | SME_LUTV2),
        (0xc1dc_4fdc, 0, SME_F8F32),
        (0xc138_0be7, 0, SME_F8F16),
        (0xc126_e0eb, FP8, 0),
        (0xc1ef_a99c, FP8, 0),
        (0xc1a8_b14b, FAMINMAX, 0),
    ];
    for (word, extra, required) in cases {
        let bytes = word.to_le_bytes();
        for options in [
            SME,
            SME2,
            SME2 | FP8,
            SME2 | FAMINMAX,
            SME2 | FP8 | FAMINMAX,
        ] {
            for revision in [0, SME2P1, SME2P2, SME2P3] {
                for optional in [0, SME_F8F32, SME_F8F16, SME_LUTV2] {
                    let p = A64
                        .with_options(options)
                        .with_extensions(revision | optional);
                    let (i, _) = decode(p, &bytes, 0, State::default(), true).unwrap();
                    let m = sme::info(&i).unwrap();
                    assert_eq!((m.feature, m.extensions), (SME2 | extra, required));
                    let ok = options & SME2 != 0
                        && options & extra == extra
                        && revision >= (required & (SME2P1 | SME2P2 | SME2P3))
                        && (required & SME_LUTV2 == 0 || optional == SME_LUTV2)
                        && (required & SME_F8F32 == 0 || matches!(optional, SME_F8F32 | SME_F8F16))
                        && (required & SME_F8F16 == 0 || optional == SME_F8F16);
                    assert_eq!(
                        i.available, ok,
                        "{word:08x} {options:x} {revision:x} {optional:x}"
                    );
                    #[cfg(feature = "encode")]
                    if !ok {
                        assert_eq!(encode(&i, 0, &mut []), Err(Error::Profile));
                    }
                }
            }
        }
    }
    for p in [
        A32.with_extensions(SME2P1),
        THUMB.with_extensions(SME_LUTV2),
    ] {
        assert_eq!(check_profile(p), Err(Error::Profile));
    }
}

#[test]
fn extract_zero_and_slice_masks() {
    let m = inspect(0xc0c6_e6fc, "movaz {z28.d - z31.d}, za7v.d[w15, 0:3]");
    assert_eq!((m.za_read, m.za_written, m.za_slices), (0x8080, 0x8080, 4));
    assert_eq!(
        (m.vector_written, m.vector_read, m.gpr_read),
        (0xf000_0000, 0, 1 << 15)
    );
    assert_eq!(
        (m.orientation, m.minimum_svl()),
        (Orientation::Vertical, 256)
    );
    let m = inspect(0xc046_22e4, "movaz {z4.h, z5.h}, za1h.h[w13, 6:7]");
    assert_eq!((m.za_read, m.za_written, m.za_slices), (0xaaaa, 0xaaaa, 2));
    assert_eq!(
        (m.orientation, m.minimum_svl()),
        (Orientation::Horizontal, 128)
    );
    let m = inspect(0xc0c3_c35d, "movaz z29.q, za10v.q[w14, 0]");
    assert_eq!(
        (m.za_read, m.za_written, m.za_bits),
        (1 << 10, 1 << 10, 128)
    );
    let m = inspect(0xc006_6ef0, "movaz {z16.d - z19.d}, za.d[w11, 7, vgx4]");
    assert_eq!(
        (m.za_read, m.za_written, m.za_slices, m.vgx),
        (0xffff, 0xffff, 1, 4)
    );
    assert_eq!((m.gpr_read, m.vector_written), (1 << 11, 0xf0000));
    let m = inspect(0xc00f_a001, "zero za.d[w9, 4:7, vgx4]");
    assert_eq!(
        (m.za_read, m.za_written, m.za_slices, m.vgx),
        (0, 0xffff, 4, 4)
    );
    assert_eq!(
        (m.state_required, m.gpr_read, m.vector_written),
        (3, 1 << 9, 0)
    );
    assert_eq!(m.minimum_svl(), 128);
}

#[test]
fn table_sources_offsets_and_strides() {
    let m = inspect(
        0xc09b_03d3,
        "luti4 {z19.b, z23.b, z27.b, z31.b}, zt0, {z30, z31}",
    );
    assert_eq!(
        (m.vector_read, m.vector_written, m.stride[0]),
        (0xc0000000, 0x88880000, 4)
    );
    assert!(m.zt0_read && !m.zt0_written);
    let m = inspect(0xc0c8_407f, "luti6 z31.b, zt0, z3");
    assert_eq!(
        (m.vector_read, m.vector_written, m.state_required),
        (8, 1 << 31, 3)
    );
    let m = inspect(
        0xc09a_0381,
        "luti6 {z1.b, z5.b, z9.b, z13.b}, zt0, {z7 - z9}",
    );
    assert_eq!(
        (m.vector_read, m.vector_written, m.registers[2]),
        (0x380, 0x2222, 3)
    );
    let m = inspect(
        0xc168_fff3,
        "luti6 {z19.h, z23.h, z27.h, z31.h}, {z31.h, z0.h}, {z8, z9}[1]",
    );
    assert_eq!(
        (m.vector_read, m.vector_written, m.state_required),
        (0x80000301, 0x88880000, 1)
    );
    assert!(!m.zt0_read && !m.zt0_written);
    let m = inspect(
        0xc13f_f5bc,
        "luti6 {z28.h - z31.h}, {z13.h, z14.h}, {z31, z0}[0]",
    );
    assert_eq!((m.vector_read, m.vector_written), (0x80006001, 0xf0000000));
    let m = inspect(0xc04f_23ec, "movt zt0[2, mul vl], z12");
    assert!(m.zt0_written && m.zt0_read);
    assert_eq!((m.vector_read, m.state_required), (1 << 12, 3));
    let m = inspect(0xc04f_03ec, "movt zt0, z12");
    assert!(m.zt0_written && !m.zt0_read);
}

#[test]
fn fp8_groups_and_scalar_multiplier() {
    let m = inspect(
        0xc1dc_4fdc,
        "fvdott za.s[w10, 4, vgx4], {z30.b, z31.b}, z12.b[3]",
    );
    assert_eq!((m.vgx, m.registers[2], m.vector_read), (4, 2, 0xc0001000));
    assert_eq!(
        (m.za_read, m.za_written, m.gpr_read),
        (0xffff, 0xffff, 1 << 10)
    );
    let m = inspect(0xc14e_f663, "fmlall za.s[w11, 12:15], z19.b, z14.b[13]");
    assert_eq!(
        (m.za_bits, m.za_slices, m.vgx, m.vector_read),
        (32, 4, 0, 0x84000)
    );
    let m = inspect(
        0xc138_0be7,
        "fmlal za.h[w8, 6:7, vgx4], {z31.b, z0.b, z1.b, z2.b}, z8.b",
    );
    assert_eq!(
        (m.za_bits, m.za_slices, m.vgx, m.vector_read),
        (16, 2, 4, 0x80000107)
    );
    let m = inspect(0xc126_e0eb, "f1cvtl {z10.h, z11.h}, z7.b");
    assert_eq!(
        (m.vector_read, m.vector_written, m.state_required),
        (1 << 7, 0xc00, SM)
    );
    let m = inspect(
        0xc1a8_b14b,
        "famin {z10.s, z11.s}, {z10.s, z11.s}, {z8.s, z9.s}",
    );
    assert_eq!((m.vector_read, m.vector_written), (0xf00, 0xc00));
    let m = inspect(
        0xc1ef_a99c,
        "fscale {z28.d - z31.d}, {z28.d - z31.d}, z15.d",
    );
    assert_eq!((m.vector_read, m.vector_written), (0xf0008000, 0xf0000000));
    let m = inspect(0xc1a3_ea1c, "fmul {z28.s - z31.s}, {z16.s - z19.s}, z1.s");
    assert_eq!(
        (m.vector_read, m.vector_written, m.state_required),
        (0xf0002, 0xf0000000, SM)
    );
}

#[test]
fn rejected_shapes_do_not_supply_effects_or_partial_bytes() {
    for (word, n, bad) in [
        (0xc0c6_e6fcu32, 0, Reg(125)), // unaligned quad
        (0xc0c6_e6fc, 1, sme::tile(8).unwrap()),
        (0xc046_22e4, 3, Imm(3)), // unaligned slice
        (0xc006_6ef0, 1, Reg(12)),
        (0xc00f_a001, 1, Imm(8)),
        (0xc04f_03ec, 1, Imm(4)),
        (0xc09b_03d3, 0, Reg(100)),
        (0xc09b_03d3, 2, Reg(97)),
        (0xc09a_0381, 2, Reg(104)),
        (0xc168_fff3, 3, Imm(2)),
        (0xc1dc_4fdc, 4, Imm(4)),
        (0xc14e_f663, 4, Imm(16)),
        (0xc1a8_b14b, 1, Reg(104)), // destructive destination mismatch
        (0xc1a3_ea1c, 2, Reg(112)),
    ] {
        let bytes = word.to_le_bytes();
        let (mut i, _) = decode(P, &bytes, 0, State::default(), true).unwrap();
        i.operands[n] = bad;
        assert_eq!(sme::info(&i), None, "{word:08x}");
        #[cfg(feature = "encode")]
        {
            let mut out = [0xa5; 4];
            assert!(encode(&i, 0, &mut out).is_err());
            assert_eq!(out, [0xa5; 4]);
        }
        #[cfg(feature = "asm")]
        assert!(sme::assemble(P, 0, sme::Op::of(&i).unwrap(), i.operands()).is_err());
    }
}

#[cfg(feature = "asm")]
#[test]
fn construct_and_edit_explicit_fields() {
    use sme::{Op, assemble};
    let mut i = assemble(
        P,
        0x1000,
        Op::from_code(0xc0c6_8600),
        &[sve::z(28).unwrap(), sme::tile(7).unwrap(), Reg(15), Imm(0)],
    )
    .unwrap();
    assert_eq!((i.effects.reads, i.effects.writes), (6, 3));
    assert_eq!(i.advance, 4);
    let mut bytes = [0; 4];
    assert_eq!(encode(&i, 0x2000, &mut bytes), Ok(4));
    assert_eq!(bytes, 0xc0c6_e6fcu32.to_le_bytes());
    i.operands[1] = sme::tile(4).unwrap();
    assert_eq!(sme::info(&i).unwrap().za_written, 0x1010);
    assert_eq!(encode(&i, 0x2000, &mut bytes), Ok(4));
    assert_eq!(bytes, 0xc0c6_e69cu32.to_le_bytes());

    let mut i = assemble(
        P,
        0,
        Op::from_code(0xc04f_03e0),
        &[Reg(sme::ZT0), Imm(0), sve::z(12).unwrap()],
    )
    .unwrap();
    assert_eq!((i.effects.reads, i.effects.writes), (4, 1));
    i.operands[1] = Imm(2);
    assert!(sme::info(&i).unwrap().zt0_read);
    assert_eq!(encode(&i, 0, &mut bytes), Ok(4));
    assert_eq!(bytes, 0xc04f_23ecu32.to_le_bytes());
    let (fresh, _) = decode(P, &bytes, 0, State::default(), true).unwrap();
    assert_eq!((fresh.effects.reads, fresh.effects.writes), (5, 1));

    let i = assemble(
        P,
        0,
        Op::from_code(0xc1d0_0810),
        &[
            Reg(10),
            Imm(4),
            sve::z(30).unwrap(),
            sve::z(12).unwrap(),
            Imm(3),
        ],
    )
    .unwrap();
    assert_eq!(encode(&i, 0, &mut bytes), Ok(4));
    assert_eq!(bytes, 0xc1dc_4fdcu32.to_le_bytes());
}
