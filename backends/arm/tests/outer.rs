//! Independent register, profile and streaming-state assertions for A64 outer products.
#[cfg(not(feature = "wip-arm32"))]
include!("common/rejected_profiles.rs");

use std::collections::BTreeSet;
use varcha_arm::{
    sme::{
        self, SM, ZA_ENABLED,
        outer::{self, Form, Layout},
    },
    *,
};
use varcha_core::{
    Error, Flow, Instruction,
    Operand::{Imm, Reg},
    Profile, State,
};

const EXT: u64 = ext::SME_MOP4 | ext::SME_TMOP | ext::SME_F8F32 | ext::SME_F8F16;
const ALL: Profile = A64
    .with_options(SME2 | SME_B16B16 | SME_F16F16 | SME_F64F64 | SME_I16I64)
    .with_extensions(EXT);

fn one(p: Profile, bytes: &[u8]) -> Instruction<'_> {
    let (i, state) = decode(p, bytes, 0x1000, State::default(), true).unwrap();
    assert_eq!(state, State::default());
    assert_eq!((i.flow, i.advance, i.modifiers), (Flow::Next, 4, MATRIX));
    assert_eq!(check_move(&i), Ok(()));
    assert!(sve::info(&i).is_none());
    i
}

#[test]
fn catalog_and_feature_requirements() {
    let mut ids = BTreeSet::new();
    let mut counts = [0; 3];
    for f in outer::forms() {
        let w = f.op.code();
        assert!(ids.insert(w));
        counts[f.layout as usize] += 1;
        let bytes = w.to_le_bytes();
        let p = A64.with_options(f.feature).with_extensions(f.extensions);
        let i = one(p, &bytes);
        assert!(i.available);
        assert_eq!(Form::of(&i), Some(f));
        assert_eq!(i.mnemonic, f.mnemonic);
        let info = sme::info(&i).unwrap();
        assert_eq!((info.feature, info.extensions), (f.feature, f.extensions));
        assert_eq!(info.za_bits, f.tile_bits);
        assert_eq!(
            (info.state_required, info.state_written),
            (SM | ZA_ENABLED, 0)
        );
        for state in [0, 1, 2, 4, 255] {
            assert_eq!(info.transition(state), Err(Error::Context));
        }
        let t = info.transition(3).unwrap();
        assert_eq!(t.state, 3);
        assert!(!(t.reset_sve || t.invalidate_za || t.zero_za));
        assert_eq!(info.transfer_bytes(512), None);
        assert_eq!(i.effects.writes, 1);
        assert_eq!(
            i.effects.reads,
            match f.layout {
                Layout::Predicated => 31,
                Layout::Quarter => 7,
                Layout::Sparse => 15,
            }
        );
        let mut disabled = vec![A64, A64.with_extensions(EXT)];
        if f.feature & !SME2 != 0 && f.feature & SME2 != 0 {
            disabled.push(p.with_options(SME2));
        }
        for ext in [ext::SME_MOP4, ext::SME_TMOP, ext::SME_F8F32, ext::SME_F8F16] {
            if f.extensions & ext != 0 {
                disabled.push(p.with_extensions(f.extensions & !ext));
            }
        }
        for profile in disabled {
            let item = one(profile, &bytes);
            assert!(!item.available, "{f:?} {profile:?}");
            assert_eq!(sme::info(&item), Some(info));
            #[cfg(feature = "encode")]
            assert_eq!(encode(&item, 0, &mut []), Err(Error::Profile));
            #[cfg(feature = "asm")]
            assert_eq!(
                sme::assemble(profile, 0, f.op, i.operands()),
                Err(Error::Profile)
            );
        }
        if f.extensions & ext::SME_F8F32 != 0 {
            let other = p.with_extensions((p.extensions & !ext::SME_F8F32) | ext::SME_F8F16);
            assert!(one(other, &bytes).available);
        }
        assert_eq!(
            check_profile(p.with_options(p.options | BIG_ENDIAN)),
            Err(Error::Profile)
        );
        #[cfg(feature = "encode")]
        {
            let mut out = [0; 4];
            assert_eq!(encode(&i, 0x2000, &mut []), Err(Error::Capacity(4)));
            assert_eq!(encode(&i, 0x2000, &mut out), Ok(4));
            assert_eq!(out, i.bytes);
        }
        #[cfg(feature = "asm")]
        {
            use outer::Control::*;
            let (m, control) = match f.layout {
                Layout::Predicated => (0, Predicated { pn: 0, pm: 0 }),
                Layout::Quarter => (16, Quarter),
                Layout::Sparse => (0, Sparse { zk: 20, index: 0 }),
            };
            let j = f.assemble(p, 0, 0, 0, m, control).unwrap();
            assert_eq!(j.operands(), i.operands());
            assert_eq!(j.effects, i.effects);
            assert_eq!(sme::info(&j), Some(info));
        }
    }
    assert_eq!(counts, [36, 136, 13]);
    for code in [
        0x8000_0001,
        0x8002_0000,
        0xa000_0000,
        0xc008_0000,
        0xd503_477f,
        0,
    ] {
        assert_eq!(Form::from_code(code), None);
    }
    for p in [A32, THUMB] {
        assert_eq!(check_profile(p.with_extensions(EXT)), Err(Error::Profile));
    }
}

#[test]
fn quarter_banks_and_aliases() {
    for (w, name, left, right, z, za) in [
        (0x8028_0189u32, "fmop4a", 1, 1, 0x0100_1000, 0xaaaa),
        (0x813e_03d9, "bfmop4s", 2, 2, 0xc000_c000, 0xaaaa),
        (0xa0f6_009f, "sumop4s", 1, 2, 0x00c0_0010, 0x8080),
        (0x810a_82c2, "usmop4a", 2, 1, 0x0400_00c0, 0x4444),
    ] {
        let bytes = w.to_le_bytes();
        let i = one(ALL, &bytes);
        assert!(i.available);
        assert_eq!(i.mnemonic, name);
        let form = Form::of(&i).unwrap();
        assert_eq!((form.left_count, form.right_count), (left, right));
        let m = sme::info(&i).unwrap();
        assert_eq!(m.registers, [0, left, right, 0, 0]);
        assert_eq!(
            m.element_bits,
            [form.tile_bits, form.source_bits, form.source_bits, 0, 0]
        );
        assert_eq!(m.stride, [0, 1, 1, 0, 0]);
        assert_eq!((m.za_read, m.za_written), (za, za));
        assert_eq!((m.vector_read, m.vector_written), (z, 0));
        assert_eq!(m.predicate_read, 0);
    }
}

#[test]
fn sparse_and_predicated() {
    let i = one(ALL, &[0x63, 0x18, 0x47, 0x80]);
    assert_eq!(i.mnemonic, "ftmopa");
    assert_eq!(
        i.operands(),
        [Reg(675), Reg(98), Reg(103), Reg(126), Imm(2)]
    );
    let m = sme::info(&i).unwrap();
    assert_eq!(m.registers, [0, 2, 1, 1, 0]);
    assert_eq!(m.element_bits, [32, 32, 32, 0, 0]);
    assert_eq!(
        (m.vector_read, m.za_written, m.za_read),
        (0x4000_008c, 0x8888, 0x8888)
    );
    let i = one(ALL, &[0xa9, 0x55, 0xab, 0x80]);
    assert_eq!(i.mnemonic, "fmopa");
    let m = sme::info(&i).unwrap();
    assert_eq!(m.element_bits, [16, 0, 0, 8, 8]);
    assert_eq!(
        (m.vector_read, m.predicate_read, m.za_read),
        (0x2800, 0x24, 0xaaaa)
    );
    let both = ALL.with_extensions(ext::SME_F8F16);
    assert!(one(both, i.bytes).available);
    assert!(!one(ALL.with_extensions(ext::SME_F8F32), i.bytes).available);
}

#[test]
fn reserved_and_truncated() {
    for w in [
        0x8000_0004u32,
        0x8100_000a,
        0x8020_0010,
        0x8020_0018,
        0x8001_0000,
        0x8000_0400,
        0xa0e0_0028,
        0x80c0_8008,
        0x80e0_0008,
        0x8040_2000,
        0x8040_4000,
        0x8160_8008,
        0x8060_000a,
        0x80a0_0010,
    ] {
        assert!(
            decode(ALL, &w.to_le_bytes(), 0, State::default(), true).is_err(),
            "{w:08x}"
        );
        assert_eq!(Form::from_code(w), None);
    }
    for len in 0..4 {
        assert_eq!(
            decode(
                ALL,
                &[0x9f, 0, 0xf6, 0xa0][..len],
                0,
                State::default(),
                true
            ),
            Err(Error::Truncated)
        );
    }
}

#[cfg(feature = "asm")]
#[test]
fn edits_and_invalid_controls() {
    use outer::Control::*;
    let f = Form::from_code(0x8010_0200).unwrap();
    let mut i = f.assemble(ALL, 0, 3, 14, 30, Quarter).unwrap();
    let mut out = [0; 4];
    encode(&i, 0, &mut out).unwrap();
    assert_eq!(out, [0xc3, 3, 0x1e, 0x80]);
    i.operands[1] = sve::z(0).unwrap();
    i.operands[2] = sve::z(16).unwrap();
    encode(&i, 0, &mut out).unwrap();
    assert_eq!(out, [3, 2, 0x10, 0x80]);
    for (d, n, m) in [
        (4, 0, 16),
        (0, 1, 16),
        (0, 16, 16),
        (0, 14, 15),
        (0, 2, 31),
        (0, 0, 32),
        (0, 255, 255),
    ] {
        assert_eq!(f.assemble(ALL, 0, d, n, m, Quarter), Err(Error::Operand));
    }
    assert_eq!(
        f.assemble(ALL, 0, 0, 0, 16, Sparse { zk: 20, index: 0 }),
        Err(Error::Operand)
    );
    let mut changed = f;
    changed.tile_bits = 64;
    assert_eq!(
        changed.assemble(ALL, 0, 0, 0, 16, Quarter),
        Err(Error::Operand)
    );
    let f = Form::from_code(0x8040_8008).unwrap();
    for zk in 0..32 {
        let ok = matches!(zk,20..=23|28..=31);
        assert_eq!(
            f.assemble(ALL, 0, 0, 30, 0, Sparse { zk, index: 3 })
                .is_ok(),
            ok
        );
    }
    assert_eq!(
        f.assemble(ALL, 0, 0, 30, 0, Sparse { zk: 23, index: 4 }),
        Err(Error::Range)
    );
    assert_eq!(
        f.assemble(ALL, 0, 0, 31, 0, Sparse { zk: 23, index: 1 }),
        Err(Error::Operand)
    );
    let sparse = f
        .assemble(ALL, 0, 0, 30, 0, Sparse { zk: 20, index: 0 })
        .unwrap();
    for (mut edit, n, operand) in [
        (i, 1, Reg(97)),
        (i, 2, Reg(96)),
        (i, 2, Reg(u16::MAX)),
        (sparse, 3, Reg(121)),
        (sparse, 4, Imm(4)),
        (sparse, 4, Imm(u64::MAX)),
    ] {
        edit.operands[n] = operand;
        assert!(encode(&edit, 0, &mut []).is_err());
        let mut untouched = [0x55; 4];
        assert!(encode(&edit, 0, &mut untouched).is_err());
        assert_eq!(untouched, [0x55; 4]);
        if matches!(operand, Reg(_)) {
            assert_eq!(sme::info(&edit), None);
        }
    }
}
