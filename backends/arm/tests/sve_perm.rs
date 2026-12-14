//! LLVM MC 21.1.0 examples and independent operand, register and feature checks.
use varcha_arm::{
    sve::{
        self, Address, Extend, Policy, p,
        perm::{self, Perm, Shape},
        z,
    },
    *,
};
#[cfg(feature = "encode")]
use varcha_core::Error;
use varcha_core::{Instruction, Operand::Imm, Profile, State};

const FULL: Profile = A64.with_options(SVE2 | F64MM).with_extensions(ext::SVE2P1);

fn one(bytes: &[u8]) -> Instruction<'_> {
    let (i, state) = decode(FULL, bytes, 0x1000, State::default(), true).unwrap();
    assert_eq!(state, State::default());
    assert_eq!(i.advance, 4);
    assert!(i.available);
    assert_eq!(check_move(&i), Ok(()));
    assert_ne!(i.modifiers & SCALABLE, 0);
    assert_eq!(i.effects.writes, 1);
    let form = Perm::of(&i).unwrap();
    assert_eq!(
        Perm::select(i.mnemonic, form.element_bits(), form.shape()),
        Some(form)
    );
    #[cfg(feature = "encode")]
    {
        assert_eq!(encode(&i, 0, &mut []), Err(Error::Capacity(4)));
        let mut out = [0; 4];
        assert_eq!(encode(&i, 0x5000, &mut out), Ok(4));
        assert_eq!(out, bytes);
    }
    i
}

#[test]
fn catalog_identity_and_features() {
    let mut codes = std::collections::BTreeSet::new();
    let mut q = 0;
    for op in perm::forms() {
        let i = op.example().unwrap();
        assert_eq!(op.code(), i.code);
        assert!(i.available);
        assert_eq!(Perm::from_code(i.code), Some(op));
        assert_eq!(Perm::from_code(i.code | 1), None);
        assert_eq!(
            Perm::select(i.mnemonic, op.element_bits(), op.shape()),
            Some(op)
        );
        assert!(codes.insert(i.code));
        let meta = sve::info(&i).unwrap();
        let raw = i.code.to_le_bytes();
        let disabled = decode(A64, &raw, 4, State::default(), true).unwrap().0;
        assert!(!disabled.available);
        assert_eq!(sve::info(&disabled), Some(meta));
        let read = |profile| {
            decode(profile, &raw, 0, State::default(), true)
                .unwrap()
                .0
                .available
        };
        if op.alternative_extensions() != 0 {
            q += 1;
            assert_eq!(op.minimum_vl_bits(), 256);
            assert_eq!(op.alternative_extensions(), ext::SVE_PERM256);
            assert_eq!(meta.options, SVE | F64MM);
            assert!(!read(A64.with_options(SVE2)));
            assert!(!read(A64.with_extensions(ext::SVE_PERM256)));
            assert!(!read(
                A64.with_options(SME2).with_extensions(ext::SVE_PERM256)
            ));
            assert!(read(
                A64.with_options(SVE).with_extensions(ext::SVE_PERM256)
            ));
        } else {
            assert_eq!(op.minimum_vl_bits(), 128);
        }
        if meta.streaming_options != 0 {
            assert!(read(
                A64.with_options(meta.streaming_options)
                    .with_extensions(meta.streaming_extensions)
            ));
        }
        if meta.extensions == ext::SVE2P1 {
            assert!(!read(A64.with_options(SVE2)));
            assert!(!read(A64.with_options(SME2)));
            assert!(!read(A64.with_options(SME2).with_extensions(ext::SVE2P1)));
            assert!(!read(A64.with_options(SVE2).with_extensions(ext::SME2P1)));
            assert!(read(A64.with_options(SVE2).with_extensions(ext::SVE2P3)));
            assert!(read(A64.with_options(SME2).with_extensions(ext::SME2P3)));
        }
        #[cfg(feature = "asm")]
        {
            assert_eq!(op.assemble(A64, 0, i.operands()), Err(Error::Profile));
            assert_eq!(op.assemble(i.profile, 0, i.operands()).unwrap(), i);
            let mut out = [0; 4];
            encode(&i, 0, &mut out).unwrap();
            assert_eq!(out, raw);
        }
    }
    assert_eq!((codes.len(), q), (90, 6));
    assert_eq!(Perm::select("mov", 8, Shape::Plain), None);
    assert_eq!(Perm::select("dupq", 128, Shape::Plain), None);
    assert_eq!(Perm::select("adr", 32, Shape::Uxtw), None);
    assert_eq!(Perm::from_code(0x0520_2000), None);
}

#[test]
fn reads_of_wrapping_lists_and_untied_destination() {
    let ext = one(&[0xec, 0x1f, 0x7f, 0x05]);
    assert_eq!(
        ext.operands(),
        &[z(12).unwrap(), z(31).unwrap(), Imm(2), Imm(255)]
    );
    assert_eq!(ext.effects.reads, 2);
    let info = sve::info(&ext).unwrap();
    assert_eq!(
        (info.vector_read, info.vector_written),
        (0x8000_0001, 1 << 12)
    );
    let tbl = one(&[0xec, 0x2b, 0x7d, 0x05]);
    assert_eq!(tbl.effects.reads, 10);
    let info = sve::info(&tbl).unwrap();
    assert_eq!(info.element_bits, [16, 16, 0, 16]);
    assert_eq!(
        (info.vector_read, info.vector_written),
        (0xa000_0001, 1 << 12)
    );
    let tbx = one(&[0x6e, 0x35, 0xb0, 0x05]);
    assert_eq!(tbx.effects.reads, 7);
    assert_eq!(
        sve::info(&tbx).unwrap().vector_read,
        1 << 14 | 1 << 11 | 1 << 16
    );
    let splice = one(&[0xed, 0x9b, 0xed, 0x05]);
    assert_eq!(splice.effects.reads, 6);
    let info = sve::info(&splice).unwrap();
    assert_eq!(info.policy, Policy::Filter);
    assert_eq!(info.predicate_read, 1 << 6);
    assert_eq!(
        (info.vector_read, info.vector_written),
        (0x8000_0001, 1 << 13)
    );
    let des = one(&[0x8d, 0x1b, 0x3f, 0x05]);
    assert_eq!(des.effects.reads, 6);
    assert_eq!(
        des.operands(),
        &[z(13).unwrap(), z(13).unwrap(), z(28).unwrap(), Imm(254)]
    );
}

#[test]
fn address_calculation_only() {
    let adr = one(&[0xa3, 0xaf, 0x7f, 0x04]);
    assert_eq!(adr.effects.reads, 6);
    let info = sve::info(&adr).unwrap();
    assert_eq!(info.address, Address::None);
    assert_eq!(
        (info.address_bits, info.immediate_shift, info.extend),
        (64, 3, Extend::Uxtw)
    );
    assert_eq!((info.vector_read, info.vector_written), (0xa000_0000, 8));
    assert_eq!(info.transfer_bytes(512), None);
    assert_eq!(info.streaming_options, 0);
    let plain = sve::info(&one(&[0x62, 0xa8, 0xba, 0x04])).unwrap();
    assert_eq!(
        (plain.address_bits, plain.immediate_shift, plain.extend),
        (32, 2, Extend::None)
    );
}

#[test]
fn pmov_nonzero_inserts() {
    for (byte, index) in [(0xa9, 0), (0xef, 7)] {
        let raw = [0xdc, 0x39, byte, 0x05];
        let pmov = one(&raw);
        assert_eq!(
            pmov.operands(),
            &[z(28).unwrap(), p(14).unwrap(), Imm(index)]
        );
        let info = sve::info(&pmov).unwrap();
        assert_eq!(pmov.effects.reads, if index == 0 { 2 } else { 3 });
        assert_eq!(info.element_bits, [0, 64, 0, 0]);
        assert_eq!(info.vector_read, if index == 0 { 0 } else { 1 << 28 });
        assert_eq!(info.vector_written, 1 << 28);
        assert_eq!(info.predicate_read, 1 << 14);
    }
    let to_p = one(&[0xef, 0x3b, 0x6e, 0x05]);
    let info = sve::info(&to_p).unwrap();
    assert_eq!((info.predicate_read, info.predicate_written), (0, 1 << 15));
    assert_eq!((info.vector_read, info.vector_written), (1 << 31, 0));
    assert_eq!(to_p.effects.reads, 2);
}

#[test]
fn reserved_and_boundary_selectors() {
    let q = one(&[0x67, 0x20, 0xf0, 0x05]);
    assert_eq!(q.operands()[2], Imm(3));
    assert_eq!(sve::info(&q).unwrap().element_bits, [128, 128, 0, 0]);
    assert_eq!(one(&[0x71, 0x26, 0x3f, 0x05]).operands()[2], Imm(15));
    assert_eq!(one(&[0x8d, 0x27, 0x6e, 0x05]).operands()[3], Imm(14));
    for raw in [
        0x0520_2000u32,
        0x0530_2400,
        0x052a_3810,
        0x052b_3a00,
        0x0500_07e0,
        0x05c2_07e0,
    ] {
        assert!(
            decode(FULL, &raw.to_le_bytes(), 0, State::default(), true).is_err(),
            "{raw:08x}"
        );
    }
}

#[cfg(feature = "encode")]
#[test]
fn checked_edits() {
    let mut i = one(&[0xdc, 0x39, 0xa9, 0x05]);
    i.operands[2] = Imm(7);
    assert_eq!(sve::info(&i).unwrap().vector_read, 1 << 28);
    let mut out = [0; 4];
    encode(&i, 0, &mut out).unwrap();
    assert_eq!(out, [0xdc, 0x39, 0xef, 0x05]);
    for (raw, slot, value) in [
        (0x05a9_39dcu32, 2, Imm(8)),
        (0x053f_2671, 2, Imm(16)),
        (0x05f0_2067, 2, Imm(4)),
        (0x057f_1fec, 2, Imm(1)),
        (0x057f_1fec, 3, Imm(256)),
        (0x056e_278d, 3, Imm(16)),
        (0x053f_1b8d, 1, z(12).unwrap()),
        (0x05ed_9bed, 1, p(8).unwrap()),
        (0x047f_afa3, 3, Imm(4)),
        (0x05ed_9bed, 2, p(5).unwrap()),
        (0x0500_2562, 2, Imm(0xff00_ff00)),
        (0x0500_2562, 2, Imm(0x5555)),
        (0x0500_2562, 2, Imm(0)),
        (0x0500_2562, 2, Imm(0xffff)),
    ] {
        let bytes = raw.to_le_bytes();
        let mut i = one(&bytes);
        i.operands[slot] = value;
        let mut sentinel = [0xaa; 4];
        assert!(encode(&i, 0, &mut sentinel).is_err(), "{raw:08x}");
        assert_eq!(sentinel, [0xaa; 4]);
    }
}

#[cfg(feature = "encode")]
#[test]
fn all_mask_fields_and_redundant_rotation_bits() {
    let mut valid = 0;
    let mut distinct = std::collections::BTreeSet::new();
    for imm in 0..8192 {
        let bytes = (0x05c0_0001u32 | imm << 5).to_le_bytes();
        match decode(FULL, &bytes, 0, State::default(), true) {
            Ok((i, _)) => {
                valid += 1;
                let mut out = [0; 4];
                encode(&i, 0, &mut out).unwrap();
                assert_eq!(out, bytes);
                assert_eq!(i.effects.reads, 0);
                let mut fresh = i;
                fresh.bytes = &[];
                encode(&fresh, 0, &mut out).unwrap();
                distinct.insert(out);
                let round = decode(FULL, &out, 0, State::default(), true).unwrap().0;
                assert_eq!(round.code, i.code);
                assert_eq!(round.operands(), i.operands());
            }
            Err(Error::Invalid) => (),
            _ => panic!("unexpected mask {imm:04x}"),
        }
    }
    assert_eq!((valid, distinct.len()), (7680, 5334));
}
