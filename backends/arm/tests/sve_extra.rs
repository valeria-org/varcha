use varcha_arm::*;
#[cfg(feature = "asm")]
use varcha_core::Operand::Imm;
use varcha_core::{Instruction, Profile, State};

fn read(p: Profile, bytes: &[u8]) -> Instruction<'_> {
    decode(p, bytes, 0, State::default(), true).unwrap().0
}

#[test]
fn templates_and_profiles() {
    let mut codes = std::collections::BTreeSet::new();
    for op in sve::extra::forms() {
        let template = op.example().unwrap();
        assert_eq!(sve::Op::of(&template), Some(op));
        assert!(codes.insert(op.code()));
        assert!(template.available);
        let b = op.code().to_le_bytes();
        let data = sve::info(&template).unwrap();
        let disabled = read(A64, &b);
        assert!(!disabled.available);
        assert_eq!(sve::info(&disabled), Some(data));
        let p = A64
            .with_options(data.streaming_feature)
            .with_extensions(data.streaming_extensions);
        assert_eq!(read(p, &b).available, data.streaming_feature != 0, "{op:?}");
        if data.extensions != 0 {
            assert!(!read(A64.with_options(data.feature), &b).available);
        }
        #[cfg(feature = "asm")]
        {
            let i = sve::assemble(template.profile, 4, op, template.operands()).unwrap();
            let mut raw = [0; 4];
            encode(&i, 0, &mut raw).unwrap();
            assert_eq!(raw, b);
            assert_eq!(
                sve::assemble(A64, 4, op, template.operands()),
                Err(varcha_core::Error::Profile)
            );
        }
    }
    assert_eq!(codes.len(), 144);
}

#[test]
fn predicate_and_quad_effects() {
    for ne in [0u32, 16] {
        for x in [0, 1 << 22] {
            let b = (0x25a0_2000 | x | ne | 7 << 16 | 29 << 5).to_le_bytes();
            let i = read(A64.with_options(SVE), &b);
            let d = sve::info(&i).unwrap();
            assert_eq!(d.gpr_read, 1 << 7 | 1 << 29);
            assert_eq!(d.gpr_written, 0);
            assert_eq!(i.effects.read, CF);
            assert_eq!(i.effects.written, NF | VF);
            assert_eq!(i.effects.cleared, 0);
        }
    }
    for s in 0..4 {
        for m in [5, 12, 13, 14, 15, 28, 29, 30] {
            let b = (0x0400_2000u32 | s << 22 | m << 16 | 6 << 10 | 30 << 5 | 17).to_le_bytes();
            let i = read(A64.with_options(SVE2).with_extensions(ext::SVE2P1), &b);
            let d = sve::info(&i).unwrap();
            assert_eq!(d.vector_read, 1 << 30);
            assert_eq!(d.vector_written, 1 << 17);
            assert_eq!(d.predicate_read, 1 << 6);
            assert_eq!(d.element_bits, [8 << s, 0, 8 << s, 0]);
        }
    }
    let b = 0x052e_8420u32.to_le_bytes();
    let i = read(A64.with_options(SVE2).with_extensions(ext::SVE2P2), &b);
    assert_eq!(i.mnemonic, "revd");
    assert!(i.available);
    assert_eq!(sme::info(&i).unwrap().state_required, 0);
    assert!(!read(A64.with_options(SVE2), &b).available);
}

#[test]
fn table_wrap_and_length() {
    let full = A64.with_options(SVE2 | LUT).with_extensions(ext::SVE2P3);
    for (code, min, src) in [
        (0x4520_ac00u32, 256, 0x80000001),
        (0x4560_ac00, 512, 0x80000001),
        (0x4520_bc00, 256, 0x80000000),
        (0x4520_b400, 128, 0x80000001),
    ] {
        let b = (code | 7 << 16 | 31 << 5 | 9).to_le_bytes();
        let i = read(full, &b);
        assert!(i.available);
        let d = sve::info(&i).unwrap();
        assert_eq!(d.minimum_vl, min);
        assert_eq!(d.vector_read, src | 1 << 7);
        assert_eq!(d.vector_written, 1 << 9);
    }
    for part in 0..8 {
        let w = 0x4520_a800u32 | (part >> 1) << 22 | (part & 1) << 12;
        let b = w.to_le_bytes();
        let i = read(full, &b);
        assert_eq!(i.code, 0x4520_a800);
        assert_eq!(i.operands[3], varcha_core::Operand::Imm(part.into()));
    }
}

#[test]
fn group_alignment_and_ties() {
    let p = A64.with_options(SVE2).with_extensions(ext::SVE_AES2);
    for code in [0x4522_e800u32, 0x4526_e800, 0x4520_f800, 0x4520_fc00] {
        let size = if code == 0x4526_e800 { 4 } else { 2 };
        for r in 0..32 {
            let b = (code | r | 7 << 5).to_le_bytes();
            if r % size != 0 {
                assert!(decode(p, &b, 0, State::default(), true).is_err());
                continue;
            }
            let i = read(p, &b);
            let m = sve::info(&i).unwrap();
            let group = ((1 << size) - 1) << r;
            let acc = if code == 0x4520_f800 { 0 } else { group };
            assert_eq!(m.vector_written, group);
            assert_eq!(
                m.vector_read,
                acc | 1 << 7 | u32::from(code & 0xf000 == 0xf000)
            );
            #[cfg(feature = "encode")]
            {
                let mut edit = i;
                edit.operands[0] = sve::z((r + 1) as u8).unwrap();
                assert!(encode(&edit, 0, &mut [0; 4]).is_err());
            }
        }
    }
    assert!(read(p, &0x4520_e000u32.to_le_bytes()).available);
    let stream = A64
        .with_options(SME2)
        .with_extensions(ext::SSVE_AES | ext::SVE_AES);
    assert!(read(stream, &0x4522_e000u32.to_le_bytes()).available);
    assert!(!read(stream, &0x4522_e800u32.to_le_bytes()).available);
    #[cfg(feature = "asm")]
    {
        let z = |k| sve::z(k).unwrap();
        let op = sve::Op::from_code(0x4526_e800);
        assert!(sve::assemble(p, 0, op, &[z(4), z(8), z(1), Imm(1)]).is_err());
        assert!(sve::assemble(p, 0, op, &[z(4), z(4), z(1), Imm(4)]).is_err());
        assert!(sve::assemble(p, 0, op, &[z(4), z(4), z(1), Imm(3)]).is_ok());
    }
}
