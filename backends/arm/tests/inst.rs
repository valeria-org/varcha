//! Owned A64 records reproduce the compact view and edit by re-encoding.
use varcha_arm::*;
use varcha_core::*;

// add x0, x1, #1; b.eq +8; ldr x2, [x3, #16]; fmla z0.s, p0/m, z1.s, z2.s; ret
const WORDS: [u32; 5] = [
    0x9100_0420,
    0x5400_0040,
    0xf940_0862,
    0x65a2_0020,
    0xd65f_03c0,
];

fn profile() -> Profile {
    A64.with_extensions(ext::MASK)
}

#[test]
fn record_budget() {
    assert_eq!(core::mem::size_of::<Inst>(), 32);
}

#[test]
fn records_match_views() {
    let p = profile();
    let d = CompactDecoder::new(p).unwrap();
    for (k, w) in WORDS.iter().enumerate() {
        let bytes = w.to_le_bytes();
        let ip = 0x1000 + 4 * k as u64;
        let (v, _) = d.read(&bytes, ip, State::default(), true).unwrap();
        let r = d.decode_inst(&bytes, ip, true).unwrap();
        assert_eq!(r, v.to_inst());
        assert_eq!(
            (r.word(), r.ip(), r.len(), r.next_ip()),
            (*w, ip, 4, ip + 4)
        );
        assert_eq!(r.mnemonic(), v.mnemonic());
        assert_eq!(r.operands(), v.operands());
        assert_eq!(r.to_instruction(p, &bytes), v.expand());
        assert_eq!(
            r.operand_count(),
            v.operands()
                .iter()
                .take_while(|o| **o != Operand::None)
                .count()
        );
    }
    let r = d
        .decode_inst(&WORDS[1].to_le_bytes(), 0x1004, true)
        .unwrap();
    assert_eq!(r.operand(0), Operand::Target(0x100c));
    assert_eq!(r.operand(9), Operand::None);
    assert!(d.decode_inst(&[0, 0, 0], 0, true).is_err());
}

#[cfg(feature = "encode")]
#[test]
fn edits_reencode_the_word() {
    let p = profile();
    let d = CompactDecoder::new(p).unwrap();
    let mut r = d
        .decode_inst(&WORDS[0].to_le_bytes(), 0x1000, true)
        .unwrap();
    let before = r;
    let Operand::Reg(x0) = r.operand(0) else {
        panic!("register")
    };
    let Operand::Reg(x1) = r.operand(1) else {
        panic!("register")
    };
    r.set_operand(p, 0, Operand::Reg(x1)).unwrap();
    assert_eq!(r.operand(0), Operand::Reg(x1));
    assert_ne!(r.word(), before.word());
    assert_eq!(r.code(), before.code());
    r.set_operand(p, 0, Operand::Reg(x0)).unwrap();
    assert_eq!(r, before);
    // A value the form cannot hold leaves the record unchanged.
    assert!(r.set_operand(p, 2, Operand::Imm(1 << 40)).is_err());
    assert_eq!(r, before);
}

#[test]
fn bits_round_trip_and_reject_unknown_values() {
    let d = CompactDecoder::new(profile()).unwrap();
    for w in WORDS {
        let r = d.decode_inst(&w.to_le_bytes(), 0x2000, true).unwrap();
        assert_eq!(Inst::from_bits(r.to_bits()), Some(r));
    }
    let mut bits = d
        .decode_inst(&WORDS[0].to_le_bytes(), 0, true)
        .unwrap()
        .to_bits();
    bits[3] |= 0xff;
    assert_eq!(Inst::from_bits(bits), None);
    bits[3] = 1 << 20;
    assert_eq!(Inst::from_bits(bits), None);
}
