#[cfg(not(feature = "wip-arm32"))]
include!("common/rejected_profiles.rs");

use varcha_arm::{system::Register, *};
use varcha_core::{Error, State};

#[test]
fn assigned_names_and_fields() {
    let (mut reads, mut writes, mut paired, mut any) = (0, 0, 0, 0);
    for id in 0x8000..=u16::MAX {
        let reg = Register::from_id(id).unwrap();
        let [a, b, n, m, c] = reg.fields();
        assert_eq!(Register::new(a, b, n, m, c), Ok(reg));
        let (r, w) = (reg.name(true), reg.name(false));
        assert_eq!(r, reg.name_for(A64, true));
        assert_eq!(w, reg.name_for(A64, false));
        reads += usize::from(r.is_some());
        writes += usize::from(w.is_some());
        any += usize::from(r.is_some() || w.is_some());
        if let Some(name) = reg.pair_name() {
            assert_eq!(Some(name), r);
            assert_eq!(r, w);
            paired += 1;
        }
    }
    assert_eq!((reads, writes, paired, any), (1501, 1248, 10, 1511));
}

#[test]
fn directional_and_indexed_names() {
    for (id, read, name) in [
        (0xd920, true, "rndr"),
        (0x9828, true, "dbgdtrrx_el0"),
        (0x9828, false, "dbgdtrtx_el0"),
        (0xe108, false, "vttbr_el2"),
        (0x807d, false, "dbgbcr15_el1"),
        (0x8c7e, true, "brbtgt31_el1"),
        (0xc67f, true, "icc_ppi_priorityr15_el1"),
        (0x8913, true, "trcacatr9"),
        (0xe9cf, false, "afgdtu15_el12"),
        (0xdf7e, false, "pmevtyper30_el0"),
        (0xdf7f, true, "pmccfiltr_el0"),
    ] {
        let reg = Register::from_id(id).unwrap();
        assert_eq!(reg.name(read), Some(name));
        assert_eq!(
            Register::from_name(A64, read, &name.to_uppercase()),
            Ok(reg)
        );
    }
    assert_eq!(
        Register::from_name(THUMB, true, "nzcv"),
        Err(Error::Profile)
    );
    for (read, name) in [
        (true, "dbgdtrtx_el0"),
        (false, "midr_el1"),
        (false, "rndr"),
        (true, "dbgbvr16_el1"),
        (true, "trcrsctlr1"),
        (true, "s3_3_c4_c2_0"),
    ] {
        assert_eq!(Register::from_name(A64, read, name), Err(Error::Operand));
    }
}

#[test]
fn rndr_updates_flags_even_with_zero_destination() {
    for word in [0xd53b2400_u32, 0xd53b2420] {
        for rt in [0_u32, 31] {
            let raw = (word | rt).to_le_bytes();
            let (i, _) = decode(A64, &raw, 0, State::default(), true).unwrap();
            assert_eq!(i.mnemonic, "mrs");
            assert_eq!(i.effects.read, 0);
            assert_eq!(i.effects.written, ZF);
            assert_eq!(i.effects.cleared, NF | CF | VF);
            assert_eq!(i.effects.undefined | i.effects.set, 0);
            let opposite = ((word | rt) ^ (1 << 21)).to_le_bytes();
            let (j, _) = decode(A64, &opposite, 0, State::default(), true).unwrap();
            assert_eq!(j.mnemonic, "msr");
            assert_eq!(j.effects.cleared | j.effects.written, 0);
            #[cfg(feature = "asm")]
            {
                let r = Register::from_id((word >> 5) as u16).unwrap();
                let made = system::transfer(A64, 0, true, r, rt as u8).unwrap();
                assert_eq!(made.effects, i.effects);
            }
        }
    }
}

#[test]
#[cfg(feature = "format")]
fn pair_names_depend_on_transfer_width() {
    use varcha_core::printing::{Options, Printer};
    for (word, expected) in [
        (0xd5782004u32, "mrrs x4, x5, ttbr0_el1"),
        (0xd5582004, "msrr ttbr0_el1, x4, x5"),
        (0xd57b4204, "mrrs x4, x5, s3_3_c4_c2_0"),
        (0xd53b4204, "mrs x4, nzcv"),
    ] {
        let raw = word.to_le_bytes();
        let (i, _) = decode(
            A64.with_extensions(ext::SYSREG128),
            &raw,
            0,
            State::default(),
            true,
        )
        .unwrap();
        let mut text = String::new();
        render(
            &i,
            &mut Printer::new(&mut text, Options::default(), None, None),
        )
        .unwrap();
        assert_eq!(text, expected);
    }
}
