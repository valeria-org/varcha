//! Additional LLVM 23.1.5 pwr10 words and Power ISA 3.1C Book I §4.6.10
//! field checks. FPSCR masks include the derived FEX and VX summaries.
#[cfg(feature = "encode")]
use varcha_core::Error;
use varcha_core::{Operand, State};
use varcha_power::{CR0, PC, PC_RELATIVE, POWER10, PPC64, decode, fp};

fn access(word: u32) -> fp::Effects {
    let bytes = word.to_be_bytes();
    let (i, _) = decode(PPC64, &bytes, 0, State::default(), true).unwrap();
    fp::effects(&i).unwrap()
}

#[test]
fn move_from_status_reads_distinct_subsets() {
    let full = access(0xfea0048e);
    let clear = access(0xfea1048e);
    let light = access(0xfeb8048e);
    let rn = access(0xfeb69c8e);
    let drn = access(0xfeb49c8e);
    assert_eq!(full.fpscr_read, 0x7_ffff_f7ff);
    assert_eq!(clear.fpscr_read, full.fpscr_read);
    assert_eq!(clear.fpscr_written, 0x4000_00f8);
    assert_eq!(light.fpscr_read, 0x7_0007_f0ff);
    assert_eq!(rn.fpscr_read, 0x7_0000_00ff);
    assert_eq!(drn.fpscr_read, rn.fpscr_read);
    assert_eq!((rn.fpscr_written, drn.fpscr_written), (3, 7 << 32));
    assert_eq!((rn.fpr_written, rn.fpr_read), (1 << 21, 1 << 19));
}

#[test]
fn mcrfs_clears_only_copied_sticky_bits() {
    // BF=2 and BFA=0..7. The result field is always CR2. Some source
    // fields contain control/result bits that must survive the move.
    for (field, expected) in [
        0xd000_0000u64,
        0x6f00_0000,
        0x60f0_0000,
        0x6008_0000,
        0,
        0x6000_0700,
        0,
        0,
    ]
    .into_iter()
    .enumerate()
    {
        let word = 0xfd00_0080 | (field as u32) << 18;
        let raw = word.to_be_bytes();
        let (i, _) = decode(PPC64, &raw, 0, State::default(), true).unwrap();
        assert_eq!(i.effects.written, CR0 >> 8);
        assert_eq!(i.operands(), &[Operand::Imm(2), Operand::Imm(field as u64)]);
        assert_eq!(access(word).fpscr_written, expected);
    }
}

#[test]
fn status_mask_order_and_complete_write() {
    assert_eq!(access(0xfc01_ad8e).fpscr_written, 0);
    // FLM=1 selects field 7 in either half. W=1 selects decimal rounding.
    for (mask, imm, expected) in [
        (0xfc02_ad8e, 0xff80_c10c, 0x4000_000fu64),
        (0xfc03_ad8e, 0xff81_c10c, 7 << 32),
    ] {
        assert_eq!(access(mask).fpscr_written, expected);
        assert_eq!(access(imm).fpscr_written, expected);
    }
    // L=1 selects the whole FPSCR, independent of W and FLM.
    for word in [0xfe00ad8e, 0xfe01ad8e, 0xfe7e8d8e, 0xfe7f8d8e] {
        assert_eq!(access(word).fpscr_written, 0x7_ffff_f7ff);
    }
}

#[test]
fn independent_bank_and_address_effects() {
    let store = access(0x7d29056e); // stfsux f9,r9,r0
    assert_eq!((store.gpr_read, store.gpr_written), (1 << 9 | 1, 1 << 9));
    assert_eq!((store.fpr_read, store.fpr_written), (1 << 9, 0));
    let load = access(0x7c210cee); // lfdux f1,r1,r1
    assert_eq!((load.gpr_read, load.gpr_written), (2, 2));
    assert_eq!((load.fpr_read, load.fpr_written), (0, 2));
    let zero = access(0x7d00042e); // lfsx f8,0,r0
    assert_eq!((zero.gpr_read, zero.gpr_written), (1, 0));
}

#[test]
fn prefixed_floating_literal_uses_the_prefix_ip() {
    let p = PPC64.with_options(POWER10);
    for (pair, delta, fpr, load) in [
        (0x06100000_c8201029u64, 4137i64, 1, true),
        (0x0613ffff_dbc0fc80, -896, 30, false),
    ] {
        let raw = pair.to_be_bytes();
        let ip = 0x1038u64;
        let (i, _) = decode(p, &raw, ip, State::default(), true).unwrap();
        assert_ne!(i.modifiers & PC_RELATIVE, 0);
        let Operand::Mem(mem) = i.operands[1] else {
            panic!()
        };
        assert_eq!(
            (mem.base, mem.target),
            (PC, Some(ip.wrapping_add_signed(delta)))
        );
        let e = fp::effects(&i).unwrap();
        assert_eq!((e.gpr_read, e.gpr_written), (0, 0));
        assert_eq!(if load { e.fpr_written } else { e.fpr_read }, 1 << fpr);
        #[cfg(feature = "encode")]
        {
            let mut out = [0xcc; 8];
            assert_eq!(
                varcha_power::encode(&i, ip + 4, &mut out),
                Err(Error::Alignment)
            );
            assert_eq!(out, [0xcc; 8]);
            assert_eq!(varcha_power::encode(&i, ip + 8, &mut out), Ok(8));
            let moved = decode(p, &out, ip + 8, State::default(), true).unwrap().0;
            assert_eq!(moved.operands, i.operands);
        }
    }
}
