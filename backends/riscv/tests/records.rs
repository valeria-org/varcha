//! Compact decoder, owned 32-byte `Inst`, `STRICT`, and `RV32`/`RV64` tests.

use core::mem::size_of;
use varcha_core::{Error, Flow, Profile, State, Target};
use varcha_riscv::*;

#[test]
fn record_sizes_are_32_bytes() {
    assert_eq!(size_of::<CompactInstruction<'_>>(), 32);
    assert_eq!(size_of::<Inst>(), 32);
}

#[test]
fn profile_validation_and_next_ip() {
    assert!(check_profile(DEFAULT).is_ok());
    assert_eq!(DEFAULT, RV64);
    assert!(check_profile(RV32).is_ok());
    assert_eq!(
        check_profile(Profile::new(Target::X86, 64)),
        Err(Error::Unsupported)
    );
    assert_eq!(
        check_profile(Profile::new(Target::Riscv, 16)),
        Err(Error::Profile)
    );
    assert_eq!(
        check_profile(RV64.with_options(1 << 10)),
        Err(Error::Profile)
    );
    assert_eq!(
        check_profile(RV64.with_extensions(1 << 40)),
        Err(Error::Profile)
    );

    assert_eq!(RV32.next_ip(0xffff_fffc, 4), 0);
    assert_eq!(RV32.next_ip(0xffff_fffe, 2), 0);
    assert_eq!(RV64.next_ip(0xffff_fffc, 4), 0x1_0000_0000);
    assert_eq!(
        decode(RV32, &[0x01, 0x00], 0x1_0000_0000, State::default(), true),
        Err(Error::Range)
    );
    assert_eq!(
        decode(
            RV64I.with_options(opt::STRICT),
            &[0x13, 0, 0, 0],
            0x1002,
            State::default(),
            true
        ),
        Err(Error::Alignment)
    );
    assert_eq!(
        decode(RV64, &[0x00, 0x00], 0x1000, State::default(), true),
        Err(Error::Invalid)
    );
    assert_eq!(
        decode(RV64, &[0x13], 0x1000, State::default(), false),
        Err(Error::NeedMore(1))
    );
    assert_eq!(
        decode(RV64, &[0x13], 0x1000, State::default(), true),
        Err(Error::Truncated)
    );
    assert_eq!(
        decode(RV64, &[0x13, 0x00, 0x00], 0x1000, State::default(), false),
        Err(Error::NeedMore(1))
    );
    assert_eq!(
        decode(RV64, &[0x13, 0x00, 0x00], 0x1000, State::default(), true),
        Err(Error::Truncated)
    );
}

#[test]
fn strict_vs_default_availability() {
    // clz a0, a1 (Zbb): 0x60059513
    let clz = 0x6005_9513u32.to_le_bytes();
    let (inst, _) = decode(RV64, &clz, 0x1000, State::default(), true).unwrap();
    assert_eq!(inst.mnemonic, "clz");
    assert!(!inst.available);

    let strict = RV64.with_options(opt::STRICT);
    assert_eq!(
        decode(strict, &clz, 0x1000, State::default(), true),
        Err(Error::Profile)
    );

    let with_zbb = RV64
        .with_extensions(ext::GC | ext::ZBB)
        .with_options(opt::STRICT);
    let (ok, _) = decode(with_zbb, &clz, 0x1000, State::default(), true).unwrap();
    assert!(ok.available);
    assert_eq!(ok.mnemonic, "clz");

    // c.addi4spn / c.nop unavailable on RV64I unless C/ZCA enabled
    let cnop = [0x01, 0x00];
    let (c, _) = decode(RV64I, &cnop, 0x1000, State::default(), true).unwrap();
    assert!(!c.available);
    assert_eq!(
        decode(
            RV64I.with_options(opt::STRICT),
            &cnop,
            0x1000,
            State::default(),
            true
        ),
        Err(Error::Profile)
    );
}

#[test]
fn compact_and_inst_round_trips() {
    // c.nop, addi a0, a1, 5, ret (c.jr ra), mul a0, a1, a2, clz a0, a1 (unavailable on RV64)
    let stream: &[u8] = &[
        0x01, 0x00, 0x13, 0x85, 0x55, 0x00, 0x82, 0x80, 0x33, 0x85, 0xc5, 0x02, 0x13, 0x95, 0x05,
        0x60,
    ];
    let dec = CompactDecoder::new(RV64).unwrap();
    let mut off = 0usize;
    let mut ip = 0x2000u64;
    let mut idx = 0usize;
    while off < stream.len() {
        let (full, _) = decode(RV64, &stream[off..], ip, State::default(), true).unwrap();
        let (summary, _) = dec
            .scan(&stream[off..], ip, State::default(), idx, true)
            .unwrap();
        let (view, _) = dec
            .read(&stream[off..], ip, State::default(), true)
            .unwrap();
        let owned = dec.decode_inst(&stream[off..], ip, true).unwrap();

        assert_eq!(view.expand(), full);
        assert_eq!(view.summary(idx), summary);
        assert_eq!(view.to_inst(), owned);
        assert_eq!(Inst::from_instruction(&full).unwrap(), owned);
        assert_eq!(Inst::from_bits(owned.to_bits()), Some(owned));
        assert_eq!(owned.to_instruction(RV64, &stream[off..]), full);
        assert_eq!(owned.next_ip(), RV64.next_ip(ip, full.advance));
        assert_eq!(owned.operand_count(), full.operands().len());

        // Reject tampered bit patterns in from_bits.
        let mut bad = owned.to_bits();
        bad[3] ^= 1 << 60;
        assert_eq!(Inst::from_bits(bad), None);

        off += full.bytes.len();
        ip = RV64.next_ip(ip, full.advance);
        idx += 1;
    }
    assert_eq!(idx, 5);
}

#[test]
fn effects_and_flow_checks() {
    #[cfg(feature = "info")]
    {
        // lw a0, 8(sp)
        let lw = 0x0081_2503u32.to_le_bytes();
        let (i, _) = decode(RV64, &lw, 0x1000, State::default(), true).unwrap();
        let eff = effects(&i).unwrap();
        assert!(eff.mem_read && !eff.mem_write && eff.mem_bits == 32);
        assert_eq!(eff.gpr_read, 1 << REG_SP);
        assert_eq!(eff.gpr_write, 1 << REG_A0);
        assert_eq!(eff.flow, Flow::Next);
        assert_eq!(effects_inst(&Inst::from_instruction(&i).unwrap()), eff);

        // jalr zero, ra, 0 (ret)
        let ret = 0x0000_8067u32.to_le_bytes();
        let (i, _) = decode(RV64, &ret, 0x1000, State::default(), true).unwrap();
        assert_eq!(i.flow, Flow::Return);
        assert_eq!(effects(&i).unwrap().gpr_write, 0);

        // amoadd.w.aqrl a0, a1, (a2)
        let amo = 0x06b6_252fu32.to_le_bytes();
        let (i, _) = decode(RV64, &amo, 0x1000, State::default(), true).unwrap();
        let eff = effects(&i).unwrap();
        assert!(
            eff.atomic && eff.mem_read && eff.mem_write && eff.mem_bits == 32 && eff.ordering == 3
        );

        // csrrs a0, mstatus, zero
        let csrr = 0x3000_2573u32.to_le_bytes();
        let (i, _) = decode(RV64, &csrr, 0x1000, State::default(), true).unwrap();
        let eff = effects(&i).unwrap();
        assert_eq!(eff.csr, Some(0x300));
        assert!(eff.csr_read && !eff.csr_write);
    }
    let _ = Flow::Next;
}

#[cfg(all(feature = "format", feature = "encode"))]
#[test]
fn format_aliases_and_no_aliases() {
    let nop = 0x0000_0013u32.to_le_bytes();
    let (i, _) = decode(RV64, &nop, 0x1000, State::default(), true).unwrap();
    let mut s = String::new();
    format(&i, varcha_core::Syntax::Default, &mut s).unwrap();
    assert_eq!(s, "nop");

    let (i_raw, _) = decode(
        RV64.with_options(opt::NO_ALIASES),
        &nop,
        0x1000,
        State::default(),
        true,
    )
    .unwrap();
    s.clear();
    format(&i_raw, varcha_core::Syntax::Default, &mut s).unwrap();
    assert_eq!(s, "addi x0, x0, 0");

    let ret_c = [0x82, 0x80];
    let (i_c, _) = decode(RV64, &ret_c, 0x1000, State::default(), true).unwrap();
    s.clear();
    format(&i_c, varcha_core::Syntax::Default, &mut s).unwrap();
    assert_eq!(s, "ret");
    s.clear();
    format_inst(&Inst::from_instruction(&i_c).unwrap(), &mut s).unwrap();
    assert_eq!(s, "ret");

    let (i_c_raw, _) = decode(
        RV64.with_options(opt::NO_ALIASES),
        &ret_c,
        0x1000,
        State::default(),
        true,
    )
    .unwrap();
    s.clear();
    format(&i_c_raw, varcha_core::Syntax::Default, &mut s).unwrap();
    assert_eq!(s, "c.jr x1");

    let mut out = [0u8; 4];
    assert_eq!(
        encode_inst(&Inst::from_instruction(&i_c).unwrap(), 0x1000, &mut out).unwrap(),
        2
    );
    assert_eq!(&out[..2], &ret_c);
}

#[cfg(all(feature = "encode", feature = "format"))]
#[test]
fn encode_inst_and_format_fuzz_regressions() {
    let dec_i = CompactDecoder::new(RV64I).unwrap();
    let unavail = dec_i.decode_inst(&[0xa5, 0x77], 0x1000, true).unwrap();
    assert!(!unavail.is_available());
    assert_eq!(
        encode_inst(&unavail, 0x1000, &mut [0u8; 4]),
        Err(Error::Profile)
    );

    let full = RV64.with_extensions(ext::GC | ext::Q | ext::ZFH);
    let fmt = |p, bytes: &[u8]| {
        let (i, _) = decode(p, bytes, 0, State::default(), true).unwrap();
        let mut s = String::new();
        format(&i, varcha_core::Syntax::Default, &mut s).unwrap();
        s
    };
    // rm=7 emits `, dyn` and rm=0 omits rounding mode on widening fcvt forms.
    assert_eq!(
        fmt(full, &[0xd3, 0xf1, 0x05, 0xd2]),
        "fcvt.d.w ft3, a1, dyn"
    );
    assert_eq!(fmt(full, &[0xd3, 0x81, 0x05, 0xd2]), "fcvt.d.w ft3, a1");
    assert_eq!(
        fmt(full, &[0xd3, 0xff, 0x08, 0x42]),
        "fcvt.d.s ft11, fa7, dyn"
    );
    assert_eq!(
        fmt(full, &[0xd3, 0x75, 0x29, 0x40]),
        "fcvt.s.h fa1, fs2, dyn"
    );
    assert_eq!(
        fmt(full, &[0x53, 0xf5, 0x05, 0xd6]),
        "fcvt.q.w fa0, a1, dyn"
    );
    // Compressed shift HINTs with shamt=0 emit c.*64 in NO_ALIASES mode.
    assert_eq!(
        fmt(RV32.with_options(opt::NO_ALIASES), &[0x02, 0x0a]),
        "c.slli64 x20"
    );
    assert_eq!(
        fmt(RV32.with_options(opt::NO_ALIASES), &[0x01, 0x87]),
        "c.srai64 x14"
    );
    assert_eq!(
        fmt(RV32.with_options(opt::NO_ALIASES), &[0x81, 0x80]),
        "c.srli64 x9"
    );
    // RV32-only high CSR names stay numeric in RV64 mode.
    assert_eq!(fmt(RV64, &[0xf3, 0x23, 0xa2, 0x31]), "csrrs t2, 0x31a, tp");
    assert_eq!(fmt(RV64, &[0xf3, 0x64, 0x0b, 0x31]), "csrrsi s1, 0x310, 22");
    assert_eq!(
        fmt(RV32, &[0xf3, 0x23, 0xa2, 0x31]),
        "csrrs t2, menvcfgh, tp"
    );
    assert_eq!(fmt(RV64, &[0xf3, 0x22, 0x00, 0xc8]), "csrr t0, 0xc80");
}
