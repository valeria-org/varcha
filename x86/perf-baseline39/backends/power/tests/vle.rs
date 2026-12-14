//! Offline Power VLE checks from NXP VLEPEM Rev. 0 and GNU binutils.
use std::collections::BTreeSet;
use varcha_core::{
    Error, Flow, Instruction,
    Operand::{Imm, Mem, Reg, Signed, Target as To},
    Profile, State,
};
use varcha_power::{vle::*, *};
const P: Profile = PPC32.with_options(VLE);

fn one(bytes: &[u8], ip: u64) -> Instruction<'_> {
    let (i, state) = decode(P, bytes, ip, State::default(), true).unwrap();
    assert_eq!(
        (i.bytes, i.advance, state),
        (bytes, bytes.len() as u64, State::default())
    );
    assert!(i.available && integer::effects(&i).is_some());
    assert!(fp::effects(&i).is_none() && vector::effects(&i).is_none());
    #[cfg(feature = "encode")]
    {
        let mut out = [0xaa; 4];
        let n = encode(&i, ip, &mut out).unwrap();
        assert_eq!(&out[..n], bytes);
    }
    #[cfg(feature = "asm")]
    {
        let rebuilt = from_code(P, ip, i.code, i.operands()).unwrap();
        assert_eq!(rebuilt, Instruction { bytes: &[], ..i });
    }
    i
}

#[test]
fn every_first_halfword() {
    let mut ids = BTreeSet::new();
    let mut forms = [0u32; 3];
    for h in 0..=u16::MAX {
        let b = h.to_be_bytes();
        let short = !matches!(h >> 12, 1 | 3 | 5 | 7);
        let result = decode(P, &b, 0, State::default(), false);
        if !short {
            assert_eq!(result, Err(Error::NeedMore(2)));
            assert_eq!(
                decode(P, &b, 0, State::default(), true),
                Err(Error::Truncated)
            );
            forms[0] += 1;
        } else if result.is_ok() {
            let i = one(&b, 0);
            ids.insert(i.code);
            forms[1] += 1;
        } else {
            assert_eq!(result, Err(Error::Unsupported));
            forms[2] += 1;
        }
    }
    assert_eq!(forms, [16384, 41132, 8020]);
    assert_eq!(ids.len(), 64);
}

#[test]
fn conditional_branch_fields_flow_and_aliases() {
    for (word, ip, target, bo, bi, alias) in [
        (0xe714u32, 0x128, 0x150, 1, 3, "se_bso 0x150"),
        (0xe2fb, 0xc, 2, 0, 2, "se_bne 0x2"),
        (0xe6fc, 0x18, 0x10, 1, 2, "se_beq 0x10"),
        (0x7a03_ffcc, 0x34, 0, 0, 3, "e_bns 0x0"),
        (0x7a1f_0001, 0x38, 0x38, 1, 15, "e_bsol cr3, 0x38"),
        (0x7a16_008c, 0x14, 0xa0, 1, 6, "e_beq cr1, 0xa0"),
        (0x7a20_000c, 0, 12, 2, 0, "e_bdnz 0xc"),
        (0x7a30_fff5, 0xc, 0, 3, 0, "e_bdzl 0x0"),
        (0x7a25_0004, 0, 4, 2, 5, "e_bc 2, 5, 0x4"),
    ] {
        let short = word <= 0xffff;
        let lk = !short && word & 1 != 0;
        let b = word.to_be_bytes();
        let i = one(if short { &b[2..] } else { &b[..] }, ip);
        assert_eq!(
            i.code,
            if short {
                SE_BC
            } else if lk {
                E_BCL
            } else {
                E_BC
            }
        );
        assert_eq!(i.operands(), &[Imm(bo), Imm(bi), To(target)]);
        assert_eq!(i.flow, if lk { Flow::Call } else { Flow::Conditional });
        assert_eq!(i.effects.read, if bo < 2 { 1 << (31 - bi) } else { 0 });
        assert_eq!(i.effects.written, 0);
        let ctr = if bo >= 2 { READ_CTR | WRITE_CTR } else { 0 };
        assert_eq!(i.modifiers, ctr | if lk { LINK | WRITE_LR } else { 0 });
        #[cfg(feature = "format")]
        {
            let mut s = String::new();
            format_aliases(&i, true, &mut s).unwrap();
            assert_eq!(s, alias);
            s.clear();
            format_aliases(&i, false, &mut s).unwrap();
            assert_eq!(s, format!("{} {bo}, {bi}, 0x{target:x}", i.mnemonic));
        }
        #[cfg(not(feature = "format"))]
        let _ = alias;
    }
}

#[test]
fn all_long_branch_selectors_and_sign_edges() {
    for bo in 0..4 {
        for bi in 0..16 {
            for lk in 0..2 {
                for diff in [-32768i32, -2, 0, 2, 32766] {
                    let w = 0x7a00_0000 | bo << 20 | bi << 16 | ((diff as u32) & 0xfffe) | lk;
                    let dest = 0xffff_fffeu32.wrapping_add_signed(diff);
                    let b = w.to_be_bytes();
                    let i = one(&b, 0xffff_fffe);
                    assert_eq!(
                        i.operands(),
                        &[Imm(bo.into()), Imm(bi.into()), To(dest.into())]
                    );
                    assert_eq!(i.effects.read, if bo < 2 { 0x8000_0000 >> bi } else { 0 });
                    assert_eq!(
                        i.modifiers & (READ_CTR | WRITE_CTR),
                        if bo < 2 { 0 } else { READ_CTR | WRITE_CTR }
                    );
                }
            }
        }
    }
    for n in 0..4 {
        let b = 0x7a12_0004u32.to_be_bytes();
        let need = if n < 2 { 2 } else { 4 };
        assert_eq!(
            decode(P, &b[..n], 0, State::default(), false),
            Err(Error::NeedMore(need - n))
        );
        assert_eq!(
            decode(P, &b[..n], 0, State::default(), true),
            Err(Error::Truncated)
        );
    }
}

#[cfg(feature = "format")]
#[test]
fn aliases_preserve_original_branch_operand_links() {
    use varcha_core::printing::{Part, Printer, Role};
    let i = one(&[0x7a, 0x16, 0x00, 0x8c], 0x14);
    let mut text = String::new();
    let mut parts = Vec::new();
    let mut collect = |t: Part| {
        if matches!(t.role, Role::Register | Role::Address) {
            parts.push((t.role, t.operand));
        }
    };
    render(
        &i,
        &mut Printer::new(&mut text, Default::default(), None, Some(&mut collect)),
    )
    .unwrap();
    assert_eq!(text, "e_beq cr1, 0xa0");
    assert_eq!(parts, [(Role::Register, Some(1)), (Role::Address, Some(2))]);
}

#[cfg(feature = "asm")]
#[test]
fn typed_control_flow_and_range_checks() {
    use Condition::*;
    use Width::*;
    let ip = 0x0200_0000;
    for (width, condition, link, code, limit) in [
        (Short, Always, false, SE_B, 256),
        (Short, Always, true, SE_BL, 256),
        (Short, Set(2), false, SE_BC, 256),
        (Long, Always, false, E_B, 1 << 24),
        (Long, Always, true, E_BL, 1 << 24),
        (Long, Clear(15), false, E_BC, 32768),
        (Long, CounterNonzero, true, E_BCL, 32768),
        (Long, CounterZero, false, E_BC, 32768),
    ] {
        for dest in [ip - limit, ip + limit - 2] {
            let i = vle::branch(P, ip, dest, width, condition, link).unwrap();
            assert_eq!(i.code, code);
            assert_eq!(i.advance, if width == Short { 2 } else { 4 });
            let mut out = [0; 4];
            let n = encode(&i, ip, &mut out).unwrap();
            let decoded = one(&out[..n], ip);
            assert_eq!(decoded.operands().last(), Some(&To(dest)));
            assert_eq!(decoded.effects, i.effects);
            assert_eq!(decoded.modifiers, i.modifiers);
        }
        for dest in [ip - limit - 2, ip + limit, 1 << 32] {
            assert_eq!(
                vle::branch(P, ip, dest, width, condition, link),
                Err(Error::Range)
            );
        }
        assert_eq!(
            vle::branch(P, ip, ip + 1, width, condition, link),
            Err(Error::Alignment)
        );
    }
    for (width, c, link) in [
        (Short, CounterNonzero, false),
        (Short, Set(0), true),
        (Short, Clear(4), false),
        (Long, Set(16), true),
    ] {
        assert_eq!(vle::branch(P, 0, 0, width, c, link), Err(Error::Operand));
    }
    assert_eq!(
        vle::branch(PPC32, 0, 0, Short, Always, false),
        Err(Error::Profile)
    );
    assert_eq!(
        vle::branch(P, 1, 2, Long, Always, false),
        Err(Error::Alignment)
    );
}

#[cfg(feature = "encode")]
#[test]
fn branch_edits_are_checked_before_emission() {
    let mut i = one(&[0xe6, 0xff], 0);
    assert_eq!(i.operands[2], To(0xffff_fffe));
    let mut out = [0x55; 4];
    assert_eq!(encode(&i, 0xffff_fffc, &mut out), Ok(2));
    assert_eq!(out, [0xe6, 1, 0x55, 0x55]);
    assert_eq!(encode(&i, 254, &mut []), Err(Error::Capacity(2)));
    assert_eq!(encode(&i, 256, &mut []), Err(Error::Range));
    i.operands[2] = To(0x1000);
    assert_eq!(encode(&i, 0, &mut out), Err(Error::Range));
    i.code = E_BC;
    assert_eq!(encode(&i, 0, &mut out), Ok(4));
    assert_eq!(out, [0x7a, 0x12, 0x10, 0]);
    i.operands[0] = Imm(2);
    assert_eq!(encode(&i, 0, &mut out), Err(Error::Operand));
    i.modifiers = READ_CTR | WRITE_CTR;
    assert_eq!(encode(&i, 0, &mut out), Ok(4));
    assert_eq!(out, [0x7a, 0x22, 0x10, 0]);
    i.operands[1] = Imm(16);
    assert_eq!(encode(&i, 0, &mut out), Err(Error::Range));
    assert_eq!(out, [0x7a, 0x22, 0x10, 0]);
}

#[test]
fn register_banks_cr_and_xer() {
    assert_eq!(one(&[3, 7], 0).operands(), &[Reg(7), Reg(8)]);
    assert_eq!(one(&[2, 0x2f], 0).operands(), &[Reg(23), Reg(2)]);
    let i = one(&[0x41, 0xe6], 0);
    assert_eq!(i.modifiers, WRITE_XER);
    assert_eq!(i.operands(), &[Reg(6), Reg(30)]);
    assert_eq!((i.effects.reads, i.effects.writes), (3, 1));
    for b in [[0x0c, 0x10], [0x2b, 0x63], [0x22, 0xbc], [0x66, 0x74]] {
        let i = one(&b, 0);
        assert_eq!(
            (i.effects.written, i.modifiers, i.effects.writes),
            (CR0, READ_XER, 0)
        );
    }
    assert_eq!(one(&[0x20, 0], 0).operands[1], Imm(1));
    assert_eq!(one(&[0x21, 0xf0], 0).operands[1], Imm(32));
    assert_eq!(one(&[0x2c, 6], 0).effects.reads, 0);
    assert_eq!(one(&[0x66, 0x74], 0).effects.cleared, 0x8000_0000);
    assert_eq!(one(&[0x63, 0x17], 0).effects.reads, 0);
    assert_eq!(one(&[0x47, 0x01], 0).modifiers, READ_XER | RECORD);
    let i = one(&[0x7c, 0x98, 0, 0x20], 0);
    assert_eq!((i.effects.read, i.effects.written), (CR0 >> 24, CR1));
    let i = one(&[0x7c, 0, 1, 0x82], 0);
    assert_eq!(i.effects.cleared, 0x8000_0000);
    let i = one(&[0x7f, 0xa3, 2, 2], 0);
    assert_eq!((i.effects.read, i.effects.written), (0x9000_0000, 4));
    let i = one(&[0x18, 0x46, 0xa9, 0x37], 0);
    assert_eq!(i.operands(), &[Imm(2), Reg(6), Signed(14080)]);
    assert_eq!(i.effects.written, CR0 >> 8);
    assert_eq!(
        one(&[0x18, 0x84, 0x9a, 0x37], 0).modifiers,
        RECORD | READ_XER | WRITE_XER
    );
    assert_eq!(one(&[0x76, 0x64, 0x6a, 0x1e], 0).effects.reads, 3);
    assert_eq!(one(&[0x74, 0x24, 0x68, 0x63], 0).effects.reads, 2);
    for code in [0u8, 2] {
        assert_eq!(one(&[0, code], 0).flow, Flow::Trap);
    }
    for code in 8..=12 {
        assert_eq!(one(&[0, code], 0).flow, Flow::Return);
    }
}

#[test]
fn scaled_and_split_immediates() {
    for arg in 0..2048 {
        let shift = (arg >> 8 & 3) * 8;
        let mut bytes = [if arg & 0x400 == 0 { 0 } else { 255 }; 4];
        bytes[shift / 8] = arg as u8;
        let expected = u32::from_le_bytes(bytes);
        for (code, imm) in [
            (0x1846_8000, Signed((expected as i32).into())),
            (0x1846_c000, Imm(expected.into())),
        ] {
            let wire = (code | arg as u32).to_be_bytes();
            let i = one(&wire, 0);
            assert_eq!(i.operands[2], imm);
            #[cfg(feature = "asm")]
            if expected == 0 || expected == u32::MAX {
                let built = from_code(P, 0, code & 0xfc00_f800, i.operands()).unwrap();
                let mut out = [0; 4];
                encode(&built, 0, &mut out).unwrap();
                assert_eq!(out[2] & 3, 0);
            }
        }
    }
    for (word, value) in [
        (0x7006_1b33u32, Signed(209715)),
        (0x7000_4000, Signed(-524288)),
        (0x701f_3fff, Signed(524287)),
        (0x73ec_b5ef, Signed(-529)),
        (0x73e1_aee0, Imm(65248)),
        (0x70b4_d345, Imm(41797)),
    ] {
        assert_eq!(one(&word.to_be_bytes(), 0).operands[1], value);
    }
}

#[test]
fn register_ranges_update_and_zero_base() {
    let short = one(&[0xcf, 0x60], 0);
    assert_eq!(integer::effects(&short).unwrap().gpr_read, 1);
    let wide = one(&[0x58, 0xe0, 0x18, 0x38], 0);
    assert_eq!(integer::effects(&wide).unwrap().gpr_read, 0);
    assert_eq!(wide.modifiers, ZERO_BASE);
    let update = one(&[0x18, 0xe5, 0, 0xcc], 0);
    assert_eq!(update.modifiers, WRITEBACK);
    let half = one(&[0x18, 0xe1, 1, 0x3e], 0);
    assert_eq!(half.mnemonic, "e_lhzu");
    let Mem(m) = half.operands[1] else { panic!() };
    assert_eq!((m.base, m.width, m.displacement), (1, 16, 62));
    let masks = integer::effects(&update).unwrap();
    assert_eq!(
        (masks.gpr_read, masks.gpr_written),
        (1 << 5, 1 << 7 | 1 << 5)
    );
    let multiple = one(&[0x18, 0xa3, 8, 24], 0);
    assert_eq!(
        integer::effects(&multiple).unwrap().gpr_written,
        0xffff_ffe0
    );
    let Mem(m) = multiple.operands[1] else {
        panic!()
    };
    assert_eq!(m.width, 27 * 32);
    let store = one(&[0x18, 0, 9, 0], 0);
    assert_eq!(integer::effects(&store).unwrap().gpr_read, u32::MAX);
    for w in [
        0x18e0_013eu32,
        0x18e7_013e,
        0x1800_0400,
        0x1800_0800,
        0x18a5_0800,
    ] {
        assert_eq!(
            decode(P, &w.to_be_bytes(), 0, State::default(), true),
            Err(Error::Invalid)
        );
    }
}

#[test]
fn volatile_context_transfers() {
    use ContextGroup::*;
    for (selector, group, width) in [
        (0, Gpr, 352),
        (1, Spr, 128),
        (4, Srr, 64),
        (5, Csrr, 64),
        (6, Dsrr, 64),
        (7, Mcsrr, 64),
    ] {
        for load in [true, false] {
            let w = 0x1801_1080u32 | selector << 21 | u32::from(!load) << 8;
            let b = w.to_be_bytes();
            let i = one(&b, 0);
            assert_eq!(context_transfer(&i), Some(ContextTransfer { group, load }));
            let [Mem(m)] = i.operands() else { panic!() };
            assert_eq!((m.width, m.base, m.displacement), (width, 1, -128));
            assert_eq!(
                (i.effects.reads, i.effects.writes),
                (load as u8, (!load) as u8)
            );
            let gprs = integer::effects(&i).unwrap();
            let data = if group == Gpr { 0x1ff9 } else { 0 };
            assert_eq!(gprs.gpr_written, if load { data } else { 0 });
            assert_eq!(gprs.gpr_read, if load { 2 } else { 2 | data });
            if group == Spr {
                assert_eq!(
                    i.modifiers,
                    if load {
                        WRITE_CTR | WRITE_XER | WRITE_LR
                    } else {
                        READ_CTR | READ_XER | READ_LR
                    }
                );
                assert_eq!(
                    if load {
                        i.effects.written
                    } else {
                        i.effects.read
                    },
                    u32::MAX
                );
            }
        }
    }
}
