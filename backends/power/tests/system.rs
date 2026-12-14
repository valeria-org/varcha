//! Static reference examples from the Power ISA 3.1C diagrams and LLVM.
use varcha_core::{
    Error, Flow, Instruction,
    Operand::{Imm, Mem, Reg},
    Profile, State,
};
use varcha_power::{
    system::{self, Op, Privilege::*, Spr, special::*},
    *,
};
const P8: Profile = PPC64.with_options(POWER8);
const P9: Profile = PPC64.with_options(POWER9);
const FULL: Profile = PPC64.with_options(POWER10);

fn inspect(word: u32, f: impl Fn(&Instruction<'_>)) {
    for p in [FULL, FULL.with_options(POWER10 | LITTLE_ENDIAN)] {
        let raw = if p == FULL {
            word.to_be_bytes()
        } else {
            word.to_le_bytes()
        };
        let i = decode(p, &raw, 0, State::default(), true).unwrap().0;
        assert!(i.available);
        let op = Op::of(&i).unwrap();
        assert_eq!(i.mnemonic, op.mnemonic());
        assert_eq!(i.advance, 4);
        #[cfg(feature = "encode")]
        {
            let mut out = [0; 4];
            encode(&i, 0x1000, &mut out).unwrap();
            assert_eq!(out, raw);
        }
        f(&i);
    }
}

#[cfg(feature = "format")]
fn text(i: &Instruction<'_>, alias: bool) -> String {
    let mut s = String::new();
    format_aliases(i, alias, &mut s).unwrap();
    s
}

#[test]
fn special_register_selector_and_direction() {
    assert_eq!(system::sprs().len(), 124);
    assert_eq!(Spr::select("ctrl", false).unwrap().number, 136);
    assert_eq!(Spr::select("CTRL", true).unwrap().number, 152);
    assert_eq!(Spr::select("tbu", true).unwrap().number, 285);
    assert_eq!(Spr::select("tbu", false).unwrap().number, 269);
    assert!(Spr::select("pvr", true).is_none());
    assert!(Spr::select("", false).is_none());
    assert!(Spr::from_number(1024).is_none());
    let mut counts = [0usize; 2];
    for number in 0..1024_u16 {
        let path = Spr::from_number(number);
        for write in [false, true] {
            let access = path.and_then(|s| s.access(write));
            let xfx = u32::from(number & 31) << 16 | u32::from(number >> 5) << 11;
            let w = (if write { 0x7fe0_03a6 } else { 0x7fe0_02a6 }) | xfx;
            let raw = w.to_be_bytes();
            let i = decode(FULL, &raw, 0, State::default(), true).unwrap().0;
            assert_eq!(i.available, access.is_some());
            let n = Imm(number.into());
            assert_eq!(
                i.operands(),
                if write { [n, Reg(31)] } else { [Reg(31), n] }
            );
            if let Some(level) = access {
                counts[usize::from(write)] += 1;
                let path = path.unwrap();
                if !path.name.is_empty() {
                    assert_eq!(Spr::select(path.name, write), Some(path));
                }
                let m = system::info(&i).unwrap();
                assert_eq!(m.privilege, level);
                assert_eq!(m.spr, Some(path));
                let nop = matches!(number, 158 | 808..=811);
                assert_eq!(m.no_op, nop);
                let g = integer::effects(&i).unwrap();
                assert_eq!(
                    (g.gpr_read, g.gpr_written),
                    match (write, nop) {
                        (_, true) => (0, 0),
                        (true, false) => (1 << 31, 0),
                        _ => (0, 1 << 31),
                    }
                );
                #[cfg(feature = "asm")]
                {
                    let j = path.assemble(FULL, 0, write, 31).unwrap();
                    assert_eq!(j, Instruction { bytes: &[], ..i });
                }
            } else {
                assert!(system::info(&i).is_none());
                assert_eq!(i.effects, Default::default());
                #[cfg(feature = "encode")]
                assert_eq!(encode(&i, 0, &mut []), Err(Error::Invalid));
            }
        }
    }
    assert_eq!(counts, [119, 108]);
    inspect(0x7c8f_caa6, |i| {
        assert_eq!(system::info(i).unwrap().special_read, TAR);
        #[cfg(feature = "format")]
        {
            assert_eq!(text(i, true), "mftar r4");
            assert_eq!(text(i, false), "mfspr r4, 815");
        }
    });
    inspect(0x7ffe_23a6, |i| {
        let m = system::info(i).unwrap();
        assert!(m.no_op && !m.spr_read && !m.spr_written);
        assert_eq!(m.privilege, Supervisor);
    });
}

#[test]
fn control_state_and_conditional_privilege() {
    for (w, name, privilege, state) in [
        (0x4c00_0024, "rfid", Supervisor, SRR0 | SRR1),
        (0x4c00_00a4, "rfscv", Supervisor, LR | CTR),
        (0x4c00_0224, "hrfid", Hypervisor, HSRR0 | HSRR1),
        (0x4c00_0264, "urfid", Ultravisor, USRR0 | USRR1),
    ] {
        inspect(w, |i| {
            let m = system::info(i).unwrap();
            assert_eq!(
                (i.mnemonic, i.flow, m.privilege),
                (name, Flow::Return, privilege)
            );
            assert_eq!((m.special_read, m.special_written), (MSR | state, MSR));
        });
    }
    inspect(0x4c00_02e4, |i| {
        assert_eq!(i.flow, Flow::Stop);
        assert_eq!(system::info(i).unwrap().special_read, PSSCR);
    });
    for (xo, name, privilege) in [
        (78, "msgsndu", Ultravisor),
        (110, "msgclru", Ultravisor),
        (142, "msgsndp", Supervisor),
        (174, "msgclrp", Supervisor),
        (206, "msgsnd", Hypervisor),
        (238, "msgclr", Hypervisor),
    ] {
        inspect(0x7c00_2800 | xo << 1, |i| {
            assert_eq!((i.mnemonic, i.operands()), (name, &[Reg(5)][..]));
            assert_eq!(integer::effects(i).unwrap().gpr_read, 32);
            assert_eq!(system::info(i).unwrap().privilege, privilege);
        });
    }
    inspect(0x7c83_1264, |i| {
        assert_eq!(i.operands(), [Reg(2), Reg(4), Imm(0), Imm(1), Imm(1)]);
        assert_eq!(integer::effects(i).unwrap().gpr_read, 20);
        let m = system::info(i).unwrap();
        assert!(m.requires_sf);
        assert_eq!(m.privilege, SupervisorOrHypervisor);
    });
    inspect(0x7c83_1224, |i| {
        assert_eq!(system::info(i).unwrap().privilege, Supervisor)
    });
    inspect(0x7c41_26a6, |i| {
        assert_eq!(i.operands(), [Reg(2), Reg(4), Imm(1)]);
        assert!(system::info(i).unwrap().implementation_specific);
    });
    inspect(0x7c40_27a7, |i| {
        assert_eq!(
            (i.mnemonic, i.effects.reads, i.effects.writes),
            ("slbfee.", 2, 1)
        );
        assert_eq!(i.effects.written, CR0);
        assert_eq!(i.effects.cleared, 0xc000_0000);
        assert_eq!(i.modifiers, READ_XER | RECORD);
    });
}

#[test]
fn block_addresses_copy_and_hash() {
    inspect(0x7c00_122c, |i| {
        assert_eq!(i.mnemonic, "dcbt");
        assert_eq!(i.effects, Default::default());
        assert!(system::info(i).unwrap().address_only);
        assert_eq!(integer::effects(i).unwrap().gpr_read, 4);
        #[cfg(feature = "format")]
        {
            assert_eq!(text(i, true), "dcbt 0, r2");
            assert_eq!(text(i, false), "dcbt 0, r2, 0");
        }
    });
    inspect(0x7c60_122c, |i| {
        assert!(system::info(i).unwrap().undefined_hint)
    });
    inspect(0x7c00_07ec, |i| {
        assert_eq!((i.mnemonic, i.effects.writes), ("dcbz", 1));
        // RA=0 suppresses the base, RB=0 still names r0.
        assert_eq!(integer::effects(i).unwrap().gpr_read, 1);
    });
    inspect(0x7c20_3e0c, |i| {
        assert!(matches!(i.operands(),[Mem(m)] if m.width==1024 && m.index==7 && m.scale==1));
        assert_eq!(i.effects.reads, 1);
        assert_eq!(system::info(i).unwrap().special_written, COPY_BUFFER);
    });
    for (w, level) in [(0x7c22_3f0d, Problem), (0x7c02_3f0d, Supervisor)] {
        inspect(w, |i| {
            let m = system::info(i).unwrap();
            assert!(m.conditional_store);
            assert_eq!(m.privilege, level);
            assert_eq!(m.special_read, COPY_BUFFER | XER);
            assert_eq!((i.effects.writes, i.effects.written), (1, CR0));
            assert_eq!(i.effects.cleared, 0xc000_0000);
            assert_eq!(integer::effects(i).unwrap().gpr_read, 132);
        });
    }
    for (w, d) in [(0x7fe3_2525, -8), (0x7c03_2d64, -512)] {
        inspect(w, |i| {
            assert!(
                matches!(i.operands[1],Mem(m) if m.width==64 && m.base==3 && m.displacement==d)
            );
            let m = system::info(i).unwrap();
            assert_eq!(m.special_read, HASHPKEYR);
            assert_eq!(m.conditional_trap, d == -512);
            assert_eq!(i.effects.reads, if d == -8 { 1 } else { 3 });
        });
    }
}

#[test]
fn invalid_reserved_and_revision_fields() {
    for w in [
        0x7c00_3e0cu32,
        0x7c22_3f0c,
        0x7c40_27a6,
        0x7c00_0524,
        0x7c00_0564,
        0x7c0c_0224,
        0x7c0e_0264,
        0x7c10_0264,
        0x4c00_0025,
    ] {
        assert_eq!(
            decode(FULL, &w.to_be_bytes(), 0, State::default(), true),
            Err(Error::Invalid),
            "{w:08x}"
        );
    }
    for w in [
        0x7c40_00acu32,
        0x7ca0_00ac,
        0x7ce0_00ac,
        0x7ca0_03e4,
        0x7c60_003c,
    ] {
        let raw = w.to_be_bytes();
        let i = decode(FULL, &raw, 0, State::default(), true).unwrap().0;
        assert!(!i.available);
        assert_eq!(i.effects, Default::default());
        assert!(system::info(&i).is_none());
    }
    for (p, w) in [
        (PPC32, 0x4c00_0024u32),
        (PPC64, 0x7c00_002c),
        (P8, 0x7c20_3e0c),
        (P9, 0x7c02_3f0d),
        (P9, 0x7c80_10ac),
        (P8, 0x7c83_1264),
        (P8, 0x7c41_26a6),
        (P9, 0x7c41_06a4),
        (P9, 0x7fe3_2525),
        (P9, 0x7c40_003c),
    ] {
        assert_eq!(
            decode(p, &w.to_be_bytes(), 0, State::default(), true),
            Err(Error::Unsupported),
            "{w:08x}"
        );
    }
    inspect(0x7c43_003c, |i| assert!(system::info(i).unwrap().no_op));
    inspect(0x7c20_003c, |i| assert_eq!(i.modifiers, READ_RESERVATION));
}

// Book I pp. 68, 70 and 71 explicitly exclude little-endian execution.
// Indexed zero-count cases do not grant LE support to an instruction.
#[test]
fn classic_endian_restrictions() {
    for p in [
        PPC32,
        PPC32.with_options(VMX),
        PPC64,
        PPC64.with_options(VSX),
        P8,
        P9,
        FULL,
    ] {
        let le = p.with_options(p.options | LITTLE_ENDIAN);
        for (w, name) in [
            (0xbba4_fff4u32, "lmw"),
            (0xbfa0_0000, "stmw"),
            (0x7fcc_64aa, "lswi"),
            (0x7fe1_05aa, "stswi"),
            (0x7c67_4c2a, "lswx"),
            (0x7c67_4d2a, "stswx"),
        ] {
            let raw = w.to_be_bytes();
            let i = decode(p, &raw, 0, State::default(), true).unwrap().0;
            assert_eq!(i.mnemonic, name);
            assert_eq!(
                decode(le, &w.to_le_bytes(), 0, State::default(), true),
                Err(Error::Unsupported)
            );
            #[cfg(feature = "encode")]
            assert_eq!(
                encode(&Instruction { profile: le, ..i }, 0, &mut []),
                Err(Error::Unsupported)
            );
        }
    }
}

#[cfg(feature = "asm")]
#[test]
fn builders_and_edits() {
    let path = Spr::select("BESCRS", true).unwrap();
    let m = system::info(&path.assemble(FULL, 0, true, 12).unwrap()).unwrap();
    assert!(m.spr_read && m.spr_written);
    assert_eq!((m.special_read, m.special_written), (BESCR, BESCR));
    assert_eq!(path.assemble(FULL, 0, true, 32), Err(Error::Operand));
    let op = Op::select("tlbie").unwrap();
    let mut i = op
        .assemble(FULL, 0, &[Reg(2), Reg(4), Imm(0), Imm(1), Imm(1)])
        .unwrap();
    i.operands[2] = Imm(2);
    let mut out = [0; 4];
    encode(&i, 0, &mut out).unwrap();
    assert_eq!(out, 0x7c8b_1264u32.to_be_bytes());
    i.operands[2] = Imm(4);
    assert_eq!(encode(&i, 0, &mut []), Err(Error::Range));
    i.operands[2] = Imm(3);
    assert_eq!(encode(&i, 0, &mut []), Err(Error::Invalid));
    assert_eq!(
        op.assemble(PPC32.with_options(VLE), 0, i.operands()),
        Err(Error::Profile)
    );
    assert_eq!(op.assemble(FULL, 0, &[Reg(0)]), Err(Error::Operand));
    assert_eq!(op.assemble(FULL, 2, i.operands()), Err(Error::Alignment));
    let mut cp = Op::select("copy").unwrap().example().unwrap();
    let Mem(m) = &mut cp.operands[0] else {
        panic!()
    };
    m.width = 8;
    assert_eq!(encode(&cp, 0, &mut []), Err(Error::Operand));
}
