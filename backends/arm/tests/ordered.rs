use varcha_arm::{atomic::Order, ordered::*, *};
#[cfg(feature = "encode")]
use varcha_core::Error;
#[cfg(feature = "asm")]
use varcha_core::Operand::{Imm, Mem, Reg};
use varcha_core::{Profile, State};

const P: Profile = A64.with_extensions(ext::LRCPC3 | ext::LSCP);

#[test]
fn profiles_and_transfer_widths() {
    let mut ids = std::collections::BTreeSet::new();
    for f in forms() {
        let i = f.example();
        assert!(ids.insert(i.code));
        assert_eq!(i.mnemonic, f.mnemonic());
        assert_eq!(Form::of(&i), Some(f));
        assert!(i.available && i.bytes.is_empty());
        let meta = info(&i).unwrap();
        assert!(!meta.constrained && meta.tagchecked);
        assert_eq!(meta.elements, if f.pair() { 2 } else { 1 });
        assert_eq!(
            meta.order,
            if f.mnemonic() == "ldap" {
                Order::Acquire
            } else if f.load() {
                Order::AcquirePc
            } else {
                Order::Release
            }
        );
        assert_eq!(meta.writeback, i.modifiers & WRITEBACK != 0);
        #[cfg(feature = "asm")]
        assert_eq!(f.assemble(i.profile, 0, i.operands()), Ok(i));
        #[cfg(feature = "encode")]
        {
            let mut out = [0; 4];
            encode(&i, 0, &mut out).unwrap();
            let disabled = decode(A64, &out, 0, State::default(), true).unwrap().0;
            assert_eq!(info(&disabled), Some(meta));
            assert!(!disabled.available);
            let mut untouched = [0; 4];
            assert_eq!(encode(&disabled, 0, &mut untouched), Err(Error::Profile));
            assert_eq!(untouched, [0; 4]);
        }
    }
    assert_eq!(ids.len(), 27);
    for w in [0x0d41_8420u32, 0x4d01_8420, 0x1dd0_0be0, 0x1d0f_f87f] {
        let b = w.to_le_bytes();
        let i = decode(P, &b, 0, State::default(), true).unwrap().0;
        let e = info(&i).unwrap();
        let vec = simd::effects(&i).unwrap();
        assert_eq!(
            (e.vector_read, e.vector_written),
            (vec.vector_read, vec.vector_written)
        );
        assert_eq!((e.gpr_read, e.gpr_written), (vec.gpr_read, vec.gpr_written));
        let nofp = decode(P.with_options(NO_FP), &b, 0, State::default(), true)
            .unwrap()
            .0;
        assert!(!nofp.available);
        let nosimd = decode(P.with_options(NO_ASIMD), &b, 0, State::default(), true)
            .unwrap()
            .0;
        assert_eq!(nosimd.available, w >> 24 & 0x3f == 0x1d);
    }
    // A profile implementing LRCPC3 also implements the earlier two levels.
    for w in [0xf8bf_c020u32, 0xd940_0020] {
        let b = w.to_le_bytes();
        assert!(
            decode(P, &b, 0, State::default(), true)
                .unwrap()
                .0
                .available
        );
    }
}

#[test]
fn register_and_writeback_constraints() {
    for (w, read, written, constrained, tagchecked, effective) in [
        (
            0xd941_0be0u32,
            1 << 31,
            (1 << 31) | 3,
            false,
            true,
            Order::AcquirePc,
        ),
        (0xd941_0820, 2, 3, true, true, Order::AcquirePc),
        (0xd95f_1bff, 1 << 31, 0, true, false, Order::AcquirePc),
        (0xd95f_5bff, 1 << 31, 0, true, false, Order::Acquire),
        (0xd95f_7bff, 1 << 31, 0, true, false, Order::AcquirePc),
        (0xd940_1be0, 1 << 31, 1, true, false, Order::AcquirePc),
        (0x9900_1be0, (1 << 31) | 1, 0, false, false, Order::Release),
        (0x9901_0800, 3, 1, true, true, Order::Release),
        (0x99c0_083f, 2, 2, false, true, Order::AcquirePc),
        (0xd980_0800, 1, 1, true, true, Order::Release),
    ] {
        let bytes = w.to_le_bytes();
        let i = decode(P, &bytes, 0, State::default(), true).unwrap().0;
        let e = info(&i).unwrap();
        assert_eq!(
            (
                e.gpr_read,
                e.gpr_written,
                e.constrained,
                e.tagchecked,
                e.effective_order
            ),
            (read, written, constrained, tagchecked, effective),
            "{i:?}"
        );
        assert_eq!(i.available, !constrained);
        #[cfg(feature = "encode")]
        if constrained {
            let mut out = [0xcc; 4];
            assert_eq!(encode(&i, 0, &mut out), Err(Error::Operand));
            assert_eq!(out, [0xcc; 4]);
        }
    }
}

#[test]
fn every_register_overlap() {
    for f in forms().filter(|f| f.pair() || f.writeback()) {
        for t in 0..32 {
            for t2 in 0..if f.pair() { 32 } else { 1 } {
                for n in 0..32 {
                    let bytes = (f.code() | t | n << 5 | t2 << 16).to_le_bytes();
                    let i = decode(P, &bytes, 0, State::default(), true).unwrap().0;
                    let conflict = f.pair() && f.load() && t == t2
                        || n != 31 && f.writeback() && (n == t || f.pair() && n == t2);
                    assert_eq!(i.available, !conflict);
                    let e = info(&i).unwrap();
                    assert_eq!(e.constrained, conflict);
                    assert_eq!(e.order, e.effective_order);
                    #[cfg(feature = "encode")]
                    {
                        let mut out = [0xcc; 4];
                        let result = encode(&i, 0x40, &mut out);
                        if conflict {
                            assert_eq!(result, Err(Error::Operand));
                            assert_eq!(out, [0xcc; 4]);
                        } else {
                            assert_eq!(result, Ok(4));
                            assert_eq!(out, bytes);
                        }
                    }
                }
            }
        }
    }
}

#[cfg(feature = "asm")]
#[test]
fn checked_registers_offsets_and_lanes() {
    let a = Form::from_code(0x0d41_8400).unwrap();
    let mut ops = a.example().operands;
    ops[3] = Imm(2);
    assert_eq!(a.assemble(P, 0, &ops[..4]), Err(Error::Range));
    ops[3] = Imm(1);
    ops[1] = Imm(2);
    assert_eq!(a.assemble(P, 0, &ops[..4]), Err(Error::Operand));
    for f in forms() {
        let mut i = f.example();
        let Mem(ref mut m) = i.operands[if f.pair() || f.mnemonic().ends_with('1') {
            2
        } else {
            1
        }] else {
            panic!()
        };
        m.displacement = 256;
        assert!(f.assemble(P, 0, i.operands()).is_err());
        let mut bad = f.example();
        bad.operands[0] = Reg(SP);
        assert_eq!(f.assemble(P, 0, bad.operands()), Err(Error::Operand));
        assert_eq!(f.assemble(A64, 0, &[]), Err(Error::Profile));
    }
}
