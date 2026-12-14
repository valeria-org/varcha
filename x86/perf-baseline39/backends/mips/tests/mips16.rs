//! Manually transcribed fixed fields in MD00076 revision 2.50, chapter 4.
//! The inventory is independent of the decoder's opcode dispatch.
use std::collections::BTreeSet;
use varcha_core::{
    Error, Flow, Instruction, Memory,
    Operand::{Imm, Mem, Reg, Signed, Target as To},
    Profile, State,
};
use varcha_mips::{
    mips16::{self, Form, Frame},
    *,
};

const P: Profile = MIPS32.with_options(MIPS16);
const ORDERS: [Profile; 2] = [P, MIPS32.with_options(MIPS16 | BIG_ENDIAN)];
const EXT: u32 = 0xf000_0000;

fn wire(p: Profile, words: &[u16]) -> Vec<u8> {
    words
        .iter()
        .flat_map(|w| {
            if p.options & BIG_ENDIAN == 0 {
                w.to_le_bytes()
            } else {
                w.to_be_bytes()
            }
        })
        .collect()
}
fn one(p: Profile, ip: u64, words: &[u16]) -> Instruction<'static> {
    let bytes = wire(p, words);
    let mut i = decode(p, &bytes, ip, State::default(), true).unwrap().0;
    assert_eq!(i.bytes, bytes);
    #[cfg(feature = "encode")]
    {
        let mut out = [0xcc; 4];
        assert_eq!(
            encode(&i, ip, &mut out[..bytes.len() - 1]),
            Err(Error::Capacity(bytes.len()))
        );
        assert_eq!(out, [0xcc; 4]);
        let n = encode(&i, ip, &mut out).unwrap();
        assert_eq!(&out[..n], bytes);
    }
    i.bytes = &[];
    #[cfg(feature = "asm")]
    {
        let fresh = mips16::from_code(p, ip, i.code, i.operands()).unwrap();
        assert_eq!(fresh, i);
    }
    // No compressed operand is byte-backed. Copy fields independently.
    let mut owned = Instruction::new(p, ip, &[], i.code, i.mnemonic);
    owned.flow = i.flow;
    owned.modifiers = i.modifiers;
    owned.advance = i.advance;
    owned.effects = i.effects;
    for (n, o) in i.operands().iter().enumerate() {
        owned.operands[n] = match *o {
            Reg(r) => Reg(r),
            Imm(v) => Imm(v),
            Signed(v) => Signed(v),
            To(t) => To(t),
            Mem(m) => Mem(m),
            _ => panic!("unexpected operand"),
        };
    }
    owned
}

fn short(h: u16) -> Option<u16> {
    let masks: &[(u16, &[u16])] = &[
        (
            0xf800,
            &[
                0x0000, 0x0800, 0x1000, 0x2000, 0x2800, 0x4800, 0x5000, 0x5800, 0x6800, 0x7000,
                0x8000, 0x8800, 0x9000, 0x9800, 0xa000, 0xa800, 0xb000, 0xc000, 0xc800, 0xd000,
                0xd800,
            ],
        ),
        (0xf810, &[0x4000]),
        (0xf803, &[0x3000, 0x3002, 0x3003, 0xe001, 0xe003]),
        (0xff00, &[0x6000, 0x6100, 0x6200, 0x6300, 0x6500, 0x6700]),
        (0xff80, &[0x6400, 0x6480]),
        (
            0xf81f,
            &[
                0xe801, 0xe802, 0xe803, 0xe804, 0xe805, 0xe806, 0xe807, 0xe80a, 0xe80b, 0xe80c,
                0xe80d, 0xe80e, 0xe80f, 0xe818, 0xe819, 0xe81a, 0xe81b,
            ],
        ),
        (
            0xf8ff,
            &[
                0xe800, 0xe840, 0xe880, 0xe8c0, 0xe810, 0xe812, 0xe811, 0xe831, 0xe891, 0xe8b1,
            ],
        ),
        (0xffff, &[0xe820, 0xe8a0]),
    ];
    masks
        .iter()
        .find_map(|&(mask, keys)| keys.contains(&(h & mask)).then_some(h & mask))
}

fn extended(h: u16, tail: u16) -> Option<u16> {
    let key = short(tail)?;
    let valid = match key {
        0x1000 => tail & 0x7e0 == 0,
        0x3000 | 0x3002 | 0x3003 => tail & 0x1c == 0 && h & 63 == 0,
        0x6400 | 0x6480 => h & 15 != 15,
        0x4000 | 0x8000 | 0x8800 | 0x9800 | 0xa000 | 0xa800 | 0xc000 | 0xc800 | 0xd800 => true,
        0 | 0x0800 | 0x2000 | 0x2800 | 0x4800 | 0x5000 | 0x5800 | 0x6000 | 0x6100 | 0x6200
        | 0x6300 | 0x6800 | 0x7000 | 0x9000 | 0xb000 | 0xd000 => tail & 0xe0 == 0,
        _ => false,
    };
    valid.then_some(key)
}

#[test]
fn first_halfword_and_all_extend_tails() {
    let mut ids = BTreeSet::new();
    let mut counts = [0usize; 3];
    for p in ORDERS {
        for half in 0..=u16::MAX {
            let buf = wire(p, &[half]);
            let len = if matches!(half & 0xf800, 0x1800 | 0xf000) {
                4
            } else {
                2
            };
            assert_eq!(mips16::length(half), len);
            let result = decode(p, &buf, 2, State::default(), true);
            if len == 4 {
                assert_eq!(result, Err(Error::Truncated));
                assert_eq!(
                    decode(p, &buf, 2, State::default(), false),
                    Err(Error::NeedMore(2))
                );
                if half & 0xf800 == 0x1800 {
                    let i = one(p, 2, &[half, 0x8e57]);
                    assert_eq!(i.code, u32::from(half & 0xfc00) << 16);
                    ids.insert(i.code);
                    counts[1] += 1;
                }
            } else if let Some(key) = short(half) {
                let i = result.unwrap().0;
                assert_eq!(i.code, u32::from(key), "{half:04x}");
                ids.insert(i.code);
                counts[0] += 1;
                #[cfg(feature = "encode")]
                {
                    let mut out = [0; 2];
                    assert_eq!(encode(&i, 2, &mut out), Ok(2), "{half:04x}");
                    assert_eq!(out.as_slice(), buf);
                }
            } else {
                assert!(result.is_err(), "{half:04x}");
            }
            let tail = wire(p, &[0xf000, half]);
            let result = decode(p, &tail, 2, State::default(), true);
            if let Some(key) = extended(0xf000, half) {
                let i = result.unwrap().0;
                assert_eq!(i.code, EXT | u32::from(key));
                ids.insert(i.code);
                counts[2] += 1;
                #[cfg(feature = "encode")]
                {
                    let mut out = [0; 4];
                    assert_eq!(encode(&i, 2, &mut out), Ok(4));
                    assert_eq!(out.as_slice(), tail);
                }
            } else {
                assert!(result.is_err(), "f000 {half:04x}");
            }
        }
    }
    assert_eq!(ids.len(), 97);
    assert_eq!(Form::ALL.len(), 66);
    for &form in Form::ALL {
        let code = form.code(false).unwrap();
        assert!(ids.remove(&code));
        assert_eq!(Form::from_code(code), Ok((form, false)));
        if form.extensible() {
            let code = form.code(true).unwrap();
            assert!(ids.remove(&code));
            assert_eq!(Form::from_code(code), Ok((form, true)));
        }
    }
    assert!(ids.is_empty());
    eprintln!("short, jump first, EXTEND tails in both byte orders {counts:?}");
}

#[test]
fn extension_fields_and_split_points() {
    for p in ORDERS {
        for h in 0xf000..=0xf7ff {
            for t in [
                0x434f, 0x4a1f, 0x6a1e, 0x3260, 0x6410, 0x64ff, 0xd31f, 0x101f,
            ] {
                if extended(h, t).is_none() {
                    assert!(decode(p, &wire(p, &[h, t]), 2, State::default(), true).is_err());
                    continue;
                }
                let i = one(p, 2, &[h, t]);
                assert_eq!(i.advance, 4);
            }
        }
        for words in [
            &[0x1800, 0x3456][..],
            &[0x1c01, 0xef89],
            &[0xf349, 0x434f],
            &[0xe820],
        ] {
            let bytes = wire(p, words);
            for k in 0..bytes.len() {
                let need = if k < 2 { 2 - k } else { 4 - k };
                assert_eq!(
                    decode(p, &bytes[..k], 0, State::default(), false),
                    Err(Error::NeedMore(need))
                );
                assert_eq!(
                    decode(p, &bytes[..k], 0, State::default(), true),
                    Err(Error::Truncated)
                );
            }
        }
        assert_eq!(
            one(p, 0, &[0xf7ff, 0x4340]).operands(),
            &[Reg(2), Reg(3), Signed(-16)]
        );
        assert_eq!(
            one(p, 0, &[0xf7ff, 0x521f]).operands(),
            &[Reg(2), Signed(-1)]
        );
        assert_eq!(
            one(p, 0, &[0xf7ff, 0x721f]).operands(),
            &[Reg(2), Imm(65535)]
        );
        assert_eq!(
            one(p, 0, &[0xf7ff, 0x9b5f]).operands(),
            &[
                Reg(2),
                Mem(Memory {
                    base: 3,
                    width: 32,
                    displacement: -1,
                    ..Default::default()
                })
            ]
        );
        assert_eq!(one(p, 0, &[0x3260]).operands(), &[Reg(2), Reg(3), Imm(8)]);
        assert_eq!(
            one(p, 0, &[0xf000, 0x3260]).operands(),
            &[Reg(2), Reg(3), Imm(0)]
        );
        assert_eq!(one(p, 0, &[0x6592]).operands(), &[Reg(20), Reg(2)]);
        assert_eq!(one(p, 0, &[0x675e]).operands(), &[Reg(2), Reg(30)]);
        for invalid in [
            [0xf000, 0x6820],
            [0xf001, 0x3260],
            [0xf000, 0x3264],
            [0xf000, 0x4340 | 16],
            [0xf000, 0x1020],
            [0xf00f, 0x6401],
            [0xf000, 0xf000],
            [0xf000, 0xe001],
        ] {
            assert!(decode(p, &wire(p, &invalid), 0, State::default(), true).is_err());
        }
    }
}

#[test]
fn frame_lists_and_transfer_order() {
    let frame = Frame {
        arguments: 0x30,
        bytes: 128,
        registers: 0xc0ff_00c0,
    };
    for p in ORDERS {
        let save = one(p, 0, &[0xf71a, 0x64f0]);
        let restore = one(p, 4, &[0xf71a, 0x6470]);
        for i in [save, restore] {
            assert_eq!(Frame::from_instruction(&i), Ok(frame));
        }
        let stored = frame.transfers(false).unwrap().collect::<Vec<_>>();
        assert_eq!(
            stored,
            [
                (4, 0),
                (5, 4),
                (31, -4),
                (30, -8),
                (23, -12),
                (22, -16),
                (21, -20),
                (20, -24),
                (19, -28),
                (18, -32),
                (17, -36),
                (16, -40),
                (7, -44),
                (6, -48)
            ]
        );
        let loaded = frame.transfers(true).unwrap().collect::<Vec<_>>();
        assert_eq!(
            loaded,
            stored[2..]
                .iter()
                .map(|&(r, n)| (r, n + 128))
                .collect::<Vec<_>>()
        );
        let short = one(p, 0, &[0x64c0]);
        assert_eq!(
            Frame::from_instruction(&short).unwrap(),
            Frame {
                arguments: 0,
                bytes: 128,
                registers: 1 << 31
            }
        );
        assert_eq!(
            Frame::from_instruction(&one(p, 0, &[0xf000, 0x64c0]))
                .unwrap()
                .bytes,
            0
        );
        #[cfg(feature = "info")]
        {
            let a = mips16::access(&save).unwrap();
            assert_eq!(
                (
                    a.gpr_read,
                    a.gpr_written,
                    a.stack_adjustment,
                    a.memory_written
                ),
                (0xe0ff_00f0, 1 << 29, Some(-128), 56)
            );
            let a = mips16::access(&restore).unwrap();
            assert_eq!(
                (a.gpr_read, a.gpr_written, a.stack_adjustment, a.memory_read),
                (1 << 29, 0xe0ff_00c0, Some(128), 48)
            );
            assert_eq!((save.effects.reads, save.effects.writes), (5, 0));
            assert_eq!((restore.effects.reads, restore.effects.writes), (0, 4));
        }
        #[cfg(feature = "asm")]
        {
            assert_eq!(mips16::stack(p, 4, frame, true, true), Ok(restore));
            assert!(mips16::stack(p, 0, frame, false, false).is_err());
            for bad in [
                Frame {
                    arguments: 0x20,
                    ..frame
                },
                Frame {
                    registers: 1 << 21,
                    ..frame
                },
                Frame {
                    bytes: 2048,
                    ..frame
                },
                Frame { bytes: 7, ..frame },
                Frame {
                    arguments: 0xf0,
                    ..frame
                },
                Frame {
                    registers: 1 << 31 | 1,
                    ..frame
                },
            ] {
                assert!(mips16::stack(p, 0, bad, false, true).is_err());
            }
        }
    }
}

#[cfg(feature = "info")]
#[test]
fn implicit_registers_and_access_widths() {
    use mips16::access;
    let a = |w| access(&one(P, 0, &[w])).unwrap();
    assert_eq!((a(0xea6a).gpr_read, a(0xea6a).gpr_written), (12, 1 << 24));
    for w in [0x6000, 0x6100] {
        assert_eq!(a(w).gpr_read, 1 << 24);
    }
    for w in 0xea78..=0xea7b {
        assert!(a(w).lo_written && a(w).hi_written);
        assert_eq!(a(w).gpr_read, 12);
    }
    assert!(a(0xea10).hi_read && a(0xea12).lo_read);
    assert_eq!(a(0x63ff).stack_adjustment, Some(-8));
    for (w, n) in [(0x8340, 1), (0x8b40, 2), (0x9b40, 4)] {
        let load = a(w);
        let store = a(w + 0x4000);
        assert_eq!(
            (load.gpr_read, load.gpr_written, load.memory_read),
            (8, 4, n)
        );
        assert_eq!(
            (store.gpr_read, store.gpr_written, store.memory_written),
            (12, 0, n)
        );
    }
    assert_eq!(a(0x6201).gpr_read, 1 << 29 | 1 << 31);
    assert_eq!(a(0x6500).gpr_written, 0);
    assert_eq!(a(0xeac0).gpr_written, 1 << 31);
    assert!(a(0xeac0).mode_from_register);
    let s = access(&one(P, 0, &[0x1c00, 0])).unwrap();
    assert!(s.exchange && s.reads_pc);
    assert_eq!(s.link, Some(7));
    assert_eq!(a(0xea40).link, Some(5));
    assert_eq!(a(0xeac0).link, Some(3));
    assert_eq!(
        access(&one(P, 0xffff_fffc, &[0x1800, 0])).unwrap().link,
        Some(3)
    );
}

#[test]
fn pc_relative_slots_use_the_transfer_ip() {
    // GNU gas mips16-pcrel-delay-{0,1}.d, legal pairs only.
    for p in ORDERS {
        for (ip, words, slot, target) in [
            (0x10000, &[0xec00][..], 0x0aff, 0x103fc),
            (0x10004, &[0xe820][..], 0xb2ff, 0x10400),
            (0x10000, &[0x1800, 0][..], 0x0aff, 0x103fc),
            (0x10008, &[0x1c00, 0][..], 0xb2ff, 0x10404),
            (0xffff_fffe, &[0xe820][..], 0x0aff, 0x3f8),
            (0xffff_fffc, &[0x1800, 0][..], 0xb2ff, 0x3f8),
        ] {
            let bytes = wire(p, words);
            let (j, state) = decode(p, &bytes, ip, State::default(), true).unwrap();
            assert_ne!(state, State::default());
            assert_ne!(j.modifiers & DELAYED, 0);
            let next = (ip + j.advance) & 0xffff_ffff;
            let follower = wire(p, &[slot]);
            let (f, done) = decode(p, &follower, next, state, true).unwrap();
            assert_eq!(done, State::default());
            assert_eq!(delay_slot(&f).unwrap().origin, ip);
            let value = if slot == 0x0aff {
                To(target)
            } else {
                Mem(Memory {
                    width: 32,
                    target: Some(target),
                    ..Default::default()
                })
            };
            assert_eq!(f.operands(), &[Reg(2), value]);
            assert_eq!(
                decode(p, &follower, next + 2, state, true),
                Err(Error::Context)
            );
            assert_eq!(
                decode(p, &follower[..1], next, state, false),
                Err(Error::NeedMore(1))
            );
            for invalid in [0xf000, 0x1800, 0x1000, 0x2200, 0xe8a0, 0xe820] {
                assert_eq!(
                    decode(p, &wire(p, &[invalid]), next, state, true),
                    Err(Error::Context)
                );
            }
            #[cfg(feature = "encode")]
            {
                let mut out = [0xcc; 8];
                assert_eq!(encode(&f, next + 4, &mut out), Err(Error::Context));
                assert_eq!(
                    encode_pair(&j, &f, ip, &mut out[..bytes.len() + 1]),
                    Err(Error::Capacity(bytes.len() + 2))
                );
                assert_eq!(out, [0xcc; 8]);
                let n = encode_pair(&j, &f, ip, &mut out).unwrap();
                assert_eq!(&out[..n], [&bytes[..], &follower].concat());
                if ip < 0xf000_0000 {
                    assert_eq!(encode_pair(&j, &f, ip + 4, &mut out), Ok(n));
                    assert_eq!(&out[n - 2..n], wire(p, &[slot - 1]));
                }
            }
            #[cfg(feature = "asm")]
            {
                let form = if slot == 0x0aff {
                    Form::AddiuPc
                } else {
                    Form::LwPc
                };
                let [a, b] = mips16::with_slot(&j, form, f.operands()).unwrap();
                assert!(a.bytes.is_empty() && b.bytes.is_empty());
                assert_eq!(
                    (b.ip, b.modifiers, b.operands()),
                    (next, f.modifiers, f.operands())
                );
                assert!(mips16::with_slot(&j, Form::JrcRa, &[Reg(31)]).is_err());
            }
        }
    }
}

#[test]
fn control_flow_and_transfer_regions() {
    for p in ORDERS {
        assert_eq!(
            one(p, 0x0fff_fffc, &[0x1901, 0x1234]).operands(),
            &[To(0x10a0_48d0)]
        );
        assert_eq!(
            one(p, 0xffff_fffc, &[0x1901, 0x1234]).operands(),
            &[To(0x00a0_48d0)]
        );
        assert_eq!(one(p, 0xffff_fffe, &[0x1000]).operands(), &[To(0)]);
        assert_eq!(one(p, 0, &[0xf7ff, 0x101e]).operands(), &[To(0)]);
        for (w, flow) in [
            (0xe8a0, Flow::Return),
            (0xeac0, Flow::Call),
            (0xea80, Flow::Indirect),
            (0x1000, Flow::Branch),
            (0x22ff, Flow::Conditional),
            (0x6001, Flow::Conditional),
        ] {
            let (i, state) = decode(p, &wire(p, &[w]), 0, State::default(), true)
                .map(|(i, s)| (i.flow, s))
                .unwrap();
            assert_eq!(i, flow);
            assert_eq!(state, State::default());
        }
        for w in [0xefe1, 0xefe5] {
            let trap = one(p, 0, &[w]);
            assert_eq!(trap.flow, Flow::Trap);
            assert_eq!(trap.operands(), &[Imm(63)]);
        }
        for bad in [
            p.with_options(p.options | R6),
            p.with_options(p.options | MICROMIPS),
            MIPS64.with_options(MIPS16),
        ] {
            assert_eq!(
                decode(bad, &[0, 0], 0, State::default(), true),
                Err(Error::Profile)
            );
        }
    }
}

#[cfg(feature = "asm")]
#[test]
fn checked_construction_and_edits() {
    use mips16::{Branch, assemble, branch, jump, register_jump};
    for p in ORDERS {
        assert_eq!(
            branch(p, 0, Branch::Zero(2), 0, false),
            Ok(one(p, 0, &[0x22ff]))
        );
        assert_eq!(
            beq(p, 0, 2, 0, 260, false),
            Ok(one(p, 0, &[0xf080, 0x2200]))
        );
        assert_eq!(beq(p, 0, 0, 0, 2, false), Ok(one(p, 0, &[0x1000])));
        assert_eq!(addiu(p, 0, 2, 2, -1), Ok(one(p, 0, &[0x4aff])));
        assert_eq!(addiu(p, 0, 2, 3, -16), Ok(one(p, 0, &[0xf7ff, 0x4340])));
        assert_eq!(addiu(p, 0, 29, 29, 1), Ok(one(p, 0, &[0xf000, 0x6301])));
        assert_eq!(register_jump(p, 0, 2, true, true), Ok(one(p, 0, &[0xeac0])));
        assert_eq!(jump(p, 0, 0, true), Ok(one(p, 0, &[0x1c00, 0])));
        assert_eq!(jump(p, 0, 0x1000_0000, false), Err(Error::Range));
        assert_eq!(jump(p, 0, 2, false), Err(Error::Alignment));
        assert_eq!(branch(p, 0, Branch::Always, 3, true), Err(Error::Alignment));
        assert_eq!(
            branch(p, 0, Branch::Nonzero(2), 65540, true),
            Err(Error::Range)
        );
        assert_eq!(
            branch(p, 0, Branch::TZero, 0xffff_0004, true)
                .unwrap()
                .advance,
            4
        );
        assert!(assemble(p, 0, Form::Li, false, &[Reg(1), Imm(0)]).is_err());
        assert!(assemble(p, 0, Form::Li, false, &[Reg(2), Imm(0), Imm(0)]).is_err());
        assert!(assemble(p, 0, Form::Sll, false, &[Reg(2), Reg(2), Imm(0)]).is_err());
        let mut i = one(p, 0, &[0x8b40]);
        let mut mem = Memory {
            width: 16,
            base: 3,
            displacement: 1,
            ..Default::default()
        };
        i.operands[1] = Mem(mem);
        let mut out = [0xff; 4];
        assert_eq!(encode(&i, 0, &mut out), Err(Error::Alignment));
        i.code = Form::Lh.code(true).unwrap();
        assert_eq!(encode(&i, 0, &mut out), Ok(4));
        assert_eq!(out.as_slice(), wire(p, &[0xf000, 0x8b41]));
        mem.width = 32;
        i.operands[1] = Mem(mem);
        assert_eq!(encode(&i, 0, &mut []), Err(Error::Operand));
        assert_eq!(register_jump(p, 0, 31, true, false), Err(Error::Operand));
        let mut j = one(p, 0, &[0x2200]);
        j.operands[1] = To(0x1000);
        assert_eq!(encode(&j, 0, &mut []), Err(Error::Range));
        j.code = Form::Beqz.code(true).unwrap();
        assert_eq!(encode(&j, 0, &mut []), Err(Error::Capacity(4)));
    }
}

#[test]
fn explicit_effect_masks_cover_every_form() {
    // Operand order in MD00076, omitting implicit T/HI/LO/PC/link uses.
    // These frame encodings have empty masks. Nonempty lists are checked above.
    let mut keys = BTreeSet::new();
    for (reads, writes, shorts) in [
        (
            2,
            1,
            &[
                0x0000, 0x3000, 0x3002, 0x3003, 0x4000, 0x6500, 0x6700, 0x8000, 0x8800, 0x9000,
                0x9800, 0xa000, 0xa800, 0xb000, 0xe80b, 0xe80f,
            ][..],
        ),
        (0, 1, &[0x0800, 0x6800, 0xe810, 0xe812]),
        (
            0,
            0,
            &[0x1000, 0x6000, 0x6100, 0x6400, 0x6480, 0xe801, 0xe805],
        ),
        (
            1,
            0,
            &[
                0x2000, 0x2800, 0x5000, 0x5800, 0x7000, 0xe800, 0xe820, 0xe840, 0xe880, 0xe8a0,
                0xe8c0,
            ],
        ),
        (1, 1, &[0x4800, 0x6300, 0xe811, 0xe831, 0xe891, 0xe8b1]),
        (1, 2, &[0x6200, 0xc000, 0xc800, 0xd000, 0xd800]),
        (6, 1, &[0xe001, 0xe003]),
        (3, 1, &[0xe804, 0xe806, 0xe807, 0xe80c, 0xe80d, 0xe80e]),
        (
            3,
            0,
            &[0xe802, 0xe803, 0xe80a, 0xe818, 0xe819, 0xe81a, 0xe81b],
        ),
    ] {
        for &w in shorts {
            for words in [&[w][..], &[0xf000, w][..]] {
                if words.len() == 2 && extended(0xf000, w).is_none() {
                    continue;
                }
                let i = one(P, 0, words);
                assert!(keys.insert(i.code));
                assert_eq!(
                    (i.effects.reads, i.effects.writes),
                    (reads, writes),
                    "{w:04x}"
                );
            }
        }
    }
    for h in [0x1800, 0x1c00] {
        let i = one(P, 0, &[h, 0]);
        assert_eq!((i.effects.reads, i.effects.writes), (0, 0));
        assert!(keys.insert(i.code));
    }
    assert_eq!(keys.len(), 97);
}

#[cfg(feature = "format")]
#[test]
fn numeric_register_alias_and_trap_rendering() {
    for (w, raw, want) in [
        (0x6500, false, "nop"),
        (0x6500, true, "move $0, $16"),
        (0xefe1, false, "sdbbp 63"),
        (0xefe5, false, "break 63"),
        (0x0a01, false, "addiu $2, $pc, 0x4"),
    ] {
        let mut out = String::new();
        let mut printer = varcha_core::printing::Printer::plain(&mut out, Default::default());
        printer.options.no_aliases = raw;
        render(&one(P, 0, &[w]), &mut printer).unwrap();
        assert_eq!(out, want);
    }
}

#[cfg(feature = "asm")]
#[test]
fn refreshed_fields_keep_delay_context_and_have_no_source_span() {
    for p in ORDERS {
        let wire_head = wire(p, &[0xe820]);
        let wire_slot = wire(p, &[0x0aff]);
        let (jump, state) = decode(p, &wire_head, 0x1002, State::default(), true).unwrap();
        let (mut slot, _) = decode(p, &wire_slot, 0x1004, state, true).unwrap();
        assert_eq!(mips16::checked(&jump, State::default()).unwrap().1, state);
        assert!(mips16::checked(&slot, State::default()).is_err());
        slot.operands[0] = Reg(5);
        slot.effects.writes = 0;
        let (fresh, done) = mips16::checked(&slot, state).unwrap();
        assert!(fresh.bytes.is_empty());
        assert_eq!(fresh.effects.writes, 1);
        assert_eq!(fresh.operands(), &[Reg(5), To(0x13fc)]);
        assert_eq!(delay_slot(&fresh).unwrap().origin, 0x1002);
        assert_eq!(done, State::default());
        let mut changed = one(p, 0, &[0x6a00]);
        changed.code = Form::Li.code(true).unwrap();
        changed.operands[1] = Imm(65535);
        assert_eq!(
            mips16::checked(&changed, State::default())
                .unwrap()
                .0
                .advance,
            4
        );
        changed.modifiers = u64::MAX;
        assert!(mips16::checked(&changed, State::default()).is_err());
    }
}
