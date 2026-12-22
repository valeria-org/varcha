#![cfg(all(
    feature = "targets",
    feature = "asm",
    feature = "format",
    feature = "info"
))]
use varcha::*;
#[cfg(feature = "wip-mips")]
#[test]
fn address_wrap_at_delay_slot() {
    let b = [1, 0, 0x22, 0x10, 1, 0, 2, 0x24];
    let mut d = Decoder::with_ip(mips::DEFAULT, &b, 0xffff_fffc).unwrap();
    d.try_decode().unwrap();
    assert_eq!(d.ip(), 0);
    d.try_decode().unwrap();
    assert_eq!(d.ip(), 4);
    assert_eq!(d.position(), 8);
}
#[test]
fn address_materialization_preserves_page() {
    let b = [0, 0, 0, 0x90];
    let page = step(arm::A64, &b, 0x1000, State::default(), true)
        .unwrap()
        .0;
    let mut dst = [0; 4];
    let mut map = [Mapping::default()];
    let blocks = [Block {
        base: 0x2004,
        statements: &[Statement::Instruction(page)],
    }];
    assert_eq!(assemble(&blocks, &mut map, &mut dst), Ok(4));
    let moved = step(arm::A64, &dst, 0x2004, State::default(), true)
        .unwrap()
        .0;
    assert_eq!(page.operands, moved.operands);
}
#[cfg(feature = "wip-mips")]
#[test]
fn a_label_cannot_split_a_delay_slot() {
    let i = step(
        mips::DEFAULT,
        &[0, 0, 0x22, 0x10],
        0,
        State::default(),
        true,
    )
    .unwrap()
    .0;
    let b = Block {
        base: 100,
        statements: &[
            Statement::Reference(i, 2, Label(0)),
            Statement::Bind(Label(0)),
        ],
    };
    let mut out = [0xab; 4];
    assert_eq!(
        assemble(&[b], &mut [Mapping::default(); 2], &mut out)
            .unwrap_err()
            .reason,
        Error::Context
    );
    assert_eq!(out, [0xab; 4]);
}
#[test]
fn malformed_extension_bits_fail_even_without_a_record() {
    let mut i = step(x86::DEFAULT, &[0x90], 0, State::default(), true)
        .unwrap()
        .0;
    i.profile.extensions = 1 << 63;
    let mut buf = [0xcc; 32];
    assert_eq!(
        format_into(&i, Syntax::Intel, &mut buf),
        Err(Error::Profile)
    );
    assert_eq!(buf, [0xcc; 32]);
    for target in [Target::X86, Target::Arm] {
        let p = default_profile(target).unwrap().with_extensions(1 << 63);
        assert!(matches!(Decoder::new(p, &[]), Err(Error::Profile)));
        for last in [true, false] {
            assert!(matches!(
                step(p, &[], 0, State::default(), last),
                Err(Error::Profile)
            ));
            let start = Checkpoint {
                position: 0,
                ip: 0,
                state: State::default(),
            };
            let mut cursor = start;
            for limit in [0, 1] {
                assert_eq!(
                    visit(p, &[], &mut cursor, last, limit, |_| panic!()),
                    Err(Error::Profile)
                );
                assert_eq!(
                    visit_summaries(p, &[], &mut cursor, last, limit, |_| panic!()),
                    Err(Error::Profile)
                );
                assert_eq!(cursor, start);
            }
        }
    }
}

#[test]
fn profiles_are_unique_and_live() {
    for target in [Target::X86, Target::Arm] {
        assert_eq!(default_profile(target).unwrap().target, target);
        let all = presets(target);
        assert!(all.iter().any(|e| Ok(e.1) == default_profile(target)));
        let options = profile_options(target);
        let mut mask = 0;
        for (index, &(name, bit)) in options.iter().enumerate() {
            assert!(bit.is_power_of_two());
            assert_eq!(mask & bit, 0);
            assert!(options[..index].iter().all(|other| other.0 != name));
            mask |= bit;
        }
        let extensions = profile_extensions(target);
        let mut extra = 0;
        for (index, &(name, bit)) in extensions.iter().enumerate() {
            assert!(bit.is_power_of_two());
            assert_eq!(extra & bit, 0);
            assert!(extensions[..index].iter().all(|other| other.0 != name));
            extra |= bit;
            check_extensions(Profile::new(target, 0).with_extensions(bit)).unwrap();
        }
        for (index, &(name, preset)) in all.iter().enumerate() {
            assert_eq!(preset.extensions & !extra, 0);
            assert!(matches!(
                step(
                    preset.with_extensions(1 << 63),
                    &[0; 16],
                    0,
                    State::default(),
                    true
                ),
                Err(Error::Profile)
            ));
            assert_eq!(named_profile(target, name), Ok(preset));
            assert_eq!(preset.target, target);
            assert_eq!(preset.options & !mask, 0);
            assert!(
                all[..index]
                    .iter()
                    .all(|other| other.0 != name && other.1 != preset)
            );
            assert!(!matches!(
                step(preset, &[0; 16], 0, State::default(), true),
                Err(Error::Profile)
            ));
        }
        assert_eq!(named_profile(target, "unknown"), Err(Error::Profile));
    }
    assert_eq!(Target::try_from(10), Ok(Target::Riscv));
    assert_eq!(Target::try_from(11), Err(Error::Unsupported))
}
#[cfg(feature = "evm")]
#[test]
fn streaming_replay_and_short_buffers() {
    let b = [0x61, 0xab];
    let p = evm::DEFAULT;
    assert_eq!(
        step(p, &b, 10, State::default(), false),
        Err(Error::NeedMore(1))
    );
    let mut d = Decoder::with_ip(p, &b, 10).unwrap();
    let i = d.try_decode().unwrap().unwrap();
    assert_eq!(d.ip(), 13);
    assert_eq!(d.position(), 2);
    let mut out = [0; 3];
    assert_eq!(i.replay(9, &mut out), Err(Error::Context));
    assert_eq!(i.replay(10, &mut out), Ok(2));
    assert_eq!(&out[..2], &b);
    assert_eq!(encode(&i, 10, &mut out), Ok(3));
    assert_eq!(out, [0x61, 0xab, 0]);
    let mut buf = [0; 64];
    let text = format_into(&i, Syntax::Default, &mut buf).unwrap();
    let len = text.len();
    assert!(text.contains("PUSH2"));
    assert_eq!(
        format_into(&i, Syntax::Default, &mut buf[..len - 1]),
        Err(Error::Capacity(len))
    );
    let cursor = d.checkpoint();
    assert_eq!(d.seek(1), Err(Error::Alignment));
    assert_eq!(d.checkpoint(), cursor);
    d.seek(0).unwrap();
    assert_eq!(d.next().unwrap().unwrap().code(), 0x61);
    assert!(d.next().is_none());
}
#[test]
fn errors_are_sticky_for_iteration() {
    let mut d = Decoder::new(x86::DEFAULT, &[0x90, 0x0f]).unwrap();
    let mut batch = [Instruction::new(x86::DEFAULT, 0, &[], 0, ""); 4];
    let (n, f) = d.batch(&mut batch).unwrap_err();
    assert_eq!(n, 1);
    assert_eq!(f.at.position, 1);
    assert_eq!(d.next().unwrap().unwrap_err().error, Error::Truncated);
    assert!(d.next().is_none());
    assert_eq!(d.position(), 1);
}
#[cfg(feature = "arm")]
#[test]
fn predicate_retries() {
    let bytes = [0x14, 0xbf, 8, 0x46, 0x41, 0xf2, 0x34, 0x23];
    let mut d = Decoder::new(arm::THUMB, &bytes).unwrap();
    d.seek(4).unwrap();
    let at = d.checkpoint();
    assert_ne!(at.state, State::default());
    for n in 0..4 {
        assert!(matches!(
            step(arm::THUMB, &bytes[4..4 + n], 4, at.state, false),
            Err(Error::NeedMore(_))
        ));
    }
    d.try_decode().unwrap();
    assert_eq!(d.checkpoint().state, State::default())
}
#[test]
fn widening_and_labels() {
    let mut slots = [Statement::Data(&[]); 6];
    let mut a = Assembler::new(&mut slots);
    let end = a.label().unwrap();
    a.reference(x86::jump(x86::DEFAULT, 0).unwrap(), 0, end)
        .unwrap();
    a.data(&[0x90; 130]).unwrap();
    a.align(16, 0x90).unwrap();
    a.bind(end).unwrap();
    a.emit(x86::ret(x86::DEFAULT).unwrap()).unwrap();
    let blocks = [a.block(0x1000)];
    let mut m = [Mapping::default(); 5];
    let mut out = [0xab; 145];
    assert_eq!(
        assemble(&blocks, &mut m[..4], &mut out).unwrap_err().reason,
        Error::Scratch(5)
    );
    assert_eq!(
        assemble(&blocks, &mut m, &mut out[..144])
            .unwrap_err()
            .reason,
        Error::Capacity(145)
    );
    assert_eq!(out, [0xab; 145]);
    assert_eq!(assemble(&blocks, &mut m, &mut out), Ok(145));
    assert_eq!(&out[..5], &[0xe9, 139, 0, 0, 0]);
    assert_eq!(out[144], 0xc3);
    assert!(m[0].widened);
    assert_eq!(m[3].ip, 0x1090);
    assert_eq!(m[4].offset, 144);
}
#[test]
fn x86_two_blocks() {
    // short JE to a RET that moves outside rel8. The LEA references external data.
    let b = [0x74, 7, 0x48, 0x8d, 0x05, 0x30, 0, 0, 0, 0xc3];
    let mut d = Decoder::with_ip(x86::DEFAULT, &b, 0x1000).unwrap();
    let [j, l, r] = core::array::from_fn(|_| d.try_decode().unwrap().unwrap().edit());
    let blocks = [
        Block {
            base: 0x2000,
            statements: &[Statement::Instruction(j), Statement::Instruction(l)],
        },
        Block {
            base: 0x3000,
            statements: &[Statement::Instruction(r)],
        },
    ];
    let mut m = [Mapping::default(); 3];
    let mut out = [0; 16];
    assert_eq!(assemble(&blocks, &mut m, &mut out), Ok(14));
    assert_eq!(m[0].len, 6);
    assert_eq!(m[2].offset, 13);
    let mut moved = Decoder::with_ip(x86::DEFAULT, &out, 0x2000).unwrap();
    assert_eq!(
        moved.try_decode().unwrap().unwrap().operands[0],
        Operand::Target(0x3000)
    );
    let Operand::Mem(mem) = moved.try_decode().unwrap().unwrap().operands[1] else {
        panic!()
    };
    assert_eq!(mem.target, Some(0x1039))
}
#[test]
fn apx_roundtrip() {
    use varcha::x86::{Alu, Register};
    let p = x86::DEFAULT;
    for nf in [true, false] {
        let i = x86::alu(
            p,
            Alu::Add,
            Some(Register::gpr(18, 64).unwrap()),
            Register::RAX.into(),
            Register::RBX.into(),
            nf,
        )
        .unwrap();
        let mut buf = [0; 16];
        let n = encode(&i, 0, &mut buf).unwrap();
        let j = step(p, &buf[..n], 0, State::default(), true).unwrap().0;
        assert_eq!(i.operands, j.operands);
        assert_eq!(j.effects.written == 0, nf);
        assert_eq!(j.modifiers & x86::NF != 0, nf)
    }
}
#[cfg(feature = "cil")]
#[test]
fn switch_remaps_internal_only() {
    let b = [0x45, 2, 0, 0, 0, 0, 0, 0, 0, 0x64, 0, 0, 0, 0x2a];
    let mut d = Decoder::new(cil::DEFAULT, &b).unwrap();
    let table = d.try_decode().unwrap().unwrap().edit();
    let ret = d.try_decode().unwrap().unwrap().edit();
    let blocks = [
        Block {
            base: 0x100,
            statements: &[Statement::Instruction(table)],
        },
        Block {
            base: 0x200,
            statements: &[Statement::Instruction(ret)],
        },
    ];
    let mut map = [Mapping::default(); 2];
    let mut buf = [0; 14];
    assert_eq!(assemble(&blocks, &mut map, &mut buf), Ok(14));
    let moved = step(cil::DEFAULT, &buf, 0x100, State::default(), true)
        .unwrap()
        .0;
    assert_eq!(
        cil::switch_targets(&moved).unwrap().collect::<Vec<_>>(),
        [0x200, 113]
    )
}
#[cfg(feature = "cpython")]
#[test]
fn python_width_and_control() {
    let jump = cpython::assemble(110, cpython::Argument::Target(0)).unwrap();
    for (length, encoded) in [(0, &[110, 0][..]), (512, &[144, 1, 110, 0][..])] {
        let pad = [0; 512];
        let b = Block {
            base: 0x1000,
            statements: &[
                Statement::Reference(jump, 0, Label(0)),
                Statement::Data(&pad[..length]),
                Statement::Bind(Label(0)),
            ],
        };
        let mut map = [Mapping::default(); 3];
        let mut out = [0; 516];
        assert_eq!(
            assemble(&[b], &mut map, &mut out),
            Ok(length + encoded.len())
        );
        assert_eq!(&out[..encoded.len()], encoded)
    }
}
#[test]
fn refusals() {
    let mut map = [Mapping::default(); 2];
    let mut buf = [0xcc; 16];
    let mut check = |s: &[Statement<'_>]| {
        assemble(
            &[Block {
                base: 100,
                statements: s,
            }],
            &mut map,
            &mut buf,
        )
        .unwrap_err()
        .reason
    };
    #[cfg(feature = "evm")]
    let i = step(evm::DEFAULT, &[0x56], 0, State::default(), true)
        .unwrap()
        .0;
    #[cfg(feature = "evm")]
    assert_eq!(check(&[Statement::Instruction(i)]), Error::Context);
    assert_eq!(check(&[Statement::Bind(Label(1)); 2]), Error::Overlap);
    let j = x86::jump(x86::DEFAULT, 0).unwrap();
    assert_eq!(
        check(&[Statement::Reference(j, 0, Label(1))]),
        Error::Unbound
    );
    assert_eq!(buf, [0xcc; 16]);
}
