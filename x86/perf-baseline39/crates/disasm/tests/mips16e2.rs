#![cfg(all(feature = "mips", feature = "layout", feature = "asm"))]
use mips::mips16::{self, e2};
use varcha::*;

#[test]
fn profiles_and_wrapped_label_crossing_a_fixed_width_form() {
    assert_eq!(named_profile(Target::Mips, "mips16e2"), Ok(mips::MIPS32E2));
    assert_eq!(
        named_profile(Target::Mips, "mips16e2-mt"),
        Ok(mips::MIPS32E2_MT)
    );
    for order in [0, mips::BIG_ENDIAN] {
        let p = mips::MIPS32E2.with_options(mips::MIPS32E2.options | order);
        let b = mips16::branch(p, 0, mips16::Branch::Always, 0, false).unwrap();
        let data = mips::addiu(p, 0, 2, 28, -32768).unwrap();
        let ehb = e2::Form::Ehb.example(p, 0).unwrap();
        let label = Label(1);
        let statements = [
            Statement::Reference(b, 0, label),
            Statement::Instruction(data),
            Statement::Bind(label),
            Statement::Instruction(ehb),
        ];
        let mut map = [Mapping::default(); 4];
        let mut out = [0; 10];
        assert_eq!(
            assemble(
                &[
                    Block {
                        statements: &statements[..1],
                        base: 0xffff_fffe
                    },
                    Block {
                        statements: &statements[1..],
                        base: 0,
                    }
                ],
                &mut map,
                &mut out
            ),
            Ok(10)
        );
        assert_eq!(map.map(|m| m.ip), [0xffff_fffe, 0, 4, 4]);
        assert!(map.iter().all(|m| m.source.is_none()));
        let mut expected = [2, 0x10, 0x10, 0xf0, 0x20, 2, 0xc0, 0xf0, 0x10, 0x30];
        if order != 0 {
            for word in expected.as_chunks_mut::<2>().0 {
                word.reverse();
            }
        }
        assert_eq!(out, expected);
    }
}

#[test]
fn extension_cannot_be_a_delay_slot() {
    let p = mips::MIPS32E2;
    let branch = mips16::register_jump(p, 0, 31, false, false).unwrap();
    let mut invalid = e2::Form::Lui.example(p, 2).unwrap();
    // Even an edited record claiming a short slot fails the group check.
    invalid.modifiers = mips::SLOT | mips::SLOT16 | mips::SLOT_FROM_16;
    let statements = [
        Statement::Instruction(branch),
        Statement::Instruction(invalid),
    ];
    let mut out = [0xff; 8];
    let mut map = [Mapping::default(); 2];
    let failure = assemble(
        &[Block {
            base: 0,
            statements: &statements,
        }],
        &mut map,
        &mut out,
    )
    .unwrap_err();
    assert_eq!(failure.reason, Error::Context);
    assert_eq!(out, [0xff; 8]);
}
