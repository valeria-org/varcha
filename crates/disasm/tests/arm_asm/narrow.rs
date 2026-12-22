//! Typed construction must preserve named selection, including rejected
//! register roles, bit ranges, and the index of a failed statement.
use arm::{
    A64, Addend, Assembler, Gpr, SP, WSP, WZR, XZR, branch64::TestBit, integer::AddSub, select,
};
use varcha::{
    Error, Failure, Instruction, Label, Operand,
    Operand::{Imm, Reg},
    Outcome, Profile, Result, Statement, Target, arm,
};

fn gpr(id: u16) -> Gpr {
    match id {
        0..=31 => Gpr::W(id as u8),
        32..=63 => Gpr::X((id - 32) as u8),
        SP => Gpr::Sp,
        WSP => Gpr::Wsp,
        _ => unreachable!(),
    }
}

fn check(
    expected: Result<Instruction<'static>>,
    branch: bool,
    build: impl FnOnce(&mut Assembler<'_, '_>) -> Outcome<()>,
) {
    let mut storage = [Statement::Data(&[]); 2];
    let mut a = Assembler::with_storage(A64, &mut storage).unwrap();
    a.bind(Label(7)).unwrap();
    let result = build(&mut a);
    match expected {
        Err(reason) => {
            assert_eq!(
                result,
                Err(Failure {
                    statement: 1,
                    reason
                })
            );
            assert_eq!(a.len(), 1);
        }
        Ok(i) => {
            result.unwrap();
            assert_eq!(a.len(), 2);
            let statement = a.block(0).statements[1];
            assert_eq!(statement.instruction(), Some(i));
            assert!(matches!(
                (branch, statement),
                (true, Statement::Reference(_, 2, Label(7))) | (false, Statement::Instruction(_))
            ));
        }
    }
}

fn arithmetic(dst: u16, lhs: u16, rhs: Operand<'_>) {
    let (d, l) = (gpr(dst), gpr(lhs));
    let r = match rhs {
        Imm(n) => Addend::Immediate(u32::try_from(n).unwrap()),
        Reg(id) => Addend::Register(gpr(id)),
        _ => unreachable!(),
    };
    for (name, op) in [
        ("add", AddSub::Add),
        ("adds", AddSub::Adds),
        ("sub", AddSub::Sub),
        ("subs", AddSub::Subs),
    ] {
        let expected = select(A64, 0, name, &[Reg(dst), Reg(lhs), rhs], None);
        assert_eq!(op.assemble(A64, 0, Reg(dst), Reg(lhs), rhs), expected);
        check(expected, false, |a| match op {
            AddSub::Add => a.add(d, l, r),
            AddSub::Adds => a.adds(d, l, r),
            AddSub::Sub => a.sub(d, l, r),
            AddSub::Subs => a.subs(d, l, r),
        });
    }
    let expected = select(A64, 0, "cmp", &[Reg(lhs), rhs], None);
    check(expected, false, |a| a.cmp(l, r));
}

#[test]
fn register_roles_and_widths() {
    // All stored registers plus SP and ZR in each width, aliasing and
    // mixed-width roles, with low and high numbered controls.
    let controls = [0, 30, WZR, 32, 62, XZR, SP, WSP];
    for id in 0..=WSP {
        for lhs in controls {
            for rhs in controls {
                arithmetic(id, lhs, Reg(rhs));
                arithmetic(lhs, id, Reg(rhs));
                arithmetic(lhs, rhs, Reg(id));
            }
            for n in [0, 1, 4096, 4097, 0xfff000, 0x1000000, u32::MAX] {
                arithmetic(id, lhs, Imm(n.into()));
                arithmetic(lhs, id, Imm(n.into()));
            }
        }
    }
}

#[test]
fn all_imm12_and_shift_fields() {
    for imm in 0..4096 {
        for n in [imm, imm << 12] {
            arithmetic(0, 1, Imm(n));
            arithmetic(32, 33, Imm(n));
        }
    }
}

#[test]
fn bit_numbers_and_registers() {
    for id in 0..=WSP {
        for bit in 0..=u8::MAX {
            let args = [Reg(id), Imm(bit.into()), Operand::Target(0)];
            for (name, op) in [("tbz", TestBit::Tbz), ("tbnz", TestBit::Tbnz)] {
                let expected = select(A64, 0, name, &args, None);
                assert_eq!(op.assemble(A64, 0, Reg(id), bit.into(), 0), expected);
                check(expected, true, |a| match op {
                    TestBit::Tbz => a.tbz(gpr(id), bit, Label(7)),
                    TestBit::Tbnz => a.tbnz(gpr(id), bit, Label(7)),
                });
            }
        }
    }
}

#[test]
fn validation_and_displacement_boundaries() {
    for p in [
        A64,
        Profile::new(Target::X86, 64),
        Profile::new(Target::Arm, 32),
    ] {
        for ip in [0x10000, 0x10001] {
            for bit in [0, 31, 32, 63, 64, u64::MAX] {
                for target in [0x7ffc, 0x8000, 0x10001, 0x17ffc, 0x18000] {
                    let args = [Reg(35), Imm(bit), Operand::Target(target)];
                    assert_eq!(
                        TestBit::Tbz.assemble(p, ip, Reg(35), bit, target),
                        select(p, ip, "tbz", &args, None)
                    );
                }
            }
            for args in [
                [Reg(32), Reg(33), Imm(4096)],
                [Reg(32), Operand::None, Imm(u64::MAX)],
                [Reg(32), Reg(33), Operand::Signed(1)],
                [Imm(0), Reg(33), Reg(34)],
            ] {
                if p == Profile::new(Target::Arm, 32) {
                    assert_eq!(
                        AddSub::Add.assemble(p, ip, args[0], args[1], args[2]),
                        Err(if ip & 3 != 0 {
                            Error::Alignment
                        } else {
                            Error::Profile
                        })
                    );
                    assert_eq!(
                        select(p, ip, "add", &args, None),
                        Err(if ip & 3 != 0 {
                            Error::Alignment
                        } else {
                            Error::Operand
                        })
                    );
                } else {
                    assert_eq!(
                        AddSub::Add.assemble(p, ip, args[0], args[1], args[2]),
                        select(p, ip, "add", &args, None)
                    );
                }
            }
        }
    }
    check(Err(Error::Operand), false, |a| {
        a.add(Gpr::W(32), Gpr::W(1), 4097u32)
    });
    check(Err(Error::Operand), true, |a| {
        a.tbnz(Gpr::X(32), 255, Label(7))
    });
}
