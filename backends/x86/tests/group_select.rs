#![cfg(feature = "asm")]
mod llvm;
use varcha_core::{
    Error,
    Operand::{self, Imm, Mem, Signed},
    Profile, Syntax,
};
use varcha_x86::{Mnemonic::*, Modifiers as M, Register as R, *};

fn bytes(p: Profile, op: Mnemonic, args: &[Operand<'_>], flags: M) -> Vec<u8> {
    let i = select(p, op, args, flags).unwrap();
    let mut wire = [0; 15];
    let n = encode(&i, 0, &mut wire).unwrap();
    let fresh = decode_fields(p, &wire[..n], 0, true).unwrap().0;
    assert!(i.available && fresh.available);
    assert_eq!(
        (i.code, i.modifiers, i.effects),
        (fresh.code, fresh.modifiers, fresh.effects)
    );
    assert_eq!(i.operands(), fresh.operands());
    wire[..n].to_vec()
}

#[test]
fn immediate_groups_keep_defaults_and_respect_operand_size() {
    let al = R::AL.operand();
    let rax = R::RAX.operand();
    let args = [al, Imm(0xa5)];
    for mode in [16, 32] {
        let p = Profile { mode, ..DEFAULT };
        for (group, name) in ["add", "or", "adc", "sbb", "and", "sub", "xor", "cmp"]
            .into_iter()
            .enumerate()
        {
            let alternate = Mnemonic::named(&format!("{name}_82")).unwrap();
            let basic = Mnemonic::named(name).unwrap();
            assert_eq!(bytes(p, basic, &args, M::NONE), [4 + group as u8 * 8, 0xa5]);
            assert_eq!(
                bytes(p, alternate, &args, M::NONE),
                [0x82, 0xc0 + group as u8 * 8, 0xa5]
            );
            assert_eq!(
                select(DEFAULT, alternate, &args, M::NONE),
                Err(Error::Profile)
            );
            for arg in [Imm(256), Signed(-129)] {
                assert_eq!(select(p, alternate, &[al, arg], M::NONE), Err(Error::Range));
            }
            assert!(select(p, alternate, &[R::AX.operand(), Imm(0)], M::NONE).is_err());
            assert!(select(p, alternate, &args, M::LOCK).is_err());
            assert!(select(p, alternate, &args, M::NF).is_err());
        }
    }
    let p = Profile {
        mode: 32,
        ..DEFAULT
    };
    let mem = [Mem(R::EAX.memory(0, 8)), Imm(0x5a)];
    assert_eq!(
        bytes(p, Alu82(Alu::Add), &mem, M::LOCK | M::XACQUIRE),
        [0xf0, 0xf2, 0x82, 0, 0x5a]
    );
    assert!(select(p, Alu82(Alu::Cmp), &mem, M::LOCK).is_err());
    assert_eq!(bytes(DEFAULT, Test, &args, M::NONE), [0xa8, 0xa5]);
    assert_eq!(bytes(DEFAULT, TestR1, &args, M::NONE), [0xf6, 0xc8, 0xa5]);
    assert_eq!(
        bytes(DEFAULT, TestR1, &[rax, Signed(-1)], M::NONE),
        [0x48, 0xf7, 0xc8, 255, 255, 255, 255]
    );
    assert_eq!(
        select(DEFAULT, TestR1, &[rax, Imm(1 << 31)], M::NONE),
        Err(Error::Range)
    );
    assert!(select(DEFAULT, TestR1, &[rax, rax], M::NONE).is_err());
}

#[test]
fn explicit_count_byte_is_independent_of_evex() {
    let rax = R::RAX.operand();
    let cl = R::CL.operand();
    assert_eq!(Mnemonic::named("sal"), Ok(Shl));
    assert_eq!(
        bytes(DEFAULT, Shl, &[rax, Imm(1)], M::NONE),
        [0x48, 0xd1, 0xe0]
    );
    assert_eq!(
        bytes(DEFAULT, SalR6, &[rax, Imm(1)], M::NONE),
        [0x48, 0xd1, 0xf0]
    );
    for op in [Rol, Ror, Rcl, Rcr, Shl, Shr, SalR6, Sar] {
        for flags in [M::NONE, M::EVEX] {
            let one = bytes(DEFAULT, op, &[rax, Imm(1)], flags);
            let imm = bytes(DEFAULT, op, &[rax, Signed(1)], flags | M::FULL_IMMEDIATE);
            assert_eq!(one[one.len() - 2], 0xd1);
            assert_eq!(imm[imm.len() - 3], 0xc1);
            assert_eq!(imm.last(), Some(&1));
            assert_eq!(imm.len(), one.len() + 1);
            assert_eq!(one[0] == 0x62, flags == M::EVEX);
            assert_eq!(imm[0] == 0x62, flags == M::EVEX);
            assert!(select(DEFAULT, op, &[rax, cl], flags | M::FULL_IMMEDIATE).is_err());
            assert_eq!(
                select(DEFAULT, op, &[rax, Imm(256)], flags | M::FULL_IMMEDIATE),
                Err(Error::Range)
            );
        }
    }
    let r16 = R::gpr(16, 8).unwrap().operand();
    assert_eq!(
        bytes(DEFAULT, SalR6, &[r16, cl], M::NONE),
        [0xd5, 0x10, 0xd2, 0xf0]
    );
    assert_eq!(
        bytes(DEFAULT, SalR6, &[r16, cl], M::EVEX),
        [0x62, 0xfc, 0x7c, 0x08, 0xd2, 0xf0]
    );
    let args = [
        R::gpr(16, 64).unwrap().operand(),
        R::gpr(17, 64).unwrap().operand(),
        Imm(1),
    ];
    assert_eq!(
        bytes(DEFAULT, SalR6, &args, M::EVEX | M::NF),
        [0x62, 0xfc, 0xfc, 0x14, 0xd1, 0xf1]
    );
}

#[test]
fn forced_prefix_never_silently_disappears() {
    let args = [R::EAX.operand(), Imm(1)];
    for p in [
        Profile {
            mode: 16,
            ..DEFAULT
        },
        Profile {
            mode: 32,
            ..DEFAULT
        },
        DEFAULT.with_options(0),
    ] {
        assert!(select(p, Shl, &args, M::EVEX).is_err());
    }
    // EVEX applies to every promoted operation. These have no promoted
    // form with these operands, or the map 4 opcode means CTEST.
    for op in [Mov, TestR1, Shrd, Nop] {
        assert_eq!(select(DEFAULT, op, &args, M::EVEX), Err(Error::Operand));
    }
    assert_eq!(
        select(DEFAULT, Alu82(Alu::Add), &args, M::EVEX),
        Err(Error::Profile)
    );
    let add = select(DEFAULT, Add, &args, M::EVEX).unwrap();
    assert_eq!(
        bytes(DEFAULT, Add, &args, M::EVEX),
        [0x62, 0xf4, 0x7c, 0x08, 0x83, 0xc0, 0x01]
    );
    assert_eq!(add.mnemonic, "add");
    // CCMP is EVEX already, so the request changes nothing.
    let ccmp = Ccmp(SourceCondition::ALL[0]);
    assert_eq!(
        select(DEFAULT, ccmp, &args, M::EVEX),
        select(DEFAULT, ccmp, &args, M::NONE)
    );
    for flags in [
        M::NF,
        M::ZU,
        M::XACQUIRE,
        M::BRANCH16,
        M::REP,
        M::LOCK,
        M::STACK16,
        M::default_flags(ZF).unwrap(),
    ] {
        assert!(select(DEFAULT, Rcl, &args, M::EVEX | flags).is_err());
    }
    assert!(select(DEFAULT, Ror, &[R::AH.operand(), Imm(1)], M::EVEX).is_err());
}

#[test]
#[ignore = "requires LLVM MC with APX support"]
fn evex_policy_against_llvm() {
    let mut source = Vec::new();
    let mut expected = Vec::new();
    for op in ["rol", "ror", "rcl", "rcr", "shl", "shr", "sar"] {
        for (name, reg) in [
            ("al", R::AL),
            ("ax", R::AX),
            ("eax", R::EAX),
            ("rax", R::RAX),
            ("r16d", R::gpr(16, 32).unwrap()),
        ] {
            for (text, count) in [("1", Imm(1)), ("2", Imm(2)), ("cl", R::CL.operand())] {
                source.push(format!("{{evex}} {op} {name}, {text}"));
                expected.push(bytes(
                    DEFAULT,
                    Mnemonic::named(op).unwrap(),
                    &[reg.operand(), count],
                    M::EVEX,
                ));
            }
        }
    }
    let assembled = llvm::assemble(&source, Syntax::Intel);
    assert_eq!(assembled.len(), 105);
    for ((actual, expected), line) in assembled.iter().zip(&expected).zip(source) {
        assert_eq!(actual, expected, "{line}");
    }
}
