#![cfg(feature = "asm")]
use varcha_core::{Error, Instruction, Memory, Operand as O, Profile, Syntax};
use varcha_x86::{Register as R, *};
mod llvm;

fn legacy(mode: u32) -> Profile {
    Profile { mode, ..DEFAULT }
}
fn encoded(i: Instruction<'_>) -> Vec<u8> {
    let mut buf = [0; 15];
    let len = encode(&i, 0, &mut buf).unwrap();
    let (decoded, _) = decode_fields(i.profile, &buf[..len], 0, true).unwrap();
    assert_eq!(decoded.code, i.code);
    assert_eq!(decoded.operands(), i.operands());
    buf[..len].to_vec()
}
fn x(n: u8) -> O<'static> {
    R::xmm(n).unwrap().operand()
}
fn absolute(width: u16, addr: u64) -> O<'static> {
    O::Mem(Memory {
        width,
        displacement: addr as i64,
        scale: 1,
        ..Default::default()
    })
}
fn vecop(name: &str, args: &[O<'_>], mask: u8, bcst: bool) -> Instruction<'static> {
    let mut opt = VectorOptions::default();
    opt.evex.mask = mask;
    opt.evex.broadcast = bcst;
    select_vector(DEFAULT, VectorMnemonic::named(name).unwrap(), args, opt).unwrap()
}
fn scalar(name: &str, args: &[O<'_>]) -> Instruction<'static> {
    select(
        DEFAULT,
        Mnemonic::named(name).unwrap(),
        args,
        Modifiers::NONE,
    )
    .unwrap()
}

fn examples() -> Vec<(&'static str, Instruction<'static>, &'static [u8])> {
    let z = |n| R::zmm(n).unwrap().operand();
    let k = R::opmask(2).unwrap().operand();
    let broadcast = O::Mem(R::RCX.memory(0, 64));
    let address = 0x89ab_cdef_0123_4567;
    vec![
        (
            "vcmpeq_osps xmm2, xmm3, xmm4",
            vecop("VCMPEQ_OSPS", &[x(2), x(3), x(4)], 0, false),
            &[0xc5, 0xe0, 0xc2, 0xd4, 0x10],
        ),
        (
            "vcmptrue_uspd k2{k1}, zmm3, zmm4",
            vecop("vcmptrue_uspd", &[k, z(3), z(4)], 1, false),
            &[0x62, 0xf1, 0xe5, 0x49, 0xc2, 0xd4, 0x1f],
        ),
        (
            "vcmpltsh k2{k1}, xmm3, xmm4",
            vecop("vcmpltsh", &[k, x(3), x(4)], 1, false),
            &[0x62, 0xf3, 0x66, 0x09, 0xc2, 0xd4, 1],
        ),
        (
            "cmpless xmm2, xmm3",
            vecop("cmpless", &[x(2), x(3)], 0, false),
            &[0xf3, 0x0f, 0xc2, 0xd3, 2],
        ),
        (
            "vpcmpneqb k2{k1}, xmm3, xmm4",
            vecop("vpcmpneqb", &[k, x(3), x(4)], 1, false),
            &[0x62, 0xf3, 0x65, 9, 0x3f, 0xd4, 4],
        ),
        (
            "vpcomgeud xmm2,xmm3,xmm4",
            vecop("vpcomgeud", &[x(2), x(3), x(4)], 0, false),
            &[0x8f, 0xe8, 0x60, 0xee, 0xd4, 3],
        ),
        (
            "pclmulhqlqdq xmm2, xmm3",
            vecop("pclmulhqlqdq", &[x(2), x(3)], 0, false),
            &[0x66, 0x0f, 0x3a, 0x44, 0xd3, 1],
        ),
        (
            "vpclmullqhqdq xmm2, xmm3, xmm4",
            vecop("vpclmullqhqdq", &[x(2), x(3), x(4)], 0, false),
            &[0xc4, 0xe3, 0x61, 0x44, 0xd4, 0x10],
        ),
        (
            "vcvtpd2ps xmm2{k1}, qword ptr [rcx]{1to4}",
            vecop("vcvtpd2psy", &[x(2), broadcast], 1, true),
            &[0x62, 0xf1, 0xfd, 0x39, 0x5a, 0x11],
        ),
        (
            "vcvtpd2ps xmm2{k1}, qword ptr [rcx]{1to2}",
            vecop("vcvtpd2psx", &[x(2), broadcast], 1, true),
            &[0x62, 0xf1, 0xfd, 0x19, 0x5a, 0x11],
        ),
        (
            "cmovz eax,ebx",
            scalar("CMOVZ", &[R::EAX.operand(), R::EBX.operand()]),
            &[0x0f, 0x44, 0xc3],
        ),
        (
            "setpo al",
            scalar("setpo", &[R::AL.operand()]),
            &[0x0f, 0x9b, 0xc0],
        ),
        (
            "cmpnzxadd dword ptr [rcx],eax,ebx",
            scalar(
                "cmpnzxadd",
                &[
                    O::Mem(R::RCX.memory(0, 32)),
                    R::EAX.operand(),
                    R::EBX.operand(),
                ],
            ),
            &[0xc4, 0xe2, 0x61, 0xe5, 1],
        ),
        (
            "movabs rax, qword ptr [0x89abcdef01234567]",
            scalar("mov", &[R::RAX.operand(), absolute(64, address)]),
            &[0x48, 0xa1, 0x67, 0x45, 0x23, 1, 0xef, 0xcd, 0xab, 0x89],
        ),
        (
            "movabs dword ptr [0x89abcdef01234567], eax",
            scalar("mov", &[absolute(32, address), R::EAX.operand()]),
            &[0xa3, 0x67, 0x45, 0x23, 1, 0xef, 0xcd, 0xab, 0x89],
        ),
        ("popfw", pop_flags(DEFAULT, 16).unwrap(), &[0x66, 0x9d]),
        ("pushfw", push_flags(DEFAULT, 16).unwrap(), &[0x66, 0x9c]),
    ]
}

#[test]
fn literal_assembly() {
    for (source, i, expected) in examples() {
        assert_eq!(encoded(i), expected, "{source}")
    }
}

#[test]
#[ignore = "optional LLVM MC 21.1 comparison"]
fn llvm_assembly() {
    let rows = examples();
    let inputs = rows
        .iter()
        .map(|(line, _, _)| line.to_string())
        .collect::<Vec<_>>();
    for ((line, i, expected), reference) in
        rows.into_iter().zip(llvm::assemble(&inputs, Syntax::Intel))
    {
        assert_eq!(reference, expected, "{line}");
        assert_eq!(encoded(i), reference, "{line}");
    }
}

#[test]
fn strict_aliases() {
    let mut table = VectorIndexStorage::empty();
    let owned = table.get_or_build().unwrap();
    let mut codes = vec![0; VectorCandidate::all().count()];
    let index = VectorIndex::build(&mut codes).unwrap();
    for name in [
        "Cmpless",
        "Vcmpeq_osPS",
        "vpcomgeud",
        "VPCLMULLQHQDQ",
        "VCVTPD2PSY",
        "VFpCLassPHz",
    ] {
        assert_eq!(owned.named(name), index.named(name));
        assert_eq!(
            index.named(name).unwrap(),
            VectorMnemonic::named(name).unwrap()
        );
    }
    for text in [
        "cmpgtps",
        "cmpeqph",
        "vcmpeq_ps",
        "cmpeqpd💻",
        "💻x",
        "vcmpeqüsh",
        "vaddpsx",
        "vpcomeq",
        "vpcmptrueub ",
        "pclmulhqlq",
    ] {
        assert_eq!(index.named(text), Err(Error::Unsupported), "{text}");
        assert_eq!(owned.named(text), Err(Error::Unsupported), "{text}");
    }
    let op = index.named("vcmpeq_osps").unwrap();
    assert_eq!((op.name(), op.implicit_immediate()), ("vcmpps", Some(16)));
    let args = [x(2), x(3), x(4)];
    let opt = VectorOptions::default();
    assert_eq!(
        select_vector(DEFAULT, op, &[x(2), x(3), x(4), O::Imm(0)], opt),
        Err(Error::Operand)
    );
    assert_eq!(
        select_vector(DEFAULT, op, &[x(2), x(3), x(4), O::Imm(0), O::Imm(0)], opt),
        Err(Error::Operand)
    );
    assert_eq!(
        select_vector(DEFAULT.with_options(0), op, &args, opt),
        Err(Error::Profile)
    );
    let i = select_vector(DEFAULT, op, &args, opt).unwrap();
    let before = encoded(i);
    let edited = exact(&i, &[x(2), x(3), x(4), O::Imm(31)]).unwrap();
    let after = encoded(edited);
    assert_eq!(before[..4], after[..4]);
    assert_eq!((before[4], after[4]), (16, 31));
    let c = index.named("vcmpps").unwrap();
    for (v, want) in [(-128, 0x80), (-5, 0xfb), (127, 0x7f)] {
        let i = select_vector(DEFAULT, c, &[x(2), x(3), x(4), O::Signed(v)], opt).unwrap();
        assert_eq!(i.operands()[3], O::Imm(want));
        assert_eq!(encoded(i).last(), Some(&(want as u8)));
    }
    for v in [-129, 128, 256] {
        assert_eq!(
            select_vector(DEFAULT, c, &[x(2), x(3), x(4), O::Signed(v)], opt),
            Err(Error::Range)
        )
    }
    let real = index.named("vpcmpeqb").unwrap();
    assert_eq!(real.implicit_immediate(), None);
    assert_eq!(
        select_vector(DEFAULT, real, &args, opt).unwrap().operands(),
        &args
    );
    assert_eq!(index.named("vcvtps2phx").unwrap().name(), "vcvtps2phx");
    let sized = index.named("vcvtpd2psy").unwrap();
    assert!(sized.candidates().all(|c| c.bits() == 256));
    let mut conflict = VectorOptions {
        bits: 128,
        ..Default::default()
    };
    conflict.evex.broadcast = true;
    assert_eq!(
        select_vector(
            DEFAULT,
            sized,
            &[x(2), O::Mem(R::RCX.memory(0, 64))],
            conflict
        ),
        Err(Error::Operand)
    );
}

#[test]
fn explicit_modes() {
    let a = R::AX.operand();
    assert_eq!(
        encoded(mov_moffs(legacy(16), a, absolute(16, 0x1234), 16).unwrap()),
        [0xa1, 0x34, 0x12]
    );
    assert_eq!(
        encoded(mov_moffs(legacy(32), a, absolute(16, 0x1234), 16).unwrap()).len(),
        5
    );
    assert_eq!(
        encoded(mov_moffs(DEFAULT, R::EAX.operand(), absolute(32, 0xffff_ffff), 32).unwrap()),
        [0x67, 0xa1, 0xff, 0xff, 0xff, 0xff]
    );
    assert!(mov_moffs(DEFAULT, R::ECX.operand(), absolute(32, 0), 64).is_err());
    assert!(mov_moffs(DEFAULT, a, absolute(16, 1), 16).is_err());
    assert!(mov_moffs(DEFAULT, a, absolute(32, 1), 64).is_err());
    assert!(mov_moffs(DEFAULT, a, O::Mem(R::RCX.memory(0, 16)), 64).is_err());
    assert!(mov_moffs(DEFAULT, a, absolute(16, 0x1_0000_0000), 32).is_err());
    assert!(
        mov_moffs(
            DEFAULT,
            a,
            O::Mem(Memory {
                width: 16,
                target: Some(1),
                ..Default::default()
            }),
            64
        )
        .is_err()
    );
    assert!(mov(DEFAULT, R::RCX.operand(), absolute(64, 0x1_0000_0000)).is_err());
    assert_ne!(
        encoded(mov(DEFAULT, R::EAX.operand(), absolute(32, 0x7fff_ffff)).unwrap())[0],
        0xa1
    );
    assert_eq!(
        encoded(mov(DEFAULT, R::EAX.operand(), absolute(32, 0x8000_0000)).unwrap())[0],
        0xa1
    );
    assert_eq!(encoded(push_flags(legacy(16), 32).unwrap()), [0x66, 0x9c]);
    assert_eq!(encoded(pop_flags(legacy(32), 16).unwrap()), [0x66, 0x9d]);
    assert_eq!(push_flags(DEFAULT, 32), Err(Error::Profile));
    assert_eq!(pop_flags(legacy(32), 64), Err(Error::Profile));
    assert_eq!(pop_flags(DEFAULT, 8), Err(Error::Operand));
}

#[test]
fn legacy_selectors() {
    for (alias, canonical) in [
        ("loopz", "loope"),
        ("loopnz", "loopne"),
        ("jnbe", "ja"),
        ("jpe", "jp"),
        ("cmovna", "cmovbe"),
        ("setng", "setle"),
        ("cmpnlexadd", "cmpgxadd"),
    ] {
        assert_eq!(
            Mnemonic::named(alias).unwrap(),
            Mnemonic::named(canonical).unwrap()
        );
    }
    for name in ["ccmppe", "ccmppo", "cTestpe", "cmp💻xadd", "j💻"] {
        assert_eq!(Mnemonic::named(name), Err(Error::Unsupported))
    }
    let b = R::gpr(3, 16).unwrap();
    assert_eq!(
        encoded(scalar("movsx", &[R::DX.operand(), b.operand()])),
        [0x66, 0x0f, 0xbf, 0xd3]
    );
    assert_eq!(
        encoded(scalar("movzx", &[R::DX.operand(), b.operand()])),
        [0x66, 0x0f, 0xb7, 0xd3]
    );
    assert_eq!(
        encoded(scalar("movsxd", &[R::EDX.operand(), R::EBX.operand()])),
        [0x63, 0xd3]
    );
    assert!(
        select(
            legacy(32),
            Mnemonic::Movsxd,
            &[R::EDX.operand(), R::EBX.operand()],
            Modifiers::NONE
        )
        .is_err()
    );
    assert!(
        select(
            DEFAULT,
            Mnemonic::Movzx,
            &[R::AL.operand(), R::CL.operand()],
            Modifiers::NONE
        )
        .is_err()
    );
    let p = DEFAULT.with_extensions_hi(DEFAULT.extensions_hi | FORCE_RESERVED_NOP);
    for byte in [0x0d, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f] {
        assert_eq!(
            encoded(reserved_nop(p, byte, R::EDX.operand(), R::EBX).unwrap()),
            [0x0f, byte, 0xda]
        );
        assert_eq!(
            reserved_nop(DEFAULT, byte, R::EDX.operand(), R::EBX),
            Err(Error::Profile)
        );
    }
    assert!(reserved_nop(p, 0x17, R::EDX.operand(), R::EBX).is_err());
    assert!(reserved_nop(p, 0x18, R::EDX.operand(), b).is_err());
}

#[test]
fn deliberate_exclusions() {
    for mode in [16, 32] {
        let p = legacy(mode).with_extensions_hi(MOV_TR);
        for b in [[0x0f, 0x24, 0xca], [0x0f, 0x26, 0xcb]] {
            let (i, _) = decode_fields(p, &b, 0, true).unwrap();
            assert!(!i.available);
            assert!(i.operands().contains(&R::tr(1).unwrap().operand()));
            assert_eq!(
                select(p, Mnemonic::Mov, i.operands(), Modifiers::NONE),
                Err(Error::Profile)
            );
        }
    }
    for mode in [16, 64] {
        let p = legacy(mode);
        let (i, _) = decode_fields(p, &[0xf3, 0x0f, 0xa6, 0xc0], 0, true).unwrap();
        assert!(!i.available);
        assert_eq!(
            select(
                p,
                Mnemonic::PadLock(PadLockOp::Montmul),
                &[],
                Modifiers::NONE
            ),
            Err(Error::Invalid)
        );
    }
}
