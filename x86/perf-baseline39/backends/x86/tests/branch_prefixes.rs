use varcha_core::{Error, Instruction, Operand, Profile};
use varcha_x86::*;

const AMD: Profile = DEFAULT.with_options(ALL_FEATURES | AMD_BRANCHES);

fn read(profile: Profile, b: &[u8]) -> Instruction<'_> {
    decode_fields(profile, b, 0x1_fffe, true).unwrap().0
}

#[cfg(feature = "encode")]
fn bytes(i: &Instruction<'_>) -> Vec<u8> {
    let mut b = [0; 15];
    let len = encode(i, 0x1_fffe, &mut b).unwrap();
    b[..len].to_vec()
}

#[test]
fn amd_branch_profile_controls_length_target_and_form() {
    for op in [0xe8, 0xe9] {
        let b = [0x66, op, 0xfe, 0xff, 0xff, 0xff];
        let normal = read(DEFAULT, &b);
        let short = read(AMD, &b);
        assert_eq!(normal.bytes, b);
        assert_eq!(short.bytes, &b[..4]);
        assert_eq!(normal.operands(), [Operand::Target(0x2_0002)]);
        assert_eq!(short.operands(), [Operand::Target(0)]);
        assert_eq!(width(&normal), 32);
        assert_eq!(width(&short), 16);
        assert_eq!(
            decode_fields(DEFAULT, &b[..4], 0, true).unwrap_err(),
            Error::Truncated
        );
        assert_eq!(width(&read(AMD, &[0x66, 0x48, op, 0, 0, 0, 0])), 32);
        #[cfg(feature = "encode")]
        {
            assert_eq!(bytes(&short), b[..4]);
            let mut changed = short;
            changed.profile = DEFAULT;
            assert!(encode(&changed, 0, &mut [0; 15]).is_err());
        }
    }
    for op in [0x75, 0xeb, 0xe0, 0xe1, 0xe2, 0xe3] {
        assert_eq!(
            read(DEFAULT, &[0x66, op, 2]).operands(),
            [Operand::Target(0x2_0003)]
        );
        let b = [0x66, 0x67, op, 2];
        let i = read(AMD, &b);
        assert_eq!(i.operands(), [Operand::Target(4)]);
        assert_eq!(i.modifiers, ADDR_OVERRIDE | REL_IP_OVERRIDE);
        #[cfg(feature = "encode")]
        assert_eq!(bytes(&i), b);
        assert_eq!(
            read(AMD, &[0x66, 0x48, op, 2]).operands(),
            [Operand::Target(0x2_0004)]
        );
    }
    for b in [
        &[0x66, 0xc3][..],
        &[0x66, 0xc2, 1, 0],
        &[0x66, 0xff, 0x10],
        &[0x66, 0xff, 0xe1],
    ] {
        assert_eq!(width(&read(DEFAULT, b)), 64);
        assert_eq!(width(&read(AMD, b)), 16);
    }
    for cpu in PROCESSORS {
        let i = read(cpu.profile(64).unwrap(), &[0x66, 0xc3]);
        assert_eq!(width(&i) == 16, cpu.vendor == Vendor::Amd);
    }
}

#[test]
fn f2_and_f3_meanings_follow_operation_and_feature_bits() {
    for b in [
        &[0xf2, 0xc3][..],
        &[0xf2, 0x73, 0],
        &[0xf2, 0xff, 0x10],
        &[0xf2, 0xff, 0xe0],
        &[0xf2, 0x0f, 0x83, 0, 0, 0, 0],
    ] {
        let i = read(DEFAULT, b);
        assert!(has_bnd_prefix(&i));
        assert_eq!(hle(&i), None);
        #[cfg(feature = "encode")]
        assert_eq!(bytes(&i), b);
    }
    assert!(!has_bnd_prefix(&read(DEFAULT, &[0xf3, 0xc3])));
    assert!(!has_bnd_prefix(&read(DEFAULT, &[0xf2, 0xae])));
    assert_eq!(read(DEFAULT, &[0xf3, 0x47, 0x90]).mnemonic, "pause");
    assert_eq!(read(DEFAULT, &[0x47, 0x90]).mnemonic, "xchg");
    for (op, flag, name) in [(0xbc, BMI1, "bsf"), (0xbd, LZCNT, "bsr")] {
        for prefix in [0xf2, 0xf3] {
            let b = [0x66, prefix, 0x0f, op, 0xc1];
            let i = read(DEFAULT.with_options(ALL_FEATURES & !flag), &b);
            assert_eq!(i.mnemonic, name);
            assert!(!has_bnd_prefix(&i));
            #[cfg(feature = "encode")]
            {
                assert_eq!(bytes(&i), b);
                let mut changed = i;
                changed.profile = DEFAULT;
                assert_eq!(encode(&changed, 0, &mut [0; 15]).is_err(), prefix == 0xf3);
            }
        }
    }
    for (suffix, name) in [(0xf3, "movss"), (0xf2, "movsd")] {
        let b = [suffix, 0x66, 0x0f, 0x10, 0x08];
        let i = read(DEFAULT, &b);
        assert_eq!(i.mnemonic, name);
        assert!(string_info(&i).is_none());
        #[cfg(feature = "encode")]
        assert_eq!(bytes(&i), [suffix, 0x0f, 0x10, 0x08]);
    }
}

#[cfg(feature = "format")]
#[test]
fn formatted_branches_identify_both_ip_and_counter_size() {
    use varcha_core::{Syntax::*, Target};
    let p16 = Profile::new(Target::X86, 16);
    for (profile, bytes, syntax, expected) in [
        (
            AMD,
            &[0x66, 0x67, 0xe2, 0][..],
            Intel,
            "data16 addr32 loop 4",
        ),
        (AMD, &[0x66, 0xe2, 1], Intel, "data16 loop 4"),
        (AMD, &[0x66, 0x67, 0xe2, 0], Nasm, "o16 a32 loop 4"),
        (AMD, &[0x66, 0xff, 0x10], Gas, "data16 call *(%rax)"),
        (p16, &[0x66, 0xc3], Gas, "data32 ret"),
        (p16, &[0x66, 0xc3], Nasm, "o32 ret"),
        (DEFAULT, &[0x66, 0xc3], Intel, "ret"),
        (AMD, &[0x66, 0xf2, 0xc3], Intel, "data16 bnd ret"),
    ] {
        let i = decode_fields(profile, bytes, 0, true).unwrap().0;
        let mut output = String::new();
        format(&i, syntax, &mut output).unwrap();
        assert_eq!(output, expected);
    }
}

#[test]
fn group_three_second_test_encoding_retains_distinct_identity() {
    let alias = read(DEFAULT, &[0xf6, 0xc8, 0xa5]);
    let regular = read(DEFAULT, &[0xf6, 0xc0, 0xa5]);
    assert_eq!(alias.mnemonic, "test");
    assert_ne!(alias.code, regular.code);
    assert_eq!(alias.effects, regular.effects);
    assert_eq!(alias.operands(), regular.operands());
    assert_eq!(alias.effects.undefined, AF);
    assert_eq!(conditional_compare(&alias), None);
    #[cfg(feature = "encode")]
    assert_eq!(bytes(&alias), alias.bytes);
}

#[cfg(feature = "asm")]
#[test]
fn typed_selection_keeps_the_prefix_on_promotion() {
    use Mnemonic::*;
    use Modifiers as M;
    let target = [Operand::Target(2)];
    let combined = M::BRANCH16 | M::BND;
    let mut j = select(AMD, Jcc(Condition::E), &target, combined).unwrap();
    assert_eq!(bytes(&j), [0x66, 0xf2, 0x74, 0]);
    assert!(promote(&mut j));
    assert_eq!(bytes(&j), [0x66, 0xf2, 0x0f, 0x84, 0xfe, 0xff]);
    assert!(has_bnd_prefix(&j));
    assert_eq!(
        bytes(&select(AMD, Jmp, &target, combined).unwrap()),
        [0x66, 0xf2, 0xe9, 0xff, 0xff]
    );
    assert_eq!(
        bytes(&select(AMD, Call, &[Register::AX.operand()], combined).unwrap()),
        [0x66, 0xf2, 0xff, 0xd0]
    );
    assert_eq!(
        bytes(&select(AMD, Ret, &[], M::REP | M::BRANCH16).unwrap()),
        [0x66, 0xf3, 0xc3]
    );
    assert_eq!(select(DEFAULT, Jmp, &target, combined), Err(Error::Profile));
    assert!(select(AMD, Loop, &target, M::BND).is_err());
    assert!(select(AMD, Ret, &[], M::BND | M::REP).is_err());
    assert!(select(AMD, Call, &[Register::RAX.operand()], combined).is_err());
    assert!(select(AMD, Nop, &[], M::BRANCH16).is_err());
}
