//! Independent register-ID intervals from Intel SDM 090 vol. 1, sections
//! 13.5-13.13, and APX 355828-007 sections 3.1.4.1 and 3.1.4.3. No execution.
use std::collections::BTreeMap;
use varcha_core::{Instruction, Profile, Target};
use varcha_x86::{Access::*, Register as R, *};

const PARTIAL: u32 = UNKNOWN_REGISTERS | UNKNOWN_CONDITION | UNKNOWN_WIDTH;

// The selection mask is unconditional. All named state banks may be omitted.
// Use explicit register ID intervals to keep the expectations independent
// of the implementation's profile choices and register constructors.
fn check(i: &Instruction<'_>, mem: Access, banks: &[(u16, u16)]) {
    let dir = if mem == Read {
        ConditionalWrite
    } else {
        ConditionalRead
    };
    let mut expected = BTreeMap::from([(R::EAX.id(), Read), (R::EDX.id(), Read)]);
    for &(lo, hi) in banks {
        for id in lo..=hi {
            assert!(expected.insert(id, dir).is_none());
        }
    }
    let mut locations = 0;
    let summary = usage(i, |e| match e {
        Usage::Register(r) if r.role == UseRole::Implicit => {
            assert_eq!(r.operand, None);
            assert_eq!(r.zero_extends_to, None);
            assert_eq!(
                expected.remove(&r.register.id()),
                Some(r.access),
                "{i:?} {r:?}"
            );
        }
        Usage::Register(r) => {
            assert!(matches!(
                r.role,
                UseRole::AddressBase | UseRole::AddressIndex | UseRole::Segment
            ));
            assert_eq!(r.operand, Some(0));
        }
        Usage::Memory(m) => {
            locations += 1;
            assert_eq!((m.operand, m.access, m.memory.width), (Some(0), mem, 0));
        }
    })
    .unwrap();
    assert!(expected.is_empty(), "{i:?} {expected:?}");
    assert_eq!(locations, 1);
    assert_eq!(summary.effects, i.effects);
    assert_eq!(summary.stack_delta, Some(0));
    assert_eq!(
        summary.unknown,
        PARTIAL | if i.available { 0 } else { INVALID_USAGE }
    );
}

// ID intervals for R16-R31, ZMM0-31 (0-7 in legacy modes), K, ST, MM and TMM.
const LONG: &[(u16, u16)] = &[
    (113, 128),
    (197, 228),
    (229, 236),
    (237, 244),
    (245, 252),
    (261, 268),
];
const LEGACY: &[(u16, u16)] = &[
    (113, 128),
    (197, 204),
    (229, 236),
    (237, 244),
    (245, 252),
    (261, 268),
];

#[test]
fn xsave_family_across_modes_and_address_sizes() {
    // All six opcodes, with both address sizes and both REX.W choices where legal.
    let mut cases = 0;
    for (op, mr, mem) in [
        (0xae, 0x20, ReadWrite), // XSAVE
        (0xae, 0x28, Read),      // XRSTOR
        (0xae, 0x30, ReadWrite), // XSAVEOPT
        (0xc7, 0x18, Read),      // XRSTORS
        (0xc7, 0x20, Write),     // XSAVEC
        (0xc7, 0x28, Write),     // XSAVES
    ] {
        for mode in [16, 32, 64] {
            let p = Profile { mode, ..DEFAULT };
            let banks = if mode == 64 { LONG } else { LEGACY };
            for prefix in [&[][..], &[0x67], &[0x48], &[0x67, 0x48]] {
                if mode != 64 && prefix.contains(&0x48) {
                    continue;
                }
                let raw = [prefix, &[0x0f, op, mr]].concat();
                let (i, _) = decode_fields(p, &raw, 0, true).unwrap();
                assert!(i.available);
                check(&i, mem, banks);
                cases += 1;
                #[cfg(feature = "encode")]
                {
                    let fresh = state_op(&i).unwrap().build(p, i.operands[0]).unwrap();
                    check(&fresh, mem, banks);
                }
            }
        }
    }
    assert_eq!(cases, 48);
}

#[test]
fn component_availability_and_nominal_uses() {
    // XMM-only profile, MMX alias, YMM with AVX or AVX2, independent
    // AVX-512 and AVX10 switches, MPX, APX, and AMX tile data.
    type Case = (u32, u64, u64, u64, &'static [(u16, u16)]);
    let cases: &[Case] = &[
        (16, NO_X87, 0, 0, &[(133, 140)]),
        (64, 0, 0, 0, &[(133, 148), (237, 244)]),
        (32, MMX, 0, 0, &[(133, 140), (237, 252)]),
        (64, AVX, 0, 0, &[(149, 164), (237, 244)]),
        (32, AVX2, 0, 0, &[(149, 156), (237, 244)]),
        (32, AVX512F, 0, 0, &[(197, 204), (229, 244)]),
        (64, 0, 0, AVX10, &[(197, 244)]),
        (32, 0, 0, MPX, &[(133, 140), (237, 244), (341, 344)]),
        (16, APX, 0, 0, &[(113, 128), (133, 140), (237, 244)]),
        (32, 0, AMX_TILE, 0, &[(133, 140), (237, 244), (261, 268)]),
    ];
    for &(mode, options, ext, hi, banks) in cases {
        for feature in [0, XSAVE] {
            let p = Profile::new(Target::X86, mode)
                .with_options(options)
                .with_extensions(ext | feature)
                .with_extensions_hi(hi);
            for (mr, mem) in [(0x20, ReadWrite), (0x28, Read)] {
                let raw = [0x0f, 0xae, mr];
                let (mut i, _) = decode_fields(p, &raw, 0, true).unwrap();
                assert_eq!(i.available, feature == XSAVE);
                i.mnemonic = "";
                check(&i, mem, banks);
            }
        }
    }
}
