//! Instruction metadata only. The inputs are not executed.
use varcha_core::{Profile, Target};
use varcha_x86::{
    cpuid::{self, CpuidRegister::*, CpuidTest, Requirements},
    *,
};

const EXT: u32 = 0x8000_0001;
const fn bit(leaf: u32, subleaf: u32, register: cpuid::CpuidRegister, n: u8) -> CpuidTest {
    CpuidTest {
        leaf,
        subleaf,
        register,
        mask: 1 << n,
        value: 1 << n,
        at_least: false,
    }
}

fn query(p: Profile, bytes: &[u8]) -> Option<Requirements> {
    let (mut i, _) = decode_fields(p, bytes, 0, true).unwrap();
    assert_eq!(i.bytes.len(), bytes.len(), "{bytes:02x?}");
    let out = cpuid::requirements(&i);
    i.bytes = &[];
    i.mnemonic = "unrelated";
    assert_eq!(cpuid::requirements(&i), out);
    out
}

fn check(p: Profile, raw: &[u8], groups: &[&[CpuidTest]]) -> Requirements {
    let got = query(p, raw).unwrap_or_else(|| panic!("missing CPUID {raw:02x?}"));
    assert!(
        got.alternatives().eq(groups.iter().copied()),
        "{raw:02x?}: {got:?}"
    );
    got
}

#[test]
fn same_opcode_different_register_classes_and_prefixes() {
    let mmx = bit(1, 0, Edx, 23);
    let sse = bit(1, 0, Edx, 25);
    let sse2 = bit(1, 0, Edx, 26);
    let ssse3 = bit(1, 0, Ecx, 9);
    for mode in [16, 32, 64] {
        let p = Profile { mode, ..DEFAULT };
        check(p, &[0x0f, 0x63, 0xc1], &[&[mmx]]);
        check(p, &[0x66, 0x0f, 0x63, 0xc1], &[&[sse2]]);
        if mode != 64 {
            assert!(query(p, &[0x63, 0xc1]).is_none()); // ARPL shares its opcode key
        }
        check(p, &[0x0f, 0xd4, 0xc1], &[&[sse2, mmx]]);
        check(p, &[0x66, 0x0f, 0xd4, 0xc1], &[&[sse2]]);
        check(p, &[15, 0x3a, 15, 0xc1, 1], &[&[ssse3, mmx]]);
        check(p, &[0x66, 15, 0x3a, 15, 0xc1, 1], &[&[ssse3]]);
        for (prefix, test) in [(0xf3, sse), (0xf2, sse2)] {
            check(p, &[prefix, 15, 0x2a, 0xc1], &[&[test]]);
        }
        check(p, &[15, 0x5a, 0xc1], &[&[sse2]]);
        check(p, &[15, 0xae, 0x10], &[&[sse]]);
        check(p, &[0xf3, 15, 0x12, 0xc1], &[&[bit(1, 0, Ecx, 0)]]);
        check(p, &[0xf3, 15, 0x2b, 0], &[&[bit(EXT, 0, Ecx, 6)]]);
        check(p, &[0xd8, 0xc1], &[&[bit(1, 0, Edx, 0)]]);
        check(p, &[0xdb, 8], &[&[bit(1, 0, Ecx, 0)]]);
        assert!(query(p, &[0xdb, 0xe0]).is_none());
        assert!(query(p, &[0x9b]).is_none());
    }
    check(DEFAULT, &[0xf3, 0x48, 15, 0x2a, 0xc1], &[&[sse]]);
}

#[test]
fn extended_mmx_group_includes_fences_and_hints() {
    let groups = [&[bit(1, 0, Edx, 25)][..], &[bit(EXT, 0, Edx, 22)][..]];
    for raw in [
        [15, 0xe0, 0xc0],
        [15, 0xd7, 0xc0],
        [15, 0xae, 0xf8],
        [15, 0x18, 0],
        [15, 0x18, 0x18],
    ] {
        let q = check(DEFAULT, &raw, &groups);
        assert_eq!(
            q.evaluate(|leaf, _, _| (leaf == EXT).then_some(1 << 22)),
            Some(true)
        );
        assert_eq!(q.evaluate(|leaf, _, _| (leaf == EXT).then_some(0)), None);
        assert_eq!(q.evaluate(|_, _, _| Some(1 << 23)), Some(false));
    }
    check(DEFAULT, &[0x66, 15, 0xe0, 0xc0], &[&[bit(1, 0, Edx, 26)]]);
    check(DEFAULT, &[15, 0x0d, 8], &[&[bit(EXT, 0, Ecx, 8)]]);
    assert!(query(DEFAULT, &[15, 0x0d, 0x18]).is_none());
}

#[test]
fn three_paths_for_stgi_and_skinit() {
    for selector in [0xdc, 0xde] {
        let q = check(
            DEFAULT,
            &[15, 1, selector],
            &[
                &[bit(EXT, 0, Ecx, 2)],
                &[bit(EXT, 0, Ecx, 12)],
                &[bit(0x8000_000a, 0, Edx, 2)],
            ],
        );
        for bits in 0u32..8 {
            let passed = q.evaluate(|leaf, _, _| {
                Some(if leaf == EXT {
                    (bits & 1) << 2 | (bits & 2) << 11
                } else {
                    bits & 4
                })
            });
            assert_eq!(passed, Some(bits != 0));
        }
        assert_eq!(q.evaluate(|leaf, _, _| (leaf == EXT).then_some(0)), None);
        assert_eq!(
            q.evaluate(|leaf, _, _| (leaf != EXT).then_some(4)),
            Some(true)
        );
    }
    check(DEFAULT, &[15, 1, 0xdd], &[&[bit(EXT, 0, Ecx, 2)]]); // CLGI
    for pfx in [0xf2, 0xf3] {
        check(
            DEFAULT,
            &[pfx, 15, 1, 0xd9],
            &[&[bit(EXT, 0, Ecx, 2), bit(0x8000_001f, 0, Eax, 3)]],
        );
    }
}

#[test]
fn key_locker_and_vendor_bits() {
    let kl = bit(7, 0, Ecx, 23);
    let aes = bit(0x19, 0, Ebx, 0);
    let wide = bit(0x19, 0, Ebx, 2);
    for p in [DEFAULT, Profile::new(Target::X86, 64)] {
        check(p, &[0xf3, 15, 0x38, 0xdc, 0xd3], &[&[kl]]);
        check(p, &[0xf3, 15, 0x38, 0xdc, 0x10], &[&[kl, aes]]);
        check(p, &[0xf3, 15, 0x38, 0xd8, 0], &[&[kl, aes, wide]]);
        check(p, &[0x66, 15, 0x38, 0xdc, 0xd3], &[&[bit(1, 0, Ecx, 25)]]);
    }
    check(
        DEFAULT,
        &[15, 0xa7, 0xc0],
        &[&[bit(0xc0000001, 0, Edx, 2), bit(0xc0000001, 0, Edx, 3)]],
    );
    assert!(query(DEFAULT, &[0xf3, 15, 0xa7, 0xd8]).is_none());
}

#[test]
fn extended_vectors_and_processor_state() {
    let xop = bit(EXT, 0, Ecx, 11);
    check(DEFAULT, &[0x8f, 0xe8, 0x78, 0xc0, 0x10, 0xa5], &[&[xop]]);
    check(DEFAULT, &[0xc4, 0xe3, 0x49, 0x49, 0x10, 0x41], &[&[xop]]);
    check(
        DEFAULT,
        &[0xc4, 0xe3, 0x49, 0x68, 0x10, 0x40],
        &[&[bit(EXT, 0, Ecx, 16)]],
    );
    check(
        DEFAULT,
        &[15, 1, 0xef],
        &[&[bit(7, 0, Ecx, 3), bit(7, 0, Ecx, 4)]],
    );
    check(
        DEFAULT,
        &[15, 0xae, 0x20],
        &[&[bit(1, 0, Ecx, 26), bit(1, 0, Ecx, 27)]],
    );
    check(DEFAULT, &[15, 0xae, 0x30], &[&[bit(0xd, 1, Eax, 0)]]);
    check(DEFAULT, &[15, 0xc7, 0x28], &[&[bit(0xd, 1, Eax, 3)]]);
    check(
        DEFAULT,
        &[0x48, 15, 0xae, 8],
        &[&[bit(1, 0, Edx, 24), bit(EXT, 0, Edx, 29)]],
    );
}
