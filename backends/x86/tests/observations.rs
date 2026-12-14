use varcha_core::{Instruction, Profile, State, Target};
use varcha_x86::{CpuProfile::*, *};

const PROFILES: [CpuProfile; 5] = [
    Intel13900P,
    Intel13900E,
    XeonSilver4110,
    Ryzen3900X,
    Ryzen7700X,
];
const UNDEFINED: u32 = PF | SF | AF | ZF;

#[test]
fn replay_local_arithmetic_measurements() {
    // Same iteration order as the standalone experiment. Actual measurements
    // are pinned so this portable test also runs on non-x86 machines.
    let values = [
        0u64,
        1,
        2,
        3,
        0x7f,
        0x80,
        0xff,
        0x100,
        0x7fff,
        0x8000,
        0xffff,
        0x10000,
        0x7fff_ffff,
        0x8000_0000,
        0xffff_ffff,
        0x1_0000_0000,
        i64::MAX as u64,
        1 << 63,
        u64::MAX,
        u64::MAX - 1,
        0xaaaa_aaaa_aaaa_aaaa,
        0x5555_5555_5555_5555,
    ];
    let fixtures: [&[u8]; 8] = [
        &[0xf6, 0xe2],
        &[0x66, 0x0f, 0xaf, 0xca],
        &[0x0f, 0xaf, 0xca],
        &[0x48, 0x0f, 0xaf, 0xca],
        &[0x66, 0xd3, 0xe2],
        &[0xd3, 0xe2],
        &[0x48, 0xd3, 0xe2],
        &[0x66, 0x41, 0xd3, 0x20],
    ];
    let csv = include_str!("../../../coverage/x86-9600kf.csv");
    let cpu = Intel9600KFHypervisor;
    assert_eq!(csv.lines().count(), 9);
    for (n, (raw, line)) in fixtures.into_iter().zip(csv.lines().skip(1)).enumerate() {
        let i = read(raw);
        let mut count = 0u64;
        let mut hash = 0xcbf29ce484222325u64;
        let mut sample = |prior, cl, product| {
            let f = flags_with(
                &i,
                cpu,
                FlagInputs {
                    prior: Some(prior),
                    cl,
                    product,
                },
            );
            let set = if let Some(o) = f.observation {
                assert_eq!(o.source, "coverage/x86-9600kf.md");
                assert_eq!(o.from_prior | o.from_product, 0);
                assert_eq!(o.set | o.cleared, if n < 4 { UNDEFINED } else { AF });
                o.set
            } else {
                assert!(n >= 4 && f.architectural.definitely_overwritten == 0);
                prior & AF
            };
            hash = (hash ^ u64::from(set)).wrapping_mul(0x100000001b3);
            count += 1;
        };
        for prior in (0..256).filter(|v| v & !UNDEFINED == 0) {
            match n {
                0 => {
                    for a in 0..256 {
                        for b in 0..256 {
                            sample(prior, None, Some(a * b));
                        }
                    }
                }
                1..=3 => {
                    for a in values {
                        for b in values {
                            sample(prior, None, Some(a.wrapping_mul(b)));
                        }
                    }
                }
                _ => {
                    for _ in values {
                        for cl in 0..=255 {
                            sample(prior, Some(cl), None);
                        }
                    }
                }
            }
        }
        assert_eq!(
            line.split_once(',').unwrap().1,
            format!("{count},0,{hash:016x}")
        );
    }

    // Same form but outside the observed register or address choices.
    for raw in [
        &[0xf6, 0xe1][..],
        &[0x66, 0x0f, 0xaf, 0xcb],
        &[0x66, 0xd3, 0xe3],
        &[0x66, 0x41, 0xd3, 0x21],
    ] {
        assert!(flags_for(&read(raw), cpu, None).observation.is_none());
    }
}

#[test]
fn hybrid_core_measurements_match_the_liblisa_core_types() {
    // coverage/x86-ultra7-265.md: the same experiment on the P-cores and the
    // E-cores of one hybrid processor. The libLISA i9-13900 models of the
    // matching core type must reproduce every form they cover, and the
    // P-cores repeat the i5-9600KF checksums.
    let values = [
        0u64,
        1,
        2,
        3,
        0x7f,
        0x80,
        0xff,
        0x100,
        0x7fff,
        0x8000,
        0xffff,
        0x10000,
        0x7fff_ffff,
        0x8000_0000,
        0xffff_ffff,
        0x1_0000_0000,
        i64::MAX as u64,
        1 << 63,
        u64::MAX,
        u64::MAX - 1,
        0xaaaa_aaaa_aaaa_aaaa,
        0x5555_5555_5555_5555,
    ];
    let fixtures: [&[u8]; 8] = [
        &[0xf6, 0xe2],
        &[0x66, 0x0f, 0xaf, 0xca],
        &[0x0f, 0xaf, 0xca],
        &[0x48, 0x0f, 0xaf, 0xca],
        &[0x66, 0xd3, 0xe2],
        &[0xd3, 0xe2],
        &[0x48, 0xd3, 0xe2],
        &[0x66, 0x41, 0xd3, 0x20],
    ];
    let csv = include_str!("../../../coverage/x86-ultra7-265.csv");
    let single = include_str!("../../../coverage/x86-9600kf.csv");
    assert_eq!(csv.lines().count(), 17);
    let mut modeled = 0;
    for (row, line) in csv.lines().skip(1).enumerate() {
        let (core, rest) = line.split_once(',').unwrap();
        let n = row % 8;
        let cpu = if core == "P" {
            Intel13900P
        } else {
            Intel13900E
        };
        assert_eq!(core, if row < 8 { "P" } else { "E" });
        if core == "P" {
            assert_eq!(rest, single.lines().nth(n + 1).unwrap());
        }
        let i = read(fixtures[n]);
        if flags_for(&i, cpu, Some(1)).observation.is_none() {
            // The libLISA rows cover no 16-bit forms and no memory shifts.
            assert!(matches!(n, 1 | 4 | 7), "{line}");
            continue;
        }
        modeled += 1;
        let mut count = 0u64;
        let mut hash = 0xcbf29ce484222325u64;
        let mut sample = |prior, cl, product| {
            let f = flags_with(
                &i,
                cpu,
                FlagInputs {
                    prior: Some(prior),
                    cl,
                    product,
                },
            );
            let set = if let Some(o) = f.observation {
                assert_eq!(o.from_prior | o.from_product, 0);
                assert_eq!(o.set | o.cleared, if n < 4 { UNDEFINED } else { AF });
                o.set
            } else {
                assert!(n >= 4 && cl.unwrap() & if n == 6 { 63 } else { 31 } == 0);
                prior & AF
            };
            hash = (hash ^ u64::from(set)).wrapping_mul(0x100000001b3);
            count += 1;
        };
        for prior in (0..256).filter(|v| v & !UNDEFINED == 0) {
            match n {
                0 => {
                    for a in 0..256 {
                        for b in 0..256 {
                            sample(prior, None, Some(a * b));
                        }
                    }
                }
                1..=3 => {
                    for a in values {
                        for b in values {
                            sample(prior, None, Some(a.wrapping_mul(b)));
                        }
                    }
                }
                _ => {
                    for _ in values {
                        for cl in 0..=255 {
                            sample(prior, Some(cl), None);
                        }
                    }
                }
            }
        }
        assert_eq!(
            rest.split_once(',').unwrap().1,
            format!("{count},0,{hash:016x}"),
            "{line}"
        );
    }
    assert_eq!(modeled, 10);
}

fn read(bytes: &[u8]) -> Instruction<'_> {
    decode(DEFAULT, bytes, 0, State::default(), true).unwrap().0
}

#[test]
fn product_shapes_keep_the_architectural_contract() {
    // Enumerate each unary, binary and immediate form with two source shapes.
    let mut cases = 0;
    for rm in [0x03, 0xc3] {
        for width in [8, 32, 64] {
            for op in [0xf6, 0xf7, 0x1af, 0x69, 0x6b] {
                if (width == 8) != (op == 0xf6) {
                    continue;
                }
                let unary = matches!(op, 0xf6 | 0xf7);
                for group in 0..if unary { 2 } else { 1 } {
                    let mut raw = Vec::new();
                    if width == 64 {
                        raw.push(0x48);
                    }
                    if op == 0x1af {
                        raw.push(0x0f);
                    }
                    raw.push(op as u8);
                    raw.push(rm | if unary { (4 + group) << 3 } else { 0 });
                    if op == 0x69 {
                        raw.extend([0xff; 4]);
                    }
                    if op == 0x6b {
                        raw.push(0xff);
                    }
                    let i = read(&raw);
                    let arch = flags(&i, None);
                    assert_eq!(arch.effects.undefined, UNDEFINED);
                    assert_eq!(arch.effects.written, CF | OF);
                    assert_eq!(flags_for(&i, Architectural, None).observation, None);
                    for cpu in PROFILES {
                        cases += 1;
                        let result = flags_for(&i, cpu, None);
                        assert_eq!(result.architectural, arch);
                        let o = result.observation.unwrap();
                        assert!(o.source.contains("integer_arithmetic"));
                        assert_eq!(o.profile, cpu);
                        assert_eq!(o.guard, Guard::Always);
                        assert_eq!(o.width, width);
                        assert_eq!(o.set, 0);
                        let actual = (o.from_prior, o.from_product, o.cleared);
                        let expected = match cpu {
                            Ryzen3900X | Ryzen7700X => (UNDEFINED, 0, 0),
                            Intel13900E => (0, PF | SF | ZF, AF),
                            _ => (0, PF | SF, AF | ZF),
                        };
                        assert_eq!(actual, expected);
                    }
                }
            }
        }
    }
    assert_eq!(cases, 120);
}

#[test]
fn product_result_is_truncated_and_parity_only_sees_the_low_byte() {
    for (bytes, product, set_p, set_e) in [
        (&[0xf6, 0xe3][..], 0x100, PF, PF | ZF),
        (&[0x0f, 0xaf, 0xc3], 0x1_0000_0000, PF, PF | ZF),
        (&[0x0f, 0xaf, 0xc3], 0x0000_0101, 0, 0),
        (&[0x0f, 0xaf, 0xc3], 0x8000_0003, SF | PF, SF | PF),
        (&[0x48, 0x0f, 0xaf, 0xc3], 0x8000_0000, PF, PF),
        (&[0x48, 0xf7, 0x20], 0x8000_0000_0000_0001, SF, SF),
    ] {
        let i = read(bytes);
        for (cpu, expected) in [
            (Intel13900P, set_p),
            (Intel13900E, set_e),
            (XeonSilver4110, set_p),
        ] {
            let inputs = FlagInputs {
                product: Some(product),
                prior: Some(u32::MAX),
                cl: None,
            };
            let o = flags_with(&i, cpu, inputs).observation.unwrap();
            assert_eq!(o.set, expected);
            assert_eq!(o.cleared, UNDEFINED & !expected);
            assert_eq!(o.from_prior | o.from_product, 0);
        }
    }
    for cpu in [Ryzen3900X, Ryzen7700X] {
        let i = read(&[0x0f, 0xaf, 0xc3]);
        for prior in 0..=255 {
            let inputs = FlagInputs {
                product: Some(0),
                prior: Some(prior),
                cl: None,
            };
            let o = flags_with(&i, cpu, inputs).observation.unwrap();
            assert_eq!(o.set, prior & UNDEFINED);
            assert_eq!(o.cleared, !prior & UNDEFINED);
            assert_eq!(o.from_prior | o.from_product, 0);
        }
    }
}

#[test]
fn unsupported_shapes_do_not_inherit_measurements() {
    for bytes in [
        &[0x66, 0xf7, 0xe0][..],
        &[0x66, 0x0f, 0xaf, 0xc3],
        &[0x66, 0x6b, 0xc3, 1],
        &[0x66, 0xd3, 0x20],
        &[0x31, 0x40, 0], // explicit disp8 excluded from direct-memory observations
        &[0xf7, 0xf0],
        &[0xc1, 0xe5, 32],
        &[0xd5, 0x10, 0xf7, 0xe0],
    ] {
        let i = read(bytes);
        for cpu in PROFILES {
            assert!(flags_for(&i, cpu, None).observation.is_none(), "{bytes:x?}");
        }
    }
    for mode in [16, 32] {
        let i = decode(
            Profile::new(Target::X86, mode),
            &[0xf6, 0xe1],
            0,
            State::default(),
            true,
        )
        .unwrap()
        .0;
        assert!(flags_for(&i, Intel13900E, None).observation.is_none());
    }
}

#[test]
fn same_register_logic_and_shift_guards() {
    for cpu in PROFILES {
        let xor = flags_for(&read(&[0x31, 0xc0]), cpu, None);
        let e = xor.architectural.effects;
        assert_eq!((e.set, e.cleared, e.undefined), (ZF | PF, CF | OF | SF, AF));
        assert_eq!(xor.observation.unwrap().cleared, AF);
        let shift = read(&[0x48, 0xd3, 0x28]);
        let r = flags_for(&shift, cpu, None).observation.unwrap();
        assert_eq!(r.guard, Guard::NonzeroCl { mask: 63 });
        assert_eq!(r.set | r.cleared, AF);
        for cl in 0..=255 {
            let o = flags_for(&shift, cpu, Some(cl)).observation;
            assert_eq!(o.is_some(), cl % 64 != 0);
            if let Some(o) = o {
                assert_eq!(o.guard, Guard::Always);
            }
        }
    }
}
