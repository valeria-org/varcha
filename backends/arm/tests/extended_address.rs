//! A64 single-base extensions, with optional assembly and emulator oracles.
use varcha_arm::{
    load::{Effects, ResolvedAddress, effects, resolve_address},
    *,
};
use varcha_core::{Error, Profile, State};

const FULL: Profile = A64
    .with_options(LOR | LSE128)
    .with_extensions(ext::LRCPC3 | ext::LSCP | ext::THE | ext::D128 | ext::LSUI | ext::LSFE);

#[test]
fn base_profiles_and_wrapping_writeback() {
    // Words assembled independently with LLVM 21.1.0.
    for (word, adjust, back) in [
        (0xd980_0824u32, -8, Some((33, -8))), // STLR X4,[X1,#-8]!
        (0xd945_0be4, 0, Some((SP, 16))),     // LDIAPP X4,X5,[SP],#16
        (0xece0_17e4, 0, Some((SP, -1024))),  // LDTP Q4,Q5,[SP],#-1024
        (0x1990_0024, -256, None),            // LDAPURSB X4,[X1,#-256]
        (0x0862_fc24, 0, None),               // CASPAL W2,W3,W4,W5,[X1]
        (0x19e2_0fe4, 0, None),               // RCWCASPAL X2,X3,X4,X5,[SP]
        (0x3c62_83ff, 0, None),               // STBFADDL H2,[SP]
    ] {
        let bytes = word.to_le_bytes();
        let i = decode(FULL, &bytes, 0, State::default(), true).unwrap().0;
        assert!(i.available);
        let base = u64::MAX - 3;
        assert_eq!(
            resolve_address(&i, Some(base), None),
            Ok(ResolvedAddress {
                address: base.wrapping_add_signed(adjust),
                writeback: back.map(|(r, d)| (r, base.wrapping_add_signed(d)))
            })
        );
        let mut disabled = decode(A64, &bytes, 0, State::default(), true).unwrap().0;
        assert!(!disabled.available);
        assert_eq!(effects(&i), effects(&disabled));
        disabled.available = true;
        assert_eq!(
            resolve_address(&disabled, Some(base), None),
            Err(Error::Profile)
        );
    }
}

#[test]
fn constraints_and_register_banks() {
    for word in [
        0xc822_1422u32, // STXP W2,X2,X5,[X1], status aliases data
        0xc840_0083,    // LDXR with should-be-one fields clear
        0x8940_0083,    // LDTXR with should-be-one fields clear
        0xd944_0be4,    // LDIAPP X4,X4,[SP],#16
        0xede0_0000,    // LDTP Q0,Q0,[X0,#-1024]!
        0x1922_13e2,    // LDCLRP X2,X2,[SP]
        0x1922_93e2,    // RCWCLRP X2,X2,[SP]
    ] {
        let b = word.to_le_bytes();
        let mut i = decode(FULL, &b, 0, State::default(), true).unwrap().0;
        assert!(
            !i.available && effects(&i).unwrap().constrained,
            "{word:08x}"
        );
        for available in [false, true] {
            i.available = available;
            assert_eq!(resolve_address(&i, Some(12), None), Err(Error::Profile));
        }
    }
    for (word, feature, options) in [
        (0xece0_17e4u32, ext::LSUI, NO_FP),
        (0x4d41_87e4, ext::LRCPC3, NO_ASIMD),
    ] {
        let b = word.to_le_bytes();
        let p = A64.with_extensions(feature).with_options(options);
        let mut i = decode(p, &b, 0, State::default(), true).unwrap().0;
        assert!(!i.available && !effects(&i).unwrap().constrained);
        i.available = true;
        assert_eq!(resolve_address(&i, Some(0), None), Err(Error::Profile));
    }
}

fn probe(observe: bool) {
    let mut python = std::process::Command::new("python");
    python.args(["-I", "-B", "tests/load_address/extensions.py"]);
    if observe {
        python.arg("--observe");
    }
    let output = python.output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8(output.stdout).unwrap();
    let mut forms = std::collections::BTreeMap::<_, std::collections::BTreeSet<_>>::new();
    #[cfg(feature = "asm")]
    let mut selected = 0;
    for row in text.lines() {
        let mut fields = row.split_whitespace();
        let bytes = u32::from_str_radix(fields.next().unwrap(), 16)
            .unwrap()
            .to_be_bytes();
        let family = fields.next().unwrap();
        let [gr, gw, read, write, offset, step] =
            core::array::from_fn(|_| fields.next().unwrap().parse::<i64>().unwrap());
        let meta = Effects {
            gpr_read: gr as u32,
            gpr_written: gw as u32,
            read_bytes: read as u8,
            written_bytes: write as u8,
            prefetch: false,
            constrained: false,
        };
        let base = 0x20800u64;
        let expected = ResolvedAddress {
            address: base.wrapping_add_signed(offset),
            writeback: (step != 0).then(|| {
                (
                    if row.contains("[sp") { SP } else { 33 },
                    base.wrapping_add_signed(step),
                )
            }),
        };
        let i = decode(FULL, &bytes, 0, State::default(), true).unwrap().0;
        assert!(i.available, "{row}");
        forms.entry(family).or_default().insert(i.code);
        #[cfg(feature = "asm")]
        if step == 0 {
            let name = fields.next().unwrap();
            let constructed =
                select(FULL, 0, name, i.operands(), None).unwrap_or_else(|e| panic!("{row} {e:?}"));
            assert_eq!(
                varcha_core::Instruction {
                    bytes: &bytes,
                    ..constructed
                },
                i,
                "{row}"
            );
            let mut out = [0; 4];
            assert_eq!(encode(&constructed, 0, &mut out), Ok(4));
            assert_eq!(out, bytes);
            selected += 1;
        }
        assert_eq!(effects(&i), Some(meta), "{row}");
        assert_eq!(resolve_address(&i, Some(base), None), Ok(expected), "{row}");
        assert_eq!(
            resolve_address(&i, None, None),
            Err(Error::Context),
            "{row}"
        );
        let mut plain = decode(A64, &bytes, 0, State::default(), true).unwrap().0;
        assert_eq!(effects(&plain), Some(meta), "{row}");
        if !plain.available {
            for available in [false, true] {
                plain.available = available;
                assert_eq!(
                    resolve_address(&plain, Some(base), None),
                    Err(Error::Profile),
                    "{row}"
                );
            }
        }
        #[cfg(feature = "encode")]
        {
            let mut out = [0; 4];
            assert_eq!(encode(&i, 0, &mut out), Ok(4), "{row}");
            assert_eq!(out, bytes);
        }
    }
    let counts: Vec<_> = forms
        .into_iter()
        .map(|(name, ids)| (name, ids.len()))
        .collect();
    #[cfg(feature = "asm")]
    assert_eq!(selected, if observe { 476 } else { 1052 });
    if observe {
        assert_eq!(text.lines().count(), 476);
        assert_eq!(counts, [("atomic", 225)]);
    } else {
        assert_eq!(text.lines().count(), 1100);
        assert_eq!(
            counts,
            [
                ("atomic", 237),
                ("lsfe", 120),
                ("lsui", 64),
                ("ordered", 24),
                ("rcw", 64)
            ]
        );
    }
}

#[test]
#[ignore = "LLVM MC 21.1.0"]
fn llvm_single_base_extensions() {
    probe(false);
}

#[test]
#[ignore = "LLVM MC 21.1.0 and Python Unicorn 2.1.4"]
fn observed_load_addresses_extensions() {
    probe(true);
}
