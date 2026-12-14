//! AARCHMRS base SVE and SVE2 feature conditions, with and without SME.
use varcha_arm::{A64, SME, SME2, SVE, SVE2, decode, sve};
#[cfg(feature = "encode")]
use varcha_core::Error;
use varcha_core::{Instruction, State};

fn check(word: u32, primary: u64, shared: bool, canonical: u32) -> &'static str {
    #[cfg(not(feature = "asm"))]
    let _ = canonical;
    let bytes = word.to_le_bytes();
    let baseline = decode(A64.with_options(SVE2), &bytes, 0, State::default(), true)
        .unwrap_or_else(|e| panic!("{word:08x} {e:?}"))
        .0;
    let meta = sve::info(&baseline).unwrap_or_else(|| panic!("{word:08x}"));
    assert_eq!((meta.feature, meta.extensions), (primary, 0), "{word:08x}");
    let alternative = if shared { SME } else { 0 };
    assert_eq!(
        (meta.streaming_feature, meta.streaming_extensions),
        (alternative, 0),
        "{word:08x}"
    );

    for (options, available) in [
        (0, false),
        (SVE, primary == SVE),
        (SVE2, true),
        (SME, shared),
        (SME2, shared),
    ] {
        let profile = A64.with_options(options);
        let (i, state) = decode(profile, &bytes, 0, State::default(), true).unwrap();
        assert_eq!(state, State::default());
        assert_eq!(
            i,
            Instruction {
                profile,
                available,
                ..baseline
            },
            "{word:08x} {options:x}"
        );
        assert_eq!(sve::info(&i), Some(meta), "{word:08x}");

        #[cfg(feature = "encode")]
        {
            use varcha_arm::encode;
            let mut out = [0xcc; 4];
            if available {
                assert_eq!(encode(&i, 0, &mut out), Ok(4), "{word:08x}");
                assert_eq!(out, bytes);
            } else {
                for available in [false, true] {
                    let request = Instruction { available, ..i };
                    assert_eq!(
                        encode(&request, 0, &mut out),
                        Err(Error::Profile),
                        "{word:08x}"
                    );
                    assert_eq!(out, [0xcc; 4]);
                }
            }
        }

        #[cfg(feature = "asm")]
        {
            let op = sve::Op::of(&i).unwrap();
            let built = sve::assemble(profile, 0, op, i.operands());
            if available {
                assert_eq!(built, Ok(Instruction { bytes: &[], ..i }), "{word:08x}");
                let mut out = [0; 4];
                assert_eq!(
                    varcha_arm::encode(&built.unwrap(), 0, &mut out),
                    Ok(4),
                    "{word:08x}"
                );
                assert_eq!(u32::from_le_bytes(out), canonical, "{word:08x}");
            } else {
                assert_eq!(built, Err(Error::Profile), "{word:08x}");
            }
        }
    }
    baseline.mnemonic
}

#[test]
fn shared_forms_and_sve_only_neighbors() {
    // LLVM MC 21.1.0 examples across the five changed major groups.
    for (word, gate) in [
        (0x0400_0420, SVE),  // ADD predicated
        (0x0422_6820, SVE2), // SMULH unpredicated
        (0x0422_e020, SVE),  // CNTB
        (0x0522_4420, SVE),  // ZIP2 predicates
        (0x0512_4420, SVE),  // CPY immediate
        (0x0556_d2b1, SVE),  // FCPY immediate
        (0x2402_2420, SVE),  // CMPEQ
        (0x2518_e020, SVE),  // PTRUE
        (0x2522_0020, SVE2), // WHILEGE
        (0x2522_0420, SVE),  // WHILELT
        (0x2579_c492, SVE),  // FDUP immediate
        (0x4408_8420, SVE2), // SQSHL
        (0x4411_a420, SVE2), // ADDP
        (0x4444_a492, SVE2), // SADALP
    ] {
        check(word, gate, true, word);
    }
    for (word, gate) in [
        (0x0422_a420, SVE),  // ADR
        (0x0469_b092, SVE),  // FTSSEL
        (0x252c_9000, SVE),  // SETFFR
        (0x4522_8420, SVE2), // MATCH
        (0x4522_a020, SVE2), // HISTSEG
        (0x8402_6420, SVE),  // LDFF1B
        (0xa412_a420, SVE),  // LDNF1B
    ] {
        check(word, gate, false, word);
    }
}

#[test]
#[ignore = "Set VARCHA_AARCHMRS to the pinned Instructions.json and use LLVM MC 21.1.0"]
fn llvm_sve_sharing() {
    let source = std::env::var_os("VARCHA_AARCHMRS").expect("VARCHA_AARCHMRS");
    let script =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/sve_inventory/sharing.py");
    let output = std::process::Command::new("python")
        .args(["-I", "-B"])
        .arg(script)
        .arg(source)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let data = String::from_utf8(output.stdout).unwrap();
    let mut records = std::collections::BTreeSet::new();
    for row in data.lines() {
        let mut cols = row.split_whitespace();
        let word = u32::from_str_radix(cols.next().unwrap(), 16).unwrap();
        records.insert(cols.next().unwrap());
        let primary = if cols.next().unwrap() == "1" {
            SVE2
        } else {
            SVE
        };
        let shared = cols.next().unwrap() == "1";
        let canonical = u32::from_str_radix(cols.next().unwrap(), 16).unwrap();
        let mnemonic = check(word, primary, shared, canonical);
        assert!(
            cols.any(|name| name == mnemonic),
            "{word:08x} {row} {mnemonic}"
        );
    }
    assert_eq!(records.len(), 1004);
    assert_eq!(data.lines().count(), 11072);
}
