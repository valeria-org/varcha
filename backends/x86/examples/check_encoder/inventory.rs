//! Reconcile the complete reference code list with the encoder inputs.
//! The remaining instruction labels use typed, independent constructions.
use std::{collections::BTreeSet, fs, path::Path};
use varcha_core::{Operand, Profile, Target};
use varcha_x86::{Register as R, X87Op::*, *};

fn content(text: &str) -> impl Iterator<Item = &str> {
    text.lines()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with('#'))
}

pub(super) fn check(root: &Path, eligible: &BTreeSet<String>, emitted: &BTreeSet<String>) {
    let table = fs::read_to_string(root.join("../Encoder/OpCodeInfos.txt")).unwrap();
    let mut codes = BTreeSet::new();
    let mut names = BTreeSet::new();
    let mut aliases = BTreeSet::new();
    let mut metadata = BTreeSet::new();
    for row in content(&table) {
        let fields: Vec<_> = row.split(',').map(str::trim).collect();
        assert_eq!(fields.len(), 11);
        let code = fields[0];
        assert!(codes.insert(code.to_owned()), "{code}");
        names.insert(fields[1]);
        for tag in fields[10].split_ascii_whitespace() {
            match tag {
                "no-instr" => {
                    metadata.insert(code);
                }
                "fwait" => {
                    aliases.insert(code);
                }
                _ => (),
            }
        }
    }
    assert_eq!((codes.len(), names.len()), (4936, 1894));
    assert_eq!(
        metadata,
        BTreeSet::from([
            "INVALID",
            "Zero_bytes",
            "DeclareByte",
            "DeclareWord",
            "DeclareDword",
            "DeclareQword"
        ])
    );
    assert_eq!(aliases.len(), 14);
    let mut special = BTreeSet::new();
    for suffix in ["", "32Only", "64Only"] {
        let text = fs::read_to_string(root.join(format!("Code.NotDecoded{suffix}.txt"))).unwrap();
        for code in content(&text) {
            assert!(special.insert(code.to_owned()));
        }
    }
    assert_eq!(special.len(), 15);
    assert!(special.contains("Popw_CS"));
    assert!(aliases.iter().all(|&code| special.contains(code)));
    assert_eq!((eligible.len(), emitted.len()), (4915, 4913));
    assert!(emitted.is_subset(eligible));
    assert_eq!(
        eligible
            .difference(emitted)
            .map(String::as_str)
            .collect::<Vec<_>>(),
        ["Montmul_16", "Montmul_64"]
    );
    assert!(eligible.is_disjoint(&special));
    let mut covered = eligible.clone();
    covered.extend(special);
    covered.extend(metadata.into_iter().map(str::to_owned));
    assert_eq!(covered, codes);

    let ordinary = Profile::new(Target::X86, 16);
    let early = ordinary.with_extensions_2(POP_CS);
    let mut out = [0; 15];
    let pop_cs = pop(early, R::CS).unwrap();
    assert_eq!(encode(&pop_cs, 0, &mut out), Ok(1));
    assert_eq!(out[0], 0x0f);
    assert_eq!(
        decode_fields(early, &out[..1], 0, true).unwrap().0.code,
        pop_cs.code
    );
    for mode in [16, 32, 64] {
        assert!(pop(Profile::new(Target::X86, mode), R::CS).is_err());
    }
    // The pinned fork also permits constructing 66 0F in 32-bit mode.
    // The 8086 interpretation is an explicit 16-bit dialect here.
    assert!(
        pop(
            Profile::new(Target::X86, 32).with_extensions_2(POP_CS),
            R::CS
        )
        .is_err()
    );

    let mut reached = BTreeSet::new();
    let mut sequences = 0;
    for mode in [16, 32, 64] {
        let p = Profile::new(Target::X86, mode).with_extensions_hi(if mode == 64 {
            0
        } else {
            OLD_FPU
        });
        let wait = x87(p, Wait, &[]).unwrap();
        let mut verify = |code, operation, args: &[Operand<'_>], fs: bool, expected: &[u8]| {
            let typed = x87(p, operation, args).unwrap();
            let op = if fs {
                from_code(p, typed.code, 0x6400, typed.operands()).unwrap()
            } else {
                typed
            };
            assert!(aliases.contains(code));
            reached.insert(code);
            let mut out = [0; 16];
            assert_eq!(encode(&wait, 0, &mut out), Ok(1));
            let n = 1 + encode(&op, 1, &mut out[1..]).unwrap();
            assert_eq!(&out[..n], expected, "{code} mode={mode}");
            for (ip, part) in [(0, &wait), (1, &op)] {
                let got = decode_fields(p, &out[ip..n], ip as u64, true).unwrap().0;
                assert_eq!(
                    (got.code, got.modifiers, got.operands()),
                    (part.code, part.modifiers, part.operands())
                );
            }
            sequences += 1;
        };
        // WAIT is a separate instruction. The operand-size override, if
        // present, belongs to the nonwaiting operation after it.
        for (code, kind, bytes, opcode, mr) in [
            ("Fstenv_m14byte", Fnstenv, 14, 0xd9, 0x30),
            ("Fstenv_m28byte", Fnstenv, 28, 0xd9, 0x30),
            ("Fstcw_m2byte", Fnstcw, 2, 0xd9, 0x38),
            ("Fsave_m94byte", Fnsave, 94, 0xdd, 0x30),
            ("Fsave_m108byte", Fnsave, 108, 0xdd, 0x30),
            ("Fstsw_m2byte", Fnstsw, 2, 0xdd, 0x38),
        ] {
            let mut mem = R::gpr(if mode == 16 { 3 } else { 0 }, mode as u16)
                .unwrap()
                .memory(0, bytes * 8);
            if mode == 16 {
                mem.index = R::SI.id();
            }
            for fs in [false, true] {
                let mut expected = vec![0x9b];
                if fs {
                    expected.push(0x64);
                }
                if bytes != 2 && (mode == 16) != matches!(bytes, 14 | 94) {
                    expected.push(0x66);
                }
                expected.extend([opcode, mr]);
                verify(code, kind, &[Operand::Mem(mem)], fs, &expected);
            }
        }
        for (code, kind, last) in [
            ("Feni", Fneni, 0xe0),
            ("Fdisi", Fndisi, 0xe1),
            ("Fclex", Fnclex, 0xe2),
            ("Finit", Fninit, 0xe3),
            ("Fsetpm", Fnsetpm, 0xe4),
        ] {
            verify(code, kind, &[], false, &[0x9b, 0xdb, last]);
        }
        for (code, kind, last) in [
            ("Fstsw_AX", Fnstsw, 0xe0),
            ("Fstdw_AX", Fnstdw, 0xe1),
            ("Fstsg_AX", Fnstsg, 0xe2),
        ] {
            if mode == 64 && last != 0xe0 {
                continue;
            }
            verify(code, kind, &[R::AX.operand()], false, &[0x9b, 0xdf, last]);
        }
    }
    assert_eq!(reached, aliases);
    assert_eq!(sequences, 58);
    println!(
        "4936 codes, 1894 names: 4915 eligible labels, 14 WAIT pairs (58 constructions), POP CS, 4 data directives, Zero_bytes and INVALID."
    );
}
