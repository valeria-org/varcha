//! Synthetic, inert runtime words plus matching and mismatched trace starts.
use varcha_core::{Error, Operand, Profile};
use varcha_lua::{BIG_ENDIAN, Dialect, jit::*};

const CLASSIC: Profile = Dialect::Jit21.profile();
const BITS: Profile = Dialect::Jit21BitOps.profile();
const F: u32 = 0x859;
const V: u32 = 0x85c;
const R: u32 = 0x1004b;

fn pack(p: Profile, data: &[u32]) -> Vec<u8> {
    data.iter()
        .flat_map(|x| {
            if p.options & BIG_ENDIAN != 0 {
                x.to_be_bytes()
            } else {
                x.to_le_bytes()
            }
        })
        .collect()
}
fn start(pc: usize, trace: u32, word: u32) -> TraceStart {
    TraceStart { pc, trace, word }
}

#[test]
fn patch_metadata_and_dialect_collisions() {
    for (profile, first) in [(CLASSIC, 89), (BITS, 96)] {
        for op in 0..=255 {
            let word = op | 0x800;
            let info = patch(profile, word);
            if op >= first + 8 {
                assert_eq!(info, Err(Error::Invalid));
            } else if op >= first + 4 || op == 16 || op == 17 {
                assert_eq!(info, Err(Error::Unsupported));
            } else if op == first + 2 || matches!(op, 81 | 84 | 87) {
                for trace in [0u32, 1, 257, 65534, 65535] {
                    let info = patch(profile, word | trace << 16);
                    if trace == 0 || trace == 65535 {
                        assert_eq!(info, Err(Error::Range));
                    } else {
                        let info = info.unwrap();
                        assert_eq!(info.kind, PatchKind::Trace);
                        assert_eq!(info.trace, Some(trace as u16));
                        assert_eq!(info.original, None);
                    }
                }
            } else {
                let info = info.unwrap();
                assert_eq!(info.header, op >= first);
                let changed = op == first + 1 || matches!(op, 78 | 80 | 83 | 86);
                assert_eq!(info.original, Some(word - u32::from(changed)));
                assert_eq!(info.trace, None);
                assert_eq!(
                    info.kind,
                    if op == 78 {
                        PatchKind::NumericSetup
                    } else if changed {
                        PatchKind::Interpreter
                    } else {
                        PatchKind::Plain
                    }
                );
            }
        }
    }
    assert!(patch(CLASSIC, F).unwrap().header);
    assert!(!patch(BITS, F).unwrap().header); // BNOT
    assert_eq!(patch(Dialect::Lua54.profile(), F), Err(Error::Profile));
    for word in [89, 0xfa59, F + (1 << 16)] {
        assert_eq!(patch(CLASSIC, word), Err(Error::Range));
    }
}

#[test]
fn nested_numeric_roots_in_both_byte_orders() {
    for (profile, head) in [(CLASSIC, F), (BITS, F + 7)] {
        for flags in [0, BIG_ENDIAN] {
            let p = profile.with_options(flags);
            let source = [
                head + 2 + (9 << 16),
                0x8003004e,
                0x8001044d,
                0x7fff0450,
                0xfffe0051,
                0x01010b57,
            ];
            let plain = [0x8003004d, 0x8001044d, 0x7fff044f, 0x7ffd004f, R];
            let starts = [
                start(0, 9, head),
                start(5, 257, R),
                start(4, 65534, plain[3]),
            ];
            for fr2 in [false, true] {
                let mut out = [0x55; 24];
                let raw = pack(p, &source);
                assert_eq!(
                    recover_snapshot(p, fr2, &raw, &starts, &mut out[..19]),
                    Err(Error::Capacity(20))
                );
                assert_eq!(out, [0x55; 24]);
                assert_eq!(recover_snapshot(p, fr2, &raw, &starts, &mut out), Ok(20));
                assert_eq!(out[..20], pack(p, &plain));
                assert_eq!(out[20..], [0x55; 4]);
                let step = varcha_lua::decode(p, &out[12..], 12, Default::default(), true)
                    .unwrap()
                    .0;
                assert_eq!(step.mnemonic, "FORL");
                assert_eq!(step.operands[1], Operand::Target(4));
                #[cfg(feature = "encode")]
                {
                    let mut moved = [0; 4];
                    assert_eq!(varcha_lua::encode(&step, 16, &mut moved), Ok(4));
                    assert_eq!(moved.as_slice(), pack(p, &[0x7ffc004f]));
                }
            }
        }
    }
}

#[test]
fn iterator_control_and_frame_layout() {
    let source = [0x659, 0x80000348, 0x10757, 0x7ffe0352, R];
    let starts = [start(2, 1, 0x03030346)];
    let mut out = [0x55; 16];
    let raw = pack(CLASSIC, &source);
    assert_eq!(
        recover_snapshot(CLASSIC, true, &raw, &starts, &mut out),
        Err(Error::Range)
    );
    assert_eq!(out, [0x55; 16]);
    assert_eq!(
        recover_snapshot(CLASSIC, false, &raw, &starts, &mut out),
        Ok(16)
    );
    assert_eq!(out[4..8], [70, 3, 3, 3]);
    // A trace ID in the step would replace the displacement ITERN reads.
    let blacklisted = pack(CLASSIC, &[F, 0x80000348, 0x10757, 0x7ffe0353, R]);
    assert_eq!(
        recover_snapshot(CLASSIC, true, &blacklisted, &starts, &mut out),
        Err(Error::Context)
    );
    let both = pack(CLASSIC, &[F, 0x80000348, 0x10757, 0x20354, R]);
    let roots = [starts[0], start(3, 2, 0x7ffe0352)];
    assert_eq!(
        recover_snapshot(CLASSIC, true, &both, &roots, &mut out),
        Err(Error::Context)
    );
    // Already despecialized JMP/ITERC stays despecialized.
    let generic = pack(CLASSIC, &[F, 0x80000358, 0x03030345, 0x20354, R]);
    assert_eq!(
        recover_snapshot(CLASSIC, true, &generic, &roots[1..], &mut out),
        Ok(16)
    );
    assert_eq!(out[0], 88);
    assert_eq!(out[4], 69);
    assert_eq!(out[8], 82);
}

#[test]
fn hidden_returns_and_stale_context_fail_closed() {
    let mut out = [0; 32];
    for word in [R, 0x2024c, 0x3014a] {
        let raw = pack(CLASSIC, &[V, 0x10657]);
        assert_eq!(
            recover_snapshot(CLASSIC, true, &raw, &[start(1, 1, word)], &mut out),
            Ok(4)
        );
        assert_eq!(&out[..4], word.to_le_bytes());
    }
    let raw = [F, 0x8001004e, 0x10051, R];
    let ok = start(2, 1, 0x7fff004f);
    let fail = |words: &[u32], traces: &[TraceStart]| {
        let mut dest = [0x55; 24];
        let result = recover_snapshot(CLASSIC, false, &pack(CLASSIC, words), traces, &mut dest);
        assert!(result.is_err(), "{words:x?} {traces:x?}");
        assert_eq!(dest, [0x55; 24]);
    };
    fail(&raw, &[]);
    fail(&raw, &[ok, ok]);
    fail(&raw, &[start(2, 2, ok.word), ok]);
    fail(&raw, &[start(2, 2, ok.word)]);
    fail(&raw, &[start(1, 1, ok.word)]);
    fail(&raw, &[start(2, 1, 0x7fff014f)]);
    fail(&raw, &[start(2, 1, 0x7fff0052)]);
    fail(&raw, &[start(2, 1, 0x8000004f)]);
    fail(&raw, &[ok, start(3, 2, R)]);
    fail(&raw, &[start(usize::MAX, 1, ok.word)]);
    fail(&[F, 0x8001004d, 0x10051, R], &[ok]);
    fail(&[F, 0x8001004e, ok.word, R], &[]);
    fail(&[F, 0x10657], &[start(1, 1, 0x10049)]); // RETM has no root patch
    fail(&[F, 0x10657], &[start(1, 1, 0x80000055)]); // LOOP requires original A
    fail(&[F, 0x10657], &[start(1, 1, 0x10657)]);
    fail(&[F, 0x10657], &[start(1, 1, 0x1024c)]);
    fail(&[F, 0x80010058, 0x10057], &[start(2, 1, R)]);
    fail(&[F, 0x10057], &[start(1, 1, 0x80000055)]);
    fail(&[F, 0x80000056], &[]);
    fail(&[0x1085b, R], &[start(0, 1, V)]);
    fail(&[0x1085b, R], &[start(0, 1, F | (1 << 16))]);
    fail(&[0x1085b, R], &[start(0, 1, 0x759)]);
    fail(&[0x1085b, R], &[start(0, 1, 0x1085b)]);
    fail(&[R], &[]);
    fail(&[F, F, R], &[]);
    fail(&[F, 71, R], &[]);
    fail(&[], &[]);
    for n in 0..8 {
        assert!(
            recover_snapshot(CLASSIC, true, &pack(CLASSIC, &[F, R])[..n], &[], &mut out).is_err()
        );
    }
}

#[test]
fn dump_context_checks_code_length_frame_and_pools() {
    let dump = [
        27, 76, 74, 2, 10, 15, 2, 0, 8, 0, 0, 0, 2, 18, 0, 0, 0, 75, 0, 1, 0, 0,
    ];
    let c = Chunk::parse(&dump).unwrap();
    let p = c.root().unwrap();
    let mut out = [0x55; 8];
    let traced = pack(BITS, &[V + 7, 18, 0x10657]);
    let starts = [start(2, 1, R)];
    // The modern runtime can load an older non-bitop dump.
    assert_eq!(p.recover_snapshot(BITS, &traced, &starts, &mut out), Ok(8));
    assert_eq!(out, p.code);
    for code in [
        [F, 18, R],
        [V + 256, 18, R],
        [V, 39, R],
        [V, 42, R],
        [V, 45, R],
    ] {
        let bytes = pack(CLASSIC, &code);
        assert_eq!(
            recover_snapshot(CLASSIC, true, &bytes, &[], &mut out),
            Ok(8)
        );
        assert!(p.recover_snapshot(CLASSIC, &bytes, &[], &mut out).is_err());
    }
    assert_eq!(
        p.recover_snapshot(CLASSIC, &pack(CLASSIC, &[V, R]), &[], &mut out),
        Err(Error::Context)
    );
    assert_eq!(
        p.recover_snapshot(BITS, &pack(BITS, &[V + 7, 89, R]), &[], &mut out),
        Err(Error::Context)
    );
    let big = CLASSIC.with_options(BIG_ENDIAN);
    assert_eq!(
        p.recover_snapshot(big, &pack(big, &[V, 18, R]), &[], &mut out),
        Err(Error::Profile)
    );
    #[cfg(feature = "encode")]
    {
        p.recover_snapshot(BITS, &traced, &starts, &mut out)
            .unwrap();
        let mut whole = [0; 22];
        assert_eq!(
            c.rewrite(0, &out, DebugPolicy::Preserve, &mut whole),
            Ok(22)
        );
        assert_eq!(whole, dump);
        // Runtime words themselves remain ineligible for serialization.
        assert!(
            c.rewrite(0, &traced[4..], DebugPolicy::Preserve, &mut whole)
                .is_err()
        );
    }
}
