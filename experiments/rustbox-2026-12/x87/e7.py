EDITS = [
("""    let head = Head {
        code: (e & X87_CODE) ^ change << 14,
        len: end as u8,
        offset: at as u8,
        flow: Flow::Next,
        layout: X87_LAYOUTS[(e >> X87_LAYOUT) as usize & 3],
        modifiers,
        _abi: 0,
    };
    Ok(Some((head, mr)))
}
""",
"""    let head = Head {
        code: (e & X87_CODE) ^ change << 14,
        len: end as u8,
        offset: at as u8,
        flow: Flow::Next,
        layout: X87_LAYOUTS[(e >> X87_LAYOUT) as usize & 3],
        modifiers,
        _abi: 0,
    };
    Ok(Some((head, mr)))
}

// Every x87 escape, after each prefix set, in both legacy modes and under
// several profiles: the record, the summary and the length scan against
// the general reader, and the x87 heads found wherever the default
// feature set admits them.
#[cfg(test)]
#[test]
fn x87_heads_match_the_general_reader() {
    extern crate std;
    use std::vec::Vec;
    let prefixes: [&[u8]; 12] = [
        &[],
        &[0x66],
        &[0x67],
        &[0x66, 0x67],
        &[0x26],
        &[0x2e],
        &[0x64, 0x67],
        &[0x3e, 0x66, 0x66],
        &[0x9b],
        &[0xf0],
        &[0xf2],
        &[0xf3],
    ];
    let mut found = 0;
    for mode in [16, 32] {
        let gate = Profile { mode, ..DEFAULT };
        let bare = Profile::new(Target::X86, mode);
        for p in [
            gate,
            gate.with_options(ALL_FEATURES | STRICT_ENCODING),
            gate.with_options(ALL_FEATURES | NO_CMOV | NO_SSE3),
            gate.with_extensions_1(gate.extensions_1 | OLD_FPU),
            bare,
        ] {
            let d = CompactDecoder::new(p).unwrap();
            for prefix in prefixes {
                for op in 0xd8..=0xdf {
                    for mr in 0..=255u8 {
                        for sib in [0x25, 0x64, 0xe5] {
                            let mut bytes: Vec<u8> = [prefix, &[op, mr, sib]].concat();
                            bytes.extend([0x81, 0x82, 0x83, 0x84, 0x85]);
                            bytes.resize(bytes.len() + 16, 0x90);
                            let ip = 0xfff0;
                            let mut slot = None;
                            let want = decode_inner(p, &bytes, ip, true, &mut slot).map(|(i, _)| *i);
                            let inst = d.decode_inst(&bytes, ip, true);
                            assert_eq!(
                                inst,
                                want.and_then(|i| Inst::from_instruction(&i)),
                                "{p:?} {bytes:02x?}"
                            );
                            assert_eq!(
                                d.summary_at(&bytes, ip, 3, true),
                                want.map(|i| Summary::from_instruction(&i, 3)),
                                "{p:?} {bytes:02x?}"
                            );
                            let (mut at, mut lengths) = (0, [0; 2]);
                            let scanned = d.scan_lengths(&bytes, &mut at, true, &mut lengths);
                            assert_eq!(
                                scanned.map(|_| lengths[0]),
                                want.map(|i| i.bytes.len() as u8),
                                "{p:?} {bytes:02x?}"
                            );
                            let head = recognize_with(&p, Window::full(bytes.first_chunk().unwrap(), true), |h| h.code);
                            let Ok(i) = want else {
                                assert!(!matches!(head, Ok(Some(_))), "{p:?} {bytes:02x?}");
                                continue;
                            };
                            if p == gate
                                && i.code & 0x3ff == u32::from(op)
                                && !x87::historical(op.into(), ((i.code >> 10) & 15) as u8, mr & 7)
                                && i.modifiers & (LOCK | HINT_F2 | HINT_F3) == 0
                            {
                                assert_eq!(head, Ok(Some(i.code)), "{bytes:02x?}");
                                found += 1;
                            }
                        }
                    }
                }
            }
        }
    }
    assert!(found > 100_000, "{found}");
}
"""),
]
