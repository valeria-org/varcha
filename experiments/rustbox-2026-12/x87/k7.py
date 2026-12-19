EDITS = [
("""// Every x87 escape, after each prefix set, in every mode and under several""",
"""// Cut x87 escapes in every mode, which the short-window readers and the
// long-mode cache's x87 members read: errors and records as the general
// reader's.
#[cfg(test)]
#[test]
fn x87_cuts_match_the_general_reader() {
    let prefixes: [&[u8]; 4] = [&[], &[0x66], &[0x41], &[0x48]];
    for mode in [16, 32, 64] {
        let p = Profile { mode, ..DEFAULT };
        let d = CompactDecoder::new(p).unwrap();
        for prefix in prefixes {
            for op in 0xd8..=0xdfu8 {
                for mr in 0..=255u8 {
                    for sib in [0x25, 0x64] {
                        let mut full = [0u8; 12];
                        let n = prefix.len();
                        full[..n].copy_from_slice(prefix);
                        full[n..n + 7].copy_from_slice(&[op, mr, sib, 0x81, 0x82, 0x83, 0x84]);
                        for cut in 1..=n + 7 {
                            let bytes = &full[..cut];
                            for last in [false, true] {
                                let mut slot = None;
                                let general = decode_inner(p, bytes, 0x40, last, &mut slot)
                                    .map(|(i, f)| (*i, f));
                                let want = general.map(|(i, _)| i);
                                assert_eq!(
                                    d.decode_inst(bytes, 0x40, last),
                                    want.and_then(|i| Inst::from_instruction(&i)),
                                    "{mode} {bytes:02x?} {last}"
                                );
                                assert_eq!(
                                    d.summary_at(bytes, 0x40, 0, last),
                                    want.map(|i| Summary::from_instruction(&i, 0)),
                                    "{mode} {bytes:02x?} {last}"
                                );
                                let full = general.map(|(mut i, f)| {
                                    i.effects = effects::analyze(&i, None);
                                    (i, f)
                                });
                                assert_eq!(
                                    crate::decode_fields(p, bytes, 0x40, last),
                                    full,
                                    "{mode} {bytes:02x?} {last}"
                                );
                                assert_eq!(
                                    d.decode(bytes, 0x40, last).map(|v| (v.code(), v.len())),
                                    want.map(|i| (i.code, i.bytes.len())),
                                    "{mode} {bytes:02x?} {last}"
                                );
                            }
                        }
                    }
                }
            }
        }
    }
}

// Every x87 escape, after each prefix set, in every mode and under several"""),
]
