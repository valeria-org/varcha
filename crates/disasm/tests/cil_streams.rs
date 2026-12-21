//! Stream-split parity across all 10 CIL presets, checking `step`, `visit`,
//! `visit_summaries`, `CompactStream`, `visit_records` / `try_record`, and
//! `Decoded::try_snapshot` / `Decoder::try_snapshot` at every byte boundary.
#![cfg(feature = "cil")]

use varcha::*;

fn mono_sample(p: Profile) -> Option<&'static [u8]> {
    match p.mode {
        335 => None,
        200207 | 200403 | 200405 => Some(&[0xf0, 0x00, 0xab]), // mono_func1 0xab
        _ => Some(&[0xf0, 0x02, 0x78, 0x56, 0x34, 0x12]),      // mono_ldptr
    }
}

fn switch_bytes(arms: &[i32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + arms.len() * 4);
    out.push(0x45);
    out.extend_from_slice(&(arms.len() as u32).to_le_bytes());
    for arm in arms {
        out.extend_from_slice(&arm.to_le_bytes());
    }
    out
}

fn check_single_instruction_splits(name: &str, p: Profile, bytes: &[u8]) {
    let dec = cil::CompactDecoder::new(p).unwrap();
    let starts = [
        Checkpoint {
            position: 11,
            ip: 0x1040,
            state: State::default(),
        },
        Checkpoint {
            position: 0,
            ip: u64::MAX - 2,
            state: State::default(),
        },
    ];
    for start in starts {
        for cut in 0..=bytes.len() {
            let input = &bytes[..cut];
            for last in [false, true] {
                let direct = step(p, input, start.ip, start.state, last);

                let mut v_cur = start;
                let mut v_item = None;
                let v_res = visit(p, input, &mut v_cur, last, 1, |d| {
                    assert_eq!(d.origin(), start);
                    assert!(v_item.replace(d).is_none());
                    Ok(())
                });

                let mut s_cur = start;
                let mut s_item = None;
                let s_res = visit_summaries(p, input, &mut s_cur, last, 1, |s| {
                    assert!(s_item.replace(s).is_none());
                    Ok(())
                });
                assert_eq!(
                    (s_res, s_cur),
                    (v_res, v_cur),
                    "{name} {p:?} cut={cut} last={last}"
                );

                let mut c_cur = start;
                let mut c_item = None;
                let c_res = visit_compact(&dec, input, &mut c_cur, last, 1, |at, v| {
                    assert_eq!(at, start);
                    assert!(c_item.replace(v).is_none());
                    Ok(())
                });
                assert_eq!(
                    (c_res, c_cur),
                    (v_res, v_cur),
                    "{name} {p:?} cut={cut} last={last}"
                );

                let mut r_cur = start;
                let mut r_item = None;
                let r_res = visit_records(&dec, input, &mut r_cur, last, 1, |at, rec| {
                    assert_eq!(at, start);
                    assert!(r_item.replace(rec).is_none());
                    Ok(())
                });

                match direct {
                    Ok((full, next_state)) => {
                        assert_eq!(v_res, Ok(1), "{name} {p:?} cut={cut} last={last}");
                        let d = v_item.unwrap();
                        assert_eq!(*d, full);
                        assert_eq!(
                            s_item,
                            Some(Summary::from_instruction(&full, start.position))
                        );
                        let cv = c_item.unwrap();
                        assert_eq!(cv.expand(), full);
                        assert_eq!(cv.summary(start.position), s_item.unwrap());
                        assert_eq!(v_cur.position, start.position + full.bytes.len());
                        assert_eq!(v_cur.ip, p.next_ip(start.ip, full.advance));
                        assert_eq!(v_cur.state, next_state);

                        if full.code == 0x45 {
                            assert_eq!(r_res, Err(Error::Unsupported));
                            assert_eq!(r_cur, start);
                            assert!(r_item.is_none());
                        } else {
                            assert_eq!(r_res, Ok(1));
                            assert_eq!(r_cur, v_cur);
                            let rec = r_item.unwrap();
                            assert_eq!(rec.to_instruction(p, full.bytes), full);
                            assert_eq!(rec.next_ip(), full.ip.wrapping_add(full.advance));
                        }

                        if full.bytes.len() > 15 {
                            assert_eq!(d.try_snapshot(), Err(Error::Unsupported));
                        } else {
                            let snap = d.try_snapshot().unwrap();
                            assert_eq!(snap.bytes(), full.bytes);
                            assert_eq!(snap.view().as_deref(), Ok(&full));
                        }
                    }
                    Err(err) => {
                        if input.is_empty() && last {
                            assert_eq!(v_res, Ok(0));
                            assert_eq!(r_res, Ok(0));
                        } else {
                            assert_eq!(v_res, Err(err), "{name} {p:?} cut={cut} last={last}");
                            assert_eq!(r_res, Err(err), "{name} {p:?} cut={cut} last={last}");
                        }
                        assert_eq!(v_cur, start);
                        assert_eq!(r_cur, start);
                        assert!(v_item.is_none());
                        assert!(s_item.is_none());
                        assert!(c_item.is_none());
                        assert!(r_item.is_none());
                    }
                }

                // Final-buffer cursors: CompactStream, Decoder::try_snapshot.
                if last {
                    let mut cs = CompactStream::resume(&dec, input, start);
                    let mut cs_sum = CompactStream::resume(&dec, input, start);
                    let mut cs_rec = CompactStream::resume(&dec, input, start);
                    let mut cs_snap = CompactStream::resume(&dec, input, start);
                    let mut full_dec = Decoder::with_ip(p, input, start.ip).unwrap();
                    let full_start = full_dec.checkpoint();

                    match direct {
                        Ok((full, _)) => {
                            assert_eq!(cs.try_decode().unwrap().unwrap().expand(), full);
                            assert_eq!(cs.checkpoint(), v_cur);
                            assert_eq!(
                                cs_sum.try_summary().unwrap().unwrap(),
                                Summary::from_instruction(&full, start.position)
                            );
                            assert_eq!(cs_sum.checkpoint(), v_cur);

                            if full.code == 0x45 {
                                assert_eq!(cs_rec.try_record(), Err(Error::Unsupported));
                                assert_eq!(cs_rec.checkpoint(), start);
                            } else {
                                assert_eq!(
                                    cs_rec
                                        .try_record()
                                        .unwrap()
                                        .unwrap()
                                        .to_instruction(p, full.bytes),
                                    full
                                );
                                assert_eq!(cs_rec.checkpoint(), v_cur);
                            }

                            if full.bytes.len() > 15 {
                                assert_eq!(cs_snap.try_snapshot(), Err(Error::Unsupported));
                                assert_eq!(cs_snap.checkpoint(), start);
                                assert_eq!(full_dec.try_snapshot(), Err(Error::Unsupported));
                                assert_eq!(full_dec.checkpoint(), full_start);
                            } else {
                                let c_snap = cs_snap.try_snapshot().unwrap().unwrap();
                                assert_eq!(c_snap.view().as_deref(), Ok(&full));
                                assert_eq!(cs_snap.checkpoint(), v_cur);
                                let d_snap = full_dec.try_snapshot().unwrap().unwrap();
                                assert_eq!(d_snap.bytes(), full.bytes);
                                assert_eq!(full_dec.position(), full.bytes.len());
                            }
                        }
                        Err(err) => {
                            if input.is_empty() {
                                assert_eq!(cs.try_decode().unwrap(), None);
                                assert_eq!(cs_sum.try_summary().unwrap(), None);
                                assert_eq!(cs_rec.try_record().unwrap(), None);
                                assert_eq!(cs_snap.try_snapshot().unwrap(), None);
                                assert_eq!(full_dec.try_snapshot().unwrap(), None);
                            } else {
                                assert_eq!(cs.try_decode().unwrap_err(), err);
                                assert_eq!(cs.checkpoint(), start);
                                assert_eq!(cs_sum.try_summary().unwrap_err(), err);
                                assert_eq!(cs_sum.checkpoint(), start);
                                assert_eq!(cs_rec.try_record().unwrap_err(), err);
                                assert_eq!(cs_rec.checkpoint(), start);
                                assert_eq!(cs_snap.try_snapshot().unwrap_err(), err);
                                assert_eq!(cs_snap.checkpoint(), start);
                                assert_eq!(full_dec.try_snapshot().unwrap_err(), err);
                                assert_eq!(full_dec.checkpoint(), full_start);
                            }
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn all_ten_cil_presets_stream_split_parity() {
    let list = presets(Target::Cil);
    assert_eq!(list.len(), 10);

    let sw0 = switch_bytes(&[]);
    let sw2 = switch_bytes(&[0, 4]);
    let sw4 = switch_bytes(&[-8, 0, 4, 12]);
    assert_eq!(sw0.len(), 5);
    assert_eq!(sw2.len(), 13);
    assert_eq!(sw4.len(), 21);

    // 16-byte grouped-prefix non-switch instruction (> 15 bytes).
    let long_prefixed: &[u8] = &[
        0xfe, 0x16, 0x01, 0x00, 0x00, 0x02, 0xfe, 0x14, 0xfe, 0x19, 0x04, 0x6f, 0x01, 0x00, 0x00,
        0x06,
    ];
    assert_eq!(long_prefixed.len(), 16);

    for &(name, p) in list {
        let mut samples: Vec<(&str, Vec<u8>)> = vec![
            ("nop", vec![0x00]),
            ("ldc.i4.s", vec![0x1f, 0x80]),
            ("ldc.i8", vec![0x21, 1, 2, 3, 4, 5, 6, 7, 0x80]),
            ("ldarg", vec![0xfe, 0x09, 0x34, 0x12]),
            ("br.s", vec![0x2b, 0xfe]),
            ("br", vec![0x38, 0x34, 0x12, 0x00, 0x00]),
            ("leave.s", vec![0xde, 0xfc]),
            ("leave", vec![0xdd, 0x10, 0x00, 0x00, 0x00]),
            (
                "grouped_volatile_unaligned",
                vec![0xfe, 0x13, 0xfe, 0x12, 0x02, 0x4a],
            ),
            (
                "grouped_readonly_no",
                vec![0xfe, 0x1e, 0xfe, 0x19, 0x07, 0x8f, 0x05, 0x00, 0x00, 0x02],
            ),
            ("grouped_16byte_callvirt", long_prefixed.to_vec()),
            ("switch_0", sw0.clone()),
            ("switch_2", sw2.clone()),
            ("switch_4_over_15", sw4.clone()),
            // Invalid and truncated sequences.
            ("invalid_dup_prefix", vec![0xfe, 0x13, 0xfe, 0x13, 0x4a]),
            ("invalid_align_3", vec![0xfe, 0x12, 0x03, 0x4a]),
            (
                "invalid_no_0",
                vec![0xfe, 0x19, 0x00, 0x74, 0x01, 0x00, 0x00, 0x02],
            ),
            ("invalid_unassigned", vec![0x24]),
            ("invalid_fe08", vec![0xfe, 0x08]),
            ("trunc_ldc_i8", vec![0x21, 0x01, 0x02, 0x03]),
            ("trunc_switch_hdr", vec![0x45, 0x02, 0x00]),
            (
                "trunc_switch_arm",
                vec![0x45, 0x02, 0x00, 0x00, 0x00, 1, 2, 3, 4, 5],
            ),
            ("overflow_switch", vec![0x45, 0xff, 0xff, 0xff, 0xff]),
        ];
        if let Some(mono) = mono_sample(p) {
            samples.push(("mono", mono.to_vec()));
        } else {
            samples.push(("mono_rejected", vec![0xf0, 0x00, 0x01]));
        }
        if p.options & cil::STATIC_VIRTUAL != 0 {
            samples.push((
                "static_virtual_constrained_call",
                vec![
                    0xfe, 0x1e, 0xfe, 0x16, 0x03, 0x00, 0x00, 0x01, 0x28, 0x04, 0x00, 0x00, 0x06,
                ],
            ));
        }

        for (label, bytes) in &samples {
            check_single_instruction_splits(&format!("{name}/{label}"), p, bytes);
        }

        // Raw-prefix variant for every preset.
        let raw_p = p.with_options(p.options | cil::RAW_PREFIXES);
        for (label, bytes) in [
            ("raw_volatile", &[0xfe, 0x13][..]),
            ("raw_unaligned", &[0xfe, 0x12, 0x02][..]),
            ("raw_no", &[0xfe, 0x19, 0x04][..]),
            ("raw_constrained", &[0xfe, 0x16, 0x01, 0x00, 0x00, 0x02][..]),
            ("raw_readonly", &[0xfe, 0x1e][..]),
            ("raw_tail", &[0xfe, 0x14][..]),
        ] {
            check_single_instruction_splits(&format!("{name}/{label}"), raw_p, bytes);
        }

        // Multi-instruction stream: prefix+ldind, br.s, switch_2, nop.
        let mut mixed = vec![0xfe, 0x13, 0xfe, 0x12, 0x02, 0x4a, 0x2b, 0x00];
        let switch_off = mixed.len();
        mixed.extend_from_slice(&sw2);
        mixed.push(0x00);

        let dec = cil::CompactDecoder::new(p).unwrap();
        let mut rec_cur = Checkpoint {
            position: 0,
            ip: 0x2000,
            state: State::default(),
        };
        let mut seen = 0;
        let res = visit_records(&dec, &mixed, &mut rec_cur, true, usize::MAX, |_, _| {
            seen += 1;
            Ok(())
        });
        assert_eq!(res, Err(Error::Unsupported), "{name}");
        assert_eq!(seen, 2, "{name}");
        assert_eq!(rec_cur.position, switch_off, "{name}");
        assert_eq!(rec_cur.ip, 0x2000 + switch_off as u64, "{name}");

        let mut cs = CompactStream::with_ip(&dec, &mixed, 0x2000);
        assert_eq!(cs.try_record().unwrap().unwrap().mnemonic(), "ldind.i4");
        assert_eq!(cs.try_record().unwrap().unwrap().mnemonic(), "br.s");
        assert_eq!(cs.try_record(), Err(Error::Unsupported));
        assert_eq!(cs.position(), switch_off);
        assert_eq!(cs.try_snapshot().unwrap().unwrap().bytes(), sw2.as_slice());
        assert_eq!(cs.try_record().unwrap().unwrap().mnemonic(), "nop");
        assert_eq!(cs.try_record().unwrap(), None);

        // Multi-instruction stream with >15-byte switch_4 leaves snapshot cursor unmoved.
        let mut over15 = vec![0x00];
        over15.extend_from_slice(&sw4);
        let mut d = Decoder::with_ip(p, &over15, 0x3000).unwrap();
        assert_eq!(d.try_snapshot().unwrap().unwrap().bytes(), &[0x00]);
        assert_eq!(d.position(), 1);
        assert_eq!(d.try_snapshot(), Err(Error::Unsupported));
        assert_eq!(d.position(), 1);
        assert_eq!(d.ip(), 0x3001);
        let mut cs2 = CompactStream::with_ip(&dec, &over15, 0x3000);
        assert_eq!(cs2.try_snapshot().unwrap().unwrap().bytes(), &[0x00]);
        assert_eq!(cs2.try_snapshot(), Err(Error::Unsupported));
        assert_eq!(cs2.position(), 1);
        assert_eq!(cs2.ip(), 0x3001);
    }
}
