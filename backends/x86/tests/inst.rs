//! The packed record must reproduce the full decoder exactly, apart from
//! effects, which it computes on request.
use varcha_core::*;
use varcha_x86::*;

const TAIL: [u8; 13] = [
    0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x11, 0x22, 0x33, 0x44, 0x55,
];

fn compare(decoder: &CompactDecoder, stream: &[u8], ip: u64, last: bool) -> bool {
    let p = decoder.profile();
    let full = decode(p, stream, ip, State::default(), last);
    let packed = decoder.decode_inst(stream, ip, last);
    match (full, packed) {
        (Ok((mut i, _)), Ok(inst)) => {
            i.effects = Effects::default();
            assert_eq!(inst.to_instruction(p, stream), i, "{stream:02x?}");
            assert_eq!(Inst::from_instruction(&i), Ok(inst), "{stream:02x?}");
            assert_eq!(inst.mnemonic(), i.mnemonic);
            assert_eq!(inst.mode(), p.mode);
            assert_eq!(inst.len(), i.bytes.len());
            assert_eq!(inst.operand_count(), i.operands().len());
            for n in 0..6 {
                let expected = i.operands.get(n).copied().unwrap_or(Operand::None);
                assert_eq!(inst.operand(n), expected, "{stream:02x?} operand {n}");
            }
            let memory = i.operands().iter().find_map(|o| match o {
                Operand::Mem(m) => Some(*m),
                _ => None,
            });
            assert_eq!(inst.memory(), memory, "{stream:02x?}");
            let view = decoder.decode(stream, ip, last).unwrap();
            assert_eq!(view.try_inst(), Ok(inst));
            true
        }
        (Err(a), Err(b)) => {
            assert_eq!(a, b, "{stream:02x?}");
            false
        }
        other => panic!("record mismatch on {stream:02x?}: {other:?}"),
    }
}

#[test]
fn record_budget() {
    assert_eq!(core::mem::size_of::<Inst>(), 48);
}

#[test]
fn matches_the_full_decoder() {
    let mut decoded = 0;
    for mode in [16, 32, 64] {
        for options in [ALL_FEATURES, 0, NO_CMOV, AMD_BRANCHES, STRICT_ENCODING] {
            let p = Profile::new(Target::X86, mode)
                .with_options(options)
                .with_extensions(ALL_EXTENSIONS);
            let Ok(decoder) = CompactDecoder::new(p) else {
                continue;
            };
            let leads: &[&[u8]] = if mode == 64 {
                &[
                    &[],
                    &[0x66],
                    &[0x48],
                    &[0x45],
                    &[0x4c],
                    &[0xf0],
                    &[0x0f],
                    &[0xf3, 0x0f],
                ]
            } else {
                &[&[], &[0x66], &[0x67], &[0xf0], &[0x0f]]
            };
            for lead in leads {
                for pair in 0..=u16::MAX {
                    let mut buf = [0; 17];
                    buf[..lead.len()].copy_from_slice(lead);
                    buf[lead.len()..lead.len() + 2].copy_from_slice(&pair.to_le_bytes());
                    let end = (lead.len() + 2 + TAIL.len()).min(buf.len());
                    buf[lead.len() + 2..end].copy_from_slice(&TAIL[..end - lead.len() - 2]);
                    let stream = &buf[..end];
                    let ip = 0x7ff0 + u64::from(pair & 0x1f);
                    decoded += usize::from(compare(&decoder, stream, ip, true));
                    if pair % 61 == 0 {
                        for cut in 0..stream.len() {
                            compare(&decoder, &stream[..cut], ip, false);
                            compare(&decoder, &stream[..cut], ip, true);
                        }
                    }
                }
            }
        }
    }
    assert!(decoded > 1_000_000, "{decoded}");
}

#[test]
fn wrapped_and_pc_relative_addresses() {
    let decoder = CompactDecoder::new(DEFAULT).unwrap();
    for ip in [0, 0x1000, u64::MAX - 3, u64::MAX] {
        for stream in [
            &[0x48, 0x8b, 0x05, 0xf0, 0xff, 0xff, 0xff][..],
            &[0x8b, 0x0d, 0x10, 0, 0, 0],
            &[0xe8, 0xfb, 0xff, 0xff, 0xff],
            &[0x74, 0x80],
            &[0x67, 0x8b, 0x05, 0x10, 0, 0, 0],
        ] {
            assert!(compare(&decoder, stream, ip, true), "{stream:02x?}");
        }
    }
}

// F3 REX2 90 is PAUSE with every payload, or REP NOP/XCHG under NO_PAUSE.
#[test]
fn rex2_pause_matches_the_full_decoder() {
    let hi = DEFAULT.extensions_1 | NO_PAUSE;
    for p in [
        DEFAULT,
        DEFAULT.with_options(DEFAULT.options | STRICT_ENCODING),
        DEFAULT.with_options(DEFAULT.options & !APX),
        DEFAULT.with_extensions_1(hi),
    ] {
        let decoder = CompactDecoder::new(p).unwrap();
        for lead in [
            &[0xf3][..],
            &[0x66, 0xf3],
            &[0xf3, 0xf3],
            &[0xf2, 0xf3],
            &[0x2e, 0xf3],
        ] {
            for payload in 0..0x80u8 {
                let mut stream = lead.to_vec();
                stream.extend([0xd5, payload, 0x90]);
                stream.extend(&TAIL[..4]);
                assert!(compare(&decoder, &stream, 0x1000, true), "{stream:02x?}");
                for cut in 0..lead.len() + 3 {
                    compare(&decoder, &stream[..cut], 0x1000, false);
                    compare(&decoder, &stream[..cut], 0x1000, true);
                }
            }
        }
    }
}

#[test]
fn edits_keep_targets_absolute() {
    let decoder = CompactDecoder::new(DEFAULT).unwrap();
    // mov rax, [rip + 0x10]
    let bytes = [0x48, 0x8b, 0x05, 0x10, 0, 0, 0];
    let mut inst = decoder.decode_inst(&bytes, 0x1000, true).unwrap();
    let Operand::Mem(m) = inst.operand(1) else {
        panic!("memory operand")
    };
    assert_eq!(m.target, Some(0x1017));
    inst.set_ip(0x2000);
    let Operand::Mem(moved) = inst.operand(1) else {
        panic!("memory operand")
    };
    assert_eq!(moved.target, Some(0x1017));
    assert_eq!(moved.displacement, 0x1017 - 0x2007);
    inst.set_operand(0, Register::RCX.into()).unwrap();
    assert_eq!(inst.operand(0), Operand::Reg(Register::RCX.id()));
    assert_eq!(inst.operand(1), Operand::Mem(moved));
    // Operands the record cannot hold are rejected and leave it unchanged.
    let before = inst;
    assert_eq!(inst.set_operand(0, Operand::Reg(600)), Err(Error::Operand));
    assert_eq!(inst.set_operand(3, Operand::Imm(1)), Err(Error::Operand));
    assert_eq!(inst, before);
}

#[cfg(feature = "encode")]
#[test]
fn edited_records_encode() {
    let decoder = CompactDecoder::new(DEFAULT).unwrap();
    // add rbx, [rax + rcx*4 + 8]
    let bytes = [0x48, 0x03, 0x5c, 0x88, 0x08];
    let mut inst = decoder.decode_inst(&bytes, 0x4000, true).unwrap();
    inst.set_operand(0, Register::RDX.into()).unwrap();
    let edited = inst.to_instruction(DEFAULT, &[]);
    let mut out = [0; 15];
    let n = encode(&edited, 0x4000, &mut out).unwrap();
    let back = decoder.decode_inst(&out[..n], 0x4000, true).unwrap();
    assert_eq!(back.operands(), inst.operands());
    assert_eq!(back.code(), inst.code());
}

#[test]
fn cursor_advances_by_each_record() {
    // Plain, prefixed, vector and general-reader forms, ending in a cut.
    let stream: &[u8] = &[
        0x48, 0x8b, 0x44, 0x24, 0x20, // mov rax, [rsp + 0x20]
        0xf0, 0x01, 0x08, // lock add [rax], ecx
        0xc5, 0xf8, 0x58, 0xc1, // vaddps xmm0, xmm0, xmm1
        0x0f, 0xa2, // cpuid
        0xe8, 0x00, 0x00, 0x00, 0x00, // call
        0x66, 0x90, // xchg ax, ax
        0x48, 0x8b, // cut
    ];
    for mode in [16, 32, 64] {
        let p = Profile { mode, ..DEFAULT };
        let decoder = CompactDecoder::new(p).unwrap();
        let top = match mode {
            16 => 0xffff,
            32 => 0xffff_ffff,
            _ => u64::MAX,
        };
        for last in [true, false] {
            let (mut position, mut ip) = (0, top - 6);
            loop {
                let (at, at_ip) = (position, ip);
                let expected = decoder.decode_inst(&stream[at..], at_ip, last);
                let got = decoder.decode_inst_next(stream, &mut position, &mut ip, last);
                assert_eq!(got, expected, "mode {mode} at {at}");
                match got {
                    Ok(inst) => {
                        assert_eq!(position, at + inst.len());
                        assert_eq!(ip, p.next_ip(at_ip, inst.len() as u64));
                    }
                    Err(_) => {
                        assert_eq!((position, ip), (at, at_ip));
                        break;
                    }
                }
            }
        }
        let mut past = stream.len() + 1;
        let mut ip = 0;
        assert_eq!(
            decoder.decode_inst_next(stream, &mut past, &mut ip, true),
            Err(Error::Range)
        );
    }
}
