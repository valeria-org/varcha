//! An ignored F2/F3 remains a physical prefix even without string, MPX
//! or HLE semantics. Compare independent base forms at adjusted IPs.
use varcha_core::{Error, Operand, Profile, Summary};
use varcha_x86::*;

fn profile(mode: u32) -> Profile {
    Profile { mode, ..DEFAULT }
}

#[test]
fn scalar_repeats_keep_operands_and_field_offsets() {
    for mode in [16, 32, 64] {
        let p = profile(mode);
        for p in [p, p.with_options(p.options | STRICT_ENCODING)] {
            let d = CompactDecoder::new(p).unwrap();
            for body in [
                &[0xb0, 0x80][..],
                &[0x58],
                &[0x8b, 0x40, 0x80],
                &[0x03, 0xc0],
                &[0x83, 0xf8, 1],
                &[0xff, 0xf0],
                &[0xf7, 0xf0],
                &[0xf6, 0xc0, 0x80],
                &[0xd9, 0xe8],
                &[0x9c],
                &[0x0f, 0x44, 0xc2],
                &[0x0f, 0xbf, 0xc2],
                &[0x0f, 0x93, 0xc0],
                &[0x0f, 0xba, 0xe0, 5],
                &[0x0f, 0x0b],
                &[0x0f, 0xa2],
                &[0x0f, 0xc8],
                &[0xeb, 0xf0],
                &[0xff, 0x30],
            ] {
                for (prefix, flag) in [
                    (&[0xf2][..], HINT_F2),
                    (&[0xf3], HINT_F3),
                    (&[0xf2, 0xf3], HINT_F3),
                    (&[0xf3, 0xf2], HINT_F2),
                ] {
                    let bytes = [prefix, body].concat();
                    let ip = u64::MAX - 1;
                    let delta = prefix.len() as u8;
                    let (mut expected, mut fields) =
                        decode_fields(p, body, ip.wrapping_add(delta as u64), true).unwrap();
                    expected.ip = ip;
                    expected.advance += u64::from(delta);
                    expected.bytes = &bytes;
                    expected.opcode_offset += prefix.len();
                    expected.modifiers |= flag;
                    fields.prefixes.len += delta;
                    fields.opcode.offset += delta;
                    for off in [&mut fields.modrm, &mut fields.sib].into_iter().flatten() {
                        *off += delta;
                    }
                    for span in [
                        &mut fields.displacement,
                        &mut fields.immediate,
                        &mut fields.immediate2,
                    ]
                    .into_iter()
                    .flatten()
                    {
                        span.offset += delta;
                    }
                    let (i, f) = decode_fields(p, &bytes, ip, true).unwrap();
                    assert_eq!((i, f), (expected, fields), "{mode} {bytes:02x?}");
                    let compact = d.decode(&bytes, ip, false).unwrap();
                    assert_eq!(compact.expand_fields(), (expected, fields));
                    assert_eq!(compact.bytes().as_ptr(), bytes.as_ptr());
                    assert_eq!(i.bytes.as_ptr(), bytes.as_ptr());
                    assert_eq!(
                        d.summary_at(&bytes, ip, 3, true),
                        Ok(Summary::from_instruction(&i, 3))
                    );
                    assert_eq!(hle(&i), None);
                    assert!(!has_bnd_prefix(&i));
                    assert!(string_info(&i).is_none());
                    #[cfg(feature = "encode")]
                    if i.available {
                        let rebuilt = from_code(p, i.code, i.modifiers, i.operands()).unwrap();
                        let mut out = [0; 15];
                        let n = encode(&rebuilt, ip, &mut out).unwrap();
                        let (j, _) = decode_fields(p, &out[..n], ip, true).unwrap();
                        assert_eq!(
                            (j.code, j.modifiers, j.operands, j.effects),
                            (i.code, i.modifiers, i.operands, i.effects)
                        );
                        assert_eq!((n, out[0]), (body.len() + 1, *prefix.last().unwrap()));
                    }
                }
            }
        }
    }
}

#[test]
fn bitness_group_and_profile_boundaries() {
    let decode = |p, b| decode_fields(p, b, 0, true).unwrap().0;
    for mode in [16, 32] {
        assert_eq!(decode(profile(mode), &[0xf3, 0x40]).mnemonic, "inc");
        assert_eq!(decode(profile(mode), &[0xf2, 0x63, 0xc0]).mnemonic, "arpl");
    }
    let p = profile(16).with_extensions_2(EARLY_16);
    assert_eq!(decode(p, &[0xf3, 0x66, 1]).mnemonic, "jbe");
    assert_eq!(decode(p, &[0xf3, 0xc9]).mnemonic, "retf");
    assert_eq!(
        decode_fields(p, &[0xf3, 0x0f], 0, true),
        Err(Error::Invalid)
    );
    let i = decode(DEFAULT, &[0x48, 0xf2, 0x8b, 0xc0]);
    assert_eq!(i.operands[0], Register::EAX.operand());
    let j = decode(DEFAULT, &[0xf2, 0x48, 0x8b, 0xc0]);
    assert_eq!(j.operands[0], Register::RAX.operand());
    assert_eq!(decode(DEFAULT, &[0xf3, 0x90]).mnemonic, "pause");
    assert_eq!(decode(DEFAULT, &[0xf3, 0x0f, 0xbc, 0xd0]).mnemonic, "tzcnt");
    assert_eq!(decode(DEFAULT, &[0xf2, 0x0f, 0x10, 0xc0]).mnemonic, "movsd");
    assert_eq!(
        hle(&decode(DEFAULT, &[0xf2, 0xf0, 0x83, 0, 1])),
        Some(Hle::Xacquire)
    );
    assert_eq!(hle(&decode(DEFAULT, &[0xf3, 0x89, 0])), Some(Hle::Xrelease));
    assert!(has_bnd_prefix(&decode(DEFAULT, &[0xf2, 0xff, 0xd0])));
    assert!(!has_bnd_prefix(&decode(DEFAULT, &[0xf3, 0xff, 0xd0])));
    let bad = decode(DEFAULT, &[0xf2, 0xf0, 0x83, 0x38, 1]);
    assert!(!bad.available);
    assert_ne!(bad.modifiers & INVALID_LOCK, 0);
    assert_eq!(hle(&bad), None);
    let strict = DEFAULT.with_options(DEFAULT.options | STRICT_ENCODING);
    assert!(decode_fields(strict, bad.bytes, 0, true).is_err());
    let mem = decode(DEFAULT, &[0xf3, 0x8b, 0x05, 1, 0, 0, 0]);
    assert!(matches!(mem.operands[1], Operand::Mem(m) if m.target==Some(8)));
    #[cfg(feature = "format")]
    {
        let mut s = String::new();
        format(&j, varcha_core::Syntax::Intel, &mut s).unwrap();
        assert_eq!(s, "repne mov rax, rax");
    }
}

#[test]
fn truncation_limit_and_edits() {
    let d = CompactDecoder::new(DEFAULT).unwrap();
    let mut b = [0xf2; 16];
    b[13] = 0xb0;
    b[14] = 0x81;
    assert_eq!(d.decode(&b[..14], 0, false).err(), Some(Error::NeedMore(1)));
    assert_eq!(d.decode(&b[..14], 0, true).err(), Some(Error::Truncated));
    assert_eq!(d.decode(&b, 0, true).unwrap().bytes(), &b[..15]);
    b[13] = 0xf3;
    b[14] = 0xb0;
    for last in [false, true] {
        assert_eq!(d.decode(&b[..15], 0, last).err(), Some(Error::Invalid));
    }
    #[cfg(feature = "encode")]
    {
        let mut i = decode_fields(DEFAULT, &[0xf2, 0xf3, 0xb0, 0x81], 0, true)
            .unwrap()
            .0;
        let mut out = [0xcc; 15];
        let edited = exact(&i, &[Register::AL.operand(), Operand::Imm(0x82)]).unwrap();
        assert_eq!(encode(&edited, 0, &mut out), Ok(3));
        assert_eq!(&out[..3], &[0xf3, 0xb0, 0x82]);
        assert_eq!(i.bytes, &[0xf2, 0xf3, 0xb0, 0x81]);
        i.modifiers |= HINT_F2;
        assert!(encode(&i, 0, &mut out).is_err());
        let mut j = decode_fields(DEFAULT, &[0xf2, 0xe9, 0, 0, 0, 0], 0, true)
            .unwrap()
            .0;
        assert!(!shorten(&mut j));
        assert!(has_bnd_prefix(&j));
    }
}
