//! Prefix combinations which change opcode meaning, field order or IP width.
#[path = "../comparison/prefix_controls.rs"]
mod prefix_controls;
use frozen as original;
use varcha_core as old;
use varcha_core::{Profile, Summary};

pub fn verify() {
    let prefixes: &[&[u8]] = &[
        &[],
        &[0x66],
        &[0x67],
        &[0x66, 0x67],
        &[0x67, 0x66],
        &[0x66, 0x66],
        &[0x67, 0x67],
        &[0x2e],
        &[0x3e, 0x66],
        &[0x64, 0x65, 0x67],
        &[0x66, 0x67, 0x36],
        &[0xf0],
        &[0xf2],
        &[0xf3],
        &[0xf0, 0x66],
        &[0x66, 0xf2],
        &[0x67, 0xf2],
        &[0xf0, 0xf2],
        &[0xf0, 0xf3],
        &[0x66, 0xf0, 0xf3],
        &[0xf3, 0xf0, 0x67],
        &[0xf0, 0xf3, 0xf2],
        &[0xf0, 0xf0],
        &[0xf2, 0x66, 0x67],
    ];
    let mut cases = 0usize;
    let mut prefix_controls = 0;
    for bits in [16, 32] {
        let p = Profile {
            mode: bits,
            ..current::DEFAULT
        };
        let strict = p.with_options(p.options | current::STRICT_ENCODING | current::NO_CMOV);
        for profile in [p, strict] {
            let d = current::CompactDecoder::new(profile).unwrap();
            for prefix in prefixes {
                for escaped in [false, true] {
                    let head = prefix.len() + usize::from(escaped);
                    let mut raw = [0x81u8; 16];
                    raw[..prefix.len()].copy_from_slice(prefix);
                    if escaped {
                        raw[head - 1] = 0x0f;
                    }
                    for op in 0..=u8::MAX {
                        raw[head] = op;
                        for mr in [
                            0x00, 0x04, 0x05, 0x06, 0x24, 0x2e, 0x38, 0x44, 0x85, 0xc0, 0xe0, 0xf8,
                        ] {
                            raw[head + 1] = mr;
                            raw[head + 2] = 0x25;
                            let ip = [0xfffe, 0xffff_fffe, u64::MAX - 2][cases / 2 % 3];
                            for (n, last) in [(16, true), (head + 1 + (cases / 2) % 6, false)] {
                                let data = &raw[..n];
                                let old = frozen::decode_fields(profile, data, ip, last);
                                let mut scratch = [0; 15];
                                let old = prefix_controls::expected(
                                    profile,
                                    data,
                                    ip,
                                    last,
                                    old,
                                    &mut scratch,
                                    &mut prefix_controls,
                                );
                                let row = old
                                    .as_ref()
                                    .map(|(i, _)| Summary::from_instruction(i, 5))
                                    .map_err(|e| *e);
                                assert_eq!(
                                    d.summary_at(data, ip, 5, last),
                                    row,
                                    "{profile:?} {data:02x?} last={last}"
                                );
                                let compact = d.decode(data, ip, last);
                                assert_eq!(
                                    compact.map(|i| i.expand()),
                                    old.map(|i| i.0),
                                    "{profile:?} {data:02x?} last={last}"
                                );
                                if let Ok((_, before)) = old {
                                    let after = compact.unwrap().fields();
                                    macro_rules! fields {
                                        ($($field:ident),*) => {$(
                                            assert_eq!(before.$field.map(|s|(s.offset,s.len)),after.$field.map(|s|(s.offset,s.len)),"{profile:?} {data:02x?}");
                                        )*}
                                    }
                                    fields!(displacement, immediate, immediate2);
                                    assert_eq!(
                                        (
                                            before.prefixes.len,
                                            before.opcode.offset,
                                            before.modrm,
                                            before.sib
                                        ),
                                        (
                                            after.prefixes.len,
                                            after.opcode.offset,
                                            after.modrm,
                                            after.sib
                                        )
                                    );
                                }
                                cases += 1;
                            }
                        }
                    }
                }
            }
        }
    }
    eprintln!("legacy prefix cases={cases} prefix_controls={prefix_controls}");
}
