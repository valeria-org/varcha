#![cfg(all(feature = "relocate", feature = "x86"))]
use varcha::*;
#[test]
fn callers_can_supply_every_buffer() {
    let code = CodeBlock {
        profile: x86::DEFAULT,
        bytes: &[0xeb, 0x10, 0xc3],
        ip: 0x1000,
        base: 0x2000,
    };
    let mut slots = [Statement::Data(&[]); 2];
    let mut map = [Mapping::default(); 2];
    let mut out = [0; 6];
    assert_eq!(
        relocate(code, &mut slots[..1], &mut map, &mut out)
            .unwrap_err()
            .reason,
        Error::Scratch(2)
    );
    let result = relocate(code, &mut slots, &mut map, &mut out).unwrap();
    assert_eq!(
        result,
        Relocated {
            bytes: 6,
            instructions: 2
        }
    );
    assert_eq!(map_offset(&map, 0, 0x1000, 0x2000, 1), Err(Error::Context));
    assert_eq!(map_offset(&map, 0, 0x1000, 0x2000, 2), Ok(5));
    assert_eq!(map_offset(&map, 0, 0x1000, 0x2000, 3), Ok(6));
    assert_eq!(code.map_offset(&map, 0, 1), Err(Error::Context));
    assert_eq!(code.map_offset(&map, 0, 2), Ok(5));
    assert_eq!(code.map_offset(&map, 0, 3), Ok(6));
    assert_eq!(out, [0xe9, 0x0d, 0xf0, 0xff, 0xff, 0xc3]);
}
#[test]
fn map_across_source_and_destination_wrap() {
    for mode in [16, 32] {
        let last = (1u64 << mode) - 1;
        for (bytes, boundaries) in [
            (&[0x90, 0x90, 0xc3][..], &[0, 1, 2, 3][..]),
            (&[0x83, 0xc0, 1, 0x90, 0xc3], &[0, 3, 4, 5]),
            (&[0x83, 0xc0, 1], &[0, 3]),
        ] {
            let code = CodeBlock {
                profile: Profile::new(Target::X86, mode),
                bytes,
                ip: last,
                base: last - 1,
            };
            let mut slots = [Statement::Data(&[]); 3];
            let mut map = [Mapping::default(); 3];
            let mut out = [0; 8];
            let count = relocate(code, &mut slots, &mut map, &mut out)
                .unwrap()
                .instructions;
            let map = &mut map[..count];
            assert_eq!(count + 1, boundaries.len());
            assert_eq!(&out[..bytes.len()], bytes);
            for offset in 0..=bytes.len() as u64 {
                let expected = if boundaries.contains(&offset) {
                    Ok(offset)
                } else {
                    Err(Error::Context)
                };
                assert_eq!(code.map_offset(map, 0, offset), expected);
            }
            assert_eq!(code.map_offset(map, 1, 0), Err(Error::Context));
            assert_eq!(code.map_offset(map, 0, u64::MAX), Err(Error::Range));
            assert_eq!(
                code.map_offset(&map[..count - 1], 0, 0),
                Err(Error::Context)
            );
            map[count - 1].source.as_mut().unwrap().0 += 1;
            assert_eq!(code.map_offset(map, 0, 0), Err(Error::Context));
        }
    }
}

#[test]
#[cfg(feature = "alloc")]
fn multi() {
    let mut inputs = [
        CodeBlock {
            profile: x86::DEFAULT,
            bytes: &[0xeb, 0],
            ip: 0,
            base: 0x1000,
        },
        CodeBlock {
            profile: x86::DEFAULT,
            bytes: &[0xc3],
            ip: 2,
            base: 0x2000,
        },
    ];
    let (out, map) = relocate_owned(&inputs).unwrap();
    assert_eq!(out, [0xe9, 0xfb, 0x0f, 0, 0, 0xc3]);
    assert_eq!(map[0].source, Some((0, 2)));
    assert_eq!(inputs[0].map_offset(&map, 0, 2), Ok(5));
    assert_eq!(inputs[1].map_offset(&map, 1, 1), Ok(1));
    assert_eq!(inputs[1].map_offset(&map, 0, 0), Err(Error::Context));
    inputs[1].profile = Profile::new(Target::X86, 16);
    assert_eq!(relocate_owned(&inputs).unwrap().0, out);
    #[cfg(feature = "arm")]
    {
        inputs[1].profile = arm::A64;
        inputs[1].ip = 4;
        inputs[1].bytes = &[0xc0, 0x03, 0x5f, 0xd6];
        assert_eq!(relocate_owned(&inputs).unwrap_err().reason, Error::Profile);
    }
    #[cfg(feature = "cil")]
    {
        inputs[1].profile = cil::DEFAULT;
        inputs[1].ip = 4;
        inputs[1].bytes = &[0x2a];
        assert_eq!(relocate_owned(&inputs).unwrap_err().reason, Error::Profile);
    }
}

#[cfg(feature = "cil")]
#[test]
fn cil_callers_can_supply_every_buffer() {
    let code = CodeBlock {
        profile: cil::DEFAULT,
        bytes: &[0x2b, 0x10, 0x2a],
        ip: 0x1000,
        base: 0x2000,
    };
    let mut slots = [Statement::Data(&[]); 2];
    let mut map = [Mapping::default(); 2];
    let mut out = [0; 6];
    assert_eq!(
        relocate(code, &mut slots[..1], &mut map, &mut out)
            .unwrap_err()
            .reason,
        Error::Scratch(2)
    );
    let result = relocate(code, &mut slots, &mut map, &mut out).unwrap();
    assert_eq!(
        result,
        Relocated {
            bytes: 6,
            instructions: 2
        }
    );
    assert_eq!(map_offset(&map, 0, 0x1000, 0x2000, 1), Err(Error::Context));
    assert_eq!(map_offset(&map, 0, 0x1000, 0x2000, 2), Ok(5));
    assert_eq!(map_offset(&map, 0, 0x1000, 0x2000, 3), Ok(6));
    assert_eq!(out, [0x38, 0x0d, 0xf0, 0xff, 0xff, 0x2a]);
}
