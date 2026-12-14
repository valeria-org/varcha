#![cfg(all(feature = "relocate", feature = "wip-cil", feature = "x86"))]
use varcha::*;
#[test]
fn callers_can_supply_every_buffer() {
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
    inputs[1].profile = cil::DEFAULT;
    inputs[1].bytes = &[0x2a];
    assert_eq!(relocate_owned(&inputs).unwrap_err().reason, Error::Profile);
}
