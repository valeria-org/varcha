//! Independent memarg cases for the wg-3.0 binary grammar.
//! memop reads a u64 offset even when the addressed memory has i32 indices.
use varcha_core::{Error, Operand, State};
use varcha_wasm::{DEFAULT, MEMORY64, MULTI_MEMORY, MVP, decode};

const ZERO_10: [u8; 10] = [128, 128, 128, 128, 128, 128, 128, 128, 128, 0];
const MAX32_10: [u8; 10] = [255, 255, 255, 255, 143, 128, 128, 128, 128, 0];
const ABOVE32: [u8; 5] = [128, 128, 128, 128, 16];
const MAX64: [u8; 10] = [255, 255, 255, 255, 255, 255, 255, 255, 255, 1];

#[test]
fn padded_offsets_preserve_the_lane_and_following_operator() {
    // All load/store shapes accept alignment zero. Use a raw end opcode
    // both as a legal byte lane and as the instruction following the lane.
    for sub in (0u8..=11).chain(0x54..=0x5d) {
        let lanes = matches!(sub, 0x54..=0x5b);
        let lane = if sub & 3 == 0 { 11 } else { 1 };
        for (offset, value) in [(&ZERO_10, 0), (&MAX32_10, u64::from(u32::MAX))] {
            for profile in [DEFAULT, DEFAULT.with_options(MEMORY64)] {
                let mut wire = vec![0xfd, sub, 0];
                wire.extend(offset);
                if lanes {
                    wire.push(lane)
                }
                for split in 0..wire.len() {
                    let prefix = &wire[..split];
                    assert!(
                        matches!(
                            decode(profile, prefix, 0, State::default(), false),
                            Err(Error::NeedMore(_))
                        ),
                        "{sub:#x} split {split}"
                    );
                    assert_eq!(
                        decode(profile, prefix, 0, State::default(), true),
                        Err(Error::Truncated)
                    );
                }
                let length = wire.len();
                wire.push(0x0b);
                let (i, _) = decode(profile, &wire, 0, State::default(), true).unwrap();
                assert_eq!(i.bytes, &wire[..length]);
                assert_eq!(i.operands[2], Operand::Imm(value));
                assert_eq!(
                    i.operands[3],
                    if lanes {
                        Operand::Imm(lane.into())
                    } else {
                        Operand::None
                    }
                );
                #[cfg(feature = "encode")]
                {
                    let mut out = [0; 16];
                    let n = varcha_wasm::encode(&i, 0, &mut out).unwrap();
                    assert_eq!(n, 3 + if value == 0 { 1 } else { 5 } + usize::from(lanes));
                    assert_eq!(
                        decode(profile, &out[..n], 0, State::default(), true)
                            .unwrap()
                            .0
                            .operands,
                        i.operands
                    );
                }
            }
        }
    }
}

#[test]
fn offset_width_does_not_change_index_or_mvp_width() {
    let p = DEFAULT.with_options(MULTI_MEMORY);
    // Explicit, padded memory index zero followed by a padded offset.
    let mut wire = vec![0xfd, 0, 0x44, 128, 128, 128, 128, 0];
    wire.extend(ZERO_10);
    let (i, _) = decode(p, &wire, 0, State::default(), true).unwrap();
    assert_eq!(
        i.operands(),
        [Operand::Imm(4), Operand::Index(0), Operand::Imm(0)]
    );
    wire.insert(3, 128);
    assert_eq!(
        decode(p, &wire, 0, State::default(), true),
        Err(Error::Invalid)
    );
    let scalar = [&[0x28, 2][..], &ZERO_10].concat();
    assert_eq!(
        decode(MVP, &scalar, 0, State::default(), true),
        Err(Error::Invalid)
    );
    assert_eq!(
        decode(DEFAULT, &scalar, 0, State::default(), true)
            .unwrap()
            .0
            .bytes,
        scalar
    );
    for offset in [&ABOVE32[..], &MAX64] {
        let b = [&[0xfd, 0, 4][..], offset].concat();
        assert_eq!(
            decode(DEFAULT, &b, 0, State::default(), true),
            Err(Error::Invalid)
        );
        assert!(
            decode(
                DEFAULT.with_options(MEMORY64),
                &b,
                0,
                State::default(),
                true
            )
            .is_ok()
        );
    }
}

// V8 independently distinguishes the wire width, value bound and maximum LEB length.
#[test]
#[ignore = "optional Node.js 24 cross-check of WebAssembly memory32 and memory64 offsets"]
fn v8_offset_grammar() {
    use std::{
        io::Write,
        process::{Command, Stdio},
    };
    let script = r#"
const rows = require('node:fs').readFileSync(0,'utf8').trim().split('\n');
for(const row of rows) {
    const [bits,expected,hex] = row.split(' ');
    const instruction=Buffer.from(hex,'hex');
    const size=4+instruction.length;
    const wasm=Buffer.from([0,97,115,109,1,0,0,0,
        1,6,1,96,1,bits==='64'?126:127,1,123,3,2,1,0,
        5,3,1,bits==='64'?4:0,1,
        10,size+2,1,size,0,32,0,...instruction,11]);
    if(WebAssembly.validate(wasm)!==(expected==='true')) throw Error(row);
}
"#;
    let mut node = Command::new("node")
        .args(["-e", script])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = node.stdin.take().unwrap();
    for bits in [32, 64] {
        let profile = DEFAULT.with_options(if bits == 64 { MEMORY64 } else { 0 });
        for (offset, valid) in [
            (&ZERO_10[..], true),
            (&MAX32_10, true),
            (&ABOVE32, bits == 64),
            (&MAX64, bits == 64),
            (&[128, 128, 128, 128, 128, 128, 128, 128, 128, 2], false),
            (
                &[128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 0],
                false,
            ),
        ] {
            let b = [&[0xfd, 0, 4][..], offset].concat();
            write!(input, "{bits} {valid} ").unwrap();
            for byte in &b {
                write!(input, "{byte:02x}").unwrap()
            }
            writeln!(input).unwrap();
            assert_eq!(
                decode(profile, &b, 0, State::default(), true).is_ok(),
                valid
            );
        }
    }
    drop(input);
    assert!(node.wait().unwrap().success());
}
