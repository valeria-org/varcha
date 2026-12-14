use crate::timing::Suite;
use std::hint::black_box;
use varcha::{Checkpoint, Decoder, Instruction, Profile, State, x86 as x};

#[derive(Clone, Copy)]
enum Stage {
    Raw,
    Full,
    Reused,
    Summary,
    Scan,
    #[cfg(feature = "compact")]
    Compact,
    #[cfg(feature = "compact")]
    Index,
}

use Stage::*;

fn result(pos: usize, code: u32, available: bool) -> u64 {
    (pos as u64 ^ u64::from(code)) + u64::from(available)
}

pub fn check<'a>(p: Profile, data: &'a [u8], widths: &[u8]) -> Vec<Instruction<'a>> {
    assert_eq!(
        widths.iter().map(|&n| usize::from(n)).sum::<usize>(),
        data.len()
    );
    let mut pos = 0;
    let mut d = Decoder::new(p, data).unwrap();
    let mut reuse = d.clone();
    let mut slot = Instruction::new(p, 0, &[], 0, "");
    let mut records = Vec::with_capacity(widths.len());
    #[cfg(feature = "compact")]
    let dense = x::CompactDecoder::new(p).unwrap();
    for &w in widths {
        assert!((1..=15).contains(&w));
        let (i, _) =
            x::decode(p, &data[pos..], pos as u64, State::default(), true).unwrap_or_else(|e| {
                panic!(
                    "at {pos} with {w} bytes {:02x?} {e:?}",
                    &data[pos..pos + w as usize]
                )
            });
        assert_eq!(i.bytes.len(), usize::from(w), "boundary at {pos}");
        assert_eq!(i.advance, w as u64);
        let full = d.try_decode().unwrap().unwrap();
        assert_eq!(full.edit(), i);
        assert!(reuse.decode_into(&mut slot).unwrap());
        assert_eq!(slot, i);
        assert_eq!(
            x::decode_summary(p, &data[pos..], pos as u64, pos, true).unwrap(),
            full.summary()
        );
        #[cfg(feature = "compact")]
        {
            let item = dense.decode(&data[pos..], pos as u64, true).unwrap();
            assert_eq!(item.bytes(), i.bytes);
            assert_eq!(item.mnemonic(), i.mnemonic);
            assert_eq!(item.modifiers(), i.modifiers);
            assert_eq!(item.expand(), i);
            assert_eq!(
                item.fields(),
                x::decode_fields(p, i.bytes, i.ip, true).unwrap().1
            );
            assert_eq!(item.operands(), i.operands);
            assert_eq!(item.summary(pos), full.summary());
            assert_eq!(
                dense
                    .summary_at(&data[pos..], pos as u64, pos, true)
                    .unwrap(),
                full.summary()
            );
        }
        records.push(i);
        pos += usize::from(w);
    }
    assert!(d.try_decode().unwrap().is_none());
    assert!(!reuse.decode_into(&mut slot).unwrap());
    let mut cursor = Checkpoint {
        position: 0,
        ip: 0,
        state: State::default(),
    };
    let mut index = 0;
    varcha::visit_summaries(p, data, &mut cursor, true, usize::MAX, |i| {
        assert_eq!(
            i,
            varcha::Summary::from_instruction(&records[index], records[index].ip as usize)
        );
        index += 1;
        Ok(())
    })
    .unwrap();
    assert_eq!(index, widths.len());
    records
}

pub fn measure(s: &Suite<'_>, p: Profile) {
    let stages = &[
        (Raw, "raw"),
        (Full, "full"),
        (Reused, "reused"),
        (Summary, "summary"),
        (Scan, "scan"),
        #[cfg(feature = "compact")]
        (Compact, "compact"),
        #[cfg(feature = "compact")]
        (Index, "compact_scan"),
    ];
    #[cfg(feature = "compact")]
    let dense = x::CompactDecoder::new(p).unwrap();
    s.measure(stages, |stage| {
        let data = black_box(s.bytes);
        let mut sum = 0;
        match stage {
            Raw => {
                let mut pos = 0;
                while pos < data.len() {
                    let (i, _) =
                        x::decode(p, &data[pos..], pos as u64, State::default(), true).unwrap();
                    black_box(&i);
                    pos += i.bytes.len();
                    sum += result(pos, i.code, i.available);
                }
            }
            Full => {
                let mut d = Decoder::new(p, data).unwrap();
                while let Some(i) = d.try_decode().unwrap() {
                    black_box(&i);
                    sum += result(d.position(), i.code, i.available);
                }
            }
            Reused => {
                let mut d = Decoder::new(p, data).unwrap();
                let mut slot = Instruction::new(p, 0, &[], 0, "");
                while d.decode_into(&mut slot).unwrap() {
                    black_box(&slot);
                    sum += result(d.position(), slot.code, slot.available);
                }
            }
            Summary => {
                let mut pos = 0;
                while pos < data.len() {
                    let i = x::decode_summary(p, &data[pos..], pos as u64, pos, true).unwrap();
                    black_box(&i);
                    pos += i.len;
                    sum += result(pos, i.code, i.available);
                }
            }
            Scan => {
                let mut cursor = Checkpoint {
                    position: 0,
                    ip: 0,
                    state: State::default(),
                };
                varcha::visit_summaries(p, data, &mut cursor, true, usize::MAX, |i| {
                    black_box(&i);
                    sum += result(i.position + i.len, i.code, i.available);
                    Ok(())
                })
                .unwrap();
            }
            #[cfg(feature = "compact")]
            Compact => {
                let mut pos = 0;
                while pos < data.len() {
                    let i = dense.decode(&data[pos..], pos as u64, true).unwrap();
                    black_box(&i);
                    pos += i.len();
                    sum += result(pos, i.code(), i.is_available());
                }
            }
            #[cfg(feature = "compact")]
            Index => {
                let mut pos = 0;
                while pos < data.len() {
                    let i = dense
                        .summary_at(&data[pos..], pos as u64, pos, true)
                        .unwrap();
                    black_box(&i);
                    pos += i.len;
                    sum += result(pos, i.code, i.available);
                }
            }
        }
        sum
    })
}

// Warm per-buffer initialization and first-instruction costs, keeping the
// input fixed. These cases intentionally omit process startup and I/O.
pub fn startup(rounds: usize, target: usize) {
    let bytes = &[0x48, 0x8b, 0x44, 0x24, 0x10];
    let p = x::DEFAULT;
    let s = Suite {
        stream: "setup",
        profile: "x86-64",
        bytes,
        units: 1,
        available: 1,
        rounds,
        target,
    };
    let stages = &[
        (0, "init"),
        (1, "first"),
        #[cfg(feature = "compact")]
        (2, "compact_init"),
        #[cfg(feature = "compact")]
        (3, "compact_first"),
    ];
    s.measure(stages, |id| {
        let p = black_box(p);
        let b = black_box(s.bytes);
        match id {
            0 => {
                let d = Decoder::new(p, b).unwrap();
                black_box(&d);
                d.position() as u64
            }
            1 => {
                let mut d = Decoder::new(p, b).unwrap();
                let i = d.try_decode().unwrap().unwrap();
                black_box(&i);
                result(d.position(), i.code, i.available)
            }
            #[cfg(feature = "compact")]
            2 => {
                let d = x::CompactDecoder::new(p).unwrap();
                black_box(&d);
                0
            }
            #[cfg(feature = "compact")]
            3 => {
                let d = x::CompactDecoder::new(p).unwrap();
                let i = d.decode(b, 0, true).unwrap();
                black_box(&i);
                result(i.len(), i.code(), i.is_available())
            }
            _ => unreachable!(),
        }
    })
}
