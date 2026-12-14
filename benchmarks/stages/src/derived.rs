//! Time downstream operations only on pre-checked records.
use crate::timing::Suite;
use std::{fmt, hint::black_box};
use varcha::{Instruction, Syntax, x86 as x};

#[derive(Clone, Copy)]
enum Step {
    Operands,
    Analyze,
    Uses,
    Flags,
    Text,
    Encode,
    Construct,
}

struct Buffer {
    data: [u8; 256],
    end: usize,
}

impl fmt::Write for Buffer {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let next = self.end + s.len();
        self.data
            .get_mut(self.end..next)
            .ok_or(fmt::Error)?
            .copy_from_slice(s.as_bytes());
        self.end = next;
        Ok(())
    }
}

fn cpu(name: &str) -> x::CpuProfile {
    x::processor(name)
        .map(|p| p.flags)
        .unwrap_or(x::CpuProfile::Intel13900P)
}

pub fn measure(s: &Suite<'_>, records: &[Instruction<'_>]) {
    use Step::*;
    let stages = &[
        (Operands, "operands"),
        (Analyze, "analyze"),
        (Uses, "usage"),
        (Flags, "cpu_flags"),
        (Text, "intel"),
        (Encode, "encode"),
        (Construct, "from_code"),
    ];
    let model = cpu(s.profile);
    assert_eq!(s.available, records.len());
    for i in records {
        assert_eq!(x::analyze(i, None), i.effects);
        let mut buf = [0; 15];
        let n = x::encode(i, i.ip, &mut buf).unwrap();
        let k = x::decode_fields(i.profile, &buf[..n], i.ip, true)
            .unwrap()
            .0;
        assert_eq!(k.bytes.len(), n);
        assert!(k.available);
        let rebuilt = x::from_code(i.profile, i.code, i.modifiers, i.operands()).unwrap();
        assert_eq!(rebuilt.operands(), i.operands());
        assert_eq!(rebuilt.code, i.code);
        assert_eq!(rebuilt.effects, i.effects);
    }
    s.measure(stages, |stage| {
        let mut checksum = 0u64;
        let mut buf = Buffer {
            data: [0; 256],
            end: 0,
        };
        let records = black_box(records);
        match stage {
            Operands => {
                for i in records {
                    let args = black_box(i.operands());
                    checksum += args.len() as u64;
                }
            }
            Analyze => {
                for i in records {
                    let e = x::analyze(i, None);
                    black_box(&e);
                    checksum += u64::from(e.read ^ e.written);
                }
            }
            Uses => {
                for i in records {
                    let e = x::usage(i, |u| {
                        black_box(&u);
                    })
                    .unwrap();
                    black_box(&e);
                    checksum += u64::from(e.effects.read ^ e.effects.written);
                }
            }
            Flags => {
                for i in records {
                    let f = x::flags_for(i, model, None);
                    black_box(&f);
                    checksum += u64::from(f.observation.is_some());
                }
            }
            Text => {
                for i in records {
                    buf.end = 0;
                    x::format(i, Syntax::Intel, &mut buf).unwrap();
                    black_box(&buf.data[..buf.end]);
                    checksum += buf.end as u64;
                }
            }
            Encode => {
                for i in records {
                    let n = x::encode(i, i.ip, &mut buf.data[..15]).unwrap();
                    black_box(&buf.data[..n]);
                    checksum += n as u64;
                }
            }
            Construct => {
                for i in records {
                    let inst = x::from_code(i.profile, i.code, i.modifiers, i.operands()).unwrap();
                    black_box(&inst);
                    checksum += u64::from(inst.code);
                }
            }
        }
        checksum
    });

    replay(s, records);

    #[cfg(feature = "compact")]
    {
        let dense = x::CompactDecoder::new(records[0].profile).unwrap();
        let small: Vec<_> = records
            .iter()
            .map(|i| dense.decode(i.bytes, i.ip, true).unwrap())
            .collect();
        s.measure(&[(false, "compact_operands"), (true, "expand")], |expand| {
            let mut checksum = 0u64;
            let records = black_box(&small);
            if expand {
                for view in records {
                    let i = view.expand();
                    black_box(&i);
                    checksum += u64::from(i.code);
                }
            } else {
                for view in records {
                    let args = view.operands();
                    black_box(&args);
                    checksum += args
                        .iter()
                        .position(|o| matches!(o, varcha::Operand::None))
                        .unwrap_or(args.len()) as u64;
                }
            }
            checksum
        });
    }
}

// Exact replay requires immutable records with provenance.
fn replay(s: &Suite<'_>, records: &[Instruction<'_>]) {
    let views: Vec<_> = varcha::Decoder::new(records[0].profile, s.bytes)
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let mut buf = [0; 15];
    assert_eq!(views.len(), records.len());
    for (view, expected) in views.iter().zip(records) {
        let n = view.replay(view.ip, &mut buf).unwrap();
        assert_eq!(&buf[..n], expected.bytes);
    }
    s.measure(&[((), "replay")], |()| {
        let mut sum = 0u64;
        for i in black_box(&views) {
            let n = i.replay(i.ip, &mut buf).unwrap();
            black_box(&buf[..n]);
            sum += n as u64;
        }
        sum
    })
}
