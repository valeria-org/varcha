//! Long-mode comparison on identical streams. Account for every input,
//! including rejected records, before measuring any common subset.
use std::{hint::black_box, time::Instant};
use yaxpeax_arch::{Decoder, LengthedInstruction, Reader, U8Reader};
use yaxpeax_x86::long_mode::{DecodeError, InstDecoder};

pub const HEADER: &str = "stream,source_fnv64,source_bytes,source_instructions,yax_rejected,yax_exhausted,yax_other_length,common_fnv64,common_bytes,common_instructions,passes,consume,varcha_inst_ns,varcha_ns,iced_ns,yaxpeax_ns,varcha_scan_ns";

#[derive(Clone, Copy, Debug)]
enum Engine {
    Inst,
    Varcha,
    Iced,
    Yaxpeax,
    Scan,
}
const ENGINES: [Engine; 5] = [
    Engine::Inst,
    Engine::Varcha,
    Engine::Iced,
    Engine::Yaxpeax,
    Engine::Scan,
];

impl Engine {
    // All public APIs decode by value. Select the engine outside each
    // stream, and inline the consumer so no per-record dynamic call is timed.
    fn walk<const EXPOSE: bool>(self, bytes: &[u8], mut emit: impl FnMut(usize, u32)) {
        match self {
            Self::Inst => {
                let d = varcha::x86::CompactDecoder::new(varcha::x86::DEFAULT).unwrap();
                let (mut pos, mut ip) = (0usize, 0u64);
                while pos < bytes.len() {
                    let i = d.decode_inst_next(bytes, &mut pos, &mut ip, true).unwrap();
                    assert!(i.is_available());
                    if EXPOSE {
                        black_box(&i);
                    }
                    emit(pos, i.code());
                }
            }
            Self::Varcha => {
                let mut d = varcha::Decoder::new(varcha::x86::DEFAULT, bytes).unwrap();
                while let Some(i) = d.try_decode().unwrap() {
                    assert!(i.available);
                    if EXPOSE {
                        black_box(&i);
                    }
                    emit(d.position(), i.code);
                }
            }
            Self::Scan => {
                let mut cursor = varcha::Checkpoint {
                    position: 0,
                    ip: 0,
                    state: varcha::State::default(),
                };
                varcha::visit_summaries(
                    varcha::x86::DEFAULT,
                    bytes,
                    &mut cursor,
                    true,
                    usize::MAX,
                    |entry| {
                        assert!(entry.available);
                        if EXPOSE {
                            black_box(&entry);
                        }
                        emit(entry.position + entry.len, entry.code);
                        Ok(())
                    },
                )
                .unwrap();
            }
            Self::Iced => {
                let mut d = iced::Decoder::new(64, bytes, iced::DecoderOptions::NONE);
                while d.can_decode() {
                    let i = d.decode();
                    assert!(!i.is_invalid());
                    if EXPOSE {
                        black_box(&i);
                    }
                    emit(d.position(), i.code() as u32);
                }
            }
            Self::Yaxpeax => {
                let d = InstDecoder::default();
                let mut reader = U8Reader::new(bytes);
                let mut end = 0;
                while end < bytes.len() {
                    let i = d.decode(&mut reader).unwrap();
                    let offset: u64 = Reader::<u64, u8>::total_offset(&mut reader);
                    end = offset as usize;
                    if EXPOSE {
                        black_box(&i);
                    }
                    emit(end, i.opcode() as u32);
                }
            }
        }
    }

    fn verify(self, bytes: &[u8], offsets: &[usize]) {
        let mut previous = 0;
        let mut expected = offsets.iter();
        self.walk::<true>(bytes, |end, _| {
            assert!(end > previous);
            assert_eq!(Some(&end), expected.next(), "{self:?} after {previous}");
            previous = end;
        });
        assert_eq!(previous, bytes.len());
        assert_eq!(expected.next(), None);
    }

    fn sample<const EXPOSE: bool>(self, bytes: &[u8], n: usize, passes: usize) -> f64 {
        let mut sum = 0u64;
        let mut total = 0;
        let start = Instant::now();
        for _ in 0..passes {
            self.walk::<EXPOSE>(black_box(bytes), |end, code| {
                sum = sum.wrapping_add(u64::from(code) ^ end as u64);
                total += 1;
            });
        }
        black_box(sum);
        let elapsed = start.elapsed().as_nanos();
        assert_eq!(total, n * passes);
        elapsed as f64 / total as f64
    }
}

fn hash(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf29ce484222325u64, |h, x| {
        (h ^ u64::from(*x)).wrapping_mul(0x100000001b3)
    })
}

pub fn compare(name: &str, bytes: &[u8]) {
    let mut offsets = Vec::new();
    Engine::Iced.walk::<false>(bytes, |end, _| offsets.push(end));
    Engine::Varcha.verify(bytes, &offsets);
    let mut full = varcha::Decoder::new(varcha::x86::DEFAULT, bytes).unwrap();
    let compact = varcha::x86::CompactDecoder::new(varcha::x86::DEFAULT).unwrap();
    let mut cursor = full.checkpoint();
    varcha::visit_summaries(
        varcha::x86::DEFAULT,
        bytes,
        &mut cursor,
        true,
        usize::MAX,
        |entry| {
            let decoded = full.try_decode()?.unwrap();
            let inst = compact.decode_inst(&bytes[entry.position..], entry.ip, true)?;
            assert_eq!(entry, decoded.summary());
            assert_eq!(
                (entry.position + inst.len(), inst.code(), inst.is_available()),
                (entry.position + entry.len, decoded.code, decoded.available)
            );
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(cursor, full.checkpoint());
    let decoder = InstDecoder::default();
    let (mut rejected, mut exhausted, mut other_length) = (0, 0, 0);
    let mut common = Vec::with_capacity(bytes.len());
    let mut bounds = Vec::with_capacity(offsets.len());
    let mut start = 0;
    for &end in &offsets {
        // A new reader per source instruction prevents a single disagreement
        // from shifting the entire suffix. Rerun as a stream before timing.
        let record = &bytes[start..end];
        match decoder.decode_slice(record) {
            Err(DecodeError::ExhaustedInput) => exhausted += 1,
            Err(_) => rejected += 1,
            Ok(i) if i.len().to_const() as usize != record.len() => other_length += 1,
            Ok(_) => {
                common.extend_from_slice(record);
                bounds.push(common.len());
            }
        }
        start = end;
    }
    let n = bounds.len();
    assert_eq!(n + rejected + exhausted + other_length, offsets.len());
    if name == "rust-x86-mixed" {
        assert_eq!((bytes.len(), hash(bytes)), (857, 0x5eaebad99d9173f2));
        assert_eq!((offsets.len(), n), (282, 282));
    }
    let prefix = format!(
        "{name},{:016x},{},{},{rejected},{exhausted},{other_length}",
        hash(bytes),
        bytes.len(),
        offsets.len()
    );
    if n == 0 {
        println!("{prefix},,0,0,0,none,,,,,");
        return;
    }
    for engine in ENGINES {
        engine.verify(&common, &bounds);
    }
    let hash = hash(&common);
    // Each engine runs in every position three times per consumption mode.
    let passes = 131_072usize.div_ceil(n);
    let mut times = [[[0.0; ENGINES.len()]; 2]; 15];
    for (round, measurements) in times.iter_mut().enumerate() {
        for lane in 0..2 {
            let which = (round + lane) % 2;
            for step in 0..ENGINES.len() {
                let idx = (round + step) % ENGINES.len();
                let engine = ENGINES[idx];
                measurements[which][idx] = if which == 0 {
                    engine.sample::<false>(&common, n, passes)
                } else {
                    engine.sample::<true>(&common, n, passes)
                };
            }
        }
    }
    for (which, mode) in ["id", "record"].into_iter().enumerate() {
        let [inst, varcha, iced, yax, scan] = std::array::from_fn(|idx| {
            let mut values = times.map(|round| round[which][idx]);
            values.sort_by(f64::total_cmp);
            values[7]
        });
        println!(
            "{prefix},{hash:016x},{},{n},{passes},{mode},{inst:.2},{varcha:.2},{iced:.2},{yax:.2},{scan:.2}",
            common.len()
        );
    }
}
