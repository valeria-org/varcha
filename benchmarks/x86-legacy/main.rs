//! Independent decoder inputs are data. Never execute a stream.
mod verify;
use std::{fs, hint::black_box, time::Instant};
use varcha_core::{Operand, Profile, Summary};

#[derive(Debug, Clone, Copy)]
enum Path {
    Frozen,
    Full,
    Prior,
    #[cfg(paired_legacy)]
    PriorFull,
    #[cfg(paired_legacy)]
    PriorSummary,
    Compact,
    Expand,
    Summary,
    Iced,
    IcedReuse,
}
use Path::*;
#[cfg(paired_legacy)]
const PATHS: [Path; 10] = [
    Frozen,
    PriorFull,
    Full,
    Prior,
    Compact,
    Expand,
    PriorSummary,
    Summary,
    Iced,
    IcedReuse,
];
#[cfg(not(paired_legacy))]
const PATHS: [Path; 8] = [
    Frozen, Full, Prior, Compact, Expand, Summary, Iced, IcedReuse,
];

fn profile(bits: u32) -> Profile {
    Profile {
        mode: bits,
        ..current::DEFAULT
    }
}

struct Stream {
    name: String,
    bits: u32,
    code: Vec<u8>,
    count: usize,
    digest: u64,
    iced_digest: u64,
}

impl Stream {
    fn check(name: &str, bits: u32) -> Self {
        let name = format!("{name}{bits}");
        let code = fs::read(format!("{name}.bin")).unwrap();
        let widths = (!name.starts_with("compiler") && !name.starts_with("floating"))
            .then(|| fs::read(format!("{name}.widths")).unwrap());
        let p = profile(bits);
        let d = current::CompactDecoder::new(p).unwrap();
        let mut ice = iced::Decoder::new(bits, &code, iced::DecoderOptions::NONE);
        let (mut count, mut branches, mut disps, mut immediates) = (0, 0, 0, 0);
        let mut digest = 0u64;
        let mut iced_digest = 0u64;
        while ice.can_decode() {
            let at = ice.position();
            let other = ice.decode();
            assert!(!other.is_invalid(), "{name} invalid iced at {at:#x}");
            let bytes = &code[at..ice.position()];
            let where_ = format!("{name} at {at:#x} {bytes:02x?}");
            if let Some(widths) = &widths {
                assert_eq!(widths[count] as usize, bytes.len(), "{where_}");
            }
            let (before, _) = frozen::decode_fields(p, &code[at..], at as u64, true)
                .unwrap_or_else(|e| panic!("frozen {e:?} {where_}"));
            let c = d
                .decode(&code[at..], at as u64, true)
                .unwrap_or_else(|e| panic!("compact {e:?} {where_}"));
            let (after, fields) = current::decode_fields(p, &code[at..], at as u64, true).unwrap();
            assert!(c.is_available(), "unavailable {where_}");
            assert_eq!(c.bytes(), bytes, "{where_}");
            assert_eq!(after, before, "{where_}");
            assert_eq!(c.expand_fields(), (before, fields), "{where_}");
            assert_eq!(c.fields(), fields, "{where_}");
            assert_eq!(c.operands(), before.operands, "{where_}");
            assert_eq!(
                d.summary_at(&code[at..], at as u64, at, true).unwrap(),
                Summary::from_instruction(&before, at),
                "{where_}"
            );
            let offsets = ice.get_constant_offsets(&other);
            let span = |off, size| (size != 0).then_some((off, size));
            let expected = [
                span(offsets.displacement_offset(), offsets.displacement_size()),
                span(offsets.immediate_offset(), offsets.immediate_size()),
                span(offsets.immediate_offset2(), offsets.immediate_size2()),
            ];
            let actual = [fields.displacement, fields.immediate, fields.immediate2]
                .map(|x| x.map(|s| (s.offset as usize, s.len as usize)));
            assert_eq!(expected, actual, "constant spans {where_}");
            disps += usize::from(expected[0].is_some());
            immediates += usize::from(expected[1].is_some());
            if matches!(
                other.op0_kind(),
                iced::OpKind::NearBranch16 | iced::OpKind::NearBranch32
            ) {
                branches += 1;
                assert_eq!(
                    before.operands[0],
                    Operand::Target(other.near_branch_target()),
                    "{where_}"
                );
            }
            if name.starts_with("address") {
                let Operand::Mem(m) = before.operands[0] else {
                    panic!("{where_}")
                };
                let addr = current::address_bits(p, before.modifiers);
                let id = |r: iced::Register| {
                    if r == iced::Register::None {
                        return 0;
                    }
                    let base = if addr == 16 {
                        iced::Register::AX
                    } else {
                        iced::Register::EAX
                    };
                    current::Register::gpr(r as u8 - base as u8, u16::from(addr))
                        .unwrap()
                        .id()
                };
                assert_eq!(
                    (m.base, m.index),
                    (id(other.memory_base()), id(other.memory_index())),
                    "{where_}"
                );
                if m.index != 0 {
                    assert_eq!(m.scale as u32, other.memory_index_scale(), "{where_}");
                }
                let mask = (1u64 << addr) - 1;
                assert_eq!(
                    m.displacement as u64 & mask,
                    other.memory_displacement64() & mask,
                    "{where_}"
                );
                assert!(m.target.is_none(), "{where_}");
            }
            let end = ice.position() as u64;
            digest = digest.wrapping_add(end ^ u64::from(before.code));
            iced_digest = iced_digest.wrapping_add(end ^ other.code() as u64);
            count += 1;
        }
        assert!(count > 0 && ice.position() == code.len());
        if let Some(widths) = widths {
            assert_eq!(count, widths.len());
        }
        let stream = Self {
            name,
            bits,
            code,
            count,
            digest,
            iced_digest,
        };
        for path in PATHS {
            let mut observed = 0;
            let mut ice = iced::Decoder::new(bits, &stream.code, iced::DecoderOptions::NONE);
            stream.walk::<true>(path, |end, _| {
                let _ = ice.decode();
                assert_eq!(ice.position(), end);
                observed += 1;
            });
            assert_eq!(observed, count);
        }
        eprintln!(
            "{} count={count} disps={disps} immediates={immediates} branches={branches}",
            stream.name
        );
        stream
    }

    fn walk<const KEEP: bool>(&self, path: Path, mut consume: impl FnMut(usize, u32)) {
        let code = black_box(&self.code).as_slice();
        let p = profile(self.bits);
        let mut pos = 0;
        macro_rules! full {
            ($engine:ident) => {
                while pos < code.len() {
                    let i = $engine::decode_fields(p, &code[pos..], pos as u64, true)
                        .unwrap()
                        .0;
                    assert!(i.available);
                    pos += i.bytes.len();
                    if KEEP {
                        black_box(&i);
                    }
                    consume(pos, i.code);
                }
            };
        }
        macro_rules! compact {
            ($engine:ident) => {{
                let d = $engine::CompactDecoder::new(p).unwrap();
                while pos < code.len() {
                    let i = d.decode(&code[pos..], pos as u64, true).unwrap();
                    assert!(i.is_available());
                    pos += i.len();
                    if KEEP {
                        black_box(&i);
                    }
                    consume(pos, i.code());
                }
            }};
        }
        macro_rules! scan {
            ($engine:ident) => {{
                let d = $engine::CompactDecoder::new(p).unwrap();
                while pos < code.len() {
                    let i = d.summary_at(&code[pos..], pos as u64, pos, true).unwrap();
                    assert!(i.available);
                    pos += i.len;
                    if KEEP {
                        black_box(&i);
                    }
                    consume(pos, i.code);
                }
            }};
        }
        match path {
            Frozen => full!(frozen),
            Full => full!(current),
            Prior => compact!(prior),
            #[cfg(paired_legacy)]
            PriorFull => full!(prior),
            #[cfg(paired_legacy)]
            PriorSummary => scan!(prior),
            Compact => compact!(current),
            Expand => {
                let d = current::CompactDecoder::new(p).unwrap();
                while pos < code.len() {
                    let i = d.decode(&code[pos..], pos as u64, true).unwrap().expand();
                    assert!(i.available);
                    pos += i.bytes.len();
                    if KEEP {
                        black_box(&i);
                    }
                    consume(pos, i.code);
                }
            }
            Summary => scan!(current),
            Iced => {
                let mut d = iced::Decoder::new(self.bits, code, iced::DecoderOptions::NONE);
                while d.can_decode() {
                    let i = d.decode();
                    assert!(!i.is_invalid());
                    if KEEP {
                        black_box(&i);
                    }
                    consume(d.position(), i.code() as u32);
                }
            }
            IcedReuse => {
                let mut d = iced::Decoder::new(self.bits, code, iced::DecoderOptions::NONE);
                let mut i = iced::Instruction::default();
                while d.can_decode() {
                    d.decode_out(&mut i);
                    assert!(!i.is_invalid());
                    if KEEP {
                        black_box(&i);
                    }
                    consume(d.position(), i.code() as u32);
                }
            }
        }
    }

    fn sample<const KEEP: bool>(&self, path: Path, passes: usize) -> u128 {
        let mut digest = 0u64;
        let mut n = 0;
        let now = Instant::now();
        for _ in 0..passes {
            self.walk::<KEEP>(path, |end, id| {
                digest = digest.wrapping_add(end as u64 ^ u64::from(id));
                n += 1;
            });
        }
        let ns = now.elapsed().as_nanos();
        let expected = match path {
            Iced | IcedReuse => self.iced_digest,
            _ => self.digest,
        };
        assert_eq!(black_box(digest), expected.wrapping_mul(passes as u64));
        assert_eq!(n, passes * self.count);
        ns
    }

    fn measure(&self, cycles: usize) {
        let passes = 65_536usize.div_ceil(self.count);
        for path in PATHS {
            self.sample::<false>(path, passes);
            self.sample::<true>(path, passes);
        }
        let mut rows = Vec::new();
        for cycle in 0..cycles {
            for lane in 0..2 {
                let keep = (cycle + lane) % 2 == 1;
                for i in 0..PATHS.len() {
                    let step = if cycle % 2 == 0 {
                        i
                    } else {
                        PATHS.len() - 1 - i
                    };
                    let path = PATHS[(cycle / 2 * 3 + step) % PATHS.len()];
                    let ns = if keep {
                        self.sample::<true>(path, passes)
                    } else {
                        self.sample::<false>(path, passes)
                    };
                    rows.push((cycle, keep, path, ns));
                }
            }
        }
        for (cycle, keep, path, ns) in rows {
            let output = if keep { "record" } else { "id" };
            let fields = if cfg!(paired_legacy) {
                let checksum = match path {
                    Iced | IcedReuse => self.iced_digest,
                    _ => self.digest,
                };
                format!(",{checksum}")
            } else {
                String::new()
            };
            println!(
                "{},{cycle},{output},{path:?},{},{passes},{ns}{fields}",
                self.name, self.count
            );
        }
    }
}

fn main() {
    let cycles = std::env::args().nth(1).unwrap().parse::<usize>().unwrap();
    if cycles == 0 {
        verify::verify();
    }
    let mut streams = Vec::new();
    for bits in [16, 32] {
        for kind in ["address", "arithmetic", "branch", "compiler"] {
            streams.push(Stream::check(kind, bits));
        }
        #[cfg(paired_legacy)]
        streams.push(Stream::check("floating", bits));
    }
    eprintln!(
        "full={} compact={} summary={} iced={}",
        size_of::<varcha_core::Instruction>(),
        size_of::<current::CompactInstruction>(),
        size_of::<Summary>(),
        size_of::<iced::Instruction>()
    );
    if cycles > 0 {
        let fields = if cfg!(paired_legacy) { ",checksum" } else { "" };
        println!("stream,cycle,consumer,engine,instructions,passes,ns{fields}");
        for stream in streams {
            stream.measure(cycles);
        }
    }
}
