//! Paired x86 decode timings for the packed `Inst` record against iced and
//! yaxpeax on saved compiler streams. Every engine must reproduce the saved
//! instruction boundaries before any timing runs.
use std::hint::black_box;
use std::time::Instant;
use varcha::{x86, State};
use yaxpeax_arch::{Decoder as _, LengthedInstruction, U8Reader};

struct Stream {
    name: String,
    bytes: Vec<u8>,
    widths: Vec<u8>,
}

const IP: u64 = 0x1_4000_1000;

fn check(s: &Stream) {
    let n = s.widths.len();
    let d = x86::CompactDecoder::new(x86::DEFAULT).unwrap();
    let mut iced_d = iced::Decoder::with_ip(64, &s.bytes, IP, iced::DecoderOptions::NONE);
    let yax = yaxpeax_x86::long_mode::InstDecoder::default();
    let mut at = 0usize;
    let mut instr = iced::Instruction::default();
    for (k, w) in s.widths.iter().enumerate() {
        let w = usize::from(*w);
        let ip = IP + at as u64;
        let inst = d.decode_inst(&s.bytes[at..], ip, true).unwrap_or_else(|e| panic!("{} #{k}: {e:?}", s.name));
        assert_eq!(inst.len(), w, "varcha {} #{k}", s.name);
        let (full, _) = x86::decode(x86::DEFAULT, &s.bytes[at..], ip, State::default(), true).unwrap();
        let mut plain = full;
        plain.effects = Default::default();
        // Experiments may stub fields. Boundaries are always checked.
        if std::env::var_os("VARCHA_BENCH_EXPERIMENT").is_none() {
            assert_eq!(inst.to_instruction(x86::DEFAULT, &s.bytes[at..]), plain);
        }
        iced_d.decode_out(&mut instr);
        assert_eq!(instr.len(), w, "iced {} #{k}", s.name);
        let mut r = U8Reader::new(&s.bytes[at..]);
        let y = yax.decode(&mut r).unwrap();
        assert_eq!(y.len().to_const() as usize, w, "yaxpeax {} #{k}", s.name);
        at += w;
    }
    assert_eq!(at, s.bytes.len());
    println!("{}: {n} instructions, boundaries agree", s.name);
}

type Job = fn(&Stream) -> u64;

fn compact(s: &Stream) -> u64 {
    let d = x86::CompactDecoder::new(x86::DEFAULT).unwrap();
    let (mut at, mut ip, mut sum) = (0usize, IP, 0u64);
    while at < s.bytes.len() {
        let v = d.decode(&s.bytes[at..], ip, true).unwrap();
        let len = v.len();
        sum = sum.wrapping_add((at + len) as u64 ^ u64::from(v.code()));
        black_box(&v);
        at += len;
        ip += len as u64;
    }
    sum
}

fn inst(s: &Stream) -> u64 {
    let d = x86::CompactDecoder::new(x86::DEFAULT).unwrap();
    let (mut at, mut ip, mut sum) = (0usize, IP, 0u64);
    while at < s.bytes.len() {
        let v = d.decode_inst(&s.bytes[at..], ip, true).unwrap();
        let len = v.len();
        sum = sum.wrapping_add((at + len) as u64 ^ u64::from(v.code()));
        black_box(&v);
        at += len;
        ip += len as u64;
    }
    sum
}

fn inst_operands(s: &Stream) -> u64 {
    let d = x86::CompactDecoder::new(x86::DEFAULT).unwrap();
    let (mut at, mut ip, mut sum) = (0usize, IP, 0u64);
    while at < s.bytes.len() {
        let v = d.decode_inst(&s.bytes[at..], ip, true).unwrap();
        let len = v.len();
        sum = sum.wrapping_add((at + len) as u64 ^ u64::from(v.code()));
        black_box(v.operands());
        at += len;
        ip += len as u64;
    }
    sum
}

// Advances by the saved widths, which removes the loop-carried
// dependency on the record's length field.
fn inst_widths(s: &Stream) -> u64 {
    let d = x86::CompactDecoder::new(x86::DEFAULT).unwrap();
    let (mut at, mut ip, mut sum) = (0usize, IP, 0u64);
    for w in &s.widths {
        let v = d.decode_inst(&s.bytes[at..], ip, true).unwrap();
        sum = sum.wrapping_add(at as u64 ^ u64::from(v.code()));
        black_box(&v);
        at += usize::from(*w);
        ip += u64::from(*w);
    }
    sum
}

fn compact_name(s: &Stream) -> u64 {
    let d = x86::CompactDecoder::new(x86::DEFAULT).unwrap();
    let (mut at, mut ip, mut sum) = (0usize, IP, 0u64);
    while at < s.bytes.len() {
        let v = d.decode(&s.bytes[at..], ip, true).unwrap();
        let len = v.len();
        sum = sum.wrapping_add((at + len) as u64 ^ u64::from(v.code()));
        black_box(v.mnemonic());
        at += len;
        ip += len as u64;
    }
    sum
}

fn compact_flow(s: &Stream) -> u64 {
    let d = x86::CompactDecoder::new(x86::DEFAULT).unwrap();
    let (mut at, mut ip, mut sum) = (0usize, IP, 0u64);
    while at < s.bytes.len() {
        let v = d.decode(&s.bytes[at..], ip, true).unwrap();
        let len = v.len();
        sum = sum.wrapping_add((at + len) as u64 ^ u64::from(v.code()));
        black_box((v.flow(), v.opcode_offset(), v.is_available(), v.modifiers()));
        at += len;
        ip += len as u64;
    }
    sum
}

fn full(s: &Stream) -> u64 {
    let (mut at, mut ip, mut sum) = (0usize, IP, 0u64);
    while at < s.bytes.len() {
        let (v, _) = x86::decode(x86::DEFAULT, &s.bytes[at..], ip, State::default(), true).unwrap();
        let len = v.bytes.len();
        sum = sum.wrapping_add((at + len) as u64 ^ u64::from(v.code));
        black_box(&v);
        at += len;
        ip += len as u64;
    }
    sum
}

fn iced(s: &Stream) -> u64 {
    let mut d = iced::Decoder::with_ip(64, &s.bytes, IP, iced::DecoderOptions::NONE);
    let mut i = iced::Instruction::default();
    let mut sum = 0u64;
    while d.can_decode() {
        d.decode_out(&mut i);
        sum = sum.wrapping_add(d.position() as u64 ^ i.code() as u64);
        black_box(&i);
    }
    sum
}

fn iced_operands(s: &Stream) -> u64 {
    let mut d = iced::Decoder::with_ip(64, &s.bytes, IP, iced::DecoderOptions::NONE);
    let mut i = iced::Instruction::default();
    let mut sum = 0u64;
    while d.can_decode() {
        d.decode_out(&mut i);
        sum = sum.wrapping_add(d.position() as u64 ^ i.code() as u64);
        for n in 0..i.op_count() {
            black_box((i.op_kind(n), i.op_register(n)));
        }
        black_box((i.memory_base(), i.memory_index(), i.memory_displacement64(), i.immediate64()));
    }
    sum
}

fn yaxpeax(s: &Stream) -> u64 {
    let d = yaxpeax_x86::long_mode::InstDecoder::default();
    let mut r = U8Reader::new(&s.bytes);
    let mut i = yaxpeax_x86::long_mode::Instruction::default();
    let (mut at, mut sum) = (0u64, 0u64);
    while (at as usize) < s.bytes.len() {
        d.decode_into(&mut i, &mut r).unwrap();
        at += i.len().to_const() as u64;
        sum = sum.wrapping_add(at ^ i.opcode() as u64);
        black_box(&i);
    }
    sum
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let dir = std::path::Path::new(&args[1]);
    let rounds: usize = args.get(2).map_or(7, |s| s.parse().unwrap());
    let target: usize = args.get(3).map_or(400_000, |s| s.parse().unwrap());
    let mut streams = Vec::new();
    for name in ["mixed", "backend", "cpp", "holdout"] {
        let Ok(bytes) = std::fs::read(dir.join(format!("{name}.bin"))) else { continue };
        let widths = std::fs::read(dir.join(format!("{name}.widths"))).unwrap();
        streams.push(Stream { name: name.into(), bytes, widths });
    }
    for s in &streams {
        check(s);
    }
    let jobs: [(&str, Job); 10] = [
        ("inst-widths", inst_widths),
        ("compact+name", compact_name),
        ("compact+flow", compact_flow),
        ("iced", iced),
        ("iced+ops", iced_operands),
        ("yaxpeax", yaxpeax),
        ("compact", compact),
        ("inst", inst),
        ("inst+ops", inst_operands),
        ("full", full),
    ];
    println!("stream,engine,median_ns,min_ns,max_ns");
    for s in &streams {
        let n = s.widths.len();
        let reps = target.div_ceil(n).max(1);
        let mut samples = vec![Vec::new(); jobs.len()];
        for round in 0..rounds {
            // Rotate and alternate the order so drift affects every engine.
            let mut order: Vec<usize> = (0..jobs.len()).collect();
            order.rotate_left(round % jobs.len());
            if round % 2 == 1 {
                order.reverse();
            }
            for &j in &order {
                let f = jobs[j].1;
                black_box(f(s));
                let t = Instant::now();
                let mut acc = 0u64;
                for _ in 0..reps {
                    acc = acc.wrapping_add(f(black_box(s)));
                }
                black_box(acc);
                samples[j].push(t.elapsed().as_nanos() as f64 / (reps * n) as f64);
            }
        }
        for (j, (name, _)) in jobs.iter().enumerate() {
            let v = &mut samples[j];
            v.sort_by(|a, b| a.partial_cmp(b).unwrap());
            println!("{},{},{:.2},{:.2},{:.2}", s.name, name, v[v.len() / 2], v[0], v[v.len() - 1]);
        }
    }
}
