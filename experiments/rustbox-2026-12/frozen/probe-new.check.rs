//! Code-size probe. Each feature set calls the entry points of one use case
//! on input read at run time, so the optimizer keeps everything reachable.
//! Built with no features, it is the baseline that tools/footprint.py
//! subtracts: the standard library and the harness itself.
use std::hint::black_box;

fn main() {
    let bytes = std::env::args()
        .nth(1)
        .map(|p| std::fs::read(p).unwrap())
        .unwrap_or_default();
    let mode: u32 = black_box(64);
    let mut acc = bytes.len() as u64;
    #[cfg(feature = "x86")]
    {
        acc += x86(&bytes, mode);
    }
    #[cfg(feature = "a64")]
    {
        acc += a64(&bytes);
    }
    let _ = mode;
    println!("{acc}");
}

#[cfg(feature = "x86")]
fn x86(bytes: &[u8], mode: u32) -> u64 {
    use varcha::*;
    let mut p = x86::DEFAULT;
    p.mode = mode;
    let d = x86::CompactDecoder::new(p).unwrap();
    #[cfg(feature = "format")]
    let mut formatters = [
        Syntax::Intel,
        Syntax::Gas,
        Syntax::Nasm,
        Syntax::Masm,
        Syntax::Fast,
    ]
    .map(x86::InstFormatter::with_syntax);
    let mut acc = 0u64;
    let mut at = 0;
    while at < bytes.len() {
        let rest = &bytes[at..];
        let Ok(record) = d.decode_inst(rest, at as u64, true) else {
            at += 1;
            continue;
        };
        let i = record.to_instruction(p, rest);
        acc += record.mnemonic().len() as u64 + i.operands.len() as u64;
        #[cfg(feature = "format")]
        {
            let mut text = [0u8; 256];
            for syntax in [
                Syntax::Intel,
                Syntax::Gas,
                Syntax::Nasm,
                Syntax::Masm,
                Syntax::Fast,
            ] {
                acc += format_into(&i, syntax, &mut text).map_or(0, |s| s.len() as u64);
            }
            for f in formatters.iter_mut() {
                acc += f.format_bytes(&record, rest, &mut text).unwrap_or(0) as u64;
            }
        }
        #[cfg(feature = "encode")]
        {
            let mut out = [0u8; 16];
            acc += x86::encode(&i, i.ip, &mut out).unwrap_or(0) as u64;
        }
        #[cfg(feature = "info")]
        {
            acc += x86::analyze(&i, None).read as u64;
            acc += x86::op_info_for(&i).map_or(0, |o| o.code as u64);
        }
        at += record.len();
    }
    #[cfg(feature = "relocate")]
    {
        let code = CodeBlock {
            profile: p,
            bytes,
            ip: 0x1000,
            base: 0x2000,
        };
        acc += relocate_owned(&[code]).map_or(0, |(b, _)| b.len() as u64);
    }
    acc
}

#[cfg(feature = "a64")]
fn a64(bytes: &[u8]) -> u64 {
    use varcha::*;
    let p = arm::A64;
    let d = arm::CompactDecoder::new(p).unwrap();
    let mut acc = 0u64;
    for (k, w) in bytes.chunks_exact(4).enumerate() {
        let ip = 0x1000 + 4 * k as u64;
        let Ok(record) = d.decode_inst(w, ip, true) else {
            continue;
        };
        let i = record.to_instruction(p, w);
        acc += record.mnemonic().len() as u64 + i.operands.len() as u64;
        #[cfg(feature = "format")]
        {
            let mut text = [0u8; 256];
            acc += format_into(&i, Syntax::Default, &mut text).map_or(0, |s| s.len() as u64);
            let mut sink = Buffer::new(&mut text);
            let _ = arm::format_inst(&record, p, &mut sink);
            acc += sink.finish().map_or(0, |s| s.len() as u64);
        }
        #[cfg(feature = "encode")]
        {
            let mut out = [0u8; 4];
            acc += arm::encode(&i, ip, &mut out).unwrap_or(0) as u64;
        }
        #[cfg(feature = "info")]
        {
            acc += arm::audit::audit(&i).is_some() as u64;
        }
    }
    #[cfg(feature = "relocate")]
    {
        let code = CodeBlock {
            profile: p,
            bytes,
            ip: 0x1000,
            base: 0x2000,
        };
        acc += relocate_owned(&[code]).map_or(0, |(b, _)| b.len() as u64);
    }
    acc
}
