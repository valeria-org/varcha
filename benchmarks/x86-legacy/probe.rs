//! Compare linked decoder clients and their compiler-reported prologues.
use std::hint::black_box;
#[inline(never)]
fn scan(code: &[u8], bits: u32) -> u64 {
    let mut sum = 0u64;
    #[cfg(iced)]
    {
        let mut d = engine::Decoder::new(bits, code, engine::DecoderOptions::NONE);
        while d.can_decode() {
            let i = d.decode();
            assert!(!i.is_invalid());
            black_box(&i);
            sum += i.code() as u64 ^ d.position() as u64;
        }
    }
    #[cfg(not(iced))]
    {
        let p = varcha_core::Profile {
            mode: bits,
            ..engine::DEFAULT
        };
        #[cfg(not(frozen))]
        let d = engine::CompactDecoder::new(p).unwrap();
        let mut pos = 0;
        while pos < code.len() {
            #[cfg(frozen)]
            let i = engine::decode_summary(p, &code[pos..], pos as u64, pos, true).unwrap();
            #[cfg(not(frozen))]
            let i = d.summary_at(&code[pos..], pos as u64, pos, true).unwrap();
            assert!(i.available);
            black_box(&i);
            pos += i.len;
            sum += u64::from(i.code) ^ pos as u64;
        }
    }
    sum
}

fn main() {
    black_box(scan(black_box(&[0x40, 0x33, 0xc0, 0xc3]), black_box(16)));
}
