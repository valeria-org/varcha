//! Same retained summary loop for the linked size and prologue measurements.
use std::hint::black_box;

#[inline(never)]
fn scan(bytes: &[u8]) -> u64 {
    #[cfg(compact)]
    let decoder = engine::CompactDecoder::new(engine::DEFAULT).unwrap();
    let mut pos = 0;
    let mut digest = 0;
    while pos < bytes.len() {
        #[cfg(compact)]
        let summary = decoder
            .summary_at(&bytes[pos..], pos as u64, pos, true)
            .unwrap();
        #[cfg(not(compact))]
        let summary = {
            let item = engine::decode(
                engine::DEFAULT,
                &bytes[pos..],
                pos as u64,
                varcha_core::State::default(),
                true,
            )
            .unwrap()
            .0;
            varcha_core::Summary::from_instruction(&item, pos)
        };
        black_box(&summary);
        pos += summary.len;
        digest += u64::from(summary.code) + pos as u64;
    }
    digest
}

fn main() {
    black_box(scan(black_box(&[0x60, 0xab, 0x5f, 0x57, 0x7f])));
}
