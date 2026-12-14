//! Shared pieces of the gate C5 benchmark: the stream set, the decoding
//! profile, the run-time LLVM-C disassembler and digests.
use std::path::Path;
use varcha_arm::{A64, CompactDecoder};
use varcha_core::{Profile, State};

pub mod capstone;
pub mod dl;
pub mod llvm;

/// Every non-Apple A64 option and extension, the profile of the typed
/// inventory. fARM64 accepts every feature and LLVM runs with `+all`.
pub const FULL: Profile = A64
    .with_options(0xffff_1fff_fcff_ffc8)
    .with_extensions(0x7fff_c03f_ffff_ffff);

/// Address of the first word of every stream.
pub const BASE: u64 = 0x10_0000;

/// Streams by file stem, in report order. `.bin` streams must be accepted
/// by every engine. `.raw` candidates drop words that any engine rejects.
pub const NAMES: [&str; 10] = [
    "backend", "isolated", "mixed", "simd", "sve", "sme", "inv-base", "inv-simd", "inv-sve",
    "inv-sme",
];

pub struct Stream {
    pub name: String,
    pub bytes: Vec<u8>,
    /// Candidate words dropped because an engine rejected them:
    /// Varcha, fARM64 and LLVM.
    pub dropped: [usize; 3],
}

impl Stream {
    pub fn words(&self) -> usize {
        self.bytes.len() / 4
    }
}

/// Load the streams present in `dir`, optionally only those in `only`.
pub fn load(dir: &Path, only: Option<&str>, llvm: &llvm::Disasm) -> Vec<Stream> {
    let mut out = Vec::new();
    for name in NAMES {
        if only.is_some_and(|o| !o.split(',').any(|x| x == name)) {
            continue;
        }
        if let Ok(bytes) = std::fs::read(dir.join(format!("{name}.bin"))) {
            assert!(bytes.len() % 4 == 0, "{name}.bin is not whole words");
            out.push(Stream {
                name: name.into(),
                bytes,
                dropped: [0; 3],
            });
        } else if let Ok(raw) = std::fs::read(dir.join(format!("{name}.raw"))) {
            assert!(raw.len() % 4 == 0, "{name}.raw is not whole words");
            let (bytes, dropped) = accepted(&raw, llvm);
            out.push(Stream {
                name: name.into(),
                bytes,
                dropped,
            });
        }
    }
    out
}

/// Keep the words that all three engines decode at their stream position.
fn accepted(raw: &[u8], llvm: &llvm::Disasm) -> (Vec<u8>, [usize; 3]) {
    let d = CompactDecoder::new(FULL).unwrap();
    let mut kept = Vec::with_capacity(raw.len());
    let mut dropped = [0; 3];
    let mut text = [0u8; 256];
    for word in raw.as_chunks::<4>().0 {
        let ip = BASE + kept.len() as u64;
        let varcha = d.read(word, ip, State::default(), true).is_ok();
        let farm = !fARM64::Decoder::new(word, ip, fARM64::DecoderOptions::NONE)
            .decode()
            .is_invalid();
        let llvm = llvm.disassemble(word, ip, &mut text) == 4;
        for (n, ok) in [varcha, farm, llvm].into_iter().enumerate() {
            dropped[n] += usize::from(!ok);
        }
        if varcha && farm && llvm {
            kept.extend_from_slice(word);
        }
    }
    (kept, dropped)
}

/// SHA-256 of `data`, as lowercase hex.
pub fn sha256(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&((data.len() as u64) * 8).to_be_bytes());
    for block in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (t, c) in block.as_chunks::<4>().0.iter().enumerate() {
            w[t] = u32::from_be_bytes([c[0], c[1], c[2], c[3]]);
        }
        for t in 16..64 {
            let s0 = w[t - 15].rotate_right(7) ^ w[t - 15].rotate_right(18) ^ (w[t - 15] >> 3);
            let s1 = w[t - 2].rotate_right(17) ^ w[t - 2].rotate_right(19) ^ (w[t - 2] >> 10);
            w[t] = w[t - 16]
                .wrapping_add(s0)
                .wrapping_add(w[t - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for t in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[t])
                .wrapping_add(w[t]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (x, y) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *x = x.wrapping_add(y);
        }
    }
    h.iter().map(|x| format!("{x:08x}")).collect()
}

/// 64-bit FNV-1a, for per-case digests.
#[derive(Clone, Copy)]
pub struct Fnv(pub u64);
impl Default for Fnv {
    fn default() -> Self {
        Self(0xcbf2_9ce4_8422_2325)
    }
}
impl Fnv {
    pub fn add(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = (self.0 ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3);
        }
        // Separate consecutive fields.
        self.0 = (self.0 ^ 0xff).wrapping_mul(0x0000_0100_0000_01b3);
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn sha256_vectors() {
        assert_eq!(
            super::sha256(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            super::sha256(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
