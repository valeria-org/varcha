//! x86 input generators: uniform bytes, structured encodings and mutation
//! of pinned compiler streams.
use crate::rng::Rng;
use std::path::Path;

pub const LEGACY_PREFIXES: [u8; 11] = [
    0xf0, 0xf2, 0xf3, 0x2e, 0x36, 0x3e, 0x26, 0x64, 0x65, 0x66, 0x67,
];

/// Documented AMD 3DNow! suffix opcodes (AMD 3DNow! Technology Manual,
/// 21928, and the 3DNow! extensions in 22466).
pub const D3NOW_SUFFIXES: [u8; 26] = [
    0x0c, 0x0d, 0x1c, 0x1d, 0x8a, 0x8e, 0x90, 0x94, 0x96, 0x97, 0x9a, 0x9e, 0xa0, 0xa4, 0xa6,
    0xa7, 0xaa, 0xae, 0xb0, 0xb4, 0xb6, 0xb7, 0xbb, 0xbf, 0x86, 0x87,
];

/// One pinned stream: bytes plus the start offset of every instruction.
pub struct Stream {
    #[allow(dead_code)]
    pub name: String,
    pub bytes: Vec<u8>,
    pub starts: Vec<u32>,
}

#[derive(Default)]
pub struct Corpus {
    pub streams: Vec<Stream>,
}

impl Corpus {
    /// Load every `NAME.bin` with a sibling `NAME.widths` (one length byte
    /// per instruction) from `dir`.
    pub fn load_x86(dir: &Path) -> Result<Self, String> {
        let mut streams = Vec::new();
        let mut entries: Vec<_> = std::fs::read_dir(dir)
            .map_err(|e| format!("{}: {e}", dir.display()))?
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|x| x == "bin"))
            .collect();
        entries.sort();
        for bin in entries {
            let widths = bin.with_extension("widths");
            let Ok(w) = std::fs::read(&widths) else {
                continue;
            };
            let bytes = std::fs::read(&bin).map_err(|e| e.to_string())?;
            let mut starts = Vec::with_capacity(w.len());
            let mut at = 0u32;
            for &n in &w {
                starts.push(at);
                at += u32::from(n);
            }
            if at as usize != bytes.len() {
                return Err(format!("{}: widths do not cover the stream", bin.display()));
            }
            streams.push(Stream {
                name: bin.file_stem().unwrap().to_string_lossy().into(),
                bytes,
                starts,
            });
        }
        if streams.is_empty() {
            return Err(format!("no .bin/.widths pairs in {}", dir.display()));
        }
        Ok(Self { streams })
    }

}

/// Uniformly random bytes. Mostly long enough for any instruction; one
/// case in eight is short to exercise truncation.
pub fn random(rng: &mut Rng) -> Vec<u8> {
    let len = if rng.chance(1, 8) {
        rng.range(1, 6)
    } else {
        rng.range(15, 20)
    };
    let mut v = vec![0; len];
    rng.fill(&mut v);
    v
}

fn address_bits(mode: u32, prefixes: &[u8]) -> u32 {
    let flip = prefixes.contains(&0x67);
    match (mode, flip) {
        (64, false) => 64,
        (64, true) => 32,
        (32, false) => 32,
        (32, true) => 16,
        (_, false) => 16,
        (_, true) => 32,
    }
}

/// ModRM, SIB and displacement sized for the address width, then an
/// immediate of random width.
fn modrm_tail(v: &mut Vec<u8>, rng: &mut Rng, addr: u32, imm: bool) {
    let modrm = if rng.chance(1, 3) {
        0xc0 | rng.byte()
    } else {
        rng.byte()
    };
    v.push(modrm);
    let md = modrm >> 6;
    let rm = modrm & 7;
    let disp = if md == 3 {
        0
    } else if addr == 16 {
        match (md, rm) {
            (0, 6) => 2,
            (0, _) => 0,
            (1, _) => 1,
            _ => 2,
        }
    } else {
        let mut d = match md {
            1 => 1,
            2 => 4,
            _ => 0,
        };
        if rm == 4 {
            let sib = rng.byte();
            v.push(sib);
            if md == 0 && sib & 7 == 5 {
                d = 4;
            }
        } else if md == 0 && rm == 5 {
            d = 4;
        }
        d
    };
    for _ in 0..disp {
        v.push(rng.byte());
    }
    if imm {
        let n = *rng.pick(&[0usize, 1, 1, 1, 2, 4, 4, 8]);
        for _ in 0..n {
            v.push(rng.byte());
        }
    }
}

fn prefixes(rng: &mut Rng) -> Vec<u8> {
    let n = match rng.below(100) {
        0..=39 => 0,
        40..=69 => 1,
        70..=84 => 2,
        85..=94 => rng.range(3, 5),
        _ => rng.range(6, 14),
    };
    let mut p = Vec::with_capacity(n);
    for _ in 0..n {
        if !p.is_empty() && rng.chance(1, 4) {
            // Repeat an earlier prefix (redundant or conflicting groups).
            let prev = *rng.pick(&p);
            p.push(prev);
        } else {
            p.push(*rng.pick(&LEGACY_PREFIXES));
        }
    }
    p
}

/// Structured x86 encodings. Legacy prefixes (including repeated,
/// conflicting and illegal LOCK/REP/segment/66/67), REX, REX2, VEX2/VEX3,
/// EVEX (maps 0-7, including APX map 4, FP16 maps 5/6 and the APX
/// extended-register bits), XOP, 3DNow! and legacy maps 0/0F/0F38/0F3A.
pub fn structured(rng: &mut Rng, mode: u32) -> Vec<u8> {
    let mut v = prefixes(rng);
    let addr = address_bits(mode, &v);
    let long = mode == 64;
    let kind = rng.below(100);
    match kind {
        // Legacy maps with optional REX.
        0..=34 => {
            if long && rng.chance(1, 3) {
                v.push(0x40 | (rng.byte() & 15));
                if rng.chance(1, 12) {
                    // A legacy prefix after REX cancels it.
                    v.push(*rng.pick(&LEGACY_PREFIXES));
                }
            }
            match rng.below(100) {
                0..=44 => {}
                45..=74 => v.push(0x0f),
                75..=86 => v.extend([0x0f, 0x38]),
                _ => v.extend([0x0f, 0x3a]),
            }
            v.push(rng.byte());
            modrm_tail(&mut v, rng, addr, true);
        }
        // REX2 (APX): D5 then the payload byte. M0 selects map 0 or 0F.
        35..=44 => {
            if long || rng.chance(1, 4) {
                v.push(0xd5);
                v.push(rng.byte());
            } else {
                v.push(0x0f);
            }
            v.push(rng.byte());
            modrm_tail(&mut v, rng, addr, true);
        }
        // VEX2 and VEX3.
        45..=56 => {
            let legacy_safe = !long && rng.chance(4, 5);
            if rng.chance(1, 3) {
                v.push(0xc5);
                let mut b = rng.byte();
                if legacy_safe {
                    b |= 0xc0;
                }
                v.push(b);
            } else {
                v.push(0xc4);
                let mut b1 = rng.byte();
                if rng.chance(4, 5) {
                    b1 = (b1 & 0xe0) | *rng.pick(&[1u8, 2, 3, 1, 2, 3, 4, 5, 6, 7]);
                }
                if legacy_safe {
                    b1 |= 0xc0;
                }
                v.push(b1);
                v.push(rng.byte());
            }
            v.push(rng.byte());
            modrm_tail(&mut v, rng, addr, true);
        }
        // EVEX, including APX extended EVEX and maps 4, 5 and 6.
        57..=81 => {
            v.push(0x62);
            let map = *rng.pick(&[1u8, 1, 2, 2, 3, 3, 4, 4, 5, 6, 0, 7]);
            let mut p0 = (rng.byte() & 0xf0) | map;
            if rng.chance(1, 4) {
                p0 |= 0x08; // APX B4 (reserved zero before APX)
            }
            if !long && rng.chance(4, 5) {
                p0 |= 0xc0;
            }
            v.push(p0);
            let mut p1 = rng.byte();
            if rng.chance(3, 4) {
                p1 |= 0x04; // U / X4 complement
            }
            v.push(p1);
            v.push(rng.byte());
            v.push(rng.byte());
            modrm_tail(&mut v, rng, addr, false);
            if rng.chance(1, 2) {
                v.push(rng.byte());
            }
        }
        // XOP (AMD): 8F with map 8, 9 or 0A.
        82..=88 => {
            v.push(0x8f);
            let mut b1 = rng.byte();
            if rng.chance(9, 10) {
                b1 = (b1 & 0xe0) | *rng.pick(&[8u8, 9, 10]);
            }
            v.push(b1);
            v.push(rng.byte());
            v.push(rng.byte());
            modrm_tail(&mut v, rng, addr, true);
        }
        // 3DNow!: 0F 0F ModRM [SIB] [disp] suffix.
        89..=93 => {
            v.extend([0x0f, 0x0f]);
            modrm_tail(&mut v, rng, addr, false);
            v.push(if rng.chance(4, 5) {
                *rng.pick(&D3NOW_SUFFIXES)
            } else {
                rng.byte()
            });
        }
        // Prefix soup with REX in the middle and a short opcode.
        _ => {
            for _ in 0..rng.range(1, 6) {
                if long && rng.chance(1, 3) {
                    v.push(0x40 | (rng.byte() & 15));
                } else {
                    v.push(*rng.pick(&LEGACY_PREFIXES));
                }
            }
            v.push(*rng.pick(&[0x90u8, 0xa4, 0xa5, 0xaa, 0xab, 0x0f, 0x8d, 0x01, 0xc3, 0xe8]));
            modrm_tail(&mut v, rng, addr, true);
        }
    }
    finish(rng, v)
}

/// Pad with random bytes so length is decided by the decoder, except for
/// one case in ten, which is truncated at a random point instead.
fn finish(rng: &mut Rng, mut v: Vec<u8>) -> Vec<u8> {
    if rng.chance(1, 10) && v.len() > 1 {
        v.truncate(rng.range(1, v.len() - 1));
        return v;
    }
    let target = v.len().max(15) + rng.range(0, 4);
    while v.len() < target {
        v.push(rng.byte());
    }
    v
}

/// Mutate one instruction from a pinned stream and keep the original
/// following bytes as a realistic tail.
pub fn corpus(rng: &mut Rng, corpus: &Corpus, mode: u32) -> Vec<u8> {
    let s = rng.pick(&corpus.streams);
    let i = rng.below(s.starts.len() as u64) as usize;
    let start = s.starts[i] as usize;
    let end = s
        .starts
        .get(i + 1)
        .map_or(s.bytes.len(), |&e| e as usize);
    let mut v = s.bytes[start..end].to_vec();
    let edits = if rng.chance(1, 8) { 0 } else { rng.range(1, 3) };
    for _ in 0..edits {
        mutate(rng, &mut v, mode);
    }
    let tail_end = (end + 15).min(s.bytes.len());
    v.extend_from_slice(&s.bytes[end..tail_end]);
    if v.is_empty() {
        v.push(rng.byte());
    }
    v
}

fn mutate(rng: &mut Rng, v: &mut Vec<u8>, mode: u32) {
    if v.is_empty() {
        v.push(rng.byte());
        return;
    }
    let at = rng.below(v.len() as u64) as usize;
    match rng.below(9) {
        0 | 1 => v[at] ^= 1 << rng.below(8),
        2 => v[at] = rng.byte(),
        3 => v.insert(0, *rng.pick(&LEGACY_PREFIXES)),
        4 => {
            let p = if mode == 64 && rng.chance(1, 2) {
                0x40 | (rng.byte() & 15)
            } else {
                *rng.pick(&LEGACY_PREFIXES)
            };
            v.insert(at, p);
        }
        5 => v.insert(at, rng.byte()),
        6 if v.len() > 1 => {
            v.remove(at);
        }
        7 => {
            let b = v[at];
            v.insert(at, b);
        }
        _ => v.truncate(at.max(1)),
    }
}

