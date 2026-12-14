//! A64 input generators: uniform words, structured words per top-level
//! encoding group (Arm ARM DDI 0487, C4.1 "A64 instruction set encoding",
//! op0 = bits 28:25) and mutation of compiler-produced words.
use crate::rng::Rng;
use std::path::Path;

/// Top-level A64 groups selected by op0 (bits 28:25) and, for SME and the
/// reserved space, bit 31.
#[derive(Clone, Copy, Debug)]
pub enum Group {
    Reserved,
    Sme,
    Sve,
    DataImmediate,
    BranchSystem,
    LoadStore,
    DataRegister,
    SimdFp,
    Unallocated,
}

pub const GROUPS: [Group; 9] = [
    Group::Reserved,
    Group::Sme,
    Group::Sve,
    Group::DataImmediate,
    Group::BranchSystem,
    Group::LoadStore,
    Group::DataRegister,
    Group::SimdFp,
    Group::Unallocated,
];

impl Group {
    /// Force the selector bits of `w` into this group.
    fn apply(self, rng: &mut Rng, w: u32) -> u32 {
        let op0 = |w: u32, v: u32| (w & !(0xf << 25)) | (v << 25);
        match self {
            Group::Reserved => op0(w, 0) & !(1 << 31),
            Group::Sme => op0(w, 0) | (1 << 31),
            Group::Sve => op0(w, 0b0010),
            Group::DataImmediate => op0(w, 0b1000 | (rng.next_u32() & 1)),
            Group::BranchSystem => op0(w, 0b1010 | (rng.next_u32() & 1)),
            // x1x0
            Group::LoadStore => op0(
                w,
                0b0100 | ((rng.next_u32() & 1) << 3) | ((rng.next_u32() & 1) << 1),
            ),
            // x101
            Group::DataRegister => op0(w, 0b0101 | ((rng.next_u32() & 1) << 3)),
            // x111
            Group::SimdFp => op0(w, 0b0111 | ((rng.next_u32() & 1) << 3)),
            Group::Unallocated => op0(w, *rng.pick(&[0b0001u32, 0b0011])),
        }
    }
}

/// Uniform 32-bit words.
pub fn random(rng: &mut Rng) -> u32 {
    rng.next_u32()
}

/// A random word inside a chosen group, with register and immediate fields
/// biased towards boundary values (register 31, all-zero and all-one fields).
pub fn structured(rng: &mut Rng) -> (u32, Group) {
    let g = *rng.pick(&GROUPS);
    let mut w = rng.next_u32();
    // Register fields Rd/Rt (4:0), Rn (9:5), Rt2/Ra (14:10), Rm (20:16).
    for shift in [0u32, 5, 10, 16] {
        if rng.chance(1, 4) {
            let v = *rng.pick(&[0u32, 31, 30, 1, 16]);
            w = (w & !(31 << shift)) | (v << shift);
        }
    }
    // Clear or fill a random contiguous field below the selector.
    if rng.chance(1, 3) {
        let lo = rng.below(24) as u32;
        let width = 1 + rng.below(6) as u32;
        let mask = ((1u32 << width) - 1) << lo;
        w = if rng.chance(1, 2) {
            w & !mask
        } else {
            w | mask
        };
    }
    (g.apply(rng, w), g)
}

/// Words of compiler streams (little-endian, four bytes each).
#[derive(Default)]
pub struct Words {
    pub words: Vec<u32>,
    pub sources: Vec<String>,
}

impl Words {
    pub fn load(paths: &[&Path]) -> Result<Self, String> {
        let mut w = Self::default();
        for p in paths {
            let d = std::fs::read(p).map_err(|e| format!("{}: {e}", p.display()))?;
            if d.len() % 4 != 0 {
                return Err(format!("{}: not a whole number of words", p.display()));
            }
            w.words.extend(
                d.chunks_exact(4)
                    .map(|c| u32::from_le_bytes(c.try_into().unwrap())),
            );
            w.sources.push(p.display().to_string());
        }
        if w.words.is_empty() {
            return Err("no A64 corpus words".into());
        }
        Ok(w)
    }
}

/// Mutate a compiler word: flip bits, replace a register or immediate
/// field, or splice the high half of another word.
pub fn corpus(rng: &mut Rng, words: &Words) -> u32 {
    let mut w = *rng.pick(&words.words);
    let edits = if rng.chance(1, 8) { 0 } else { rng.range(1, 3) };
    for _ in 0..edits {
        match rng.below(5) {
            0 | 1 => w ^= 1 << rng.below(32),
            2 => {
                let shift = *rng.pick(&[0u32, 5, 10, 16]);
                w = (w & !(31 << shift)) | (rng.next_u32() & 31) << shift;
            }
            3 => {
                let other = *rng.pick(&words.words);
                let cut = 8 + rng.below(16) as u32;
                let mask = (1u32 << cut) - 1;
                w = (w & mask) | (other & !mask);
            }
            _ => {
                let lo = rng.below(28) as u32;
                let width = 1 + rng.below(4) as u32;
                let mask = ((1u32 << width) - 1) << lo;
                w ^= mask;
            }
        }
    }
    w
}
