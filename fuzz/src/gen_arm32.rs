//! A32 and T32 (Thumb-16 / Thumb-32 / MVE / CDE / low-overhead loops) input generators.
use crate::rng::Rng;
use varcha::{Profile, State};

fn pick_reg16(rng: &mut Rng) -> u32 {
    if rng.chance(1, 2) {
        *rng.pick(&[0u32, 1, 2, 7, 8, 12, 13, 14, 15])
    } else {
        rng.below(16) as u32
    }
}

fn pick_cond(rng: &mut Rng) -> u32 {
    if rng.chance(1, 4) {
        *rng.pick(&[0u32, 1, 13, 14, 15])
    } else {
        rng.below(15) as u32
    }
}

fn perturb_bits(rng: &mut Rng, mut w: u32) -> u32 {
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
    w
}

fn pack_a32(rng: &mut Rng, w: u32, allow_truncate: bool) -> Vec<u8> {
    let b = w.to_le_bytes();
    if allow_truncate && rng.chance(1, 16) {
        let n = rng.range(1, 3);
        b[..n].to_vec()
    } else {
        b.to_vec()
    }
}

fn pack_t32_hw(w: u32) -> [u8; 4] {
    let hi = (w >> 16) as u16;
    let lo = w as u16;
    let a = hi.to_le_bytes();
    let b = lo.to_le_bytes();
    [a[0], a[1], b[0], b[1]]
}

fn pack_t32(rng: &mut Rng, bytes: Vec<u8>, allow_truncate: bool) -> Vec<u8> {
    if allow_truncate && bytes.len() >= 2 && rng.chance(1, 16) {
        let n = rng.range(1, bytes.len() - 1);
        bytes[..n].to_vec()
    } else {
        bytes
    }
}

pub fn a32_random(rng: &mut Rng) -> Vec<u8> {
    let w = rng.next_u32();
    pack_a32(rng, w, true)
}

pub fn a32_structured(rng: &mut Rng) -> Vec<u8> {
    let cond = pick_cond(rng) << 28;
    let r = rng.next_u32();
    let rn = pick_reg16(rng);
    let rd = pick_reg16(rng);
    let rm = pick_reg16(rng);
    let rs = pick_reg16(rng);
    let w = match rng.below(18) {
        // Data-processing immediate.
        0 => cond | (1 << 25) | ((r & 0x1f) << 20) | (rn << 16) | (rd << 12) | ((r >> 5) & 0xfff),
        // Data-processing register (imm shift).
        1 => cond | ((r & 0x1f) << 20) | (rn << 16) | (rd << 12) | (((r >> 5) & 0x7f) << 5) | rm,
        // Data-processing register-shifted register.
        2 => {
            cond | ((r & 0x1f) << 20)
                | (rn << 16)
                | (rd << 12)
                | (rs << 8)
                | (((r >> 5) & 3) << 5)
                | 0x10
                | rm
        }
        // Multiply / accumulate / long multiply / swap / exclusive.
        3 => cond | (r & 0x01f0_0000) | (rn << 16) | (rd << 12) | (rs << 8) | 0x90 | rm,
        // Media (parallel add/sub, pack, extend, sat, rev).
        4 => {
            let top = if rng.chance(1, 2) {
                0x0600_0000
            } else {
                0x0700_0000
            };
            cond | top | (r & 0x00f0_00f0) | (rn << 16) | (rd << 12) | (rs << 8) | rm
        }
        // Branch B / BL / unconditional BLX imm.
        5 => {
            if rng.chance(1, 4) {
                0xfa00_0000 | ((r & 1) << 24) | (r & 0x00ff_ffff)
            } else {
                cond | 0x0a00_0000 | ((r & 1) << 24) | (r & 0x00ff_ffff)
            }
        }
        // BX / BLX reg / BXJ.
        6 => {
            let kind = *rng.pick(&[0x012f_ff10u32, 0x012f_ff20, 0x012f_ff30]);
            cond | kind | rm
        }
        // Load/store single immediate.
        7 => cond | 0x0400_0000 | (r & 0x01f0_0fff) | (rn << 16) | (rd << 12),
        // Load/store single register.
        8 => cond | 0x0600_0000 | (r & 0x01f0_0fe0) | (rn << 16) | (rd << 12) | rm,
        // Load/store dual / halfword / signed.
        9 => {
            let sub = *rng.pick(&[0xb0u32, 0xd0, 0xf0]);
            cond | (r & 0x01f0_0f00) | (rn << 16) | (rd << 12) | sub | rm
        }
        // Load/store multiple (LDM / STM) including user-bank and exception-return.
        10 => cond | 0x0800_0000 | (r & 0x01f0_0000) | (rn << 16) | (r & 0xffff),
        // Unconditional SRS / RFE / CPS / SETEND / barriers / cache preload.
        11 => match rng.below(5) {
            0 => 0xf80d_0500 | (r & 0x01a0_001f),              // SRS
            1 => 0xf810_0a00 | (r & 0x01a0_0000) | (rn << 16), // RFE
            2 => 0xf100_0000 | (r & 0x000f_01ff),              // CPS / SETEND
            3 => 0xf57f_f000 | (*rng.pick(&[0x1fu32, 0x4f, 0x5f, 0x6f]) & 0xff), // CLREX/DSB/DMB/ISB
            _ => 0xf410_f000 | (r & 0x03e0_0fff) | (rn << 16),                   // PLD/PLI/hint
        },
        // Status (MRS / MSR reg / MSR imm / banked).
        12 => match rng.below(4) {
            0 => cond | 0x010f_0000 | ((r & 1) << 22) | (rd << 12),
            1 => cond | 0x0120_f000 | ((r & 1) << 22) | ((r & 0xf) << 16) | rm,
            2 => cond | 0x0320_f000 | ((r & 1) << 22) | (((r >> 4) & 0xf) << 16) | (r & 0xfff),
            _ => cond | 0x0100_0200 | ((r & 0x3) << 21) | (rn << 16) | (rd << 12) | (r & 0x10),
        },
        // Hints / SVC / HVC / SMC / BKPT / UDF / ERET.
        13 => match rng.below(6) {
            0 => cond | 0x0320_f000 | (r & 0xff), // NOP/YIELD/WFE/WFI/SEV/SEVL/DBG
            1 => cond | 0x0f00_0000 | (r & 0x00ff_ffff), // SVC
            2 => cond | 0x0140_0070 | ((r & 0xfff) << 8) | (r & 0xf), // HVC
            3 => cond | 0x0160_0070 | (r & 0xf),  // SMC
            4 => cond | 0x0120_0070 | ((r & 0xfff) << 8) | (r & 0xf), // BKPT
            _ => 0xe7f0_00f0 | ((r & 0xfff) << 8) | (r & 0xf), // UDF
        },
        // Coprocessor LDC/STC/MRRC/MCRR/CDP/MRC/MCR (cp 0..=15).
        14 => {
            let cp = if rng.chance(1, 2) {
                *rng.pick(&[10u32, 11, 14, 15])
            } else {
                rng.below(16) as u32
            };
            if rng.chance(1, 2) {
                cond | 0x0c00_0000 | (r & 0x01f0_00ff) | (rn << 16) | (rd << 12) | (cp << 8)
            } else {
                cond | 0x0e00_0000 | (r & 0x01f0_00ff) | (rn << 16) | (rd << 12) | (cp << 8)
            }
        }
        // VFP (cp10 / cp11).
        15 => {
            let cp = if rng.chance(1, 2) { 10u32 } else { 11u32 };
            let base = if rng.chance(1, 3) {
                0x0c00_0000
            } else {
                0x0e00_0000
            };
            let prefix = if rng.chance(1, 6) { 0xf000_0000 } else { cond };
            prefix | base | (r & 0x01f0_00ff) | (rn << 16) | (rd << 12) | (cp << 8)
        }
        // Advanced SIMD data-processing (0xf20..0xf3f).
        16 => 0xf200_0000 | (r & 0x01ff_ffff),
        // Advanced SIMD structure load/store (0xf40..0xf4f).
        _ => 0xf400_0000 | (r & 0x00ff_ffff),
    };
    let w = if rng.chance(1, 3) {
        perturb_bits(rng, w)
    } else {
        w
    };
    pack_a32(rng, w, true)
}

pub fn t32_random(rng: &mut Rng) -> Vec<u8> {
    let len = if rng.chance(3, 4) {
        *rng.pick(&[2usize, 4, 6])
    } else {
        rng.range(1, 8)
    };
    let mut out = vec![0u8; len];
    rng.fill(&mut out);
    out
}

fn t16_structured_hw(rng: &mut Rng) -> u16 {
    let r = rng.next_u32();
    let rd = rng.below(8) as u16;
    let rn = rng.below(8) as u16;
    let _rm = rng.below(8) as u16;
    match rng.below(18) {
        // Shift / add / sub / mov / cmp (0x0000..=0x3fff).
        0..=3 => (r as u16) & 0x3fff,
        // ALU data-processing (0x4000..=0x43ff).
        4 => 0x4000 | ((r as u16) & 0x03ff),
        // High-register / BX / BLX (0x4400..=0x47ff).
        5 => {
            0x4400
                | ((r as u16) & 0x0380)
                | ((pick_reg16(rng) as u16 & 0xf) << 3)
                | (pick_reg16(rng) as u16 & 0x7)
        }
        // Literal LDR (0x4800..=0x4fff).
        6 => 0x4800 | (rd << 8) | ((r as u16) & 0xff),
        // Load/store reg, imm, halfword, SP-relative (0x5000..=0x9fff).
        7..=9 => 0x5000 | ((r as u16) % 0x5000),
        // ADR / SP-relative ADD (0xa000..=0xafff).
        10 => 0xa000 | ((r as u16) & 0x0fff),
        // ADD/SUB SP, CBZ/CBNZ, SX/UX, REV*, SETEND, CPS, BKPT.
        11 => match rng.below(6) {
            0 => 0xb000 | ((r as u16) & 0x00ff),
            1 => 0xb100 | ((r as u16) & 0x0efe) | rd,
            2 => 0xb200 | ((r as u16) & 0x00c0) | (rn << 3) | rd,
            3 => 0xba00 | ((r as u16) & 0x00c0) | (rn << 3) | rd,
            4 => 0xb640 | ((r as u16) & 0x003f),
            _ => 0xbe00 | ((r as u16) & 0x00ff),
        },
        // PUSH / POP.
        12 => {
            0xb400 | (((r & 1) as u16) << 11) | (((r >> 1 & 1) as u16) << 8) | ((r as u16) & 0xff)
        }
        // IT (0xbf01..=0xbfff, nonzero mask nibble).
        13 => {
            let cond = pick_cond(rng) as u16;
            let mask = 1 + (rng.below(15) as u16);
            0xbf00 | (cond << 4) | mask
        }
        // Hints (0xbf00, 0xbf10..=0xbff0).
        14 => 0xbf00 | ((r as u16 & 0xf) << 4),
        // B.cond (0xd000..=0xddff).
        15 => 0xd000 | ((rng.below(14) as u16) << 8) | ((r as u16) & 0xff),
        // UDF (0xde__) / SVC (0xdf__).
        16 => {
            if rng.chance(1, 2) {
                0xde00 | ((r as u16) & 0xff)
            } else {
                0xdf00 | ((r as u16) & 0xff)
            }
        }
        // Unconditional B (0xe000..=0xe7ff).
        _ => 0xe000 | ((r as u16) & 0x07ff),
    }
}

fn t32_structured_word(rng: &mut Rng) -> u32 {
    let r = rng.next_u32();
    let rn = pick_reg16(rng);
    let rd = pick_reg16(rng);
    let rm = pick_reg16(rng);
    let rt = pick_reg16(rng);
    let w = match rng.below(16) {
        // LDM/STM/SRS/RFE/LDRD/STRD/LDREX/STREX/TBB/TBH (0xe800..=0xe9ff).
        0 => match rng.below(3) {
            0 => 0xe8d0_f000 | (rn << 16) | ((r & 1) << 4) | rm, // TBB / TBH
            1 => 0xe840_0000 | (r & 0x01b0_0000) | (rn << 16) | (rt << 12) | (r & 0xfff),
            _ => 0xe800_0000 | (r & 0x01ff_0000) | (r & 0xffff),
        },
        // Data-processing shifted register (0xea00..=0xebff).
        1 => 0xea00_0000 | (r & 0x01ff_7fff) | (rn << 16) | (rd << 8) | rm,
        // Data-processing modified immediate (0xf000..=0xf1ff, bit 15 of hw2 = 0).
        2 => 0xf000_0000 | (r & 0x05ff_7fff) | (rn << 16) | (rd << 8),
        // Data-processing plain immediate (0xf200..=0xf2ff, bit 15 of hw2 = 0).
        3 => 0xf200_0000 | (r & 0x05ff_7fff) | (rn << 16) | (rd << 8),
        // Branches & misc control (0xf000..=0xf7ff, bit 15 of hw2 = 1).
        4 => match rng.below(4) {
            0 => 0xf000_8000 | (r & 0x07ff_7fff), // B / B.cond / BL / BLX
            1 => 0xf3af_8000 | (r & 0x0000_0fff), // hints / NOP / WFI / ...
            2 => 0xf3bf_8f00 | (r & 0x0000_00ff), // CLREX/DSB/DMB/ISB
            _ => 0xf380_8000 | (r & 0x007f_0fff) | (rn << 16) | (rd << 8), // MRS / MSR
        },
        // Single data item (0xf800..=0xf9ff).
        5 => 0xf800_0000 | (r & 0x01ff_ffff) | (rn << 16) | (rt << 12),
        // Parallel/misc/multiply (0xfa00..=0xfbff).
        6 => 0xfa00_0000 | (r & 0x01ff_ffff) | (rn << 16) | (rd << 8) | rm,
        // Coprocessor / VFP (0xec00..=0xefff, 0xfc00..=0xffff).
        7 => {
            let prefix = if rng.chance(1, 2) {
                0xec00_0000
            } else {
                0xfc00_0000
            };
            let cp = *rng.pick(&[10u32, 11, 14, 15]);
            prefix | (r & 0x03ff_00ff) | (rn << 16) | (rd << 12) | (cp << 8)
        }
        // Advanced SIMD (0xef00..=0xefff, 0xff00..=0xffff).
        8 => {
            let prefix = if rng.chance(1, 2) {
                0xef00_0000
            } else {
                0xff00_0000
            };
            prefix | (r & 0x00ff_ffff)
        }
        // Armv8.1-M MVE VPST / VPNOT / VPT / VCTP.
        9 => match rng.below(5) {
            0 => {
                let m = (1 + rng.below(15)) as u32;
                0xfe31_0f4d | ((m & 8) << 19) | ((m & 7) << 13)
            }
            1 => 0xfe31_0f4d, // VPNOT
            2 => 0xfe31_0f01 | ((rng.below(16) as u32) << 12),
            3 => 0xf000_e801 | (r & 0x003f_07fe), // VCTP region
            _ => {
                let code = *rng.pick(&[
                    0xfe01_0f00u32,
                    0xfe11_0f00,
                    0xfe21_0f00,
                    0xee31_0f00,
                    0xfe31_0f00,
                ]);
                code | (r & 0x000e_f0ff)
            }
        },
        // Armv8.1-M MVE general vector space.
        10 => {
            let top = *rng.pick(&[0xee00_0000u32, 0xef00_0000, 0xfe00_0000, 0xff00_0000]);
            top | (r & 0x00ff_ffff)
        }
        // CDE (cp 0..=7).
        11 => {
            let cp = rng.below(8) as u32;
            let base = *rng.pick(&[
                0xee00_0000u32,
                0xee40_0000,
                0xee80_0000,
                0xec20_0000,
                0xec30_0000,
                0xec80_0000,
            ]);
            base | (r & 0x003f_f0ff) | (cp << 8)
        }
        // Low-overhead loops (WLS / DLS / LE / WLSTP / DLSTP / LETP / LCTP / BF*).
        12 => {
            let base = *rng.pick(&[
                0xf040_c001u32,
                0xf040_e001,
                0xf00f_c001,
                0xf02f_c001,
                0xf000_c001,
                0xf010_c001,
                0xf020_c001,
                0xf030_c001,
                0xf000_e001,
                0xf010_e001,
                0xf020_e001,
                0xf030_e001,
                0xf01f_c001,
                0xf00f_e001,
                0xf0c0_e001,
                0xf0e0_e001,
                0xf080_c001,
                0xf0f0_e001,
                0xf080_e001,
            ]);
            base | (r & 0x000f_1ffe)
        }
        // Raw 0xfe__ / 0xff__ / 0xee__ / 0xef__.
        13..=14 => {
            let top = *rng.pick(&[0xee00_0000u32, 0xef00_0000, 0xfe00_0000, 0xff00_0000]);
            top | (r & 0x00ff_ffff)
        }
        // Arbitrary wide encoding (>= 0xe800 first halfword).
        _ => 0xe800_0000 | (r % 0x1800_0000),
    };
    if rng.chance(1, 3) {
        let p = perturb_bits(rng, w);
        if (p >> 16) >= 0xe800 { p } else { w }
    } else {
        w
    }
}

pub fn t32_structured(rng: &mut Rng) -> Vec<u8> {
    let bytes = if rng.chance(1, 2) {
        t16_structured_hw(rng).to_le_bytes().to_vec()
    } else {
        pack_t32_hw(t32_structured_word(rng)).to_vec()
    };
    pack_t32(rng, bytes, true)
}

/// Build a T32 stream advancing `State` (`ITSTATE` / `VPTSTATE`) so `IT` and
/// `VPST`/`VPT` blocks are followed by predicated 16-bit and 32-bit instructions.
pub fn t32_sequence(profile: Profile, rng: &mut Rng, random_only: bool) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut state = State::default();
    let want = rng.range(2, 10);
    let mut tries = 0;
    let mut count = 0;
    while count < want && tries < 4 * want {
        tries += 1;
        let cand = if random_only {
            t32_random(rng)
        } else if state == State::default() && rng.chance(1, 5) {
            // Seed an IT block or VPST block directly.
            if rng.chance(1, 2) {
                let cond = (rng.below(14) as u16) << 4;
                let mask = 1 + (rng.below(15) as u16);
                (0xbf00 | cond | mask).to_le_bytes().to_vec()
            } else {
                let m = (1 + rng.below(15)) as u32;
                pack_t32_hw(0xfe31_0f4d | ((m & 8) << 19) | ((m & 7) << 13)).to_vec()
            }
        } else if rng.chance(1, 3) {
            t32_random(rng)
        } else {
            t32_structured(rng)
        };
        let ip = (buf.len() as u64) & !1;
        match varcha::step(profile, &cand, ip, state, true) {
            Ok((i, next)) => {
                buf.extend_from_slice(i.bytes);
                state = next;
                count += 1;
            }
            Err(_) if rng.chance(1, 5) => {
                let n = rng.range(1, cand.len().min(4));
                buf.extend_from_slice(&cand[..n]);
                break;
            }
            Err(_) => {}
        }
    }
    if rng.chance(1, 4) {
        let tail = if random_only {
            t32_random(rng)
        } else {
            t32_structured(rng)
        };
        let n = rng.range(1, tail.len().min(3));
        buf.extend_from_slice(&tail[..n]);
    }
    buf
}

pub fn a32_sequence(profile: Profile, rng: &mut Rng, random_only: bool) -> Vec<u8> {
    let mut buf = Vec::new();
    let want = rng.range(2, 10);
    let mut tries = 0;
    let mut count = 0;
    while count < want && tries < 4 * want {
        tries += 1;
        let cand = if random_only || rng.chance(1, 3) {
            a32_random(rng)
        } else {
            a32_structured(rng)
        };
        let ip = buf.len() as u64;
        match varcha::step(profile, &cand, ip, State::default(), true) {
            Ok((i, _)) => {
                buf.extend_from_slice(i.bytes);
                count += 1;
            }
            Err(_) if rng.chance(1, 5) => {
                let n = rng.range(1, cand.len());
                buf.extend_from_slice(&cand[..n]);
                break;
            }
            Err(_) => {}
        }
    }
    if rng.chance(1, 4) {
        let tail = a32_random(rng);
        let n = rng.range(1, tail.len().min(3));
        buf.extend_from_slice(&tail[..n]);
    }
    buf
}
