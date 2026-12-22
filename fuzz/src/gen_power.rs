//! Power (PPC32/PPC64/VMX/VSX/POWER8/POWER9/POWER10 prefixed/MMA, VLE) generators.
use crate::rng::Rng;
use varcha::{Profile, State, power};

fn push_word(buf: &mut Vec<u8>, p: Profile, w: u32) {
    if p.options & power::LITTLE_ENDIAN != 0 {
        buf.extend_from_slice(&w.to_le_bytes());
    } else {
        buf.extend_from_slice(&w.to_be_bytes());
    }
}

fn pick_reg(rng: &mut Rng) -> u32 {
    if rng.chance(1, 3) {
        *rng.pick(&[0u32, 1, 2, 3, 4, 5, 11, 12, 13, 30, 31])
    } else {
        rng.below(32) as u32
    }
}

pub fn random(rng: &mut Rng, p: Profile) -> Vec<u8> {
    let vle = p.options & power::VLE != 0;
    let p10 = p.options & power::POWER10 != 0;
    match rng.below(10) {
        0 => {
            let max = if p10 { 7 } else { 3 };
            let len = rng.range(0, max);
            let mut b = vec![0u8; len];
            rng.fill(&mut b);
            b
        }
        1..=3 if vle => {
            let mut b = vec![0u8; 2];
            rng.fill(&mut b);
            b
        }
        1..=3 if p10 => {
            let mut b = vec![0u8; 8];
            rng.fill(&mut b);
            b
        }
        _ => {
            let mut b = vec![0u8; 4];
            rng.fill(&mut b);
            b
        }
    }
}

pub fn structured(rng: &mut Rng, p: Profile) -> Vec<u8> {
    if p.options & power::VLE != 0 {
        vle_structured(rng)
    } else {
        classic_structured(rng, p)
    }
}

fn vle_structured(rng: &mut Rng) -> Vec<u8> {
    let mut out = Vec::with_capacity(4);
    let rx = rng.below(16) as u32;
    let ry = rng.below(16) as u32;
    let r32 = pick_reg(rng);
    let ra = pick_reg(rng);
    match rng.below(12) {
        // Short (16-bit) VLE forms (ensure h & 0x9000 != 0x1000).
        0..=4 => {
            let mut h = match rng.below(6) {
                0 => *rng.pick(&[
                    0x0000u16, 0x0001, 0x0002, 0x0004, 0x0005, 0x0006, 0x0007, 0x0008, 0x0009,
                    0x000a, 0x000b, 0x000c, 0x4400, 0x4600,
                ]),
                1 => 0xe000 | ((rng.below(8) as u16) << 8) | (rng.next_u32() as u16 & 0xff), // se_bc
                2 => (if rng.chance(1, 2) { 0xe800u16 } else { 0xe900 }) | (rng.next_u32() as u16 & 0xff), // se_b/se_bl
                3 => (*rng.pick(&[0x0100u16, 0x0200, 0x0300, 0x0400, 0x0500, 0x0600, 0x0700, 0x0c00, 0x0d00, 0x0e00, 0x0f00])) | ((ry as u16) << 4) | rx as u16,
                4 => (rng.below(16) as u16) << 12 | (rng.next_u32() as u16 & 0x0fff),
                _ => {
                    let top = *rng.pick(&[0x2u16, 0x4, 0x6, 0x8, 0x9, 0xa, 0xb, 0xc, 0xd, 0xe, 0xf]);
                    (top << 12) | (rng.next_u32() as u16 & 0x0fff)
                }
            };
            if h & 0x9000 == 0x1000 {
                h ^= 0x1000;
            }
            out.extend_from_slice(&h.to_be_bytes());
        }
        // Long (32-bit) VLE forms (top hex digit 1, 3, 5, or 7).
        5..=10 => {
            let w = match rng.below(6) {
                0 => {
                    let lk = rng.below(2) as u32;
                    0x7800_0000 | (rng.next_u32() & 0x01ff_fffe) | lk // e_b / e_bl
                }
                1 => {
                    let lk = rng.below(2) as u32;
                    let bo = rng.below(4) as u32;
                    let bi = rng.below(16) as u32;
                    0x7a00_0000 | (bo << 20) | (bi << 16) | (rng.next_u32() & 0xfffe) | lk // e_bc / e_bcl
                }
                2 => {
                    // e200z7 volatile context transfers and e_lmw/e_stmw/e_sc.
                    let grp = *rng.pick(&[0u32, 1, 4, 5, 6, 7]);
                    let st = rng.below(2) as u32;
                    0x1800_1000 | (grp << 21) | (ra << 16) | (st << 8) | (rng.next_u32() & 0xff)
                }
                3 => {
                    // e_add16i / e_li / e_ori / e_cmpi / e_rlwinm / e_cr*.
                    let op = *rng.pick(&[0x1cu32, 0x18, 0x70, 0x74, 0x7c]);
                    (op << 24) | (r32 << 21) | (ra << 16) | (rng.next_u32() & 0xffff)
                }
                4 => {
                    // SCI8 forms (primary 6 -> 0x1800_0000..).
                    0x1800_0000 | (r32 << 21) | (ra << 16) | (rng.next_u32() & 0xffff)
                }
                _ => {
                    let top = *rng.pick(&[1u32, 3, 5, 7]);
                    (top << 28) | (rng.next_u32() & 0x0fff_ffff)
                }
            };
            out.extend_from_slice(&w.to_be_bytes());
        }
        // Intentionally truncated 32-bit VLE first halfword.
        _ => {
            let top = *rng.pick(&[1u16, 3, 5, 7]);
            let h = (top << 12) | (rng.next_u32() as u16 & 0x0fff);
            out.extend_from_slice(&h.to_be_bytes());
        }
    }
    out
}

fn classic_structured(rng: &mut Rng, p: Profile) -> Vec<u8> {
    let mut out = Vec::with_capacity(8);
    let p10 = p.options & power::POWER10 != 0;
    let wide = p.mode == 64;
    let rt = pick_reg(rng);
    let ra = pick_reg(rng);
    let rb = pick_reg(rng);
    let imm16 = rng.next_u32() & 0xffff;
    let rc = rng.below(2) as u32;

    // Generate POWER10 8-byte prefixed instructions frequently when enabled (and occasionally when disabled to test gating).
    if (p10 && rng.chance(3, 10)) || (!p10 && rng.chance(1, 20)) {
        let (pfx, suf) = match rng.below(8) {
            // Scalar prefixed loads/stores/paddi (MLS:D / 8LS:D).
            0..=3 => {
                let op = *rng.pick(&[14u32, 32, 34, 36, 38, 40, 41, 42, 44, 48, 50, 52, 54, 56, 57, 60, 61]);
                let base = if matches!(op, 41 | 56 | 57 | 60 | 61) { 0x0400_0000 } else { 0x0600_0000 };
                let r_bit = rng.below(2) as u32;
                let r_a = if r_bit == 1 { 0 } else { ra };
                let pfx = base | (r_bit << 20) | (rng.next_u32() & 0x0003_ffff);
                let suf = (op << 26) | (rt << 21) | (r_a << 16) | imm16;
                (pfx, suf)
            }
            // PNOP.
            4 => (0x0700_0000, rng.next_u32()),
            // Vector prefixed storage (plxv/plxvp/pstxv/pstxvp) and 8RR forms.
            5..=6 => {
                let base = *rng.pick(&[0x0400_0000u32, 0x0410_0000, 0x0500_0000, 0x0501_0000, 0x0502_0000, 0x0600_0000, 0x0610_0000]);
                (base | (rng.next_u32() & 0x000f_ffff), rng.next_u32())
            }
            // MMA prefixed MMIRR:XX3.
            _ => {
                let pfx = 0x0790_0000 | (rng.next_u32() & 0x000f_ffff);
                let suf = (0x3b << 26) | (rng.next_u32() & 0x03ff_ffff);
                (pfx, suf)
            }
        };
        push_word(&mut out, p, pfx);
        if rng.chance(9, 10) {
            push_word(&mut out, p, suf);
        }
        return out;
    }

    let word = match rng.below(20) {
        // Immediate ALU / compare / traps.
        0..=1 => {
            let op = *rng.pick(&[2u32, 3, 7, 8, 10, 11, 12, 13, 14, 15, 24, 25, 26, 27, 28, 29]);
            let r_t = if matches!(op, 10 | 11) {
                ((rng.below(8) as u32) << 2) | (if wide { rng.below(2) as u32 } else { 0 })
            } else {
                rt
            };
            (op << 26) | (r_t << 21) | (ra << 16) | imm16
        }
        // Branches (b/bl/ba/bla, bc/bcl/bca/bcla, sc/scv, bclr/bcctr/bctar/isync/cr*/rf*).
        2..=3 => match rng.below(4) {
            0 => (18 << 26) | (rng.next_u32() & 0x03ff_ffff),
            1 => (16 << 26) | (rng.next_u32() & 0x03ff_ffff),
            2 => (17 << 26) | (rng.next_u32() & 0x0fff) | if rng.chance(1, 2) { 2 } else { 1 },
            _ => {
                let xo = *rng.pick(&[
                    0u32, 16, 18, 33, 50, 82, 129, 146, 150, 193, 225, 257, 289, 417, 449, 528, 560,
                ]);
                let bh = rng.below(4) as u32;
                (19 << 26) | (rt << 21) | (ra << 16) | (bh << 11) | (xo << 1) | rc
            }
        },
        // Word/doubleword rotates (20, 21, 23, 30).
        4 => {
            let op = *rng.pick(&[20u32, 21, 23, 30]);
            (op << 26) | (rt << 21) | (ra << 16) | (rb << 11) | (rng.next_u32() & 0x7ff)
        }
        // Primary 31: extended integer, indexed loads/stores, reservations, CIX, AMO, SPR, sync, FP indexed.
        5..=8 => {
            let xo = *rng.pick(&[
                0u32, 4, 8, 9, 10, 11, 15, 19, 20, 21, 23, 24, 26, 27, 28, 32, 40, 52, 53, 54,
                55, 58, 60, 68, 75, 83, 84, 86, 87, 104, 116, 117, 119, 124, 136, 138, 144, 146,
                148, 150, 151, 154, 155, 178, 181, 182, 183, 198, 200, 202, 214, 215, 234, 235,
                246, 247, 276, 278, 279, 284, 306, 310, 311, 316, 339, 341, 343, 371, 373, 375,
                405, 407, 412, 434, 437, 439, 444, 457, 459, 467, 476, 489, 491, 498, 508, 512,
                520, 531, 532, 533, 534, 535, 536, 566, 567, 576, 597, 598, 612, 614, 628, 658,
                660, 661, 662, 663, 694, 725, 757, 758, 789, 790, 792, 794, 824, 826, 827, 854,
                855, 918, 922, 954, 982, 986,
            ]);
            (31 << 26) | (rt << 21) | (ra << 16) | (rb << 11) | (xo << 1) | rc
        }
        // Displaced loads/stores/update/multiple/DS-form.
        9..=11 => {
            let op = *rng.pick(&[32u32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 56, 58, 62]);
            (op << 26) | (rt << 21) | (ra << 16) | imm16
        }
        // Scalar FP / DFP / quad-precision FP.
        12..=14 => {
            let op = *rng.pick(&[48u32, 49, 50, 51, 52, 53, 54, 55, 59, 63]);
            (op << 26) | (rng.next_u32() & 0x03ff_ffff)
        }
        // VMX / VSX / MMA (primary 4, 6, 57, 60, 61).
        15..=18 => {
            let op = *rng.pick(&[4u32, 6, 57, 60, 61]);
            (op << 26) | (rng.next_u32() & 0x03ff_ffff)
        }
        // Arbitrary word.
        _ => rng.next_u32(),
    };
    push_word(&mut out, p, word);
    out
}

pub fn sequence(p: Profile, rng: &mut Rng, random_only: bool) -> Vec<u8> {
    let mut buf = Vec::new();
    let want = rng.range(2, 9);
    let mut tries = 0;
    let mut count = 0;
    while count < want && tries < 6 * want && buf.len() < 48 {
        tries += 1;
        let cand = if random_only || rng.chance(1, 4) {
            random(rng, p)
        } else {
            structured(rng, p)
        };
        match varcha::step(p, &cand, 0x1000, State::default(), true) {
            Ok((i, _)) if buf.len() + i.bytes.len() <= 56 => {
                buf.extend_from_slice(i.bytes);
                count += 1;
            }
            Err(_) if !cand.is_empty() && rng.chance(1, 6) => {
                let n = rng.range(1, cand.len().min(7));
                buf.extend_from_slice(&cand[..n]);
                break;
            }
            _ => {}
        }
    }
    if rng.chance(1, 4) {
        let tail = random(rng, p);
        if !tail.is_empty() {
            let n = rng.range(1, tail.len().min(4));
            buf.extend_from_slice(&tail[..n]);
        }
    }
    buf
}
