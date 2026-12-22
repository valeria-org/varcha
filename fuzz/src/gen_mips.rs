//! MIPS, MIPS64, microMIPS, and MIPS16e/MIPS16e2 instruction and stream generators.
use crate::rng::Rng;
use varcha::{Profile, State, mips};

fn push_half(buf: &mut Vec<u8>, p: Profile, h: u16) {
    if p.options & mips::BIG_ENDIAN != 0 {
        buf.extend_from_slice(&h.to_be_bytes());
    } else {
        buf.extend_from_slice(&h.to_le_bytes());
    }
}

fn push_word(buf: &mut Vec<u8>, p: Profile, w: u32) {
    if p.options & mips::BIG_ENDIAN != 0 {
        buf.extend_from_slice(&w.to_be_bytes());
    } else {
        buf.extend_from_slice(&w.to_le_bytes());
    }
}

fn push_micro_word(buf: &mut Vec<u8>, p: Profile, w: u32) {
    push_half(buf, p, (w >> 16) as u16);
    push_half(buf, p, w as u16);
}

fn pick_reg(rng: &mut Rng) -> u32 {
    if rng.chance(1, 3) {
        *rng.pick(&[0u32, 1, 2, 3, 4, 5, 6, 7, 16, 17, 24, 28, 29, 30, 31])
    } else {
        rng.below(32) as u32
    }
}

fn pick_creg(rng: &mut Rng) -> u32 {
    rng.below(8) as u32
}

fn pick_fp(rng: &mut Rng) -> u32 {
    if rng.chance(1, 2) {
        (rng.below(16) as u32) * 2
    } else {
        rng.below(32) as u32
    }
}

pub fn random(rng: &mut Rng, p: Profile) -> Vec<u8> {
    let is_short = p.options & (mips::MIPS16 | mips::MICROMIPS) != 0;
    match rng.below(10) {
        0 => {
            let len = rng.range(0, 3);
            let mut b = vec![0u8; len];
            rng.fill(&mut b);
            b
        }
        1..=3 if is_short => {
            let mut b = vec![0u8; 2];
            rng.fill(&mut b);
            b
        }
        1..=3 => {
            let mut b = vec![0u8; 4];
            rng.fill(&mut b);
            b
        }
        4..=6 => {
            // Pair of instructions (6 or 8 bytes) to exercise delay-slot followers directly.
            let len = if is_short {
                *rng.pick(&[4usize, 6, 8])
            } else {
                8
            };
            let mut b = vec![0u8; len];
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
    if p.options & mips::MIPS16 != 0 {
        mips16_structured(rng, p)
    } else if p.options & mips::MICROMIPS != 0 {
        micro_structured(rng, p)
    } else {
        standard_structured(rng, p)
    }
}

fn mips16_slot_half(rng: &mut Rng) -> u16 {
    let rx = pick_creg(rng);
    let ry = pick_creg(rng);
    let r32 = pick_reg(rng);
    match rng.below(8) {
        0 => 0x6500,                                           // nop
        1 => (0x0800) | (rx << 8) as u16 | (rng.next_u32() as u16 & 0xff), // addiu rx, pc, imm8
        2 => (0xb000) | (rx << 8) as u16 | (rng.next_u32() as u16 & 0xff), // lw rx, imm8(pc)
        3 => (0x6800) | (rx << 8) as u16 | (rng.next_u32() as u16 & 0xff), // li rx, imm8
        4 => (0x4800) | (rx << 8) as u16 | (rng.next_u32() as u16 & 0xff), // addiu rx, imm8
        5 => (0x6500) | ((r32 & 7) << 5) as u16 | ((r32 >> 3) << 3) as u16 | ry as u16, // move
        6 => (0xe001) | (rx << 8) as u16 | (ry << 5) as u16 | ((pick_creg(rng) << 2) as u16), // addu
        _ => 0x9000 | (rx << 8) as u16 | (rng.next_u32() as u16 & 0xff), // lw rx, imm(sp)
    }
}

fn mips16_structured(rng: &mut Rng, p: Profile) -> Vec<u8> {
    let mut out = Vec::with_capacity(8);
    let rx = pick_creg(rng);
    let ry = pick_creg(rng);
    let rz = pick_creg(rng);
    match rng.below(10) {
        // Delayed jump/call + short slot ( exercises state transitions and PC-rel slots ).
        0..=1 => {
            match rng.below(5) {
                0 => {
                    // JAL / JALX (4 bytes)
                    let op = if rng.chance(1, 3) { 0x1c00u16 } else { 0x1800u16 };
                    let target = rng.next_u32() & 0x03ff_ffff;
                    let hi = op | ((target >> 21) & 0x1f) as u16 | (((target >> 16) & 0x1f) << 5) as u16;
                    push_half(&mut out, p, hi);
                    push_half(&mut out, p, target as u16);
                }
                1 => push_half(&mut out, p, 0xe800 | ((rx as u16) << 8)), // jr rx
                2 => push_half(&mut out, p, 0xe820), // jr ra
                3 => push_half(&mut out, p, 0xe840 | ((rx as u16) << 8)), // jalr ra, rx
                _ => push_half(&mut out, p, 0xe8c0 | ((rx as u16) << 8)), // jalrc (compact)
            }
            if rng.chance(4, 5) {
                push_half(&mut out, p, mips16_slot_half(rng));
            }
        }
        // Base MIPS16e Form::ALL (short or EXTEND-prefixed).
        2..=5 => {
            let form = *rng.pick(mips::mips16::Form::ALL);
            let code = form.code(false).unwrap_or(0);
            if matches!(form, mips::mips16::Form::Jal | mips::mips16::Form::Jalx) {
                let target = rng.next_u32() & 0x03ff_ffff;
                let hi = ((code >> 16) as u16)
                    | ((target >> 21) & 0x1f) as u16
                    | (((target >> 16) & 0x1f) << 5) as u16;
                push_half(&mut out, p, hi);
                push_half(&mut out, p, target as u16);
            } else if form.extensible() && rng.chance(1, 2) {
                let pfx = 0xf000u16 | (rng.next_u32() as u16 & 0x07ff);
                let mut suf = code as u16;
                match form {
                    mips::mips16::Form::Save | mips::mips16::Form::Restore => {
                        suf |= rng.next_u32() as u16 & 0x00ff;
                    }
                    _ => {
                        let mask = match form {
                            mips::mips16::Form::Sll
                            | mips::mips16::Form::Srl
                            | mips::mips16::Form::Sra => 0x07fc,
                            mips::mips16::Form::Addiu3 => 0x07ef,
                            mips::mips16::Form::B => 0x07ff,
                            _ => 0x07ff,
                        };
                        suf |= rng.next_u32() as u16 & mask;
                    }
                }
                push_half(&mut out, p, pfx);
                push_half(&mut out, p, suf);
            } else {
                let mut h = code as u16;
                let var = match form {
                    mips::mips16::Form::MoveTo => {
                        ((pick_reg(rng) as u16 & 7) << 5)
                            | (((pick_reg(rng) as u16 >> 3) & 3) << 3)
                            | ry as u16
                    }
                    mips::mips16::Form::MoveFrom => ((rx as u16) << 5) | pick_reg(rng) as u16,
                    mips::mips16::Form::Addu | mips::mips16::Form::Subu => {
                        ((rx as u16) << 8) | ((ry as u16) << 5) | ((rz as u16) << 2)
                    }
                    mips::mips16::Form::Jr
                    | mips::mips16::Form::Jalr
                    | mips::mips16::Form::Jrc
                    | mips::mips16::Form::Jalrc => (rx as u16) << 8,
                    mips::mips16::Form::JrRa | mips::mips16::Form::JrcRa => 0,
                    mips::mips16::Form::Save | mips::mips16::Form::Restore => {
                        (rng.next_u32() as u16 & 0x007f) | if rng.chance(1, 2) { 0x80 } else { 0 }
                    }
                    _ => rng.next_u32() as u16 & 0x07ff,
                };
                h |= var;
                push_half(&mut out, p, h);
            }
        }
        // MIPS16e2 (+ MT) forms — also occasionally emitted on base MIPS16 to test gating!
        6..=8 => {
            let form = *rng.pick(mips::mips16::e2::Form::ALL);
            let mut w = form.code();
            // Mutate variable bits while keeping EXTEND prefix structure.
            let extra = rng.next_u32();
            match form {
                mips::mips16::e2::Form::Cache | mips::mips16::e2::Form::Pref => {
                    w |= ((extra & 0x1f) << 16) | ((extra >> 5) & 0x07e0) | ((extra >> 11) & 0x001f);
                }
                mips::mips16::e2::Form::Ext | mips::mips16::e2::Form::Ins | mips::mips16::e2::Form::InsZero => {
                    w ^= extra & 0x07ff_07ff;
                }
                mips::mips16::e2::Form::Mfc0 | mips::mips16::e2::Form::Mtc0 => {
                    w |= ((extra & 7) << 16) | ((extra >> 3) & 0x07ff);
                }
                _ => {
                    w |= extra & 0x07ff_07e0;
                }
            }
            push_half(&mut out, p, (w >> 16) as u16);
            push_half(&mut out, p, w as u16);
        }
        _ => {
            // Arbitrary halfword or EXTEND pair.
            if rng.chance(1, 2) {
                push_half(&mut out, p, 0xf000 | (rng.next_u32() as u16 & 0x07ff));
                push_half(&mut out, p, rng.next_u32() as u16);
            } else {
                push_half(&mut out, p, rng.next_u32() as u16);
            }
        }
    }
    out
}

fn micro_narrow(rng: &mut Rng) -> u16 {
    let major = *rng.pick(&[0x0cu16, 0x2c, 0x4c, 0x6c, 0x8c, 0xac, 0xcc, 0xec, 0x04, 0x24, 0x44, 0x64, 0x84, 0xa4, 0xc4, 0xe4, 0x08, 0x28, 0x48, 0x68, 0x88, 0xa8, 0xc8, 0xe8]);
    let hi = (major << 8) & 0xfc00;
    let body = rng.next_u32() as u16 & 0x03ff;
    // Ensure micro::length == 2 (bits 12..10 in 1..=3).
    let mut h = hi | body;
    if !matches!((h >> 10) & 7, 1..=3) {
        h = (h & !(7 << 10)) | (((rng.below(3) as u16) + 1) << 10);
    }
    h
}

fn micro_structured(rng: &mut Rng, p: Profile) -> Vec<u8> {
    let mut out = Vec::with_capacity(8);
    let r6 = p.options & mips::R6 != 0;
    let rs = pick_reg(rng);
    let rt = pick_reg(rng);
    let rd = pick_reg(rng);
    let fs = pick_fp(rng);
    let ft = pick_fp(rng);
    let fd = pick_fp(rng);
    let imm16 = rng.next_u32() & 0xffff;
    match rng.below(18) {
        // Delayed branch/jump (pre-R6) + 16-bit or 32-bit slot!
        0..=2 if !r6 => {
            let slot16 = rng.chance(1, 2);
            let br = match rng.below(8) {
                0 => 0x8c00_0000 | (pick_creg(rng) << 23) | ((rng.next_u32() & 0x7f) << 16), // beqz16
                1 => 0xac00_0000 | (pick_creg(rng) << 23) | ((rng.next_u32() & 0x7f) << 16), // bnez16
                2 => 0xcc00_0000 | ((rng.next_u32() & 0x3ff) << 16), // b16
                3 => 0x9400_0000 | (rt << 21) | (rs << 16) | (imm16 & 0x0fff), // beq
                4 => 0xb400_0000 | (rt << 21) | (rs << 16) | (imm16 & 0x0fff), // bne
                5 => {
                    // jalr / jals / jr / jalrs
                    let sub = if slot16 { 0x4f3c } else { 0x0f3c };
                    (rt << 21) | (rs << 16) | sub
                }
                6 => {
                    let op = if slot16 { 0x7400_0000 } else { 0xf400_0000 };
                    op | (rng.next_u32() & 0x03ff_ffff) // jals / jal
                }
                _ => {
                    // bc1f / bc1t
                    let tf = if rng.chance(1, 2) { 0x4380 } else { 0x43a0 };
                    0x4000_0000 | ((tf | ((rng.below(8) as u32) << 2)) << 16) | (imm16 & 0x0fff)
                }
            };
            let hi = (br >> 16) as u16;
            if mips::micro::length(hi) == 2 {
                push_half(&mut out, p, hi);
            } else {
                push_micro_word(&mut out, p, br);
            }
            if rng.chance(4, 5) {
                if slot16 {
                    push_half(&mut out, p, micro_narrow(rng));
                } else {
                    let w = (0x0000_0110) | (rd << 11) | (rs << 16) | (rt << 21); // add32
                    push_micro_word(&mut out, p, w);
                }
            }
        }
        // Narrow 16-bit microMIPS instructions (all narrow major opcodes).
        3..=6 => {
            let h = match rng.below(6) {
                0 => 0x0c00 | ((rd & 31) << 5) as u16 | (rs & 31) as u16, // move16
                1 => 0x8400 | (pick_creg(rng) << 7) as u16 | (rng.next_u32() as u16 & 0x7f), // movep
                2 => 0xec00 | (pick_creg(rng) << 7) as u16 | (rng.next_u32() as u16 & 0x7f), // li16
                3 => 0x4500 | (rng.next_u32() as u16 & 0x00ff), // lwm16/swm16
                4 => 0x4400 | (rng.next_u32() as u16 & 0x03ff), // pool16c (jr16/jalr16/jrc16/jalrc16/break16/sdbbp16)
                _ => micro_narrow(rng),
            };
            let mut h = h;
            if !matches!((h >> 10) & 7, 1..=3) {
                h = (h & !(7 << 10)) | (1 << 10);
            }
            push_half(&mut out, p, h);
        }
        // POOL32A (major 0x00): ALU, shifts, R6 mul/div/select/lsa/clz.
        7..=8 => {
            let f10 = *rng.pick(&[
                0x000u32, 0x040, 0x080, 0x110, 0x150, 0x190, 0x1d0, 0x210, 0x250, 0x290, 0x2d0,
                0x310, 0x350, 0x390, 0x018, 0x058, 0x098, 0x0d8, 0x118, 0x158, 0x198, 0x1d8, 0x010,
                0x050, 0x090, 0x0d0, 0x140, 0x180, 0x1c0, 0x200,
            ]);
            let w = (rt << 21) | (rs << 16) | (rd << 11) | f10;
            push_micro_word(&mut out, p, w);
        }
        // POOL32B (major 0x08): lwp/swp/lwm32/swm32/ldm/sdm/ldp/sdp/cache/sync/ev*.
        9 => {
            let sub = rng.below(16) as u32;
            let w = (0x08 << 26) | (rt << 21) | (rs << 16) | (sub << 12) | (imm16 & 0x0fff);
            push_micro_word(&mut out, p, w);
        }
        // POOL32C (major 0x18): LL/SC/LLD/SCD/LLE/SCE/LLWP/SCWP/LLDP/SCDP/EVA/merges.
        10 => {
            let sub = rng.below(16) as u32;
            let w = (0x18 << 26) | (rt << 21) | (rs << 16) | (sub << 12) | (imm16 & 0x0fff);
            push_micro_word(&mut out, p, w);
        }
        // POOL32F / POOL32Fxf (major 0x15): FP.
        11..=12 => {
            let f = rng.below(256) as u32;
            let w = (0x15 << 26) | (ft << 21) | (fs << 16) | (fd << 11) | f;
            push_micro_word(&mut out, p, w);
        }
        // POOL32S (major 0x16): MIPS64 microMIPS.
        13 => {
            let w = (0x16 << 26) | (rt << 21) | (rs << 16) | (rd << 11) | (rng.next_u32() & 0x7ff);
            push_micro_word(&mut out, p, w);
        }
        // Wide immediates, loads/stores, ADDIUPC, R6 PCREL, compact branches, COP0/COP2.
        14..=16 => {
            let major = *rng.pick(&[
                0x01u32, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x09, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
                0x11, 0x12, 0x13, 0x14, 0x17, 0x19, 0x1a, 0x1b, 0x1d, 0x1e, 0x1f, 0x20, 0x21, 0x24,
                0x25, 0x27, 0x28, 0x29, 0x2c, 0x2d, 0x2f, 0x30, 0x31, 0x34, 0x35, 0x37, 0x38, 0x39,
                0x3c, 0x3d, 0x3e, 0x3f,
            ]);
            let w = (major << 26) | (rng.next_u32() & 0x03ff_ffff);
            push_micro_word(&mut out, p, w);
        }
        _ => {
            let mut w = rng.next_u32();
            if matches!((w >> 26) & 7, 1..=3) {
                w &= !(7 << 26);
            }
            push_micro_word(&mut out, p, w);
        }
    }
    out
}

fn standard_structured(rng: &mut Rng, p: Profile) -> Vec<u8> {
    let mut out = Vec::with_capacity(8);
    let r6 = p.options & mips::R6 != 0;
    let wide = p.mode == 64;
    let rs = pick_reg(rng);
    let rt = pick_reg(rng);
    let rd = pick_reg(rng);
    let sa = rng.below(32) as u32;
    let fs = pick_fp(rng);
    let ft = pick_fp(rng);
    let fd = pick_fp(rng);
    let imm16 = rng.next_u32() & 0xffff;
    let word = match rng.below(20) {
        // SPECIAL (op 0): ALU, shifts, jr/jalr, movz/movn, mult/div, traps, R6 clz/sel/lsa.
        0..=2 => {
            let f = *rng.pick(&[
                0u32, 1, 2, 3, 4, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 22, 23,
                24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 42, 43, 44, 45, 46,
                47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 58, 59, 60, 62, 63,
            ]);
            let r_s = match f {
                0 | 3 | 56 | 59 | 60 | 63 => 0,
                2 | 58 | 62 => rng.below(2) as u32,
                _ => rs,
            };
            let r_t = match f {
                8 | 9 | 16 | 18 => 0,
                _ => rt,
            };
            let r_d = match f {
                8 | 17 | 19 | 24..=31 if !r6 => 0,
                _ => rd,
            };
            let s_a = match f {
                8 | 9 => *rng.pick(&[0u32, 16]),
                24..=31 if r6 => *rng.pick(&[2u32, 3]),
                0 | 2 | 3 | 56..=63 => sa,
                4 | 6 | 7 | 20 | 22 | 23 => rng.below(2) as u32,
                _ => 0,
            };
            (r_s << 21) | (r_t << 16) | (r_d << 11) | (s_a << 6) | f
        }
        // REGIMM (op 1): branches, likely, link, traps, R6 nal/bal/dahi/dati/sigrie/synci.
        3 => {
            let k = *rng.pick(&[
                0u32, 1, 2, 3, 6, 8, 9, 10, 11, 12, 14, 16, 17, 18, 19, 23, 30, 31,
            ]);
            let r_s = if r6 && matches!(k, 16 | 17 | 23) {
                0
            } else {
                rs
            };
            (1 << 26) | (r_s << 21) | (k << 16) | imm16
        }
        // J / JAL / JALX / DAUI.
        4 => {
            let op = *rng.pick(&[2u32, 3, 29]);
            (op << 26) | (rng.next_u32() & 0x03ff_ffff)
        }
        // Branches (delayed, likely, R6 compact).
        5..=6 => {
            let op = *rng.pick(&[4u32, 5, 6, 7, 8, 20, 21, 22, 23, 24, 50, 54, 58, 62]);
            let r_t = if !r6 && matches!(op, 6 | 7 | 22 | 23) {
                0
            } else {
                rt
            };
            (op << 26) | (rs << 21) | (r_t << 16) | imm16
        }
        // Immediates + LUI/AUI.
        7 => {
            let op = *rng.pick(&[8u32, 9, 10, 11, 12, 13, 14, 15, 24, 25]);
            let r_s = if op == 15 && !r6 { 0 } else { rs };
            (op << 26) | (r_s << 21) | (rt << 16) | imm16
        }
        // COP0 (op 16) / COP2 (op 18).
        8..=9 => {
            let op = if rng.chance(1, 2) { 16u32 } else { 18u32 };
            let sub = rng.below(32) as u32;
            match rng.below(3) {
                0 if op == 16 => *rng.pick(&[
                    0x4200_0001u32, 0x4200_0002, 0x4200_0003, 0x4200_0004, 0x4200_0006,
                    0x4200_0008, 0x4200_0018, 0x4200_001f, 0x4200_0020, 0x4200_0058,
                    0x4160_6000, 0x4160_6020,
                ]),
                1 if op == 16 => (16 << 26) | (*rng.pick(&[0u32, 2, 4, 6, 10, 14]) << 21) | (rt << 16) | (rd << 11) | (rng.below(8) as u32),
                _ => (op << 26) | (sub << 21) | (rng.next_u32() & 0x001f_ffff),
            }
        }
        // COP1 / COP1X / FP mem (op 17, 19, 49, 53, 57, 61).
        10..=12 => {
            let op = *rng.pick(&[17u32, 19, 49, 53, 57, 61]);
            if op == 17 {
                let fmt = *rng.pick(&[0u32, 1, 2, 3, 4, 5, 6, 7, 8, 9, 13, 16, 17, 20, 21, 22]);
                let f = *rng.pick(&[
                    0u32, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 17, 18, 19, 24, 25,
                    26, 27, 28, 29, 32, 33, 36, 37, 38, 40, 41, 48, 50, 52, 60,
                ]);
                let ft_or = if f == 17 { rng.below(8) as u32 * 4 } else { ft };
                (17 << 26) | (fmt << 21) | (ft_or << 16) | (fs << 11) | (fd << 6) | f
            } else if op == 19 {
                (19 << 26) | (rs << 21) | (rt << 16) | (fs << 11) | (fd << 6) | *rng.pick(&[0u32, 1, 5, 8, 9, 13, 15, 30, 32, 33, 38, 40, 41, 46, 48, 49, 54, 56, 57, 62])
            } else {
                (op << 26) | (rs << 21) | (ft << 16) | imm16
            }
        }
        // SPECIAL2 (op 28).
        13 => {
            let f = *rng.pick(&[0u32, 1, 2, 4, 5, 32, 33, 36, 37, 63]);
            let r_d = if matches!(f, 32 | 33 | 36 | 37) && rng.chance(2, 3) {
                rt
            } else {
                rd
            };
            (28 << 26) | (rs << 21) | (rt << 16) | (r_d << 11) | f
        }
        // SPECIAL3 (op 31): bit fields, rdhwr, wsbh/seb/seh/align/bitswap, EVA, reservations.
        14..=15 => {
            let f = *rng.pick(&[
                0u32, 1, 2, 3, 4, 5, 6, 7, 0x1e, 0x20, 0x24, 0x26, 0x27, 0x2e, 0x36, 0x37, 0x3b,
            ]);
            match f {
                0x3b => (31 << 26) | (rt << 16) | (rd << 11) | ((rng.below(8) as u32) << 6) | 0x3b,
                0x20 | 0x24 => (31 << 26) | (if rng.chance(1, 2) { 0 } else { rs } << 21) | (rt << 16) | (rd << 11) | ((rng.below(32) as u32) << 6) | f,
                _ => (31 << 26) | (rs << 21) | (rt << 16) | (rd << 11) | (sa << 6) | f,
            }
        }
        // Memory & reservations & R6 PCREL (op 59).
        16..=18 => {
            let op = if r6 && rng.chance(1, 5) {
                59u32
            } else {
                let ops32 = [32u32, 33, 34, 35, 36, 37, 38, 40, 41, 42, 43, 46, 47, 48, 51, 56];
                let ops64 = [26u32, 27, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 51, 52, 55, 56, 60, 63];
                if wide {
                    *rng.pick(&ops64)
                } else {
                    *rng.pick(&ops32)
                }
            };
            (op << 26) | (rs << 21) | (rt << 16) | imm16
        }
        // Arbitrary word.
        _ => rng.next_u32(),
    };
    push_word(&mut out, p, word);
    // Frequently attach a delay-slot follower word for delayed branches/jumps.
    if rng.chance(1, 3) && matches!(word >> 26, 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 17 | 18 | 20..=23 | 29) {
        let follower = match rng.below(5) {
            0 => 0,                                  // nop
            1 => 0x0000_0140,                        // pause (sll $0, $0, 5)
            2 => 0x2402_0001,                        // addiu $2, $0, 1
            3 => 0x0800_0000 | (rng.next_u32() & 0xff), // j (illegal in slot!)
            _ => rng.next_u32(),
        };
        push_word(&mut out, p, follower);
    }
    out
}

pub fn sequence(p: Profile, rng: &mut Rng, random_only: bool) -> Vec<u8> {
    let mut buf = Vec::new();
    let want = rng.range(2, 9);
    let mut tries = 0;
    let mut count = 0;
    let mut state = State::default();
    let mut ip = 0x1000u64;
    while count < want && tries < 6 * want && buf.len() < 48 {
        tries += 1;
        let cand = if random_only || rng.chance(1, 4) {
            random(rng, p)
        } else {
            structured(rng, p)
        };
        match varcha::step(p, &cand, ip, state, true) {
            Ok((i, next_state)) if buf.len() + i.bytes.len() <= 56 => {
                buf.extend_from_slice(i.bytes);
                ip = p.next_ip(ip, i.advance);
                state = next_state;
                count += 1;
            }
            // Occasionally inject a malformed/conflicting tail or slot.
            Err(_) if !cand.is_empty() && rng.chance(1, 8) => {
                let n = rng.range(1, cand.len().min(4));
                buf.extend_from_slice(&cand[..n]);
                break;
            }
            _ => {}
        }
    }
    if rng.chance(1, 4) {
        let tail = random(rng, p);
        if !tail.is_empty() {
            let n = rng.range(1, tail.len().min(3));
            buf.extend_from_slice(&tail[..n]);
        }
    }
    buf
}
