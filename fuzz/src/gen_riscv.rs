//! RISC-V (RV32 / RV64) 16-bit compressed and 32-bit instruction generators.
use crate::rng::Rng;
use varcha::{Profile, State};

fn r_type(funct7: u32, rs2: u32, rs1: u32, funct3: u32, rd: u32, opcode: u32) -> u32 {
    (funct7 << 25) | (rs2 << 20) | (rs1 << 15) | (funct3 << 12) | (rd << 7) | opcode
}

fn i_type(imm: i32, rs1: u32, funct3: u32, rd: u32, opcode: u32) -> u32 {
    (((imm as u32) & 0xfff) << 20) | (rs1 << 15) | (funct3 << 12) | (rd << 7) | opcode
}

fn s_type(imm: i32, rs2: u32, rs1: u32, funct3: u32, opcode: u32) -> u32 {
    let u = (imm as u32) & 0xfff;
    ((u >> 5) << 25) | (rs2 << 20) | (rs1 << 15) | (funct3 << 12) | ((u & 0x1f) << 7) | opcode
}

fn b_type(imm: i32, rs2: u32, rs1: u32, funct3: u32) -> u32 {
    let u = (imm as u32) & 0x1fff;
    (((u >> 12) & 1) << 31)
        | (((u >> 5) & 0x3f) << 25)
        | (rs2 << 20)
        | (rs1 << 15)
        | (funct3 << 12)
        | (((u >> 1) & 0xf) << 8)
        | (((u >> 11) & 1) << 7)
        | 0x63
}

fn u_type(imm20: u32, rd: u32, opcode: u32) -> u32 {
    ((imm20 & 0xfffff) << 12) | (rd << 7) | opcode
}

fn j_type(imm: i32, rd: u32) -> u32 {
    let u = (imm as u32) & 0x1f_ffff;
    (((u >> 20) & 1) << 31)
        | (((u >> 1) & 0x3ff) << 21)
        | (((u >> 11) & 1) << 20)
        | (((u >> 12) & 0xff) << 12)
        | (rd << 7)
        | 0x6f
}

fn pick_reg(rng: &mut Rng) -> u32 {
    if rng.chance(1, 3) {
        *rng.pick(&[0u32, 1, 2, 3, 4, 5, 8, 9, 10, 11, 15, 31])
    } else {
        rng.below(32) as u32
    }
}

fn pick_rm(rng: &mut Rng) -> u32 {
    *rng.pick(&[0u32, 1, 2, 3, 4, 7])
}

pub fn random(rng: &mut Rng) -> Vec<u8> {
    match rng.below(10) {
        0 => {
            let len = rng.range(0, 3);
            let mut b = vec![0u8; len];
            rng.fill(&mut b);
            b
        }
        1..=3 => {
            let h = rng.next_u32() as u16;
            h.to_le_bytes().to_vec()
        }
        _ => {
            let w = rng.next_u32();
            w.to_le_bytes().to_vec()
        }
    }
}

pub fn structured(rng: &mut Rng, rv64: bool) -> Vec<u8> {
    let rd = pick_reg(rng);
    let rs1 = pick_reg(rng);
    let rs2 = pick_reg(rng);
    let rs3 = pick_reg(rng);
    let rm = pick_rm(rng);

    // ~30% compressed 16-bit instructions (low 2 bits != 3).
    if rng.chance(3, 10) {
        let mut h = match rng.below(4) {
            // Zcb / C0 / C1 / C2 structured forms.
            0 => *rng.pick(&[
                0x0001u16, // c.nop
                0x9002,    // c.ebreak
                0x8082,    // c.ret (c.jr ra)
                0x8000,    // c.lbu
                0x8400,    // c.lhu / c.lh
                0x8800,    // c.sb
                0x8c00,    // c.sh
                0x9c61,    // c.zext.b
                0x9c65,    // c.sext.b
                0x9c69,    // c.zext.h
                0x9c6d,    // c.sext.h
                0x9c71,    // c.zext.w
                0x9c75,    // c.not
                0x9c41,    // c.mul
            ]),
            1 => {
                // Random quadrant 0, 1, or 2 halfword.
                let q = rng.below(3) as u16;
                ((rng.next_u32() as u16) & !3) | q
            }
            2 => {
                // c.j / c.jal / c.beqz / c.bnez / c.addi / c.li / c.lui / c.addi16sp
                let op = *rng.pick(&[
                    0xa001u16, 0x2001, 0xc001, 0xe001, 0x0001, 0x4001, 0x6001, 0x6101,
                ]);
                op | ((rng.next_u32() as u16) & 0x1ffc)
            }
            _ => {
                // c.lwsp/ldsp/flwsp/fldsp/swsp/sdsp/fswsp/fsdsp/c.mv/c.add/c.slli/c.jr/c.jalr
                let q = *rng.pick(&[0u16, 1, 2]);
                let top = (rng.below(8) as u16) << 13;
                top | ((rng.next_u32() as u16) & 0x1ffc) | q
            }
        };
        if h & 3 == 3 {
            h &= !3;
        }
        return h.to_le_bytes().to_vec();
    }

    let word = match rng.below(20) {
        // Base I arithmetic, shifts, OP-32.
        0 => {
            let f3 = rng.below(8) as u32;
            let f7 = *rng.pick(&[0u32, 0x20, 0x01]);
            let op = if rv64 && rng.chance(1, 3) { 0x3b } else { 0x33 };
            r_type(f7, rs2, rs1, f3, rd, op)
        }
        // OP-IMM / OP-IMM-32.
        1 => {
            let f3 = rng.below(8) as u32;
            let op = if rv64 && rng.chance(1, 3) { 0x1b } else { 0x13 };
            let imm = if f3 == 1 || f3 == 5 {
                let sh = rng.below(if rv64 { 64 } else { 32 }) as i32;
                let hi = *rng.pick(&[0i32, 0x400, 0x280, 0x480, 0x600, 0x680]);
                hi | sh
            } else {
                rng.range(0, 4095) as i32 - 2048
            };
            i_type(imm, rs1, f3, rd, op)
        }
        // Loads & Stores (I/F/D/Q/H).
        2 => {
            let load = rng.chance(1, 2);
            let f3 = *rng.pick(&[0u32, 1, 2, 3, 4, 5, 6]);
            let fp = rng.chance(1, 3);
            let imm = rng.range(0, 4095) as i32 - 2048;
            if load {
                i_type(imm, rs1, f3, rd, if fp { 0x07 } else { 0x03 })
            } else {
                s_type(imm, rs2, rs1, f3, if fp { 0x27 } else { 0x23 })
            }
        }
        // LUI / AUIPC / JAL / JALR / Branches.
        3 => match rng.below(5) {
            0 => u_type(rng.next_u32() & 0xfffff, rd, 0x37),
            1 => u_type(rng.next_u32() & 0xfffff, rd, 0x17),
            2 => {
                let imm = (rng.range(0, 8192) as i32 - 4096) & !1;
                j_type(imm, rd)
            }
            3 => i_type(rng.range(0, 4095) as i32 - 2048, rs1, 0, rd, 0x67),
            _ => {
                let f3 = *rng.pick(&[0u32, 1, 4, 5, 6, 7]);
                let imm = (rng.range(0, 4095) as i32 - 2048) & !1;
                b_type(imm, rs2, rs1, f3)
            }
        },
        // FENCE / FENCE.I / FENCE.TSO.
        4 => match rng.below(4) {
            0 => 0x0000_100f, // fence.i
            1 => 0x8330_000f, // fence.tso
            _ => {
                let fm = *rng.pick(&[0u32, 8]);
                let pred = rng.below(16) as u32;
                let succ = rng.below(16) as u32;
                (fm << 28) | (pred << 24) | (succ << 20) | 0x0f
            }
        },
        // Atomics (A): LR/SC/AMO with aq/rl.
        5 => {
            let f5 = *rng.pick(&[0x00u32, 0x01, 0x02, 0x03, 0x04, 0x08, 0x0c, 0x10, 0x14, 0x18, 0x1c]);
            let aqrl = rng.below(4) as u32;
            let f3 = if rv64 && rng.chance(1, 2) { 3u32 } else { 2u32 };
            let r2 = if f5 == 0x02 { 0 } else { rs2 };
            r_type((f5 << 2) | aqrl, r2, rs1, f3, rd, 0x2f)
        }
        // Zicsr & privileged / Zawrs.
        6 => match rng.below(5) {
            0 => *rng.pick(&[
                0x0000_0073u32, // ecall
                0x0010_0073,    // ebreak
                0x0020_0073,    // uret
                0x1020_0073,    // sret
                0x3020_0073,    // mret
                0x7b20_0073,    // dret
                0x1050_0073,    // wfi
                0x00d0_0073,    // wrs.nto
                0x01d0_0073,    // wrs.sto
                0x0c00_0073,    // sfence.w.inval
                0x0c10_0073,    // sfence.inval.ir
            ]),
            1 => r_type(0x09, rs2, rs1, 0, 0, 0x73), // sfence.vma
            2 => r_type(0x0b, rs2, rs1, 0, 0, 0x73), // sinval.vma
            _ => {
                let csr = *rng.pick(&[
                    0x001i32, 0x002, 0x003, 0x100, 0x104, 0x105, 0x180, 0x300, 0x304, 0x305,
                    0x340, 0x341, 0x342, 0x343, 0xb00, 0xc00, 0xc01, 0xc02, 0xf11, 0xf14,
                ]);
                let f3 = *rng.pick(&[1u32, 2, 3, 5, 6, 7]);
                i_type(csr, rs1, f3, rd, 0x73)
            }
        },
        // FP (F/D/Q/Zfh/Zfa) OP-FP & fused multiply-add.
        7..=10 => {
            if rng.chance(1, 5) {
                let fmt = *rng.pick(&[0u32, 1, 2, 3]);
                let op = *rng.pick(&[0x43u32, 0x47, 0x4b, 0x4f]);
                (rs3 << 27) | (fmt << 25) | (rs2 << 20) | (rs1 << 15) | (rm << 12) | (rd << 7) | op
            } else {
                let fmt = *rng.pick(&[0u32, 1, 2, 3]);
                let f5 = *rng.pick(&[
                    0x00u32, 0x01, 0x02, 0x03, 0x04, 0x05, 0x08, 0x0b, 0x14, 0x18, 0x1a, 0x1c,
                    0x1e,
                ]);
                let r2 = match f5 {
                    0x0b => 0,
                    0x08 => rng.below(4) as u32,
                    0x18 => *rng.pick(&[0u32, 1, 2, 3, 8]),
                    0x1a => rng.below(4) as u32,
                    0x1c | 0x1e => *rng.pick(&[0u32, 1]),
                    _ => rs2,
                };
                let f3 = match f5 {
                    0x04 => rng.below(3) as u32,
                    0x05 => rng.below(4) as u32,
                    0x14 => rng.below(6) as u32,
                    0x1c | 0x1e => rng.below(2) as u32,
                    _ => rm,
                };
                r_type((f5 << 2) | fmt, r2, rs1, f3, rd, 0x53)
            }
        }
        // Zba / Zbb / Zbc / Zbs / Zicond / Zbkb / Zbkc / Zbkx.
        11..=13 => {
            let f7 = *rng.pick(&[
                0x04u32, 0x05, 0x07, 0x10, 0x14, 0x20, 0x24, 0x30, 0x34, 0x01,
            ]);
            let f3 = rng.below(8) as u32;
            let op = if rv64 && rng.chance(1, 3) { 0x3b } else { 0x33 };
            r_type(f7, rs2, rs1, f3, rd, op)
        }
        // Zk* (crypto: AES/SHA/SM3/SM4).
        14..=16 => {
            let f7 = *rng.pick(&[0x18u32, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x08]);
            let bs = (rng.below(4) as u32) << 5;
            let op = if rng.chance(1, 2) { 0x33 } else { 0x13 };
            if op == 0x33 {
                r_type(f7 | bs, rs2, rs1, 0, rd, 0x33)
            } else {
                let imm = *rng.pick(&[
                    0x100i32, 0x101, 0x102, 0x103, 0x104, 0x105, 0x108, 0x109, 0x300, 0x301, 0x302,
                ]);
                i_type(imm, rs1, 1, rd, 0x13)
            }
        }
        // Arbitrary 32-bit word with low 2 bits = 11.
        _ => (rng.next_u32() & !0x1c) | 3,
    };
    word.to_le_bytes().to_vec()
}

pub fn sequence(p: Profile, rng: &mut Rng, random_only: bool) -> Vec<u8> {
    let rv64 = p.mode == 64;
    let mut buf = Vec::new();
    let want = rng.range(2, 9);
    let mut tries = 0;
    let mut count = 0;
    while count < want && tries < 4 * want {
        tries += 1;
        let cand = if random_only || rng.chance(1, 4) {
            random(rng)
        } else {
            structured(rng, rv64)
        };
        match varcha::step(p, &cand, 0x1000, State::default(), true) {
            Ok((i, _)) if buf.len() + i.bytes.len() <= 64 => {
                buf.extend_from_slice(i.bytes);
                count += 1;
            }
            Err(_) if !cand.is_empty() && rng.chance(1, 5) => {
                let n = rng.range(1, cand.len().min(3));
                buf.extend_from_slice(&cand[..n]);
                break;
            }
            _ => {}
        }
    }
    if rng.chance(1, 4) {
        let tail = random(rng);
        if !tail.is_empty() {
            let n = rng.range(1, tail.len().min(3));
            buf.extend_from_slice(&tail[..n]);
        }
    }
    buf
}
