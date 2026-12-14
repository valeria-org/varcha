//! Two-halfword integer operations. For most arithmetic instructions the
//! microMIPS register fields are rt, rs, rd in decreasing bit order.
use super::*;

pub(super) fn decode(i: &mut Instruction<'_>, w: u32) -> Result<()> {
    let code = w & 0xfc00_0000;
    let op = w >> 26;
    let r6 = i.profile.options & R6 != 0;
    let wide = i.profile.mode == 64;
    let rs = g(w >> 16);
    let rt = g(w >> 21);
    let imm = Imm(u64::from(w & 65535));
    match op {
        0 => pool(i, w, false)?,
        22 if wide => pool(i, w, true)?,
        4 if r6 && rs == Reg(0) => set(i, code | 1, "lui", &[rt, imm], 0, 1),
        16 if !r6 && rt == Reg(13) => set(i, code | 13 << 21, "lui", &[rs, imm], 0, 1),
        4 | 12 | 20 | 23 | 28 | 36 | 44 | 52 if op != 23 || wide => {
            let name = match op {
                4 if r6 => "aui",
                4 => "addi",
                12 => "addiu",
                20 => "ori",
                23 => "daddiu",
                28 => "xori",
                36 => "slti",
                44 => "sltiu",
                _ => "andi",
            };
            let value = if matches!(op, 20 | 28 | 52) || op == 4 && r6 {
                imm
            } else {
                Signed(sign(w, 16))
            };
            set(i, code, name, &[rt, rs, value], 2, 1)
        }
        5..=7 | 13..=15 | 54 | 55 | 62 | 63 if !matches!(op, 54 | 55) || wide => {
            let (name, width) = match op {
                5 => ("lbu", 8),
                6 => ("sb", 8),
                7 => ("lb", 8),
                13 => ("lhu", 16),
                14 => ("sh", 16),
                15 => ("lh", 16),
                54 => ("sd", 64),
                55 => ("ld", 64),
                62 => ("sw", 32),
                _ => ("lw", 32),
            };
            let load = op & 1 != 0;
            set(
                i,
                code,
                name,
                &[rt, mem(w >> 16, sign(w, 16), width)],
                if load { 2 } else { 1 },
                if load { 1 } else { 2 },
            )
        }
        24 => {
            let sub = w >> 12 & 15;
            let name = match sub {
                0 if !r6 => "lwl",
                1 if !r6 => "lwr",
                8 if !r6 => "swl",
                9 if !r6 => "swr",
                4 if !r6 && wide => "ldl",
                5 if !r6 && wide => "ldr",
                12 if !r6 && wide => "sdl",
                13 if !r6 && wide => "sdr",
                14 if wide => "lwu",
                _ => return atomic::micro(i, w),
            };
            let load = sub < 8 || sub == 14;
            if sub != 14 {
                i.modifiers |= PARTIAL;
            }
            let width = if sub & 4 != 0 && sub != 14 { 64 } else { 32 };
            set(
                i,
                code | sub << 12,
                name,
                &[rt, mem(w >> 16, sign(w, 12), width)],
                if !load {
                    1
                } else if sub == 14 {
                    2
                } else {
                    3
                },
                if load { 1 } else { 2 },
            );
        }
        _ => control::decode(i, w)?,
    }
    Ok(())
}

fn pool(i: &mut Instruction<'_>, w: u32, d: bool) -> Result<()> {
    let r6 = i.profile.options & R6 != 0;
    let k = w & 0x7ff;
    let code = w & 0xfc00_07ff;
    let rs = g(w >> 16);
    let rt = g(w >> 21);
    let rd = g(w >> 11);
    let sa = w >> 11 & 31;
    let args = [rd, rs, rt];
    match k {
        0 | 0x40 | 0x80 | 0xc0 | 8 | 0x48 | 0x88 | 0xc8 if d || k & 8 == 0 => {
            let names = if !d {
                ["sll", "srl", "sra", "rotr"]
            } else if k & 8 == 0 {
                ["dsll", "dsrl", "dsra", "drotr"]
            } else {
                ["dsll32", "dsrl32", "dsra32", "drotr32"]
            };
            set(
                i,
                code,
                names[(k >> 6) as usize],
                &[rt, rs, Imm(sa.into())],
                2,
                1,
            );
        }
        0x10 | 0x50 | 0x90 | 0xd0 => {
            let names = if d {
                ["dsllv", "dsrlv", "dsrav", "drotrv"]
            } else {
                ["sllv", "srlv", "srav", "rotrv"]
            };
            set(i, code, names[(k >> 6) as usize], &[rd, rt, rs], 6, 1);
        }
        0x110 | 0x150 | 0x190 | 0x1d0 => {
            let names = if d {
                ["dadd", "daddu", "dsub", "dsubu"]
            } else {
                ["add", "addu", "sub", "subu"]
            };
            set(i, code, names[(k >> 6 & 3) as usize], &args, 6, 1)
        }
        0x250 | 0x290 | 0x2d0 | 0x310 | 0x350 | 0x390 if !d => {
            let names = ["and", "or", "nor", "xor", "slt", "sltu"];
            set(i, code, names[((k - 0x250) >> 6) as usize], &args, 6, 1)
        }
        0x210 if !d && !r6 => {
            set(i, code, "mul", &args, 6, 1);
            i.modifiers |= WRITE_HI | WRITE_LO;
        }
        0x18 | 0x58 if !d && !r6 => {
            set(
                i,
                code,
                if k == 0x18 { "movn" } else { "movz" },
                &args,
                6,
                1,
            );
            i.modifiers |= CONDITIONAL_WRITE;
        }
        0x118 if !d && !r6 => {
            let memory = Memory {
                base: (w >> 16 & 31) as u16,
                index: (w >> 21 & 31) as u16,
                scale: 4,
                width: 32,
                ..Memory::default()
            };
            set(i, code, "lwxs", &[rd, Mem(memory)], 2, 1);
        }
        0x18 | 0x58 | 0x98 | 0xd8 | 0x118 | 0x158 | 0x198 | 0x1d8 if r6 => {
            let names = if d {
                [
                    "dmul", "dmuh", "dmulu", "dmuhu", "ddiv", "dmod", "ddivu", "dmodu",
                ]
            } else {
                ["mul", "muh", "mulu", "muhu", "div", "mod", "divu", "modu"]
            };
            set(i, code, names[(k >> 6) as usize], &args, 6, 1);
        }
        0x140 | 0x180 if r6 && !d => set(
            i,
            code,
            if k == 0x140 { "seleqz" } else { "selnez" },
            &args,
            6,
            1,
        ),
        _ if !d && matches!(k & 63, 12 | 44) => {
            let insert = k & 63 == 12;
            let lsb = k >> 6;
            if insert && sa < lsb || !insert && sa + lsb >= 32 {
                return Err(Error::Invalid);
            }
            let width = if insert { sa - lsb + 1 } else { sa + 1 };
            set(
                i,
                k & 63,
                if insert { "ins" } else { "ext" },
                &[rt, rs, Imm(lsb.into()), Imm(width.into())],
                if insert { 3 } else { 2 },
                1,
            );
        }
        _ if !d => extension(i, w)?,
        _ => return Err(Error::Unsupported),
    }
    Ok(())
}

fn extension(i: &mut Instruction<'_>, w: u32) -> Result<()> {
    let r6 = i.profile.options & R6 != 0;
    let rs = g(w >> 16);
    let rt = g(w >> 21);
    let code = w & 0xffff;
    match code {
        0x2b3c | 0x3b3c | 0x7b3c | 0x4b3c | 0x5b3c => {
            let name = match code {
                0x2b3c => "seb",
                0x3b3c => "seh",
                0x7b3c => "wsbh",
                0x4b3c => "clo",
                _ => "clz",
            };
            set(i, code, name, &[rt, rs], 2, 1);
        }
        0x0d7c | 0x1d7c | 0x2d7c | 0x3d7c if !r6 && rt == Reg(0) => {
            let n = (code >> 12) as usize;
            set(
                i,
                code,
                ["mfhi", "mflo", "mthi", "mtlo"][n],
                &[rs],
                u8::from(n >= 2),
                u8::from(n < 2),
            );
            i.modifiers |= [READ_HI, READ_LO, WRITE_HI, WRITE_LO][n];
        }
        _ if !r6 && code & 0x8fff == 0x8b3c => {
            let n = (code >> 12 & 7) as usize;
            set(
                i,
                code,
                [
                    "mult", "multu", "div", "divu", "madd", "maddu", "msub", "msubu",
                ][n],
                &[rs, rt],
                3,
                0,
            );
            i.modifiers |= WRITE_HI | WRITE_LO | if n >= 4 { READ_HI | READ_LO } else { 0 };
        }
        0x8b7c => {
            set(i, code, "syscall", &[Imm(u64::from(w >> 16 & 1023))], 0, 0);
            i.flow = Flow::Trap;
        }
        0x6b7c if rt == Reg(0) => set(i, code, "sync", &[Imm(u64::from(w >> 16 & 31))], 0, 0),
        _ => return control::decode(i, w),
    }
    Ok(())
}

#[cfg(feature = "encode")]
pub(super) fn encode(i: &Instruction<'_>, ip: u64) -> Result<u32> {
    let [a, b, c, d, ..] = i.operands;
    let op = i.code >> 26;
    let k = i.code & 2047;
    let r6 = i.profile.options & R6 != 0;
    let bits = match op {
        0 | 22 => match k {
            0 | 0x40 | 0x80 | 0xc0 | 8 | 0x48 | 0x88 | 0xc8 => {
                r(a)? << 21 | r(b)? << 16 | u(c, 5)? << 11
            }
            0x10 | 0x50 | 0x90 | 0xd0 => r(a)? << 11 | r(b)? << 21 | r(c)? << 16,
            0x118 if !r6 => {
                let Mem(m) = b else {
                    return Err(Error::Operand);
                };
                r(a)? << 11 | r(Reg(m.base))? << 16 | r(Reg(m.index))? << 21
            }
            0x0c | 0x2c => {
                let start = u(c, 5)?;
                let width = u(d, 6)?;
                if width == 0 || width + start > 32 {
                    return Err(Error::Range);
                }
                let field = if k == 12 {
                    start + width - 1
                } else {
                    width - 1
                };
                r(a)? << 21 | r(b)? << 16 | field << 11 | start << 6
            }
            0x33c | 0x57c | 0x37c | 0x73c => match i.code {
                0x2b3c | 0x3b3c | 0x7b3c | 0x4b3c | 0x5b3c => r(a)? << 21 | r(b)? << 16,
                0x0d7c | 0x1d7c | 0x2d7c | 0x3d7c => r(a)? << 16,
                0x6b7c => u(a, 5)? << 16,
                0x8b7c => u(a, 10)? << 16,
                _ if i.code & 0x8fff == 0x8b3c => r(a)? << 16 | r(b)? << 21,
                _ => return control::encode(i, ip),
            },
            _ => r(a)? << 11 | r(b)? << 16 | r(c)? << 21,
        },
        4 if r6 && i.code & 1 != 0 => return Ok(op << 26 | r(a)? << 21 | u(b, 16)?),
        16 if i.code == 0x41a0_0000 => r(a)? << 16 | u(b, 16)?,
        4 | 12 | 20 | 23 | 28 | 36 | 44 | 52 => {
            let v = if matches!(op, 20 | 28 | 52) || op == 4 && r6 {
                u(c, 16)?
            } else {
                s(c, 16)?
            };
            r(a)? << 21 | r(b)? << 16 | v
        }
        24 if atomic::micro_code(i.profile, i.code) => return atomic::encode(i),
        5..=7 | 13..=15 | 54 | 55 | 62 | 63 | 24 => {
            let Mem(m) = b else {
                return Err(Error::Operand);
            };
            let width = if op == 24 { 12 } else { 16 };
            r(a)? << 21 | r(Reg(m.base))? << 16 | signed(m.displacement, width)?
        }
        _ => return control::encode(i, ip),
    };
    Ok(i.code | bits)
}
