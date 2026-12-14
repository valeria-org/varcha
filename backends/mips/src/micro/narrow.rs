//! The short encodings use both three- and five-bit register fields.
use super::*;

const ANDI: [u64; 16] = [
    128, 1, 2, 3, 4, 7, 8, 15, 16, 31, 32, 63, 64, 255, 32768, 65535,
];
const ADDI: [i64; 8] = [1, 4, 8, 12, 16, 20, 24, -1];
const PAIR_DEST: [(u16, u16); 8] = [
    (5, 6),
    (5, 7),
    (6, 7),
    (4, 21),
    (4, 22),
    (4, 5),
    (4, 6),
    (4, 7),
];
const PAIR_SRC: [u16; 8] = [0, 17, 2, 3, 16, 18, 19, 20];

fn register_list(count: u32) -> u64 {
    0x8000_0000 | ((1 << count) - 1) << 16
}
fn code16<'a>(
    i: &mut Instruction<'a>,
    code: u32,
    name: &'static str,
    ops: &[Operand<'a>],
    reads: u8,
    writes: u8,
) {
    set(i, code << 16, name, ops, reads, writes)
}

pub(super) fn decode(i: &mut Instruction<'_>, w: u32) -> Result<()> {
    let r6 = i.profile.options & R6 != 0;
    let op = w >> 10;
    let code = op << 10;
    let high = compact_g(w >> 7);
    let mid = compact_g(w >> 4);
    let low = compact_g(w >> 1);
    let full = g(w >> 5);
    match op {
        1 => {
            let args = if r6 {
                [low, high, mid]
            } else {
                [high, low, mid]
            };
            code16(
                i,
                code | w & 1,
                if w & 1 == 0 { "addu16" } else { "subu16" },
                &args,
                6,
                1,
            );
        }
        3 => code16(
            i,
            code,
            if r6 { "move16" } else { "move" },
            &[full, g(w)],
            2,
            1,
        ),
        9 => {
            let k = w >> 1 & 7;
            code16(
                i,
                code | w & 1,
                if w & 1 == 0 { "sll16" } else { "srl16" },
                &[high, mid, Imm(if k == 0 { 8 } else { k.into() })],
                2,
                1,
            );
        }
        11 => code16(
            i,
            code,
            "andi16",
            &[high, mid, Imm(ANDI[(w & 15) as usize])],
            2,
            1,
        ),
        17 | 33 if op == 17 && r6 && w & 4 != 0 || op == 33 && !r6 && w & 1 == 0 => {
            let (rd, re) = PAIR_DEST[(w >> 7 & 7) as usize];
            let rs = if r6 {
                (w >> 1 & 4) | (w & 3)
            } else {
                w >> 1 & 7
            };
            let source = |index: u32| Reg(PAIR_SRC[(index & 7) as usize]);
            code16(
                i,
                if r6 { 0x4404 } else { 0x8400 },
                "movep",
                &[Reg(rd), Reg(re), source(rs), source(w >> 4)],
                12,
                3,
            );
        }
        17 => pool(i, w, r6)?,
        19 if w & 1 == 0 => code16(i, code, "addius5", &[full, Signed(sign(w >> 1, 4))], 1, 1),
        19 => {
            let k = w >> 1 & 511;
            let value = match k {
                0 | 1 => i64::from(k) + 256,
                510 | 511 => i64::from(k) - 768,
                _ => sign(k, 9),
            };
            code16(i, code | 1, "addiusp", &[Signed(value * 4)], 0, 0);
        }
        27 if w & 1 == 0 => code16(
            i,
            code,
            "addiur2",
            &[high, mid, Signed(ADDI[(w >> 1 & 7) as usize])],
            2,
            1,
        ),
        27 => code16(
            i,
            code | 1,
            "addiur1sp",
            &[high, Imm(u64::from(w >> 1 & 63) * 4)],
            0,
            1,
        ),
        59 => code16(
            i,
            code,
            "li16",
            &[
                high,
                Signed(if w & 127 == 127 {
                    -1
                } else {
                    i64::from(w & 127)
                }),
            ],
            0,
            1,
        ),
        35 | 43 | 51 => {
            let target = relative(i, w, if op == 51 { 10 } else { 7 }, 1);
            if op == 51 {
                code16(i, code, if r6 { "bc16" } else { "b16" }, &[target], 0, 0);
                i.flow = Flow::Branch;
            } else {
                let name = match (op, r6) {
                    (35, true) => "beqzc16",
                    (35, false) => "beqz16",
                    (_, true) => "bnezc16",
                    _ => "bnez16",
                };
                code16(i, code, name, &[high, target], 1, 0);
                i.flow = Flow::Conditional;
            }
            i.modifiers |= if r6 { COMPACT } else { DELAYED }
        }
        2 | 10 | 18 | 25 | 26 | 34 | 42 | 50 | 58 => {
            let load = op < 32;
            let (name, reg, base, offset, width) = match op {
                18 | 50 => (
                    if load { "lw" } else { "sw" },
                    full,
                    29,
                    i64::from(w & 31) * 4,
                    32,
                ),
                25 => ("lw", high, 28, sign(w, 7) * 4, 32),
                _ => {
                    let reg = if !load && w >> 7 & 7 == 0 { g(0) } else { high };
                    let kind = (op >> 3 & 3) as usize;
                    let shift = [0, 1, 0, 2][kind];
                    let off = if op == 2 && w & 15 == 15 {
                        -1
                    } else {
                        i64::from(w & 15) << shift
                    };
                    let name = ["lbu16", "lhu16", "", "lw16", "sb16", "sh16", "", "sw16"]
                        [(op >> 3) as usize];
                    let Reg(base) = mid else {
                        return Err(Error::Operand);
                    };
                    (name, reg, base.into(), off, 8 << shift)
                }
            };
            code16(
                i,
                code,
                name,
                &[reg, mem(base, offset, width)],
                if load { 2 } else { 1 },
                if load { 1 } else { 2 },
            );
        }
        _ => return Err(Error::Unsupported),
    }
    Ok(())
}

fn pool(i: &mut Instruction<'_>, w: u32, r6: bool) -> Result<()> {
    let code = if r6 { 0x4400 | w & 15 } else { w & 0xffc0 };
    let fields = if r6 { w >> 4 } else { w };
    let logic = match (r6, code) {
        (_, 0x4400) => Some("not16"),
        (false, 0x4440) | (true, 0x4408) => Some("xor16"),
        (false, 0x4480) | (true, 0x4401) => Some("and16"),
        (false, 0x44c0) | (true, 0x4409) => Some("or16"),
        _ => None,
    };
    if let Some(name) = logic {
        code16(
            i,
            code,
            name,
            &[compact_g(fields >> 3), compact_g(fields)],
            if name == "not16" { 2 } else { 3 },
            1,
        );
    } else if matches!(
        (r6, code),
        (false, 0x4500 | 0x4540) | (true, 0x4402 | 0x440a)
    ) {
        let load = matches!(code, 0x4500 | 0x4402);
        let count = (fields >> 4 & 3) + 1;
        let list = Imm(register_list(count));
        let m = mem(29, i64::from(fields & 15) * 4, 32 * (count as u16 + 1));
        code16(
            i,
            code,
            if load { "lwm16" } else { "swm16" },
            &[list, m],
            if load { 2 } else { 1 },
            if load { 1 } else { 2 },
        );
    } else {
        let code = if r6 { w & 0xfc1f } else { w & 0xffe0 };
        let reg = if r6 { w >> 5 & 31 } else { w & 31 };
        match (r6, code) {
            (false, 0x4580 | 0x45a0 | 0x45c0 | 0x45e0) | (true, 0x4403 | 0x440b) => {
                let (name, link, delay) = match code {
                    0x4580 => ("jr16", false, DELAYED),
                    0x45a0 => ("jrc", false, COMPACT),
                    0x45c0 => ("jalr16", true, DELAYED | SLOT32),
                    0x45e0 => ("jalrs16", true, DELAYED | SLOT16),
                    0x4403 => ("jrc16", false, COMPACT),
                    _ => ("jalrc16", true, COMPACT),
                };
                code16(i, code, name, &[g(reg)], 1, 0);
                indirect(i, reg, link, delay);
            }
            (false, 0x4700) | (true, 0x4413) => {
                code16(
                    i,
                    code,
                    if r6 { "jrcaddiusp" } else { "jraddiusp" },
                    &[Imm(u64::from(reg) * 4)],
                    0,
                    0,
                );
                indirect(i, 31, false, COMPACT);
            }
            (false, 0x4600 | 0x4640) => {
                let hi = code == 0x4600;
                code16(
                    i,
                    code,
                    if hi { "mfhi16" } else { "mflo16" },
                    &[g(reg)],
                    0,
                    1,
                );
                i.modifiers |= if hi { READ_HI } else { READ_LO }
            }
            (false, 0x4680 | 0x46c0) if reg < 16 => {
                code16(
                    i,
                    code,
                    if code == 0x4680 { "break16" } else { "sdbbp16" },
                    &[Imm(reg.into())],
                    0,
                    0,
                );
                i.flow = Flow::Trap;
            }
            (true, 0x441b) => {
                let tag = w & 0xfc3f;
                code16(
                    i,
                    tag,
                    if tag == 0x441b { "break16" } else { "sdbbp16" },
                    &[Imm(u64::from(w >> 6 & 15))],
                    0,
                    0,
                );
                i.flow = Flow::Trap;
            }
            _ => return Err(Error::Unsupported),
        }
    }
    Ok(())
}

#[cfg(feature = "encode")]
fn scaled(displacement: i64, shift: u32, bits: u32) -> Result<u32> {
    if displacement & ((1 << shift) - 1) != 0 {
        return Err(Error::Alignment);
    }
    u(Imm((displacement >> shift) as u64), bits)
}
#[cfg(feature = "encode")]
pub(super) fn encode(i: &Instruction<'_>, ip: u64) -> Result<u32> {
    let [a, b, c, d, ..] = i.operands;
    let x = compact_reg;
    let code = i.code >> 16;
    let r6 = i.profile.options & R6 != 0;
    let bits = match code {
        0x4404 | 0x8400 => {
            let pair = PAIR_DEST
                .iter()
                .position(|&(rd, re)| (Reg(rd), Reg(re)) == (a, b))
                .ok_or(Error::Operand)? as u32;
            let src = |o| {
                PAIR_SRC
                    .iter()
                    .position(|&n| Reg(n) == o)
                    .map(|n| n as u32)
                    .ok_or(Error::Operand)
            };
            let rs = src(c)?;
            pair << 7 | src(d)? << 4 | if r6 { (rs & 4) << 1 | rs & 3 } else { rs << 1 }
        }
        0x0400 | 0x0401 => {
            if r6 {
                x(b)? << 7 | x(c)? << 4 | x(a)? << 1
            } else {
                x(a)? << 7 | x(c)? << 4 | x(b)? << 1
            }
        }
        0x0c00 => r(a)? << 5 | r(b)?,
        0x2400 | 0x2401 => {
            let count = u(c, 4)?;
            if !(1..=8).contains(&count) {
                return Err(Error::Range);
            }
            x(a)? << 7 | x(b)? << 4 | (count & 7) << 1
        }
        0x2c00 => {
            x(a)? << 7
                | x(b)? << 4
                | ANDI.iter().position(|&n| Imm(n) == c).ok_or(Error::Range)? as u32
        }
        0x4400 | 0x4440 | 0x4480 | 0x44c0 | 0x4401 | 0x4408 | 0x4409 => {
            (x(a)? << 3 | x(b)?) << if r6 { 4 } else { 0 }
        }
        0x4500 | 0x4540 | 0x4402 | 0x440a => {
            let count = (1..=4)
                .find(|&n| a == Imm(register_list(n)))
                .ok_or(Error::Operand)?;
            let Mem(m) = b else {
                return Err(Error::Operand);
            };
            ((count - 1) << 4 | scaled(m.displacement, 2, 4)?) << if r6 { 4 } else { 0 }
        }
        0x4580 | 0x45a0 | 0x45c0 | 0x45e0 | 0x4600 | 0x4640 => r(a)?,
        0x4403 | 0x440b => r(a)? << 5,
        0x4700 | 0x4413 => scaled(u(a, 7)?.into(), 2, 5)? << if r6 { 5 } else { 0 },
        0x4680 | 0x46c0 | 0x441b | 0x443b => u(a, 4)? << if r6 { 6 } else { 0 },
        0x4c00 => r(a)? << 5 | s(b, 4)? << 1,
        0x4c01 => {
            let d = s(a, 12)? as i32;
            if d & 3 != 0 {
                return Err(Error::Alignment);
            }
            let value = sign(d as u32, 12) >> 2;
            if !matches!(value,-258..=-3|2..=257) {
                return Err(Error::Range);
            }
            let field = match value {
                256 | 257 => value - 256,
                -258 | -257 => value + 768,
                _ => value,
            };
            (field as u32 & 511) << 1
        }
        0x6c00 => {
            x(a)? << 7
                | (ADDI
                    .iter()
                    .position(|&n| Signed(n) == c)
                    .ok_or(Error::Range)? as u32)
                    << 1
                | x(b)? << 4
        }
        0x6c01 => x(a)? << 7 | scaled(u(b, 8)?.into(), 2, 6)? << 1,
        0xec00 => {
            let k = match b {
                Signed(-1) => 127,
                Signed(n @ 0..=126) => n as u32,
                _ => return Err(Error::Range),
            };
            x(a)? << 7 | k
        }
        0xcc00 => displacement(i, a, ip.wrapping_add(2), 1, 10)?,
        0x8c00 | 0xac00 => x(a)? << 7 | displacement(i, b, ip.wrapping_add(2), 1, 7)?,
        0x4800 | 0xc800 | 0x6400 | 0x0800 | 0x2800 | 0x6800 | 0x8800 | 0xa800 | 0xe800 => {
            let Mem(m) = b else {
                return Err(Error::Operand);
            };
            let off = m.displacement;
            match code {
                0x4800 | 0xc800 => r(a)? << 5 | scaled(off, 2, 5)?,
                0x6400 => {
                    if off & 3 != 0 {
                        return Err(Error::Alignment);
                    }
                    x(a)? << 7 | signed(off >> 2, 7)?
                }
                _ => {
                    let reg = if code >= 0x8000 && a == Reg(0) {
                        0
                    } else {
                        x(a)?
                    };
                    let shift = [0, 1, 0, 2][(code >> 13 & 3) as usize];
                    let d = if code == 0x800 && off == -1 {
                        15
                    } else {
                        scaled(off, shift, 4)?
                    };
                    reg << 7 | x(Reg(m.base))? << 4 | d
                }
            }
        }
        _ => return Err(Error::Unsupported),
    };
    Ok(code | bits)
}
