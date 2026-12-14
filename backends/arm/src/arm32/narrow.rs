//! Thumb 16-bit integer, SP, indexed memory and short control forms.
use super::*;

pub(super) fn decode(i: &mut Instruction<'_>, w: u32, pc: u32, it: bool) -> Result<()> {
    let a = g(w & 7);
    let b = g(w >> 3 & 7);
    let high = g(w >> 8 & 7);
    match w {
        0..=0x17ff => {
            let op = (w >> 11) as usize;
            let amount = w >> 6 & 31;
            if w < 64 {
                if it {
                    return Err(Error::Context);
                }
                set(i, 0, "movs", &[a, b], 2, 1);
                i.effects.written = NF | ZF;
            } else {
                let name = if it {
                    ["lsl", "lsr", "asr"]
                } else {
                    ["lsls", "lsrs", "asrs"]
                };
                let shift = if amount == 0 { 32 } else { amount };
                set(i, w & 0xf800, name[op], &[a, b, Imm(shift.into())], 2, 1);
                if !it {
                    i.effects.written = NF | ZF | CF
                }
            }
        }
        0x1800..=0x1fff => {
            let imm = w & 1024 != 0;
            let source = w >> 6 & 7;
            let op = if it { ["add", "sub"] } else { ["adds", "subs"] };
            let rhs = if imm { Imm(source.into()) } else { g(source) };
            set(
                i,
                w & 0xfe00,
                op[(w >> 9 & 1) as usize],
                &[a, b, rhs],
                if imm { 2 } else { 6 },
                1,
            );
            if !it {
                i.effects.written = NZCV
            }
        }
        0x4000..=0x43ff => {
            let op = (w >> 6 & 15) as usize;
            let test = matches!(op, 8 | 10 | 11);
            let name = if it {
                [
                    "and", "eor", "lsl", "lsr", "asr", "adc", "sbc", "ror", "tst", "rsb", "cmp",
                    "cmn", "orr", "mul", "bic", "mvn",
                ]
            } else {
                [
                    "ands", "eors", "lsls", "lsrs", "asrs", "adcs", "sbcs", "rors", "tst", "rsbs",
                    "cmp", "cmn", "orrs", "muls", "bics", "mvns",
                ]
            };
            let code = w & 0xffc0;
            match op {
                9 => set(i, code, name[op], &[a, b, Imm(0)], 2, 1),
                13 => set(i, code, name[op], &[a, b, a], 6, 1),
                _ => set(
                    i,
                    code,
                    name[op],
                    &[a, b],
                    if op == 15 { 2 } else { 3 },
                    u8::from(!test),
                ),
            }
            if matches!(op, 5 | 6) {
                i.effects.read |= CF
            }
            if !it || test {
                i.effects.written = match op {
                    5 | 6 | 9..=11 => NZCV,
                    2..=4 | 7 => {
                        i.effects.read |= CF;
                        NF | ZF | CF
                    }
                    _ => NF | ZF,
                }
            }
        }
        0x4400..=0x45ff => {
            let d = w & 7 | w >> 4 & 8;
            let m = w >> 3 & 15;
            let cmp = w & 256 != 0;
            if cmp && (m == 15 || d == 15 || m < 8 && d < 8) || m == 15 && d == 15 {
                return Err(Error::Unsupported);
            }
            if d == 15 {
                i.flow = Flow::Indirect;
            }
            if !cmp && m == 13 {
                // ADD (SP plus register) T1, Rdm is both input and output.
                set(i, 0x4400, "add", &[g(d), g(13), g(d)], 6, 1);
            } else {
                set(
                    i,
                    w & 0xff00,
                    if cmp { "cmp" } else { "add" },
                    &[g(d), g(m)],
                    3,
                    u8::from(!cmp),
                );
            }
            if cmp {
                i.effects.written = NZCV
            }
        }
        0x5000..=0x5fff => {
            let op = (w >> 9 & 7) as usize;
            let mut mem = memory((w >> 3 & 7) as u16, 0, [32, 16, 8, 8, 32, 16, 8, 16][op]);
            mem.index = (w >> 6 & 7) as u16;
            i.modifiers |= INDEXED;
            let name = [
                "str", "strh", "strb", "ldrsb", "ldr", "ldrh", "ldrb", "ldrsh",
            ][op];
            let load = op >= 3;
            set(
                i,
                w & 0xfe00,
                name,
                &[a, Mem(mem)],
                if load { 2 } else { 1 },
                if load { 1 } else { 2 },
            );
        }
        0x9000..=0x9fff => {
            let load = w & 0x800 != 0;
            let mem = memory(13, i64::from(w & 255) * 4, 32);
            set(
                i,
                w & 0xf800,
                if load { "ldr" } else { "str" },
                &[high, Mem(mem)],
                if load { 2 } else { 1 },
                if load { 1 } else { 2 },
            );
        }
        0xa000..=0xa7ff => {
            set(
                i,
                0xa000,
                "adr",
                &[high, To(addr(pc & !3, i64::from(w & 255) * 4))],
                0,
                1,
            );
        }
        0xa800..=0xafff => {
            set(
                i,
                0xa800,
                "add",
                &[high, g(13), Imm(u64::from(w & 255) * 4)],
                2,
                1,
            );
        }
        0xb000..=0xb0ff => {
            set(
                i,
                w & 0xff80,
                if w & 128 == 0 { "add" } else { "sub" },
                &[g(13), Imm(u64::from(w & 127) * 4)],
                1,
                1,
            );
        }
        _ if w & 0xf500 == 0xb100 => {
            if it {
                return Err(Error::Context);
            }
            let off = w >> 2 & 62 | w >> 3 & 64;
            set(
                i,
                w & 0xfd00,
                if w & 0x800 != 0 { "cbnz" } else { "cbz" },
                &[a, To(addr(pc, off.into()))],
                1,
                0,
            );
            i.flow = Flow::Conditional;
        }
        0xb200..=0xb2ff | 0xba00..=0xbaff => {
            let op = (w >> 6 & 3) as usize;
            let name = if w & 0x800 == 0 {
                ["sxth", "sxtb", "uxth", "uxtb"]
            } else {
                ["rev", "rev16", "", "revsh"]
            };
            if name[op].is_empty() {
                return Err(Error::Unsupported);
            }
            set(i, w & 0xffc0, name[op], &[a, b], 2, 1);
        }
        // Reserved hints have NOP behavior. The M profile does not
        // inherit A-profile SEVL at BF50.
        0xbf50..=0xbff0 if w & 15 == 0 => {
            set(i, 0xbf60, "hint", &[Imm((w >> 4 & 15).into())], 0, 0);
        }
        0xc000..=0xcfff => {
            let list = w & 255;
            let base = w >> 8 & 7;
            let load = w & 0x800 != 0;
            if list == 0 {
                return Err(Error::Invalid);
            }
            let contains = list & (1 << base) != 0;
            // T1 STM with an overlapping base can store UNKNOWN in its
            // slot. transfer::info reports the affected word.
            let wb = !load || !contains;
            if wb {
                i.modifiers |= WRITEBACK
            }
            set(
                i,
                w & 0xf800,
                if load { "ldm" } else { "stm" },
                &[high, Imm(list.into())],
                if load { 1 } else { 3 },
                u8::from(wb) | u8::from(load) << 1,
            );
        }
        0xde00..=0xdeff => {
            set(i, 0xde00, "udf", &[Imm((w & 255).into())], 0, 0);
            i.flow = Flow::Trap;
        }
        _ => return Err(Error::Unsupported),
    }
    Ok(())
}

#[cfg(feature = "encode")]
pub(super) fn encode_bits(i: &Instruction<'_>, pc: u32) -> Result<u32> {
    let [a, b, c, ..] = i.operands;
    let low = || Ok(r(a)? | r(b)? << 3);
    let word = |d: i64, bits: u32| {
        if d & 3 != 0 {
            return Err(Error::Alignment);
        }
        if !(0..4 << bits).contains(&d) {
            return Err(Error::Range);
        }
        Ok(d as u32 >> 2)
    };
    Ok(match i.code {
        0 if c == Operand::None => low()?,
        0 | 0x800 | 0x1000 => {
            let v = imm(c)?;
            if !(1..=32).contains(&v) || i.code == 0 && v == 32 {
                return Err(Error::Range);
            }
            low()? | (v & 31) << 6
        }
        0x1800 | 0x1a00 => low()? | r(c)? << 6,
        0x1c00 | 0x1e00 => low()? | imm(c)? << 6,
        0x4000..=0x43c0 | 0xb200..=0xb2c0 | 0xba00..=0xbac0 => low()?,
        0x4400 | 0x4500 => r(a)? & 7 | (r(a)? & 8) << 4 | r(b)? << 3,
        0x5000..=0x5e00 => {
            let Mem(mem) = b else {
                return Err(Error::Operand);
            };
            r(a)? | u32::from(mem.base) << 3 | u32::from(mem.index) << 6
        }
        0x9000 | 0x9800 => {
            let Mem(mem) = b else {
                return Err(Error::Operand);
            };
            r(a)? << 8 | word(mem.displacement, 8)?
        }
        0xa000 => r(a)? << 8 | word(delta(b, pc & !3)?, 8)?,
        0xa800 => r(a)? << 8 | word(imm(c)?.into(), 8)?,
        0xb000 | 0xb080 => word(imm(b)?.into(), 7)?,
        0xb100 | 0xb900 => {
            let off = delta(b, pc)?;
            if !(0..=126).contains(&off) {
                return Err(Error::Range);
            }
            if off & 1 != 0 {
                return Err(Error::Alignment);
            }
            r(a)? | (off as u32 & 62) << 2 | (off as u32 & 64) << 3
        }
        0xc000 | 0xc800 => r(a)? << 8 | imm(b)?,
        0xde00 => imm(a)?,
        _ => return Err(Error::Unsupported),
    })
}
