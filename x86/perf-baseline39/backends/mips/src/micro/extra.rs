//! POOL32A/AXF, POOL32P, POOL32I and POOL32S extensions. Each selector
//! holds the bits that identify the encoding independently of its operands.
use super::*;
use standard::Bank;

#[derive(Clone, Copy)]
enum Shape {
    TrapReg,
    TrapImm,
    Debug,
    Signal,
    Unary,
    UnaryRev,
    Product,
    Field(u32),
    Cp0,
    Cp2,
    Cop2Op,
    Bc2,
    Bc2Zero,
    Hardware,
    Shadow,
    Interrupt,
    System,
    Scale,
    Align,
    Daddi,
    Upper,
    Tied,
}
use Shape::*;

pub(super) struct Form(u32, &'static str, Shape);

pub(super) fn select(p: Profile, w: u32) -> Option<Form> {
    let new = p.options & R6 != 0;
    let wide = p.mode == 64;
    let low = w & 65535;
    let reg = w >> 21 & 31;
    Some(match w >> 26 {
        0 => match low {
            _ if w & 7 == 2 => Form(2, "cop2", Cop2Op),
            _ if w & 63 == 7 => Form(7, "break", Debug),
            _ if new && w & 0x1ff == 0x0f => Form(0x0f, "lsa", Scale),
            _ if new && w & 0x1ff == 0x1f => Form(0x1f, "align", Align),
            _ if new && w & 0x03c0003f == 63 => Form(63, "sigrie", Signal),
            _ if new && w & 0xc7ff == 0x1c0 => Form(0x1c0, "rdhwr", Hardware),
            _ if matches!(low & 0xc7ff, 0xfc | 0x2fc | 0xf4 | 0x2f4) => {
                let code = low & 0xc7ff;
                Form(
                    code,
                    match code {
                        0xfc => "mfc0",
                        0x2fc => "mtc0",
                        0xf4 => "mfhc0",
                        _ => "mthc0",
                    },
                    Cp0,
                )
            }
            _ if matches!(low & 0xfff, 0x03c | 0x23c | 0x43c | 0x83c | 0xa3c | 0xc3c) => {
                let code = low & 0xfff;
                Form(
                    code,
                    match code {
                        0x03c => "teq",
                        0x23c => "tge",
                        0x43c => "tgeu",
                        0x83c => "tlt",
                        0xa3c => "tltu",
                        _ => "tne",
                    },
                    TrapReg,
                )
            }
            0x0b3c if new => Form(low, "bitswap", UnaryRev),
            0x6b3c if !new => Form(low, "rdhwr", Hardware),
            0x4d3c => Form(low, "mfc2", Cp2),
            0x5d3c => Form(low, "mtc2", Cp2),
            0x6d3c if wide => Form(low, "dmfc2", Cp2),
            0x7d3c if wide => Form(low, "dmtc2", Cp2),
            0x8d3c => Form(low, "mfhc2", Cp2),
            0x9d3c => Form(low, "mthc2", Cp2),
            0xcd3c => Form(low, "cfc2", Cp2),
            0xdd3c => Form(low, "ctc2", Cp2),
            0xe17c => Form(low, "rdpgpr", Shadow),
            0xf17c => Form(low, "wrpgpr", Shadow),
            0xdb7c => Form(low, "sdbbp", Signal),
            0x937c => Form(low, "wait", Signal),
            0x477c if reg == 0 => Form(low, "di", Interrupt),
            0x577c if reg == 0 => Form(low, "ei", Interrupt),
            // MD00594 pp.246 and 254 put rt above the reserved field.
            0x197c if new && w & 0x1f0000 == 0 => Form(low, "dvp", Interrupt),
            0x397c if new && w & 0x1f0000 == 0 => Form(low, "evp", Interrupt),
            _ => match w {
                0x037c => Form(w, "tlbp", System),
                0x137c => Form(w, "tlbr", System),
                0x237c => Form(w, "tlbwi", System),
                0x337c => Form(w, "tlbwr", System),
                0x437c => Form(w, "tlbinv", System),
                0x537c => Form(w, "tlbinvf", System),
                0xe37c => Form(w, "deret", System),
                0xf37c => Form(w, "eret", System),
                0x1f37c => Form(w, "eretnc", System),
                _ => return None,
            },
        },
        16 => {
            let code = w & 0xffe00000;
            match reg {
                8..=12 | 14 if !new => Form(
                    code,
                    match reg {
                        8 => "tlti",
                        9 => "tgei",
                        10 => "tltiu",
                        11 => "tgeiu",
                        12 => "tnei",
                        _ => "teqi",
                    },
                    TrapImm,
                ),
                20 | 21 if !new && w & 0x30000 == 0 => {
                    Form(code, if reg == 20 { "bc2f" } else { "bc2t" }, Bc2)
                }
                10 | 11 if new => {
                    Form(code, if reg == 10 { "bc2eqzc" } else { "bc2nezc" }, Bc2Zero)
                }
                16 | 17 if wide && new => Form(code, if reg == 16 { "dati" } else { "dahi" }, Tied),
                _ => return None,
            }
        }
        22 if wide => {
            let code = 0x58000000 | low;
            match low {
                0x4b3c => Form(code, "dclo", Unary),
                0x5b3c => Form(code, "dclz", Unary),
                0x7b3c => Form(code, "dsbh", Unary),
                0xfb3c => Form(code, "dshd", Unary),
                0x0b3c if new => Form(code, "dbitswap", UnaryRev),
                0x8b3c if !new => Form(code, "dmult", Product),
                0x9b3c if !new => Form(code, "dmultu", Product),
                0xab3c if !new => Form(code, "ddiv", Product),
                0xbb3c if !new => Form(code, "ddivu", Product),
                _ if matches!(low & 0xc7ff, 0xfc | 0x2fc) => Form(
                    code & !0x3800,
                    if w & 512 == 0 { "dmfc0" } else { "dmtc0" },
                    Cp0,
                ),
                // Table 11.14 selects low nine bits 0x100. Using the
                // conflicting 0x104 diagram would overwrite DINSM.
                _ if new && low & 0x1ff == 0x100 => Form(0x58000100, "dlsa", Scale),
                _ if new && low & 0xff == 0x1c => Form(0x5800001c, "dalign", Align),
                _ if !new && low & 63 == 0x1c => Form(0x5800001c, "daddi", Daddi),
                _ => {
                    let f = match low & 63 {
                        0x24 => 1,
                        0x14 => 2,
                        0x2c => 3,
                        0x04 => 5,
                        0x34 => 6,
                        0x0c => 7,
                        _ => return None,
                    };
                    Form(code & 0xfc00003f, "", Field(f))
                }
            }
        }
        60 if wide && new => Form(0xf0000000, "daui", Upper),
        _ => return None,
    })
}

fn swap_registers(w: u32) -> u32 {
    (w & 0xfc00ffff) | (w & 0x1f0000) << 5 | (w & 0x03e00000) >> 5
}

impl Form {
    pub(super) fn decode(self, i: &mut Instruction<'_>, w: u32) -> Result<()> {
        let Form(code, name, shape) = self;
        let new = i.profile.options & R6 != 0;
        let (rt, rs, rd) = (g(w >> 21), g(w >> 16), g(w >> 11));
        let imm = Imm((w & 65535).into());
        let signed = Signed(sign(w, 16));
        let enabled = |feature| i.profile.options & feature != 0;
        if matches!(shape, Cop2Op | Cp2 | Bc2 | Bc2Zero) {
            i.available = enabled(COP2);
        }
        match shape {
            TrapReg | TrapImm => {
                let args = [rs, rt, Imm((w >> 12 & 15).into())];
                if matches!(shape, TrapReg) {
                    set(i, code, name, &args, 3, 0);
                } else {
                    set(i, code, name, &[rs, signed], 1, 0);
                }
                i.flow = Flow::Conditional;
            }
            Debug => {
                set(
                    i,
                    code,
                    name,
                    &[Imm((w >> 16 & 1023).into()), Imm((w >> 6 & 1023).into())],
                    0,
                    0,
                );
                i.flow = Flow::Trap;
            }
            Signal => {
                let value = if code == 63 {
                    w >> 6 & 65535
                } else {
                    w >> 16 & 1023
                };
                set(i, code, name, &[Imm(value.into())], 0, 0);
                if code != 0x937c {
                    i.flow = Flow::Trap;
                }
            }
            Unary => set(i, code, name, &[rt, rs], 2, 1),
            UnaryRev => set(i, code, name, &[rs, rt], 2, 1),
            Product => {
                set(i, code, name, &[rs, rt], 3, 0);
                i.modifiers |= WRITE_HI | WRITE_LO;
            }
            Field(f) => {
                integer::field(i, (swap_registers(w) & !63) | f)?;
                i.code = code;
            }
            Cp0 => {
                let high = code & 8 == 0;
                if high {
                    i.available = enabled(XPA);
                }
                let select = Imm((w >> 11 & 7).into());
                let (reads, writes) = if code & 512 == 0 {
                    (2, 1)
                } else if high {
                    (3, 2)
                } else {
                    (1, 2)
                };
                set(
                    i,
                    code,
                    name,
                    &[rt, Bank::Cop0.field(w >> 16), select],
                    reads,
                    writes,
                );
            }
            Cp2 => {
                let bank = if code >= 0xcd3c {
                    Bank::Cop2Control
                } else {
                    Bank::Cop2
                };
                let (reads, writes) = if code & 4096 == 0 {
                    (2, 1)
                } else if code == 0x9d3c {
                    (3, 2)
                } else {
                    (1, 2)
                };
                set(i, code, name, &[rt, bank.field(w >> 16)], reads, writes);
            }
            Cop2Op => set(i, code, name, &[Imm((w >> 3 & 0x7fffff).into())], 0, 0),
            Bc2 | Bc2Zero => {
                let src = if new {
                    Bank::Cop2.field(w >> 16)
                } else {
                    Bank::Cop2Condition.field(w >> 18)
                };
                set(i, code, name, &[src, relative(i, w, 16, 1)], 1, 0);
                i.flow = Flow::Conditional;
                i.modifiers |= if new { COMPACT } else { DELAYED };
            }
            Hardware => {
                let select = if new { w >> 11 & 7 } else { 0 };
                set(
                    i,
                    code,
                    name,
                    &[rt, Bank::Hardware.field(w >> 16), Imm(select.into())],
                    2,
                    1,
                );
            }
            Shadow => {
                let args = if code == 0xe17c {
                    [rt, Bank::Shadow.field(w >> 16)]
                } else {
                    [Bank::Shadow.field(w >> 21), rs]
                };
                set(i, code, name, &args, 2, 1);
            }
            Interrupt if matches!(code, 0x197c | 0x397c) => {
                set(i, code, name, &[rt], 0, 1);
                i.modifiers |= CONDITIONAL_WRITE;
            }
            Interrupt => set(i, code, name, &[rs], 0, 1),
            System => {
                if matches!(code, 0x437c | 0x537c) {
                    i.available = new || enabled(TLBINV);
                }
                if code == 0x1f37c {
                    i.available = new || enabled(LLB);
                }
                if matches!(code, 0xe37c | 0xf37c | 0x1f37c) {
                    i.flow = Flow::Return;
                }
                set(i, code, name, &[], 0, 0);
            }
            Scale | Align => {
                let amount = if matches!(shape, Scale) {
                    1 + (w >> 9 & 3)
                } else if code == 0x1f {
                    w >> 9 & 3
                } else {
                    w >> 8 & 7
                };
                set(i, code, name, &[rd, rs, rt, Imm(amount.into())], 6, 1);
            }
            Daddi => set(i, code, name, &[rt, rs, Signed(sign(w >> 6, 10))], 2, 1),
            Upper => {
                if rs == Reg(0) {
                    return Err(Error::Invalid);
                }
                set(i, code, name, &[rt, rs, imm], 2, 1);
            }
            Tied => set(i, code, name, &[rs, rs, imm], 2, 1),
        }
        Ok(())
    }

    #[cfg(feature = "encode")]
    pub(super) fn encode(self, i: &Instruction<'_>, ip: u64) -> Result<u32> {
        let Form(code, _, shape) = self;
        let [a, b, c, d, ..] = i.operands;
        let rrt = || -> Result<u32> { Ok(r(a)? << 21 | r(b)? << 16) };
        let ternary = || -> Result<u32> { Ok(r(a)? << 11 | r(b)? << 16 | r(c)? << 21) };
        let rel = || displacement(i, b, ip.wrapping_add(4), 1, 16);
        let bits = match shape {
            TrapReg => r(a)? << 16 | r(b)? << 21 | u(c, 4)? << 12,
            TrapImm => r(a)? << 16 | s(b, 16)?,
            Debug => u(a, 10)? << 16 | u(b, 10)? << 6,
            Signal if code == 63 => u(a, 16)? << 6,
            Signal => u(a, 10)? << 16,
            Unary => rrt()?,
            UnaryRev | Product => r(a)? << 16 | r(b)? << 21,
            Field(f) => {
                let mut temp = *i;
                temp.code = f;
                swap_registers(integer::encode_field(&temp)?)
            }
            Cp0 => r(a)? << 21 | Bank::Cop0.index(b)? << 16 | u(c, 3)? << 11,
            Cp2 => {
                let bank = if code >= 0xcd3c {
                    Bank::Cop2Control
                } else {
                    Bank::Cop2
                };
                r(a)? << 21 | bank.index(b)? << 16
            }
            Cop2Op => u(a, 23)? << 3,
            Bc2 => Bank::Cop2Condition.index(a)? << 18 | rel()?,
            Bc2Zero => Bank::Cop2.index(a)? << 16 | rel()?,
            Hardware => r(a)? << 21 | Bank::Hardware.index(b)? << 16 | u(c, 3)? << 11,
            Shadow if code == 0xe17c => r(a)? << 21 | Bank::Shadow.index(b)? << 16,
            Shadow => Bank::Shadow.index(a)? << 21 | r(b)? << 16,
            Interrupt if matches!(code, 0x197c | 0x397c) => r(a)? << 21,
            Interrupt => r(a)? << 16,
            System => 0,
            Scale => {
                let shift = u(d, 3)?;
                if !(1..=4).contains(&shift) {
                    return Err(Error::Range);
                }
                ternary()? | (shift - 1) << 9
            }
            Align if code == 0x1f => ternary()? | u(d, 2)? << 9,
            Align => ternary()? | u(d, 3)? << 8,
            Daddi => rrt()? | s(c, 10)? << 6,
            Upper => rrt()? | u(c, 16)?,
            Tied => r(a)? << 16 | u(c, 16)?,
        };
        Ok(code | bits)
    }
}
