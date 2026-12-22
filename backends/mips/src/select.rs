//! Case-insensitive MIPS, microMIPS, and MIPS16e/MIPS16e2 instruction selection.
//!
//! [`select`] resolves a mnemonic and typed operands into an exact,
//! encoder-verified [`Instruction<'static>`] matching [`crate::decode`]
//! field-for-field, using only stack storage and zero heap allocation.

use crate::standard::Bank;
use crate::{
    MICROMIPS, MIPS16, MIPS16E2, R6, check, detach_instruction, encode, fcc, fpr, micro, mips16,
    standard_from_code,
};
use Operand::{Imm, Index, Mem, Reg, Signed, Target as To};
use varcha_core::{Error, Instruction, Memory, Operand, Profile, Result, State};

/// Select and round-trip verify an instruction matching `mnemonic` and `operands`.
///
/// Matches mnemonics case-insensitively using ASCII folding into a stack
/// buffer. Dispatches across standard MIPS32/64 (pre-R6 and R6, including
/// COP0/HWR/COP2 and scalar/paired-single FPU), microMIPS (16-bit and 32-bit),
/// and MIPS16e/MIPS16e2. Standard aliases such as `nop`, `ssnop`, `ehb`,
/// `pause`, `move`, 16-bit `li`, `b`, and `bal` are supported.
pub fn select(
    profile: Profile,
    ip: u64,
    mnemonic: &str,
    operands: &[Operand<'_>],
) -> Result<Instruction<'static>> {
    check(profile, ip)?;
    if operands.len() > 5 || operands.contains(&Operand::None) {
        return Err(Error::Operand);
    }
    let mut buf = [0u8; 32];
    if mnemonic.is_empty() || mnemonic.len() > buf.len() {
        return Err(Error::Unsupported);
    }
    for (dst, b) in buf.iter_mut().zip(mnemonic.bytes()) {
        if !b.is_ascii() {
            return Err(Error::Unsupported);
        }
        *dst = b.to_ascii_lowercase();
    }
    let name = core::str::from_utf8(&buf[..mnemonic.len()]).map_err(|_| Error::Unsupported)?;

    let inst = if profile.options & MIPS16 != 0 {
        select_mips16(profile, ip, name, operands)?
    } else if profile.options & MICROMIPS != 0 {
        select_micro(profile, ip, name, operands)?
    } else {
        select_standard(profile, ip, name, operands)?
    };
    verify_roundtrip(profile, ip, &inst)
}

fn verify_roundtrip(
    profile: Profile,
    ip: u64,
    inst: &Instruction<'_>,
) -> Result<Instruction<'static>> {
    let mut bytes = [0u8; 4];
    let n = encode(inst, ip, &mut bytes)?;
    let (decoded, _) = crate::decode(profile, &bytes[..n], ip, State::default(), true)?;
    if decoded.code != inst.code
        || decoded.mnemonic != inst.mnemonic
        || decoded.operands != inst.operands
        || decoded.modifiers != inst.modifiers
    {
        return Err(Error::Operand);
    }
    detach_instruction(&decoded)
}

fn as_imm(o: Operand<'_>) -> Result<Operand<'static>> {
    match o {
        Imm(v) => Ok(Imm(v)),
        Signed(v) if v >= 0 => Ok(Imm(v as u64)),
        Signed(_) => Err(Error::Range),
        _ => Err(Error::Operand),
    }
}

fn as_signed(o: Operand<'_>) -> Result<Operand<'static>> {
    match o {
        Signed(v) => Ok(Signed(v)),
        Imm(v) => Ok(Signed(i64::try_from(v).map_err(|_| Error::Range)?)),
        _ => Err(Error::Operand),
    }
}

fn as_gpr(o: Operand<'_>) -> Result<Operand<'static>> {
    match o {
        Reg(r) if r < 32 => Ok(Reg(r)),
        _ => Err(Error::Operand),
    }
}

fn as_fpr(p: Profile, o: Operand<'_>, bits: u16) -> Result<Operand<'static>> {
    match o {
        Reg(r @ 0..=31) => Ok(Reg(fpr(p, r as u8, bits)?)),
        Reg(id @ 32..=127) => {
            let (view, n) = crate::fp_register(id).ok_or(Error::Operand)?;
            let expected = fpr(p, n, bits)?;
            let matches_width = if bits == 32 {
                view == crate::FpView::Word
            } else {
                id == expected
            };
            if matches_width {
                Ok(Reg(id))
            } else {
                Err(Error::Operand)
            }
        }
        _ => Err(Error::Operand),
    }
}

fn as_fcc(o: Operand<'_>) -> Result<Operand<'static>> {
    match o {
        Reg(id @ 128..=135) => Ok(Reg(id)),
        Reg(n @ 0..=7) => Ok(Reg(fcc(n as u8)?)),
        Index(n @ 0..=7) => Ok(Reg(fcc(n as u8)?)),
        _ => Err(Error::Operand),
    }
}

fn as_fp_ctl(o: Operand<'_>) -> Result<Operand<'static>> {
    match o {
        Reg(id @ 136..=167) => Ok(Reg(id)),
        Reg(n @ 0..=31) => Ok(Reg(136 + n)),
        Index(n @ 0..=31) => Ok(Reg(136 + n as u16)),
        _ => Err(Error::Operand),
    }
}

fn as_bank(bank: Bank, o: Operand<'_>) -> Result<Operand<'static>> {
    let limit = if bank == Bank::Cop2Condition { 8 } else { 32 };
    match o {
        Reg(id) => {
            if let Some((b, _)) = crate::standard::register(id)
                && b == bank
            {
                Ok(Reg(id))
            } else if id < limit {
                Ok(Reg(bank.id(id as u8)?))
            } else {
                Err(Error::Operand)
            }
        }
        Index(n) if n < u32::from(limit) => Ok(Reg(bank.id(n as u8)?)),
        _ => Err(Error::Operand),
    }
}

fn as_index(o: Operand<'_>) -> Result<Operand<'static>> {
    match o {
        Index(n) if n < 32 => Ok(Index(n)),
        Reg(n @ 0..=31) => Ok(Index(u32::from(n))),
        Reg(id) => crate::standard::register(id)
            .map(|(_, n)| Index(u32::from(n)))
            .ok_or(Error::Operand),
        _ => Err(Error::Operand),
    }
}

fn as_mem(o: Operand<'_>, width: u16) -> Result<Operand<'static>> {
    let Mem(mut m) = o else {
        return Err(Error::Operand);
    };
    if m.width == 0 {
        m.width = width;
    } else if m.width != width {
        return Err(Error::Operand);
    }
    Ok(Mem(m))
}

fn as_mem_any(o: Operand<'_>, default_width: u16) -> Result<Operand<'static>> {
    let Mem(mut m) = o else {
        return Err(Error::Operand);
    };
    if m.width == 0 {
        m.width = default_width;
    }
    Ok(Mem(m))
}

fn as_target(o: Operand<'_>) -> Result<Operand<'static>> {
    match o {
        To(t) => Ok(To(t)),
        _ => Err(Error::Operand),
    }
}

fn as_pc_mem(o: Operand<'_>, width: u16) -> Result<Operand<'static>> {
    match o {
        Mem(mut m) if m.target.is_some() => {
            if m.width == 0 {
                m.width = width;
            } else if m.width != width {
                return Err(Error::Operand);
            }
            Ok(Mem(m))
        }
        To(t) => Ok(Mem(Memory {
            target: Some(t),
            width,
            ..Memory::default()
        })),
        _ => Err(Error::Operand),
    }
}

fn build_std(p: Profile, ip: u64, code: u32, args: &[Operand<'_>]) -> Result<Instruction<'static>> {
    standard_from_code(p, ip, code, args)
}

fn build_micro(
    p: Profile,
    ip: u64,
    code: u32,
    args: &[Operand<'_>],
) -> Result<Instruction<'static>> {
    micro::from_code(p, ip, code, args)
}

fn li_std(p: Profile, ip: u64, ops: &[Operand<'_>]) -> Result<Instruction<'static>> {
    let [rt, val] = *ops else {
        return Err(Error::Operand);
    };
    let rt = as_gpr(rt)?;
    match val {
        Signed(v) if (-32768..=32767).contains(&v) => {
            build_std(p, ip, 9 << 26, &[rt, Reg(0), Signed(v)])
        }
        Signed(v) if (32768..=65535).contains(&v) => {
            build_std(p, ip, 13 << 26, &[rt, Reg(0), Imm(v as u64)])
        }
        Imm(v) if v <= 32767 => build_std(p, ip, 9 << 26, &[rt, Reg(0), Signed(v as i64)]),
        Imm(v) if v <= 65535 => build_std(p, ip, 13 << 26, &[rt, Reg(0), Imm(v)]),
        Imm(_) | Signed(_) => Err(Error::Range),
        _ => Err(Error::Operand),
    }
}

fn fp_cmp_pred(suffix: &str, r6: bool) -> Option<u32> {
    if r6 {
        match suffix {
            "af" => Some(0),
            "un" => Some(1),
            "eq" => Some(2),
            "ueq" => Some(3),
            "lt" => Some(4),
            "ult" => Some(5),
            "le" => Some(6),
            "ule" => Some(7),
            "saf" => Some(8),
            "sun" => Some(9),
            "seq" => Some(10),
            "sueq" => Some(11),
            "slt" => Some(12),
            "sult" => Some(13),
            "sle" => Some(14),
            "sule" => Some(15),
            "or" => Some(17),
            "une" => Some(18),
            "ne" => Some(19),
            "sor" => Some(25),
            "sune" => Some(26),
            "sne" => Some(27),
            _ => None,
        }
    } else {
        match suffix {
            "f" => Some(0),
            "un" => Some(1),
            "eq" => Some(2),
            "ueq" => Some(3),
            "olt" => Some(4),
            "ult" => Some(5),
            "ole" => Some(6),
            "ule" => Some(7),
            "sf" => Some(8),
            "ngle" => Some(9),
            "seq" => Some(10),
            "ngl" => Some(11),
            "lt" => Some(12),
            "nge" => Some(13),
            "le" => Some(14),
            "ngt" => Some(15),
            _ => None,
        }
    }
}

fn parse_fp_fmt(s: &str) -> Option<(u32, u16)> {
    match s {
        "s" => Some((0, 32)),
        "d" => Some((1, 64)),
        "ps" => Some((2, 64)),
        _ => None,
    }
}

fn select_standard(
    p: Profile,
    ip: u64,
    name: &str,
    ops: &[Operand<'_>],
) -> Result<Instruction<'static>> {
    let r6 = p.options & R6 != 0;
    let wide = p.mode == 64;
    let rrr = |code: u32| -> Result<Instruction<'static>> {
        let [a, b, c] = *ops else {
            return Err(Error::Operand);
        };
        build_std(p, ip, code, &[as_gpr(a)?, as_gpr(b)?, as_gpr(c)?])
    };
    let rr = |code: u32| -> Result<Instruction<'static>> {
        let [a, b] = *ops else {
            return Err(Error::Operand);
        };
        build_std(p, ip, code, &[as_gpr(a)?, as_gpr(b)?])
    };
    let r_only = |code: u32| -> Result<Instruction<'static>> {
        let [a] = *ops else {
            return Err(Error::Operand);
        };
        build_std(p, ip, code, &[as_gpr(a)?])
    };
    let rri_s = |code: u32| -> Result<Instruction<'static>> {
        let [a, b, c] = *ops else {
            return Err(Error::Operand);
        };
        build_std(p, ip, code, &[as_gpr(a)?, as_gpr(b)?, as_signed(c)?])
    };
    let rri_u = |code: u32| -> Result<Instruction<'static>> {
        let [a, b, c] = *ops else {
            return Err(Error::Operand);
        };
        build_std(p, ip, code, &[as_gpr(a)?, as_gpr(b)?, as_imm(c)?])
    };
    let br2 = |code: u32| -> Result<Instruction<'static>> {
        let [a, b, c] = *ops else {
            return Err(Error::Operand);
        };
        build_std(p, ip, code, &[as_gpr(a)?, as_gpr(b)?, as_target(c)?])
    };
    let br1 = |code: u32| -> Result<Instruction<'static>> {
        let [a, b] = *ops else {
            return Err(Error::Operand);
        };
        build_std(p, ip, code, &[as_gpr(a)?, as_target(b)?])
    };
    let br0 = |code: u32| -> Result<Instruction<'static>> {
        let [a] = *ops else {
            return Err(Error::Operand);
        };
        build_std(p, ip, code, &[as_target(a)?])
    };
    let trap_rr = |code: u32| -> Result<Instruction<'static>> {
        match *ops {
            [a, b] => build_std(p, ip, code, &[as_gpr(a)?, as_gpr(b)?, Imm(0)]),
            [a, b, c] => build_std(p, ip, code, &[as_gpr(a)?, as_gpr(b)?, as_imm(c)?]),
            _ => Err(Error::Operand),
        }
    };
    let trap_ri = |code: u32| -> Result<Instruction<'static>> {
        let [a, b] = *ops else {
            return Err(Error::Operand);
        };
        build_std(p, ip, code, &[as_gpr(a)?, as_signed(b)?])
    };
    let mem_op = |code: u32, width: u16| -> Result<Instruction<'static>> {
        let [a, b] = *ops else {
            return Err(Error::Operand);
        };
        build_std(p, ip, code, &[as_gpr(a)?, as_mem(b, width)?])
    };
    let hint_op = |code: u32| -> Result<Instruction<'static>> {
        let [a, b] = *ops else {
            return Err(Error::Operand);
        };
        build_std(p, ip, code, &[as_imm(a)?, as_mem(b, 0)?])
    };
    let cop0_xfer = |code: u32| -> Result<Instruction<'static>> {
        match *ops {
            [a, b] => build_std(p, ip, code, &[as_gpr(a)?, as_bank(Bank::Cop0, b)?, Imm(0)]),
            [a, b, c] => build_std(
                p,
                ip,
                code,
                &[as_gpr(a)?, as_bank(Bank::Cop0, b)?, as_imm(c)?],
            ),
            _ => Err(Error::Operand),
        }
    };
    let cop2_xfer = |code: u32, bank: Bank| -> Result<Instruction<'static>> {
        match *ops {
            [a, b] => build_std(p, ip, code, &[as_gpr(a)?, as_bank(bank, b)?, Imm(0)]),
            [a, b, c] => build_std(p, ip, code, &[as_gpr(a)?, as_bank(bank, b)?, as_imm(c)?]),
            _ => Err(Error::Operand),
        }
    };
    let no_ops = |code: u32| -> Result<Instruction<'static>> {
        if ops.is_empty() {
            build_std(p, ip, code, &[])
        } else {
            Err(Error::Operand)
        }
    };

    if let Some(inst) = select_standard_fp(p, ip, name, ops)? {
        return Ok(inst);
    }

    match name {
        // Aliases
        "nop" if ops.is_empty() => build_std(p, ip, 0, &[Reg(0), Reg(0), Imm(0)]),
        "ssnop" if ops.is_empty() => build_std(p, ip, 0, &[Reg(0), Reg(0), Imm(1)]),
        "ehb" if ops.is_empty() => build_std(p, ip, 0, &[Reg(0), Reg(0), Imm(3)]),
        "pause" if ops.is_empty() => build_std(p, ip, 0, &[Reg(0), Reg(0), Imm(5)]),
        "move" => {
            let [rd, rs] = *ops else {
                return Err(Error::Operand);
            };
            let op = if wide { 0x25 } else { 0x21 };
            build_std(p, ip, op, &[as_gpr(rd)?, as_gpr(rs)?, Reg(0)])
        }
        "li" => li_std(p, ip, ops),
        "b" => {
            let [t] = *ops else {
                return Err(Error::Operand);
            };
            build_std(p, ip, 4 << 26, &[Reg(0), Reg(0), as_target(t)?])
        }
        "bal" if r6 => br0(0x0411_0000),
        "bal" => {
            let [t] = *ops else {
                return Err(Error::Operand);
            };
            build_std(p, ip, 0x0411_0000, &[Reg(0), as_target(t)?])
        }
        "nal" if r6 => match *ops {
            [] => build_std(p, ip, 0x0410_0000, &[]),
            [v] => build_std(p, ip, 0x0410_0000, &[as_imm(v)?]),
            _ => Err(Error::Operand),
        },

        // Core ALU
        "add" => rrr(32),
        "addu" => rrr(33),
        "sub" => rrr(34),
        "subu" => rrr(35),
        "and" => rrr(36),
        "or" => rrr(37),
        "xor" => rrr(38),
        "nor" => rrr(39),
        "slt" => rrr(42),
        "sltu" => rrr(43),
        "dadd" => rrr(44),
        "daddu" => rrr(45),
        "dsub" => rrr(46),
        "dsubu" => rrr(47),

        // Shifts / rotates
        "sll" => rri_u(0),
        "srl" => rri_u(2),
        "rotr" => rri_u(2 | 1 << 21),
        "sra" => rri_u(3),
        "dsll" => rri_u(56),
        "dsrl" => rri_u(58),
        "drotr" => rri_u(58 | 1 << 21),
        "dsra" => rri_u(59),
        "dsll32" => rri_u(60),
        "dsrl32" => rri_u(62),
        "drotr32" => rri_u(62 | 1 << 21),
        "dsra32" => rri_u(63),
        "sllv" => rrr(4),
        "srlv" => rrr(6),
        "rotrv" => rrr(6 | 1 << 6),
        "srav" => rrr(7),
        "dsllv" => rrr(20),
        "dsrlv" => rrr(22),
        "drotrv" => rrr(22 | 1 << 6),
        "dsrav" => rrr(23),

        // Immediate ALU
        "addi" => rri_s(8 << 26),
        "addiu" => rri_s(9 << 26),
        "slti" => rri_s(10 << 26),
        "sltiu" => rri_s(11 << 26),
        "andi" => rri_u(12 << 26),
        "ori" => rri_u(13 << 26),
        "xori" => rri_u(14 << 26),
        "daddi" => rri_s(24 << 26),
        "daddiu" => rri_s(25 << 26),
        "lui" => {
            let [rt, imm] = *ops else {
                return Err(Error::Operand);
            };
            build_std(p, ip, 15 << 26, &[as_gpr(rt)?, as_imm(imm)?])
        }
        "aui" => rri_u(0x3c00_0001),
        "daui" => rri_u(0x7400_0000),
        "dahi" => match *ops {
            [rs, imm] => {
                let rs = as_gpr(rs)?;
                build_std(p, ip, 0x0406_0000, &[rs, rs, as_imm(imm)?])
            }
            [a, b, imm] => build_std(p, ip, 0x0406_0000, &[as_gpr(a)?, as_gpr(b)?, as_imm(imm)?]),
            _ => Err(Error::Operand),
        },
        "dati" => match *ops {
            [rs, imm] => {
                let rs = as_gpr(rs)?;
                build_std(p, ip, 0x041e_0000, &[rs, rs, as_imm(imm)?])
            }
            [a, b, imm] => build_std(p, ip, 0x041e_0000, &[as_gpr(a)?, as_gpr(b)?, as_imm(imm)?]),
            _ => Err(Error::Operand),
        },

        // Multiply / divide / HI-LO
        "mfhi" => r_only(16),
        "mthi" => r_only(17),
        "mflo" => r_only(18),
        "mtlo" => r_only(19),
        "mult" => rr(24),
        "multu" => rr(25),
        "dmult" => rr(28),
        "dmultu" => rr(29),
        "madd" => rr(0x7000_0000),
        "maddu" => rr(0x7000_0001),
        "msub" => rr(0x7000_0004),
        "msubu" => rr(0x7000_0005),
        "mul" if r6 => rrr(24 | 2 << 6),
        "mul" => rrr(0x7000_0002),
        "muh" => rrr(24 | 3 << 6),
        "mulu" => rrr(25 | 2 << 6),
        "muhu" => rrr(25 | 3 << 6),
        "div" if r6 => rrr(26 | 2 << 6),
        "div" => rr(26),
        "mod" => rrr(26 | 3 << 6),
        "divu" if r6 => rrr(27 | 2 << 6),
        "divu" => rr(27),
        "modu" => rrr(27 | 3 << 6),
        "dmul" => rrr(28 | 2 << 6),
        "dmuh" => rrr(28 | 3 << 6),
        "dmulu" => rrr(29 | 2 << 6),
        "dmuhu" => rrr(29 | 3 << 6),
        "ddiv" if r6 => rrr(30 | 2 << 6),
        "ddiv" => rr(30),
        "dmod" => rrr(30 | 3 << 6),
        "ddivu" if r6 => rrr(31 | 2 << 6),
        "ddivu" => rr(31),
        "dmodu" => rrr(31 | 3 << 6),

        // Conditional moves / selects / bit ops
        "movz" => rrr(10),
        "movn" => rrr(11),
        "movf" | "movt" => {
            let [rd, rs, cc] = *ops else {
                return Err(Error::Operand);
            };
            let code = if name == "movt" { 0x10001 } else { 1 };
            build_std(p, ip, code, &[as_gpr(rd)?, as_gpr(rs)?, as_fcc(cc)?])
        }
        "seleqz" => rrr(0x35),
        "selnez" => rrr(0x37),
        "clz" => rr(if r6 { 0x50 } else { 0x7000_0020 }),
        "clo" => rr(if r6 { 0x51 } else { 0x7000_0021 }),
        "dclz" => rr(if r6 { 0x52 } else { 0x7000_0024 }),
        "dclo" => rr(if r6 { 0x53 } else { 0x7000_0025 }),
        "wsbh" => rr(0x7c00_00a0),
        "dsbh" => rr(0x7c00_00a4),
        "dshd" => rr(0x7c00_0164),
        "seb" => rr(0x7c00_0420),
        "seh" => rr(0x7c00_0620),
        "bitswap" => rr(0x7c00_0020),
        "dbitswap" => rr(0x7c00_0024),
        "lsa" | "dlsa" => {
            let [rd, rs, rt, sh] = *ops else {
                return Err(Error::Operand);
            };
            let code = if name == "lsa" { 5 } else { 0x15 };
            build_std(
                p,
                ip,
                code,
                &[as_gpr(rd)?, as_gpr(rs)?, as_gpr(rt)?, as_imm(sh)?],
            )
        }
        "align" | "dalign" => {
            let [rd, rs, rt, bp] = *ops else {
                return Err(Error::Operand);
            };
            let code = if name == "align" {
                0x7c00_0220
            } else {
                0x7c00_0224
            };
            build_std(
                p,
                ip,
                code,
                &[as_gpr(rd)?, as_gpr(rs)?, as_gpr(rt)?, as_imm(bp)?],
            )
        }

        // Bitfields
        "ext" | "ins" | "dext" | "dins" => {
            let [rt, rs, pos, size] = *ops else {
                return Err(Error::Operand);
            };
            let (Reg(rt), Reg(rs), Imm(pos), Imm(size)) =
                (as_gpr(rt)?, as_gpr(rs)?, as_imm(pos)?, as_imm(size)?)
            else {
                return Err(Error::Operand);
            };
            let bf = match name {
                "ext" => crate::BitField::Ext,
                "ins" => crate::BitField::Ins,
                "dext" => crate::BitField::Dext,
                _ => crate::BitField::Dins,
            };
            crate::bit_field(
                p,
                ip,
                bf,
                rt as u8,
                rs as u8,
                u8::try_from(pos).map_err(|_| Error::Range)?,
                u8::try_from(size).map_err(|_| Error::Range)?,
            )
        }
        "dextm" | "dextu" | "dinsm" | "dinsu" => {
            let [rt, rs, pos, size] = *ops else {
                return Err(Error::Operand);
            };
            let code = 31 << 26
                | match name {
                    "dextm" => 1,
                    "dextu" => 2,
                    "dinsm" => 5,
                    _ => 6,
                };
            build_std(
                p,
                ip,
                code,
                &[as_gpr(rt)?, as_gpr(rs)?, as_imm(pos)?, as_imm(size)?],
            )
        }

        // Loads / stores / hints
        "lb" => mem_op(32 << 26, 8),
        "lh" => mem_op(33 << 26, 16),
        "lw" => mem_op(35 << 26, 32),
        "lbu" => mem_op(36 << 26, 8),
        "lhu" => mem_op(37 << 26, 16),
        "lwu" => mem_op(39 << 26, 32),
        "sb" => mem_op(40 << 26, 8),
        "sh" => mem_op(41 << 26, 16),
        "sw" => mem_op(43 << 26, 32),
        "ld" => mem_op(55 << 26, 64),
        "sd" => mem_op(63 << 26, 64),
        "lwl" => mem_op(0x8800_0000, 32),
        "lwr" => mem_op(0x9800_0000, 32),
        "swl" => mem_op(0xa800_0000, 32),
        "swr" => mem_op(0xb800_0000, 32),
        "ldl" => mem_op(0x6800_0000, 64),
        "ldr" => mem_op(0x6c00_0000, 64),
        "sdl" => mem_op(0xb000_0000, 64),
        "sdr" => mem_op(0xb400_0000, 64),
        "cache" => hint_op(if r6 { 0x7c00_0025 } else { 0xbc00_0000 }),
        "pref" => hint_op(if r6 { 0x7c00_0035 } else { 0xcc00_0000 }),
        "synci" => {
            let [m] = *ops else {
                return Err(Error::Operand);
            };
            build_std(p, ip, 0x041f_0000, &[as_mem(m, 0)?])
        }
        "lbe" => mem_op(0x7c00_002c, 8),
        "lbue" => mem_op(0x7c00_0028, 8),
        "lhe" => mem_op(0x7c00_002d, 16),
        "lhue" => mem_op(0x7c00_0029, 16),
        "lwe" => mem_op(0x7c00_002f, 32),
        "sbe" => mem_op(0x7c00_001c, 8),
        "she" => mem_op(0x7c00_001d, 16),
        "swe" => mem_op(0x7c00_001f, 32),
        "lwle" => mem_op(0x7c00_0019, 32),
        "lwre" => mem_op(0x7c00_001a, 32),
        "swle" => mem_op(0x7c00_0021, 32),
        "swre" => mem_op(0x7c00_0022, 32),
        "cachee" => hint_op(0x7c00_001b),
        "prefe" => hint_op(0x7c00_0023),

        // Atomics
        "ll" => mem_op(if r6 { 0x7c00_0036 } else { 48 << 26 }, 32),
        "sc" => mem_op(if r6 { 0x7c00_0026 } else { 56 << 26 }, 32),
        "lld" => mem_op(if r6 { 0x7c00_0037 } else { 52 << 26 }, 64),
        "scd" => mem_op(if r6 { 0x7c00_0027 } else { 60 << 26 }, 64),
        "lle" => mem_op(0x7c00_002e, 32),
        "sce" => mem_op(0x7c00_001e, 32),
        "llwp" | "scwp" | "lldp" | "scdp" | "llwpe" | "scwpe" => {
            let [rt, rd, m] = *ops else {
                return Err(Error::Operand);
            };
            let (code, width) = match name {
                "llwp" => (0x7c00_0076, 64),
                "scwp" => (0x7c00_0066, 64),
                "lldp" => (0x7c00_0077, 128),
                "scdp" => (0x7c00_0067, 128),
                "llwpe" => (0x7c00_006e, 64),
                _ => (0x7c00_005e, 64),
            };
            build_std(p, ip, code, &[as_gpr(rt)?, as_gpr(rd)?, as_mem(m, width)?])
        }

        // Branches & jumps
        "j" => br0(2 << 26),
        "jal" => br0(3 << 26),
        "jalx" => br0(29 << 26),
        "jr" => {
            let [rs] = *ops else {
                return Err(Error::Operand);
            };
            if r6 {
                build_std(p, ip, 9, &[Reg(0), as_gpr(rs)?])
            } else {
                build_std(p, ip, 8, &[as_gpr(rs)?])
            }
        }
        "jr.hb" => r_only(8 | 16 << 6),
        "jalr" => match *ops {
            [rs] => build_std(p, ip, 9, &[Reg(31), as_gpr(rs)?]),
            [rd, rs] => build_std(p, ip, 9, &[as_gpr(rd)?, as_gpr(rs)?]),
            _ => Err(Error::Operand),
        },
        "jalr.hb" => match *ops {
            [rs] => build_std(p, ip, 9 | 16 << 6, &[Reg(31), as_gpr(rs)?]),
            [rd, rs] => build_std(p, ip, 9 | 16 << 6, &[as_gpr(rd)?, as_gpr(rs)?]),
            _ => Err(Error::Operand),
        },
        "beq" => br2(4 << 26),
        "bne" => br2(5 << 26),
        "blez" => br1(6 << 26),
        "bgtz" => br1(7 << 26),
        "beql" => br2(20 << 26),
        "bnel" => br2(21 << 26),
        "blezl" => br1(22 << 26),
        "bgtzl" => br1(23 << 26),
        "bltz" => br1(1 << 26),
        "bgez" => br1(1 << 26 | 1 << 16),
        "bltzl" => br1(1 << 26 | 2 << 16),
        "bgezl" => br1(1 << 26 | 3 << 16),
        "bltzal" => br1(1 << 26 | 16 << 16),
        "bgezal" => br1(1 << 26 | 17 << 16),
        "bltzall" => br1(1 << 26 | 18 << 16),
        "bgezall" => br1(1 << 26 | 19 << 16),

        // R6 compact branches & PC-relative
        "bc" => br0(50 << 26),
        "balc" => br0(58 << 26),
        "beqzc" => br1(54 << 26),
        "bnezc" => br1(62 << 26),
        "blezc" => br1(22 << 26 | 1),
        "bgezc" => br1(22 << 26 | 2),
        "bgtzc" => br1(23 << 26 | 1),
        "bltzc" => br1(23 << 26 | 2),
        "blezalc" => br1(6 << 26 | 1),
        "bgezalc" => br1(6 << 26 | 2),
        "bgtzalc" => br1(7 << 26 | 1),
        "bltzalc" => br1(7 << 26 | 2),
        "beqzalc" => br1(8 << 26 | 1),
        "bnezalc" => br1(24 << 26 | 1),
        "beqc" => br2(8 << 26 | 4),
        "bnec" => br2(24 << 26 | 4),
        "bgeuc" => br2(6 << 26 | 4),
        "bltuc" => br2(7 << 26 | 4),
        "bgec" => br2(22 << 26 | 4),
        "bltc" => br2(23 << 26 | 4),
        "bovc" => br2(8 << 26 | 3),
        "bnvc" => br2(24 << 26 | 3),
        "jic" | "jialc" => {
            let [rt, off] = *ops else {
                return Err(Error::Operand);
            };
            let code = if name == "jic" {
                54 << 26 | 1
            } else {
                62 << 26 | 1
            };
            build_std(p, ip, code, &[as_gpr(rt)?, as_signed(off)?])
        }
        "addiupc" | "auipc" | "aluipc" => {
            let [rt, t] = *ops else {
                return Err(Error::Operand);
            };
            let code = match name {
                "addiupc" => 0xec00_0000,
                "auipc" => 0xec1e_0000,
                _ => 0xec1f_0000,
            };
            build_std(p, ip, code, &[as_gpr(rt)?, as_target(t)?])
        }
        "lwpc" | "lwupc" | "ldpc" => {
            let [rt, m] = *ops else {
                return Err(Error::Operand);
            };
            let (code, width) = match name {
                "lwpc" => (0xec08_0000, 32),
                "lwupc" => (0xec10_0000, 32),
                _ => (0xec18_0000, 64),
            };
            build_std(p, ip, code, &[as_gpr(rt)?, as_pc_mem(m, width)?])
        }

        // Traps / barriers / system
        "syscall" | "break" | "sdbbp" | "sync" | "wait" | "sigrie" => {
            let code = match name {
                "syscall" => 12,
                "break" => 13,
                "sync" => 15,
                "sdbbp" if r6 => 0x0e,
                "sdbbp" => 0x7000_003f,
                "wait" => 0x4200_0020,
                _ => 0x0417_0000,
            };
            match *ops {
                [] => build_std(p, ip, code, &[Imm(0)]),
                [v] => build_std(p, ip, code, &[as_imm(v)?]),
                _ => Err(Error::Operand),
            }
        }
        "tge" => trap_rr(48),
        "tgeu" => trap_rr(49),
        "tlt" => trap_rr(50),
        "tltu" => trap_rr(51),
        "teq" => trap_rr(52),
        "tne" => trap_rr(54),
        "tgei" => trap_ri(0x0408_0000),
        "tgeiu" => trap_ri(0x0409_0000),
        "tlti" => trap_ri(0x040a_0000),
        "tltiu" => trap_ri(0x040b_0000),
        "teqi" => trap_ri(0x040c_0000),
        "tnei" => trap_ri(0x040e_0000),

        // COP0 / HWR / COP2
        "mfc0" => cop0_xfer(0x4000_0000),
        "dmfc0" => cop0_xfer(0x4020_0000),
        "mfhc0" => cop0_xfer(0x4040_0000),
        "mtc0" => cop0_xfer(0x4080_0000),
        "dmtc0" => cop0_xfer(0x40a0_0000),
        "mthc0" => cop0_xfer(0x40c0_0000),
        "rdpgpr" => {
            let [rd, rs] = *ops else {
                return Err(Error::Operand);
            };
            build_std(
                p,
                ip,
                0x4140_0000,
                &[as_gpr(rd)?, as_bank(Bank::Shadow, rs)?],
            )
        }
        "wrpgpr" => {
            let [rd, rt] = *ops else {
                return Err(Error::Operand);
            };
            build_std(
                p,
                ip,
                0x41c0_0000,
                &[as_bank(Bank::Shadow, rd)?, as_gpr(rt)?],
            )
        }
        "di" | "ei" | "evp" | "dvp" => {
            let code = match name {
                "di" => 0x4160_6000,
                "ei" => 0x4160_6020,
                "evp" => 0x4160_0004,
                _ => 0x4160_0024,
            };
            match *ops {
                [] => build_std(p, ip, code, &[Reg(0)]),
                [rt] => build_std(p, ip, code, &[as_gpr(rt)?]),
                _ => Err(Error::Operand),
            }
        }
        "tlbr" => no_ops(0x4200_0001),
        "tlbwi" => no_ops(0x4200_0002),
        "tlbinv" => no_ops(0x4200_0003),
        "tlbinvf" => no_ops(0x4200_0004),
        "tlbwr" => no_ops(0x4200_0006),
        "tlbp" => no_ops(0x4200_0008),
        "eret" => no_ops(0x4200_0018),
        "eretnc" => no_ops(0x4200_0058),
        "deret" => no_ops(0x4200_001f),
        "rdhwr" => match *ops {
            [rt, rd] => build_std(
                p,
                ip,
                0x7c00_003b,
                &[as_gpr(rt)?, as_bank(Bank::Hardware, rd)?, Imm(0)],
            ),
            [rt, rd, sel] => build_std(
                p,
                ip,
                0x7c00_003b,
                &[as_gpr(rt)?, as_bank(Bank::Hardware, rd)?, as_imm(sel)?],
            ),
            _ => Err(Error::Operand),
        },
        "mfc2" => cop2_xfer(0x4800_0000, Bank::Cop2),
        "dmfc2" => cop2_xfer(0x4820_0000, Bank::Cop2),
        "cfc2" => cop2_xfer(0x4840_0000, Bank::Cop2Control),
        "mfhc2" => cop2_xfer(0x4860_0000, Bank::Cop2),
        "mtc2" => cop2_xfer(0x4880_0000, Bank::Cop2),
        "dmtc2" => cop2_xfer(0x48a0_0000, Bank::Cop2),
        "ctc2" => cop2_xfer(0x48c0_0000, Bank::Cop2Control),
        "mthc2" => cop2_xfer(0x48e0_0000, Bank::Cop2),
        "bc2f" | "bc2t" | "bc2fl" | "bc2tl" => {
            let code = match name {
                "bc2f" => 0x4900_0000,
                "bc2t" => 0x4901_0000,
                "bc2fl" => 0x4902_0000,
                _ => 0x4903_0000,
            };
            match *ops {
                [t] => build_std(
                    p,
                    ip,
                    code,
                    &[Reg(Bank::Cop2Condition.id(0)?), as_target(t)?],
                ),
                [cc, t] => build_std(
                    p,
                    ip,
                    code,
                    &[as_bank(Bank::Cop2Condition, cc)?, as_target(t)?],
                ),
                _ => Err(Error::Operand),
            }
        }
        "bc2eqz" | "bc2nez" => {
            let [rt, t] = *ops else {
                return Err(Error::Operand);
            };
            let code = if name == "bc2eqz" {
                0x4920_0000
            } else {
                0x49a0_0000
            };
            build_std(p, ip, code, &[as_bank(Bank::Cop2, rt)?, as_target(t)?])
        }
        "lwc2" | "ldc2" | "swc2" | "sdc2" => {
            let [rt, m] = *ops else {
                return Err(Error::Operand);
            };
            let (code, width) = match (name, r6) {
                ("lwc2", false) => (0xc800_0000, 32),
                ("ldc2", false) => (0xd800_0000, 64),
                ("swc2", false) => (0xe800_0000, 32),
                ("sdc2", false) => (0xf800_0000, 64),
                ("lwc2", true) => (0x4940_0000, 32),
                ("ldc2", true) => (0x49c0_0000, 64),
                ("swc2", true) => (0x4960_0000, 32),
                _ => (0x49e0_0000, 64),
            };
            build_std(p, ip, code, &[as_bank(Bank::Cop2, rt)?, as_mem(m, width)?])
        }
        "cop2" => {
            let [v] = *ops else {
                return Err(Error::Operand);
            };
            build_std(p, ip, 0x4a00_0000, &[as_imm(v)?])
        }
        _ => Err(Error::Unsupported),
    }
}

fn select_standard_fp(
    p: Profile,
    ip: u64,
    name: &str,
    ops: &[Operand<'_>],
) -> Result<Option<Instruction<'static>>> {
    let r6 = p.options & R6 != 0;
    let cop = 17u32 << 26;
    let copx = 19u32 << 26;

    // Transfers, branches, memory
    let inst = match name {
        "mfc1" | "dmfc1" | "cfc1" | "mfhc1" | "mtc1" | "dmtc1" | "ctc1" | "mthc1" => {
            let [rt, fs] = *ops else {
                return Err(Error::Operand);
            };
            let kind = match name {
                "mfc1" => 0,
                "dmfc1" => 1,
                "cfc1" => 2,
                "mfhc1" => 3,
                "mtc1" => 4,
                "dmtc1" => 5,
                "ctc1" => 6,
                _ => 7,
            };
            let second = match kind & 3 {
                2 => as_fp_ctl(fs)?,
                1 => as_fpr(p, fs, 64)?,
                _ => as_fpr(p, fs, 32)?,
            };
            build_std(p, ip, cop | (kind << 21), &[as_gpr(rt)?, second])?
        }
        "bc1f" | "bc1t" | "bc1fl" | "bc1tl" => {
            let k = match name {
                "bc1f" => 0,
                "bc1t" => 1,
                "bc1fl" => 2,
                _ => 3,
            };
            let code = cop | (8 << 21) | (k << 16);
            match *ops {
                [t] => build_std(p, ip, code, &[Reg(fcc(0)?), as_target(t)?])?,
                [cc, t] => build_std(p, ip, code, &[as_fcc(cc)?, as_target(t)?])?,
                _ => return Err(Error::Operand),
            }
        }
        "bc1eqz" | "bc1nez" => {
            let [ft, t] = *ops else {
                return Err(Error::Operand);
            };
            let kind = if name == "bc1eqz" { 9 } else { 13 };
            build_std(
                p,
                ip,
                cop | (kind << 21),
                &[as_fpr(p, ft, 32)?, as_target(t)?],
            )?
        }
        "lwc1" | "ldc1" | "swc1" | "sdc1" => {
            let [ft, m] = *ops else {
                return Err(Error::Operand);
            };
            let (code, width) = match name {
                "lwc1" => (49 << 26, 32),
                "ldc1" => (53 << 26, 64),
                "swc1" => (57 << 26, 32),
                _ => (61 << 26, 64),
            };
            build_std(p, ip, code, &[as_fpr(p, ft, width)?, as_mem(m, width)?])?
        }
        "lwxc1" | "ldxc1" | "swxc1" | "sdxc1" | "luxc1" | "suxc1" => {
            let [f, m] = *ops else {
                return Err(Error::Operand);
            };
            let (k, width) = match name {
                "lwxc1" => (0, 32),
                "ldxc1" => (1, 64),
                "luxc1" => (5, 64),
                "swxc1" => (8, 32),
                "sdxc1" => (9, 64),
                _ => (13, 64),
            };
            build_std(p, ip, copx | k, &[as_fpr(p, f, width)?, as_mem(m, width)?])?
        }
        "prefx" => {
            let [hint, m] = *ops else {
                return Err(Error::Operand);
            };
            build_std(p, ip, copx | 15, &[as_imm(hint)?, as_mem(m, 0)?])?
        }
        "alnv.ps" => {
            let [fd, fs, ft, rs] = *ops else {
                return Err(Error::Operand);
            };
            build_std(
                p,
                ip,
                copx | 30,
                &[
                    as_fpr(p, fd, 64)?,
                    as_fpr(p, fs, 64)?,
                    as_fpr(p, ft, 64)?,
                    as_gpr(rs)?,
                ],
            )?
        }
        "cvt.ps.s" => {
            let [fd, fs, ft] = *ops else {
                return Err(Error::Operand);
            };
            build_std(
                p,
                ip,
                cop | (16 << 21) | 38,
                &[as_fpr(p, fd, 64)?, as_fpr(p, fs, 32)?, as_fpr(p, ft, 32)?],
            )?
        }
        "cvt.s.pl" | "cvt.s.pu" => {
            let [fd, fs] = *ops else {
                return Err(Error::Operand);
            };
            let func = if name == "cvt.s.pu" { 32 } else { 40 };
            build_std(
                p,
                ip,
                cop | (22 << 21) | func,
                &[as_fpr(p, fd, 32)?, as_fpr(p, fs, 64)?],
            )?
        }
        _ => {
            // Conversions cvt.<dst>.<src>
            if let Some(rest) = name.strip_prefix("cvt.")
                && let Some((dst_s, src_s)) = rest.split_once('.')
            {
                let (dst_fmt, dst_bits) = match dst_s {
                    "s" => (32u32, 32u16),
                    "d" => (33, 64),
                    "w" => (36, 32),
                    "l" => (37, 64),
                    _ => return Err(Error::Unsupported),
                };
                let (src_fmt, src_bits) = match src_s {
                    "s" => (16u32, 32u16),
                    "d" => (17, 64),
                    "w" => (20, 32),
                    "l" => (21, 64),
                    _ => return Err(Error::Unsupported),
                };
                let [fd, fs] = *ops else {
                    return Err(Error::Operand);
                };
                return Ok(Some(build_std(
                    p,
                    ip,
                    cop | (src_fmt << 21) | dst_fmt,
                    &[as_fpr(p, fd, dst_bits)?, as_fpr(p, fs, src_bits)?],
                )?));
            }
            // Pre-R6 compares c.<cond>.<fmt>
            if !r6
                && let Some(rest) = name.strip_prefix("c.")
                && let Some((cond_s, fmt_s)) = rest.rsplit_once('.')
                && let Some(pred) = fp_cmp_pred(cond_s, false)
                && let Some((fi, bits)) = parse_fp_fmt(fmt_s)
            {
                let fmt = [16u32, 17, 22][fi as usize];
                let code = cop | (fmt << 21) | 48 | pred;
                return Ok(Some(match *ops {
                    [fs, ft] => build_std(
                        p,
                        ip,
                        code,
                        &[Reg(fcc(0)?), as_fpr(p, fs, bits)?, as_fpr(p, ft, bits)?],
                    )?,
                    [cc, fs, ft] => build_std(
                        p,
                        ip,
                        code,
                        &[as_fcc(cc)?, as_fpr(p, fs, bits)?, as_fpr(p, ft, bits)?],
                    )?,
                    _ => return Err(Error::Operand),
                }));
            }
            // R6 compares cmp.<cond>.<fmt>
            if r6
                && let Some(rest) = name.strip_prefix("cmp.")
                && let Some((cond_s, fmt_s)) = rest.rsplit_once('.')
                && let Some(pred) = fp_cmp_pred(cond_s, true)
                && let Some((fi, bits)) = parse_fp_fmt(fmt_s)
                && fi < 2
            {
                let fmt = 20 + fi;
                let [fd, fs, ft] = *ops else {
                    return Err(Error::Operand);
                };
                return Ok(Some(build_std(
                    p,
                    ip,
                    cop | (fmt << 21) | pred,
                    &[
                        as_fpr(p, fd, bits)?,
                        as_fpr(p, fs, bits)?,
                        as_fpr(p, ft, bits)?,
                    ],
                )?));
            }
            // General <op>.<fmt>
            let Some((op_s, fmt_s)) = name.rsplit_once('.') else {
                return Ok(None);
            };
            let Some((fi, bits)) = parse_fp_fmt(fmt_s) else {
                return Ok(None);
            };
            let fmt = [16u32, 17, 22][fi as usize];
            match op_s {
                "add" | "sub" | "mul" | "div" | "pll" | "plu" | "pul" | "puu" | "sel"
                | "seleqz" | "selnez" | "maddf" | "msubf" | "min" | "mina" | "max" | "maxa" => {
                    let func = match op_s {
                        "add" => 0,
                        "sub" => 1,
                        "mul" => 2,
                        "div" => 3,
                        "sel" => 16,
                        "seleqz" => 20,
                        "selnez" => 23,
                        "maddf" => 24,
                        "msubf" => 25,
                        "min" => 28,
                        "mina" => 29,
                        "max" => 30,
                        "maxa" => 31,
                        "pll" => 44,
                        "plu" => 45,
                        "pul" => 46,
                        _ => 47,
                    };
                    let [fd, fs, ft] = *ops else {
                        return Err(Error::Operand);
                    };
                    build_std(
                        p,
                        ip,
                        cop | (fmt << 21) | func,
                        &[
                            as_fpr(p, fd, bits)?,
                            as_fpr(p, fs, bits)?,
                            as_fpr(p, ft, bits)?,
                        ],
                    )?
                }
                "sqrt" | "abs" | "mov" | "neg" | "recip" | "rsqrt" | "rint" | "class" => {
                    let func = match op_s {
                        "sqrt" => 4,
                        "abs" => 5,
                        "mov" => 6,
                        "neg" => 7,
                        "recip" => 21,
                        "rsqrt" => 22,
                        "rint" => 26,
                        _ => 27,
                    };
                    let [fd, fs] = *ops else {
                        return Err(Error::Operand);
                    };
                    build_std(
                        p,
                        ip,
                        cop | (fmt << 21) | func,
                        &[as_fpr(p, fd, bits)?, as_fpr(p, fs, bits)?],
                    )?
                }
                "round.l" | "trunc.l" | "ceil.l" | "floor.l" | "round.w" | "trunc.w" | "ceil.w"
                | "floor.w" => {
                    let (func, dst_bits) = match op_s {
                        "round.l" => (8, 64),
                        "trunc.l" => (9, 64),
                        "ceil.l" => (10, 64),
                        "floor.l" => (11, 64),
                        "round.w" => (12, 32),
                        "trunc.w" => (13, 32),
                        "ceil.w" => (14, 32),
                        _ => (15, 32),
                    };
                    let [fd, fs] = *ops else {
                        return Err(Error::Operand);
                    };
                    build_std(
                        p,
                        ip,
                        cop | (fmt << 21) | func,
                        &[as_fpr(p, fd, dst_bits)?, as_fpr(p, fs, bits)?],
                    )?
                }
                "movf" | "movt" => {
                    let [fd, fs, cc] = *ops else {
                        return Err(Error::Operand);
                    };
                    let bit = if op_s == "movt" { 1 << 16 } else { 0 };
                    build_std(
                        p,
                        ip,
                        cop | (fmt << 21) | bit | 17,
                        &[as_fpr(p, fd, bits)?, as_fpr(p, fs, bits)?, as_fcc(cc)?],
                    )?
                }
                "movz" | "movn" => {
                    let [fd, fs, rt] = *ops else {
                        return Err(Error::Operand);
                    };
                    let func = if op_s == "movz" { 18 } else { 19 };
                    build_std(
                        p,
                        ip,
                        cop | (fmt << 21) | func,
                        &[as_fpr(p, fd, bits)?, as_fpr(p, fs, bits)?, as_gpr(rt)?],
                    )?
                }
                "madd" | "msub" | "nmadd" | "nmsub" => {
                    let [fd, fr, fs, ft] = *ops else {
                        return Err(Error::Operand);
                    };
                    let prec = [0u32, 1, 6][fi as usize];
                    let func = match op_s {
                        "madd" => 32,
                        "msub" => 40,
                        "nmadd" => 48,
                        _ => 56,
                    } | prec;
                    build_std(
                        p,
                        ip,
                        copx | func,
                        &[
                            as_fpr(p, fd, bits)?,
                            as_fpr(p, fr, bits)?,
                            as_fpr(p, fs, bits)?,
                            as_fpr(p, ft, bits)?,
                        ],
                    )?
                }
                _ => return Ok(None),
            }
        }
    };
    Ok(Some(inst))
}

fn select_micro(
    p: Profile,
    ip: u64,
    name: &str,
    ops: &[Operand<'_>],
) -> Result<Instruction<'static>> {
    let r6 = p.options & R6 != 0;
    let rrr = |code: u32| -> Result<Instruction<'static>> {
        let [a, b, c] = *ops else {
            return Err(Error::Operand);
        };
        build_micro(p, ip, code, &[as_gpr(a)?, as_gpr(b)?, as_gpr(c)?])
    };
    let rr = |code: u32| -> Result<Instruction<'static>> {
        let [a, b] = *ops else {
            return Err(Error::Operand);
        };
        build_micro(p, ip, code, &[as_gpr(a)?, as_gpr(b)?])
    };
    let r_only = |code: u32| -> Result<Instruction<'static>> {
        let [a] = *ops else {
            return Err(Error::Operand);
        };
        build_micro(p, ip, code, &[as_gpr(a)?])
    };
    let rri_s = |code: u32| -> Result<Instruction<'static>> {
        let [a, b, c] = *ops else {
            return Err(Error::Operand);
        };
        build_micro(p, ip, code, &[as_gpr(a)?, as_gpr(b)?, as_signed(c)?])
    };
    let rri_u = |code: u32| -> Result<Instruction<'static>> {
        let [a, b, c] = *ops else {
            return Err(Error::Operand);
        };
        build_micro(p, ip, code, &[as_gpr(a)?, as_gpr(b)?, as_imm(c)?])
    };
    let br2 = |code: u32| -> Result<Instruction<'static>> {
        let [a, b, c] = *ops else {
            return Err(Error::Operand);
        };
        build_micro(p, ip, code, &[as_gpr(a)?, as_gpr(b)?, as_target(c)?])
    };
    let br1 = |code: u32| -> Result<Instruction<'static>> {
        let [a, b] = *ops else {
            return Err(Error::Operand);
        };
        build_micro(p, ip, code, &[as_gpr(a)?, as_target(b)?])
    };
    let br0 = |code: u32| -> Result<Instruction<'static>> {
        let [a] = *ops else {
            return Err(Error::Operand);
        };
        build_micro(p, ip, code, &[as_target(a)?])
    };
    let mem_op = |code: u32, width: u16| -> Result<Instruction<'static>> {
        let [a, b] = *ops else {
            return Err(Error::Operand);
        };
        build_micro(p, ip, code, &[as_gpr(a)?, as_mem(b, width)?])
    };
    let hint_op = |code: u32| -> Result<Instruction<'static>> {
        let [a, b] = *ops else {
            return Err(Error::Operand);
        };
        build_micro(p, ip, code, &[as_imm(a)?, as_mem(b, 0)?])
    };
    let trap_rr = |code: u32| -> Result<Instruction<'static>> {
        match *ops {
            [a, b] => build_micro(p, ip, code, &[as_gpr(a)?, as_gpr(b)?, Imm(0)]),
            [a, b, c] => build_micro(p, ip, code, &[as_gpr(a)?, as_gpr(b)?, as_imm(c)?]),
            _ => Err(Error::Operand),
        }
    };
    let trap_ri = |code: u32| -> Result<Instruction<'static>> {
        let [a, b] = *ops else {
            return Err(Error::Operand);
        };
        build_micro(p, ip, code, &[as_gpr(a)?, as_signed(b)?])
    };
    let no_ops = |code: u32| -> Result<Instruction<'static>> {
        if ops.is_empty() {
            build_micro(p, ip, code, &[])
        } else {
            Err(Error::Operand)
        }
    };
    let cop0_xfer = |code: u32| -> Result<Instruction<'static>> {
        match *ops {
            [a, b] => build_micro(p, ip, code, &[as_gpr(a)?, as_bank(Bank::Cop0, b)?, Imm(0)]),
            [a, b, c] => build_micro(
                p,
                ip,
                code,
                &[as_gpr(a)?, as_bank(Bank::Cop0, b)?, as_imm(c)?],
            ),
            _ => Err(Error::Operand),
        }
    };
    let cop2_xfer = |code: u32, bank: Bank| -> Result<Instruction<'static>> {
        let [a, b] = *ops else {
            return Err(Error::Operand);
        };
        build_micro(p, ip, code, &[as_gpr(a)?, as_bank(bank, b)?])
    };

    if let Some(inst) = select_micro_fp(p, ip, name, ops)? {
        return Ok(inst);
    }

    match name {
        // Aliases
        "nop" if ops.is_empty() => build_micro(p, ip, 0, &[Reg(0), Reg(0), Imm(0)]),
        "nop16" if ops.is_empty() => build_micro(p, ip, 0x0c00_0000, &[Reg(0), Reg(0)]),
        "ssnop" if ops.is_empty() => build_micro(p, ip, 0, &[Reg(0), Reg(0), Imm(1)]),
        "ehb" if ops.is_empty() => build_micro(p, ip, 0, &[Reg(0), Reg(0), Imm(3)]),
        "pause" if ops.is_empty() => build_micro(p, ip, 0, &[Reg(0), Reg(0), Imm(5)]),
        "li" => {
            let [rt, val] = *ops else {
                return Err(Error::Operand);
            };
            let rt = as_gpr(rt)?;
            if let Ok(sv) = as_signed(val)
                && let Signed(v) = sv
                && (-1..=126).contains(&v)
                && let Ok(short) = build_micro(p, ip, 0xec00_0000, &[rt, Signed(v)])
            {
                return Ok(short);
            }
            match val {
                Signed(v) if (-32768..=32767).contains(&v) => {
                    build_micro(p, ip, 12 << 26, &[rt, Reg(0), Signed(v)])
                }
                Signed(v) if (32768..=65535).contains(&v) => {
                    build_micro(p, ip, 20 << 26, &[rt, Reg(0), Imm(v as u64)])
                }
                Imm(v) if v <= 32767 => {
                    build_micro(p, ip, 12 << 26, &[rt, Reg(0), Signed(v as i64)])
                }
                Imm(v) if v <= 65535 => build_micro(p, ip, 20 << 26, &[rt, Reg(0), Imm(v)]),
                Imm(_) | Signed(_) => Err(Error::Range),
                _ => Err(Error::Operand),
            }
        }
        "b" => {
            let [t] = *ops else {
                return Err(Error::Operand);
            };
            let t = as_target(t)?;
            if let Ok(short) = build_micro(p, ip, 0xcc00_0000, &[t]) {
                Ok(short)
            } else if r6 {
                build_micro(p, ip, 37 << 26, &[t])
            } else {
                build_micro(p, ip, 37 << 26, &[Reg(0), Reg(0), t])
            }
        }
        "bal" => {
            let [t] = *ops else {
                return Err(Error::Operand);
            };
            if r6 {
                build_micro(p, ip, 45 << 26, &[as_target(t)?])
            } else {
                build_micro(p, ip, 16 << 26 | 3 << 21, &[Reg(0), as_target(t)?])
            }
        }
        "jr" => {
            let [rs] = *ops else {
                return Err(Error::Operand);
            };
            if r6 {
                build_micro(p, ip, 0x0f3c, &[Reg(0), as_gpr(rs)?])
            } else {
                build_micro(p, ip, 0x4580_0000, &[as_gpr(rs)?])
            }
        }

        // 16-bit narrow forms
        "addu16" => rrr(0x0400_0000),
        "subu16" => rrr(0x0401_0000),
        "move" | "move16" => rr(0x0c00_0000),
        "sll16" => rri_u(0x2400_0000),
        "srl16" => rri_u(0x2401_0000),
        "andi16" => rri_u(0x2c00_0000),
        "movep" => {
            let [rd, re, rs, rt] = *ops else {
                return Err(Error::Operand);
            };
            let code = if r6 { 0x4404_0000 } else { 0x8400_0000 };
            build_micro(
                p,
                ip,
                code,
                &[as_gpr(rd)?, as_gpr(re)?, as_gpr(rs)?, as_gpr(rt)?],
            )
        }
        "not16" => rr(0x4400_0000),
        "xor16" => rr(if r6 { 0x4408_0000 } else { 0x4440_0000 }),
        "and16" => rr(if r6 { 0x4401_0000 } else { 0x4480_0000 }),
        "or16" => rr(if r6 { 0x4409_0000 } else { 0x44c0_0000 }),
        "lwm16" => {
            let [list, m] = *ops else {
                return Err(Error::Operand);
            };
            let code = if r6 { 0x4402_0000 } else { 0x4500_0000 };
            build_micro(p, ip, code, &[as_imm(list)?, as_mem_any(m, 0)?])
        }
        "swm16" => {
            let [list, m] = *ops else {
                return Err(Error::Operand);
            };
            let code = if r6 { 0x440a_0000 } else { 0x4540_0000 };
            build_micro(p, ip, code, &[as_imm(list)?, as_mem_any(m, 0)?])
        }
        "jr16" => r_only(0x4580_0000),
        "jrc" => r_only(0x45a0_0000),
        "jalr16" => r_only(0x45c0_0000),
        "jalrs16" => r_only(0x45e0_0000),
        "jrc16" => r_only(0x4403_0000),
        "jalrc16" => r_only(0x440b_0000),
        "jraddiusp" | "jrcaddiusp" => {
            let [v] = *ops else {
                return Err(Error::Operand);
            };
            let code = if name == "jrcaddiusp" {
                0x4413_0000
            } else {
                0x4700_0000
            };
            build_micro(p, ip, code, &[as_imm(v)?])
        }
        "mfhi16" => r_only(0x4600_0000),
        "mflo16" => r_only(0x4640_0000),
        "break16" => {
            let [v] = *ops else {
                return Err(Error::Operand);
            };
            build_micro(
                p,
                ip,
                if r6 { 0x441b_0000 } else { 0x4680_0000 },
                &[as_imm(v)?],
            )
        }
        "sdbbp16" => {
            let [v] = *ops else {
                return Err(Error::Operand);
            };
            build_micro(
                p,
                ip,
                if r6 { 0x443b_0000 } else { 0x46c0_0000 },
                &[as_imm(v)?],
            )
        }
        "addius5" => {
            let [rd, v] = *ops else {
                return Err(Error::Operand);
            };
            build_micro(p, ip, 0x4c00_0000, &[as_gpr(rd)?, as_signed(v)?])
        }
        "addiusp" => {
            let [v] = *ops else {
                return Err(Error::Operand);
            };
            build_micro(p, ip, 0x4c01_0000, &[as_signed(v)?])
        }
        "addiur2" => {
            let [rd, rs, v] = *ops else {
                return Err(Error::Operand);
            };
            build_micro(
                p,
                ip,
                0x6c00_0000,
                &[as_gpr(rd)?, as_gpr(rs)?, as_signed(v)?],
            )
        }
        "addiur1sp" => {
            let [rd, v] = *ops else {
                return Err(Error::Operand);
            };
            build_micro(p, ip, 0x6c01_0000, &[as_gpr(rd)?, as_imm(v)?])
        }
        "li16" => {
            let [rd, v] = *ops else {
                return Err(Error::Operand);
            };
            build_micro(p, ip, 0xec00_0000, &[as_gpr(rd)?, as_signed(v)?])
        }
        "b16" | "bc16" => br0(0xcc00_0000),
        "beqz16" | "beqzc16" => br1(0x8c00_0000),
        "bnez16" | "bnezc16" => br1(0xac00_0000),
        "lbu16" => mem_op(2 << 26, 8),
        "lhu16" => mem_op(10 << 26, 16),
        "lw16" => mem_op(26 << 26, 32),
        "sb16" => mem_op(34 << 26, 8),
        "sh16" => mem_op(42 << 26, 16),
        "sw16" => mem_op(58 << 26, 32),

        // 32-bit ALU / shifts / rotates
        "sll" => rri_u(0),
        "srl" => rri_u(0x40),
        "sra" => rri_u(0x80),
        "rotr" => rri_u(0xc0),
        "dsll" => rri_u(22 << 26),
        "dsrl" => rri_u(22 << 26 | 0x40),
        "dsra" => rri_u(22 << 26 | 0x80),
        "drotr" => rri_u(22 << 26 | 0xc0),
        "dsll32" => rri_u(22 << 26 | 0x08),
        "dsrl32" => rri_u(22 << 26 | 0x48),
        "dsra32" => rri_u(22 << 26 | 0x88),
        "drotr32" => rri_u(22 << 26 | 0xc8),
        "sllv" => rrr(0x10),
        "srlv" => rrr(0x50),
        "srav" => rrr(0x90),
        "rotrv" => rrr(0xd0),
        "dsllv" => rrr(22 << 26 | 0x10),
        "dsrlv" => rrr(22 << 26 | 0x50),
        "dsrav" => rrr(22 << 26 | 0x90),
        "drotrv" => rrr(22 << 26 | 0xd0),
        "add" => rrr(0x110),
        "addu" => rrr(0x150),
        "sub" => rrr(0x190),
        "subu" => rrr(0x1d0),
        "dadd" => rrr(22 << 26 | 0x110),
        "daddu" => rrr(22 << 26 | 0x150),
        "dsub" => rrr(22 << 26 | 0x190),
        "dsubu" => rrr(22 << 26 | 0x1d0),
        "and" => rrr(0x250),
        "or" => rrr(0x290),
        "nor" => rrr(0x2d0),
        "xor" => rrr(0x310),
        "slt" => rrr(0x350),
        "sltu" => rrr(0x390),
        "mul" if r6 => rrr(0x18),
        "mul" => rrr(0x210),
        "muh" => rrr(0x58),
        "mulu" => rrr(0x98),
        "muhu" => rrr(0xd8),
        "div" if r6 => rrr(0x118),
        "div" => rr(0xab3c),
        "mod" => rrr(0x158),
        "divu" if r6 => rrr(0x198),
        "divu" => rr(0xbb3c),
        "modu" => rrr(0x1d8),
        "dmul" => rrr(22 << 26 | 0x18),
        "dmuh" => rrr(22 << 26 | 0x58),
        "dmulu" => rrr(22 << 26 | 0x98),
        "dmuhu" => rrr(22 << 26 | 0xd8),
        "ddiv" if r6 => rrr(22 << 26 | 0x118),
        "ddiv" => rr(22 << 26 | 0xab3c),
        "dmod" => rrr(22 << 26 | 0x158),
        "ddivu" if r6 => rrr(22 << 26 | 0x198),
        "ddivu" => rr(22 << 26 | 0xbb3c),
        "dmodu" => rrr(22 << 26 | 0x1d8),
        "mult" => rr(0x8b3c),
        "multu" => rr(0x9b3c),
        "madd" => rr(0xcb3c),
        "maddu" => rr(0xdb3c),
        "msub" => rr(0xeb3c),
        "msubu" => rr(0xfb3c),
        "dmult" => rr(22 << 26 | 0x8b3c),
        "dmultu" => rr(22 << 26 | 0x9b3c),
        "mfhi" => r_only(0x0d7c),
        "mflo" => r_only(0x1d7c),
        "mthi" => r_only(0x2d7c),
        "mtlo" => r_only(0x3d7c),
        "movn" => rrr(0x18),
        "movz" => rrr(0x58),
        "seleqz" => rrr(0x140),
        "selnez" => rrr(0x180),
        "seb" => rr(0x2b3c),
        "seh" => rr(0x3b3c),
        "wsbh" => rr(0x7b3c),
        "clo" => rr(0x4b3c),
        "clz" => rr(0x5b3c),
        "dclo" => rr(22 << 26 | 0x4b3c),
        "dclz" => rr(22 << 26 | 0x5b3c),
        "dsbh" => rr(22 << 26 | 0x7b3c),
        "dshd" => rr(22 << 26 | 0xfb3c),
        "bitswap" => rr(0x0b3c),
        "dbitswap" => rr(22 << 26 | 0x0b3c),
        "lsa" | "dlsa" => {
            let [rd, rs, rt, sh] = *ops else {
                return Err(Error::Operand);
            };
            let code = if name == "lsa" { 0x0f } else { 0x5800_0100 };
            build_micro(
                p,
                ip,
                code,
                &[as_gpr(rd)?, as_gpr(rs)?, as_gpr(rt)?, as_imm(sh)?],
            )
        }
        "align" | "dalign" => {
            let [rd, rs, rt, bp] = *ops else {
                return Err(Error::Operand);
            };
            let code = if name == "align" { 0x1f } else { 0x5800_001c };
            build_micro(
                p,
                ip,
                code,
                &[as_gpr(rd)?, as_gpr(rs)?, as_gpr(rt)?, as_imm(bp)?],
            )
        }
        "ins" | "ext" | "dextm" | "dextu" | "dext" | "dinsm" | "dinsu" | "dins" => {
            let [rt, rs, pos, size] = *ops else {
                return Err(Error::Operand);
            };
            let code = match name {
                "ins" => 0x0c,
                "ext" => 0x2c,
                "dextm" => 22 << 26 | 0x24,
                "dextu" => 22 << 26 | 0x14,
                "dext" => 22 << 26 | 0x2c,
                "dinsm" => 22 << 26 | 0x04,
                "dinsu" => 22 << 26 | 0x34,
                _ => 22 << 26 | 0x0c,
            };
            build_micro(
                p,
                ip,
                code,
                &[as_gpr(rt)?, as_gpr(rs)?, as_imm(pos)?, as_imm(size)?],
            )
        }
        "addi" => rri_s(4 << 26),
        "aui" => rri_u(4 << 26),
        "daui" => rri_u(60 << 26),
        "daddi" => rri_s(22 << 26 | 0x1c),
        "addiu" => rri_s(12 << 26),
        "ori" => rri_u(20 << 26),
        "daddiu" => rri_s(23 << 26),
        "xori" => rri_u(28 << 26),
        "slti" => rri_s(36 << 26),
        "sltiu" => rri_s(44 << 26),
        "andi" => rri_u(52 << 26),
        "lui" => {
            let [rt, imm] = *ops else {
                return Err(Error::Operand);
            };
            let code = if r6 { 4 << 26 | 1 } else { 0x41a0_0000 };
            build_micro(p, ip, code, &[as_gpr(rt)?, as_imm(imm)?])
        }
        "dahi" => match *ops {
            [rs, imm] => {
                let rs = as_gpr(rs)?;
                build_micro(p, ip, 16 << 26 | 17 << 21, &[rs, rs, as_imm(imm)?])
            }
            [a, b, imm] => build_micro(
                p,
                ip,
                16 << 26 | 17 << 21,
                &[as_gpr(a)?, as_gpr(b)?, as_imm(imm)?],
            ),
            _ => Err(Error::Operand),
        },
        "dati" => match *ops {
            [rs, imm] => {
                let rs = as_gpr(rs)?;
                build_micro(p, ip, 16 << 26 | 16 << 21, &[rs, rs, as_imm(imm)?])
            }
            [a, b, imm] => build_micro(
                p,
                ip,
                16 << 26 | 16 << 21,
                &[as_gpr(a)?, as_gpr(b)?, as_imm(imm)?],
            ),
            _ => Err(Error::Operand),
        },

        // Memory
        "lbu" => mem_op(5 << 26, 8),
        "sb" => mem_op(6 << 26, 8),
        "lb" => mem_op(7 << 26, 8),
        "lhu" => mem_op(13 << 26, 16),
        "sh" => mem_op(14 << 26, 16),
        "lh" => mem_op(15 << 26, 16),
        "sd" => mem_op(54 << 26, 64),
        "ld" => mem_op(55 << 26, 64),
        "sw" => mem_op(62 << 26, 32),
        "lw" => {
            let [rt, m] = *ops else {
                return Err(Error::Operand);
            };
            let rt = as_gpr(rt)?;
            let m = as_mem(m, 32)?;
            if let Mem(mem) = m {
                if mem.base == 29
                    && let Ok(short) = build_micro(p, ip, 18 << 26, &[rt, m])
                {
                    return Ok(short);
                }
                if mem.base == 28
                    && let Ok(short) = build_micro(p, ip, 25 << 26, &[rt, m])
                {
                    return Ok(short);
                }
            }
            build_micro(p, ip, 63 << 26, &[rt, m])
        }
        "lwxs" => mem_op(0x118, 32),
        "lwl" => mem_op(24 << 26, 32),
        "lwr" => mem_op(24 << 26 | 0x1000, 32),
        "swl" => mem_op(24 << 26 | 0x8000, 32),
        "swr" => mem_op(24 << 26 | 0x9000, 32),
        "ldl" => mem_op(24 << 26 | 0x4000, 64),
        "ldr" => mem_op(24 << 26 | 0x5000, 64),
        "sdl" => mem_op(24 << 26 | 0xc000, 64),
        "sdr" => mem_op(24 << 26 | 0xd000, 64),
        "lwu" => mem_op(24 << 26 | 0xe000, 32),
        "lwp" => mem_op(0x2000_1000, 64),
        "swp" => mem_op(0x2000_9000, 64),
        "ldp" => mem_op(0x2000_4000, 128),
        "sdp" => mem_op(0x2000_c000, 128),
        "lwm32" | "swm32" | "ldm" | "sdm" => {
            let [list, m] = *ops else {
                return Err(Error::Operand);
            };
            let code = match name {
                "lwm32" => 0x2000_5000,
                "swm32" => 0x2000_d000,
                "ldm" => 0x2000_7000,
                _ => 0x2000_f000,
            };
            build_micro(p, ip, code, &[as_imm(list)?, as_mem_any(m, 0)?])
        }
        "cache" => hint_op(0x2000_6000),
        "pref" => hint_op(0x6000_2000),
        "synci" => {
            let [m] = *ops else {
                return Err(Error::Operand);
            };
            build_micro(
                p,
                ip,
                (16 << 26) | (if r6 { 12 } else { 16 } << 21),
                &[as_mem(m, 0)?],
            )
        }
        "lbue" => mem_op(24 << 26 | 0x6000, 8),
        "lhue" => mem_op(24 << 26 | 0x6200, 16),
        "lwle" => mem_op(24 << 26 | 0x6400, 32),
        "lwre" => mem_op(24 << 26 | 0x6600, 32),
        "lbe" => mem_op(24 << 26 | 0x6800, 8),
        "lhe" => mem_op(24 << 26 | 0x6a00, 16),
        "lwe" => mem_op(24 << 26 | 0x6e00, 32),
        "swle" => mem_op(24 << 26 | 0xa000, 32),
        "swre" => mem_op(24 << 26 | 0xa200, 32),
        "prefe" => hint_op(24 << 26 | 0xa400),
        "cachee" => hint_op(24 << 26 | 0xa600),
        "sbe" => mem_op(24 << 26 | 0xa800, 8),
        "she" => mem_op(24 << 26 | 0xaa00, 16),
        "swe" => mem_op(24 << 26 | 0xae00, 32),

        // Atomics
        "ll" => mem_op(24 << 26 | 0x3000, 32),
        "sc" => mem_op(24 << 26 | 0xb000, 32),
        "lld" => mem_op(24 << 26 | 0x7000, 64),
        "scd" => mem_op(24 << 26 | 0xf000, 64),
        "lle" => mem_op(24 << 26 | 0x6c00, 32),
        "sce" => mem_op(24 << 26 | 0xac00, 32),
        "llwp" | "scwp" | "lldp" | "scdp" | "llwpe" | "scwpe" => {
            let [rt, rd, m] = *ops else {
                return Err(Error::Operand);
            };
            let (code, width) = match name {
                "llwp" => (24 << 26 | 0x1000, 64),
                "scwp" => (24 << 26 | 0x9000, 64),
                "lldp" => (24 << 26 | 0x5000, 128),
                "scdp" => (24 << 26 | 0xd000, 128),
                "llwpe" => (24 << 26 | 0x6400, 64),
                _ => (24 << 26 | 0xa000, 64),
            };
            build_micro(p, ip, code, &[as_gpr(rt)?, as_gpr(rd)?, as_mem(m, width)?])
        }

        // Branches & jumps
        "jalr" | "jalr.hb" | "jalrs" | "jalrs.hb" | "jalrc" | "jalrc.hb" => {
            let code = match name {
                "jalr" => 0x0f3c,
                "jalr.hb" => 0x1f3c,
                "jalrs" => 0x4f3c,
                "jalrs.hb" => 0x5f3c,
                "jalrc" => 0x0f3c,
                _ => 0x1f3c,
            };
            match *ops {
                [rs] => build_micro(p, ip, code, &[Reg(31), as_gpr(rs)?]),
                [rt, rs] => build_micro(p, ip, code, &[as_gpr(rt)?, as_gpr(rs)?]),
                _ => Err(Error::Operand),
            }
        }
        "bltz" => br1(16 << 26),
        "bltzal" => br1(16 << 26 | 1 << 21),
        "bgez" => br1(16 << 26 | 2 << 21),
        "bgezal" => br1(16 << 26 | 3 << 21),
        "blez" => br1(16 << 26 | 4 << 21),
        "bgtz" => br1(16 << 26 | 6 << 21),
        "bltzals" => br1(16 << 26 | 17 << 21),
        "bgezals" => br1(16 << 26 | 19 << 21),
        "beq" => br2(37 << 26),
        "bne" => br2(45 << 26),
        "bc" => br0(37 << 26),
        "balc" => br0(45 << 26),
        "jals" => br0(29 << 26),
        "j" => br0(53 << 26),
        "jalx" => br0(60 << 26),
        "jal" => br0(61 << 26),
        "beqzc" => br1(if r6 { 32 << 26 } else { 16 << 26 | 7 << 21 }),
        "bnezc" => br1(if r6 { 40 << 26 } else { 16 << 26 | 5 << 21 }),
        "jic" | "jialc" => {
            let [rt, off] = *ops else {
                return Err(Error::Operand);
            };
            let code = if name == "jic" {
                32 << 26 | 1
            } else {
                40 << 26 | 1
            };
            build_micro(p, ip, code, &[as_gpr(rt)?, as_signed(off)?])
        }
        "bovc" => br2(29 << 26 | 3),
        "bnvc" => br2(31 << 26 | 3),
        "beqc" => br2(29 << 26),
        "bnec" => br2(31 << 26),
        "bgeuc" => br2(48 << 26),
        "bltuc" => br2(56 << 26),
        "bltc" => br2(53 << 26),
        "bgec" => br2(61 << 26),
        "beqzalc" => br1(29 << 26 | 1),
        "bnezalc" => br1(31 << 26 | 1),
        "blezalc" => br1(48 << 26 | 1),
        "bgezalc" => br1(48 << 26 | 2),
        "bgtzalc" => br1(56 << 26 | 1),
        "bltzalc" => br1(56 << 26 | 2),
        "bgtzc" => br1(53 << 26 | 1),
        "bltzc" => br1(53 << 26 | 2),
        "blezc" => br1(61 << 26 | 1),
        "bgezc" => br1(61 << 26 | 2),
        "addiupc" => {
            let [rt, t] = *ops else {
                return Err(Error::Operand);
            };
            build_micro(p, ip, 30 << 26, &[as_gpr(rt)?, as_target(t)?])
        }
        "auipc" | "aluipc" => {
            let [rt, t] = *ops else {
                return Err(Error::Operand);
            };
            let code = if name == "auipc" {
                0x781e_0000
            } else {
                0x781f_0000
            };
            build_micro(p, ip, code, &[as_gpr(rt)?, as_target(t)?])
        }
        "lwpc" | "lwupc" | "ldpc" => {
            let [rt, m] = *ops else {
                return Err(Error::Operand);
            };
            let (code, width) = match name {
                "lwpc" => (0x7808_0000, 32),
                "lwupc" => (0x7810_0000, 32),
                _ => (0x7818_0000, 64),
            };
            build_micro(p, ip, code, &[as_gpr(rt)?, as_pc_mem(m, width)?])
        }

        // Traps / system / COP0 / COP2
        "syscall" => match *ops {
            [] => build_micro(p, ip, 0x8b7c, &[Imm(0)]),
            [v] => build_micro(p, ip, 0x8b7c, &[as_imm(v)?]),
            _ => Err(Error::Operand),
        },
        "break" => match *ops {
            [] => build_micro(p, ip, 7, &[Imm(0), Imm(0)]),
            [a] => build_micro(p, ip, 7, &[as_imm(a)?, Imm(0)]),
            [a, b] => build_micro(p, ip, 7, &[as_imm(a)?, as_imm(b)?]),
            _ => Err(Error::Operand),
        },
        "sdbbp" | "wait" | "sigrie" | "sync" => {
            let code = match name {
                "sdbbp" => 0xdb7c,
                "wait" => 0x937c,
                "sigrie" => 63,
                _ => 0x6b7c,
            };
            match *ops {
                [] => build_micro(p, ip, code, &[Imm(0)]),
                [v] => build_micro(p, ip, code, &[as_imm(v)?]),
                _ => Err(Error::Operand),
            }
        }
        "teq" => trap_rr(0x03c),
        "tge" => trap_rr(0x23c),
        "tgeu" => trap_rr(0x43c),
        "tlt" => trap_rr(0x83c),
        "tltu" => trap_rr(0xa3c),
        "tne" => trap_rr(0xc3c),
        "tlti" => trap_ri(16 << 26 | 8 << 21),
        "tgei" => trap_ri(16 << 26 | 9 << 21),
        "tltiu" => trap_ri(16 << 26 | 10 << 21),
        "tgeiu" => trap_ri(16 << 26 | 11 << 21),
        "tnei" => trap_ri(16 << 26 | 12 << 21),
        "teqi" => trap_ri(16 << 26 | 14 << 21),
        "mfc0" => cop0_xfer(0xfc),
        "mtc0" => cop0_xfer(0x2fc),
        "mfhc0" => cop0_xfer(0xf4),
        "mthc0" => cop0_xfer(0x2f4),
        "dmfc0" => cop0_xfer(22 << 26 | 0xfc),
        "dmtc0" => cop0_xfer(22 << 26 | 0x2fc),
        "rdpgpr" => {
            let [rt, rs] = *ops else {
                return Err(Error::Operand);
            };
            build_micro(p, ip, 0xe17c, &[as_gpr(rt)?, as_bank(Bank::Shadow, rs)?])
        }
        "wrpgpr" => {
            let [rd, rs] = *ops else {
                return Err(Error::Operand);
            };
            build_micro(p, ip, 0xf17c, &[as_bank(Bank::Shadow, rd)?, as_gpr(rs)?])
        }
        "di" | "ei" | "dvp" | "evp" => {
            let code = match name {
                "di" => 0x477c,
                "ei" => 0x577c,
                "dvp" => 0x197c,
                _ => 0x397c,
            };
            match *ops {
                [] => build_micro(p, ip, code, &[Reg(0)]),
                [r] => build_micro(p, ip, code, &[as_gpr(r)?]),
                _ => Err(Error::Operand),
            }
        }
        "tlbp" => no_ops(0x037c),
        "tlbr" => no_ops(0x137c),
        "tlbwi" => no_ops(0x237c),
        "tlbwr" => no_ops(0x337c),
        "tlbinv" => no_ops(0x437c),
        "tlbinvf" => no_ops(0x537c),
        "deret" => no_ops(0xe37c),
        "eret" => no_ops(0xf37c),
        "eretnc" => no_ops(0x1f37c),
        "rdhwr" => {
            let code = if r6 { 0x1c0 } else { 0x6b3c };
            match *ops {
                [rt, rd] => build_micro(
                    p,
                    ip,
                    code,
                    &[as_gpr(rt)?, as_bank(Bank::Hardware, rd)?, Imm(0)],
                ),
                [rt, rd, sel] => build_micro(
                    p,
                    ip,
                    code,
                    &[as_gpr(rt)?, as_bank(Bank::Hardware, rd)?, as_imm(sel)?],
                ),
                _ => Err(Error::Operand),
            }
        }
        "mfc2" => cop2_xfer(0x4d3c, Bank::Cop2),
        "mtc2" => cop2_xfer(0x5d3c, Bank::Cop2),
        "dmfc2" => cop2_xfer(0x6d3c, Bank::Cop2),
        "dmtc2" => cop2_xfer(0x7d3c, Bank::Cop2),
        "mfhc2" => cop2_xfer(0x8d3c, Bank::Cop2),
        "mthc2" => cop2_xfer(0x9d3c, Bank::Cop2),
        "cfc2" => cop2_xfer(0xcd3c, Bank::Cop2Control),
        "ctc2" => cop2_xfer(0xdd3c, Bank::Cop2Control),
        "cop2" => {
            let [v] = *ops else {
                return Err(Error::Operand);
            };
            build_micro(p, ip, 2, &[as_imm(v)?])
        }
        "bc2f" | "bc2t" => {
            let code = 16 << 26 | if name == "bc2f" { 20 } else { 21 } << 21;
            match *ops {
                [t] => build_micro(
                    p,
                    ip,
                    code,
                    &[Reg(Bank::Cop2Condition.id(0)?), as_target(t)?],
                ),
                [cc, t] => build_micro(
                    p,
                    ip,
                    code,
                    &[as_bank(Bank::Cop2Condition, cc)?, as_target(t)?],
                ),
                _ => Err(Error::Operand),
            }
        }
        "bc2eqzc" | "bc2nezc" => {
            let [rt, t] = *ops else {
                return Err(Error::Operand);
            };
            let code = 16 << 26 | if name == "bc2eqzc" { 10 } else { 11 } << 21;
            build_micro(p, ip, code, &[as_bank(Bank::Cop2, rt)?, as_target(t)?])
        }
        "lwc2" | "swc2" | "ldc2" | "sdc2" => {
            let [rt, m] = *ops else {
                return Err(Error::Operand);
            };
            let (code, width) = match name {
                "lwc2" => (0x2000_0000, 32),
                "swc2" => (0x2000_8000, 32),
                "ldc2" => (0x2000_2000, 64),
                _ => (0x2000_a000, 64),
            };
            build_micro(p, ip, code, &[as_bank(Bank::Cop2, rt)?, as_mem(m, width)?])
        }
        _ => Err(Error::Unsupported),
    }
}

fn select_micro_fp(
    p: Profile,
    ip: u64,
    name: &str,
    ops: &[Operand<'_>],
) -> Result<Option<Instruction<'static>>> {
    let r6 = p.options & R6 != 0;
    let f = 0x5400_0000u32;
    let inst = match name {
        "mfc1" | "dmfc1" | "cfc1" | "mfhc1" | "mtc1" | "dmtc1" | "ctc1" | "mthc1" => {
            let [rt, fs] = *ops else {
                return Err(Error::Operand);
            };
            let (low, ctl, wide) = match name {
                "mfc1" => (0x203b, false, false),
                "dmfc1" => (0x243b, false, true),
                "cfc1" => (0x103b, true, false),
                "mfhc1" => (0x303b, false, false),
                "mtc1" => (0x283b, false, false),
                "dmtc1" => (0x2c3b, false, true),
                "ctc1" => (0x183b, true, false),
                _ => (0x383b, false, false),
            };
            let second = if ctl {
                as_fp_ctl(fs)?
            } else {
                as_fpr(p, fs, if wide { 64 } else { 32 })?
            };
            build_micro(p, ip, f | low, &[as_gpr(rt)?, second])?
        }
        "movf" | "movt" => {
            let [rd, rs, cc] = *ops else {
                return Err(Error::Operand);
            };
            let low = if name == "movt" { 0x097b } else { 0x017b };
            build_micro(p, ip, f | low, &[as_gpr(rd)?, as_gpr(rs)?, as_fcc(cc)?])?
        }
        "bc1f" | "bc1t" => {
            let code = if name == "bc1t" {
                0x43a0_0000
            } else {
                0x4380_0000
            };
            match *ops {
                [t] => build_micro(p, ip, code, &[Reg(fcc(0)?), as_target(t)?])?,
                [cc, t] => build_micro(p, ip, code, &[as_fcc(cc)?, as_target(t)?])?,
                _ => return Err(Error::Operand),
            }
        }
        "bc1eqzc" | "bc1nezc" => {
            let [ft, t] = *ops else {
                return Err(Error::Operand);
            };
            let code = if name == "bc1eqzc" {
                0x4100_0000
            } else {
                0x4120_0000
            };
            build_micro(p, ip, code, &[as_fpr(p, ft, 32)?, as_target(t)?])?
        }
        "lwc1" | "swc1" | "ldc1" | "sdc1" => {
            let [ft, m] = *ops else {
                return Err(Error::Operand);
            };
            let (code, width) = match name {
                "swc1" => (38 << 26, 32),
                "lwc1" => (39 << 26, 32),
                "sdc1" => (46 << 26, 64),
                _ => (47 << 26, 64),
            };
            build_micro(p, ip, code, &[as_fpr(p, ft, width)?, as_mem(m, width)?])?
        }
        "lwxc1" | "swxc1" | "ldxc1" | "sdxc1" | "luxc1" | "suxc1" => {
            let [ft, m] = *ops else {
                return Err(Error::Operand);
            };
            let (low, width) = match name {
                "lwxc1" => (0x048, 32),
                "swxc1" => (0x088, 32),
                "ldxc1" => (0x0c8, 64),
                "sdxc1" => (0x108, 64),
                "luxc1" => (0x148, 64),
                _ => (0x188, 64),
            };
            build_micro(p, ip, f | low, &[as_fpr(p, ft, width)?, as_mem(m, width)?])?
        }
        "prefx" => {
            let [hint, m] = *ops else {
                return Err(Error::Operand);
            };
            build_micro(p, ip, f | 0x1a0, &[as_imm(hint)?, as_mem(m, 0)?])?
        }
        "alnv.ps" => {
            let [fd, fs, ft, rs] = *ops else {
                return Err(Error::Operand);
            };
            build_micro(
                p,
                ip,
                f | 0x19,
                &[
                    as_fpr(p, fd, 64)?,
                    as_fpr(p, fs, 64)?,
                    as_fpr(p, ft, 64)?,
                    as_gpr(rs)?,
                ],
            )?
        }
        "cvt.ps.s" => {
            let [fd, fs, ft] = *ops else {
                return Err(Error::Operand);
            };
            build_micro(
                p,
                ip,
                f | 0x180,
                &[as_fpr(p, fd, 64)?, as_fpr(p, fs, 32)?, as_fpr(p, ft, 32)?],
            )?
        }
        "cvt.s.pl" | "cvt.s.pu" => {
            let [fd, fs] = *ops else {
                return Err(Error::Operand);
            };
            let low = if name == "cvt.s.pu" { 0x293b } else { 0x213b };
            build_micro(p, ip, f | low, &[as_fpr(p, fd, 32)?, as_fpr(p, fs, 64)?])?
        }
        _ => {
            if let Some(rest) = name.strip_prefix("cvt.")
                && let Some((dst_s, src_s)) = rest.split_once('.')
            {
                let (low, dst_bits, src_bits) = match (dst_s, src_s) {
                    ("s", "d") => (0x1b7b, 32, 64),
                    ("s", "w") => (0x3b7b, 32, 32),
                    ("s", "l") => (0x5b7b, 32, 64),
                    ("d", "s") => (0x137b, 64, 32),
                    ("d", "w") => (0x337b, 64, 32),
                    ("d", "l") => (0x537b, 64, 64),
                    ("w", "s") => (0x093b, 32, 32),
                    ("w", "d") => (0x493b, 32, 64),
                    ("l", "s") => (0x013b, 64, 32),
                    ("l", "d") => (0x413b, 64, 64),
                    _ => return Err(Error::Unsupported),
                };
                let [fd, fs] = *ops else {
                    return Err(Error::Operand);
                };
                return Ok(Some(build_micro(
                    p,
                    ip,
                    f | low,
                    &[as_fpr(p, fd, dst_bits)?, as_fpr(p, fs, src_bits)?],
                )?));
            }
            if !r6
                && let Some(rest) = name.strip_prefix("c.")
                && let Some((cond_s, fmt_s)) = rest.rsplit_once('.')
                && let Some(pred) = fp_cmp_pred(cond_s, false)
                && let Some((fi, bits)) = parse_fp_fmt(fmt_s)
            {
                let code = f | 0x3c | (fi << 10) | (pred << 6);
                return Ok(Some(match *ops {
                    [fs, ft] => build_micro(
                        p,
                        ip,
                        code,
                        &[Reg(fcc(0)?), as_fpr(p, fs, bits)?, as_fpr(p, ft, bits)?],
                    )?,
                    [cc, fs, ft] => build_micro(
                        p,
                        ip,
                        code,
                        &[as_fcc(cc)?, as_fpr(p, fs, bits)?, as_fpr(p, ft, bits)?],
                    )?,
                    _ => return Err(Error::Operand),
                }));
            }
            if r6
                && let Some(rest) = name.strip_prefix("cmp.")
                && let Some((cond_s, fmt_s)) = rest.rsplit_once('.')
                && let Some(pred) = fp_cmp_pred(cond_s, true)
                && let Some((fi, bits)) = parse_fp_fmt(fmt_s)
                && fi < 2
            {
                let [fd, fs, ft] = *ops else {
                    return Err(Error::Operand);
                };
                let code = f | (if fi == 0 { 0x05 } else { 0x15 }) | (pred << 6);
                return Ok(Some(build_micro(
                    p,
                    ip,
                    code,
                    &[
                        as_fpr(p, fd, bits)?,
                        as_fpr(p, fs, bits)?,
                        as_fpr(p, ft, bits)?,
                    ],
                )?));
            }
            let Some((op_s, fmt_s)) = name.rsplit_once('.') else {
                return Ok(None);
            };
            let Some((fi, bits)) = parse_fp_fmt(fmt_s) else {
                return Ok(None);
            };
            match op_s {
                "add" | "sub" | "mul" | "div" => {
                    let op = match op_s {
                        "add" => 0,
                        "sub" => 1,
                        "mul" => 2,
                        _ => 3,
                    };
                    let [fd, fs, ft] = *ops else {
                        return Err(Error::Operand);
                    };
                    build_micro(
                        p,
                        ip,
                        f | 0x30 | (fi << 8) | (op << 6),
                        &[
                            as_fpr(p, fd, bits)?,
                            as_fpr(p, fs, bits)?,
                            as_fpr(p, ft, bits)?,
                        ],
                    )?
                }
                "pll" | "plu" | "pul" | "puu" if fi == 2 => {
                    let low = match op_s {
                        "pll" => 0x080,
                        "plu" => 0x0c0,
                        "pul" => 0x100,
                        _ => 0x140,
                    };
                    let [fd, fs, ft] = *ops else {
                        return Err(Error::Operand);
                    };
                    build_micro(
                        p,
                        ip,
                        f | low,
                        &[as_fpr(p, fd, 64)?, as_fpr(p, fs, 64)?, as_fpr(p, ft, 64)?],
                    )?
                }
                "sel" | "seleqz" | "selnez" | "maddf" | "msubf" | "min" | "mina" | "max"
                | "maxa" => {
                    let low = match op_s {
                        "seleqz" => 0x038,
                        "selnez" => 0x078,
                        "sel" => 0x0b8,
                        "maddf" => 0x1b8,
                        "msubf" => 0x1f8,
                        "min" => 0x003,
                        "mina" => 0x023,
                        "max" => 0x00b,
                        _ => 0x02b,
                    };
                    let [fd, fs, ft] = *ops else {
                        return Err(Error::Operand);
                    };
                    build_micro(
                        p,
                        ip,
                        f | low | (fi << 9),
                        &[
                            as_fpr(p, fd, bits)?,
                            as_fpr(p, fs, bits)?,
                            as_fpr(p, ft, bits)?,
                        ],
                    )?
                }
                "rint" | "class" => {
                    let low = if op_s == "rint" { 0x020 } else { 0x060 };
                    let [fd, fs] = *ops else {
                        return Err(Error::Operand);
                    };
                    build_micro(
                        p,
                        ip,
                        f | low | (fi << 9),
                        &[as_fpr(p, fd, bits)?, as_fpr(p, fs, bits)?],
                    )?
                }
                "mov" | "abs" | "neg" => {
                    let base = match op_s {
                        "mov" => 0x007b,
                        "abs" => 0x037b,
                        _ => 0x0b7b,
                    };
                    let [fd, fs] = *ops else {
                        return Err(Error::Operand);
                    };
                    build_micro(
                        p,
                        ip,
                        f | (fi << 13) | base,
                        &[as_fpr(p, fd, bits)?, as_fpr(p, fs, bits)?],
                    )?
                }
                "sqrt" | "rsqrt" | "recip" => {
                    let base = match op_s {
                        "sqrt" => 0x0a3b,
                        "rsqrt" => 0x023b,
                        _ => 0x123b,
                    };
                    let [fd, fs] = *ops else {
                        return Err(Error::Operand);
                    };
                    build_micro(
                        p,
                        ip,
                        f | (fi << 14) | base,
                        &[as_fpr(p, fd, bits)?, as_fpr(p, fs, bits)?],
                    )?
                }
                "round.l" | "trunc.l" | "ceil.l" | "floor.l" | "round.w" | "trunc.w" | "ceil.w"
                | "floor.w" => {
                    let (base, dst_bits) = match op_s {
                        "round.l" => (0x333b, 64),
                        "trunc.l" => (0x233b, 64),
                        "ceil.l" => (0x133b, 64),
                        "floor.l" => (0x033b, 64),
                        "round.w" => (0x3b3b, 32),
                        "trunc.w" => (0x2b3b, 32),
                        "ceil.w" => (0x1b3b, 32),
                        _ => (0x0b3b, 32),
                    };
                    let [fd, fs] = *ops else {
                        return Err(Error::Operand);
                    };
                    build_micro(
                        p,
                        ip,
                        f | (fi << 14) | base,
                        &[as_fpr(p, fd, dst_bits)?, as_fpr(p, fs, bits)?],
                    )?
                }
                "movf" | "movt" => {
                    let [fd, fs, cc] = *ops else {
                        return Err(Error::Operand);
                    };
                    let low = if op_s == "movt" { 0x60 } else { 0x20 };
                    build_micro(
                        p,
                        ip,
                        f | low | (fi << 9),
                        &[as_fpr(p, fd, bits)?, as_fpr(p, fs, bits)?, as_fcc(cc)?],
                    )?
                }
                "movz" | "movn" => {
                    let [fd, fs, rt] = *ops else {
                        return Err(Error::Operand);
                    };
                    let low = if op_s == "movz" { 0x78 } else { 0x38 };
                    build_micro(
                        p,
                        ip,
                        f | low | (fi << 8),
                        &[as_fpr(p, fd, bits)?, as_fpr(p, fs, bits)?, as_gpr(rt)?],
                    )?
                }
                "madd" | "msub" | "nmadd" | "nmsub" => {
                    let [fd, fr, fs, ft] = *ops else {
                        return Err(Error::Operand);
                    };
                    let k = match op_s {
                        "madd" => 1,
                        "nmadd" => 2,
                        "msub" => 33,
                        _ => 34,
                    } | (fi << 3);
                    build_micro(
                        p,
                        ip,
                        f | k,
                        &[
                            as_fpr(p, fd, bits)?,
                            as_fpr(p, fr, bits)?,
                            as_fpr(p, fs, bits)?,
                            as_fpr(p, ft, bits)?,
                        ],
                    )?
                }
                _ => return Ok(None),
            }
        }
    };
    Ok(Some(inst))
}

fn try_mips16(
    p: Profile,
    ip: u64,
    form: mips16::Form,
    args: &[Operand<'_>],
) -> Result<Instruction<'static>> {
    match mips16::assemble(p, ip, form, false, args) {
        Err(Error::Range | Error::Alignment) if form.extensible() => {
            mips16::assemble(p, ip, form, true, args)
        }
        other => other,
    }
}

fn try_mips16_e2(
    p: Profile,
    ip: u64,
    form: mips16::e2::Form,
    args: &[Operand<'_>],
) -> Result<Instruction<'static>> {
    mips16::e2::assemble(p, ip, form, args)
}

fn select_mips16(
    p: Profile,
    ip: u64,
    name: &str,
    ops: &[Operand<'_>],
) -> Result<Instruction<'static>> {
    use mips16::Form as F;
    use mips16::e2::Form as E;
    let e2 = p.options & MIPS16E2 != 0;

    // Explicit MIPS16e2 forms first when applicable.
    if e2 {
        match name {
            "lui" => {
                let [x, imm] = *ops else {
                    return Err(Error::Operand);
                };
                return try_mips16_e2(p, ip, E::Lui, &[as_gpr(x)?, as_imm(imm)?]);
            }
            "andi" | "ori" | "xori" => {
                let [x, imm] = *ops else {
                    return Err(Error::Operand);
                };
                let form = match name {
                    "andi" => E::Andi,
                    "ori" => E::Ori,
                    _ => E::Xori,
                };
                return try_mips16_e2(p, ip, form, &[as_gpr(x)?, as_imm(imm)?]);
            }
            "ll" | "sc" | "lwl" | "lwr" | "swl" | "swr" => {
                let [x, m] = *ops else {
                    return Err(Error::Operand);
                };
                let form = match name {
                    "ll" => E::Ll,
                    "sc" => E::Sc,
                    "lwl" => E::Lwl,
                    "lwr" => E::Lwr,
                    "swl" => E::Swl,
                    _ => E::Swr,
                };
                return try_mips16_e2(p, ip, form, &[as_gpr(x)?, as_mem(m, 32)?]);
            }
            "pref" | "cache" => {
                let [hint, m] = *ops else {
                    return Err(Error::Operand);
                };
                let form = if name == "pref" { E::Pref } else { E::Cache };
                return try_mips16_e2(p, ip, form, &[as_imm(hint)?, as_mem(m, 0)?]);
            }
            "ext" => {
                let [y, x, pos, size] = *ops else {
                    return Err(Error::Operand);
                };
                return try_mips16_e2(
                    p,
                    ip,
                    E::Ext,
                    &[as_gpr(y)?, as_gpr(x)?, as_imm(pos)?, as_imm(size)?],
                );
            }
            "ins" => {
                let [y, x, pos, size] = *ops else {
                    return Err(Error::Operand);
                };
                let x = as_gpr(x)?;
                let form = if x == Reg(0) { E::InsZero } else { E::Ins };
                return try_mips16_e2(p, ip, form, &[as_gpr(y)?, x, as_imm(pos)?, as_imm(size)?]);
            }
            "movn" | "movz" => {
                let [x, src, y] = *ops else {
                    return Err(Error::Operand);
                };
                let src = as_gpr(src)?;
                let form = match (name, src == Reg(0)) {
                    ("movn", false) => E::Movn,
                    ("movn", true) => E::MovnZero,
                    (_, false) => E::Movz,
                    (_, true) => E::MovzZero,
                };
                return try_mips16_e2(p, ip, form, &[as_gpr(x)?, src, as_gpr(y)?]);
            }
            "movtn" | "movtz" => {
                let [x, src] = *ops else {
                    return Err(Error::Operand);
                };
                let src = as_gpr(src)?;
                let form = match (name, src == Reg(0)) {
                    ("movtn", false) => E::Movtn,
                    ("movtn", true) => E::MovtnZero,
                    (_, false) => E::Movtz,
                    (_, true) => E::MovtzZero,
                };
                return try_mips16_e2(p, ip, form, &[as_gpr(x)?, src]);
            }
            "ehb" | "pause" if ops.is_empty() => {
                let form = if name == "ehb" { E::Ehb } else { E::Pause };
                return try_mips16_e2(p, ip, form, &[]);
            }
            "sync" => {
                let args = match *ops {
                    [] => [Imm(0)],
                    [v] => [as_imm(v)?],
                    _ => return Err(Error::Operand),
                };
                return try_mips16_e2(p, ip, E::Sync, &args);
            }
            "rdhwr" => {
                let [y, rd] = *ops else {
                    return Err(Error::Operand);
                };
                return try_mips16_e2(p, ip, E::Rdhwr, &[as_gpr(y)?, as_index(rd)?]);
            }
            "mfc0" | "mtc0" => {
                let form = if name == "mfc0" { E::Mfc0 } else { E::Mtc0 };
                return match *ops {
                    [y, rd] => try_mips16_e2(p, ip, form, &[as_gpr(y)?, as_index(rd)?, Imm(0)]),
                    [y, rd, sel] => {
                        try_mips16_e2(p, ip, form, &[as_gpr(y)?, as_index(rd)?, as_imm(sel)?])
                    }
                    _ => Err(Error::Operand),
                };
            }
            "di" | "ei" | "dmt" | "emt" | "dvpe" | "evpe" => {
                let (no_reg, with_reg) = match name {
                    "di" => (E::Di, E::DiReg),
                    "ei" => (E::Ei, E::EiReg),
                    "dmt" => (E::Dmt, E::DmtReg),
                    "emt" => (E::Emt, E::EmtReg),
                    "dvpe" => (E::Dvpe, E::DvpeReg),
                    _ => (E::Evpe, E::EvpeReg),
                };
                return match *ops {
                    [] => try_mips16_e2(p, ip, no_reg, &[]),
                    [y] => try_mips16_e2(p, ip, with_reg, &[as_gpr(y)?]),
                    _ => Err(Error::Operand),
                };
            }
            _ => {}
        }
    }

    match name {
        "nop" if ops.is_empty() => mips16::assemble(p, ip, F::MoveTo, false, &[Reg(0), Reg(16)]),
        "addiu" => match *ops {
            [a, b] => {
                let a = as_gpr(a)?;
                if let To(t) = b {
                    try_mips16(p, ip, F::AddiuPc, &[a, To(t)])
                } else {
                    let v = as_signed(b)?;
                    if a == Reg(29) {
                        try_mips16(p, ip, F::AdjustSp, &[a, v])
                    } else {
                        try_mips16(p, ip, F::Addiu, &[a, v])
                    }
                }
            }
            [a, b, c] => {
                let a = as_gpr(a)?;
                let b = as_gpr(b)?;
                let v = as_signed(c)?;
                if e2 && b == Reg(28) {
                    try_mips16_e2(p, ip, E::AddiuGp, &[a, b, v])
                } else if a == Reg(29) && b == Reg(29) {
                    try_mips16(p, ip, F::AdjustSp, &[a, v])
                } else if b == Reg(29) {
                    try_mips16(p, ip, F::AddiuSp, &[a, b, v])
                } else if a == b {
                    try_mips16(p, ip, F::Addiu, &[a, v])
                } else {
                    try_mips16(p, ip, F::Addiu3, &[a, b, v])
                }
            }
            _ => Err(Error::Operand),
        },
        "b" => {
            let [t] = *ops else {
                return Err(Error::Operand);
            };
            try_mips16(p, ip, F::B, &[as_target(t)?])
        }
        "bteqz" | "btnez" => {
            let [t] = *ops else {
                return Err(Error::Operand);
            };
            let form = if name == "bteqz" { F::Bteqz } else { F::Btnez };
            try_mips16(p, ip, form, &[as_target(t)?])
        }
        "beqz" | "bnez" => {
            let [x, t] = *ops else {
                return Err(Error::Operand);
            };
            let form = if name == "beqz" { F::Beqz } else { F::Bnez };
            try_mips16(p, ip, form, &[as_gpr(x)?, as_target(t)?])
        }
        "jal" | "jalx" => {
            let [t] = *ops else {
                return Err(Error::Operand);
            };
            let form = if name == "jal" { F::Jal } else { F::Jalx };
            mips16::assemble(p, ip, form, false, &[as_target(t)?])
        }
        "jr" | "jrc" => {
            let [r] = *ops else {
                return Err(Error::Operand);
            };
            let r = as_gpr(r)?;
            let form = match (name, r == Reg(31)) {
                ("jr", true) => F::JrRa,
                ("jr", false) => F::Jr,
                (_, true) => F::JrcRa,
                (_, false) => F::Jrc,
            };
            mips16::assemble(p, ip, form, false, &[r])
        }
        "jalr" | "jalrc" => {
            let [r] = *ops else {
                return Err(Error::Operand);
            };
            let form = if name == "jalr" { F::Jalr } else { F::Jalrc };
            mips16::assemble(p, ip, form, false, &[as_gpr(r)?])
        }
        "sll" | "srl" | "sra" => {
            let [x, y, sh] = *ops else {
                return Err(Error::Operand);
            };
            let form = match name {
                "sll" => F::Sll,
                "srl" => F::Srl,
                _ => F::Sra,
            };
            try_mips16(p, ip, form, &[as_gpr(x)?, as_gpr(y)?, as_imm(sh)?])
        }
        "slti" | "sltiu" => {
            let [x, v] = *ops else {
                return Err(Error::Operand);
            };
            let form = if name == "slti" { F::Slti } else { F::Sltiu };
            try_mips16(p, ip, form, &[as_gpr(x)?, as_signed(v)?])
        }
        "li" | "cmpi" => {
            let [x, v] = *ops else {
                return Err(Error::Operand);
            };
            let form = if name == "li" { F::Li } else { F::Cmpi };
            try_mips16(p, ip, form, &[as_gpr(x)?, as_imm(v)?])
        }
        "move" => {
            let [dst, src] = *ops else {
                return Err(Error::Operand);
            };
            let dst = as_gpr(dst)?;
            let src = as_gpr(src)?;
            mips16::assemble(p, ip, F::MoveTo, false, &[dst, src])
                .or_else(|_| mips16::assemble(p, ip, F::MoveFrom, false, &[dst, src]))
        }
        "save" | "restore" => {
            let [a, b, c] = *ops else {
                return Err(Error::Operand);
            };
            let form = if name == "save" { F::Save } else { F::Restore };
            try_mips16(p, ip, form, &[as_imm(a)?, as_imm(b)?, as_imm(c)?])
        }
        "lb" | "lh" | "lw" | "lbu" | "lhu" | "sb" | "sh" | "sw" => {
            let [r, m] = *ops else {
                return Err(Error::Operand);
            };
            let r = as_gpr(r)?;
            let width = match name {
                "lb" | "lbu" | "sb" => 8,
                "lh" | "lhu" | "sh" => 16,
                _ => 32,
            };
            let m = as_mem(m, width)?;
            let Mem(mem) = m else { unreachable!() };
            if name == "lw" && mem.target.is_some() {
                return try_mips16(p, ip, F::LwPc, &[r, m]);
            }
            if e2 && mem.base == 28 {
                let form = match name {
                    "lb" => E::LbGp,
                    "lbu" => E::LbuGp,
                    "lh" => E::LhGp,
                    "lhu" => E::LhuGp,
                    "lw" => E::LwGp,
                    "sb" => E::SbGp,
                    "sh" => E::ShGp,
                    _ => E::SwGp,
                };
                return try_mips16_e2(p, ip, form, &[r, m]);
            }
            if mem.base == 29 {
                if name == "lw" {
                    return try_mips16(p, ip, F::LwSp, &[r, m]);
                }
                if name == "sw" {
                    if r == Reg(31) {
                        return try_mips16(p, ip, F::SwRa, &[r, m]);
                    }
                    return try_mips16(p, ip, F::SwSp, &[r, m]);
                }
            }
            let form = match name {
                "lb" => F::Lb,
                "lh" => F::Lh,
                "lw" => F::Lw,
                "lbu" => F::Lbu,
                "lhu" => F::Lhu,
                "sb" => F::Sb,
                "sh" => F::Sh,
                _ => F::Sw,
            };
            try_mips16(p, ip, form, &[r, m])
        }
        "addu" | "subu" => {
            let [d, x, y] = *ops else {
                return Err(Error::Operand);
            };
            let form = if name == "addu" { F::Addu } else { F::Subu };
            mips16::assemble(p, ip, form, false, &[as_gpr(d)?, as_gpr(x)?, as_gpr(y)?])
        }
        "and" | "or" | "xor" | "slt" | "sltu" | "cmp" | "neg" | "not" | "sllv" | "srlv"
        | "srav" | "mult" | "multu" | "div" | "divu" => {
            let [a, b] = *ops else {
                return Err(Error::Operand);
            };
            let form = match name {
                "and" => F::And,
                "or" => F::Or,
                "xor" => F::Xor,
                "slt" => F::Slt,
                "sltu" => F::Sltu,
                "cmp" => F::Cmp,
                "neg" => F::Neg,
                "not" => F::Not,
                "sllv" => F::Sllv,
                "srlv" => F::Srlv,
                "srav" => F::Srav,
                "mult" => F::Mult,
                "multu" => F::Multu,
                "div" => F::Div,
                _ => F::Divu,
            };
            mips16::assemble(p, ip, form, false, &[as_gpr(a)?, as_gpr(b)?])
        }
        "mfhi" | "mflo" | "zeb" | "zeh" | "seb" | "seh" => {
            let [x] = *ops else {
                return Err(Error::Operand);
            };
            let form = match name {
                "mfhi" => F::Mfhi,
                "mflo" => F::Mflo,
                "zeb" => F::Zeb,
                "zeh" => F::Zeh,
                "seb" => F::Seb,
                _ => F::Seh,
            };
            mips16::assemble(p, ip, form, false, &[as_gpr(x)?])
        }
        "break" | "sdbbp" => {
            let args = match *ops {
                [] => [Imm(0)],
                [v] => [as_imm(v)?],
                _ => return Err(Error::Operand),
            };
            let form = if name == "break" { F::Break } else { F::Sdbbp };
            mips16::assemble(p, ip, form, false, &args)
        }
        _ => Err(Error::Unsupported),
    }
}
