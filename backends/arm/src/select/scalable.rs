//! Scalable forms for which registers, mnemonic and immediates carry
//! all arrangement information. Never infer a Z or P element width from
//! the register number.
use super::*;

pub(super) fn select(
    p: Profile,
    ip: u64,
    name: &str,
    args: &[Operand<'_>],
    cc: Option<u8>,
) -> Option<Result<Instruction<'static>>> {
    if name.len() > 7 {
        return None;
    }
    let mut buffer = [0; 7];
    let key = &mut buffer[..name.len()];
    key.copy_from_slice(name.as_bytes());
    key.make_ascii_lowercase();
    let key = &*key;
    let sve = |code, args: &[Operand<'_>]| sve::assemble(p, ip, sve::Op::from_code(code), args);
    let sme = |op, args: &[Operand<'_>]| sme::assemble(p, ip, op, args);
    let result = match key {
        b"smstart" | b"smstop" => {
            let op = if key == b"smstart" {
                sme::Op::SMSTART
            } else {
                sme::Op::SMSTOP
            };
            match args {
                [] => sme(op, &[Imm(3)]),
                [Imm(0)] => Err(Error::Operand),
                _ => sme(op, args),
            }
        }
        b"addsvl" => sme(sme::Op::ADDSVL, args),
        b"addspl" => sme(sme::Op::ADDSPL, args),
        b"rdsvl" => sme(sme::Op::RDSVL, args),
        b"zero" => match args {
            [Reg(sme::ZT0)] => sme(sme::Op::ZERO_ZT0, args),
            [Reg(sme::ZA)] => sme(sme::Op::ZERO, &[Imm(255)]),
            [Imm(_)] => sme(sme::Op::ZERO, args),
            _ => Err(Error::Operand),
        },
        b"addvl" => sve(0x0420_5000, args),
        b"addpl" => sve(0x0460_5000, args),
        b"rdvl" => sve(0x04bf_5000, args),
        b"ctermeq" | b"ctermne" => {
            let x = matches!(args.first(), Some(Reg(32..=63)));
            sve(
                0x25a0_2000 | (u32::from(x) << 22) | (u32::from(key == b"ctermne") << 4),
                args,
            )
        }
        b"movprfx" => sve(0x0420_bc00, args),
        b"setffr" => sve(0x252c_9000, args),
        b"wrffr" => sve(0x2528_9000, args),
        b"rdffr" if args.len() == 1 => sve(0x2519_f000, args),
        b"rdffr" => sve(0x2518_f000, args),
        b"rdffrs" => sve(0x2558_f000, args),
        b"pfalse" => sve(0x2518_e400, args),
        b"pfirst" => sve(0x2558_c000, args),
        b"ptest" => sve(0x2550_c000, args),
        b"punpklo" => sve(0x0530_4000, args),
        b"punpkhi" => sve(0x0531_4000, args),
        _ => predicate(p, ip, key, args).or_else(|| count(p, ip, key, args))?,
    };
    Some(if cc.is_some() {
        Err(Error::Operand)
    } else {
        result
    })
}

fn predicate(
    p: Profile,
    ip: u64,
    key: &[u8],
    args: &[Operand<'_>],
) -> Option<Result<Instruction<'static>>> {
    // Shared names can still select a GPR or fixed-width SIMD operation.
    // Only a P destination supports these forms. Reject Z here so the
    // scalar logical-immediate validator never sees its vector mask.
    if !matches!(args.first(), Some(Reg(96..=143)))
        && matches!(
            key,
            b"and" | b"bic" | b"ands" | b"bics" | b"orr" | b"orn" | b"eor" | b"mov" | b"not"
        )
    {
        return None;
    }
    let make = |code, operands: &[Operand<'_>]| {
        if !matches!(args.first(), Some(Reg(128..=143))) {
            return Err(Error::Operand);
        }
        sve::assemble(p, ip, sve::Op::from_code(code), operands)
    };
    let code = match key {
        b"and" => 0x2500_4000,
        b"bic" => 0x2500_4010,
        b"ands" => 0x2540_4000,
        b"bics" => 0x2540_4010,
        b"orr" => 0x2580_4000,
        b"orn" => 0x2580_4010,
        b"orrs" => 0x25c0_4000,
        b"orns" => 0x25c0_4010,
        b"eor" => 0x2500_4200,
        b"sel" => 0x2500_4210,
        b"eors" => 0x2540_4200,
        b"nor" => 0x2580_4200,
        b"nand" => 0x2580_4210,
        b"nors" => 0x25c0_4200,
        b"nands" => 0x25c0_4210,
        b"brkpa" => 0x2500_c000,
        b"brkpb" => 0x2500_c010,
        b"brkpas" => 0x2540_c000,
        b"brkpbs" => 0x2540_c010,
        b"brkn" => 0x2518_4000,
        b"brkns" => 0x2558_4000,
        b"brkas" => 0x2550_4000,
        b"brkbs" => 0x25d0_4000,
        b"brka" | b"brkb" => {
            // The same operands permit both /m and /z.
            let form = if key == b"brka" {
                sve::Op::brka
            } else {
                sve::Op::brkb
            };
            return Some(
                form(sve::Policy::Zero)
                    .and_then(|op| make(op.code(), args))
                    .and(Err(Error::Context)),
            );
        }
        b"mov" | b"movs" => {
            let flags = key == b"movs";
            return Some(match *args {
                [d, n] => make(if flags { 0x25c0_4000 } else { 0x2580_4000 }, &[d, n, n, n]),
                [d, g, n] if flags => make(0x2540_4000, &[d, g, n, n]),
                [d, g, n] => make(0x2500_4000, &[d, g, n, n]).and(Err(Error::Context)),
                _ => Err(Error::Operand),
            });
        }
        b"not" | b"nots" => {
            let &[d, g, n] = args else {
                return Some(Err(Error::Operand));
            };
            return Some(make(
                if key == b"not" {
                    0x2500_4200
                } else {
                    0x2540_4200
                },
                &[d, g, n, g],
            ));
        }
        _ => return None,
    };
    Some(make(code, args))
}

// The suffix fixes the lane size. The register tuple then distinguishes
// Xd, Wd, Zd and the sign-extending Xd, Wd pair. Pattern defaults to ALL.
fn count(
    p: Profile,
    ip: u64,
    key: &[u8],
    args: &[Operand<'_>],
) -> Option<Result<Instruction<'static>>> {
    let (suffix, op) = key.split_last()?;
    let size = match suffix {
        b'b' => 0,
        b'h' => 1,
        b'w' => 2,
        b'd' => 3,
        _ => return None,
    };
    let vector = matches!(args.first(), Some(Reg(96..=127)));
    let pair = matches!(args, [_, Reg(_), ..]);
    let w = matches!(args.first(), Some(Reg(0..=31)));
    let fields = match op {
        b"cnt" => 0x0020_e000,
        b"inc" | b"dec" => {
            (if vector { 0x0030_c000 } else { 0x0030_e000 }) | (u32::from(op == b"dec") << 10)
        }
        b"sqinc" | b"sqdec" | b"uqinc" | b"uqdec" => {
            let unsigned = op[0] == b'u';
            let base = if vector {
                0x0020_c000
            } else if (w && unsigned) || (pair && !unsigned) {
                0x0020_f000
            } else {
                0x0030_f000
            };
            base | (u32::from(unsigned) << 10) | (u32::from(&op[2..] == b"dec") << 11)
        }
        _ => return None,
    };
    if !matches!(args.first(), Some(Reg(0..=63 | 96..=127))) || vector && size == 0 {
        return Some(Err(Error::Operand));
    }
    let op = sve::Op::from_code(0x0400_0000 | (size << 22) | fields);
    let result = match *args {
        [d] => sve::assemble(p, ip, op, &[d, Imm(31), Imm(1)]),
        [d, r @ Reg(_)] => sve::assemble(p, ip, op, &[d, r, Imm(31), Imm(1)]),
        [d, pat @ Imm(_)] => sve::assemble(p, ip, op, &[d, pat, Imm(1)]),
        [d, r @ Reg(_), pat @ Imm(_)] => sve::assemble(p, ip, op, &[d, r, pat, Imm(1)]),
        _ => sve::assemble(p, ip, op, args),
    };
    Some(result)
}
