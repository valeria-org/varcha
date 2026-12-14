//! A64 scalar aliases take operands in alias order. Expand each request once
//! and let the existing constructor check the underlying register roles,
//! immediate fields, feature gates and any shifted/extended ambiguity.
use super::*;
use Operand::Signed;

fn zero(dst: Operand<'_>) -> Result<Operand<'static>> {
    Ok(Reg(if width(dst)? == 0 { WZR } else { XZR }))
}

fn bits(dst: Operand<'_>) -> Result<u64> {
    Ok(if width(dst)? == 0 { 32 } else { 64 })
}

// Typed constants never discard high bits. A negative W constant must be
// given as a signed 32-bit value or the corresponding unsigned bit pattern.
fn pattern(value: Operand<'_>, wide: bool) -> Result<u64> {
    match value {
        Imm(n) if wide || n <= u32::MAX as u64 => Ok(n),
        Signed(n) if wide => Ok(n as u64),
        Signed(n) => Ok(u64::from(i32::try_from(n).map_err(|_| Error::Range)? as u32)),
        Imm(_) => Err(Error::Range),
        _ => Err(Error::Operand),
    }
}

fn mov(p: Profile, ip: u64, args: &[Operand<'_>]) -> Result<Instruction<'static>> {
    let &[dst, src] = args else {
        return Err(Error::Operand);
    };
    let zr = zero(dst)?;
    let stack = matches!(dst, Reg(SP | WSP));
    if matches!(src, Reg(_)) {
        return if stack || matches!(src, Reg(SP | WSP)) {
            canonical(p, ip, "add", &[dst, src, Imm(0)], None)
        } else {
            canonical(p, ip, "orr", &[dst, zr, src, Imm(0), Imm(0)], None)
        };
    }
    let wide = zr == Reg(XZR);
    let value = pattern(src, wide)?;
    // MOVZ and MOVN encode Rd=31 as ZR. ORR immediate interprets it as SP.
    // Prefer MOVZ when a W constant can use either wide encoding.
    if !stack {
        let mask = if wide { u64::MAX } else { u64::from(u32::MAX) };
        for (name, n) in [("movz", value), ("movn", value ^ mask)] {
            if let Some((imm, shift)) = integer::wide_halfword(n) {
                return canonical(p, ip, name, &[dst, Imm(imm), Imm(shift)], None);
            }
        }
        if dst == zr {
            return Err(Error::Operand);
        }
    }
    canonical(p, ip, "orr", &[dst, zr, Imm(value)], None)
}

pub(super) fn select(
    p: Profile,
    ip: u64,
    name: &str,
    args: &[Operand<'_>],
    cc: Option<u8>,
) -> Result<Option<Instruction<'static>>> {
    // All scalar aliases are at most six ASCII bytes.
    let mut storage = [0; 6];
    let Some(key) = storage.get_mut(..name.len()) else {
        return Ok(None);
    };
    key.copy_from_slice(name.as_bytes());
    key.make_ascii_lowercase();
    let key = &*key;
    let build = |base: &str, a: &[Operand<'_>]| canonical(p, ip, base, a, cc).map(Some);
    match key {
        b"mov" => {
            if cc.is_some() {
                return Err(Error::Operand);
            }
            mov(p, ip, args).map(Some)
        }
        b"and" | b"ands" | b"bic" | b"bics" | b"orr" | b"orn" | b"eor" | b"eon" => {
            if let &[d @ Reg(_), n @ Reg(_), m @ Reg(_)] = args {
                build(name, &[d, n, m, Imm(0), Imm(0)])
            } else {
                Ok(None)
            }
        }
        b"cmp" | b"cmn" => {
            let base = if key == b"cmp" { "subs" } else { "adds" };
            match *args {
                [n, m] => build(base, &[zero(n)?, n, m]),
                [n, m @ Reg(_), kind, amount] => build(base, &[zero(n)?, n, m, kind, amount]),
                _ => Err(Error::Operand),
            }
        }
        b"tst" | b"mvn" | b"neg" | b"negs" => {
            let (d, m, kind, amount) = match *args {
                [d, m @ (Imm(_) | Signed(_))] if key == b"tst" => {
                    let mask = pattern(m, width(d)? != 0)?;
                    return build("ands", &[zero(d)?, d, Imm(mask)]);
                }
                [d, m @ Reg(_)] => (d, m, Imm(0), Imm(0)),
                [d, m @ Reg(_), kind, amount] => (d, m, kind, amount),
                _ => return Err(Error::Operand),
            };
            let zr = zero(d)?;
            match key {
                b"tst" => build("ands", &[zr, d, m, kind, amount]),
                b"mvn" => build("orn", &[d, zr, m, kind, amount]),
                b"neg" => build("sub", &[d, zr, m, kind, amount]),
                _ => build("subs", &[d, zr, m, kind, amount]),
            }
        }
        b"ngc" | b"ngcs" => {
            let &[d, m] = args else {
                return Err(Error::Operand);
            };
            build(
                if key == b"ngc" { "sbc" } else { "sbcs" },
                &[d, zero(d)?, m],
            )
        }
        b"mul" | b"mneg" | b"smull" | b"smnegl" | b"umull" | b"umnegl" => {
            let &[d, n, m] = args else {
                return Err(Error::Operand);
            };
            let op = match key {
                b"mul" => "madd",
                b"mneg" => "msub",
                b"smull" => "smaddl",
                b"smnegl" => "smsubl",
                b"umull" => "umaddl",
                _ => "umsubl",
            };
            build(op, &[d, n, m, zero(d)?])
        }
        b"cset" | b"csetm" | b"cinc" | b"cinv" | b"cneg" => {
            let Some(cond @ 0..=13) = cc else {
                return Err(Error::Operand);
            };
            let (d, n) = match (key, args) {
                (b"cset" | b"csetm", &[d]) => (d, zero(d)?),
                (b"cinc" | b"cinv" | b"cneg", &[d, n]) => (d, n),
                _ => return Err(Error::Operand),
            };
            let op = match key {
                b"cset" | b"cinc" => "csinc",
                b"csetm" | b"cinv" => "csinv",
                _ => "csneg",
            };
            canonical(p, ip, op, &[d, n, n], Some(cond ^ 1)).map(Some)
        }
        b"lsl" | b"lsr" | b"asr" | b"ror" => {
            let &[d, n, shift] = args else {
                return Err(Error::Operand);
            };
            let size = bits(d)?;
            let amount = match shift {
                Reg(_) => {
                    let op = match key {
                        b"lsl" => "lslv",
                        b"lsr" => "lsrv",
                        b"asr" => "asrv",
                        _ => "rorv",
                    };
                    return build(op, args);
                }
                Imm(v) if v < size => v,
                Imm(_) => return Err(Error::Range),
                _ => return Err(Error::Operand),
            };
            match key {
                b"ror" => build("extr", &[d, n, n, shift]),
                b"lsl" => build(
                    "ubfm",
                    &[d, n, Imm((size - amount) % size), Imm(size - 1 - amount)],
                ),
                b"lsr" => build("ubfm", &[d, n, shift, Imm(size - 1)]),
                _ => build("sbfm", &[d, n, shift, Imm(size - 1)]),
            }
        }
        b"sbfiz" | b"sbfx" | b"bfi" | b"bfxil" | b"bfc" | b"ubfiz" | b"ubfx" => {
            let (d, n, lsb, count) = match *args {
                [d, Imm(start), Imm(len)] if key == b"bfc" => (d, zero(d)?, start, len),
                [d, n, Imm(start), Imm(len)] if key != b"bfc" => (d, n, start, len),
                _ => return Err(Error::Operand),
            };
            let size = bits(d)?;
            if lsb >= size || count == 0 || count > size - lsb {
                return Err(Error::Range);
            }
            let op = match key[0] {
                b's' => "sbfm",
                b'u' => "ubfm",
                _ => "bfm",
            };
            let (r, s) = if matches!(key, b"sbfx" | b"ubfx" | b"bfxil") {
                (lsb, lsb + count - 1)
            } else {
                ((size - lsb) % size, count - 1)
            };
            build(op, &[d, n, Imm(r), Imm(s)])
        }
        b"sxtw" | b"sxth" | b"sxtb" | b"uxth" | b"uxtb" => {
            let &[d, Reg(src @ 0..=31)] = args else {
                return Err(Error::Operand);
            };
            let wide = width(d)? != 0;
            let unsigned = key[0] == b'u';
            if unsigned && wide || key == b"sxtw" && !wide {
                return Err(Error::Operand);
            }
            let n = Reg(if wide { src + 32 } else { src });
            let end = match key[3] {
                b'b' => 7,
                b'h' => 15,
                _ => 31,
            };
            build(
                if unsigned { "ubfm" } else { "sbfm" },
                &[d, n, Imm(0), Imm(end)],
            )
        }
        b"rev64" => match *args {
            [Reg(32..=63), Reg(32..=63)] => build("rev", args),
            _ => Err(Error::Operand),
        },
        b"cmpp" => match *args {
            [n, m] if cc.is_none() => mte::Op::Subps.assemble(p, ip, &[Reg(XZR), n, m]).map(Some),
            _ => Err(Error::Operand),
        },
        _ => Ok(None),
    }
}
