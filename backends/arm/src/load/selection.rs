//! Mnemonic selection chooses non-writeback forms unless the caller names
//! the addressing. All final checks go through the same family constructors
//! as explicit form selection.
use super::*;
use crate::select::Addressing;

pub(crate) fn by_name(
    p: Profile,
    ip: u64,
    name: &str,
    args: &[Operand<'_>],
    cc: Option<u8>,
) -> Option<Result<Instruction<'static>>> {
    by_name_with(p, ip, name, args, cc, Addressing::Plain)
}

pub(crate) fn by_name_with(
    p: Profile,
    ip: u64,
    name: &str,
    args: &[Operand<'_>],
    cc: Option<u8>,
    addressing: Addressing,
) -> Option<Result<Instruction<'static>>> {
    if !matches!(
        name.as_bytes(),
        [b'l' | b'L', b'd' | b'D', ..]
            | [b's' | b'S', b't' | b'T', ..]
            | [b'p' | b'P', b'r' | b'R', ..]
            | [b'r' | b'R', b'p' | b'P', ..]
            | [b'g' | b'G', b'c' | b'C', ..]
    ) {
        return None;
    }
    let mut buf = [0; 7];
    let key = buf.get_mut(..name.len())?;
    key.copy_from_slice(name.as_bytes());
    key.make_ascii_lowercase();
    let wide = matches!(args.first(), Some(Reg(32..=63)));
    enum Form {
        Fixed(Op),
        Pair,
        Single(Single, usize),
    }
    let form = match &*key {
        b"rprfm" => Form::Fixed(Op::RPRFM),
        b"ld64b" => Form::Fixed(Op::LD64B),
        b"st64b" => Form::Fixed(Op::ST64B),
        b"st64bv" => Form::Fixed(Op::ST64BV),
        b"st64bv0" => Form::Fixed(Op::ST64BV0),
        b"gcsstr" => Form::Fixed(Op::GCSSTR),
        b"gcssttr" => Form::Fixed(Op::GCSSTTR),
        b"ldp" | b"ldnp" | b"ldpsw" | b"stp" | b"stnp" => Form::Pair,
        _ => {
            let (kind, column) = SINGLES.into_iter().find_map(|k| {
                use Single::*;
                match k {
                    Ldr32 | Str32 | Ldrsb32 | Ldrsh32 if wide => return None,
                    Ldr64 | Str64 | Ldrsb64 | Ldrsh64 if !wide => return None,
                    _ => {}
                }
                SINGLE_NAMES[k as usize]
                    .iter()
                    .position(|s| s.as_bytes() == key)
                    .map(|column| (k, column))
            })?;
            Form::Single(kind, column)
        }
    };
    if cc.is_some() {
        return Some(Err(Error::Operand));
    }
    let fp = match args.first() {
        Some(Reg(id)) => fp_register(*id).map(|(v, _)| v as u32),
        _ => None,
    };
    Some(match form {
        Form::Fixed(op) if addressing == Addressing::Plain => op.assemble(p, ip, args),
        Form::Fixed(_) => Err(Error::Operand),
        Form::Pair => pair(p, ip, key, args, wide, fp, addressing),
        Form::Single(kind, column) => single(p, ip, kind, column, args, fp, addressing),
    })
}

fn pair(
    p: Profile,
    ip: u64,
    key: &[u8],
    args: &[Operand<'_>],
    wide: bool,
    fp: Option<u32>,
    addressing: Addressing,
) -> Result<Instruction<'static>> {
    let mode = match (key[2] == b'n', addressing) {
        (true, Addressing::Plain) => PairAddress::NonTemporal,
        (false, Addressing::Plain) => PairAddress::Offset,
        (false, Addressing::PreIndex) => PairAddress::PreIndex,
        (false, Addressing::PostIndex) => PairAddress::PostIndex,
        _ => return Err(Error::Operand),
    };
    let load = key[0] == b'l';
    if let Some(size) = fp {
        if !(2..=4).contains(&size) || key == b"ldpsw" {
            return Err(Error::Operand);
        }
        let code = 0x2c00_0000 | (size - 2) << 30 | (mode as u32) << 23 | u32::from(load) << 22;
        return simd::assemble(p, ip, simd::Op::from_code(code), args);
    }
    let kind = match (load, wide) {
        _ if key == b"ldpsw" => Pair::Ldpsw,
        (true, true) => Pair::Ldp64,
        (true, false) => Pair::Ldp32,
        (false, true) => Pair::Stp64,
        (false, false) => Pair::Stp32,
    };
    Op::pair(kind, mode)?.assemble(p, ip, args)
}

fn single(
    p: Profile,
    ip: u64,
    kind: Single,
    column: usize,
    args: &[Operand<'_>],
    fp: Option<u32>,
    addressing: Addressing,
) -> Result<Instruction<'static>> {
    use Single::*;
    let [rt, addr] = args else {
        return Err(Error::Operand);
    };
    // LDUR, STUR, LDTR and STTR spellings have no writeback or index forms.
    if addressing != Addressing::Plain && column != 0 {
        return Err(Error::Operand);
    }
    if let Some(size) = fp
        && (size > 4 || !matches!(kind, Ldr32 | Str32) || column == 2)
    {
        return Err(Error::Operand);
    }
    if column == 0 && matches!(addr, To(_) | Mem(Memory { base: PC, .. })) {
        if addressing != Addressing::Plain {
            return Err(Error::Operand);
        }
        let operands = |width| {
            let mem = match addr {
                To(target) => Mem(Memory {
                    target: Some(*target),
                    ..memory(PC, 0, width)
                }),
                _ => *addr,
            };
            [*rt, mem]
        };
        if let Some(size) = fp {
            if size < 2 || kind != Ldr32 {
                return Err(Error::Operand);
            }
            let code = 0x1c00_0000 | (size - 2) << 30;
            return simd::assemble(p, ip, simd::Op::from_code(code), &operands(8 << size));
        }
        let (kind, width) = match kind {
            Ldr32 => (Literal::Ldr32, 32),
            Ldr64 => (Literal::Ldr64, 64),
            Ldrsw => (Literal::Ldrsw, 32),
            Prfm => (Literal::Prfm, 0),
            _ => return Err(Error::Operand),
        };
        return Op::literal(kind).assemble(p, ip, &operands(width));
    }
    let Mem(m) = addr else {
        return Err(Error::Operand);
    };
    let size = fp.unwrap_or(kind as u32 >> 2);
    let mode = match (column, addressing) {
        (_, Addressing::PreIndex) => Address::PreIndex,
        (_, Addressing::PostIndex) => Address::PostIndex,
        (_, Addressing::Index(extend, shifted)) if m.scale != 0 => {
            Address::Register { extend, shifted }
        }
        (_, Addressing::Index(..)) => return Err(Error::Operand),
        (column, _) => match column {
            1 => Address::Unscaled,
            2 => Address::Unprivileged,
            _ if m.scale != 0 => Address::Register {
                extend: if m.index < 32 {
                    Extend::Uxtw
                } else {
                    Extend::Lsl
                },
                shifted: m.scale != 1,
            },
            // Prefer the ordinary scaled spelling wherever it fits. The
            // assembler alias for negative or misaligned loads/stores is LDUR/STUR.
            _ if kind != Prfm
                && (-256..=255).contains(&m.displacement)
                && (m.displacement < 0 || m.displacement & ((1 << size) - 1) != 0) =>
            {
                Address::Unscaled
            }
            _ => Address::Unsigned,
        },
    };
    if fp.is_some() {
        let base = Op::single(Strb, mode)?.code() | 1 << 26;
        let code = base | (size & 3) << 30 | (size >> 2) << 23 | u32::from(kind == Ldr32) << 22;
        simd::assemble(p, ip, simd::Op::from_code(code), args)
    } else {
        Op::single(kind, mode)?.assemble(p, ip, args)
    }
}
