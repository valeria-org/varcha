//! Intel SDM style notation for an `OpInfo`. Both strings are written
//! through `core::fmt` without allocation.
use super::*;
use core::fmt::{self, Display, Formatter, Write};

/// Opcode notation such as `o32 0F 05`, `o64 8B /r` or `EVEX.512.66.0F38.W0 50 /r`.
#[derive(Clone, Copy)]
pub struct OpCodeString<'a>(pub(super) &'a OpInfo);

/// Instruction notation such as `VPDPBUSD zmm1 {k1}{z}, zmm2, zmm3/m512/m32bcst`.
#[derive(Clone, Copy)]
pub struct InstructionString<'a>(pub(super) &'a OpInfo);

fn map_name(map: OpcodeMap, vector: bool) -> &'static str {
    match (map, vector) {
        (OpcodeMap::Primary, false) => "",
        (OpcodeMap::Primary, true) => "",
        (OpcodeMap::Map0F | OpcodeMap::Map0F0F, _) => "0F",
        (OpcodeMap::Map0F38, _) => "0F38",
        (OpcodeMap::Map0F3A, _) => "0F3A",
        (OpcodeMap::Map4, _) => "MAP4",
        (OpcodeMap::Map5, _) => "MAP5",
        (OpcodeMap::Map6, _) => "MAP6",
        (OpcodeMap::Map7, _) => "MAP7",
        (OpcodeMap::Xop8, _) => "X8",
        (OpcodeMap::Xop9, _) => "X9",
        (OpcodeMap::XopA, _) => "XA",
    }
}

fn legacy_map(map: OpcodeMap) -> &'static str {
    match map {
        OpcodeMap::Map0F => "0F ",
        OpcodeMap::Map0F38 => "0F 38 ",
        OpcodeMap::Map0F3A => "0F 3A ",
        _ => "",
    }
}

fn has_vector(i: &OpInfo) -> bool {
    i.operands().iter().any(|k| {
        matches!(
            k,
            OperandKind::Register(
                RegisterClass::Xmm | RegisterClass::Ymm | RegisterClass::Zmm,
                _
            ) | OperandKind::RegisterOrMemory(
                RegisterClass::Xmm | RegisterClass::Ymm | RegisterClass::Zmm
            ) | OperandKind::VectorMemory(_)
        )
    })
}

fn has_mask(i: &OpInfo) -> bool {
    i.operands().iter().any(|k| {
        matches!(
            k,
            OperandKind::Register(RegisterClass::Opmask, _)
                | OperandKind::RegisterOrMemory(RegisterClass::Opmask)
        )
    })
}

fn rest(i: &OpInfo, f: &mut Formatter<'_>) -> fmt::Result {
    let x87 = i
        .operands()
        .iter()
        .any(|k| matches!(k, OperandKind::Register(RegisterClass::St, Field::Rm)));
    if let Some(m) = i.modrm {
        write!(f, " {m:02X}")?;
    } else if x87 && let Some(g) = i.group {
        write!(f, " {:02X}+i", 0xc0 | (g << 3))?;
    } else if let Some(g) = i.group {
        write!(f, " /{g}")?;
    } else if i
        .operands()
        .iter()
        .any(|k| matches!(k, OperandKind::VectorMemory(_)))
        && matches!(i.encoding, Encoding::Evex | Encoding::Mvex)
    {
        f.write_str(" /vsib")?;
    } else if i.operands().iter().any(|k| {
        matches!(
            k,
            OperandKind::Register(_, Field::Reg | Field::Rm)
                | OperandKind::RegisterOrMemory(_)
                | OperandKind::Memory
                | OperandKind::VectorMemory(_)
                | OperandKind::IndexedMemory
        )
    }) {
        f.write_str(" /r")?;
    }
    for k in i.operands() {
        match *k {
            OperandKind::Relative(8) => f.write_str(" cb")?,
            OperandKind::Relative(16) => f.write_str(" cw")?,
            OperandKind::Relative(_) => f.write_str(" cd")?,
            OperandKind::FarPointer(16) => f.write_str(" cd")?,
            OperandKind::FarPointer(_) => f.write_str(" cp")?,
            OperandKind::Immediate(8) | OperandKind::SignExtended(8) => f.write_str(" ib")?,
            OperandKind::Immediate(16) | OperandKind::SignExtended(16) => f.write_str(" iw")?,
            OperandKind::Immediate(32) | OperandKind::SignExtended(32) => f.write_str(" id")?,
            OperandKind::Immediate(64) | OperandKind::Absolute => f.write_str(" io")?,
            OperandKind::Register(_, Field::Is4) => f.write_str(" /is4")?,
            OperandKind::Offset => f.write_str(" mo")?,
            _ => {}
        }
    }
    Ok(())
}

impl Display for OpCodeString<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let i = self.0;
        let prefix = match i.prefix {
            MandatoryPrefix::None => "",
            MandatoryPrefix::Np => "NP",
            MandatoryPrefix::P66 => "66",
            MandatoryPrefix::PF3 => "F3",
            MandatoryPrefix::PF2 => "F2",
        };
        match i.encoding {
            Encoding::Legacy | Encoding::Rex2 => {
                if let Some(a) = i.address_size {
                    write!(f, "a{a} ")?;
                }
                if let Some(o @ (16 | 32)) = i.operand_size {
                    write!(f, "o{o} ")?;
                }
                if !prefix.is_empty() {
                    write!(f, "{prefix} ")?;
                }
                if i.operand_size == Some(64) {
                    f.write_str("o64 ")?;
                }
                if i.encoding == Encoding::Rex2 {
                    f.write_str("REX2 ")?;
                }
                write!(f, "{}{:02X}", legacy_map(i.map), i.opcode)?;
                match i
                    .operands()
                    .iter()
                    .find(|k| matches!(k, OperandKind::Register(_, Field::Opcode)))
                {
                    Some(OperandKind::Register(RegisterClass::Gpr8, _)) => f.write_str("+rb")?,
                    Some(OperandKind::Register(RegisterClass::Gpr16, _)) => f.write_str("+rw")?,
                    Some(OperandKind::Register(RegisterClass::Gpr32, _)) => f.write_str("+rd")?,
                    Some(OperandKind::Register(RegisterClass::Gpr64, _)) => f.write_str("+ro")?,
                    _ => {}
                }
                rest(i, f)
            }
            Encoding::D3Now => write!(f, "0F 0F /r {:02X}", i.opcode),
            Encoding::Vex | Encoding::Evex | Encoding::Xop | Encoding::Mvex => {
                f.write_str(match i.encoding {
                    Encoding::Vex => "VEX.",
                    Encoding::Evex => "EVEX.",
                    Encoding::Xop => "XOP.",
                    _ => "MVEX.",
                })?;
                let vector = has_vector(i);
                match i.l {
                    Some(VectorLength::Ignored) => f.write_str("LIG")?,
                    Some(l) => {
                        let n = match l {
                            VectorLength::L128 => 0,
                            VectorLength::L256 => 1,
                            _ => 2,
                        };
                        if vector {
                            write!(f, "{}", 128 << n)?
                        } else if has_mask(i) || n != 0 {
                            write!(f, "L{n}")?
                        } else {
                            f.write_str("LZ")?
                        }
                    }
                    None => f.write_str("LZ")?,
                }
                if !matches!(i.prefix, MandatoryPrefix::None | MandatoryPrefix::Np) {
                    write!(f, ".{prefix}")?;
                }
                let name = map_name(i.map, true);
                if !name.is_empty() {
                    write!(f, ".{name}")?;
                }
                match i.w {
                    Some(WBit::W1) => f.write_str(".W1")?,
                    Some(WBit::Ignored) => f.write_str(".WIG")?,
                    _ => f.write_str(".W0")?,
                }
                write!(f, " {:02X}", i.opcode)?;
                rest(i, f)
            }
        }
    }
}

fn gpr_bits(c: RegisterClass) -> Option<u16> {
    Some(match c {
        RegisterClass::Gpr8 => 8,
        RegisterClass::Gpr16 => 16,
        RegisterClass::Gpr32 => 32,
        RegisterClass::Gpr64 => 64,
        _ => return None,
    })
}

fn register(f: &mut Formatter<'_>, c: RegisterClass, n: &mut u8) -> fmt::Result {
    if let Some(bits) = gpr_bits(c) {
        return write!(f, "r{bits}");
    }
    let name = match c {
        RegisterClass::Segment => return f.write_str("Sreg"),
        RegisterClass::Control => return f.write_str("cr"),
        RegisterClass::Debug => return f.write_str("dr"),
        RegisterClass::Test => return f.write_str("tr"),
        RegisterClass::St => return f.write_str("ST(i)"),
        RegisterClass::BlockScale => return f.write_str("bsr"),
        RegisterClass::Mmx => "mm",
        RegisterClass::Xmm => "xmm",
        RegisterClass::Ymm => "ymm",
        RegisterClass::Zmm => "zmm",
        RegisterClass::Opmask => "k",
        RegisterClass::Bound => "bnd",
        RegisterClass::Tile => "tmm",
        _ => "reg",
    };
    *n += 1;
    write!(f, "{name}{n}")
}

impl Display for InstructionString<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let i = self.0;
        for c in i.mnemonic.chars() {
            f.write_char(c.to_ascii_uppercase())?;
        }
        let mut n = 0;
        let flags = i.flags;
        let operands = i.operands();
        for (k, op) in operands.iter().enumerate() {
            f.write_str(if k == 0 { " " } else { ", " })?;
            match *op {
                OperandKind::Register(c, _) => register(f, c, &mut n)?,
                OperandKind::RegisterOrMemory(c) => {
                    if let Some(bits) = gpr_bits(c) {
                        write!(f, "r/m{bits}")?;
                    } else {
                        register(f, c, &mut n)?;
                        write!(f, "/m{}", i.memory_bits)?;
                    }
                    if flags.contains(OpFlags::BROADCAST) {
                        write!(f, "/m{}bcst", i.broadcast_bits)?;
                    }
                }
                OperandKind::Memory => {
                    write!(f, "m{}", i.memory_bits)?;
                    if flags.contains(OpFlags::BROADCAST) {
                        write!(f, "/m{}bcst", i.broadcast_bits)?;
                    }
                }
                OperandKind::VectorMemory(c) => {
                    let width = match c {
                        RegisterClass::Ymm => 'y',
                        RegisterClass::Zmm => 'z',
                        _ => 'x',
                    };
                    let element = if i.memory_bits == 64 || i.broadcast_bits == 64 {
                        64
                    } else {
                        32
                    };
                    write!(f, "vm{element}{width}")?;
                }
                OperandKind::IndexedMemory => f.write_str("mib")?,
                OperandKind::Offset => write!(f, "moffs{}", i.memory_bits)?,
                OperandKind::Fixed(r) => match RegisterClass::of(r) {
                    Some(RegisterClass::St) => f.write_str("ST(0)")?,
                    _ => write!(f, "{}", FixedName(r))?,
                },
                OperandKind::ImplicitMemory => write!(f, "m{}", i.memory_bits)?,
                OperandKind::Immediate(bits) | OperandKind::SignExtended(bits) => {
                    write!(f, "imm{bits}")?
                }
                OperandKind::One => f.write_str("1")?,
                OperandKind::Relative(bits) => write!(f, "rel{bits}")?,
                OperandKind::FarPointer(bits) => write!(f, "ptr16:{bits}")?,
                OperandKind::Absolute => f.write_str("imm64")?,
            }
            if k == 0 && flags.contains(OpFlags::MASK) {
                f.write_str(" {k1}")?;
                if flags.contains(OpFlags::ZEROING) {
                    f.write_str("{z}")?;
                }
            }
        }
        if flags.contains(OpFlags::ROUNDING) {
            f.write_str("{er}")?;
        } else if flags.contains(OpFlags::SAE) {
            f.write_str("{sae}")?;
        }
        Ok(())
    }
}

// Upper-case architectural names of implicit registers.
struct FixedName(Register);
impl Display for FixedName {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let r = self.0;
        const GPR: [&str; 8] = ["AX", "CX", "DX", "BX", "SP", "BP", "SI", "DI"];
        const BYTE: [&str; 8] = ["AL", "CL", "DL", "BL", "SPL", "BPL", "SIL", "DIL"];
        const SEGMENT: [&str; 6] = ["ES", "CS", "SS", "DS", "FS", "GS"];
        let index = usize::from(r.index() & 7);
        match RegisterClass::of(r) {
            Some(RegisterClass::Gpr8) if r.high_byte() => {
                write!(f, "{}H", &BYTE[index][..1])
            }
            Some(RegisterClass::Gpr8) => f.write_str(BYTE[index]),
            Some(RegisterClass::Gpr16) => f.write_str(GPR[index]),
            Some(RegisterClass::Gpr32) => write!(f, "E{}", GPR[index]),
            Some(RegisterClass::Gpr64) => write!(f, "R{}", GPR[index]),
            Some(RegisterClass::Segment) => f.write_str(SEGMENT.get(index).copied().unwrap_or("?")),
            Some(RegisterClass::Xmm) => write!(f, "XMM{}", r.index()),
            _ => write!(f, "r{}", r.id()),
        }
    }
}
