//! Per-form x86 metadata (gate A5) across the C boundary. Every query
//! derives the record again from Varcha's own recipes, so these calls are
//! slow compared with decoding and are meant for tooling and catalogs.
use super::*;
use e::x86::{
    Encoding, Field, MandatoryPrefix, OpInfo, OpcodeMap, OperandKind, OperandShape, RegisterClass,
    VectorLength, WBit,
};
use std::fmt::Write as _;

/// One operand position of a form. See `va_x86_op_kind` in the header.
#[derive(Clone, Copy, Default)]
#[repr(C)]
pub struct OpKind {
    reg: u16,
    kind: u8,
    register_class: u8,
    field: u8,
    width: u8,
    reserved: [u8; 2],
}

/// Flat OpCodeInfo-style record. See `va_x86_op_info` in the header.
#[repr(C)]
pub struct OpRecord {
    size: u32,
    code: u32,
    profile: Profile,
    query: u64,
    mnemonic: Name,
    flags: u32,
    memory_bits: u16,
    broadcast_bits: u16,
    mode: u8,
    modes: u8,
    encoding: u8,
    map: u8,
    prefix: u8,
    opcode: u8,
    group: u8,
    rm_group: u8,
    modrm: u8,
    has_modrm: u8,
    operand_size: u8,
    address_size: u8,
    w: u8,
    l: u8,
    operand_count: u8,
    shape: u8,
    operands: [OpKind; 5],
}

// Values a later library can add to the non-exhaustive Rust enumerations.
const UNNAMED: u8 = 255;
// Instruction modifiers that op_info_for passes to the derivation.
const QUERY: u64 = e::x86::ADDR_OVERRIDE | e::x86::REL_IP_OVERRIDE;

pub(super) fn class(c: RegisterClass) -> u8 {
    use RegisterClass::*;
    match c {
        Gpr8 => 1,
        Gpr16 => 2,
        Gpr32 => 3,
        Gpr64 => 4,
        Segment => 5,
        Control => 6,
        Debug => 7,
        Test => 8,
        St => 9,
        Mmx => 10,
        Xmm => 11,
        Ymm => 12,
        Zmm => 13,
        Opmask => 14,
        Bound => 15,
        Tile => 16,
        BlockScale => 17,
        _ => UNNAMED,
    }
}

impl From<OperandKind> for OpKind {
    fn from(k: OperandKind) -> Self {
        use OperandKind::*;
        // ModRM.rm carries every register-or-memory and memory operand.
        const RM: u8 = 2;
        let mut o = Self::default();
        (o.kind, o.register_class, o.field, o.width) = match k {
            Register(c, f) => (
                1,
                class(c),
                match f {
                    Field::Reg => 1,
                    Field::Rm => RM,
                    Field::Vvvv => 3,
                    Field::Opcode => 4,
                    Field::Is4 => 5,
                },
                0,
            ),
            RegisterOrMemory(c) => (2, class(c), RM, 0),
            Memory => (3, 0, RM, 0),
            VectorMemory(c) => (4, class(c), RM, 0),
            IndexedMemory => (5, 0, RM, 0),
            Offset => (6, 0, 0, 0),
            Fixed(r) => {
                o.reg = r.id();
                (7, RegisterClass::of(r).map_or(0, class), 0, 0)
            }
            ImplicitMemory => (8, 0, 0, 0),
            Immediate(bits) => (9, 0, 0, bits),
            SignExtended(bits) => (10, 0, 0, bits),
            One => (11, 0, 0, 0),
            Relative(bits) => (12, 0, 0, bits),
            FarPointer(bits) => (13, 0, 0, bits),
            Absolute => (14, 0, 0, 0),
            _ => (UNNAMED, 0, 0, 0),
        };
        o
    }
}

impl OpRecord {
    fn export(i: &OpInfo, profile: e::Profile, query: u64, shape: OperandShape) -> Self {
        let mut operands = [OpKind::default(); 5];
        for (slot, &k) in operands.iter_mut().zip(i.operands()) {
            *slot = k.into();
        }
        Self {
            size: size_of::<Self>() as u32,
            code: i.code,
            profile: profile.into(),
            query,
            mnemonic: i.mnemonic.into(),
            flags: i.flags.0,
            memory_bits: i.memory_bits,
            broadcast_bits: i.broadcast_bits,
            mode: i.mode,
            modes: i.modes,
            encoding: match i.encoding {
                Encoding::Legacy => 0,
                Encoding::Rex2 => 1,
                Encoding::Vex => 2,
                Encoding::Evex => 3,
                Encoding::Xop => 4,
                Encoding::D3Now => 5,
                Encoding::Mvex => 6,
                _ => UNNAMED,
            },
            map: match i.map {
                OpcodeMap::Primary => 0,
                OpcodeMap::Map0F => 1,
                OpcodeMap::Map0F38 => 2,
                OpcodeMap::Map0F3A => 3,
                OpcodeMap::Map4 => 4,
                OpcodeMap::Map5 => 5,
                OpcodeMap::Map6 => 6,
                OpcodeMap::Map7 => 7,
                OpcodeMap::Xop8 => 8,
                OpcodeMap::Xop9 => 9,
                OpcodeMap::XopA => 10,
                OpcodeMap::Map0F0F => 11,
                _ => UNNAMED,
            },
            prefix: match i.prefix {
                MandatoryPrefix::None => 0,
                MandatoryPrefix::Np => 1,
                MandatoryPrefix::P66 => 2,
                MandatoryPrefix::PF3 => 3,
                MandatoryPrefix::PF2 => 4,
            },
            opcode: i.opcode,
            group: i.group.unwrap_or(UNNAMED),
            rm_group: i.rm_group.unwrap_or(UNNAMED),
            modrm: i.modrm.unwrap_or(0),
            has_modrm: i.modrm.is_some().into(),
            operand_size: i.operand_size.unwrap_or(0),
            address_size: i.address_size.unwrap_or(0),
            w: i.w.map_or(0, |w| match w {
                WBit::W0 => 1,
                WBit::W1 => 2,
                WBit::Ignored => 3,
            }),
            l: i.l.map_or(0, |l| match l {
                VectorLength::L128 => 1,
                VectorLength::L256 => 2,
                VectorLength::L512 => 3,
                VectorLength::Ignored => 4,
            }),
            operand_count: i.operand_count,
            shape: shape as u8,
            operands,
        }
    }

    /// Derive the Rust record again from the query fields of a record that
    /// va_x86_op_info_from_code or va_x86_op_info_for returned.
    unsafe fn rebuild(info: *const Self) -> e::Result<OpInfo> {
        let (profile, code, query, shape) = unsafe {
            if (*info).size as usize != size_of::<Self>() {
                return Err(e::Error::Invalid);
            }
            let r = &*info;
            (r.profile, r.code, r.query, r.shape)
        };
        let p = x86_profile(profile)?;
        if query & !QUERY != 0 || shape > 1 {
            return Err(e::Error::Operand);
        }
        if query == 0 && shape == 0 {
            return e::x86::op_info(p, code);
        }
        // op_info_for reads the profile, the form ID, the address and
        // branch width modifiers and whether an operand is memory.
        let mut probe = e::Instruction::new(p, 0, &[], code, "");
        probe.modifiers = query;
        if shape == 1 {
            probe.operands[0] = e::Operand::Mem(e::Memory::default());
        }
        e::x86::op_info_for(&probe)
    }
}

fn x86_profile(profile: Profile) -> e::Result<e::Profile> {
    let p: e::Profile = profile.try_into()?;
    if p.target != e::Target::X86 {
        return Err(e::Error::Unsupported);
    }
    Ok(p)
}

fn shape_of(value: u32) -> Option<OperandShape> {
    match value {
        0 => Some(OperandShape::Register),
        1 => Some(OperandShape::Memory),
        _ => None,
    }
}

/// All form IDs of an x86 profile in opcode key order. The walk visits
/// every opcode key and takes about a second, so callers cache the result.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_forms(
    profile: Profile,
    codes: *mut u32,
    capacity: usize,
    count: *mut usize,
) -> i32 {
    if count.is_null()
        || (capacity != 0 && codes.is_null())
        || capacity > isize::MAX as usize / size_of::<u32>()
    {
        return 15;
    }
    guard(|| unsafe {
        let p = x86_profile(profile)?;
        let mut staged = Vec::new();
        staged.extend(e::x86::forms(p));
        count.write(staged.len());
        if staged.len() > capacity {
            return Ok(8);
        }
        if !staged.is_empty() {
            ptr::copy_nonoverlapping(staged.as_ptr(), codes, staged.len());
        }
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_op_info_from_code(
    profile: Profile,
    code: u32,
    out: *mut OpRecord,
) -> i32 {
    if out.is_null() || unsafe { (*out).size } as usize != size_of::<OpRecord>() {
        return 15;
    }
    guard(|| unsafe {
        let p = x86_profile(profile)?;
        let info = e::x86::op_info(p, code)?;
        out.write(OpRecord::export(&info, p, 0, OperandShape::Register));
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_op_info_for(view: *const Instruction, out: *mut OpRecord) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
        || unsafe { (*out).size } as usize != size_of::<OpRecord>()
    {
        return 15;
    }
    guard(|| unsafe {
        let i = (*view).original()?;
        if i.profile.target != e::Target::X86 {
            return Err(e::Error::Unsupported);
        }
        let info = e::x86::op_info_for(&i)?;
        let memory = i.operands().iter().any(|o| matches!(o, e::Operand::Mem(_)));
        let shape = if memory {
            OperandShape::Memory
        } else {
            OperandShape::Register
        };
        out.write(OpRecord::export(
            &info,
            i.profile,
            i.modifiers & QUERY,
            shape,
        ));
        Ok(0)
    })
}

unsafe fn notation(
    info: *const OpRecord,
    out: *mut u8,
    cap: usize,
    needed: *mut usize,
    write: impl Fn(&OpInfo, &mut String) -> std::fmt::Result,
) -> i32 {
    if info.is_null() || needed.is_null() || (cap != 0 && out.is_null()) {
        return 15;
    }
    guard(|| unsafe {
        needed.write(0);
        let i = OpRecord::rebuild(info)?;
        let mut text = String::new();
        write(&i, &mut text).map_err(|_| e::Error::Invalid)?;
        needed.write(text.len());
        if text.len() > cap {
            return Ok(8);
        }
        output(out, text.len())?.copy_from_slice(text.as_bytes());
        Ok(0)
    })
}

/// Opcode notation such as `EVEX.512.66.0F38.W0 50 /r`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_op_code_string(
    info: *const OpRecord,
    out: *mut u8,
    cap: usize,
    needed: *mut usize,
) -> i32 {
    unsafe {
        notation(info, out, cap, needed, |i, s| {
            write!(s, "{}", i.op_code_string())
        })
    }
}

/// Instruction notation such as `VPDPBUSD zmm1 {k1}{z}, zmm2, zmm3/m512/m32bcst`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_instruction_string(
    info: *const OpRecord,
    out: *mut u8,
    cap: usize,
    needed: *mut usize,
) -> i32 {
    unsafe {
        notation(info, out, cap, needed, |i, s| {
            write!(s, "{}", i.instruction_string())
        })
    }
}

/// CPUID requirements of the form's representative, in the layout of
/// va_x86_cpuid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_op_cpuid(
    info: *const OpRecord,
    dst: *mut CpuidTest,
    capacity: usize,
    needed: *mut usize,
) -> i32 {
    if info.is_null() || needed.is_null() || (capacity != 0 && dst.is_null()) {
        return 15;
    }
    guard(|| unsafe {
        let i = OpRecord::rebuild(info)?;
        let req = i.cpuid().ok_or(e::Error::Unsupported)?;
        write_cpuid(&req, dst, capacity, needed)
    })
}

/// A checked representative of a form with the requested operand shape.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_representative(
    profile: Profile,
    code: u32,
    shape: u32,
    out: *mut Instruction,
) -> i32 {
    let Some(shape) = shape_of(shape) else {
        return 15;
    };
    if out.is_null() || unsafe { (*out).size } as usize != size_of::<Instruction>() {
        return 15;
    }
    guard(|| unsafe {
        let i = e::x86::representative(x86_profile(profile)?, code, shape)?;
        out.write(Instruction::export(i, Cursor::default())?);
        Ok(0)
    })
}

/// Mnemonic of a form ID with its modifiers, as the packed record uses it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_form_name(
    profile: Profile,
    code: u32,
    modifiers: u64,
    out: *mut Name,
) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| unsafe {
        let name = e::x86::form_name(x86_profile(profile)?, code, modifiers)
            .ok_or(e::Error::Unsupported)?;
        out.write(name.into());
        Ok(0)
    })
}
