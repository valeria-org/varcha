//! Checked A64 construction for integer and scalable forms.
use super::*;
mod arithmetic;
mod atomic;
mod branch;
mod fp;
mod fpatomic;
mod lsui;
mod ordered;
mod pauth;
mod rcw;
mod system_op;
use e::arm::sme;
use e::arm::sve::{self, Element, Op};
mod intx;
mod memory;
mod mops;
mod movprfx;
mod mte;
mod perm;

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_sve_register(index: u8, predicate: u8, out: *mut Operand) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| {
        let reg = match predicate {
            0 => sve::z(index)?,
            1 => sve::p(index)?,
            _ => return Err(e::Error::Operand),
        };
        unsafe { out.write(reg.into()) };
        Ok(0)
    })
}

fn lane(bits: u16) -> e::Result<Element> {
    match bits {
        8 => Ok(Element::B),
        16 => Ok(Element::H),
        32 => Ok(Element::S),
        64 => Ok(Element::D),
        _ => Err(e::Error::Operand),
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_sve_form(kind: u8, element_bits: u16, code: *mut u32) -> i32 {
    if code.is_null() {
        return 15;
    }
    guard(|| {
        let lane = lane(element_bits)?;
        let op = match kind {
            0 => lane.ptrue(),
            1 => lane.whilelo(false),
            2 => lane.whilelo(true),
            3 => lane.index_immediate(),
            4 => lane.count(),
            5 => lane.increment(),
            6 => lane.add(),
            7 => lane.add_merge(),
            8 => lane.sel(),
            9 | 10 if element_bits != 8 => lane.saddl(kind == 10),
            11..=14 => lane.contiguous(kind >= 13, kind.is_multiple_of(2)),
            15 => lane.fexpa()?,
            16..=19 => lane.cpy_immediate(kind & 1 != 0, kind >= 18)?,
            20 if element_bits == 8 => sve::Op::brka(sve::Policy::Zero)?,
            21 if element_bits == 8 => sve::Op::brka(sve::Policy::Merge)?,
            22 if element_bits == 8 => sve::Op::brkb(sve::Policy::Zero)?,
            23 if element_bits == 8 => sve::Op::brkb(sve::Policy::Merge)?,
            _ => return Err(e::Error::Operand),
        };
        unsafe { code.write(op.code()) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_sve_extra_at(index: usize, out: *mut Instruction) -> i32 {
    if out.is_null() || unsafe { (*out).size } as usize != size_of::<Instruction>() {
        return 15;
    }
    guard(|| {
        let Some(f) = sve::extra::forms().nth(index) else {
            return Ok(16);
        };
        unsafe { out.write(Instruction::export(f.example()?, Cursor::default())?) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_sve_unary_at(index: usize, out: *mut Instruction) -> i32 {
    if out.is_null() || unsafe { (*out).size } as usize != size_of::<Instruction>() {
        return 15;
    }
    guard(|| {
        let Some(f) = sve::unary::forms().nth(index) else {
            return Ok(16);
        };
        unsafe { out.write(Instruction::export(f.example()?, Cursor::default())?) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_sve_unary_select(
    name: Name,
    dst: u16,
    src: u16,
    policy: u8,
    out: *mut u32,
) -> i32 {
    if out.is_null() || (name.len != 0 && name.data.is_null()) {
        return 15;
    }
    guard(|| {
        let name = std::str::from_utf8(unsafe { input(name.data, name.len)? })
            .map_err(|_| e::Error::Operand)?;
        let policy = match policy {
            1 => sve::Policy::Merge,
            2 => sve::Policy::Zero,
            4 => sve::Policy::Filter,
            _ => return Err(e::Error::Operand),
        };
        let f = sve::unary::Unary::select(name, dst, src, policy).ok_or(e::Error::Unsupported)?;
        unsafe { out.write(f.code()) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_sve_make(
    profile: Profile,
    ip: u64,
    code: u32,
    args: *const Operand,
    count: usize,
    out: *mut Instruction,
) -> i32 {
    unsafe { make(profile, ip, code, args, count, out, Family::Sve) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_sme_make(
    profile: Profile,
    ip: u64,
    code: u32,
    args: *const Operand,
    count: usize,
    out: *mut Instruction,
) -> i32 {
    unsafe { make(profile, ip, code, args, count, out, Family::Sme) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_hint_make(
    profile: Profile,
    ip: u64,
    selector: u8,
    out: *mut Instruction,
) -> i32 {
    if out.is_null() || unsafe { (*out).size } as usize != size_of::<Instruction>() {
        return 15;
    }
    guard(|| {
        let hint = e::arm::system::Hint::from_immediate(selector).ok_or(e::Error::Range)?;
        let i = hint.assemble(profile.try_into()?, ip)?;
        unsafe {
            out.write(Instruction::export(
                i,
                Cursor {
                    ip,
                    ..Cursor::default()
                },
            )?)
        };
        Ok(0)
    })
}

/// An A64 HINT selector with its assigned spelling.
#[repr(C)]
pub struct Hint {
    name: Name,
    keyword: Name,
    selector: u8,
    assigned: u8,
    reserved: [u8; 6],
}

impl From<e::arm::system::Hint> for Hint {
    fn from(h: e::arm::system::Hint) -> Self {
        let (name, keyword) = h.spelling().unwrap_or(("", ""));
        Self {
            name: name.into(),
            keyword: keyword.into(),
            selector: h.immediate(),
            assigned: h.spelling().is_some().into(),
            reserved: [0; 6],
        }
    }
}

/// Describe a seven-bit HINT selector. Unassigned selectors have empty names.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_hint_at(selector: u8, out: *mut Hint) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| {
        let hint = e::arm::system::Hint::from_immediate(selector).ok_or(e::Error::Range)?;
        unsafe { out.write(hint.into()) };
        Ok(0)
    })
}

/// The HINT selector of a decoded or constructed A64 hint instruction.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_hint_query(view: *const Instruction, out: *mut Hint) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let i = (*view).original()?;
        let hint = e::arm::system::Hint::of(&i).ok_or(e::Error::Unsupported)?;
        out.write(hint.into());
        Ok(0)
    })
}

enum Family {
    System,
    Branch(Option<u8>),
    PAuth,
    Atomic,
    FpAtomic,
    Rcw,
    Lsui,
    Ordered,
    Sve,
    Sme,
    Load,
    Simd,
    Crypto,
    Saturation,
    FpConversion,
    Mte,
    Mops,
    Integer(Option<u8>),
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_system64_at(index: usize, out: *mut Instruction) -> i32 {
    if out.is_null() || unsafe { (*out).size } as usize != size_of::<Instruction>() {
        return 15;
    }
    guard(|| {
        let Some(form) = e::arm::system::forms().nth(index) else {
            return Ok(16);
        };
        unsafe { out.write(Instruction::export(form.example()?, Cursor::default())?) };
        Ok(0)
    })
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_system64_make(
    profile: Profile,
    ip: u64,
    code: u32,
    args: *const Operand,
    count: usize,
    out: *mut Instruction,
) -> i32 {
    unsafe { make(profile, ip, code, args, count, out, Family::System) }
}

#[repr(C)]
pub struct LoadInfo {
    gpr_read: u32,
    gpr_written: u32,
    read_bytes: u8,
    written_bytes: u8,
    prefetch: u8,
    constrained: u8,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_load_at(index: usize, out: *mut Instruction) -> i32 {
    if out.is_null() || unsafe { (*out).size } as usize != size_of::<Instruction>() {
        return 15;
    }
    guard(|| {
        let Some(form) = e::arm::load::forms().nth(index) else {
            return Ok(16);
        };
        unsafe { out.write(Instruction::export(form.example()?, Cursor::default())?) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_simd_make(
    profile: Profile,
    ip: u64,
    code: u32,
    args: *const Operand,
    count: usize,
    out: *mut Instruction,
) -> i32 {
    unsafe { make(profile, ip, code, args, count, out, Family::Simd) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_crypto_make(
    profile: Profile,
    ip: u64,
    code: u32,
    args: *const Operand,
    count: usize,
    out: *mut Instruction,
) -> i32 {
    unsafe { make(profile, ip, code, args, count, out, Family::Crypto) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_saturation_make(
    profile: Profile,
    ip: u64,
    code: u32,
    args: *const Operand,
    count: usize,
    out: *mut Instruction,
) -> i32 {
    unsafe { make(profile, ip, code, args, count, out, Family::Saturation) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_fp_conversion_make(
    profile: Profile,
    ip: u64,
    code: u32,
    args: *const Operand,
    count: usize,
    out: *mut Instruction,
) -> i32 {
    unsafe { make(profile, ip, code, args, count, out, Family::FpConversion) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_load_make(
    profile: Profile,
    ip: u64,
    code: u32,
    args: *const Operand,
    count: usize,
    out: *mut Instruction,
) -> i32 {
    unsafe { make(profile, ip, code, args, count, out, Family::Load) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_load_query(view: *const Instruction, out: *mut LoadInfo) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let i = (*view).original()?;
        let m = e::arm::load::effects(&i).ok_or(e::Error::Unsupported)?;
        out.write(LoadInfo {
            gpr_read: m.gpr_read,
            gpr_written: m.gpr_written,
            read_bytes: m.read_bytes,
            written_bytes: m.written_bytes,
            prefetch: m.prefetch as u8,
            constrained: m.constrained as u8,
        });
        Ok(0)
    })
}

#[repr(C)]
pub struct ResolvedAddress {
    address: u64,
    writeback: u64,
    writeback_reg: u16,
    reserved: [u8; 6],
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_load_address(
    view: *const Instruction,
    base: *const u64,
    index: *const u64,
    out: *mut ResolvedAddress,
) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let i = (*view).original()?;
        let a = e::arm::load::resolve_address(&i, base.as_ref().copied(), index.as_ref().copied())?;
        let (writeback_reg, writeback) = a.writeback.unwrap_or_default();
        out.write(ResolvedAddress {
            address: a.address,
            writeback,
            writeback_reg,
            reserved: [0; 6],
        });
        Ok(0)
    })
}

#[repr(C)]
pub struct IntegerForm {
    name: Name,
    options: u64,
    code: u32,
    conditional: u8,
    reserved: [u8; 3],
}

impl From<e::arm::integer::Form> for IntegerForm {
    fn from(f: e::arm::integer::Form) -> Self {
        Self {
            name: f.mnemonic().into(),
            options: f.options(),
            code: f.code(),
            conditional: f.conditional() as u8,
            reserved: [0; 3],
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_integer_at(index: usize, out: *mut IntegerForm) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| {
        let Some(f) = e::arm::integer::forms().nth(index) else {
            return Ok(16);
        };
        unsafe { out.write(f.into()) };
        Ok(0)
    })
}

/// Catalog entry of an integer form ID, as `integer::Form::of` reports it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_integer_from_code(code: u32, out: *mut IntegerForm) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| {
        let f = e::arm::integer::Form::from_code(code).ok_or(e::Error::Unsupported)?;
        unsafe { out.write(f.into()) };
        Ok(0)
    })
}

/// A64 crypto and CRC32 operation descriptor.
#[repr(C)]
pub struct CryptoForm {
    name: Name,
    options: u64,
    code: u32,
    reserved: u32,
}

impl From<e::arm::crypto::Op> for CryptoForm {
    fn from(op: e::arm::crypto::Op) -> Self {
        Self {
            name: op.mnemonic().into(),
            options: op.options(),
            code: op.code(e::arm::A64).unwrap_or_default(),
            reserved: 0,
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_crypto_at(index: usize, out: *mut CryptoForm) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| {
        let Some(op) = e::arm::crypto::forms().nth(index) else {
            return Ok(16);
        };
        unsafe { out.write(op.into()) };
        Ok(0)
    })
}

/// The crypto or CRC32 operation of an A64 form ID, as
/// `crypto::operation` reports it for a decoded instruction.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_crypto_from_code(code: u32, out: *mut CryptoForm) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| {
        let op = e::arm::crypto::Op::from_code(code).ok_or(e::Error::Unsupported)?;
        unsafe { out.write(op.into()) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_integer_make(
    profile: Profile,
    ip: u64,
    code: u32,
    cond: i32,
    args: *const Operand,
    count: usize,
    out: *mut Instruction,
) -> i32 {
    let condition = match cond {
        -1 => None,
        0..=15 => Some(cond as u8),
        _ => return status(e::Error::Operand),
    };
    unsafe {
        make(
            profile,
            ip,
            code,
            args,
            count,
            out,
            Family::Integer(condition),
        )
    }
}

fn assemble(
    profile: e::Profile,
    ip: u64,
    code: u32,
    operands: &[e::Operand<'_>],
    family: Family,
) -> e::Result<e::Instruction<'static>> {
    match family {
        Family::Branch(cond) => e::arm::branch64::Form::from_code(code)
            .ok_or(e::Error::Unsupported)?
            .assemble(profile, ip, operands, cond),
        Family::FpAtomic => e::arm::fpatomic::assemble(
            profile,
            ip,
            e::arm::fpatomic::Form::from_code(code).ok_or(e::Error::Unsupported)?,
            operands,
        ),
        Family::Atomic => e::arm::atomic::assemble(
            profile,
            ip,
            e::arm::atomic::Form::from_code(code).ok_or(e::Error::Unsupported)?,
            operands,
        ),
        Family::Lsui => e::arm::lsui::Form::from_code(code)
            .ok_or(e::Error::Unsupported)?
            .assemble(profile, ip, operands),
        Family::Ordered => e::arm::ordered::Form::from_code(code)
            .ok_or(e::Error::Unsupported)?
            .assemble(profile, ip, operands),
        Family::Rcw => e::arm::rcw::assemble(
            profile,
            ip,
            e::arm::rcw::Form::from_code(code).ok_or(e::Error::Unsupported)?,
            operands,
        ),
        Family::PAuth => e::arm::pauth::Form::from_code(code)
            .ok_or(e::Error::Unsupported)?
            .assemble(profile, ip, operands),
        Family::Sme => sme::assemble(profile, ip, sme::Op::from_code(code), operands),
        Family::Sve => sve::assemble(profile, ip, Op::from_code(code), operands),
        Family::System => e::arm::system::Form::from_code(code)
            .ok_or(e::Error::Unsupported)?
            .assemble(profile, ip, operands),
        Family::Mops => e::arm::mops::Form::from_code(code)
            .ok_or(e::Error::Unsupported)?
            .assemble(profile, ip, operands),
        Family::Mte => e::arm::mte::Op::from_code(code)
            .ok_or(e::Error::Unsupported)?
            .assemble(profile, ip, operands),
        Family::Simd => {
            e::arm::simd::assemble(profile, ip, e::arm::simd::Op::from_code(code), operands)
        }
        Family::Crypto => e::arm::crypto::assemble(
            profile,
            ip,
            e::arm::crypto::Op::from_code(code).ok_or(e::Error::Unsupported)?,
            operands,
        ),
        Family::Saturation => e::arm::simd::assemble(
            profile,
            ip,
            e::arm::simd::Op::saturating(code).ok_or(e::Error::Unsupported)?,
            operands,
        ),
        Family::FpConversion => e::arm::simd::assemble(
            profile,
            ip,
            e::arm::simd::Op::fp_conversion(code).ok_or(e::Error::Unsupported)?,
            operands,
        ),
        Family::Load => e::arm::load::Op::from_code(code)
            .ok_or(e::Error::Unsupported)?
            .assemble(profile, ip, operands),
        Family::Integer(cond) => e::arm::integer::Form::from_code(code)
            .ok_or(e::Error::Unsupported)?
            .assemble(profile, ip, operands, cond),
    }
}

unsafe fn make(
    profile: Profile,
    ip: u64,
    code: u32,
    args: *const Operand,
    count: usize,
    out: *mut Instruction,
    family: Family,
) -> i32 {
    if out.is_null()
        || unsafe { (*out).size } as usize != size_of::<Instruction>()
        || (count != 0 && args.is_null())
    {
        return 15;
    }
    guard(|| unsafe {
        let mut operands = [e::Operand::None; 5];
        if count > operands.len() {
            return Err(e::Error::Operand);
        }
        for (slot, arg) in operands.iter_mut().zip(input(args, count)?) {
            if !(matches!(arg.kind, 1..=3 | 5)
                || arg.kind == 4 && matches!(family, Family::Branch(_) | Family::PAuth)
                || arg.kind == 4
                    && matches!(family, Family::Integer(_))
                    && matches!(code, 0x1000_0000 | 0x9000_0000)
                || arg.kind == 7 && matches!(family, Family::System))
                || arg.kind == 5
                    && arg.has_target != 0
                    && !matches!(family, Family::Load | Family::Simd)
            {
                return Err(e::Error::Operand);
            }
            *slot = arg.import()?;
        }
        let i = assemble(profile.try_into()?, ip, code, &operands[..count], family)?;
        out.write(Instruction::export(
            i,
            Cursor {
                ip,
                ..Cursor::default()
            },
        )?);
        Ok(0)
    })
}
