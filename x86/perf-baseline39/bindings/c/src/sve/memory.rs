//! SVE transfer catalog and checked address construction.
use super::*;
use sve::mem::{self, Transfer};

#[repr(C)]
pub struct Shape {
    element_bits: u16,
    address: u8,
    address_bits: u8,
    extend: u8,
    scale: u8,
    predicate: u8,
    reserved: u8,
}

impl Shape {
    fn checked(self) -> e::Result<mem::Shape> {
        if self.reserved != 0 || self.predicate > 1 {
            return Err(e::Error::Operand);
        }
        Ok(mem::Shape {
            element_bits: self.element_bits,
            address: match self.address {
                1 => sve::Address::Scalar,
                2 => sve::Address::Scaled,
                3 => sve::Address::VectorOffset,
                4 => sve::Address::VectorBase,
                5 => sve::Address::VectorScalar,
                6 => sve::Address::Immediate,
                _ => return Err(e::Error::Operand),
            },
            address_bits: self.address_bits,
            extend: match self.extend {
                0 => sve::Extend::None,
                1 => sve::Extend::Uxtw,
                2 => sve::Extend::Sxtw,
                _ => return Err(e::Error::Operand),
            },
            scale: self.scale,
            predicate: self.predicate != 0,
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_sve_transfer_select(
    name: Name,
    shape: Shape,
    code: *mut u32,
) -> i32 {
    if code.is_null() || (name.len != 0 && name.data.is_null()) {
        return 15;
    }
    guard(|| {
        let name = std::str::from_utf8(unsafe { input(name.data, name.len)? })
            .map_err(|_| e::Error::Operand)?;
        let f = Transfer::named(name, shape.checked()?).ok_or(e::Error::Unsupported)?;
        unsafe { code.write(f.code()) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_sve_transfer_at(index: usize, out: *mut Instruction) -> i32 {
    if out.is_null() || unsafe { (*out).size } as usize != size_of::<Instruction>() {
        return 15;
    }
    guard(|| {
        let Some(f) = mem::forms().nth(index) else {
            return Ok(16);
        };
        unsafe { out.write(Instruction::export(f.example()?, Cursor::default())?) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_sve_memory(
    code: u32,
    base: u16,
    index: u16,
    displacement: i64,
    out: *mut Operand,
) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| {
        let f = Transfer::from_code(code).ok_or(e::Error::Unsupported)?;
        let m = f.memory(base, (index != 0).then_some(index), displacement)?;
        unsafe { out.write(e::Operand::Mem(m).into()) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_sve_transfer_build(
    profile: Profile,
    ip: u64,
    code: u32,
    first: u8,
    predicate: u8,
    address: *const Operand,
    out: *mut Instruction,
) -> i32 {
    if address.is_null()
        || out.is_null()
        || unsafe { (*out).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let f = Transfer::from_code(code).ok_or(e::Error::Unsupported)?;
        if (*address).kind != 5 {
            return Err(e::Error::Operand);
        }
        let e::Operand::Mem(m) = (*address).import()? else {
            return Err(e::Error::Operand);
        };
        let pg = (predicate != u8::MAX).then_some(predicate);
        let i = f.build(profile.try_into()?, ip, first, pg, m)?;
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
