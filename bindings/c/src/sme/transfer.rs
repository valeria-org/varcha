//! A64 grouped Z loads and stores shared by SME2 and SVE2.1.
use super::*;
use sme::transfer::{self as backend, Address, Transfer};

#[repr(C)]
pub struct Form {
    name: Name,
    code: u32,
    element_bits: u16,
    count: u8,
    stride: u8,
    address: u8,
    store: u8,
    non_temporal: u8,
    reserved: [u8; 5],
}

impl From<Transfer> for Form {
    fn from(f: Transfer) -> Self {
        Self {
            name: f.mnemonic().into(),
            code: f.code(),
            element_bits: f.element_bits(),
            count: f.count(),
            stride: f.stride(),
            address: match f.address() {
                Address::Index => 1,
                Address::Scaled => 2,
            },
            store: f.store().into(),
            non_temporal: f.non_temporal().into(),
            reserved: [0; 5],
        }
    }
}

fn lookup(code: u32) -> e::Result<Transfer> {
    Transfer::from_code(code).ok_or(e::Error::Unsupported)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_sme_transfer_at(index: usize, out: *mut Form) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| {
        let Some(f) = backend::forms().nth(index) else {
            return Ok(16);
        };
        unsafe { out.write(f.into()) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_sme_transfer_from_code(code: u32, out: *mut Form) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| {
        unsafe { out.write(lookup(code)?.into()) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_sme_transfer_query(
    view: *const Instruction,
    out: *mut Form,
) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let i = (*view).original()?;
        let f = Transfer::of(&i).ok_or(e::Error::Unsupported)?;
        out.write(f.into());
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_sme_transfer_select(
    name: Name,
    count: u8,
    stride: u8,
    address: u8,
    out: *mut Form,
) -> i32 {
    if out.is_null() || (name.len != 0 && name.data.is_null()) {
        return 15;
    }
    guard(|| {
        let name = std::str::from_utf8(unsafe { input(name.data, name.len)? })
            .map_err(|_| e::Error::Operand)?;
        let address = match address {
            1 => Address::Index,
            2 => Address::Scaled,
            _ => return Err(e::Error::Operand),
        };
        let f = Transfer::select(name, count, stride, address).ok_or(e::Error::Unsupported)?;
        unsafe { out.write(f.into()) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_sme_transfer_memory(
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
        let m = lookup(code)?.memory(base, (index != 0).then_some(index), displacement)?;
        unsafe { out.write(e::Operand::Mem(m).into()) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_sme_transfer_build(
    profile: Profile,
    ip: u64,
    code: u32,
    first: u8,
    pn: u8,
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
        let f = lookup(code)?;
        if (*address).kind != 5 {
            return Err(e::Error::Operand);
        }
        let e::Operand::Mem(m) = (*address).import()? else {
            return Err(e::Error::Operand);
        };
        let i = f.build(profile.try_into()?, ip, first, pn, m)?;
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
