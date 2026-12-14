//! MIPS16e2-only catalog and metadata. Exact construction goes through
//! va_mips16_make, including raw CP0 and HWR indices and four-operand bit fields.
use super::*;
use isa::e2::{self, Form};

#[repr(C)]
pub struct FormInfo {
    name: Name,
    code: u32,
    requires_mt: u8,
    reserved: [u8; 3],
}

#[repr(C)]
pub struct Detail {
    conditional_gpr: u32,
    condition: u8,
    condition_register: u8,
    control: u8,
    register_id: u8,
    select: u8,
    reservation: u8,
    merge: u8,
    merge_bytes: [u8; 4],
    address_use: u8,
    hint: u8,
    barrier: u8,
    sync_type: u8,
    minimum_read: u8,
    minimum_written: u8,
    reserved: [u8; 3],
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_mips16e2_form_at(index: usize, out: *mut FormInfo) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| {
        let Some(form) = Form::ALL.get(index) else {
            return Ok(16);
        };
        unsafe {
            out.write(FormInfo {
                name: form.name().into(),
                code: form.code(),
                requires_mt: form.requires_mt() as u8,
                reserved: [0; 3],
            })
        };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_mips16e2_example(
    profile: Profile,
    ip: u64,
    code: u32,
    out: *mut Instruction,
) -> i32 {
    unsafe {
        build(out, || {
            Form::from_code(code)
                .ok_or(e::Error::Unsupported)?
                .example(profile.try_into()?, ip)
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_mips16e2_effects(view: *const Instruction, out: *mut Detail) -> i32 {
    if !unsafe { valid(view) } || out.is_null() {
        return 15;
    }
    guard(|| unsafe {
        let p: e::Profile = (*view).profile.try_into()?;
        if p.target != e::Target::Mips || p.options & mips::MIPS16E2 == 0 {
            return Err(e::Error::Unsupported);
        }
        let (i, _) = checked(&*view)?;
        let d = e2::detail(&i)?;
        out.write(Detail {
            conditional_gpr: d.conditional_gpr,
            condition: d.condition as u8,
            condition_register: d.condition_register,
            control: d.control as u8,
            register_id: d.register,
            select: d.select,
            reservation: d.reservation as u8,
            merge: d.merge as u8,
            merge_bytes: d.merge_bytes,
            address_use: d.address_use as u8,
            hint: d.hint,
            barrier: d.barrier as u8,
            sync_type: d.sync_type,
            minimum_read: d.minimum_read,
            minimum_written: d.minimum_written,
            reserved: [0; 3],
        });
        Ok(0)
    })
}
