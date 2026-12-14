//! Checked Power ISA Book II/III and special-register APIs.
use super::*;

#[repr(C)]
pub struct SystemInfo {
    special_read: u32,
    special_written: u32,
    spr: u16,
    privilege: u8,
    spr_read: u8,
    spr_written: u8,
    no_op: u8,
    conditional_trap: u8,
    address_only: u8,
    conditional_store: u8,
    undefined_hint: u8,
    implementation_specific: u8,
    requires_sf: u8,
    reserved: [u8; 4],
}

#[repr(C)]
pub struct Spr {
    name: Name,
    number: u16,
    bits: u8,
    read_privilege: u8,
    write_privilege: u8,
    read_alias: u8,
    write_alias: u8,
    reserved: u8,
}
impl From<system::Spr> for Spr {
    fn from(s: system::Spr) -> Self {
        Self {
            name: s.name.into(),
            number: s.number,
            bits: s.bits,
            read_privilege: s.read.map_or(0, |p| p as u8),
            write_privilege: s.write.map_or(0, |p| p as u8),
            read_alias: s.has_alias(false).into(),
            write_alias: s.has_alias(true).into(),
            reserved: 0,
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_power_system_at(index: usize, out: *mut Instruction) -> i32 {
    unsafe { catalog_at(out, || system::forms().nth(index).map(system::Op::example)) }
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_power_system_select(name: Name, out: *mut u32) -> i32 {
    unsafe { catalog_select(name, out, |s| system::Op::select(s).map(system::Op::code)) }
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_power_system_make(
    p: Profile,
    ip: u64,
    code: u32,
    args: *const Operand,
    count: usize,
    out: *mut Instruction,
) -> i32 {
    unsafe {
        catalog_make(args, count, out, |ops| {
            let op = system::Op::from_code(code).ok_or(e::Error::Unsupported)?;
            op.assemble(p.try_into()?, ip, ops)
        })
    }
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_power_system_query(
    view: *const Instruction,
    out: *mut SystemInfo,
) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let i = (*view).original()?;
        let m = system::info(&i).ok_or(e::Error::Unsupported)?;
        out.write(SystemInfo {
            special_read: m.special_read,
            special_written: m.special_written,
            spr: m.spr.map_or(u16::MAX, |s| s.number),
            privilege: m.privilege as u8,
            spr_read: m.spr_read.into(),
            spr_written: m.spr_written.into(),
            no_op: m.no_op.into(),
            conditional_trap: m.conditional_trap.into(),
            address_only: m.address_only.into(),
            conditional_store: m.conditional_store.into(),
            undefined_hint: m.undefined_hint.into(),
            implementation_specific: m.implementation_specific.into(),
            requires_sf: m.requires_sf.into(),
            reserved: [0; 4],
        });
        Ok(0)
    })
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_power_spr_at(index: usize, out: *mut Spr) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| {
        let Some(s) = system::sprs().nth(index) else {
            return Ok(16);
        };
        unsafe { out.write(s.into()) };
        Ok(0)
    })
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_power_spr_query(number: u16, out: *mut Spr) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| {
        let s = system::Spr::from_number(number).ok_or(e::Error::Unsupported)?;
        unsafe { out.write(s.into()) };
        Ok(0)
    })
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_power_spr_select(name: Name, write: u8, out: *mut Spr) -> i32 {
    if out.is_null() || write > 1 || (name.len != 0 && name.data.is_null()) {
        return 15;
    }
    guard(|| unsafe {
        let name =
            std::str::from_utf8(input(name.data, name.len)?).map_err(|_| e::Error::Operand)?;
        let s = system::Spr::select(name, write != 0).ok_or(e::Error::Unsupported)?;
        out.write(s.into());
        Ok(0)
    })
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_power_spr_make(
    p: Profile,
    ip: u64,
    number: u16,
    write: u8,
    gpr: u8,
    out: *mut Instruction,
) -> i32 {
    if write > 1 {
        return 15;
    }
    unsafe {
        make(out, || {
            let s = system::Spr::from_number(number).ok_or(e::Error::Unsupported)?;
            s.assemble(p.try_into()?, ip, write != 0, gpr)
        })
    }
}
