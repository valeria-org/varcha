//! Dedicated A64 pointer authentication forms and the compatible HINT aliases.
use super::*;
use e::arm::pauth as backend;

#[repr(C)]
pub struct Form {
    name: Name,
    options: u64,
    code: u32,
    arity: u8,
    is_load: u8,
    writeback: u8,
    has_label: u8,
}

impl From<backend::Form> for Form {
    fn from(f: backend::Form) -> Self {
        Self {
            name: f.mnemonic().into(),
            options: f.options(),
            code: f.code(),
            arity: f.arity() as u8,
            is_load: f.is_load().into(),
            writeback: f.writeback().into(),
            has_label: f.has_label().into(),
        }
    }
}

#[repr(C)]
pub struct Hint {
    name: Name,
    selector: u8,
    reserved: [u8; 7],
}

#[repr(C)]
pub struct Info {
    options: u64,
    gpr_read: u32,
    gpr_written: u32,
    gpr_read_if_pacm: u32,
    read_bytes: u8,
    pc_read: u8,
    pc_read_if_pacm: u8,
    pacm_written: u8,
    exception_return: u8,
    inactive_hint: u8,
    reserved: [u8; 6],
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_pauth_at(index: usize, out: *mut Form) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| {
        let Some(form) = backend::forms().nth(index) else {
            return Ok(16);
        };
        unsafe { out.write(form.into()) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_pauth_from_code(code: u32, out: *mut Form) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| {
        let form = backend::Form::from_code(code).ok_or(e::Error::Unsupported)?;
        unsafe { out.write(form.into()) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_pauth_named(name: Name, writeback: u8, out: *mut Form) -> i32 {
    if out.is_null() || name.len != 0 && name.data.is_null() {
        return 15;
    }
    guard(|| {
        if writeback > 1 {
            return Err(e::Error::Operand);
        }
        let text = std::str::from_utf8(unsafe { input(name.data, name.len)? })
            .map_err(|_| e::Error::Operand)?;
        let form = backend::Form::named(text, writeback != 0).ok_or(e::Error::Unsupported)?;
        unsafe { out.write(form.into()) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_pauth_hint_at(index: usize, out: *mut Hint) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| {
        let Some(hint) = backend::hints().nth(index) else {
            return Ok(16);
        };
        let (name, _) = hint.spelling().ok_or(e::Error::Unsupported)?;
        unsafe {
            out.write(Hint {
                name: name.into(),
                selector: hint.immediate(),
                reserved: [0; 7],
            })
        };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_pauth_example(code: u32, out: *mut Instruction) -> i32 {
    if out.is_null() || unsafe { (*out).size } as usize != size_of::<Instruction>() {
        return 15;
    }
    guard(|| {
        let form = backend::Form::from_code(code).ok_or(e::Error::Unsupported)?;
        let i = form.example()?;
        let cursor = Cursor {
            ip: i.ip,
            ..Cursor::default()
        };
        unsafe { out.write(Instruction::export(i, cursor)?) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_pauth_make(
    profile: Profile,
    ip: u64,
    code: u32,
    args: *const Operand,
    count: usize,
    out: *mut Instruction,
) -> i32 {
    unsafe { make(profile, ip, code, args, count, out, Family::PAuth) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_pauth_query(view: *const Instruction, out: *mut Info) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let i = (*view).original()?;
        let e = backend::info(&i).ok_or(e::Error::Unsupported)?;
        out.write(Info {
            options: e.options,
            gpr_read: e.gpr_read,
            gpr_written: e.gpr_written,
            gpr_read_if_pacm: e.gpr_read_if_pacm,
            read_bytes: e.read_bytes,
            pc_read: e.pc_read.into(),
            pc_read_if_pacm: e.pc_read_if_pacm.into(),
            pacm_written: e.pacm_written.into(),
            exception_return: e.exception_return.into(),
            inactive_hint: e.inactive_hint.into(),
            reserved: [0; 6],
        });
        Ok(0)
    })
}
