//! A64 memory operations. Single-stage queries use original bytes, while
//! structural checks and group encoding consume the current operand views.
use super::*;
use e::arm::mops::{self, Access, Operation, Stage};

#[repr(C)]
pub struct Form {
    name: Name,
    options: u64,
    extensions: u64,
    code: u32,
    operation: u8,
    stage: u8,
    read_access: u8,
    write_access: u8,
}

impl From<mops::Form> for Form {
    fn from(f: mops::Form) -> Self {
        Self {
            name: f.mnemonic().into(),
            options: f.options(),
            extensions: f.extensions(),
            code: f.code(),
            operation: f.operation() as u8,
            stage: f.stage() as u8,
            read_access: f.read_access().map_or(u8::MAX, |a| a as u8),
            write_access: f.write_access() as u8,
        }
    }
}

#[repr(C)]
pub struct Registers {
    destination: u8,
    count: u8,
    source: u8,
    reserved: u8,
}

impl Registers {
    fn checked(self) -> e::Result<mops::Registers> {
        if self.reserved != 0 {
            return Err(e::Error::Operand);
        }
        Ok(mops::Registers {
            destination: self.destination,
            count: self.count,
            source: (self.source != u8::MAX).then_some(self.source),
        })
    }
}

#[repr(C)]
pub struct Info {
    form: Form,
    gpr_read: u32,
    gpr_written: u32,
    option_b_only: u32,
    registers: Registers,
    reads_data: u8,
    writes_data: u8,
    writes_tags: u8,
    granule: u8,
    constrained: u8,
    reserved: [u8; 3],
}

fn form(code: u32) -> e::Result<mops::Form> {
    mops::Form::from_code(code).ok_or(e::Error::Unsupported)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_mops_at(index: usize, out: *mut Instruction) -> i32 {
    if out.is_null() || unsafe { (*out).size } as usize != size_of::<Instruction>() {
        return 15;
    }
    guard(|| {
        let Some(f) = mops::forms().nth(index) else {
            return Ok(16);
        };
        unsafe { out.write(Instruction::export(f.example(), Cursor::default())?) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_mops_select(
    op: u8,
    stage: u8,
    read: u8,
    write: u8,
    out: *mut Form,
) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| {
        let op = match op {
            0 => Operation::CopyForward,
            1 => Operation::Copy,
            2 => Operation::Set,
            3 => Operation::SetTagged,
            4 => Operation::SetTags,
            _ => return Err(e::Error::Operand),
        };
        let stage = match stage {
            0 => Stage::Prologue,
            1 => Stage::Main,
            2 => Stage::Epilogue,
            _ => return Err(e::Error::Operand),
        };
        let access = |a| match a {
            0 => Ok(Access::Normal),
            1 => Ok(Access::Unprivileged),
            2 => Ok(Access::NonTemporal),
            3 => Ok(Access::UnprivilegedNonTemporal),
            _ => Err(e::Error::Operand),
        };
        let read = (read != u8::MAX).then(|| access(read)).transpose()?;
        let f = mops::Form::new(op, stage, read, access(write)?)?;
        unsafe { out.write(f.into()) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_mops_named(name: Name, out: *mut Form) -> i32 {
    if out.is_null() || (name.len != 0 && name.data.is_null()) {
        return 15;
    }
    guard(|| {
        let name = std::str::from_utf8(unsafe { input(name.data, name.len)? })
            .map_err(|_| e::Error::Operand)?;
        let f = mops::Form::named(name).ok_or(e::Error::Unsupported)?;
        unsafe { out.write(f.into()) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_mops_from_code(code: u32, out: *mut Form) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| {
        unsafe { out.write(form(code)?.into()) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_mops_query(view: *const Instruction, out: *mut Info) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let i = (*view).original()?;
        let info = mops::info(&i).ok_or(e::Error::Unsupported)?;
        out.write(Info {
            form: info.form.into(),
            gpr_read: info.gpr_read,
            gpr_written: info.gpr_written,
            option_b_only: info.option_b_only,
            registers: Registers {
                destination: info.registers.destination,
                count: info.registers.count,
                source: info.registers.source.unwrap_or(u8::MAX),
                reserved: 0,
            },
            reads_data: info.reads_data as u8,
            writes_data: info.writes_data as u8,
            writes_tags: info.writes_tags as u8,
            granule: info.granule,
            constrained: info.constrained as u8,
            reserved: [0; 3],
        });
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_mops_make(
    profile: Profile,
    ip: u64,
    code: u32,
    args: *const Operand,
    count: usize,
    out: *mut Instruction,
) -> i32 {
    unsafe { make(profile, ip, code, args, count, out, Family::Mops) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_mops_build(
    profile: Profile,
    ip: u64,
    code: u32,
    regs: Registers,
    out: *mut Instruction,
) -> i32 {
    if out.is_null() || unsafe { (*out).size } as usize != size_of::<Instruction>() {
        return 15;
    }
    guard(|| {
        let i = form(code)?.build(profile.try_into()?, ip, regs.checked()?)?;
        unsafe { out.write(export(i, 0)?) };
        Ok(0)
    })
}

fn export(i: e::Instruction<'_>, position: usize) -> e::Result<Instruction> {
    Instruction::export(
        i,
        Cursor {
            ip: i.ip,
            position,
            ..Cursor::default()
        },
    )
}

fn export_group([p, m, e]: [e::Instruction<'_>; 3]) -> e::Result<[Instruction; 3]> {
    Ok([export(p, 0)?, export(m, 4)?, export(e, 8)?])
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_mops_sequence(
    profile: Profile,
    ip: u64,
    code: u32,
    regs: Registers,
    out: *mut Instruction,
) -> i32 {
    if !unsafe { valid_views(out, 3) } {
        return 15;
    }
    guard(|| {
        let group = form(code)?.sequence(profile.try_into()?, ip, regs.checked()?)?;
        unsafe { out.cast::<[Instruction; 3]>().write(export_group(group)?) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_mops_decode_group(
    profile: Profile,
    ip: u64,
    bytes: *const u8,
    len: usize,
    last: u8,
    out: *mut Instruction,
    needed: *mut usize,
) -> i32 {
    if needed.is_null() || (len != 0 && bytes.is_null()) || !unsafe { valid_views(out, 3) } {
        return 15;
    }
    guard(|| unsafe {
        needed.write(0);
        match mops::decode_group(profile.try_into()?, input(bytes, len)?, ip, last != 0) {
            Err(e::Error::NeedMore(n)) => {
                needed.write(n);
                Ok(1)
            }
            group => {
                out.cast::<[Instruction; 3]>().write(export_group(group?)?);
                Ok(0)
            }
        }
    })
}

// Import edited views, including disabled stages. Structural checks are
// independent of availability. Only the encoder requires the feature gates.
unsafe fn import_group(views: &[Instruction]) -> e::Result<[e::Instruction<'_>; 3]> {
    let [p, m, e] = views else {
        return Err(e::Error::Context);
    };
    let group = unsafe { [p.import()?, m.import()?, e.import()?] };
    mops::check_group(&group)?;
    Ok(group)
}

// Only size is read here. This also handles output arrays whose remaining
// fields have not yet been initialized by the caller.
unsafe fn valid_views(views: *const Instruction, count: usize) -> bool {
    count <= isize::MAX as usize / size_of::<Instruction>()
        && (count == 0 || !views.is_null())
        && (0..count).all(|n| unsafe { (*views.add(n)).size as usize == size_of::<Instruction>() })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_mops_check_group(views: *const Instruction, count: usize) -> i32 {
    if count != 3 {
        return status(e::Error::Context);
    }
    if !unsafe { valid_views(views, count) } {
        return 15;
    }
    guard(|| {
        unsafe { import_group(input(views, count)?)? };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_mops_encode_group(
    views: *const Instruction,
    count: usize,
    ip: u64,
    out: *mut u8,
    cap: usize,
    needed: *mut usize,
) -> i32 {
    if needed.is_null() || (cap != 0 && out.is_null()) {
        return 15;
    }
    if count != 3 {
        unsafe { needed.write(0) };
        return status(e::Error::Context);
    }
    if !unsafe { valid_views(views, count) } {
        return 15;
    }
    guard(|| unsafe {
        needed.write(0);
        let group = import_group(input(views, count)?)?;
        let mut bytes = [0; 12];
        let n = e::arm::encode_group(&group, ip, &mut bytes)?;
        needed.write(n);
        if n > cap {
            return Ok(8);
        }
        ptr::copy_nonoverlapping(bytes.as_ptr(), out, n);
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_mops_scan(
    views: *const Instruction,
    count: usize,
    last: u8,
    next_ip: *mut u64,
    next_code: *mut u32,
) -> i32 {
    if next_ip.is_null() || next_code.is_null() || !unsafe { valid_views(views, count) } {
        return 15;
    }
    guard(|| unsafe {
        let mut state = mops::Sequence::default();
        for view in input(views, count)? {
            state = state.advance(&view.import()?)?;
        }
        if last != 0 {
            state.finish()?;
        }
        let (ip, code) = state.next().map_or((0, 0), |(ip, f)| (ip, f.code()));
        next_ip.write(ip);
        next_code.write(code);
        Ok(0)
    })
}
