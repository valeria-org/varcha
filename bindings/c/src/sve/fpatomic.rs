//! A64 scalar atomic floating-point memory operations.
use super::*;
use e::arm::fpatomic::{self, Form};

#[derive(Clone, Copy, Default)]
#[repr(C)]
pub struct Info {
    extensions: u64,
    code: u32,
    gpr_read: u32,
    v_read: u32,
    v_written: u32,
    operation: u8,
    precision: u8,
    access: u8,
    order: u8,
    element_bits: u8,
    returns_old: u8,
    tagchecked: u8,
    reads_fpcr: u8,
    writes_fpsr: u8,
    reserved: [u8; 7],
}

impl From<fpatomic::Info> for Info {
    fn from(meta: fpatomic::Info) -> Self {
        Self {
            extensions: meta.extensions,
            code: meta.form.code(),
            gpr_read: meta.gpr_read,
            v_read: meta.v_read,
            v_written: meta.v_written,
            operation: meta.form.operation as u8,
            precision: meta.form.precision as u8,
            access: meta.form.access as u8,
            order: meta.form.access.order() as u8,
            element_bits: meta.element_bits as u8,
            returns_old: meta.form.access.returns_old().into(),
            tagchecked: meta.tagchecked.into(),
            reads_fpcr: meta.reads_fpcr.into(),
            writes_fpsr: meta.writes_fpsr.into(),
            reserved: [0; 7],
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_fpatomic_at(index: usize, out: *mut Instruction) -> i32 {
    if out.is_null() || unsafe { (*out).size } as usize != size_of::<Instruction>() {
        return 15;
    }
    guard(|| {
        let Some(form) = fpatomic::forms().nth(index) else {
            return Ok(16);
        };
        let p = e::arm::A64.with_extensions(e::arm::ext::LSFE);
        let i = form.assemble(p, 0, 0, form.access.returns_old().then_some(1), 2)?;
        unsafe { out.write(Instruction::export(i, Cursor::default())?) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_fpatomic_select(
    operation: u8,
    precision: u8,
    access: u8,
    code: *mut u32,
) -> i32 {
    if code.is_null() {
        return 15;
    }
    guard(|| {
        let form = fpatomic::forms()
            .find(|f| {
                f.operation as u8 == operation
                    && f.precision as u8 == precision
                    && f.access as u8 == access
            })
            .ok_or(e::Error::Operand)?;
        unsafe { code.write(form.code()) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_fpatomic_registers(
    profile: Profile,
    ip: u64,
    code: u32,
    source: u8,
    destination: i32,
    base: u8,
    out: *mut Instruction,
) -> i32 {
    if out.is_null() || unsafe { (*out).size } as usize != size_of::<Instruction>() {
        return 15;
    }
    guard(|| {
        let form = Form::from_code(code).ok_or(e::Error::Unsupported)?;
        let dest = match destination {
            -1 => None,
            0..=31 => Some(destination as u8),
            _ => return Err(e::Error::Operand),
        };
        let i = form.assemble(profile.try_into()?, ip, source, dest, base)?;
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

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_fpatomic_make(
    profile: Profile,
    ip: u64,
    code: u32,
    args: *const Operand,
    count: usize,
    out: *mut Instruction,
) -> i32 {
    unsafe { make(profile, ip, code, args, count, out, Family::FpAtomic) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_fpatomic_query(view: *const Instruction, out: *mut Info) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let i = (*view).original()?;
        let info = fpatomic::info(&i).ok_or(e::Error::Unsupported)?;
        out.write(info.into());
        Ok(0)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn example() -> Instruction {
        let p = e::arm::A64.with_extensions(e::arm::ext::LSFE);
        let form = Form::from_code(0x7ca0_0000).unwrap();
        Instruction::export(
            form.assemble(p, 0, 0, Some(31), 2).unwrap(),
            Cursor::default(),
        )
        .unwrap()
    }

    #[test]
    fn catalog_and_abi_shape() {
        assert_eq!(size_of::<Info>(), 40);
        let mut i = example();
        let mut meta = Info::default();
        let mut count = 0;
        for form in fpatomic::forms() {
            assert_eq!(unsafe { va_arm_fpatomic_at(count, &mut i) }, 0);
            assert!(i.bytes.is_null() && i.len == 0 && i.advance == 4);
            assert_eq!(unsafe { va_arm_fpatomic_query(&i, &mut meta) }, 0);
            let mut selected = 0;
            assert_eq!(
                unsafe {
                    va_arm_fpatomic_select(
                        meta.operation,
                        meta.precision,
                        meta.access,
                        &mut selected,
                    )
                },
                0
            );
            assert_eq!(selected, form.code());
            assert_eq!((i.code, meta.code), (selected, selected));
            assert_eq!(meta.returns_old != 0, form.access.returns_old());
            assert_eq!(meta.reserved, [0; 7]);
            count += 1;
        }
        assert_eq!(count, 120);
        assert_eq!(unsafe { va_arm_fpatomic_at(usize::MAX, &mut i) }, 16);
        assert_eq!(i.code, meta.code);
        assert_eq!(unsafe { va_arm_fpatomic_at(0, ptr::null_mut()) }, 15);
        assert_eq!(unsafe { va_arm_fpatomic_query(ptr::null(), &mut meta) }, 15);
        assert_eq!(unsafe { va_arm_fpatomic_query(&i, ptr::null_mut()) }, 15);
        assert_eq!(
            unsafe { va_arm_fpatomic_select(0, 0, 0, ptr::null_mut()) },
            15
        );
        let mut sentinel = 7;
        for (op, ty, access) in [(5, 0, 0), (0, 4, 0), (0, 0, 6), (255, 255, 255)] {
            assert_eq!(
                unsafe { va_arm_fpatomic_select(op, ty, access, &mut sentinel) },
                6
            );
            assert_eq!(sentinel, 7);
        }
    }

    #[test]
    fn malformed_fields_keep_output_intact() {
        let mut i = example();
        let p = i.profile;
        let code = i.code;
        let mut meta = Info::default();
        assert_eq!(unsafe { va_arm_fpatomic_query(&i, &mut meta) }, 0);
        assert_eq!(meta.v_written, 1 << 31);
        for (s, t, n) in [
            (32, 0, 0),
            (0, -1, 0),
            (0, -2, 0),
            (0, 32, 0),
            (0, i32::MAX, 0),
            (0, 0, 255),
        ] {
            assert_eq!(
                unsafe { va_arm_fpatomic_registers(p, 4, code, s, t, n, &mut i) },
                6
            );
        }
        assert_eq!(
            unsafe { va_arm_fpatomic_registers(p, 4, code | 1, 0, 0, 0, &mut i) },
            4
        );
        assert_eq!(
            unsafe { va_arm_fpatomic_registers(p, 4, 0x7c20_801f, 0, 31, 0, &mut i) },
            6
        );
        assert_eq!(
            unsafe { va_arm_fpatomic_make(p, 4, code, ptr::null(), 1, &mut i) },
            15
        );
        let mut args = i.operands;
        args[2].has_target = 1;
        assert_eq!(
            unsafe { va_arm_fpatomic_make(p, 4, code, args.as_ptr(), 3, &mut i) },
            6
        );
        assert_eq!(i.origin.ip, 0);
        assert_eq!(i.code, code);
        i.operands[1].value -= 1;
        assert_eq!(unsafe { va_arm_fpatomic_query(&i, &mut meta) }, 0);
        assert_eq!(meta.v_written, 1 << 30);
        i.operands[2].width = 32;
        assert_eq!(unsafe { va_arm_fpatomic_query(&i, &mut meta) }, 6);
        assert_eq!(meta.v_written, 1 << 30);
        i.size = 0;
        assert_eq!(unsafe { va_arm_fpatomic_at(0, &mut i) }, 15);
        assert_eq!(
            unsafe { va_arm_fpatomic_registers(p, 4, code, 0, 1, 2, &mut i) },
            15
        );
        assert_eq!(unsafe { va_arm_fpatomic_query(&i, &mut meta) }, 15);
    }
}
