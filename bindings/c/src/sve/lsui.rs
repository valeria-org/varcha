//! A64 unprivileged atomics, exclusives and pair transfers.
use super::*;
use e::arm::lsui;

#[repr(C)]
#[derive(Default)]
pub struct Info {
    extensions: u64,
    gpr_read: u32,
    gpr_written: u32,
    vector_read: u32,
    vector_written: u32,
    operation: u8,
    order: u8,
    effective_order: u8,
    element_bits: u8,
    elements: u8,
    read_bytes: u8,
    written_bytes: u8,
    address: u8,
    vector: u8,
    writeback: u8,
    non_temporal: u8,
    conditional_write: u8,
    constrained: u8,
    tagchecked: u8,
    reserved: [u8; 2],
}

fn address(form: lsui::Form) -> u8 {
    // Zero denotes a base-only atomic. Pair address modes follow in
    // architectural encoding order.
    form.pair_address().map_or(0, |mode| mode as u8 + 1)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_lsui_at(index: usize, out: *mut Instruction) -> i32 {
    if out.is_null() || unsafe { (*out).size } as usize != size_of::<Instruction>() {
        return 15;
    }
    guard(|| {
        let Some(form) = lsui::forms().nth(index) else {
            return Ok(16);
        };
        unsafe { out.write(Instruction::export(form.example(), Cursor::default())?) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_lsui_select(
    operation: u8,
    order: u8,
    element_bits: u8,
    elements: u8,
    mode: u8,
    code: *mut u32,
) -> i32 {
    if code.is_null() {
        return 15;
    }
    guard(|| {
        let form = lsui::forms()
            .find(|f| {
                f.operation() as u8 == operation
                    && f.order() as u8 == order
                    && f.element_bits() == element_bits
                    && f.elements() == elements
                    && address(*f) == mode
            })
            .ok_or(e::Error::Operand)?;
        unsafe { code.write(form.code()) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_lsui_make(
    profile: Profile,
    ip: u64,
    code: u32,
    args: *const Operand,
    count: usize,
    out: *mut Instruction,
) -> i32 {
    unsafe { make(profile, ip, code, args, count, out, Family::Lsui) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_lsui_query(view: *const Instruction, out: *mut Info) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let i = (*view).original()?;
        let m = lsui::info(&i).ok_or(e::Error::Unsupported)?;
        out.write(Info {
            extensions: e::arm::ext::LSUI,
            gpr_read: m.gpr_read,
            gpr_written: m.gpr_written,
            vector_read: m.vector_read,
            vector_written: m.vector_written,
            operation: m.form.operation() as u8,
            order: m.order as u8,
            effective_order: m.effective_order as u8,
            element_bits: m.element_bits,
            elements: m.elements,
            read_bytes: m.read_bytes,
            written_bytes: m.written_bytes,
            address: address(m.form),
            vector: m.form.vector().into(),
            writeback: m.writeback.into(),
            non_temporal: m.non_temporal.into(),
            conditional_write: m.conditional_write.into(),
            constrained: m.constrained.into(),
            tagchecked: m.tagchecked.into(),
            reserved: [0; 2],
        });
        Ok(0)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lsui_layout_and_checked_edits() {
        assert_eq!(size_of::<Info>(), 40);
        assert_eq!(core::mem::offset_of!(Info, operation), 24);
        assert_eq!(core::mem::offset_of!(Info, vector), 32);
        let word = 0x19e0_0400;
        let f = lsui::Form::from_code(word).unwrap();
        let mut i = Instruction::export(f.example(), Cursor::default()).unwrap();
        let mut meta = Info::default();
        assert_eq!(unsafe { va_arm_lsui_query(&i, &mut meta) }, 0);
        assert_eq!(meta.effective_order, lsui::Order::AcqRel as u8);
        i.operands[1].value = 31;
        assert_eq!(unsafe { va_arm_lsui_query(&i, &mut meta) }, 0);
        assert_eq!(meta.effective_order, lsui::Order::Release as u8);
        assert_eq!(meta.gpr_written, 0);
        assert_eq!(meta.reserved, [0; 2]);
        let mut args = [i.operands[0]; 6];
        args[..5].copy_from_slice(&i.operands);
        args[2].has_target = 1;
        assert_eq!(
            unsafe { va_arm_lsui_make(i.profile, 8, word, args.as_ptr(), 3, &mut i) },
            6
        );
        assert_eq!(
            unsafe { va_arm_lsui_make(i.profile, 8, word, args.as_ptr(), 6, &mut i) },
            6
        );
        args[2].has_target = 0;
        assert_eq!(
            unsafe { va_arm_lsui_make(i.profile, 8, word | 1, args.as_ptr(), 3, &mut i) },
            4
        );
        assert_eq!(i.origin.ip, 0);
        i.modifiers = 0;
        assert_eq!(unsafe { va_arm_lsui_query(&i, &mut meta) }, 6);
        assert_eq!(meta.effective_order, lsui::Order::Release as u8);
        i.size = 0;
        assert_eq!(unsafe { va_arm_lsui_query(&i, &mut meta) }, 15);
        assert_eq!(unsafe { va_arm_lsui_at(0, &mut i) }, 15);
        assert_eq!(
            unsafe { va_arm_lsui_select(0, 0, 64, 2, 1, ptr::null_mut()) },
            15
        );
    }
}
