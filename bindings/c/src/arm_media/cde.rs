//! M-profile CDEv1 form catalog, typed construction and register effects.
use super::*;

#[repr(C)]
pub struct CdeInfo {
    s_read: u32,
    s_written: u32,
    gpr_read: u16,
    gpr_written: u16,
    immediate: u16,
    coprocessor: u8,
    bank: u8,
    class_id: u8,
    accumulate: u8,
    immediate_bits: u8,
    mask_before: u8,
    mask_after: u8,
    constrained: u8,
    p0_read: u8,
    reserved: u8,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_cde_at(index: usize, out: *mut Instruction) -> i32 {
    if out.is_null() || unsafe { (*out).size } as usize != size_of::<Instruction>() {
        return 15;
    }
    guard(|| {
        let Some(op) = arm::cde::forms().nth(index) else {
            return Ok(16);
        };
        unsafe { out.write(Instruction::export(op.example()?, Cursor::default())?) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_cde_select(
    bank: u8,
    class_id: u8,
    accumulate: u8,
    out: *mut u32,
) -> i32 {
    use arm::cde::{Bank::*, Op};
    if out.is_null() {
        return 15;
    }
    let Some(&bank) = [Core, Pair, S, D, Q].get(usize::from(bank)) else {
        return 6;
    };
    if accumulate > 1 {
        return 6;
    }
    let Some(op) = Op::new(bank, class_id, accumulate != 0) else {
        return 6;
    };
    unsafe { out.write(op.code()) }
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_cde_make(
    profile: Profile,
    origin: Cursor,
    code: u32,
    args: *const Operand,
    count: usize,
    out: *mut Instruction,
) -> i32 {
    unsafe { make(Family::Cde, profile, origin, code, 14, args, count, out) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_cde_query(view: *const Instruction, out: *mut CdeInfo) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let i = (*view).original()?;
        let x = arm::cde::info(&i).ok_or(e::Error::Unsupported)?;
        out.write(CdeInfo {
            s_read: x.s_read,
            s_written: x.s_written,
            gpr_read: x.gpr_read,
            gpr_written: x.gpr_written,
            immediate: x.immediate,
            coprocessor: x.coprocessor,
            bank: x.op.bank() as u8,
            class_id: x.op.class(),
            accumulate: x.op.accumulate().into(),
            immediate_bits: x.op.immediate_bits(),
            mask_before: x.mask_before,
            mask_after: x.mask_after,
            constrained: x.constrained.into(),
            p0_read: x.p0_read.into(),
            reserved: 0,
        });
        Ok(0)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn selector_contract() {
        assert_eq!(size_of::<CdeInfo>(), 24);
        for (&[bank, class_id, acc], status) in [
            (&[0, 1, 1], 0),
            (&[0, 4, 0], 6),
            (&[1, 0, 1], 6),
            (&[5, 3, 1], 6),
            (&[2, 2, 2], 6),
        ] {
            let mut out = 0xdead_beef;
            assert_eq!(
                unsafe { va_arm_cde_select(bank, class_id, acc, &mut out) },
                status
            );
            assert_eq!(
                out,
                if status == 0 {
                    0xfe00_0000
                } else {
                    0xdead_beef
                }
            );
        }
        assert_eq!(
            unsafe { va_arm_cde_select(0, 1, 1, core::ptr::null_mut()) },
            15
        );
    }
}
