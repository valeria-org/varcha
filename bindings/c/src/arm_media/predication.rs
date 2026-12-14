//! Construction and grouping independent of the instruction's original source.
use super::*;

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_branch32_make(
    profile: Profile,
    origin: Cursor,
    code: u32,
    condition: u8,
    args: *const Operand,
    count: usize,
    out: *mut Instruction,
) -> i32 {
    unsafe {
        make(
            Family::Branch32,
            profile,
            origin,
            code,
            condition,
            args,
            count,
            out,
        )
    }
}

#[repr(C)]
pub struct PredicateInfo {
    next: Cursor,
    kind: u8,
    slots_after: u8,
    condition: u8,
    vector_then: u8,
    invert_p0: u8,
    reserved: [u8; 3],
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_predicate_query(
    view: *const Instruction,
    out: *mut PredicateInfo,
) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let i = (*view).import()?;
        if i.profile.target != e::Target::Arm || i.profile.mode != 16 {
            return Err(e::Error::Unsupported);
        }
        let mut bytes = [0; 4];
        // Inspect validated edits. Retain the state of a decoded but disabled form.
        let current = if i.available {
            let n = arm::encode(&i, i.ip, &mut bytes)?;
            arm::decode(i.profile, &bytes[..n], i.ip, arm::predicate_state(&i), true)?.0
        } else {
            let orig = (*view).original()?;
            if orig.available
                || orig.code != i.code
                || orig.modifiers != i.modifiers
                || orig.operands != i.operands
            {
                return Err(e::Error::Operand);
            }
            orig
        };
        let x = arm::predication::info(&current).ok_or(e::Error::Unsupported)?;
        out.write(PredicateInfo {
            next: Cursor {
                ip: i.profile.next_ip(i.ip, current.advance),
                a: x.after.a,
                b: x.after.b,
                position: (*view)
                    .origin
                    .position
                    .checked_add(current.advance as usize)
                    .ok_or(e::Error::Overflow)?,
            },
            kind: x.kind as u8,
            slots_after: x.slots_after,
            condition: x.condition.unwrap_or(255),
            vector_then: x.vector_then.map(u8::from).unwrap_or(255),
            invert_p0: x.invert_p0.into(),
            reserved: [0; 3],
        });
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_predicate_with_state(
    view: *const Instruction,
    it: u64,
    vpt: u64,
    out: *mut Instruction,
) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
        || unsafe { (*out).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let i = (*view).import()?;
        let (built, _) = arm::predication::with_state(&i, e::State { a: it, b: vpt })?;
        let result = Instruction::export(
            built,
            Cursor {
                a: it,
                b: vpt,
                ..(*view).origin
            },
        )?;
        out.write(result);
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_predicate_encode_group(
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
    unsafe {
        needed.write(0);
    }
    if !(2..=5).contains(&count) {
        return status(e::Error::Context);
    }
    if views.is_null()
        || !(0..count).all(|n| unsafe { (*views.add(n)).size as usize == size_of::<Instruction>() })
    {
        return 15;
    }
    guard(|| unsafe {
        let records = input(views, count)?;
        let head = records[0].import()?;
        if head.profile.target != e::Target::Arm || head.profile.mode != 16 {
            return Err(e::Error::Profile);
        }
        let mut group = [head; 5];
        for (i, v) in group[1..].iter_mut().zip(&records[1..]) {
            *i = v.import()?;
        }
        let mut buf = [0; 20];
        let n = arm::encode_group(&group[..count], ip, &mut buf)?;
        needed.write(n);
        if n > cap {
            return Ok(8);
        }
        ptr::copy_nonoverlapping(buf.as_ptr(), out, n);
        Ok(0)
    })
}
