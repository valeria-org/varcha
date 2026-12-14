//! A64 matrix instructions and changes to streaming state.
use super::*;
use e::arm::sme;
mod array;
mod outer;
mod tiles;
mod transfer;

#[repr(C)]
pub struct Info {
    feature: u64,
    byte_offset: i64,
    vector_read: u32,
    vector_written: u32,
    gpr_read: u32,
    gpr_written: u32,
    transfer_bytes: u32,
    predicate_read: u16,
    predicate_written: u16,
    za_read: u16,
    za_written: u16,
    element_bits: [u16; 5],
    za_bits: u16,
    memory_bits: u16,
    registers: [u8; 5],
    stride: [u8; 5],
    zt0_read: u8,
    zt0_written: u8,
    state_required: u8,
    state_written: u8,
    state_value: u8,
    orientation: u8,
    za_slices: u8,
    vgx: u8,
    memory_vectors: u8,
    scaled: u8,
    non_temporal: u8,
    reserved: u8,
}

#[repr(C)]
pub struct InfoEx {
    info: Info,
    extensions: u64,
}

#[repr(C)]
pub struct Transition {
    state: u8,
    reset_sve: u8,
    zero_za: u8,
    invalidate_za: u8,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_sme_tile(index: u8, out: *mut Operand) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| {
        let tile = sme::tile(index)?;
        unsafe { out.write(tile.into()) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_sme_minimum_svl(view: *const Instruction, out: *mut u16) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let i = (*view).original()?;
        let info = sme::info(&i).ok_or(e::Error::Unsupported)?;
        out.write(info.minimum_svl());
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_sme_transition(
    view: *const Instruction,
    incoming: u8,
    out: *mut Transition,
) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let i = (*view).original()?;
        let t = sme::info(&i)
            .ok_or(e::Error::Unsupported)?
            .transition(incoming)?;
        out.write(Transition {
            state: t.state,
            reset_sve: t.reset_sve as u8,
            zero_za: t.zero_za as u8,
            invalidate_za: t.invalidate_za as u8,
        });
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_sme_query(
    view: *const Instruction,
    svl_bits: u16,
    out: *mut Info,
) -> i32 {
    unsafe { query(view, svl_bits, out, |f| f.info) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_sme_query_ex(
    view: *const Instruction,
    svl_bits: u16,
    out: *mut InfoEx,
) -> i32 {
    unsafe { query(view, svl_bits, out, |f| f) }
}

unsafe fn query<T>(
    view: *const Instruction,
    svl_bits: u16,
    out: *mut T,
    project: impl FnOnce(InfoEx) -> T,
) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let i = (*view).original()?;
        let f = sme::info(&i).ok_or(e::Error::Unsupported)?;
        if svl_bits != 0 && !f.accepts_length(svl_bits) {
            return Err(e::Error::Operand);
        }
        let byte_offset = if svl_bits != 0 && f.scaled {
            let displacement = i
                .operands()
                .iter()
                .find_map(|op| match op {
                    e::Operand::Mem(m) => Some(m.displacement),
                    _ => None,
                })
                .ok_or(e::Error::Operand)?;
            f.byte_offset(svl_bits, displacement)
                .ok_or(e::Error::Overflow)?
        } else {
            0
        };
        let info = Info {
            feature: f.feature,
            byte_offset,
            vector_read: f.vector_read,
            vector_written: f.vector_written,
            gpr_read: f.gpr_read,
            gpr_written: f.gpr_written,
            transfer_bytes: f.transfer_bytes(svl_bits).unwrap_or_default(),
            predicate_read: f.predicate_read,
            predicate_written: f.predicate_written,
            za_read: f.za_read,
            za_written: f.za_written,
            element_bits: f.element_bits,
            za_bits: f.za_bits,
            memory_bits: f.memory_bits,
            registers: f.registers,
            stride: f.stride,
            zt0_read: f.zt0_read as u8,
            zt0_written: f.zt0_written as u8,
            state_required: f.state_required,
            state_written: f.state_written,
            state_value: f.state_value,
            orientation: f.orientation as u8,
            za_slices: f.za_slices,
            vgx: f.vgx,
            memory_vectors: f.memory_vectors,
            scaled: f.scaled as u8,
            non_temporal: f.non_temporal as u8,
            reserved: 0,
        };
        out.write(project(InfoEx {
            info,
            extensions: f.extensions,
        }));
        Ok(0)
    })
}
