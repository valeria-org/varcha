// Dormant portions of bindings/c/src/detail.rs. Preserve source order for future integration.

// Former lines 4..129
use e::wasm::simd::{self, Shape, Value};

#[repr(C)]
pub struct MipsFcsr {
    read: u32,
    written: u32,
    conditional: u32,
    exceptions: u8,
    rounding: u8,
    reserved: [u8; 2],
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_mips_fcsr_effects(view: *const Instruction, out: *mut MipsFcsr) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let i = (*view).original()?;
        let f = e::mips::fcsr::effects(&i).ok_or(e::Error::Unsupported)?;
        out.write(MipsFcsr {
            read: f.read,
            written: f.written,
            conditional: f.conditional,
            exceptions: f.exceptions,
            rounding: f.rounding as u8,
            reserved: [0; 2],
        });
        Ok(0)
    })
}

#[repr(C)]
pub struct MipsFp {
    fpr_read: u32,
    fpr_written: u32,
    gpr_read: u32,
    gpr_written: u32,
    control_read: u32,
    control_written: u32,
    fcc_read: u8,
    fcc_written: u8,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_mips_fp_effects(view: *const Instruction, out: *mut MipsFp) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let i = (*view).original()?;
        let f = e::mips::fp_effects(&i).ok_or(e::Error::Unsupported)?;
        out.write(MipsFp {
            fpr_read: f.fpr_read,
            fpr_written: f.fpr_written,
            gpr_read: f.gpr_read,
            gpr_written: f.gpr_written,
            control_read: f.control_read,
            control_written: f.control_written,
            fcc_read: f.fcc_read,
            fcc_written: f.fcc_written,
        });
        Ok(0)
    })
}

#[repr(C)]
pub struct MipsRegister {
    name: Name,
    id: u16,
    kind: u8,
    index: u8,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_mips_fp_register(id: u16, out: *mut MipsRegister) -> i32 {
    use e::mips::FpView;
    if out.is_null() {
        return 15;
    }
    guard(|| unsafe {
        let (kind, index, name) = if let Some((view, index)) = e::mips::fp_register(id) {
            let kind = match view {
                FpView::Word => 1,
                FpView::Double => 2,
                FpView::Pair => 3,
            };
            (kind, index, "")
        } else if let Some(control) = e::mips::fp_control(id) {
            (5, control.index(), control.name())
        } else if let Some(index) = e::mips::fcc_index(id) {
            (4, index, "")
        } else {
            return Err(e::Error::Operand);
        };
        out.write(MipsRegister {
            name: name.into(),
            id,
            kind,
            index,
        });
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_mips_fpr(profile: Profile, index: u8, bits: u16, out: *mut u16) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| unsafe {
        let p: e::Profile = profile.try_into()?;
        if p.target != e::Target::Mips {
            return Err(e::Error::Profile);
        }
        out.write(e::mips::fpr(p, index, bits)?);
        Ok(0)
    })
}


// Former lines 489..561
#[repr(C)]
pub struct ArmTransferInfo {
    gpr_read: u16,
    gpr_written: u16,
    user_read: u16,
    user_written: u16,
    unknown_store: u16,
    addressing: u8,
    base: u8,
    banked_sp: u8,
    load: u8,
    reads_spsr: u8,
    restores_cpsr: u8,
    bytes: u8,
    first_offset: i8,
    writeback: i8,
    reserved: u8,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_transfer_query(
    view: *const Instruction,
    out: *mut ArmTransferInfo,
) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let i = (*view).original()?;
        let f = e::arm::transfer::info(&i).ok_or(e::Error::Unsupported)?;
        out.write(ArmTransferInfo {
            gpr_read: f.gpr_read,
            gpr_written: f.gpr_written,
            user_read: f.user_read,
            user_written: f.user_written,
            unknown_store: f.unknown_store,
            addressing: f.addressing as u8,
            base: f.base,
            banked_sp: f.banked_sp.unwrap_or(u8::MAX),
            load: u8::from(f.load),
            reads_spsr: u8::from(f.reads_spsr),
            restores_cpsr: u8::from(f.restores_cpsr),
            bytes: f.bytes,
            first_offset: f.first_offset,
            writeback: f.writeback,
            reserved: 0,
        });
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_table_target(
    view: *const Instruction,
    entry: u16,
    out: *mut u32,
) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let i = (*view).original()?;
        out.write(e::arm::transfer::table_target(&i, entry)?);
        Ok(0)
    })
}


// Former lines 664..694
#[repr(C)]
pub struct PowerFp {
    gpr_read: u32,
    gpr_written: u32,
    fpr_read: u32,
    fpr_written: u32,
    fpscr_read: u64,
    fpscr_written: u64,
    fpscr_undefined: u64,
}
#[repr(C)]
pub struct SimdOperator {
    name: Name,
    code: u32,
    inputs: [u8; 3],
    result: u8,
    shape: u8,
    lanes: u8,
    max_align: u8,
}

#[repr(C)]
pub struct AtomicOperator {
    name: Name,
    code: u32,
    inputs: [u8; 3],
    result: u8,
    kind: u8,
    align: u8,
}


// Former lines 723..892
#[repr(C)]
pub struct PowerInteger {
    gpr_read: u32,
    gpr_written: u32,
    gpr_undefined: u32,
    byte_count_from_xer: u8,
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_power_integer_effects(
    view: *const Instruction,
    out: *mut PowerInteger,
) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let i = (*view).original()?;
        let f = e::power::integer::effects(&i).ok_or(e::Error::Unsupported)?;
        out.write(PowerInteger {
            gpr_read: f.gpr_read,
            gpr_written: f.gpr_written,
            gpr_undefined: f.gpr_undefined,
            byte_count_from_xer: f.byte_count_from_xer.into(),
        });
        Ok(0)
    })
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_power_fp_effects(view: *const Instruction, out: *mut PowerFp) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let i = (*view).original()?;
        let f = e::power::fp::effects(&i).ok_or(e::Error::Unsupported)?;
        out.write(PowerFp {
            gpr_read: f.gpr_read,
            gpr_written: f.gpr_written,
            fpr_read: f.fpr_read,
            fpr_written: f.fpr_written,
            fpscr_read: f.fpscr_read,
            fpscr_written: f.fpscr_written,
            fpscr_undefined: f.fpscr_undefined,
        });
        Ok(0)
    })
}

#[repr(C)]
pub struct PowerVector {
    gpr_read: u32,
    gpr_written: u32,
    vsr_read: u64,
    vsr_written: u64,
    vscr_read: u32,
    vscr_written: u32,
    fpscr_read: u64,
    fpscr_written: u64,
    fpscr_undefined: u64,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_power_vector_effects(
    view: *const Instruction,
    out: *mut PowerVector,
) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let i = (*view).original()?;
        let f = e::power::vector::effects(&i).ok_or(e::Error::Unsupported)?;
        out.write(PowerVector {
            gpr_read: f.gpr_read,
            gpr_written: f.gpr_written,
            vsr_read: f.vsr_read,
            vsr_written: f.vsr_written,
            vscr_read: f.vscr_read,
            vscr_written: f.vscr_written,
            fpscr_read: f.fpscr_read,
            fpscr_written: f.fpscr_written,
            fpscr_undefined: f.fpscr_undefined,
        });
        Ok(0)
    })
}

fn value(v: Value) -> u8 {
    match v {
        Value::Address => 1,
        Value::I32 => 2,
        Value::I64 => 3,
        Value::F32 => 4,
        Value::F64 => 5,
        Value::V128 => 6,
    }
}
fn stack_inputs(values: &[Value]) -> e::Result<[u8; 3]> {
    let mut inputs = [0; 3];
    if values.len() > inputs.len() {
        return Err(e::Error::Overflow);
    }
    for (slot, &input) in inputs.iter_mut().zip(values) {
        *slot = value(input);
    }
    Ok(inputs)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_wasm_atomic(subopcode: u32, out: *mut AtomicOperator) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| {
        let op = e::wasm::atomic::operator(subopcode).ok_or(e::Error::Unsupported)?;
        let code = e::wasm::atomic::code(subopcode).ok_or(e::Error::Unsupported)?;
        let inputs = stack_inputs(op.inputs)?;
        unsafe {
            out.write(AtomicOperator {
                name: op.name.into(),
                code,
                inputs,
                result: op.result.map_or(0, value),
                kind: op.kind as u8,
                align: op.align.unwrap_or(u8::MAX),
            })
        };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_wasm_simd(subopcode: u32, out: *mut SimdOperator) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| {
        let op = simd::operator(subopcode).ok_or(e::Error::Unsupported)?;
        let code = simd::code(subopcode).ok_or(e::Error::Unsupported)?;
        let inputs = stack_inputs(op.inputs)?;
        let (shape, lanes, max_align) = match op.shape {
            Shape::None => (0, 0, 0),
            Shape::Vector => (1, 0, 0),
            Shape::Shuffle => (2, 0, 0),
            Shape::Lane(n) => (3, n, 0),
            Shape::Memory { max_align, lanes } => (4, lanes.unwrap_or(0), max_align),
        };
        unsafe {
            out.write(SimdOperator {
                name: op.name.into(),
                code,
                inputs,
                result: op.result.map_or(0, value),
                shape,
                lanes,
                max_align,
            })
        };
        Ok(0)
    })
}
