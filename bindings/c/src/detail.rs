//! Typed details stay in the target backends. Only stable integer fields and
//! static byte strings cross the language boundary.
use super::*;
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
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_conditional_move(
    view: *const Instruction,
    rflags: u32,
    out: *mut Effects,
) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let i = (*view).original()?;
        let effects = e::x86::conditional_move_effects(&i, rflags).ok_or(e::Error::Unsupported)?;
        out.write(effects.into());
        Ok(0)
    })
}

#[repr(C)]
pub struct ArmVector {
    vector_read: u32,
    vector_written: u32,
    gpr_read: u32,
    gpr_written: u32,
}

impl From<e::arm::simd::Effects> for ArmVector {
    fn from(f: e::arm::simd::Effects) -> Self {
        Self {
            vector_read: f.vector_read,
            vector_written: f.vector_written,
            gpr_read: f.gpr_read,
            gpr_written: f.gpr_written,
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_vector_effects(
    view: *const Instruction,
    out: *mut ArmVector,
) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let i = (*view).original()?;
        let f = e::arm::simd::effects(&i).ok_or(e::Error::Unsupported)?;
        out.write(f.into());
        Ok(0)
    })
}

#[repr(C)]
pub struct SystemRegister {
    name: Name,
    id: u16,
    fields: [u8; 5],
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_system_register(
    id: u16,
    read: u8,
    out: *mut SystemRegister,
) -> i32 {
    if out.is_null() || read > 1 {
        return 15;
    }
    guard(|| unsafe {
        let r = e::arm::system::Register::from_id(id).ok_or(e::Error::Operand)?;
        out.write(SystemRegister {
            name: r.name(read != 0).unwrap_or_default().into(),
            id,
            fields: r.fields(),
        });
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_system_pair_register(id: u16, out: *mut SystemRegister) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| unsafe {
        let r = e::arm::system::Register::from_id(id).ok_or(e::Error::Operand)?;
        out.write(SystemRegister {
            name: r.pair_name().unwrap_or_default().into(),
            id,
            fields: r.fields(),
        });
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_system_register_named(
    profile: Profile,
    read: u8,
    name: Name,
    out: *mut SystemRegister,
) -> i32 {
    if out.is_null() || read > 1 {
        return 15;
    }
    guard(|| unsafe {
        let p = profile.try_into()?;
        let symbol =
            std::str::from_utf8(input(name.data, name.len)?).map_err(|_| e::Error::Operand)?;
        let r = e::arm::system::Register::from_name(p, read != 0, symbol)?;
        out.write(SystemRegister {
            name: r.name_for(p, read != 0).ok_or(e::Error::Operand)?.into(),
            id: r.id(),
            fields: r.fields(),
        });
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_system_register_for(
    profile: Profile,
    id: u16,
    read: u8,
    out: *mut SystemRegister,
) -> i32 {
    if out.is_null() || read > 1 {
        return 15;
    }
    guard(|| unsafe {
        let p: e::Profile = profile.try_into()?;
        e::arm::check_profile(p)?;
        if p.mode != 64 {
            return Err(e::Error::Profile);
        }
        let r = e::arm::system::Register::from_id(id).ok_or(e::Error::Operand)?;
        out.write(SystemRegister {
            name: r.name_for(p, read != 0).unwrap_or_default().into(),
            id,
            fields: r.fields(),
        });
        Ok(0)
    })
}

#[repr(C)]
pub struct ArmSveInfo {
    options: u64,
    byte_offset: i64,
    footprint: u32,
    vector_read: u32,
    vector_written: u32,
    gpr_read: u32,
    gpr_written: u32,
    predicate_read: u16,
    predicate_written: u16,
    element_bits: [u16; 4],
    memory_bits: u16,
    immediate_shift: u8,
    policy: u8,
    ffr_read: u8,
    ffr_written: u8,
    first_fault: u8,
    address: u8,
    registers: u8,
    divisor: u8,
    transfer_bytes: u16,
    address_bits: u8,
    extend: u8,
    signed_load: u8,
    non_temporal: u8,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_sve_query(
    view: *const Instruction,
    vl_bits: u16,
    out: *mut ArmSveInfo,
) -> i32 {
    if out.is_null() {
        return 15;
    }
    unsafe { sve_query(view, vl_bits, |info, _| out.write(info)) }
}

#[repr(C)]
pub struct ArmSveInfoEx {
    info: ArmSveInfo,
    extensions: u64,
    streaming_options: u64,
    streaming_extensions: u64,
    prefetch: u8,
    replicate_bytes: u8,
    minimum_vl: u16,
    reserved: [u8; 4],
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_sve_query_ex(
    view: *const Instruction,
    vl_bits: u16,
    out: *mut ArmSveInfoEx,
) -> i32 {
    if out.is_null() {
        return 15;
    }
    unsafe {
        sve_query(view, vl_bits, |info, f| {
            out.write(ArmSveInfoEx {
                info,
                extensions: f.extensions,
                streaming_options: f.streaming_options,
                streaming_extensions: f.streaming_extensions,
                prefetch: f.prefetch.unwrap_or(u8::MAX),
                replicate_bytes: f.replicate_bytes,
                minimum_vl: f.minimum_vl,
                reserved: [0; 4],
            })
        })
    }
}

unsafe fn sve_query(
    view: *const Instruction,
    vl_bits: u16,
    write: impl FnOnce(ArmSveInfo, e::arm::sve::Info),
) -> i32 {
    use e::arm::sve::{self, Address, Extend, Policy};
    if view.is_null() || unsafe { (*view).size } as usize != size_of::<Instruction>() {
        return 15;
    }
    guard(|| unsafe {
        let i = (*view).original()?;
        let f = sve::info(&i).ok_or(e::Error::Unsupported)?;
        let mut footprint = 0;
        let mut transfer_bytes = 0;
        let mut byte_offset = 0;
        if vl_bits != 0 {
            if !(f.minimum_vl..=2048).contains(&vl_bits) || !vl_bits.is_multiple_of(128) {
                return Err(e::Error::Operand);
            }
            if f.address != Address::None {
                transfer_bytes = u16::try_from(f.transfer_bytes(vl_bits).ok_or(e::Error::Operand)?)
                    .map_err(|_| e::Error::Overflow)?;
                footprint = f.footprint(vl_bits).unwrap_or_default();
            }
            if f.address == Address::Scaled {
                let displacement = i
                    .operands()
                    .iter()
                    .find_map(|op| match op {
                        e::Operand::Mem(m) => Some(m.displacement),
                        _ => None,
                    })
                    .ok_or(e::Error::Operand)?;
                byte_offset = f
                    .byte_offset(vl_bits, displacement)
                    .ok_or(e::Error::Operand)?;
            }
        }
        write(
            ArmSveInfo {
                options: f.options,
                byte_offset,
                footprint,
                vector_read: f.vector_read,
                vector_written: f.vector_written,
                gpr_read: f.gpr_read,
                gpr_written: f.gpr_written,
                predicate_read: f.predicate_read,
                predicate_written: f.predicate_written,
                element_bits: f.element_bits,
                memory_bits: f.memory_bits,
                immediate_shift: f.immediate_shift,
                policy: match f.policy {
                    Policy::None => 0,
                    Policy::Merge => 1,
                    Policy::Zero => 2,
                    Policy::Select => 3,
                    Policy::Filter => 4,
                },
                ffr_read: f.ffr_read.into(),
                ffr_written: f.ffr_written.into(),
                first_fault: f.first_fault.into(),
                address: match f.address {
                    Address::None => 0,
                    Address::Scalar => 1,
                    Address::Scaled => 2,
                    Address::VectorOffset => 3,
                    Address::VectorBase => 4,
                    Address::VectorScalar => 5,
                    Address::Immediate => 6,
                },
                registers: f.registers,
                divisor: f.divisor,
                transfer_bytes,
                address_bits: f.address_bits,
                extend: match f.extend {
                    Extend::None => 0,
                    Extend::Uxtw => 1,
                    Extend::Sxtw => 2,
                },
                signed_load: f.signed_load.into(),
                non_temporal: f.non_temporal.into(),
            },
            f,
        );
        Ok(0)
    })
}

#[repr(C)]
pub struct ArmAtomicInfo {
    operation: u8,
    order: u8,
    effective_order: u8,
    element_bits: u8,
    elements: u8,
    conditional_write: u8,
    constrained: u8,
    reserved: u8,
    options: u64,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_atomic_query(
    view: *const Instruction,
    out: *mut ArmAtomicInfo,
) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let i = (*view).original()?;
        let f = e::arm::atomic::info(&i).ok_or(e::Error::Unsupported)?;
        out.write(ArmAtomicInfo {
            operation: f.operation as u8,
            order: f.order as u8,
            effective_order: f.effective_order as u8,
            element_bits: f.element_bits,
            elements: f.elements,
            conditional_write: u8::from(f.conditional_write),
            constrained: u8::from(f.constrained),
            reserved: 0,
            options: f.options,
        });
        Ok(0)
    })
}

#[repr(C)]
pub struct ArmAmx {
    reads: u8,
    writes: u8,
    undefined: u8,
    memory: u8,
}

#[repr(C)]
pub struct ArmAmxMemory {
    address: u64,
    bytes: u8,
    access: u8,
    bank: u8,
    first: u8,
    second: u8,
    half: u8,
}

fn arm_amx_access(access: e::arm::apple::Access) -> u8 {
    match access {
        e::arm::apple::Access::Load => 1,
        e::arm::apple::Access::Store => 2,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_amx_effects(view: *const Instruction, out: *mut ArmAmx) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let i = (*view).original()?;
        let op = e::arm::apple::operation(&i).ok_or(e::Error::Unsupported)?;
        let f = op.effects();
        out.write(ArmAmx {
            reads: f.reads,
            writes: f.writes,
            undefined: f.undefined,
            memory: f.memory.map_or(0, arm_amx_access),
        });
        Ok(0)
    })
}

/// The Apple AMX operation of a decoded or constructed instruction, as its
/// discriminant (the five-bit selector, 23 for CLR).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_amx_query(view: *const Instruction, out: *mut u32) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let op = e::arm::apple::operation(&(*view).original()?).ok_or(e::Error::Unsupported)?;
        out.write(op as u32);
        Ok(0)
    })
}

/// Construct an Apple AMX operation. `xt` is an X register number, 31 for
/// XZR, or -1 for SET and CLR, which take no register.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_amx_make(
    profile: Profile,
    ip: u64,
    op: u32,
    xt: i32,
    out: *mut Instruction,
) -> i32 {
    use e::arm::apple::AmxOp::*;
    if out.is_null() || unsafe { (*out).size } as usize != size_of::<Instruction>() {
        return 15;
    }
    guard(|| unsafe {
        let op = match op {
            0 => Ldx,
            1 => Ldy,
            2 => Stx,
            3 => Sty,
            4 => Ldz,
            5 => Stz,
            6 => Ldzi,
            7 => Stzi,
            8 => Extrx,
            9 => Extry,
            10 => Fma64,
            11 => Fms64,
            12 => Fma32,
            13 => Fms32,
            14 => Mac16,
            15 => Fma16,
            16 => Fms16,
            17 => Set,
            18 => VecInt,
            19 => VecFp,
            20 => MatInt,
            21 => MatFp,
            22 => GenLut,
            23 => Clr,
            _ => return Err(e::Error::Operand),
        };
        let xt = match xt {
            -1 => None,
            0..=31 => Some(xt as u8),
            _ => return Err(e::Error::Operand),
        };
        let i = e::arm::apple::assemble(profile.try_into()?, ip, op, xt)?;
        out.write(Instruction::export(
            i,
            Cursor {
                ip,
                ..Cursor::default()
            },
        )?);
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_amx_transfer(
    view: *const Instruction,
    xt_value: u64,
    out: *mut ArmAmxMemory,
) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let i = (*view).original()?;
        let t = e::arm::apple::transfer(&i, xt_value).ok_or(e::Error::Unsupported)?;
        out.write(ArmAmxMemory {
            address: t.address,
            bytes: t.bytes,
            access: arm_amx_access(t.access),
            bank: t.bank,
            first: t.first,
            second: t.second.unwrap_or(u8::MAX),
            half: t.half.unwrap_or(u8::MAX),
        });
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_system_id(
    op0: u8,
    op1: u8,
    crn: u8,
    crm: u8,
    op2: u8,
    id: *mut u16,
) -> i32 {
    if id.is_null() {
        return 15;
    }
    guard(|| unsafe {
        let r = e::arm::system::Register::new(op0, op1, crn, crm, op2)?;
        id.write(r.id());
        Ok(0)
    })
}

#[repr(C)]
pub struct Conditional {
    effects: Effects,
    default_flags: u32,
    condition: u8,
    taken: u8,
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_conditional(
    view: *const Instruction,
    rflags: u32,
    out: *mut Conditional,
) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let i = (*view).original()?;
        if i.profile.target != e::Target::X86 {
            return Err(e::Error::Unsupported);
        }
        let (cc, default_flags) = e::x86::conditional_compare(&i).ok_or(e::Error::Unsupported)?;
        let effects = e::x86::conditional_effects(&i, rflags).ok_or(e::Error::Unsupported)?;
        out.write(Conditional {
            effects: effects.into(),
            default_flags,
            condition: cc as u8,
            taken: cc.test(rflags) as u8,
        });
        Ok(0)
    })
}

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
