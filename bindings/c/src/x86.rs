use super::*;
use e::x86::{CpuProfile, FlagInputs, Guard, decode_fields, flags_for, flags_with};
mod address;
mod audit;
mod builders;
mod generation;
mod knc;
mod opinfo;
mod relative;
mod traits;
mod vector;

#[repr(C)]
pub struct Processor {
    name: Name,
    vendor: Name,
    archive: Name,
    profile: Profile,
    flags: u32,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_processor_at(index: usize, out: *mut Processor) -> i32 {
    unsafe { va_x86_processor_at_mode(index, 64, out) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_processor_at_mode(
    index: usize,
    mode: u32,
    out: *mut Processor,
) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| {
        let Some(cpu) = e::x86::PROCESSORS.get(index) else {
            return Ok(16);
        };
        let flags = match cpu.flags {
            CpuProfile::Architectural => 0,
            CpuProfile::Intel13900P => 1,
            CpuProfile::Ryzen7700X => 2,
            CpuProfile::Intel13900E => 3,
            CpuProfile::Ryzen3900X => 4,
            CpuProfile::XeonSilver4110 => 5,
            CpuProfile::Intel9600KFHypervisor => 6,
        };
        let vendor = match cpu.vendor {
            e::x86::Vendor::Intel => "Intel",
            e::x86::Vendor::Amd => "AMD",
        };
        unsafe {
            out.write(Processor {
                name: cpu.name.into(),
                vendor: vendor.into(),
                archive: cpu.archive.unwrap_or("").into(),
                profile: cpu.profile(mode)?.into(),
                flags,
            });
        }
        Ok(0)
    })
}

#[repr(C)]
pub struct PadLockInfo {
    extension: u64,
    operation: u8,
    repeat: u8,
    address_bits: u8,
    known_access: u8,
    gpr_read: u8,
    gpr_written: u8,
    memory_read: u8,
    memory_written: u8,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_padlock_query(
    view: *const Instruction,
    out: *mut PadLockInfo,
) -> i32 {
    unsafe { va_x86_padlock_query_for(view, 0, out) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_padlock_features(
    model: u32,
    edx: u32,
    present: *mut u64,
    enabled: *mut u64,
) -> i32 {
    use e::x86::PadLockModel;
    if present.is_null() || enabled.is_null() || present == enabled {
        return 15;
    }
    let m = match model {
        1 => PadLockModel::Via,
        2 => PadLockModel::Zhaoxin,
        _ => return 15,
    };
    guard(|| unsafe {
        let f = m.features(edx).ok_or(e::Error::Profile)?;
        present.write(f.present);
        enabled.write(f.enabled);
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_padlock_query_for(
    view: *const Instruction,
    model: u32,
    out: *mut PadLockInfo,
) -> i32 {
    use e::x86::PadLockModel;
    let model = match model {
        0 => PadLockModel::Union,
        1 => PadLockModel::Via,
        2 => PadLockModel::Zhaoxin,
        _ => return 15,
    };
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let i = (*view).original()?;
        let f = e::x86::padlock_info_for(&i, model).ok_or(e::Error::Unsupported)?;
        out.write(PadLockInfo {
            extension: f.op.extension(),
            operation: f.op as u8,
            repeat: f.repeat as u8,
            address_bits: f.address_bits,
            known_access: f.access.is_some().into(),
            gpr_read: f.access.map_or(0, |a| a.gpr_read),
            gpr_written: f.access.map_or(0, |a| a.gpr_written),
            memory_read: f.access.map_or(0, |a| a.memory_read),
            memory_written: f.access.map_or(0, |a| a.memory_written),
        });
        Ok(0)
    })
}

#[repr(C)]
pub struct Legacy38Info {
    reads_eax: u8,
    xmm_reads: u8,
    xmm_writes: u8,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_legacy38_implicit(
    view: *const Instruction,
    out: *mut Legacy38Info,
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
        let op = e::x86::legacy38_implicit(&i).ok_or(e::Error::Unsupported)?;
        out.write(Legacy38Info {
            reads_eax: op.reads_eax.into(),
            xmm_reads: op.xmm_reads,
            xmm_writes: op.xmm_writes,
        });
        Ok(0)
    })
}

#[repr(C)]
pub struct D3NowInfo {
    extension: u64,
    selector: u8,
    reserved: u8,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_d3now_query(view: *const Instruction, out: *mut D3NowInfo) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let i = (*view).original()?;
        let op = e::x86::d3now_op(&i).ok_or(e::Error::Unsupported)?;
        out.write(D3NowInfo {
            extension: op.extension(),
            selector: e::x86::D3NowOp::ALL[op as usize].1,
            reserved: 0,
        });
        Ok(0)
    })
}

#[repr(C)]
pub struct StringInfo {
    minimum: u64,
    maximum: u64,
    source_index: u16,
    destination_index: u16,
    counter: u16,
    operation: u8,
    repeat: u8,
    element_bits: u8,
    address_bits: u8,
    source_segment: u8,
    step: i8,
    known_bounds: u8,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_string_query(
    view: *const Instruction,
    count: u64,
    rflags: u32,
    out: *mut StringInfo,
) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let i = (*view).original()?;
        let info = e::x86::string_info(&i).ok_or(e::Error::Unsupported)?;
        let bounds = info.iterations(count);
        let (minimum, maximum) = bounds.unwrap_or_default();
        out.write(StringInfo {
            minimum,
            maximum,
            source_index: info.source_index.map_or(0, e::x86::Register::id),
            destination_index: info.destination_index.map_or(0, e::x86::Register::id),
            counter: info.counter.map_or(0, e::x86::Register::id),
            operation: info.operation as u8,
            repeat: info.repeat as u8,
            element_bits: info.element_bits,
            address_bits: info.address_bits,
            source_segment: info.source_segment.unwrap_or(0),
            step: info.step(rflags),
            known_bounds: bounds.is_some().into(),
        });
        Ok(0)
    })
}

#[repr(C)]
pub struct CpuidTest {
    leaf: u32,
    subleaf: u32,
    mask: u32,
    value: u32,
    register: u8,
    at_least: u8,
    group: u8,
    reserved: u8,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_cpuid(
    view: *const Instruction,
    dst: *mut CpuidTest,
    capacity: usize,
    needed: *mut usize,
) -> i32 {
    unsafe { va_x86_cpuid_for(view, 0, dst, capacity, needed) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_cpuid_for(
    view: *const Instruction,
    vendor: u32,
    dst: *mut CpuidTest,
    capacity: usize,
    needed: *mut usize,
) -> i32 {
    if view.is_null()
        || needed.is_null()
        || (capacity != 0 && dst.is_null())
        || vendor > 2
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        use e::x86::{Vendor, cpuid};
        let i = (*view).original()?;
        let req = match vendor {
            1 => cpuid::requirements_for(&i, Vendor::Intel),
            2 => cpuid::requirements_for(&i, Vendor::Amd),
            _ => cpuid::requirements(&i),
        }
        .ok_or(e::Error::Unsupported)?;
        write_cpuid(&req, dst, capacity, needed)
    })
}

/// Flatten CPUID alternatives into numbered groups. Only `needed` changes
/// when the tests exceed the capacity.
unsafe fn write_cpuid(
    req: &e::x86::cpuid::Requirements,
    dst: *mut CpuidTest,
    capacity: usize,
    needed: *mut usize,
) -> e::Result<i32> {
    let count = req.alternatives().map(<[_]>::len).sum();
    unsafe { needed.write(count) };
    if count > capacity {
        return Err(e::Error::Capacity(count));
    }
    let mut at = 0;
    for (group, tests) in req.alternatives().enumerate() {
        for test in tests {
            unsafe {
                dst.add(at).write(CpuidTest {
                    leaf: test.leaf,
                    subleaf: test.subleaf,
                    mask: test.mask,
                    value: test.value,
                    register: test.register as u8,
                    at_least: test.at_least as u8,
                    group: group as u8,
                    reserved: 0,
                })
            };
            at += 1;
        }
    }
    Ok(0)
}

#[repr(C)]
pub struct Diagnostics {
    lock: u8,
    hint: u8,
    hle: u8,
    requires_ring0: u8,
    fault: u8,
    invalid_operand: u8,
    invalid_mode: u8,
}

#[repr(C)]
#[derive(Default)]
pub struct PrivilegeState {
    monitor_user: u8,
    vmx: u8,
    in_smm: u8,
    rsm_cpl0_only: u8,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_diagnose(
    view: *const Instruction,
    cpl: i32,
    out: *mut Diagnostics,
) -> i32 {
    unsafe { va_x86_diagnose_with(view, cpl, PrivilegeState::default(), out) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_diagnose_with(
    view: *const Instruction,
    cpl: i32,
    state: PrivilegeState,
    out: *mut Diagnostics,
) -> i32 {
    use e::x86::{HintStatus, Hle, LockUse, VmxState};
    if view.is_null()
        || out.is_null()
        || !(-1..=3).contains(&cpl)
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let i = (*view).original()?;
        let field = |n| match n {
            0 => Ok(None),
            1 => Ok(Some(false)),
            2 => Ok(Some(true)),
            _ => Err(e::Error::Operand),
        };
        let state = e::x86::PrivilegeState {
            monitor_user: field(state.monitor_user)?,
            vmx: match state.vmx {
                0 => VmxState::Unknown,
                1 => VmxState::Outside,
                2 => VmxState::Root,
                3 => VmxState::NonRoot,
                4 => VmxState::RootCompatibility,
                _ => return Err(e::Error::Operand),
            },
            in_smm: field(state.in_smm)?,
            rsm_cpl0_only: field(state.rsm_cpl0_only)?,
        };
        let d = e::x86::diagnostics_with(&i, u8::try_from(cpl).ok(), state)?;
        out.write(Diagnostics {
            lock: match d.lock {
                LockUse::Absent => 0,
                LockUse::Allowed => 1,
                LockUse::Forbidden => 2,
            },
            hint: match d.hint {
                None => 0,
                Some(HintStatus::Defined) => 1,
                Some(HintStatus::Reserved) => 2,
                Some(HintStatus::InvalidOperand) => 3,
                Some(HintStatus::Inactive) => 4,
            },
            hle: match d.hle {
                None => 0,
                Some(Hle::Xacquire) => 1,
                Some(Hle::Xrelease) => 2,
            },
            requires_ring0: u8::from(d.requires_ring0),
            fault: d.fault.map_or(0, |v| v as u8),
            invalid_operand: u8::from(d.invalid_operand),
            invalid_mode: u8::from(d.invalid_mode),
        });
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_mnemonic_at(index: usize, name: *mut Name) -> i32 {
    if name.is_null() {
        return 15;
    }
    guard(|| {
        if let Some((text, _)) = e::x86::mnemonics().nth(index) {
            unsafe { name.write(text.into()) };
            Ok(0)
        } else {
            Ok(16)
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_gpr(index: u8, width: u16, out: *mut Operand) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| {
        let reg = e::x86::Register::gpr(index, width)?;
        unsafe { out.write(reg.operand().into()) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_high8(index: u8, out: *mut Operand) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| {
        let reg = e::x86::Register::high8(index)?;
        unsafe { out.write(reg.operand().into()) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_st(index: u8, out: *mut Operand) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| {
        let reg = e::x86::Register::st(index)?;
        unsafe { out.write(reg.operand().into()) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_mm(index: u8, out: *mut Operand) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| {
        let reg = e::x86::Register::mm(index)?;
        unsafe { out.write(reg.operand().into()) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_tmm(index: u8, out: *mut Operand) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| {
        let reg = e::x86::Register::tmm(index)?;
        unsafe { out.write(reg.operand().into()) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_cr(index: u8, width: u16, out: *mut Operand) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| {
        let reg = e::x86::Register::cr(index, width)?;
        unsafe { out.write(reg.operand().into()) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_dr(index: u8, width: u16, out: *mut Operand) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| {
        let reg = e::x86::Register::dr(index, width)?;
        unsafe { out.write(reg.operand().into()) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_tr(index: u8, out: *mut Operand) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| {
        let reg = e::x86::Register::tr(index)?;
        unsafe { out.write(reg.operand().into()) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_bnd(index: u8, out: *mut Operand) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| {
        let reg = e::x86::Register::bnd(index)?;
        unsafe { out.write(reg.operand().into()) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_segment(index: u8, out: *mut Operand) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| {
        let reg = e::x86::Register::segment(index)?;
        unsafe { out.write(reg.operand().into()) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_select(
    profile: Profile,
    name: Name,
    args: *const Operand,
    count: usize,
    flags: u32,
    out: *mut Instruction,
) -> i32 {
    if out.is_null()
        || unsafe { (*out).size } as usize != size_of::<Instruction>()
        || (count != 0 && args.is_null())
        || name.data.is_null()
    {
        return 15;
    }
    guard(|| unsafe {
        if count > 3 {
            return Err(e::Error::Operand);
        }
        let text =
            std::str::from_utf8(input(name.data, name.len)?).map_err(|_| e::Error::Operand)?;
        let mnemonic = e::x86::Mnemonic::named(text)?;
        let flags = e::x86::Modifiers::from_bits(flags)?;
        let mut operands = [e::Operand::None; 3];
        for (slot, arg) in operands.iter_mut().zip(input(args, count)?) {
            if !matches!(arg.kind, 1..=5) || (arg.kind == 5 && arg.has_target > 1) {
                return Err(e::Error::Operand);
            }
            *slot = arg.import()?;
        }
        let i = e::x86::select(profile.try_into()?, mnemonic, &operands[..count], flags)?;
        out.write(Instruction::export(i, Cursor::default())?);
        Ok(0)
    })
}

#[repr(C)]
pub struct X87Condition {
    read: u16,
    written: u16,
    cleared: u16,
    undefined: u16,
    if_complete: u16,
    c1: u8,
    reserved: u8,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x87_condition(view: *const Instruction, out: *mut X87Condition) -> i32 {
    use e::x86::X87C1Source as Source;
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let i = (*view).original()?;
        let c = e::x86::x87_condition(&i).ok_or(e::Error::Unsupported)?;
        out.write(X87Condition {
            read: c.read,
            written: c.written,
            cleared: c.cleared,
            undefined: c.undefined,
            if_complete: c.if_complete,
            c1: match c.c1 {
                Source::None => 0,
                Source::Rounding => 1,
                Source::StackOverflow => 2,
                Source::StackFault => 3,
                Source::Sign => 4,
                Source::Quotient => 5,
                Source::Restored => 6,
                Source::Unspecified => 7,
            },
            reserved: 0,
        });
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x87_stack(view: *const Instruction, out: *mut u32) -> i32 {
    use e::x86::X87StackEffect::*;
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
        let effect = e::x86::x87_stack(&i).ok_or(e::Error::Unsupported)?;
        out.write(match effect {
            Unchanged => 0,
            Push => 1,
            ConditionalPush => 2,
            Pop => 3,
            PopTwice => 4,
            IncrementTop => 5,
            DecrementTop => 6,
            Reset => 7,
            Restore => 8,
        });
        Ok(0)
    })
}

fn selection(cpu: u32, cl: i32) -> Option<(CpuProfile, Option<u8>)> {
    let profile = match cpu {
        0 => CpuProfile::Architectural,
        1 => CpuProfile::Intel13900P,
        2 => CpuProfile::Ryzen7700X,
        3 => CpuProfile::Intel13900E,
        4 => CpuProfile::Ryzen3900X,
        5 => CpuProfile::XeonSilver4110,
        6 => CpuProfile::Intel9600KFHypervisor,
        _ => return None,
    };
    Some((
        profile,
        if cl == -1 {
            None
        } else {
            Some(u8::try_from(cl).ok()?)
        },
    ))
}

fn mask(guard: Guard) -> u8 {
    match guard {
        Guard::Always => 0,
        Guard::NonzeroCl { mask } => mask,
    }
}

#[repr(C)]
pub struct Observation {
    source: Name,
    set: u32,
    cleared: u32,
    from_prior: u32,
    from_product: u32,
    width: u8,
    guard_mask: u8,
}

#[repr(C)]
pub struct ResultObservation {
    flags: Observation,
    from_result: u32,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_double_shift_overflow(
    view: *const Instruction,
    cpu: u32,
    destination: u64,
    source: u64,
    out: *mut u8,
) -> i32 {
    unsafe { double_overflow(view, cpu, destination, source, None, out) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_double_shift_overflow_cl(
    view: *const Instruction,
    cpu: u32,
    destination: u64,
    source: u64,
    cl: u8,
    out: *mut u8,
) -> i32 {
    unsafe { double_overflow(view, cpu, destination, source, Some(cl), out) }
}

unsafe fn double_overflow(
    view: *const Instruction,
    cpu: u32,
    destination: u64,
    source: u64,
    cl: Option<u8>,
    out: *mut u8,
) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    let Some((cpu, _)) = selection(cpu, -1) else {
        return 15;
    };
    guard(|| unsafe {
        let i = (*view).original()?;
        let value = match cl {
            Some(cl) => e::x86::double_shift_overflow_cl(&i, cpu, destination, source, cl),
            None => e::x86::double_shift_overflow(&i, cpu, destination, source),
        }
        .ok_or(e::Error::Unsupported)?;
        out.write(u8::from(value));
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_observe(
    view: *const Instruction,
    cpu: u32,
    cl: i32,
    prior: *const u32,
    product: *const u64,
    out: *mut Observation,
) -> i32 {
    if out.is_null() {
        return 15;
    }
    let mut extended = core::mem::MaybeUninit::uninit();
    // The original ABI exposes the constant, prior and product masks only.
    let status = unsafe {
        va_x86_observe_result(
            view,
            cpu,
            cl,
            prior,
            product,
            ptr::null(),
            extended.as_mut_ptr(),
        )
    };
    if status == 0 {
        unsafe { out.write(extended.assume_init().flags) };
    }
    status
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_observe_result(
    view: *const Instruction,
    cpu: u32,
    cl: i32,
    prior: *const u32,
    product: *const u64,
    result: *const u64,
    out: *mut ResultObservation,
) -> i32 {
    if out.is_null() {
        return 15;
    }
    let mut extended = core::mem::MaybeUninit::uninit();
    let status = unsafe {
        va_x86_observe_operand(
            view,
            cpu,
            cl,
            prior,
            product,
            result,
            ptr::null(),
            extended.as_mut_ptr(),
        )
    };
    if status != 0 {
        return status;
    }
    let data = unsafe { extended.assume_init() };
    // Older layouts cannot describe the input-bit expression. Preserve
    // independently known bits (e.g. AF on a shift), but never return a
    // successful empty observation for a rotate with only symbolic OF.
    let flags = &data.result.flags;
    let known =
        flags.set | flags.cleared | flags.from_prior | flags.from_product | data.result.from_result;
    if known == 0 && (data.overflow_operand_mask != 0 || data.overflow_carry != 0) {
        return super::status(e::Error::Unsupported);
    }
    unsafe { out.write(data.result) };
    0
}

#[repr(C)]
pub struct OperandObservation {
    result: ResultObservation,
    overflow_operand_mask: u64,
    overflow_carry: u8,
    overflow_invert: u8,
    reserved: u8,
    carry_operand_mask: u8,
}

// The last byte occupies tail padding. Preserve every original ABI offset.
const _: () = {
    use core::mem::offset_of;
    let mask = offset_of!(OperandObservation, overflow_operand_mask);
    assert!(offset_of!(OperandObservation, overflow_carry) == mask + 8);
    assert!(offset_of!(OperandObservation, overflow_invert) == mask + 9);
    assert!(offset_of!(OperandObservation, reserved) == mask + 10);
    assert!(offset_of!(OperandObservation, carry_operand_mask) == mask + 11);
    assert!(
        size_of::<OperandObservation>()
            == (mask + 11).next_multiple_of(core::mem::align_of::<OperandObservation>())
    );
};

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_observe_operand(
    view: *const Instruction,
    cpu: u32,
    cl: i32,
    prior: *const u32,
    product: *const u64,
    result: *const u64,
    operand: *const u64,
    out: *mut OperandObservation,
) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    let Some((cpu, cl)) = selection(cpu, cl) else {
        return 15;
    };
    guard(|| unsafe {
        let i = (*view).original()?;
        if i.profile.target != e::Target::X86 {
            return Err(e::Error::Unsupported);
        }
        let inputs = FlagInputs {
            cl,
            prior: prior.as_ref().copied(),
            product: product.as_ref().copied(),
        };
        let o = flags_with(&i, cpu, inputs)
            .observation
            .ok_or(e::Error::Unsupported)?;
        let o = result.as_ref().map_or(o, |value| o.with_result(*value));
        let o = operand.as_ref().map_or(o, |value| o.with_operand(*value));
        let xor = o.overflow.unwrap_or_default();
        out.write(OperandObservation {
            overflow_operand_mask: xor.operand_mask,
            overflow_carry: u8::from(xor.carry),
            overflow_invert: u8::from(xor.invert),
            reserved: 0,
            carry_operand_mask: o.carry_operand_mask,
            result: ResultObservation {
                from_result: o.from_result,
                flags: Observation {
                    source: o.source.into(),
                    set: o.set,
                    cleared: o.cleared,
                    from_prior: o.from_prior,
                    from_product: o.from_product,
                    width: o.width,
                    guard_mask: mask(o.guard),
                },
            },
        });
        Ok(0)
    })
}
#[repr(C)]
pub struct Detail {
    read: u32,
    written: u32,
    cleared: u32,
    set: u32,
    undefined_flags: u32,
    may_preserve: u32,
    definitely_overwritten: u32,
    observed_set: u32,
    observed_clear: u32,
    guard_mask: u8,
    prefix_len: u8,
    opcode_offset: u8,
    opcode_len: u8,
    modrm: u8,
    sib: u8,
    displacement: u8,
    displacement_len: u8,
    immediate: u8,
    immediate_len: u8,
    immediate2: u8,
    immediate2_len: u8,
    source: *const u8,
    source_len: usize,
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_details(
    view: *const Instruction,
    cpu: u32,
    cl: i32,
    detail: *mut Detail,
) -> i32 {
    if view.is_null()
        || detail.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let v = &*view;
        if v.len == 0 {
            return Err(e::Error::Context);
        }
        let Some((cpu, count)) = selection(cpu, cl) else {
            return Ok(15);
        };
        let (i, f) = decode_fields(
            v.profile.try_into()?,
            input(v.bytes, v.len)?,
            v.origin.ip,
            true,
        )?;
        let flags = flags_for(&i, cpu, count);
        let a = flags.architectural;
        let x = a.effects;
        let (observed_set, observed_clear, guard_mask, source, source_len) =
            if let Some(o) = flags.observation {
                (
                    o.set,
                    o.cleared,
                    mask(o.guard),
                    o.source.as_ptr(),
                    o.source.len(),
                )
            } else {
                (0, 0, 0, ptr::null(), 0)
            };
        let d = f.displacement.unwrap_or_default();
        let m = f.immediate.unwrap_or_default();
        let m2 = f.immediate2.unwrap_or_default();
        detail.write(Detail {
            read: x.read,
            written: x.written,
            cleared: x.cleared,
            set: x.set,
            undefined_flags: x.undefined,
            may_preserve: a.may_preserve,
            definitely_overwritten: a.definitely_overwritten,
            observed_set,
            observed_clear,
            guard_mask,
            prefix_len: f.prefixes.len,
            opcode_offset: f.opcode.offset,
            opcode_len: f.opcode.len,
            modrm: f.modrm.unwrap_or(255),
            sib: f.sib.unwrap_or(255),
            displacement: d.offset,
            displacement_len: d.len,
            immediate: m.offset,
            immediate_len: m.len,
            immediate2: m2.offset,
            immediate2_len: m2.len,
            source,
            source_len,
        });
        Ok(0)
    })
}
