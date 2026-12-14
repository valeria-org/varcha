use super::*;
use e::x86::{Register, Usage};

#[repr(C)]
#[derive(Default)]
pub struct Use {
    location: Operand,
    segment: u16,
    zero_extends_to: u16,
    access: u8,
    role: u8,
    slot: u8,
    address_bits: u8,
    vsib_bits: u8,
    reserved: [u8; 7],
}
impl From<Usage> for Use {
    fn from(entry: Usage) -> Self {
        match entry {
            Usage::Register(r) => Self {
                location: e::Operand::Reg(r.register.id()).into(),
                zero_extends_to: r.zero_extends_to.map_or(0, Register::id),
                access: r.access as u8,
                role: r.role as u8,
                slot: r.operand.unwrap_or(u8::MAX),
                ..Self::default()
            },
            Usage::Memory(m) => Self {
                location: e::Operand::Mem(m.memory).into(),
                segment: m.segment.map_or(0, Register::id),
                access: m.access as u8,
                role: m.role as u8,
                slot: m.operand.unwrap_or(u8::MAX),
                address_bits: m.address_bits,
                vsib_bits: m.vsib_bits,
                ..Self::default()
            },
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_masked_memory_use(
    view: *const Instruction,
    mask: u64,
    out: *mut Use,
    element_bits: *mut u8,
    active: *mut u64,
) -> i32 {
    unsafe { masked_use(view, mask, None, out, element_bits, active) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_mvex_masked_memory_use(
    view: *const Instruction,
    mask: u64,
    kind: u32,
    value: u64,
    out: *mut Use,
    element_bits: *mut u8,
    active: *mut u64,
) -> i32 {
    use e::x86::MvexMemoryContext::*;
    let context = match kind {
        1 => StreamOrigin(value),
        2 => PermuteIndices(core::array::from_fn(|j| ((value >> (4 * j)) & 15) as u32)),
        3 if value <= u64::from(u16::MAX) => RemainingMask(value as u16),
        _ => return 15,
    };
    unsafe { masked_use(view, mask, Some(&context), out, element_bits, active) }
}

unsafe fn masked_use(
    view: *const Instruction,
    mask: u64,
    context: Option<&e::x86::MvexMemoryContext>,
    out: *mut Use,
    element_bits: *mut u8,
    active: *mut u64,
) -> i32 {
    if view.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
        || out.is_null()
        || element_bits.is_null()
        || active.is_null()
    {
        return 15;
    }
    guard(|| {
        let v = unsafe { &*view };
        if v.profile.target != e::Target::X86 as u16 {
            return Err(e::Error::Profile);
        }
        let i = unsafe { v.original()? };
        let resolved = match context {
            Some(data) => e::x86::mvex_masked_memory_use(&i, mask, data)?,
            None => e::x86::masked_memory_use(&i, mask)?,
        };
        unsafe {
            out.write(Usage::Memory(resolved.memory).into());
            element_bits.write(resolved.element_bits);
            active.write(resolved.active);
        }
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_bit_string_use(
    view: *const Instruction,
    index: u64,
    out: *mut Use,
    bit: *mut u8,
) -> i32 {
    if view.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
        || out.is_null()
        || bit.is_null()
    {
        return 15;
    }
    guard(|| {
        let v = unsafe { &*view };
        if v.profile.target != e::Target::X86 as u16 {
            return Err(e::Error::Profile);
        }
        let i = unsafe { v.original()? };
        let resolved = e::x86::bit_string_use(&i, index)?;
        unsafe {
            out.write(Usage::Memory(resolved.memory).into());
            bit.write(resolved.bit);
        }
        Ok(0)
    })
}

#[repr(C)]
pub struct AddressValue {
    reg: u16,
    element: u8,
    element_bits: u8,
    reserved: u32,
    value: u64,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_virtual_address(
    entry: *const Use,
    element: u8,
    values: *const AddressValue,
    count: usize,
    out: *mut u64,
) -> i32 {
    if entry.is_null() || out.is_null() || (values.is_null() && count != 0) {
        return 15;
    }
    guard(|| {
        let entry = unsafe { &*entry };
        // Admit memory only, before import can follow a byte operand pointer.
        if entry.location.kind != 5 || entry.location.has_target > 1 {
            return Err(e::Error::Operand);
        }
        let e::Operand::Mem(mem) = (unsafe { entry.location.import()? }) else {
            return Err(e::Error::Operand);
        };
        let values = unsafe { input(values, count)? };
        let segment = (entry.segment != 0)
            .then(|| Register::from_id(entry.segment))
            .transpose()?;
        let result = e::x86::virtual_address(
            mem,
            entry.address_bits,
            entry.vsib_bits,
            segment,
            element,
            |reg, lane, bits| {
                let mut found = values
                    .iter()
                    .filter(|v| v.reg == reg.id() && v.element == lane && v.element_bits == bits);
                let value = found.next()?.value;
                found.next().is_none().then_some(value)
            },
        )?;
        unsafe { out.write(result) };
        Ok(0)
    })
}

#[repr(C)]
pub struct Summary {
    effects: Effects,
    stack_delta: i64,
    unknown: u32,
    has_stack_delta: u8,
    reserved: [u8; 3],
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_usage(
    view: *const Instruction,
    info: *mut Summary,
    out: *mut Use,
    capacity: usize,
    needed: *mut usize,
) -> i32 {
    unsafe { collect(view, None, None, info, out, capacity, needed) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_usage_with_stack(
    view: *const Instruction,
    stack_bits: u32,
    info: *mut Summary,
    out: *mut Use,
    capacity: usize,
    needed: *mut usize,
) -> i32 {
    unsafe { collect(view, Some(stack_bits), None, info, out, capacity, needed) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_usage_with_repeat(
    view: *const Instruction,
    stack_bits: u32,
    count: u64,
    info: *mut Summary,
    out: *mut Use,
    capacity: usize,
    needed: *mut usize,
) -> i32 {
    unsafe {
        collect(
            view,
            Some(stack_bits),
            Some(count),
            info,
            out,
            capacity,
            needed,
        )
    }
}

/// Uses of a packed record, as `x86::usage_inst_with_stack`. Equal to
/// `va_x86_usage_with_stack` on the expansion. Zero stack bits select the
/// code width.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_inst_usage(
    profile: Profile,
    inst: *const records::X86Inst,
    stack_bits: u32,
    info: *mut Summary,
    out: *mut Use,
    capacity: usize,
    needed: *mut usize,
) -> i32 {
    if inst.is_null() || info.is_null() || needed.is_null() || (capacity != 0 && out.is_null()) {
        return 15;
    }
    guard(|| {
        let p: e::Profile = profile.try_into()?;
        let i = unsafe { (*inst).get() };
        if p.target != e::Target::X86 || p.mode != i.mode() {
            return Err(e::Error::Profile);
        }
        let bits = if stack_bits == 0 { p.mode } else { stack_bits };
        unsafe {
            gather(
                |visit| e::x86::usage_inst_with_stack(&i, p, bits, visit),
                info,
                out,
                capacity,
                needed,
            )
        }
    })
}

unsafe fn collect(
    view: *const Instruction,
    stack_bits: Option<u32>,
    repeat_count: Option<u64>,
    info: *mut Summary,
    out: *mut Use,
    capacity: usize,
    needed: *mut usize,
) -> i32 {
    if view.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
        || info.is_null()
        || needed.is_null()
        || (capacity != 0 && out.is_null())
    {
        return 15;
    }
    guard(|| {
        let v = unsafe { &*view };
        if v.profile.target != e::Target::X86 as u16 {
            return Err(e::Error::Profile);
        }
        let i = unsafe { v.original()? };
        let bits = stack_bits.unwrap_or(i.profile.mode);
        let query = |visit: &mut dyn FnMut(Usage)| match repeat_count {
            Some(n) => e::x86::usage_with_repeat(&i, bits, n, visit),
            None => e::x86::usage_with_stack(&i, bits, visit),
        };
        unsafe { gather(query, info, out, capacity, needed) }
    })
}

/// Count the uses, then write them and the summary into caller storage.
unsafe fn gather(
    query: impl Fn(&mut dyn FnMut(Usage)) -> e::Result<e::x86::UsageSummary>,
    info: *mut Summary,
    out: *mut Use,
    capacity: usize,
    needed: *mut usize,
) -> e::Result<i32> {
    let mut count = 0;
    let s = query(&mut |_| count += 1)?;
    unsafe { needed.write(count) };
    if count > capacity {
        return Err(e::Error::Capacity(count));
    }
    if count != 0 {
        let mut k = 0;
        query(&mut |entry| {
            // Both passes use the same validated, immutable instruction.
            assert!(k < count);
            unsafe { out.add(k).write(entry.into()) };
            k += 1;
        })?;
    }
    unsafe {
        info.write(Summary {
            effects: s.effects.into(),
            stack_delta: s.stack_delta.unwrap_or(0),
            unknown: s.unknown,
            has_stack_delta: s.stack_delta.is_some() as u8,
            reserved: [0; 3],
        })
    };
    Ok(0)
}
