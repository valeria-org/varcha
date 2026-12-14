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
        let mut count = 0;
        let s = e::x86::usage(&i, |_| count += 1)?;
        unsafe { needed.write(count) };
        if count > capacity {
            return Err(e::Error::Capacity(count));
        }
        if count != 0 {
            let mut k = 0;
            e::x86::usage(&i, |entry| {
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
    })
}
