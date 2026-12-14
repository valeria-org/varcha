//! Absolute data addresses, address immediates and far-pointer offsets as
//! layout fields: `x86::address_operand`, `set_address` and `address_span`.
//! Each call reads the record's current fields, so edits count.
use super::*;
use e::x86::AddressField;

/// The kind and value of an operand that layout can bind to a label.
#[repr(C)]
pub struct X86Address {
    address: u64,
    field: u8,
    reserved: [u8; 7],
}

fn valid(view: *const Instruction) -> bool {
    !view.is_null() && unsafe { (*view).size } as usize == size_of::<Instruction>()
}

/// The record as it stands, edits included. Other targets are unsupported.
fn current<'a>(view: *const Instruction) -> e::Result<e::Instruction<'a>> {
    let i = unsafe { (*view).import()? };
    if i.profile.target != e::Target::X86 {
        return Err(e::Error::Unsupported);
    }
    Ok(i)
}

/// The `va_x86_address_field` value of a field kind.
fn field(kind: AddressField) -> u8 {
    match kind {
        AddressField::Memory => 1,
        AddressField::Immediate => 2,
        AddressField::FarOffset => 3,
    }
}

/// The address an operand holds for layout, as `x86::address_operand`.
/// `VA_OPERAND` for every operand it does not accept.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_address_operand(
    view: *const Instruction,
    operand: usize,
    out: *mut X86Address,
) -> i32 {
    if !valid(view) || out.is_null() {
        return 15;
    }
    guard(|| unsafe {
        let i = current(view)?;
        let (kind, address) = e::x86::address_operand(&i, operand).ok_or(e::Error::Operand)?;
        out.write(X86Address {
            address,
            field: field(kind),
            reserved: [0; 7],
        });
        Ok(0)
    })
}

/// Store `address` in an operand that `va_x86_address_operand` accepts, as
/// `x86::set_address`. The result keeps the input's source span and origin.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_set_address(
    view: *const Instruction,
    operand: usize,
    address: u64,
    out: *mut Instruction,
) -> i32 {
    if !valid(view) || !valid(out) {
        return 15;
    }
    guard(|| unsafe {
        let origin = (*view).origin;
        let mut i = current(view)?;
        e::x86::set_address(&mut i, operand, address)?;
        // The edit borrows the caller's bytes, not the record, so `out` may
        // be the input record.
        let edited = Instruction::export(i, origin)?;
        out.write(edited);
        Ok(0)
    })
}

/// The encoded bytes of an address operand within the instruction, as
/// `x86::address_span` over the summary of the same encoding.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_address_span(
    view: *const Instruction,
    fields: *const X86FieldSummary,
    operand: usize,
    offset: *mut u8,
    len: *mut u8,
) -> i32 {
    if !valid(view)
        || fields.is_null()
        || offset.is_null()
        || len.is_null()
        || unsafe { (*fields).size } as usize != size_of::<X86FieldSummary>()
    {
        return 15;
    }
    guard(|| unsafe {
        let i = current(view)?;
        let f = &*fields;
        // The summary marks an absent span with length zero and an absent
        // ModRM or SIB byte with 255.
        let span = |offset, len| (len != 0).then_some(e::x86::Span { offset, len });
        let decoded = e::x86::Fields {
            prefixes: e::x86::Span {
                offset: 0,
                len: f.prefix_len,
            },
            opcode: e::x86::Span {
                offset: f.opcode_offset,
                len: f.opcode_len,
            },
            modrm: (f.modrm != 255).then_some(f.modrm),
            sib: (f.sib != 255).then_some(f.sib),
            displacement: span(f.displacement, f.displacement_len),
            immediate: span(f.immediate, f.immediate_len),
            immediate2: span(f.immediate2, f.immediate2_len),
        };
        let s = e::x86::address_span(&i, &decoded, operand).ok_or(e::Error::Operand)?;
        offset.write(s.offset);
        len.write(s.len);
        Ok(0)
    })
}
