//! Selector recovery, operation classifiers, structural helpers, register
//! classes and field-reporting encoding of x86 records.
use super::*;
use e::x86::{Mnemonic, Modifiers, Register, RegisterClass};

fn view_of<'a>(view: *const Instruction) -> e::Result<e::Instruction<'a>> {
    let i = unsafe { (*view).original()? };
    if i.profile.target != e::Target::X86 {
        return Err(e::Error::Unsupported);
    }
    Ok(i)
}

fn valid(view: *const Instruction) -> bool {
    !view.is_null() && unsafe { (*view).size } as usize == size_of::<Instruction>()
}

/// The scalar selector name and `va_x86_select` flags that rebuild a record,
/// as `Mnemonic::of` and `Modifiers::of`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_select_query(
    view: *const Instruction,
    name: *mut Name,
    flags: *mut u32,
) -> i32 {
    if !valid(view) || name.is_null() || flags.is_null() {
        return 15;
    }
    guard(|| unsafe {
        let i = view_of(view)?;
        let op = Mnemonic::of(&i).ok_or(e::Error::Unsupported)?;
        let text = e::x86::mnemonics()
            .find(|&(_, m)| m == op)
            .map(|(text, _)| text)
            .ok_or(e::Error::Unsupported)?;
        let bits = Modifiers::of(&i, op).bits();
        name.write(text.into());
        flags.write(bits);
        Ok(0)
    })
}

/// One classifier per `va_x86_operation_family` value. On success the name
/// is the operation's static name, which is also its scalar selector.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_operation(
    view: *const Instruction,
    family: u32,
    name: *mut Name,
) -> i32 {
    use e::x86::{
        cyrix_op, descriptor_op, fixed01_op, historical_op, is_amx, key_locker_op, mpx_op, msr_op,
        state_op, system_op,
    };
    if !valid(view) || name.is_null() {
        return 15;
    }
    guard(|| unsafe {
        let i = view_of(view)?;
        let text = match family {
            0 => system_op(&i).map(|o| o.mnemonic()),
            1 => state_op(&i).map(|o| o.mnemonic()),
            2 => descriptor_op(&i).map(|o| o.mnemonic()),
            3 => msr_op(&i).map(|o| o.mnemonic()),
            4 => mpx_op(&i).map(|o| o.mnemonic()),
            5 => fixed01_op(&i).map(|o| o.mnemonic()),
            6 => historical_op(&i).map(|o| o.mnemonic()),
            7 => cyrix_op(&i).map(|o| o.mnemonic()),
            8 => key_locker_op(&i).map(|o| o.mnemonic()),
            // AMX has no public operation classifier. Name the form.
            9 => is_amx(&i)
                .then(|| e::x86::form_name(i.profile, i.code, i.modifiers))
                .flatten(),
            _ => return Ok(15),
        };
        name.write(text.ok_or(e::Error::Unsupported)?.into());
        Ok(0)
    })
}

/// Structural facts of an x86 record. Register IDs and widths are zero when
/// absent and condition is 255 without a condition code.
#[repr(C)]
pub struct Traits {
    far_offset: u64,
    far_selector: u16,
    far_offset_bits: u16,
    loaded_segment: u16,
    amx_pair: [u16; 2],
    operand_bits: u16,
    condition_reads: u32,
    address_bits: u8,
    condition: u8,
    far_pointer: u8,
    jmpabs: u8,
    xbegin: u8,
    xop: u8,
    simd0f: u8,
    amx: u8,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_traits_query(view: *const Instruction, out: *mut Traits) -> i32 {
    use e::x86::{
        address_bits, amx_destination_pair, condition_reads, far_offset_bits, far_pointer, is_amx,
        is_jmpabs, is_simd0f, is_xbegin, is_xop, loaded_segment, width,
    };
    if !valid(view) || out.is_null() {
        return 15;
    }
    guard(|| unsafe {
        let i = view_of(view)?;
        let pointer = far_pointer(&i);
        let pair = amx_destination_pair(&i).map_or([0; 2], |p| p.map(Register::id));
        let condition = e::x86::condition(&i);
        out.write(Traits {
            far_offset: pointer.map_or(0, |p| u64::from(p.offset())),
            far_selector: pointer.map_or(0, |p| p.selector()),
            far_offset_bits: far_offset_bits(&i).unwrap_or(0),
            loaded_segment: loaded_segment(&i).map_or(0, Register::id),
            amx_pair: pair,
            operand_bits: width(&i),
            condition_reads: condition.map_or(0, |c| condition_reads(c as u8)),
            address_bits: address_bits(i.profile, i.modifiers),
            condition: condition.map_or(255, |c| c as u8),
            far_pointer: pointer.is_some().into(),
            jmpabs: is_jmpabs(&i).into(),
            xbegin: is_xbegin(&i).into(),
            xop: is_xop(&i).into(),
            simd0f: is_simd0f(&i).into(),
            amx: is_amx(&i).into(),
        });
        Ok(0)
    })
}

/// The wrap width of a relative target with a field of 1, 2 or 4 bytes, as
/// `relative_target_bits`, which equals `branch_bits` except for XBEGIN.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_relative_target_bits(
    view: *const Instruction,
    field_bytes: u8,
    bits: *mut u8,
) -> i32 {
    if !valid(view) || bits.is_null() {
        return 15;
    }
    guard(|| unsafe {
        if !matches!(field_bytes, 1 | 2 | 4) {
            return Err(e::Error::Range);
        }
        let i = view_of(view)?;
        bits.write(e::x86::relative_target_bits(&i, field_bytes));
        Ok(0)
    })
}

#[repr(C)]
pub struct RegisterInfo {
    bits: u16,
    register_class: u8,
    index: u8,
    high_byte: u8,
    reserved: [u8; 3],
}

/// Width, class and index of a register ID, as `Register::bits`, `index`,
/// `is_high8` and `RegisterClass::of`. The class values match `va_x86_op_kind`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_register_query(id: u16, out: *mut RegisterInfo) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| {
        let r = Register::from_id(id)?;
        let class = RegisterClass::of(r).ok_or(e::Error::Operand)?;
        unsafe {
            out.write(RegisterInfo {
                bits: r.bits(),
                register_class: opinfo::class(class),
                index: r.index(),
                high_byte: r.is_high8().into(),
                reserved: [0; 3],
            })
        };
        Ok(0)
    })
}

/// Encode at ip, as `va_encode`, and describe the new physical fields, as
/// `x86::encode_fields`. The summary has position zero.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_encode_fields(
    view: *const Instruction,
    ip: u64,
    out: *mut u8,
    cap: usize,
    needed: *mut usize,
    fields: *mut X86FieldSummary,
) -> i32 {
    if !valid(view) || needed.is_null() || fields.is_null() {
        return 15;
    }
    guard(|| unsafe {
        needed.write(0);
        let i = (*view).import()?;
        if i.profile.target != e::Target::X86 {
            return Err(e::Error::Unsupported);
        }
        let mut wire = [0; 15];
        let (n, f) = e::x86::encode_fields(&i, ip, &mut wire)?;
        needed.write(n);
        if cap < n {
            return Ok(8);
        }
        let (fresh, _) = e::x86::decode(i.profile, &wire[..n], ip, e::State::default(), true)?;
        let d = f.displacement.unwrap_or_default();
        let m = f.immediate.unwrap_or_default();
        let m2 = f.immediate2.unwrap_or_default();
        output(out, n)?.copy_from_slice(&wire[..n]);
        fields.write(X86FieldSummary {
            size: size_of::<X86FieldSummary>() as u32,
            code: fresh.code,
            position: 0,
            ip,
            modifiers: fresh.modifiers,
            len: n as u8,
            advance: fresh.advance as u8,
            flow: fresh.flow as u8,
            available: fresh.available.into(),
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
        });
        Ok(0)
    })
}
