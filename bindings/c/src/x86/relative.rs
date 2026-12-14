//! Relative branch and RIP-relative operand width selection. The edited
//! record keeps its source span as provenance for layout mappings.
use super::*;

unsafe fn adjust(
    view: *const Instruction,
    out: *mut Instruction,
    change: impl FnOnce(&mut e::Instruction<'_>) -> bool,
) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
        || unsafe { (*out).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let source = &*view;
        let mut i = source.import()?;
        if i.profile.target != e::Target::X86 {
            return Err(e::Error::Unsupported);
        }
        if !change(&mut i) {
            return Err(e::Error::Unsupported);
        }
        out.write(Instruction::export(i, source.origin)?);
        Ok(0)
    })
}

/// The short form of a checked direct JMP, Jcc, JKcc or XBEGIN.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_shorten(view: *const Instruction, out: *mut Instruction) -> i32 {
    unsafe { adjust(view, out, e::x86::shorten) }
}

/// The near form of a relative Jcc, JMP or XBEGIN.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_promote(view: *const Instruction, out: *mut Instruction) -> i32 {
    unsafe { adjust(view, out, e::x86::promote) }
}

/// Switch a PC-relative memory operand between RIP (64) and EIP (32).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_set_relative_ip_width(
    view: *const Instruction,
    bits: u8,
    out: *mut Instruction,
) -> i32 {
    unsafe { adjust(view, out, |i| e::x86::set_relative_ip_width(i, bits)) }
}

// The decoded modifier names in the header mirror these Rust constants.
const _: () = {
    use e::x86::*;
    assert!(NF == 1 && NDD == 2 && REX2 == 4 && EVEX == 8 && LOCK == 16);
    assert!(ADDR_OVERRIDE == 32 && REL_IP_OVERRIDE == 64 && SEGMENT_MASK == 0xff00);
    assert!(MASK == 7 << 16 && ZEROING == 1 << 19 && BROADCAST == 1 << 20);
    assert!(ROUNDING == 7 << 21 && PPX == 1 << 24 && ZU == 1 << 25 && SCC == 15 << 28);
    assert!(DFV == 15 << 32 && HINT_F2 == 1 << 36 && HINT_F3 == 1 << 37 && HINT_66 == 1 << 38);
    assert!(INVALID_ENCODING == 1 << 62 && INVALID_LOCK == 1 << 63);
};
