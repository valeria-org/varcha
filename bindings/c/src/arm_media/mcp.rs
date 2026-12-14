//! Armv8-M Mainline generic coprocessor queries and typed assembly.
use super::*;

#[repr(C)]
pub struct McpInfo {
    gpr_read: u16,
    gpr_written: u16,
    coprocessor: u8,
    kind: u8,
    address: u8,
    second: u8,
    long_transfer: u8,
    writeback: u8,
    constrained: u8,
    reserved_cp: u8,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_mcp_at(index: usize, out: *mut Instruction) -> i32 {
    if out.is_null() || unsafe { (*out).size } as usize != size_of::<Instruction>() {
        return 15;
    }
    guard(|| {
        let Some(op) = arm::mcp::forms().nth(index) else {
            return Ok(16);
        };
        unsafe { out.write(Instruction::export(op.example()?, Cursor::default())?) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_mcp_select(
    kind: u8,
    second: u8,
    long_transfer: u8,
    address: u8,
    out: *mut u32,
) -> i32 {
    use arm::mcp::{Address::*, Kind::*, Op};
    if out.is_null() {
        return 15;
    }
    let Some(&k) = [Cdp, Mcr, Mrc, Mcrr, Mrrc, Ldc, Stc].get(usize::from(kind)) else {
        return 6;
    };
    let Some(&a) = [Registers, Offset, Pre, Post, Unindexed, Literal].get(usize::from(address))
    else {
        return 6;
    };
    if second > 1 || long_transfer > 1 {
        return 6;
    }
    let Some(op) = Op::new(k, second != 0, long_transfer != 0, a) else {
        return 6;
    };
    unsafe { out.write(op.code()) }
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_mcp_make(
    profile: Profile,
    origin: Cursor,
    code: u32,
    args: *const Operand,
    count: usize,
    out: *mut Instruction,
) -> i32 {
    unsafe { make(Family::Mcp, profile, origin, code, 14, args, count, out) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_mcp_query(view: *const Instruction, out: *mut McpInfo) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let i = (*view).original()?;
        let x = arm::mcp::info(&i).ok_or(e::Error::Unsupported)?;
        out.write(McpInfo {
            gpr_read: x.gpr_read,
            gpr_written: x.gpr_written,
            coprocessor: x.coprocessor,
            kind: x.op.kind() as u8,
            address: x.op.address() as u8,
            second: x.op.second().into(),
            long_transfer: x.op.long().into(),
            writeback: x.op.writeback().into(),
            constrained: x.constrained.into(),
            reserved_cp: x.reserved_cp.into(),
        });
        Ok(0)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn selector_contract() {
        assert_eq!(size_of::<McpInfo>(), 12);
        for [kind, second, long, address] in [
            [7, 0, 0, 0],
            [0, 2, 0, 0],
            [0, 0, 1, 0],
            [5, 1, 2, 1],
            [5, 1, 1, 0],
            [6, 0, 0, 5],
            [6, 0, 1, 6],
        ] {
            let mut out = u32::MAX;
            assert_eq!(
                unsafe { va_arm_mcp_select(kind, second, long, address, &mut out) },
                6
            );
            assert_eq!(out, u32::MAX);
        }
        assert_eq!(
            unsafe { va_arm_mcp_select(2, 0, 0, 0, core::ptr::null_mut()) },
            15
        );
    }
}
