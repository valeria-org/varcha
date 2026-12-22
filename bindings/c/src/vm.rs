//! Immutable source spans and atomic replacement output for VM container APIs.
use super::*;
mod cil;
mod cil_asm;
mod cil_info;
mod jit;
mod lua;
mod wasm;

#[derive(Clone, Copy)]
#[repr(C)]
pub struct Span {
    pub(super) data: *const u8,
    pub(super) len: usize,
}

impl Span {
    fn invalid(self) -> bool {
        invalid(self.data, self.len)
    }
    unsafe fn read<'a>(self) -> e::Result<&'a [u8]> {
        unsafe { input(self.data, self.len) }
    }
}

#[repr(C)]
pub struct Offset {
    pub(super) old_offset: u64,
    pub(super) new_offset: u64,
}

fn invalid<T>(ptr: *const T, cap: usize) -> bool {
    cap > isize::MAX as usize / size_of::<T>() || (cap != 0 && ptr.is_null())
}

fn slots<T>(n: usize) -> e::Result<Vec<T>> {
    let mut result = Vec::new();
    result
        .try_reserve_exact(n)
        .map_err(|_| e::Error::Overflow)?;
    Ok(result)
}
pub(super) fn buffer(n: usize) -> e::Result<Vec<u8>> {
    let mut result = slots(n)?;
    result.resize(n, 0);
    Ok(result)
}

pub(super) fn staged(mut encode: impl FnMut(&mut [u8]) -> e::Result<usize>) -> e::Result<Vec<u8>> {
    let n = size(&mut encode)?;
    let mut bytes = buffer(n)?;
    if n > 0 && encode(&mut bytes)? != n {
        return Err(e::Error::Context);
    }
    Ok(bytes)
}

fn size(encode: &mut impl FnMut(&mut [u8]) -> e::Result<usize>) -> e::Result<usize> {
    match encode(&mut []) {
        Err(e::Error::Capacity(n)) => Ok(n),
        Ok(0) => Ok(0),
        Err(err) => Err(err),
        _ => Err(e::Error::Context),
    }
}

// The caller checks all pointers before entering the guard. Use an owned
// staging buffer so a failed second pass cannot modify the caller's bytes.
unsafe fn publish(
    out: *mut u8,
    cap: usize,
    needed: *mut usize,
    mut encode: impl FnMut(&mut [u8]) -> e::Result<usize>,
) -> e::Result<i32> {
    let n = size(&mut encode)?;
    unsafe {
        needed.write(n);
    }
    if n > cap {
        return Ok(8);
    }
    if n > 0 {
        let mut bytes = buffer(n)?;
        if encode(&mut bytes)? != n {
            return Err(e::Error::Context);
        }
        unsafe {
            ptr::copy_nonoverlapping(bytes.as_ptr(), out, n);
        }
    }
    Ok(0)
}
