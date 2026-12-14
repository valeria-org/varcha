//! WebAssembly container views. No returned pointer borrows temporary storage.
mod exception;
mod gc;
mod operands;
use super::*;
use e::wasm::{
    Frame,
    module::{Diagnostic, Module},
};

#[repr(C)]
pub struct Metadata {
    size: u32,
    sections: usize,
    bodies: usize,
}
#[repr(C)]
pub struct Section {
    offset: usize,
    len: usize,
    payload_offset: usize,
    payload_len: usize,
    id: u8,
}
#[repr(C)]
pub struct Body {
    offset: usize,
    len: usize,
    locals_offset: usize,
    locals_len: usize,
    expression_offset: usize,
    expression_len: usize,
    index: u32,
}
#[repr(C)]
#[derive(Default)]
pub struct Location {
    offset: usize,
    function: u32,
    section: u8,
    has_function: u8,
    replacement: u8,
    valid: u8,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_wasm_read(
    profile: Profile,
    source: Span,
    out: *mut Metadata,
    sections: *mut Section,
    section_cap: usize,
    bodies: *mut Body,
    body_cap: usize,
) -> i32 {
    if source.invalid()
        || out.is_null()
        || unsafe { (*out).size } as usize != size_of::<Metadata>()
        || invalid(sections, section_cap)
        || invalid(bodies, body_cap)
    {
        return 15;
    }
    guard(|| unsafe {
        let module = Module::parse(source.read()?, profile.try_into()?)?;
        let ns = module.sections().count();
        let nb = module.count() as usize;
        out.write(Metadata {
            size: size_of::<Metadata>() as u32,
            sections: ns,
            bodies: nb,
        });
        if ns > section_cap || nb > body_cap {
            return Ok(8);
        }
        for (n, s) in module.sections().enumerate() {
            sections.add(n).write(Section {
                offset: s.offset,
                len: s.bytes.len(),
                payload_offset: s.offset + s.bytes.len() - s.payload.len(),
                payload_len: s.payload.len(),
                id: s.id,
            });
        }
        for b in module.bodies() {
            let expression_offset = b.offset + b.bytes.len() - b.expression.len();
            bodies.add(b.index as usize).write(Body {
                offset: b.offset,
                len: b.bytes.len(),
                locals_offset: expression_offset - b.locals.len(),
                locals_len: b.locals.len(),
                expression_offset,
                expression_len: b.expression.len(),
                index: b.index,
            });
        }
        Ok(0)
    })
}

fn frames(len: usize) -> e::Result<Vec<Frame>> {
    let count = len / 2;
    let mut stack = slots(count)?;
    stack.resize(count, Frame::Block);
    Ok(stack)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_wasm_check_body(profile: Profile, source: Span, index: u32) -> i32 {
    if source.invalid() {
        return 15;
    }
    guard(|| unsafe {
        let module = Module::parse(source.read()?, profile.try_into()?)?;
        let len = module.body(index)?.expression.len();
        module.check_body(index, &mut frames(len)?)?;
        Ok(0)
    })
}

// Start small for very large flat bodies. The engine's requested minimum
// includes both module indices and the live function's nested stacks.
fn checked<T>(
    scratch: &mut Vec<u8>,
    location: &mut Location,
    mut run: impl FnMut(&mut [u8]) -> Result<T, Diagnostic>,
) -> e::Result<T> {
    loop {
        let d = match run(scratch) {
            Ok(value) => return Ok(value),
            Err(d) => d,
        };
        match d.error {
            e::Error::Scratch(need) if need > scratch.len() => {
                let next = need.max(scratch.len().saturating_mul(2)).max(4096);
                scratch
                    .try_reserve_exact(next - scratch.len())
                    .map_err(|_| e::Error::Overflow)?;
                scratch.resize(next, 0);
            }
            e::Error::Profile if d.section == 0 => return Err(d.error),
            e::Error::Capacity(_) => return Err(d.error),
            _ => {
                *location = Location {
                    offset: d.offset,
                    function: d.function.unwrap_or(0),
                    section: d.section,
                    has_function: u8::from(d.function.is_some()),
                    replacement: u8::from(d.replacement),
                    valid: 1,
                };
                return Err(d.error);
            }
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_wasm_validate(
    profile: Profile,
    source: Span,
    diagnostic: *mut Location,
) -> i32 {
    if source.invalid() {
        return 15;
    }
    guard(|| unsafe {
        let mut location = Location::default();
        let result = (|| {
            let module = Module::parse(source.read()?, profile.try_into()?)?;
            checked(&mut Vec::new(), &mut location, |work| module.validate(work))?;
            Ok(0)
        })();
        if !diagnostic.is_null() {
            diagnostic.write(location);
        }
        result
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_wasm_replace(
    profile: Profile,
    source: Span,
    index: u32,
    expression: Span,
    check: u32,
    out: *mut u8,
    cap: usize,
    needed: *mut usize,
    diagnostic: *mut Location,
) -> i32 {
    if source.invalid()
        || expression.invalid()
        || check > 2
        || invalid(out, cap)
        || needed.is_null()
    {
        return 15;
    }
    guard(|| unsafe {
        needed.write(0);
        let mut location = Location::default();
        let result = (|| {
            let p = profile.try_into()?;
            let module = Module::parse(source.read()?, p)?;
            let expr = expression.read()?;
            if check == 0 {
                let mut stack = frames(expr.len())?;
                publish(out, cap, needed, |dst| {
                    module.replace_expression(index, expr, &mut stack, dst)
                })
            } else {
                if check == 1 && p != e::wasm::MVP {
                    return Err(e::Error::Profile);
                }
                let mut scratch = Vec::new();
                publish(out, cap, needed, |dst| {
                    checked(&mut scratch, &mut location, |work| {
                        module.replace_checked(index, expr, work, dst)
                    })
                })
            }
        })();
        if !diagnostic.is_null() {
            diagnostic.write(location);
        }
        result
    })
}
