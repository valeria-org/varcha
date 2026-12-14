use super::*;
use e::cil::method::{BranchHandling, Handler, Header, MethodBody};

#[repr(C)]
pub struct Method {
    size: u32,
    local_signature: u32,
    len: usize,
    code_offset: usize,
    code_len: usize,
    instructions: usize,
    sections: usize,
    clauses: usize,
    max_stack: u16,
    fat: u8,
    init_locals: u8,
}

#[repr(C)]
pub struct Section {
    offset: usize,
    len: usize,
    first_clause: usize,
    clauses: usize,
    fat: u8,
}
#[repr(C)]
pub struct Clause {
    try_start: u32,
    try_end: u32,
    handler_start: u32,
    handler_end: u32,
    kind: u32,
    data: u32,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_cil_read(
    profile: Profile,
    source: Span,
    out: *mut Method,
    sections: *mut Section,
    section_cap: usize,
    clauses: *mut Clause,
    clause_cap: usize,
) -> i32 {
    if source.invalid()
        || out.is_null()
        || unsafe { (*out).size } as usize != size_of::<Method>()
        || invalid(sections, section_cap)
        || invalid(clauses, clause_cap)
    {
        return 15;
    }
    guard(|| unsafe {
        let body = MethodBody::parse(source.read()?)?;
        let code_len = body.code().len();
        let instructions =
            body.validate(profile.try_into()?, &mut buffer(code_len.div_ceil(8))?)?;
        let (fat, code_offset, max_stack, init_locals, local_signature) = match body.header() {
            Header::Tiny => (0, 1, 8, 0, 0),
            Header::Fat {
                max_stack,
                init_locals,
                local_signature,
            } => (1, 12, max_stack, init_locals as u8, local_signature),
        };
        let ns = body.sections().count();
        let nc = body.clauses().count();
        out.write(Method {
            size: size_of::<Method>() as u32,
            local_signature,
            len: body.bytes().len(),
            code_offset,
            code_len,
            instructions,
            sections: ns,
            clauses: nc,
            max_stack,
            fat,
            init_locals,
        });
        if ns > section_cap || nc > clause_cap {
            return Ok(8);
        }
        let mut first_clause = 0;
        for (index, s) in body.sections().enumerate() {
            let count = s.clauses().len();
            sections.add(index).write(Section {
                offset: s.bytes().as_ptr() as usize - body.bytes().as_ptr() as usize,
                len: s.bytes().len(),
                first_clause,
                clauses: count,
                fat: u8::from(s.is_fat()),
            });
            first_clause += count;
        }
        for (index, c) in body.clauses().enumerate() {
            let (kind, data) = match c.kind {
                Handler::Catch(t) => (0, t),
                Handler::Filter(t) => (1, t),
                Handler::Finally => (2, 0),
                Handler::Fault => (4, 0),
            };
            clauses.add(index).write(Clause {
                try_start: c.protected.start,
                try_end: c.protected.end,
                handler_start: c.handler.start,
                handler_end: c.handler.end,
                kind,
                data,
            });
        }
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_cil_replace(
    profile: Profile,
    source: Span,
    code: Span,
    map: *const Offset,
    count: usize,
    branches: u32,
    out: *mut u8,
    cap: usize,
    needed: *mut usize,
) -> i32 {
    if source.invalid()
        || code.invalid()
        || invalid(map, count)
        || invalid(out, cap)
        || needed.is_null()
    {
        return 15;
    }
    let mode = match branches {
        0 => BranchHandling::Placed,
        1 => BranchHandling::Remap,
        _ => return 15,
    };
    guard(|| unsafe {
        needed.write(0);
        let p = profile.try_into()?;
        let body = MethodBody::parse(source.read()?)?;
        let code = code.read()?;
        let mut offsets = slots(count)?;
        for item in input(map, count)? {
            offsets.push(e::cil::method::Offset {
                old: u32::try_from(item.old_offset).map_err(|_| e::Error::Range)?,
                new: u32::try_from(item.new_offset).map_err(|_| e::Error::Range)?,
            });
        }
        let mut scratch = buffer(body.replacement_scratch(code.len(), mode)?)?;
        publish(out, cap, needed, |bytes| {
            body.replace_checked(p, code, &offsets, mode, &mut scratch, bytes)
        })
    })
}
