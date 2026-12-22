use super::*;
use crate::vm;
use e::lua::chunk::Constant;
use e::lua::jit::{Chunk, DebugPolicy, ForKind, GcConstant, Number, Table};

#[repr(C)]
pub struct TraceStart {
    pc: usize,
    trace: u32,
    word: u32,
}

fn trace_starts(raw: &[TraceStart]) -> e::Result<Vec<e::lua::jit::TraceStart>> {
    let mut out = slots(raw.len())?;
    for t in raw {
        out.push(e::lua::jit::TraceStart {
            pc: t.pc,
            trace: t.trace,
            word: t.word,
        });
    }
    Ok(out)
}

#[repr(C)]
pub struct PatchInfo {
    original: u32,
    trace: u16,
    kind: u8,
    header: u8,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_jit_patch(runtime: Profile, word: u32, out: *mut PatchInfo) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| {
        let info = e::lua::jit::patch(runtime.try_into()?, word)?;
        unsafe {
            out.write(PatchInfo {
                original: info.original.unwrap_or(0),
                trace: info.trace.unwrap_or(0),
                kind: info.kind as u8,
                header: info.header.into(),
            })
        };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_jit_recover_snapshot(
    runtime: Profile,
    fr2: u32,
    snapshot: Span,
    starts: *const TraceStart,
    count: usize,
    out: *mut u8,
    cap: usize,
    needed: *mut usize,
) -> i32 {
    if fr2 > 1
        || snapshot.invalid()
        || invalid(starts, count)
        || invalid(out, cap)
        || needed.is_null()
    {
        return 15;
    }
    guard(|| unsafe {
        needed.write(0);
        let profile = runtime.try_into()?;
        let data = snapshot.read()?;
        let starts = trace_starts(input(starts, count)?)?;
        publish(out, cap, needed, |dest| {
            e::lua::jit::recover_snapshot(profile, fr2 != 0, data, &starts, dest)
        })
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_jit_snapshot_for(
    runtime: Profile,
    dump: Span,
    index: usize,
    snapshot: Span,
    starts: *const TraceStart,
    count: usize,
    out: *mut u8,
    cap: usize,
    needed: *mut usize,
) -> i32 {
    if dump.invalid()
        || snapshot.invalid()
        || invalid(starts, count)
        || invalid(out, cap)
        || needed.is_null()
    {
        return 15;
    }
    guard(|| unsafe {
        needed.write(0);
        let profile = runtime.try_into()?;
        let data = snapshot.read()?;
        let starts = trace_starts(input(starts, count)?)?;
        let chunk = Chunk::parse(dump.read()?)?;
        let p = prototype(&chunk, index)?;
        publish(out, cap, needed, |dest| {
            p.recover_snapshot(profile, data, &starts, dest)
        })
    })
}

#[repr(C)]
pub struct Value {
    integer: i64,
    uinteger: u64,
    number: f64,
    imag: f64,
    text: Span,
    child: usize,
    first: usize,
    array_count: usize,
    hash_count: usize,
    kind: u8,
}

#[repr(C)]
pub struct Upvalue {
    name: Span,
    in_stack: u8,
    immutable: u8,
    index: u8,
}

#[repr(C)]
pub struct DebugLocal {
    name: Span,
    start_pc: usize,
    end_pc: usize,
    special: u8,
}

#[repr(C)]
pub struct DebugInfo {
    first_line: usize,
    line_span: usize,
    lines: *const usize,
    line_count: usize,
    upvalue_names: *const Span,
    upvalue_count: usize,
    locals: *const DebugLocal,
    local_count: usize,
}

#[repr(C)]
pub struct ForLoopInfo {
    prep: usize,
    body: usize,
    step: usize,
    exit: usize,
    register_end: u16,
    base: u8,
    results: u8,
    specialized: u8,
    fr2: u8,
}

#[repr(C)]
pub struct Proto {
    size: u32,
    profile: Profile,
    source: Span,
    prototypes: usize,
    index: usize,
    parent: usize,
    first_line: usize,
    last_line: usize,
    code_offset: usize,
    code_len: usize,
    gc_count: usize,
    numbers: usize,
    entries: usize,
    children: usize,
    upvalues: usize,
    locals: usize,
    rows: usize,
    flags: u8,
    proto_flags: u8,
    parameters: u8,
    stack_size: u8,
    has_debug: u8,
}

#[repr(C)]
pub struct Tables {
    gc: *mut Value,
    gc_capacity: usize,
    numbers: *mut Value,
    number_capacity: usize,
    entries: *mut Value,
    entry_capacity: usize,
    children: *mut usize,
    child_capacity: usize,
    upvalues: *mut Upvalue,
    upvalue_capacity: usize,
    locals: *mut vm::lua::Local,
    local_capacity: usize,
    rows: *mut vm::lua::Row,
    row_capacity: usize,
}

fn span(value: Option<&[u8]>) -> Span {
    match value {
        Some(s) => Span {
            data: s.as_ptr(),
            len: s.len(),
        },
        None => Span {
            data: ptr::null(),
            len: 0,
        },
    }
}

impl Value {
    fn new(kind: u8) -> Self {
        Self {
            integer: 0,
            uinteger: 0,
            number: 0.0,
            imag: 0.0,
            text: span(None),
            child: usize::MAX,
            first: 0,
            array_count: 0,
            hash_count: 0,
            kind,
        }
    }
}

impl From<Constant<'_>> for Value {
    fn from(c: Constant<'_>) -> Self {
        match c {
            Constant::Nil => Self::new(0),
            Constant::Boolean(b) => Self {
                integer: i64::from(b),
                ..Self::new(1)
            },
            Constant::Integer(integer) => Self {
                integer,
                ..Self::new(2)
            },
            Constant::Number(number) => Self {
                number,
                ..Self::new(3)
            },
            Constant::String(s) => Self {
                text: span(Some(s)),
                ..Self::new(4)
            },
        }
    }
}

fn table_size(t: Table<'_>) -> e::Result<usize> {
    t.hash_count
        .checked_mul(2)
        .and_then(|n| n.checked_add(t.array_count))
        .ok_or(e::Error::Overflow)
}

fn prototype<'a>(chunk: &Chunk<'a>, index: usize) -> e::Result<e::lua::jit::Prototype<'a>> {
    if index == usize::MAX {
        chunk.root()
    } else {
        chunk.prototype(index)
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_jit_read(
    source: Span,
    index: usize,
    info: *mut Proto,
    tables: *const Tables,
) -> i32 {
    if source.invalid() || info.is_null() || unsafe { (*info).size } as usize != size_of::<Proto>()
    {
        return 15;
    }
    guard(|| unsafe {
        let chunk = Chunk::parse(source.read()?)?;
        let p = prototype(&chunk, index)?;
        let rows = p.code.len() / 4;
        let mut entries = 0usize;
        for item in p.gc_constants() {
            if let GcConstant::Table(t) = item?.1 {
                entries = entries
                    .checked_add(table_size(t)?)
                    .ok_or(e::Error::Overflow)?;
            }
        }
        info.write(Proto {
            size: size_of::<Proto>() as u32,
            profile: p.profile.into(),
            source: span(chunk.name),
            prototypes: chunk.prototype_count,
            index: p.index,
            parent: p.parent()?.unwrap_or(usize::MAX),
            first_line: p.first_line,
            last_line: p.first_line + p.line_span,
            code_offset: p.code_offset,
            code_len: p.code.len(),
            gc_count: p.num_gc,
            numbers: p.num_numbers,
            entries,
            children: p.child_count,
            upvalues: p.upvalue_count,
            locals: p.local_count,
            rows,
            flags: chunk.flags,
            proto_flags: p.flags,
            parameters: p.num_params,
            stack_size: p.max_stack,
            has_debug: p.has_debug().into(),
        });
        let Some(t) = tables.as_ref() else {
            return Ok(0);
        };
        if invalid(t.gc, t.gc_capacity)
            || invalid(t.numbers, t.number_capacity)
            || invalid(t.entries, t.entry_capacity)
            || invalid(t.children, t.child_capacity)
            || invalid(t.upvalues, t.upvalue_capacity)
            || invalid(t.locals, t.local_capacity)
            || invalid(t.rows, t.row_capacity)
        {
            return Ok(15);
        }
        if t.gc_capacity < p.num_gc
            || t.number_capacity < p.num_numbers
            || t.entry_capacity < entries
            || t.child_capacity < p.child_count
            || t.upvalue_capacity < p.upvalue_count
            || t.local_capacity < p.local_count
            || t.row_capacity < rows
        {
            return Ok(8);
        }
        // Mirror the loader's child stack in one pass so a prototype with
        // many sibling functions does not need one full scan per FNEW.
        let mut pending = slots::<usize>(if p.child_count == 0 { 0 } else { p.index })?;
        if p.child_count != 0 {
            for rec in chunk.prototypes().take(p.index) {
                let prior = rec?;
                pending.truncate(
                    pending
                        .len()
                        .checked_sub(prior.child_count)
                        .ok_or(e::Error::Context)?,
                );
                pending.push(prior.index);
            }
            let start = pending
                .len()
                .checked_sub(p.child_count)
                .ok_or(e::Error::Context)?;
            ptr::copy_nonoverlapping(pending[start..].as_ptr(), t.children, p.child_count);
        }
        for item in p.gc_constants() {
            let (index, constant) = item?;
            let value = match constant {
                GcConstant::String(s) => Constant::String(s).into(),
                GcConstant::Child => Value {
                    child: pending.pop().ok_or(e::Error::Context)?,
                    ..Value::new(5)
                },
                GcConstant::Table(table) => {
                    entries = entries
                        .checked_sub(table_size(table)?)
                        .ok_or(e::Error::Context)?;
                    let mut at = entries;
                    for item in table.array() {
                        t.entries.add(at).write(item?.into());
                        at += 1;
                    }
                    for pair in table.hash() {
                        let (key, value) = pair?;
                        t.entries.add(at).write(key.into());
                        t.entries.add(at + 1).write(value.into());
                        at += 2;
                    }
                    Value {
                        first: entries,
                        array_count: table.array_count,
                        hash_count: table.hash_count,
                        ..Value::new(6)
                    }
                }
                GcConstant::Signed(integer) => Value {
                    integer,
                    ..Value::new(7)
                },
                GcConstant::Unsigned(uinteger) => Value {
                    uinteger,
                    ..Value::new(8)
                },
                GcConstant::Complex(number, imag) => Value {
                    number,
                    imag,
                    ..Value::new(9)
                },
            };
            t.gc.add(index).write(value);
        }
        for (i, num) in p.numbers().enumerate() {
            let value = match num? {
                Number::Integer(n) => Constant::Integer(i64::from(n)),
                Number::Float(n) => Constant::Number(n),
            };
            t.numbers.add(i).write(value.into());
        }
        for (i, uv) in p.upvalues().enumerate() {
            let uv = uv?;
            t.upvalues.add(i).write(Upvalue {
                name: span(uv.name),
                in_stack: uv.in_stack.into(),
                immutable: uv.immutable.into(),
                index: uv.index,
            });
        }
        for (i, local) in p.locals().enumerate() {
            let local = local?;
            t.locals.add(i).write(vm::lua::Local {
                name: span(local.name),
                start: local.start,
                end: local.end,
            });
        }
        for (i, (ins, line)) in p.instructions().zip(p.word_lines()).enumerate() {
            let ins = ins?;
            let line = line?;
            let origin = Cursor {
                ip: ins.ip,
                position: ins.ip as usize,
                ..Cursor::default()
            };
            t.rows.add(i).write(vm::lua::Row {
                instruction: Instruction::export(ins, origin)?,
                line: line.unwrap_or(0),
                has_line: line.is_some().into(),
            });
        }
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_jit_for_loop(
    source: Span,
    index: usize,
    offset: usize,
    out: *mut ForLoopInfo,
) -> i32 {
    if source.invalid() || out.is_null() {
        return 15;
    }
    guard(|| unsafe {
        let chunk = Chunk::parse(source.read()?)?;
        let info = prototype(&chunk, index)?.for_loop(offset)?;
        let (results, specialized) = match info.kind {
            ForKind::Numeric => (0, false),
            ForKind::Generic {
                results,
                specialized,
            } => (results, specialized),
        };
        out.write(ForLoopInfo {
            prep: info.prep,
            body: info.body,
            step: info.step,
            exit: info.exit,
            register_end: info.registers().end,
            base: info.base,
            results,
            specialized: specialized.into(),
            fr2: info.fr2.into(),
        });
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_jit_debug_locals(
    source: Span,
    index: usize,
    out: *mut DebugLocal,
    cap: usize,
    needed: *mut usize,
) -> i32 {
    if source.invalid() || invalid(out, cap) || needed.is_null() {
        return 15;
    }
    guard(|| unsafe {
        needed.write(0);
        let chunk = Chunk::parse(source.read()?)?;
        let p = prototype(&chunk, index)?;
        needed.write(p.local_count);
        if cap < p.local_count {
            return Ok(8);
        }
        for (i, local) in p.debug_locals().enumerate() {
            let local = local?;
            out.add(i).write(DebugLocal {
                name: span(Some(local.name)),
                start_pc: local.start_pc,
                end_pc: local.end_pc,
                special: local.special.into(),
            });
        }
        Ok(0)
    })
}

fn splice_buffer(old: usize, start: usize, end: usize, added: usize) -> e::Result<Vec<u8>> {
    if start > end || end > old {
        return Err(e::Error::Range);
    }
    let len = (old - (end - start))
        .checked_add(added)
        .ok_or(e::Error::Overflow)?;
    if len / 4 >= 1 << 26 {
        return Err(e::Error::Range);
    }
    buffer(len)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_jit_splice(
    source: Span,
    index: usize,
    start: usize,
    end: usize,
    replacement: Span,
    policy: u32,
    out: *mut u8,
    cap: usize,
    needed: *mut usize,
) -> i32 {
    if source.invalid() || replacement.invalid() || invalid(out, cap) || needed.is_null() {
        return 15;
    }
    let policy = match policy {
        0 => DebugPolicy::Preserve,
        1 => DebugPolicy::DropLocations,
        _ => return 15,
    };
    guard(|| unsafe {
        needed.write(0);
        let chunk = Chunk::parse(source.read()?)?;
        let p = prototype(&chunk, index)?;
        let mut scratch = splice_buffer(p.code.len(), start, end, replacement.len)?;
        let code = p.splice(start..end, replacement.read()?, &mut scratch)?;
        publish(out, cap, needed, |bytes| {
            chunk.rewrite(p.index, code, policy, bytes)
        })
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_jit_splice_with_debug(
    source: Span,
    index: usize,
    start: usize,
    end: usize,
    replacement: Span,
    lines: *const usize,
    line_count: usize,
    out: *mut u8,
    cap: usize,
    needed: *mut usize,
) -> i32 {
    if source.invalid()
        || replacement.invalid()
        || invalid(lines, line_count)
        || invalid(out, cap)
        || needed.is_null()
    {
        return 15;
    }
    guard(|| unsafe {
        needed.write(0);
        let chunk = Chunk::parse(source.read()?)?;
        let p = prototype(&chunk, index)?;
        let mut scratch = splice_buffer(p.code.len(), start, end, replacement.len)?;
        let lines = input(lines, line_count)?;
        let code = replacement.read()?;
        publish(out, cap, needed, |bytes| {
            chunk.splice_with_debug(p.index, start..end, code, lines, &mut scratch, bytes)
        })
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_jit_rewrite_with_debug(
    source: Span,
    index: usize,
    code: Span,
    info: *const DebugInfo,
    out: *mut u8,
    cap: usize,
    needed: *mut usize,
) -> i32 {
    if source.invalid() || code.invalid() || info.is_null() || invalid(out, cap) || needed.is_null()
    {
        return 15;
    }
    guard(|| unsafe {
        needed.write(0);
        let info = &*info;
        if invalid(info.lines, info.line_count)
            || invalid(info.upvalue_names, info.upvalue_count)
            || invalid(info.locals, info.local_count)
        {
            return Ok(15);
        }
        let chunk = Chunk::parse(source.read()?)?;
        let p = prototype(&chunk, index)?;
        if info.upvalue_count != p.upvalue_count {
            return Err(e::Error::Context);
        }
        let code = code.read()?;
        let mut names = slots(info.upvalue_count)?;
        for &name in input(info.upvalue_names, info.upvalue_count)? {
            if name.invalid() {
                return Ok(15);
            }
            names.push(name.read()?);
        }
        let mut locals = slots(info.local_count)?;
        for local in input(info.locals, info.local_count)? {
            if local.name.invalid() || local.special > 1 {
                return Ok(15);
            }
            locals.push(e::lua::jit::DebugLocal {
                name: local.name.read()?,
                start_pc: local.start_pc,
                end_pc: local.end_pc,
                special: local.special != 0,
            });
        }
        let records = e::lua::jit::DebugInfo {
            first_line: info.first_line,
            line_span: info.line_span,
            lines: input(info.lines, info.line_count)?,
            upvalue_names: &names,
            locals: &locals,
        };
        publish(out, cap, needed, |bytes| {
            chunk.rewrite_with_debug(p.index, code, records, bytes)
        })
    })
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_jit_verify(source: Span, index: usize) -> i32 {
    if source.invalid() {
        return 15;
    }
    guard(|| unsafe {
        let chunk = Chunk::parse(source.read()?)?;
        let p = prototype(&chunk, index)?;
        p.verify()?;
        Ok(0)
    })
}
