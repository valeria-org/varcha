use super::*;
use e::lua::arithmetic::Input;
use e::lua::chunk::{Chunk, Constant, DebugPolicy, ForKind};

#[repr(C)]
pub struct Value {
    integer: i64,
    number: f64,
    text: Span,
    kind: u8,
}
#[repr(C)]
pub struct Local {
    pub(super) name: Span,
    pub(super) start: usize,
    pub(super) end: usize,
}
#[repr(C)]
pub struct Row {
    pub(super) instruction: Instruction,
    pub(super) line: usize,
    pub(super) has_line: u8,
}
#[repr(C)]
pub struct Capture {
    in_stack: u8,
    index: u8,
    kind: u8,
}
#[repr(C)]
pub struct ArithmeticInput {
    kind: u32,
    value: i32,
}
impl From<Input> for ArithmeticInput {
    fn from(input: Input) -> Self {
        let (kind, value) = match input {
            Input::Register(n) => (1, i32::from(n)),
            Input::Immediate(n) => (3, i32::from(n)),
            Input::Constant(n) => (7, i32::from(n)),
        };
        Self { kind, value }
    }
}
#[repr(C)]
pub struct ArithmeticInfo {
    metamethod: Name,
    left: ArithmeticInput,
    right: ArithmeticInput,
    event: u8,
    destination: u8,
}
#[repr(C)]
pub struct ForLoopInfo {
    prep: usize,
    body: usize,
    step: usize,
    exit: usize,
    mode: u32,
    register_end: u16,
    base: u8,
    results: u8,
}
#[repr(C)]
pub struct Proto {
    size: u32,
    profile: Profile,
    source: Span,
    prototypes: usize,
    parent: usize,
    first_line: usize,
    last_line: usize,
    code_offset: usize,
    code_len: usize,
    constants: usize,
    children: usize,
    upvalues: usize,
    names: usize,
    locals: usize,
    rows: usize,
    parameters: u8,
    vararg: u8,
    stack_size: u8,
}
#[repr(C)]
pub struct Tables {
    constants: *mut Value,
    constant_capacity: usize,
    children: *mut usize,
    child_capacity: usize,
    names: *mut Span,
    name_capacity: usize,
    locals: *mut Local,
    local_capacity: usize,
    rows: *mut Row,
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

impl From<Constant<'_>> for Value {
    fn from(c: Constant<'_>) -> Self {
        let mut v = Value {
            integer: 0,
            number: 0.0,
            text: span(None),
            kind: 0,
        };
        match c {
            Constant::Nil => {}
            Constant::Boolean(b) => {
                v.kind = 1;
                v.integer = i64::from(b);
            }
            Constant::Integer(n) => {
                v.kind = 2;
                v.integer = n;
            }
            Constant::Number(n) => {
                v.kind = 3;
                v.number = n;
            }
            Constant::String(s) => {
                v.kind = 4;
                v.text = span(Some(s));
            }
        }
        v
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_lua_read(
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
        let p = chunk.prototype(index)?;
        let rows = p.instructions().try_fold(0usize, |n, i| i.map(|_| n + 1))?;
        info.write(Proto {
            size: size_of::<Proto>() as u32,
            profile: p.profile().into(),
            source: span(p.source),
            prototypes: chunk.prototype_count(),
            parent: p.parent.unwrap_or(usize::MAX),
            first_line: p.first_line,
            last_line: p.last_line,
            code_offset: p.code_offset,
            code_len: p.code.len(),
            constants: p.constant_count,
            children: p.child_count,
            upvalues: p.upvalue_count,
            names: p.named_upvalues,
            locals: p.local_count,
            rows,
            parameters: p.parameters,
            vararg: p.vararg.into(),
            stack_size: p.stack_size,
        });
        let Some(t) = tables.as_ref() else {
            return Ok(0);
        };
        if invalid(t.constants, t.constant_capacity)
            || invalid(t.children, t.child_capacity)
            || invalid(t.locals, t.local_capacity)
            || invalid(t.names, t.name_capacity)
            || invalid(t.rows, t.row_capacity)
        {
            return Ok(15);
        }
        if t.constant_capacity < p.constant_count
            || t.child_capacity < p.child_count
            || t.name_capacity < p.named_upvalues
            || t.local_capacity < p.local_count
            || t.row_capacity < rows
        {
            return Ok(8);
        }
        for (i, c) in p.constants().enumerate() {
            t.constants.add(i).write(c.into());
        }
        for (i, c) in p.children().enumerate() {
            t.children.add(i).write(c?.index);
        }
        for (i, name) in p.upvalue_names().enumerate() {
            t.names.add(i).write(span(name));
        }
        for (i, l) in p.locals().enumerate() {
            t.locals.add(i).write(Local {
                name: span(l.name),
                start: l.start,
                end: l.end,
            });
        }
        let mut lines = p.word_lines();
        for (i, ins) in p.instructions().enumerate() {
            let ins = ins?;
            let line = lines.next().ok_or(e::Error::Context)??;
            for _ in 1..ins.bytes.len() / 4 {
                lines.next().ok_or(e::Error::Context)??;
            }
            let origin = Cursor {
                ip: ins.ip,
                position: ins.ip as usize,
                ..Cursor::default()
            };
            t.rows.add(i).write(Row {
                instruction: Instruction::export(ins, origin)?,
                line: line.unwrap_or(0),
                has_line: line.is_some().into(),
            });
        }
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_lua_capture_at(
    source: Span,
    index: usize,
    site: usize,
    slot: usize,
    out: *mut Capture,
) -> i32 {
    if source.invalid() || out.is_null() {
        return 15;
    }
    guard(|| unsafe {
        let p = Chunk::parse(source.read()?)?.prototype(index)?;
        let c = if site == usize::MAX {
            p.capture(slot)?
        } else {
            p.closure_capture(site, slot)?
        };
        out.write(Capture {
            in_stack: c.in_stack.into(),
            index: c.index,
            kind: c.kind,
        });
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_lua_arithmetic(
    source: Span,
    index: usize,
    offset: usize,
    out: *mut ArithmeticInfo,
) -> i32 {
    if source.invalid() || out.is_null() {
        return 15;
    }
    guard(|| unsafe {
        let p = Chunk::parse(source.read()?)?.prototype(index)?;
        let pair = p.arithmetic(offset)?;
        out.write(ArithmeticInfo {
            metamethod: pair.operation.metamethod().into(),
            left: pair.left.into(),
            right: pair.right.into(),
            event: pair.operation as u8,
            destination: pair.destination,
        });
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_lua_for_loop(
    source: Span,
    index: usize,
    offset: usize,
    out: *mut ForLoopInfo,
) -> i32 {
    if source.invalid() || out.is_null() {
        return 15;
    }
    guard(|| unsafe {
        let p = Chunk::parse(source.read()?)?.prototype(index)?;
        let info = p.for_loop(offset)?;
        out.write(ForLoopInfo {
            prep: info.prep,
            body: info.body,
            step: info.step,
            exit: info.exit,
            mode: info.dialect as u32,
            register_end: info.registers().end,
            base: info.base,
            results: match info.kind {
                ForKind::Numeric => 0,
                ForKind::Generic { results } => results,
            },
        });
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_lua_word_lines(
    source: Span,
    index: usize,
    out: *mut usize,
    cap: usize,
    needed: *mut usize,
) -> i32 {
    if source.invalid() || invalid(out, cap) || needed.is_null() {
        return 15;
    }
    guard(|| unsafe {
        needed.write(0);
        let p = Chunk::parse(source.read()?)?.prototype(index)?;
        if p.line(0)?.is_none() {
            return Ok(0);
        }
        let lines = p.word_lines();
        needed.write(lines.len());
        if cap < lines.len() {
            return Ok(8);
        }
        for (i, line) in lines.enumerate() {
            out.add(i).write(line?.ok_or(e::Error::Context)?);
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
    buffer(len)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_lua_splice(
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
        let p = chunk.prototype(index)?;
        let mut scratch = splice_buffer(p.code.len(), start, end, replacement.len)?;
        let code = p.splice(start..end, replacement.read()?, &mut scratch)?;
        publish(out, cap, needed, |bytes| {
            chunk.rewrite(index, code, policy, bytes)
        })
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_lua_splice_with_debug(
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
        let current = chunk.prototype(index)?.code.len();
        let mut scratch = splice_buffer(current, start, end, replacement.len)?;
        let lines = input(lines, line_count)?;
        let code = replacement.read()?;
        publish(out, cap, needed, |bytes| {
            chunk.splice_with_debug(index, start..end, code, lines, &mut scratch, bytes)
        })
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_lua_rewrite_with_debug(
    source: Span,
    index: usize,
    code: Span,
    lines: *const usize,
    line_count: usize,
    locals: *const Local,
    local_count: usize,
    out: *mut u8,
    cap: usize,
    needed: *mut usize,
) -> i32 {
    if source.invalid()
        || code.invalid()
        || invalid(lines, line_count)
        || invalid(locals, local_count)
        || invalid(out, cap)
        || needed.is_null()
    {
        return 15;
    }
    guard(|| unsafe {
        needed.write(0);
        let chunk = Chunk::parse(source.read()?)?;
        let code = code.read()?;
        let lines = input(lines, line_count)?;
        let mut records = slots(local_count)?;
        for local in input(locals, local_count)? {
            if local.name.invalid() {
                return Ok(15);
            }
            if local.name.data.is_null() {
                return Err(e::Error::Context);
            }
            records.push(e::lua::chunk::Local {
                name: Some(local.name.read()?),
                start: local.start,
                end: local.end,
            });
        }
        publish(out, cap, needed, |bytes| {
            chunk.rewrite_with_debug(index, code, lines, &records, bytes)
        })
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_lua_select(
    profile: Profile,
    mnemonic: Name,
    operands: *const Operand,
    count: usize,
    out: *mut Instruction,
) -> i32 {
    if out.is_null()
        || unsafe { (*out).size } as usize != size_of::<Instruction>()
        || (mnemonic.len != 0 && mnemonic.data.is_null())
        || (count != 0 && operands.is_null())
    {
        return 15;
    }
    guard(|| unsafe {
        if count > 5 {
            return Err(e::Error::Operand);
        }
        let name = std::str::from_utf8(input(mnemonic.data, mnemonic.len)?)
            .map_err(|_| e::Error::Operand)?;
        let mut args = [e::Operand::None; 5];
        for (slot, op) in args.iter_mut().zip(input(operands, count)?) {
            *slot = op.import()?;
        }
        let i = e::lua::select(profile.try_into()?, 0, name, &args[..count])?;
        out.write(Instruction::export(i, Cursor::default())?);
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_lua_verify(source: Span, index: usize) -> i32 {
    if source.invalid() {
        return 15;
    }
    guard(|| unsafe {
        let chunk = Chunk::parse(source.read()?)?;
        let p = chunk.prototype(index)?;
        p.verify()?;
        Ok(0)
    })
}
