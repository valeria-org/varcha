//! CPython snapshots, adaptive opcode metadata and code-object tables.
use super::*;
use e::cpython::{self as cp, metadata as py};

use super::vm::{buffer, staged};

#[repr(C)]
pub struct CacheField {
    name: Name,
    words: u8,
}

#[repr(C)]
pub struct Opcode {
    code: u32,
    baseline: u32,
    name: Name,
    baseline_name: Name,
    cache_words: usize,
    cache_count: usize,
    fields: [CacheField; 5],
}

fn dialect(profile: Profile) -> e::Result<e::Profile> {
    let p = profile.try_into()?;
    if matches!(
        p,
        cp::PY311 | cp::PY312 | cp::PY311_ADAPTIVE | cp::PY312_ADAPTIVE | cp::PY312_MONITORED
    ) {
        Ok(p)
    } else {
        Err(e::Error::Profile)
    }
}

unsafe fn build(
    p: Profile,
    out: *mut Instruction,
    make: impl FnOnce(e::Profile) -> e::Result<e::Instruction<'static>>,
) -> i32 {
    if out.is_null() || unsafe { (*out).size } as usize != size_of::<Instruction>() {
        return 15;
    }
    guard(|| unsafe {
        let i = make(dialect(p)?)?;
        out.write(Instruction::export(i, Cursor::default())?);
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_python_make(
    p: Profile,
    code: u32,
    kind: u32,
    value: u64,
    out: *mut Instruction,
) -> i32 {
    use cp::Argument;
    unsafe {
        build(p, out, |p| {
            let code = u8::try_from(code).map_err(|_| e::Error::Range)?;
            let arg = match kind {
                0 if value == 0 => Argument::None,
                1 => Argument::Oparg(u32::try_from(value).map_err(|_| e::Error::Range)?),
                2 => Argument::Target(value),
                _ => return Err(e::Error::Operand),
            };
            cp::assemble_for(p, code, arg)
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_python_select(
    p: Profile,
    mnemonic: Name,
    operands: *const Operand,
    count: usize,
    out: *mut Instruction,
) -> i32 {
    if mnemonic.len != 0 && mnemonic.data.is_null() || count != 0 && operands.is_null() {
        return 15;
    }
    unsafe {
        build(p, out, |p| {
            if count > 3 {
                return Err(e::Error::Operand);
            }
            let name = std::str::from_utf8(input(mnemonic.data, mnemonic.len)?)
                .map_err(|_| e::Error::Operand)?;
            let mut args = [e::Operand::None; 3];
            for (slot, op) in args.iter_mut().zip(input(operands, count)?) {
                *slot = op.import()?;
            }
            cp::select(p, 0, name, &args[..count])
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_python_canonical(
    view: *const Instruction,
    out: *mut Instruction,
) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
        || unsafe { (*out).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let i = cp::canonical(&(*view).import()?)?;
        let result = Instruction::export(i, (*view).origin)?;
        out.write(result);
        Ok(0)
    })
}

#[repr(C)]
pub struct PythonOperands {
    kind: u8,
    flags: u8,
    comparison_mask: u8,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_python_operand_spec(
    profile: Profile,
    code: u32,
    out: *mut PythonOperands,
) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| {
        let code = u8::try_from(code).map_err(|_| e::Error::Range)?;
        let spec = cp::operand_spec(dialect(profile)?, code)?;
        unsafe {
            out.write(PythonOperands {
                kind: spec.kind as u8,
                flags: spec.flags,
                comparison_mask: u8::from(spec.comparison_mask),
            });
        }
        Ok(0)
    })
}

#[repr(C)]
pub struct PythonWindow {
    inputs: u32,
    outputs: u32,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_python_compiler_window(
    profile: Profile,
    code: u32,
    arg: u32,
    out: *mut PythonWindow,
) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| {
        let code = u8::try_from(code).map_err(|_| e::Error::Range)?;
        let (inputs, outputs) = cp::compiler_window(dialect(profile)?, code, arg)?;
        unsafe { out.write(PythonWindow { inputs, outputs }) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_python_compare(
    p: Profile,
    predicate: u32,
    out: *mut Instruction,
) -> i32 {
    use cp::Comparison::*;
    unsafe {
        build(p, out, |p| {
            let cmp = [Less, LessEqual, Equal, NotEqual, Greater, GreaterEqual]
                .get(predicate as usize)
                .copied()
                .ok_or(e::Error::Operand)?;
            cp::compare(p, cmp)
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_python_load_attr(
    p: Profile,
    index: u32,
    method: u32,
    receiver: u32,
    out: *mut Instruction,
) -> i32 {
    use cp::Receiver::*;
    if method > 1 {
        return 15;
    }
    unsafe {
        build(p, out, |p| {
            let receiver = [Object, ImplicitSuper, ExplicitSuper]
                .get(receiver as usize)
                .copied()
                .ok_or(e::Error::Operand)?;
            cp::load_attr(p, index, method != 0, receiver)
        })
    }
}

#[repr(C)]
pub struct PythonStack {
    pop: u16,
    push: u16,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_python_stack_io(
    profile: Profile,
    code: u32,
    arg: u32,
    taken: i32,
    out: *mut PythonStack,
) -> i32 {
    if out.is_null() || !(-1..=1).contains(&taken) {
        return 15;
    }
    guard(|| unsafe {
        let p = dialect(profile)?;
        let code = u8::try_from(code).map_err(|_| e::Error::Range)?;
        if arg > i32::MAX as u32 {
            return Err(e::Error::Range);
        }
        cp::name_for(p, code).ok_or(e::Error::Unsupported)?;
        let edge = (taken != -1).then_some(taken != 0);
        let (pop, push) = cp::stack_io_for(p, code, arg, edge).ok_or(e::Error::Context)?;
        out.write(PythonStack { pop, push });
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_python_opcode_info(
    profile: Profile,
    code: u32,
    out: *mut Opcode,
) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| {
        let p = dialect(profile)?;
        let op = u8::try_from(code).map_err(|_| e::Error::Range)?;
        let name = cp::name_for(p, op).ok_or(e::Error::Unsupported)?;
        let base = cp::baseline_opcode(p, op);
        let layout = cp::cache_layout(p, op).unwrap_or_default();
        let mut fields = [const {
            CacheField {
                name: Name {
                    data: ptr::null(),
                    len: 0,
                },
                words: 0,
            }
        }; 5];
        if layout.len() > fields.len() {
            return Err(e::Error::Overflow);
        }
        for (field, source) in fields.iter_mut().zip(layout) {
            field.name = source.name.into();
            field.words = source.words;
        }
        let info = Opcode {
            code,
            baseline: base.map_or(u32::MAX, u32::from),
            name: name.into(),
            baseline_name: base
                .and_then(|b| cp::name_for(p, b))
                .unwrap_or_default()
                .into(),
            cache_words: base.map_or(usize::MAX, |_| cp::cache_words_for(p, op)),
            cache_count: layout.len(),
            fields,
        };
        unsafe { out.write(info) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_python_monitoring_event(
    profile: Profile,
    code: u32,
    argument: u32,
    event: *mut u32,
) -> i32 {
    if event.is_null() {
        return 15;
    }
    guard(|| {
        let p = dialect(profile)?;
        let code = u8::try_from(code).map_err(|_| e::Error::Range)?;
        let argument = u8::try_from(argument).map_err(|_| e::Error::Range)?;
        cp::name_for(p, code).ok_or(e::Error::Unsupported)?;
        let mask = cp::monitoring_event(p, code, argument).map_or(0, |event| event as u32);
        unsafe { event.write(mask) };
        Ok(0)
    })
}

// output() initializes the destination before exposing a Rust slice. First
// validate the entire source, including for large enough caller buffers.
unsafe fn baseline_bytes(
    out: *mut u8,
    capacity: usize,
    needed: *mut usize,
    write: impl Fn(&mut [u8]) -> e::Result<usize>,
) -> e::Result<i32> {
    let size = match write(&mut []) {
        Ok(n) | Err(e::Error::Capacity(n)) => n,
        Err(err) => return Err(err),
    };
    unsafe { needed.write(size) };
    if size > capacity {
        return Ok(8);
    }
    if size != 0 {
        write(unsafe { output(out, size)? })?;
    }
    Ok(0)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_python_deoptimize(
    view: *const Instruction,
    out: *mut u8,
    capacity: usize,
    needed: *mut usize,
) -> i32 {
    if view.is_null() || needed.is_null() || (capacity != 0 && out.is_null()) {
        return 15;
    }
    guard(|| unsafe {
        needed.write(0);
        let i = e::cpython::deoptimize(&(*view).import()?)?;
        baseline_bytes(out, capacity, needed, |dest| {
            e::cpython::encode(&i, i.ip, dest)
        })
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_python_resolve_monitoring(
    profile: Profile,
    snapshot: vm::Span,
    baseline: vm::Span,
    ip: u64,
    out: *mut u8,
    capacity: usize,
    needed: *mut usize,
) -> i32 {
    if needed.is_null() || (capacity != 0 && out.is_null()) {
        return 15;
    }
    guard(|| unsafe {
        needed.write(0);
        let profile = profile.try_into()?;
        let snapshot = input(snapshot.data, snapshot.len)?;
        let baseline = input(baseline.data, baseline.len)?;
        baseline_bytes(out, capacity, needed, |dest| {
            cp::resolve_monitoring(profile, snapshot, baseline, ip, dest)
        })
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_python_deoptimize_stream(
    profile: Profile,
    stream: vm::Span,
    ip: u64,
    out: *mut u8,
    capacity: usize,
    needed: *mut usize,
) -> i32 {
    if needed.is_null() || (capacity != 0 && out.is_null()) {
        return 15;
    }
    guard(|| unsafe {
        needed.write(0);
        let profile = profile.try_into()?;
        let raw = input(stream.data, stream.len)?;
        baseline_bytes(out, capacity, needed, |dest| {
            e::cpython::deoptimize_stream(profile, raw, ip, dest)
        })
    })
}

#[repr(C)]
pub struct PythonCode {
    profile: Profile,
    code: vm::Span,
    exceptions: vm::Span,
    locations: vm::Span,
    first_line: u32,
}

#[repr(C)]
pub struct Handler {
    start: u64,
    end: u64,
    target: u64,
    depth: u32,
    lasti: u8,
}

#[repr(C)]
pub struct Position {
    start: u64,
    end: u64,
    line: i32,
    end_line: i32,
    column: i32,
    end_column: i32,
}

#[repr(C)]
pub struct Counts {
    instructions: usize,
    handlers: usize,
    positions: usize,
}

#[repr(C)]
pub struct Sizes {
    exceptions: usize,
    locations: usize,
}

struct View<'a> {
    profile: e::Profile,
    code: &'a [u8],
    exceptions: &'a [u8],
    locations: &'a [u8],
    first_line: u32,
}

impl PythonCode {
    unsafe fn view(&self) -> e::Result<View<'_>> {
        Ok(View {
            profile: self.profile.try_into()?,
            code: unsafe { input(self.code.data, self.code.len)? },
            exceptions: unsafe { input(self.exceptions.data, self.exceptions.len)? },
            locations: unsafe { input(self.locations.data, self.locations.len)? },
            first_line: self.first_line,
        })
    }
}
impl View<'_> {
    fn validate(&self) -> e::Result<usize> {
        if self.code.len() > i32::MAX as usize {
            return Err(e::Error::Range);
        }
        let mut scratch = buffer(self.code.len().div_ceil(8))?;
        py::validate_code_object(
            self.profile,
            self.code,
            Some(self.exceptions),
            Some(self.locations),
            self.first_line,
            &mut scratch,
        )
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_python_read(
    code: *const PythonCode,
    handlers: *mut Handler,
    handler_capacity: usize,
    positions: *mut Position,
    position_capacity: usize,
    counts: *mut Counts,
) -> i32 {
    if code.is_null()
        || counts.is_null()
        || (handler_capacity != 0 && handlers.is_null())
        || (position_capacity != 0 && positions.is_null())
    {
        return 15;
    }
    guard(|| unsafe {
        let v = (*code).view()?;
        let instructions = v.validate()?;
        let len = v.code.len() as u64;
        let exceptions = py::exceptions(Some(v.exceptions), len)?;
        let locations = py::locations(Some(v.locations), len, v.first_line)?;
        // Both iterators were fully validated above. Report both counts before
        // writing either record array, even if only one array is undersized.
        let nh = exceptions.clone().count();
        let np = locations.clone().count();
        counts.write(Counts {
            instructions,
            handlers: nh,
            positions: np,
        });
        if nh > handler_capacity || np > position_capacity {
            return Ok(8);
        }
        for (index, entry) in exceptions.enumerate() {
            let h = entry?;
            handlers.add(index).write(Handler {
                start: h.start,
                end: h.end,
                target: h.target,
                depth: h.depth,
                lasti: h.lasti.into(),
            });
        }
        for (index, entry) in locations.enumerate() {
            let l = entry?;
            let p = l.position;
            positions.add(index).write(Position {
                start: l.start,
                end: l.end,
                line: p.map_or(-1, |p| p.line as i32),
                end_line: p.map_or(-1, |p| p.end_line as i32),
                column: p.and_then(|p| p.column).map_or(-1, |c| c as i32),
                end_column: p.and_then(|p| p.end_column).map_or(-1, |c| c as i32),
            });
        }
        Ok(0)
    })
}

fn check_map(map: &[vm::Offset], old: u64, new: u64) -> e::Result<()> {
    for entry in map {
        if (entry.old_offset | entry.new_offset) & 1 != 0 {
            return Err(e::Error::Alignment);
        }
        if entry.old_offset > old || entry.new_offset > new {
            return Err(e::Error::Range);
        }
    }
    if map
        .windows(2)
        .any(|p| p[0].old_offset >= p[1].old_offset || p[0].new_offset > p[1].new_offset)
    {
        return Err(e::Error::Overlap);
    }
    if map.first().map(|p| (p.old_offset, p.new_offset)) != Some((0, 0))
        || map.last().map(|p| (p.old_offset, p.new_offset)) != Some((old, new))
    {
        return Err(e::Error::Context);
    }
    Ok(())
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_python_remap(
    code: *const PythonCode,
    replacement: vm::Span,
    map: *const vm::Offset,
    count: usize,
    exceptions: *mut u8,
    exception_capacity: usize,
    locations: *mut u8,
    location_capacity: usize,
    sizes: *mut Sizes,
) -> i32 {
    if code.is_null()
        || sizes.is_null()
        || (exception_capacity != 0 && exceptions.is_null())
        || (location_capacity != 0 && locations.is_null())
    {
        return 15;
    }
    guard(|| unsafe {
        let v = (*code).view()?;
        if matches!(
            v.profile,
            cp::PY311_ADAPTIVE | cp::PY312_ADAPTIVE | cp::PY312_MONITORED
        ) {
            return Err(e::Error::Context);
        }
        v.validate()?;
        let stream = input(replacement.data, replacement.len)?;
        let map = input(map, count)?;
        let (old, new) = (v.code.len() as u64, stream.len() as u64);
        check_map(map, old, new)?;
        let lookup = |addr| {
            map.binary_search_by_key(&addr, |p| p.old_offset)
                .ok()
                .map(|index| map[index].new_offset)
        };
        let handlers =
            staged(|out| py::remap_exceptions(Some(v.exceptions), old, new, lookup, out))?;
        let lines = staged(|out| {
            py::remap_locations(Some(v.locations), old, new, v.first_line, lookup, out)
        })?;
        View {
            code: stream,
            exceptions: &handlers,
            locations: &lines,
            ..v
        }
        .validate()?;
        sizes.write(Sizes {
            exceptions: handlers.len(),
            locations: lines.len(),
        });
        if handlers.len() > exception_capacity || lines.len() > location_capacity {
            return Ok(8);
        }
        if !handlers.is_empty() {
            ptr::copy_nonoverlapping(handlers.as_ptr(), exceptions, handlers.len());
        }
        if !lines.is_empty() {
            ptr::copy_nonoverlapping(lines.as_ptr(), locations, lines.len());
        }
        Ok(0)
    })
}

#[repr(C)]
pub struct SpliceSizes {
    code: usize,
    exceptions: usize,
    locations: usize,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_python_splice(
    source: *const PythonCode,
    start: usize,
    end: usize,
    replacement: vm::Span,
    code: *mut u8,
    code_capacity: usize,
    exceptions: *mut u8,
    exception_capacity: usize,
    locations: *mut u8,
    location_capacity: usize,
    sizes: *mut SpliceSizes,
) -> i32 {
    if source.is_null()
        || sizes.is_null()
        || (code_capacity != 0 && code.is_null())
        || (exception_capacity != 0 && exceptions.is_null())
        || (location_capacity != 0 && locations.is_null())
    {
        return 15;
    }
    guard(|| unsafe {
        let v = (*source).view()?;
        let object = py::CodeObject {
            profile: v.profile,
            code: v.code,
            exceptions: Some(v.exceptions),
            locations: Some(v.locations),
            first_line: v.first_line,
        };
        let bytes = input(replacement.data, replacement.len)?;
        let mut scratch = buffer(object.splice_scratch(bytes.len())?)?;
        let plan = object.splice(start..end, bytes, &mut scratch)?;
        let n = plan.sizes();
        sizes.write(SpliceSizes {
            code: n.code,
            exceptions: n.exceptions,
            locations: n.locations,
        });
        if n.code > code_capacity
            || n.exceptions > exception_capacity
            || n.locations > location_capacity
        {
            return Ok(8);
        }
        let mut stream = buffer(n.code)?;
        let mut handlers = buffer(n.exceptions)?;
        let mut lines = buffer(n.locations)?;
        plan.write(&mut stream, &mut handlers, &mut lines)?;
        for (src, dst) in [(stream, code), (handlers, exceptions), (lines, locations)] {
            if !src.is_empty() {
                ptr::copy_nonoverlapping(src.as_ptr(), dst, src.len());
            }
        }
        Ok(0)
    })
}

#[repr(C)]
pub struct PycHeader {
    pyc_profile: Profile,
    pyc_magic: [u8; 4],
    pyc_flags: u32,
    mtime: u32,
    source_size: u32,
    check_source: u8,
    is_hash: u8,
    hash_bytes: [u8; 8],
}

#[repr(C)]
pub struct PycCodeObject {
    co_profile: Profile,
    co_argcount: u32,
    co_posonlyargcount: u32,
    co_kwonlyargcount: u32,
    co_nlocals: u32,
    co_stacksize: u32,
    co_flags: u32,
    co_firstlineno: u32,
    co_code: vm::Span,
    co_exceptions: vm::Span,
    co_locations: vm::Span,
    co_filename: vm::Span,
    co_name: vm::Span,
    co_qualname: vm::Span,
}

#[repr(C)]
pub struct PythonStackEntry {
    py_offset: u64,
    py_height: u32,
}

#[repr(C)]
pub struct PythonStackSummary {
    py_max_stack: u32,
    py_reachable: usize,
    py_total: usize,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_python_pyc_header(source: vm::Span, out: *mut PycHeader) -> i32 {
    if out.is_null() || (source.len != 0 && source.data.is_null()) {
        return 15;
    }
    guard(|| unsafe {
        let h = cp::pyc::parse_header(input(source.data, source.len)?)?;
        let (mtime, source_size, check_source, is_hash, hash_bytes) = match h.validation {
            cp::pyc::PycValidation::Timestamp { mtime, source_size } => {
                (mtime, source_size, 0, 0, [0; 8])
            }
            cp::pyc::PycValidation::Hash {
                check_source,
                source_hash,
            } => (0, 0, u8::from(check_source), 1, source_hash),
        };
        out.write(PycHeader {
            pyc_profile: h.profile.into(),
            pyc_magic: h.magic,
            pyc_flags: h.flags,
            mtime,
            source_size,
            check_source,
            is_hash,
            hash_bytes,
        });
        Ok(0)
    })
}

fn span_of(bytes: &[u8]) -> vm::Span {
    vm::Span {
        data: if bytes.is_empty() {
            ptr::null()
        } else {
            bytes.as_ptr()
        },
        len: bytes.len(),
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_python_pyc_codes(
    source: vm::Span,
    out: *mut PycCodeObject,
    cap: usize,
    count: *mut usize,
) -> i32 {
    if count.is_null() || (source.len != 0 && source.data.is_null()) || (cap != 0 && out.is_null())
    {
        return 15;
    }
    guard(|| unsafe {
        count.write(0);
        let bytes = input(source.data, source.len)?;
        let mut cap_refs = 64usize;
        let mut refs = vec![cp::pyc::RefEntry::default(); cap_refs];
        let mut items = Vec::new();
        let n = loop {
            let res = match cp::pyc::parse(bytes, &mut refs) {
                Ok(pyc) => {
                    break pyc.visit_codes(|co| {
                        items.push(PycCodeObject {
                            co_profile: co.profile.into(),
                            co_argcount: co.argcount,
                            co_posonlyargcount: co.posonlyargcount,
                            co_kwonlyargcount: co.kwonlyargcount,
                            co_nlocals: co.nlocals,
                            co_stacksize: co.stacksize,
                            co_flags: co.flags,
                            co_firstlineno: co.firstlineno,
                            co_code: span_of(co.code),
                            co_exceptions: span_of(co.exceptiontable),
                            co_locations: span_of(co.linetable),
                            co_filename: span_of(co.filename.as_bytes()),
                            co_name: span_of(co.name.as_bytes()),
                            co_qualname: span_of(co.qualname.as_bytes()),
                        });
                        Ok(())
                    })?;
                }
                Err(err) => err,
            };
            match res {
                e::Error::Scratch(req) if req > cap_refs => {
                    cap_refs = req.max(cap_refs.saturating_mul(2));
                    refs.resize(cap_refs, cp::pyc::RefEntry::default());
                }
                err => return Err(err),
            }
        };
        count.write(n);
        if cap < n {
            return Ok(8);
        }
        for (idx, item) in items.into_iter().enumerate() {
            out.add(idx).write(item);
        }
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_python_analyze_stack(
    code: *const PythonCode,
    stacksize: u32,
    entries: *mut PythonStackEntry,
    entry_cap: usize,
    out: *mut PythonStackSummary,
) -> i32 {
    if code.is_null() || out.is_null() || (entry_cap != 0 && entries.is_null()) {
        return 15;
    }
    guard(|| unsafe {
        let v = (*code).view()?;
        let mut scratch = buffer(py::stack_scratch(v.code.len())?)?;
        let map = py::analyze_stack(
            v.profile,
            v.code,
            Some(v.exceptions),
            stacksize,
            &mut scratch,
        )?;
        out.write(PythonStackSummary {
            py_max_stack: map.max_stack,
            py_reachable: map.reachable,
            py_total: map.total,
        });
        if entry_cap < map.reachable {
            return Ok(8);
        }
        let mut idx = 0usize;
        let mut off = 0u64;
        while (off as usize) < v.code.len() {
            if let Some(h) = map.height(off) {
                entries.add(idx).write(PythonStackEntry {
                    py_offset: off,
                    py_height: h,
                });
                idx += 1;
            }
            off += 2;
        }
        Ok(0)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use e::cpython::{PY311_ADAPTIVE, PY312_ADAPTIVE};

    #[test]
    fn maximum_prefix_and_cache_fit_the_c_view() {
        let mut raw = [0xffu8; 28];
        raw[..8].copy_from_slice(&[34, 0, 144, 0, 34, 1, 58, 1]);
        let (ins, _) = e::step(PY311_ADAPTIVE, &raw, 0, e::State::default(), true).unwrap();
        let mut view = Instruction::export(ins, Cursor::default()).unwrap();
        let mut dest = [0xa5; 29];
        let mut needed = usize::MAX;
        unsafe {
            assert_eq!(
                va_python_deoptimize(&view, dest.as_mut_ptr(), 27, &mut needed),
                8
            );
            assert_eq!(needed, 28);
            assert_eq!(dest, [0xa5; 29]);
            assert_eq!(
                va_python_deoptimize(&view, dest.as_mut_ptr(), 29, &mut needed),
                0
            );
            assert_eq!(needed, 28);
            assert_eq!(dest[..8], [144, 0, 144, 0, 144, 1, 160, 1]);
            assert_eq!(dest[8..28], [0; 20]);
            assert_eq!(dest[28], 0xa5);
            view.modifiers = u64::MAX;
            assert_eq!(
                va_python_deoptimize(&view, ptr::null_mut(), 0, &mut needed),
                10
            );
            assert_eq!(needed, 0);
        }
    }

    #[test]
    fn invalid_tail_precedes_capacity_and_preserves_output() {
        let data = [62u8, 1, 254, 0, 9, 0, 254, 0];
        let stream = vm::Span {
            data: data.as_ptr(),
            len: data.len(),
        };
        let mut dest = [0x55; 8];
        for capacity in [0, 7, 8] {
            let mut needed = 99;
            let rc = unsafe {
                va_python_deoptimize_stream(
                    PY312_ADAPTIVE.into(),
                    stream,
                    0,
                    dest.as_mut_ptr(),
                    capacity,
                    &mut needed,
                )
            };
            assert_eq!((rc, needed), (4, 0));
            assert_eq!(dest, [0x55; 8]);
        }
    }
}
