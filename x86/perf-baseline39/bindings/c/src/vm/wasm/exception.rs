use super::*;
use e::wasm::exception::{self, Catch};

#[repr(C)]
pub struct Clause {
    kind: u32,
    tag: u32,
    depth: u32,
}

impl Clause {
    fn parse(&self) -> e::Result<Catch> {
        let Self { kind, tag, depth } = *self;
        Ok(match kind {
            0 => Catch::Tag { tag, depth },
            1 => Catch::TagRef { tag, depth },
            2 if tag == 0 => Catch::All { depth },
            3 if tag == 0 => Catch::AllRef { depth },
            _ => return Err(e::Error::Operand),
        })
    }
}
impl From<Catch> for Clause {
    fn from(c: Catch) -> Self {
        Self {
            kind: u32::from(c.has_ref()) | (u32::from(c.tag().is_none()) << 1),
            tag: c.tag().unwrap_or_default(),
            depth: c.depth(),
        }
    }
}

// Callers have checked the output range. Each iterator has been validated
// before publication and borrows only the immutable input for this call.
unsafe fn list<T>(
    values: impl ExactSizeIterator<Item = T>,
    dst: *mut T,
    cap: usize,
    n: *mut usize,
) -> i32 {
    unsafe { n.write(values.len()) };
    if cap < values.len() {
        return 8;
    }
    for (j, value) in values.take(cap).enumerate() {
        unsafe { dst.add(j).write(value) };
    }
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_wasm_catches(
    view: *const Instruction,
    out: *mut Clause,
    cap: usize,
    count: *mut usize,
) -> i32 {
    if view.is_null() || invalid(out, cap) || count.is_null() {
        return 15;
    }
    guard(|| unsafe {
        count.write(0);
        let i = (*view).import()?;
        let values = exception::catches(&i)?;
        Ok(list(values.map(Clause::from), out, cap, count))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_wasm_exception(
    profile: Profile,
    code: u32,
    immediate: Operand,
    clauses: *const Clause,
    count: usize,
    out: *mut u8,
    cap: usize,
    needed: *mut usize,
) -> i32 {
    if invalid(clauses, count) || invalid(out, cap) || needed.is_null() {
        return 15;
    }
    guard(|| unsafe {
        needed.write(0);
        let p = profile.try_into()?;
        let op = immediate.import()?;
        let mut storage;
        let i = match (code, op) {
            (8, e::Operand::Index(t)) if count == 0 => exception::throw(p, t)?,
            (10, e::Operand::None) if count == 0 => exception::throw_ref(p)?,
            (31, _) => {
                u32::try_from(count).map_err(|_| e::Error::Overflow)?;
                let mut entries = slots(count)?;
                for c in input(clauses, count)? {
                    entries.push(c.parse()?);
                }
                let n = match exception::try_table(p, op, &entries, &mut []) {
                    Err(e::Error::Capacity(n)) => n,
                    Ok(_) => 0,
                    Err(err) => return Err(err),
                };
                storage = buffer(n)?;
                exception::try_table(p, op, &entries, &mut storage)?
            }
            _ => return Err(e::Error::Operand),
        };
        publish(out, cap, needed, |dst| e::wasm::encode(&i, 0, dst))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_wasm_tag_types(
    profile: Profile,
    source: Span,
    out: *mut u32,
    cap: usize,
    count: *mut usize,
) -> i32 {
    if source.invalid() || invalid(out, cap) || count.is_null() {
        return 15;
    }
    guard(|| unsafe {
        count.write(0);
        let module = Module::parse(source.read()?, profile.try_into()?)?;
        Ok(list(module.tag_types()?, out, cap, count))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_wasm_replace_tags(
    profile: Profile,
    source: Span,
    types: *const u32,
    count: usize,
    out: *mut u8,
    cap: usize,
    needed: *mut usize,
    diagnostic: *mut Location,
) -> i32 {
    if source.invalid() || invalid(types, count) || invalid(out, cap) || needed.is_null() {
        return 15;
    }
    guard(|| unsafe {
        needed.write(0);
        let mut location = Location::default();
        let result = (|| {
            let module = Module::parse(source.read()?, profile.try_into()?)?;
            let indices = input(types, count)?;
            let mut scratch = Vec::new();
            publish(out, cap, needed, |dst| {
                checked(&mut scratch, &mut location, |work| {
                    module.replace_tags_checked(indices, work, dst)
                })
            })
        })();
        if !diagnostic.is_null() {
            diagnostic.write(location);
        }
        result
    })
}
