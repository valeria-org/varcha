//! Wasm operand views and construction, preserving decoded provenance.
use super::*;
use e::wasm;

unsafe fn bad(view: *const Instruction) -> bool {
    view.is_null() || unsafe { (*view).size as usize } != size_of::<Instruction>()
}

#[repr(C)]
pub struct Operator {
    name: Name,
    code: u32,
    available: u8,
    max_align: i8,
    lanes: u8,
    count: u8,
    arguments: [u8; 4],
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_wasm_operators(
    p: Profile,
    dest: *mut Operator,
    cap: usize,
    count: *mut usize,
) -> i32 {
    if invalid(dest, cap) || count.is_null() {
        return 15;
    }
    guard(|| unsafe {
        count.write(0);
        let all = wasm::operators(p.try_into()?)?;
        let n = all.clone().count();
        count.write(n);
        if cap < n {
            return Ok(8);
        }
        for (index, op) in all.enumerate() {
            let mut arguments = [0; 4];
            for (dst, arg) in arguments.iter_mut().zip(op.arguments) {
                *dst = *arg as u8;
            }
            dest.add(index).write(Operator {
                name: op.mnemonic.into(),
                code: op.code,
                available: op.available.into(),
                max_align: op.max_align.map_or(-1, |a| a as i8),
                lanes: op.lanes.unwrap_or(0),
                count: op.arguments.len() as u8,
                arguments,
            });
        }
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_wasm_select(
    p: Profile,
    name: Name,
    code: i32,
    operands: *const Operand,
    count: usize,
    storage: *mut u8,
    cap: usize,
    needed: *mut usize,
    out: *mut Instruction,
) -> i32 {
    let payload = Payload {
        storage,
        cap,
        needed,
        out,
    };
    if invalid(name.data, name.len) || invalid(operands, count) || unsafe { payload.invalid() } {
        return 15;
    }
    guard(|| unsafe {
        needed.write(0);
        let mut args = [e::Operand::None; 4];
        if count > args.len() || code < -1 {
            return Err(e::Error::Operand);
        }
        let mnemonic =
            std::str::from_utf8(input(name.data, name.len)?).map_err(|_| e::Error::Operand)?;
        for (op, arg) in args.iter_mut().zip(input(operands, count)?) {
            *op = arg.import()?;
        }
        let i = wasm::select_code(
            p.try_into()?,
            0,
            mnemonic,
            &args[..count],
            u32::try_from(code).ok(),
        )?;
        payload.write(i, Cursor::default())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_wasm_from_encoding(
    p: Profile,
    wire: Span,
    out: *mut Instruction,
) -> i32 {
    if wire.invalid() || unsafe { bad(out) } {
        return 15;
    }
    guard(|| unsafe {
        let i = wasm::from_encoding(p.try_into()?, wire.read()?)?;
        out.write(Instruction::export(i, Cursor::default())?);
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_wasm_depths(
    view: *const Instruction,
    dest: *mut u32,
    cap: usize,
    count: *mut usize,
) -> i32 {
    if unsafe { bad(view) } || invalid(dest, cap) || count.is_null() {
        return 15;
    }
    guard(|| unsafe {
        count.write(0);
        let i = (*view).import()?;
        let values = wasm::branch_depths(&i)?;
        count.write(values.len());
        if cap < values.len() {
            return Ok(8);
        }
        for (n, d) in values.enumerate() {
            dest.add(n).write(d);
        }
        Ok(0)
    })
}

#[derive(Clone, Copy)]
#[repr(C)]
pub struct IndexEdit {
    space: u32,
    old_index: u32,
    new_index: u32,
}

fn number(space: wasm::module::Space) -> u32 {
    use wasm::module::Space::*;
    match space {
        Type => 0,
        Function => 1,
        Global => 2,
        Local => 3,
        Table => 4,
        Memory => 5,
        Element => 6,
        Data => 7,
        Tag => 8,
    }
}

impl IndexEdit {
    fn key(&self) -> (u32, u32) {
        (self.space, self.old_index)
    }
    fn sorted(entries: &[Self]) -> e::Result<Vec<Self>> {
        let mut table = slots(entries.len())?;
        if entries.iter().any(|e| e.space > 8) {
            return Err(e::Error::Operand);
        }
        table.extend_from_slice(entries);
        table.sort_unstable_by_key(Self::key);
        if table.windows(2).any(|p| p[0].key() == p[1].key()) {
            return Err(e::Error::Overlap);
        }
        Ok(table)
    }
}

enum Edit<'m> {
    Depths(&'m [u32]),
    Indices(&'m [IndexEdit]),
}

impl Edit<'_> {
    fn apply<'a>(
        &self,
        mut i: e::Instruction<'a>,
        buf: &'a mut [u8],
    ) -> e::Result<e::Instruction<'a>> {
        match self {
            Edit::Depths(v) => wasm::with_depths(&i, v, buf),
            Edit::Indices(entries) => {
                wasm::module::remap_with_storage(
                    &mut i,
                    |space, n| {
                        let key = (number(space), n);
                        Ok(entries
                            .binary_search_by_key(&key, IndexEdit::key)
                            .map_or(n, |j| entries[j].new_index))
                    },
                    buf,
                )?;
                wasm::checked(&i)
            }
        }
    }
}

struct Payload {
    storage: *mut u8,
    cap: usize,
    needed: *mut usize,
    out: *mut Instruction,
}
impl Payload {
    unsafe fn invalid(&self) -> bool {
        invalid(self.storage, self.cap) || self.needed.is_null() || unsafe { bad(self.out) }
    }

    /// The original span is held separately from variable operands. Always
    /// detach *all* operand payloads, even unchanged blocks or vectors.
    /// This keeps snapshots valid across a chain of edits and owner changes.
    unsafe fn write(&self, i: e::Instruction<'_>, origin: Cursor) -> e::Result<i32> {
        let mut staged = Instruction::export(i, origin)?;
        let n = i.operands().iter().try_fold(0usize, |sum, op| match op {
            e::Operand::Bytes(b) => sum.checked_add(b.len()).ok_or(e::Error::Overflow),
            _ => Ok(sum),
        })?;
        unsafe {
            self.needed.write(n);
        }
        if self.cap < n {
            return Ok(8);
        }
        let mut offset = 0;
        for (slot, op) in staged.operands.iter_mut().zip(i.operands()) {
            if let e::Operand::Bytes(b) = op {
                slot.data = if b.is_empty() {
                    ptr::null()
                } else {
                    unsafe {
                        let dst = self.storage.add(offset);
                        ptr::copy_nonoverlapping(b.as_ptr(), dst, b.len());
                        offset += b.len();
                        dst
                    }
                };
            }
        }
        unsafe {
            self.out.write(staged);
        }
        Ok(0)
    }

    unsafe fn edit(&self, view: &Instruction, edit: Edit<'_>) -> e::Result<i32> {
        let i = wasm::checked(&unsafe { view.import()? })?;
        let mut tmp;
        let result = match edit.apply(i, &mut []) {
            Ok(result) => result,
            Err(e::Error::Capacity(n)) => {
                tmp = buffer(n)?;
                edit.apply(i, &mut tmp)?
            }
            Err(err) => return Err(err),
        };
        unsafe { self.write(result, view.origin) }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_wasm_br_table(
    p: Profile,
    arms: *const u32,
    count: usize,
    default_depth: u32,
    storage: *mut u8,
    cap: usize,
    needed: *mut usize,
    out: *mut Instruction,
) -> i32 {
    let payload = Payload {
        storage,
        cap,
        needed,
        out,
    };
    if invalid(arms, count) || unsafe { payload.invalid() } {
        return 15;
    }
    guard(|| unsafe {
        needed.write(0);
        let p = p.try_into()?;
        let arms = input(arms, count)?;
        let len = match wasm::br_table(p, arms, default_depth, &mut []) {
            Ok(_) => 0,
            Err(e::Error::Capacity(n)) => n,
            Err(e) => return Err(e),
        };
        needed.write(len);
        if len > cap {
            return Ok(8);
        }
        let i = wasm::br_table(p, arms, default_depth, output(storage, len)?)?;
        out.write(Instruction::export(i, Cursor::default())?);
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_wasm_with_depths(
    view: *const Instruction,
    values: *const u32,
    count: usize,
    storage: *mut u8,
    cap: usize,
    needed: *mut usize,
    out: *mut Instruction,
) -> i32 {
    let payload = Payload {
        storage,
        cap,
        needed,
        out,
    };
    if invalid(values, count) || unsafe { payload.invalid() || bad(view) } {
        return 15;
    }
    guard(|| unsafe {
        needed.write(0);
        payload.edit(&*view, Edit::Depths(input(values, count)?))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_wasm_with_labels(
    view: *const Instruction,
    scope: *const u32,
    scope_len: usize,
    targets: *const u32,
    count: usize,
    storage: *mut u8,
    cap: usize,
    needed: *mut usize,
    out: *mut Instruction,
) -> i32 {
    let payload = Payload {
        storage,
        cap,
        needed,
        out,
    };
    if invalid(scope, scope_len)
        || invalid(targets, count)
        || unsafe { payload.invalid() || bad(view) }
    {
        return 15;
    }
    guard(|| unsafe {
        needed.write(0);
        let mut tmp = slots(count)?;
        tmp.resize(count, 0);
        let values =
            wasm::label_depths(input(scope, scope_len)?, input(targets, count)?, &mut tmp)?;
        payload.edit(&*view, Edit::Depths(values))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_wasm_remap(
    view: *const Instruction,
    edits: *const IndexEdit,
    count: usize,
    storage: *mut u8,
    cap: usize,
    needed: *mut usize,
    out: *mut Instruction,
) -> i32 {
    let payload = Payload {
        storage,
        cap,
        needed,
        out,
    };
    if invalid(edits, count) || unsafe { payload.invalid() || bad(view) } {
        return 15;
    }
    guard(|| unsafe {
        needed.write(0);
        let table = IndexEdit::sorted(input(edits, count)?)?;
        payload.edit(&*view, Edit::Indices(&table))
    })
}
