//! ABI v10. The caller owns all buffers. See include/varcha.h.
#![allow(clippy::missing_safety_doc)]
use engine as e;
mod arm_arranged;
mod arm_audit;
mod arm_fp;
mod arm_media;
mod arm_mixed;
mod arm_scalar64;
mod detail;
mod evm;
mod format;
mod mips16;
mod power;
mod python;
mod records;
mod render;
mod riscv;
mod sme;
mod sve;
mod usage;
mod vm;
mod x86;
use std::{
    mem::size_of,
    panic::{AssertUnwindSafe, catch_unwind},
    ptr, slice,
};

#[derive(Clone, Copy, Default)]
#[repr(C)]
pub struct Profile {
    target: u16,
    reserved: u16,
    mode: u32,
    options: u64,
    extensions: u64,
    extensions_1: u64,
    extensions_2: u64,
}
#[repr(C)]
pub struct Name {
    data: *const u8,
    len: usize,
}
impl From<&'static str> for Name {
    fn from(name: &'static str) -> Self {
        Self {
            data: name.as_ptr(),
            len: name.len(),
        }
    }
}
#[derive(Clone, Copy, Default)]
#[repr(C)]
pub struct Cursor {
    ip: u64,
    a: u64,
    b: u64,
    position: usize,
}
#[derive(Clone, Copy, Default)]
#[repr(C)]
pub struct Operand {
    value: u64,
    displacement: i64,
    data: *const u8,
    len: usize,
    base: u16,
    index: u16,
    width: u16,
    kind: u8,
    scale: u8,
    has_target: u8,
}
#[derive(Clone, Copy, Default)]
#[repr(C)]
pub struct Effects {
    read: u32,
    written: u32,
    cleared: u32,
    set: u32,
    undefined_flags: u32,
    pop: i32,
    push: i32,
    reads: u8,
    writes: u8,
}
#[repr(C)]
pub struct Instruction {
    size: u32,
    code: u32,
    profile: Profile,
    origin: Cursor,
    advance: u64,
    modifiers: u64,
    bytes: *const u8,
    len: usize,
    opcode_offset: usize,
    operands: [Operand; 5],
    effects: Effects,
    flow: u8,
    available: u8,
    mnemonic: [u8; 48],
}
#[repr(C)]
pub struct Item {
    kind: u32,
    label: u32,
    operand: u32,
    alignment: u32,
    fill: u8,
    instruction: *const Instruction,
    data: *const u8,
    len: usize,
}
#[repr(C)]
pub struct Block {
    base: u64,
    items: *const Item,
    count: usize,
}
#[repr(C)]
pub struct Mapping {
    ip: u64,
    source_ip: u64,
    block: usize,
    index: usize,
    offset: usize,
    len: usize,
    source_len: usize,
    label: u32,
    has_label: u8,
    widened: u8,
    group_len: u8,
    group_index: u8,
}
#[repr(C)]
#[derive(Default)]
pub struct Output {
    size: usize,
    statement: usize,
    mappings: usize,
}
#[repr(C)]
pub struct Symbol {
    label: u32,
    address: u64,
}
#[repr(C)]
pub struct PagePair {
    statement: usize,
    kind: u32,
    label: u32,
    address: u64,
    addend: i64,
}
#[repr(C)]
pub struct Record {
    statement: usize,
    offset: usize,
    len: usize,
    ip: u64,
    target: u64,
    label: u32,
    kind: u8,
    has_label: u8,
    expansion: u8,
    address_bits: u8,
}
#[repr(C)]
pub struct Options {
    size: u32,
    branches: u32,
    symbols: *const Symbol,
    symbol_count: usize,
    records: *mut Record,
    record_capacity: usize,
    record_count: usize,
}
impl Record {
    fn from_record(record: e::Record, map: &[e::Mapping]) -> Self {
        let (statement, offset, len, ip, target, label, kind) = match record {
            e::Record::Part(p) => (p.statement, p.offset, p.len, p.ip, 0, None, p.kind as u8),
            e::Record::Fixup(f) => (
                f.statement,
                f.offset,
                f.len,
                f.base,
                f.target,
                f.label,
                16 + f.kind as u8,
            ),
        };
        Self {
            statement,
            offset,
            len,
            ip,
            target,
            label: label.map_or(0, |l| l.0),
            kind,
            has_label: label.is_some() as u8,
            expansion: map[statement].expansion as u8,
            address_bits: match record {
                e::Record::Fixup(f) => f.address_bits,
                _ => 0,
            },
        }
    }
}

fn status(err: e::Error) -> i32 {
    use e::Error::*;
    match err {
        NeedMore(_) => 1,
        Truncated => 2,
        Invalid => 3,
        Unsupported => 4,
        Profile => 5,
        Operand => 6,
        Range => 7,
        Capacity(_) => 8,
        Scratch(_) => 9,
        Context => 10,
        Unbound => 11,
        Overlap => 12,
        Alignment => 13,
        Overflow => 14,
    }
}
fn guard(f: impl FnOnce() -> e::Result<i32>) -> i32 {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(n)) => n,
        Ok(Err(e)) => status(e),
        Err(_) => 3,
    }
}
fn active_target(value: u16) -> e::Result<e::Target> {
    match value.try_into()? {
        t @ (e::Target::X86
        | e::Target::Arm
        | e::Target::Mips
        | e::Target::Power
        | e::Target::Evm
        | e::Target::Lua
        | e::Target::CPython
        | e::Target::Wasm
        | e::Target::Cil
        | e::Target::Riscv) => Ok(t),
        _ => Err(e::Error::Unsupported),
    }
}

impl TryFrom<Profile> for e::Profile {
    type Error = e::Error;
    fn try_from(v: Profile) -> e::Result<Self> {
        if v.reserved != 0 {
            return Err(e::Error::Profile);
        }
        let target = active_target(v.target)?;
        let p = Self::new(target, v.mode)
            .with_options(v.options)
            .with_extensions(v.extensions)
            .with_extensions_1(v.extensions_1)
            .with_extensions_2(v.extensions_2);
        e::check_profile(p)?;
        Ok(p)
    }
}
impl From<e::Profile> for Profile {
    fn from(p: e::Profile) -> Self {
        Self {
            target: p.target as u16,
            reserved: 0,
            mode: p.mode,
            options: p.options,
            extensions: p.extensions,
            extensions_1: p.extensions_1,
            extensions_2: p.extensions_2,
        }
    }
}
impl From<e::Operand<'_>> for Operand {
    fn from(op: e::Operand<'_>) -> Self {
        use e::Operand::*;
        let mut o = Self::default();
        o.kind = match op {
            None => 0,
            Reg(r) => {
                o.value = r as u64;
                1
            }
            Imm(v) => {
                o.value = v;
                2
            }
            Signed(v) => {
                o.value = v as u64;
                3
            }
            Target(v) => {
                o.value = v;
                4
            }
            Mem(m) => {
                o.value = m.target.unwrap_or(0);
                o.has_target = m.target.is_some() as u8;
                o.base = m.base;
                o.index = m.index;
                o.width = m.width;
                o.scale = m.scale;
                o.displacement = m.displacement;
                5
            }
            Bytes(b) => {
                o.data = b.as_ptr();
                o.len = b.len();
                6
            }
            Index(x) => {
                o.value = x as u64;
                7
            }
            Depth(d) => {
                o.value = d as u64;
                8
            }
        };
        o
    }
}
impl From<e::Effects> for Effects {
    fn from(f: e::Effects) -> Self {
        Self {
            read: f.read,
            written: f.written,
            cleared: f.cleared,
            set: f.set,
            undefined_flags: f.undefined,
            pop: f.pop.map_or(-1, i32::from),
            push: f.push.map_or(-1, i32::from),
            reads: f.reads,
            writes: f.writes,
        }
    }
}
fn power_exact(i: &e::Instruction<'_>) -> e::Result<e::Instruction<'static>> {
    e::power::check_profile(i.profile)?;
    if !i.available {
        return Err(e::Error::Profile);
    }
    if i.opcode_offset != 0 {
        return Err(e::Error::Operand);
    }
    let mut raw = [0u8; 8];
    let n = e::power::encode(i, i.ip, &mut raw)?;
    let (rebuilt, _) = e::power::decode(i.profile, &raw[..n], i.ip, e::State::default(), true)?;
    if rebuilt.code != i.code || rebuilt.operands != i.operands || rebuilt.modifiers != i.modifiers
    {
        return Err(e::Error::Operand);
    }
    e::power::exact(&rebuilt)
}
impl Instruction {
    unsafe fn original(&self) -> e::Result<e::Instruction<'_>> {
        let i = unsafe { self.printable()? };
        // Byte-free SIMD metadata queries require canonical unused DUP/INS
        // fields. Decoded records and exact formatting retain ignored bits.
        if self.len == 0
            && i.profile.target == e::Target::Arm
            && i.modifiers & e::arm::COPY_UNUSED != 0
        {
            return Err(e::Error::Operand);
        }
        Ok(i)
    }

    unsafe fn printable(&self) -> e::Result<e::Instruction<'_>> {
        if self.len == 0 && self.profile.target == e::Target::Arm as u16 {
            let i = unsafe { self.import()? };
            // Byte-free queries accept every checked form, including Apple AMX.
            return e::arm::exact(&i);
        }
        if self.len == 0
            && self.profile.target == e::Target::Mips as u16
            && self.profile.options & e::mips::MIPS16 != 0
        {
            return unsafe { mips16::checked(self) }.map(|pair| pair.0);
        }
        if self.len == 0 && self.profile.target == e::Target::Mips as u16 {
            return unsafe { mips16::standard::checked(self) };
        }
        if self.len == 0 && self.profile.target == e::Target::Power as u16 {
            return power_exact(&unsafe { self.import()? });
        }
        if self.len == 0 && self.profile.target == e::Target::CPython as u16 {
            return e::cpython::checked(&unsafe { self.import()? });
        }
        if self.len == 0 && self.profile.target == e::Target::Wasm as u16 {
            return e::wasm::checked(&unsafe { self.import()? });
        }
        if self.len == 0 && self.profile.target == e::Target::Lua as u16 {
            return e::lua::checked(&unsafe { self.import()? });
        }
        if self.len == 0 && self.profile.target == e::Target::Cil as u16 {
            return e::cil::asm::checked(&unsafe { self.import()? });
        }
        if self.len == 0 && self.profile.target == e::Target::Riscv as u16 {
            return e::riscv::exact(&unsafe { self.import()? });
        }
        if self.profile.target == e::Target::Evm as u16
            && (self.len == 0 || self.modifiers & e::evm::JUMP_TARGET != 0)
        {
            return e::evm::checked(&unsafe { self.import()? });
        }
        if self.len == 0 && self.profile.target == e::Target::X86 as u16 {
            // A constructed instruction can name an unresolved target. Validate
            // all fields independently of the final placement before inspection.
            let i = unsafe { self.import()? };
            if !i.available {
                return Err(e::Error::Profile);
            }
            if i.operands[i.operands().len()..]
                .iter()
                .any(|o| *o != e::Operand::None)
            {
                return Err(e::Error::Operand);
            }
            let mut selected = e::x86::from_code(i.profile, i.code, i.modifiers, i.operands())?;
            selected.ip = i.ip;
            return Ok(selected);
        }
        let state = e::State {
            a: self.origin.a,
            b: self.origin.b,
        };
        let (mut i, _) = e::step(
            self.profile.try_into()?,
            unsafe { input(self.bytes, self.len)? },
            self.origin.ip,
            state,
            true,
        )?;
        // A 5.1 CLOSURE snapshot produced by the chunk reader includes
        // the inline captures. Restore them from the immutable span, never
        // from the editable foreign operand pointers.
        if i.profile.target == e::Target::Lua
            && i.profile.mode == 51
            && i.code as u8 == 36
            && i.profile.options & e::lua::RAW_WORDS == 0
            && self.len > 4
        {
            let span = unsafe { input(self.bytes, self.len)? };
            i.operands[2] = e::Operand::Bytes(&span[4..]);
            i.bytes = span;
            return e::lua::checked(&i);
        }
        Ok(i)
    }
    fn export(i: e::Instruction<'_>, origin: Cursor) -> e::Result<Self> {
        let mut mnemonic = [0; 48];
        if i.mnemonic.len() >= mnemonic.len() {
            return Err(e::Error::Overflow);
        }
        mnemonic[..i.mnemonic.len()].copy_from_slice(i.mnemonic.as_bytes());
        let f = i.effects;
        Ok(Self {
            size: size_of::<Self>() as u32,
            code: i.code,
            profile: i.profile.into(),
            origin,
            advance: i.advance,
            modifiers: i.modifiers,
            bytes: if i.bytes.is_empty() {
                ptr::null()
            } else {
                i.bytes.as_ptr()
            },
            len: i.bytes.len(),
            opcode_offset: i.opcode_offset,
            operands: i.operands.map(Operand::from),
            effects: f.into(),
            flow: i.flow as u8,
            available: i.available as u8,
            mnemonic,
        })
    }
    unsafe fn import(&self) -> e::Result<e::Instruction<'_>> {
        if self.size as usize != size_of::<Self>() {
            return Err(e::Error::Invalid);
        }
        let mut i = e::Instruction::new(
            self.profile.try_into()?,
            self.origin.ip,
            unsafe { input(self.bytes, self.len)? },
            self.code,
            "",
        );
        i.available = self.available != 0;
        i.flow = match self.flow {
            0 => e::Flow::Next,
            1 => e::Flow::Branch,
            2 => e::Flow::Conditional,
            3 => e::Flow::Call,
            4 => e::Flow::Return,
            5 => e::Flow::Indirect,
            6 => e::Flow::Trap,
            7 => e::Flow::Stop,
            _ => return Err(e::Error::Invalid),
        };
        i.modifiers = self.modifiers;
        i.advance = self.advance;
        i.opcode_offset = self.opcode_offset;
        for (slot, o) in i.operands.iter_mut().zip(&self.operands) {
            *slot = unsafe { o.import()? };
        }
        if i.profile.target == e::Target::Arm
            && i.profile.mode == 16
            && e::arm::predicate_state(&i)
                != (e::State {
                    a: self.origin.a,
                    b: self.origin.b,
                })
        {
            return Err(e::Error::Context);
        }
        Ok(i)
    }
}
impl Operand {
    unsafe fn import(&self) -> e::Result<e::Operand<'_>> {
        let o = self;
        use e::Operand::*;
        Ok(match o.kind {
            0 => None,
            1 => Reg(u16::try_from(o.value).map_err(|_| e::Error::Operand)?),
            2 => Imm(o.value),
            3 => Signed(o.value as i64),
            4 => Target(o.value),
            5 => Mem(e::Memory {
                base: o.base,
                index: o.index,
                scale: o.scale,
                displacement: o.displacement,
                width: o.width,
                target: (o.has_target != 0).then_some(o.value),
            }),
            6 => Bytes(unsafe { input(o.data, o.len)? }),
            7 if o.value <= u32::MAX as u64 => Index(o.value as u32),
            8 if o.value <= u32::MAX as u64 => Depth(o.value as u32),
            _ => return Err(e::Error::Operand),
        })
    }
}
// All unsafe slices are confined to the exporting call. The C contract requires
// aligned, initialized inputs and disjoint, writable outputs for the exact lengths.
unsafe fn input<'a, T>(p: *const T, n: usize) -> e::Result<&'a [T]> {
    if n == 0 {
        return Ok(&[]);
    }
    if p.is_null() || n > isize::MAX as usize / size_of::<T>() {
        return Err(e::Error::Invalid);
    }
    Ok(unsafe { slice::from_raw_parts(p, n) })
}
unsafe fn output<'a>(p: *mut u8, n: usize) -> e::Result<&'a mut [u8]> {
    if n == 0 {
        return Ok(&mut []);
    }
    if p.is_null() || n > isize::MAX as usize {
        return Err(e::Error::Invalid);
    }
    // Initialize before creating Rust references to a potentially uninitialized C buffer.
    unsafe {
        ptr::write_bytes(p, 0, n);
        Ok(slice::from_raw_parts_mut(p, n))
    }
}
#[unsafe(no_mangle)]
pub extern "C" fn va_version() -> u32 {
    10
}
#[unsafe(no_mangle)]
pub extern "C" fn va_instruction_size() -> usize {
    size_of::<Instruction>()
}
#[unsafe(no_mangle)]
pub extern "C" fn va_check_profile(profile: Profile) -> i32 {
    guard(|| {
        e::Profile::try_from(profile)?;
        Ok(0)
    })
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_default(target: u16, profile: *mut Profile) -> i32 {
    if profile.is_null() {
        return 15;
    }
    guard(|| {
        unsafe { profile.write(e::default_profile(active_target(target)?)?.into()) };
        Ok(0)
    })
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_preset_at(
    target: u16,
    index: usize,
    name: *mut Name,
    profile: *mut Profile,
) -> i32 {
    if name.is_null() || profile.is_null() {
        return 15;
    }
    guard(|| {
        let Some(&(text, p)) = e::presets(active_target(target)?).get(index) else {
            return Ok(16);
        };
        unsafe {
            name.write(text.into());
            profile.write(p.into());
        }
        Ok(0)
    })
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_option_at(
    target: u16,
    index: usize,
    name: *mut Name,
    bit: *mut u64,
) -> i32 {
    unsafe { feature_at(e::profile_options, target, index, name, bit) }
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_extension_at(
    target: u16,
    index: usize,
    name: *mut Name,
    bit: *mut u64,
) -> i32 {
    unsafe { feature_at(e::profile_extensions, target, index, name, bit) }
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_extension_1_at(
    target: u16,
    index: usize,
    name: *mut Name,
    bit: *mut u64,
) -> i32 {
    unsafe { feature_at(e::profile_extensions_1, target, index, name, bit) }
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_extension_2_at(
    target: u16,
    index: usize,
    name: *mut Name,
    bit: *mut u64,
) -> i32 {
    unsafe { feature_at(e::profile_extensions_2, target, index, name, bit) }
}
unsafe fn feature_at(
    entries: fn(e::Target) -> &'static [(&'static str, u64)],
    target: u16,
    index: usize,
    name: *mut Name,
    bit: *mut u64,
) -> i32 {
    if name.is_null() || bit.is_null() {
        return 15;
    }
    guard(|| {
        let Some(&(text, extension)) = entries(active_target(target)?).get(index) else {
            return Ok(16);
        };
        unsafe {
            name.write(text.into());
            bit.write(extension);
        }
        Ok(0)
    })
}
impl From<e::Checkpoint> for Cursor {
    fn from(at: e::Checkpoint) -> Self {
        Self {
            ip: at.ip,
            position: at.position,
            a: at.state.a,
            b: at.state.b,
        }
    }
}

#[repr(C)]
pub struct Summary {
    size: u32,
    code: u32,
    position: usize,
    len: usize,
    ip: u64,
    advance: u64,
    flow: u8,
    available: u8,
}

// A native x86 span is at most 15 bytes. Keep the per-instruction lengths
// and offsets as byte counts, including for scaled memory operands.
#[repr(C)]
pub struct X86FieldSummary {
    size: u32,
    code: u32,
    position: usize,
    ip: u64,
    modifiers: u64,
    len: u8,
    advance: u8,
    flow: u8,
    available: u8,
    prefix_len: u8,
    opcode_offset: u8,
    opcode_len: u8,
    modrm: u8,
    sib: u8,
    displacement: u8,
    displacement_len: u8,
    immediate: u8,
    immediate_len: u8,
    immediate2: u8,
    immediate2_len: u8,
}

// Choose the projection once per batch. Only the validated output writer
// below needs raw pointers. Visitors commit the cursor after emission.
trait BatchRecord: Sized {
    fn visit(
        p: e::Profile,
        bytes: &[u8],
        at: &mut e::Checkpoint,
        last: bool,
        limit: usize,
        emit: impl FnMut(Self),
    ) -> e::Result<usize>;
}

impl BatchRecord for Summary {
    fn visit(
        p: e::Profile,
        bytes: &[u8],
        at: &mut e::Checkpoint,
        last: bool,
        limit: usize,
        mut emit: impl FnMut(Self),
    ) -> e::Result<usize> {
        e::visit_summaries(p, bytes, at, last, limit, |s| {
            emit(Self {
                size: size_of::<Self>() as u32,
                code: s.code,
                position: s.position,
                len: s.len,
                ip: s.ip,
                advance: s.advance,
                flow: s.flow as u8,
                available: s.available as u8,
            });
            Ok(())
        })
    }
}

impl BatchRecord for X86FieldSummary {
    fn visit(
        p: e::Profile,
        bytes: &[u8],
        at: &mut e::Checkpoint,
        last: bool,
        limit: usize,
        mut emit: impl FnMut(Self),
    ) -> e::Result<usize> {
        if p.target != e::Target::X86 {
            return Err(e::Error::Unsupported);
        }
        let reader = e::x86::CompactDecoder::new(p)?;
        e::visit_compact(&reader, bytes, at, last, limit, |origin, view| {
            let f = view.fields();
            let d = f.displacement.unwrap_or_default();
            let m = f.immediate.unwrap_or_default();
            let m2 = f.immediate2.unwrap_or_default();
            let s = view.summary(origin.position);
            emit(Self {
                size: size_of::<Self>() as u32,
                code: s.code,
                position: s.position,
                ip: s.ip,
                modifiers: view.modifiers(),
                len: s.len as u8,
                advance: s.advance as u8,
                flow: s.flow as u8,
                available: s.available as u8,
                prefix_len: f.prefixes.len,
                opcode_offset: f.opcode.offset,
                opcode_len: f.opcode.len,
                modrm: f.modrm.unwrap_or(255),
                sib: f.sib.unwrap_or(255),
                displacement: d.offset,
                displacement_len: d.len,
                immediate: m.offset,
                immediate_len: m.len,
                immediate2: m2.offset,
                immediate2_len: m2.len,
            });
            Ok(())
        })
    }
}

impl BatchRecord for Instruction {
    fn visit(
        p: e::Profile,
        bytes: &[u8],
        at: &mut e::Checkpoint,
        last: bool,
        limit: usize,
        mut emit: impl FnMut(Self),
    ) -> e::Result<usize> {
        e::visit(p, bytes, at, last, limit, |i| {
            emit(Self::export(i.edit(), i.origin().into())?);
            Ok(())
        })
    }
}

#[allow(clippy::too_many_arguments)]
unsafe fn batch<T: BatchRecord>(
    profile: Profile,
    bytes: *const u8,
    len: usize,
    last: u8,
    cursor: *mut Cursor,
    out: *mut T,
    stride: usize,
    capacity: usize,
    written: *mut usize,
    needed: *mut usize,
) -> i32 {
    if cursor.is_null()
        || needed.is_null()
        || written.is_null()
        || (capacity != 0 && out.is_null())
        || (len != 0 && bytes.is_null())
        || stride != size_of::<T>()
        || capacity > isize::MAX as usize / size_of::<T>()
    {
        return 15;
    }
    guard(|| unsafe {
        written.write(0);
        needed.write(0);
        let c = cursor.read();
        let mut at = e::Checkpoint {
            ip: c.ip,
            position: c.position,
            state: e::State { a: c.a, b: c.b },
        };
        let mut count = 0;
        let result = T::visit(
            profile.try_into()?,
            input(bytes, len)?,
            &mut at,
            last != 0,
            capacity,
            |i| {
                out.add(count).write(i);
                count += 1;
            },
        );
        cursor.write(at.into());
        written.write(count);
        match result {
            Err(e::Error::NeedMore(n)) => {
                needed.write(n);
                Ok(1)
            }
            Err(e) => Err(e),
            Ok(0) if capacity != 0 => Ok(16),
            Ok(_) => Ok(0),
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_batch(
    profile: Profile,
    bytes: *const u8,
    len: usize,
    last: u8,
    cursor: *mut Cursor,
    out: *mut Instruction,
    stride: usize,
    capacity: usize,
    written: *mut usize,
    needed: *mut usize,
) -> i32 {
    unsafe {
        batch(
            profile, bytes, len, last, cursor, out, stride, capacity, written, needed,
        )
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_scan(
    profile: Profile,
    bytes: *const u8,
    len: usize,
    last: u8,
    cursor: *mut Cursor,
    out: *mut Summary,
    stride: usize,
    capacity: usize,
    written: *mut usize,
    needed: *mut usize,
) -> i32 {
    unsafe {
        batch(
            profile, bytes, len, last, cursor, out, stride, capacity, written, needed,
        )
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_scan_fields(
    profile: Profile,
    bytes: *const u8,
    len: usize,
    last: u8,
    cursor: *mut Cursor,
    out: *mut X86FieldSummary,
    stride: usize,
    capacity: usize,
    written: *mut usize,
    needed: *mut usize,
) -> i32 {
    unsafe {
        batch(
            profile, bytes, len, last, cursor, out, stride, capacity, written, needed,
        )
    }
}

/// The x86 length scan of `CompactDecoder::scan_lengths`: one length per
/// instruction into `lengths`, with the cursor, partial-result and status
/// rules of `va_scan`. A failure after some lengths reports them and the
/// error at once, as `va_scan` does.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_scan_lengths(
    profile: Profile,
    bytes: *const u8,
    len: usize,
    last: u8,
    cursor: *mut Cursor,
    lengths: *mut u8,
    capacity: usize,
    written: *mut usize,
    needed: *mut usize,
) -> i32 {
    if cursor.is_null()
        || needed.is_null()
        || written.is_null()
        || (capacity != 0 && lengths.is_null())
        || (len != 0 && bytes.is_null())
        || capacity > isize::MAX as usize
    {
        return 15;
    }
    guard(|| unsafe {
        written.write(0);
        needed.write(0);
        let p = e::Profile::try_from(profile)?;
        if p.target != e::Target::X86 {
            return Err(e::Error::Unsupported);
        }
        let decoder = e::x86::CompactDecoder::new(p)?;
        let bytes = input(bytes, len)?;
        let out = output(lengths, capacity)?;
        let last = last != 0;
        if capacity != 0 && bytes.is_empty() && !last {
            needed.write(1);
            return Ok(1);
        }
        let (mut position, mut count, mut result) = (0, 0, Ok(()));
        while count < out.len() {
            match decoder.scan_lengths(bytes, &mut position, last, &mut out[count..]) {
                Ok(0) => break,
                Ok(n) => count += n,
                Err(error) => {
                    result = Err(error);
                    break;
                }
            }
        }
        // As in `va_scan`, the first instruction whose end passes the
        // largest position fails with `VA_OVERFLOW`.
        let c = cursor.read();
        let room = usize::MAX - c.position;
        if position > room {
            let (mut fit, mut span) = (0, 0);
            while span + usize::from(out[fit]) <= room {
                span += usize::from(out[fit]);
                fit += 1;
            }
            (count, position, result) = (fit, span, Err(e::Error::Overflow));
        }
        cursor.write(Cursor {
            ip: p.next_ip(c.ip, position as u64),
            position: c.position + position,
            ..c
        });
        written.write(count);
        match result {
            Err(e::Error::NeedMore(n)) => {
                needed.write(n);
                Ok(1)
            }
            Err(error) => Err(error),
            Ok(()) if count == 0 && capacity != 0 => Ok(16),
            Ok(()) => Ok(0),
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_diagnose(
    profile: Profile,
    bytes: *const u8,
    len: usize,
    last: u8,
    cursor: *const Cursor,
    evidence_len: *mut usize,
    needed: *mut usize,
) -> i32 {
    if cursor.is_null()
        || evidence_len.is_null()
        || needed.is_null()
        || (len != 0 && bytes.is_null())
        || len > isize::MAX as usize
    {
        return 15;
    }
    guard(|| unsafe {
        evidence_len.write(0);
        needed.write(0);
        let c = cursor.read();
        let at = e::Checkpoint {
            ip: c.ip,
            position: c.position,
            state: e::State { a: c.a, b: c.b },
        };
        let Some(d) = e::diagnose(profile.try_into()?, input(bytes, len)?, at, last != 0) else {
            return Ok(if len == 0 { 16 } else { 0 });
        };
        evidence_len.write(d.evidence.len());
        if let e::Error::NeedMore(n) = d.fault.error {
            needed.write(n);
        }
        Err(d.fault.error)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_seek(
    profile: Profile,
    bytes: *const u8,
    len: usize,
    last: u8,
    base: u64,
    position: usize,
    out: *mut Cursor,
    offset: *mut usize,
    needed: *mut usize,
) -> i32 {
    if out.is_null() || offset.is_null() || needed.is_null() || (len != 0 && bytes.is_null()) {
        return 15;
    }
    guard(|| unsafe {
        offset.write(0);
        needed.write(0);
        let input = input(bytes, len)?;
        match e::checkpoint_at(profile.try_into()?, input, base, position, last != 0) {
            Ok(at) => {
                out.write(at.into());
                offset.write(position);
                Ok(0)
            }
            Err(failure) => {
                offset.write(failure.at.position);
                if let e::Error::NeedMore(n) = failure.error {
                    needed.write(n);
                }
                Err(failure.error)
            }
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_step(
    profile: Profile,
    bytes: *const u8,
    len: usize,
    last: u8,
    cursor: *mut Cursor,
    out: *mut Instruction,
    needed: *mut usize,
) -> i32 {
    if out.is_null() || unsafe { (*out).size } as usize != size_of::<Instruction>() {
        return 15;
    }
    let mut count = 0;
    unsafe {
        va_batch(
            profile,
            bytes,
            len,
            last,
            cursor,
            out,
            size_of::<Instruction>(),
            1,
            &mut count,
            needed,
        )
    }
}
// The C caller may pass uninitialized storage, and a capacity failure
// must leave every byte untouched. Stage short results once. Variable
// payloads can exceed the inline buffer, so keep the full sizing protocol
// for those and expose only the required prefix of the caller's storage.
unsafe fn staged_output<const N: usize>(
    out: *mut u8,
    cap: usize,
    needed: *mut usize,
    emit: impl Fn(&mut [u8]) -> e::Result<usize>,
) -> e::Result<i32> {
    let mut local = [0; N];
    let (n, ready) = match emit(&mut local) {
        Ok(n) => (n, true),
        Err(e::Error::Capacity(n)) => (n, false),
        Err(error) => return Err(error),
    };
    unsafe { needed.write(n) };
    if cap < n {
        return Ok(8);
    }
    let destination = unsafe { output(out, n)? };
    if ready {
        destination.copy_from_slice(&local[..n]);
    } else {
        emit(destination)?;
    }
    Ok(0)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_format(
    view: *const Instruction,
    syntax: u32,
    out: *mut u8,
    cap: usize,
    needed: *mut usize,
) -> i32 {
    if view.is_null()
        || needed.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        needed.write(0);
        let i = (*view).printable()?;
        let Some(s) = render::syntax(syntax) else {
            return Ok(15);
        };
        staged_output::<128>(out, cap, needed, |dst| {
            e::format_into(&i, s, dst).map(str::len)
        })
    })
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_encode(
    view: *const Instruction,
    ip: u64,
    out: *mut u8,
    cap: usize,
    needed: *mut usize,
) -> i32 {
    if view.is_null()
        || needed.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        needed.write(0);
        let i = (*view).import()?;
        staged_output::<32>(out, cap, needed, |dst| e::encode(&i, ip, dst))
    })
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_exact(view: *const Instruction, out: *mut Instruction) -> i32 {
    if view.is_null()
        || out.is_null()
        || view.addr().abs_diff(out.addr()) < size_of::<Instruction>()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
        || unsafe { (*out).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        // Use the edited fields, not the original bytes or cached effects.
        let i = (*view).import()?;
        let checked = match i.profile.target {
            e::Target::Arm => e::arm::exact(&i)?,
            e::Target::Mips => {
                let state = e::State {
                    a: (*view).origin.a,
                    b: (*view).origin.b,
                };
                if i.profile.options & e::mips::MIPS16 != 0 {
                    e::mips::mips16::checked(&i, state)?.0
                } else if i.profile.options & e::mips::MICROMIPS != 0 {
                    e::mips::micro::from_code(i.profile, i.ip, i.code, i.operands())?
                } else {
                    e::mips::standard_from_code(i.profile, i.ip, i.code, i.operands())?
                }
            }
            e::Target::Power => power_exact(&i)?,
            e::Target::Evm => e::evm::exact(&i)?,
            e::Target::Lua => e::lua::exact(&i)?,
            e::Target::CPython => e::cpython::exact(&i)?,
            e::Target::Wasm => e::wasm::exact(&i)?,
            e::Target::Cil => e::cil::exact(&i)?,
            e::Target::Riscv => e::riscv::exact(&i)?,
            e::Target::X86 => {
                let args = i.operands();
                // A C array with a hole must not silently lose later arguments.
                if i.operands[args.len()..]
                    .iter()
                    .any(|o| *o != e::Operand::None)
                {
                    return Err(e::Error::Operand);
                }
                e::x86::exact(&i, args)?
            }
            _ => return Err(e::Error::Unsupported),
        };
        let origin = if checked.profile.target == e::Target::Arm && checked.profile.mode == 16 {
            let state = e::arm::predicate_state(&checked);
            Cursor {
                ip: checked.ip,
                a: state.a,
                b: state.b,
                ..Cursor::default()
            }
        } else {
            Cursor {
                ip: checked.ip,
                ..Cursor::default()
            }
        };
        out.write(Instruction::export(checked, origin)?);
        Ok(0)
    })
}

impl Item {
    unsafe fn statement(&self) -> Result<e::Statement<'_>, i32> {
        let label = e::Label(self.label);
        Ok(match self.kind {
            0 | 1 => {
                if self.instruction.is_null() {
                    return Err(15);
                }
                if unsafe { (*self.instruction).size } as usize != size_of::<Instruction>() {
                    return Err(status(e::Error::Invalid));
                }
                let i = unsafe { (*self.instruction).import() }.map_err(status)?;
                if self.kind == 0 {
                    e::Statement::Instruction(i)
                } else {
                    e::Statement::Reference(i, self.operand as usize, label)
                }
            }
            2 => e::Statement::Bind(label),
            3 => e::Statement::Data(unsafe { input(self.data, self.len) }.map_err(status)?),
            4 => e::Statement::Align {
                alignment: self.alignment,
                fill: self.fill,
            },
            _ => return Err(15),
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_check_item(profile: Profile, item: *const Item) -> i32 {
    let Some(item) = (unsafe { item.as_ref() }) else {
        return 15;
    };
    guard(|| {
        let profile: e::Profile = profile.try_into()?;
        let s = match unsafe { item.statement() } {
            Ok(s) => s,
            Err(rc) => return Ok(rc),
        };
        // One caller-owned slot exercises precisely the Rust insertion rules.
        let mut slot = [e::Statement::Data(&[])];
        match profile.target {
            e::Target::X86 => e::x86::Assembler::with_storage(profile, &mut slot)?.push(s),
            e::Target::Arm => e::arm::Assembler::with_storage(profile, &mut slot)?.push(s),
            e::Target::Mips => e::mips::Assembler::with_storage(profile, &mut slot)?.push(s),
            e::Target::Power => e::power::Assembler::with_storage(profile, &mut slot)?.push(s),
            e::Target::Evm => e::evm::Assembler::with_storage(profile, &mut slot)?.push(s),
            e::Target::Lua => e::lua::Assembler::with_storage(profile, &mut slot)?.push(s),
            e::Target::CPython => e::cpython::Assembler::with_storage(profile, &mut slot)?.push(s),
            e::Target::Wasm => e::wasm::Assembler::with_storage(profile, &mut slot)?.push(s),
            e::Target::Cil => e::cil::Assembler::with_storage(profile, &mut slot)?.push(s),
            e::Target::Riscv => e::riscv::Assembler::with_storage(profile, &mut slot)?.push(s),
            _ => return Err(e::Error::Unsupported),
        }
        .map_err(|err| err.reason)?;
        Ok(0)
    })
}
#[repr(C)]
pub struct A64Veneer {
    return_ip: u64,
    gpr_written: u32,
    scratch: u8,
    guard_words: u8,
    address_words: u8,
    btype: u8,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_a64_veneer_info(
    view: *const Instruction,
    ip: u64,
    expansion: u32,
    out: *mut A64Veneer,
) -> i32 {
    if view.is_null() || out.is_null() {
        return 15;
    }
    guard(|| unsafe {
        let kind = match expansion {
            7 => e::Expansion::A64PageIp0,
            8 => e::Expansion::A64PageIp1,
            9 => e::Expansion::A64WideIp0,
            10 => e::Expansion::A64WideIp1,
            _ => return Err(e::Error::Operand),
        };
        let info = e::a64_veneer_info(&(*view).import()?, ip, kind)?;
        out.write(A64Veneer {
            return_ip: info.return_ip.unwrap_or(0),
            gpr_written: info.gpr_written,
            scratch: info.scratch,
            guard_words: info.guard_words,
            address_words: info.address_words,
            btype: info.btype,
        });
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_layout(
    blocks: *const Block,
    count: usize,
    map: *mut Mapping,
    map_cap: usize,
    out: *mut u8,
    cap: usize,
    result: *mut Output,
) -> i32 {
    unsafe {
        va_layout_ex(
            blocks,
            count,
            map,
            map_cap,
            out,
            cap,
            result,
            ptr::null_mut(),
        )
    }
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_layout_ex(
    blocks: *const Block,
    count: usize,
    map: *mut Mapping,
    map_cap: usize,
    out: *mut u8,
    cap: usize,
    result: *mut Output,
    options: *mut Options,
) -> i32 {
    unsafe {
        va_layout_pairs(
            blocks,
            count,
            map,
            map_cap,
            out,
            cap,
            result,
            options,
            ptr::null(),
            0,
        )
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_layout_pairs(
    blocks: *const Block,
    count: usize,
    map: *mut Mapping,
    map_cap: usize,
    out: *mut u8,
    cap: usize,
    result: *mut Output,
    options: *mut Options,
    pairs: *const PagePair,
    pair_count: usize,
) -> i32 {
    unsafe {
        layout(
            Source::Items(blocks, count),
            map,
            map_cap,
            out,
            cap,
            result,
            options,
            pairs,
            pair_count,
        )
    }
}

/// One source stream of `va_relocate`: its bytes, original IP and new base.
#[repr(C)]
pub struct CodeBlock {
    profile: Profile,
    bytes: *const u8,
    len: usize,
    ip: u64,
    base: u64,
}

/// Decode each stream and lay it out at its new base in one call, as
/// `relocate_owned_with_pairs` with the records of `va_layout_pairs`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_relocate(
    blocks: *const CodeBlock,
    count: usize,
    map: *mut Mapping,
    map_cap: usize,
    out: *mut u8,
    cap: usize,
    result: *mut Output,
    options: *mut Options,
    pairs: *const PagePair,
    pair_count: usize,
) -> i32 {
    unsafe {
        layout(
            Source::Streams(blocks, count),
            map,
            map_cap,
            out,
            cap,
            result,
            options,
            pairs,
            pair_count,
        )
    }
}

/// Layout input: caller items, or byte streams decoded by `CodeBlock::decode_in`.
#[derive(Clone, Copy)]
enum Source {
    Items(*const Block, usize),
    Streams(*const CodeBlock, usize),
}

/// Decode one stream into the tail of `statements`. Failures count the
/// decoded instructions of all earlier streams.
unsafe fn decode_stream<'a>(
    s: &'a CodeBlock,
    statements: &mut Vec<e::Statement<'a>>,
) -> Result<usize, e::Failure> {
    let fail = |start: usize, reason| e::Failure {
        statement: start,
        reason,
    };
    let start = statements.len();
    let stream = e::CodeBlock {
        profile: s.profile.try_into().map_err(|r| fail(start, r))?,
        bytes: unsafe { input(s.bytes, s.len) }.map_err(|r| fail(start, r))?,
        ip: s.ip,
        base: s.base,
    };
    // A64 words give the exact count. For x86 start small: a short slot
    // array reports the exact count, so memory never exceeds the result.
    let mut slots = if matches!(stream.profile.target, e::Target::Arm | e::Target::Lua) {
        s.len / 4 + 1
    } else {
        (s.len / 2 + 1).min(4096)
    };
    loop {
        statements.truncate(start);
        statements
            .try_reserve_exact(slots)
            .map_err(|_| fail(start, e::Error::Scratch(slots)))?;
        statements.resize(start + slots, e::Statement::Bind(e::Label(0)));
        match stream.decode_in(&mut statements[start..]) {
            Ok(block) => {
                let n = block.statements.len();
                statements.truncate(start + n);
                return Ok(n);
            }
            Err(e::Failure {
                reason: e::Error::Scratch(n),
                ..
            }) if n > slots => slots = n,
            Err(f) => {
                statements.truncate(start);
                return Err(fail(start + f.statement, f.reason));
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
unsafe fn layout(
    source: Source,
    map: *mut Mapping,
    map_cap: usize,
    out: *mut u8,
    cap: usize,
    result: *mut Output,
    options: *mut Options,
    pairs: *const PagePair,
    pair_count: usize,
) -> i32 {
    if result.is_null()
        || (!options.is_null() && unsafe { (*options).size } as usize != size_of::<Options>())
    {
        return 15;
    }
    guard(|| unsafe {
        result.write(Output::default());
        let mut symbols = Vec::new();
        let mut policy = e::BranchPolicy::Widen;
        if let Some(extra) = options.as_mut() {
            extra.record_count = 0;
            policy = match extra.branches {
                0 => e::BranchPolicy::Exact,
                1 => e::BranchPolicy::Widen,
                2 => e::BranchPolicy::Direct,
                3 => e::BranchPolicy::Indirect,
                4 => e::BranchPolicy::Relax,
                5 => e::BranchPolicy::RelaxDirect,
                6 => e::BranchPolicy::RelaxIndirect,
                7 => e::BranchPolicy::A64VeneerIp0,
                8 => e::BranchPolicy::A64VeneerIp1,
                9 => e::BranchPolicy::A64BtiIp0,
                10 => e::BranchPolicy::A64BtiIp1,
                _ => return Ok(15),
            };
            for s in input(extra.symbols, extra.symbol_count)? {
                symbols.push(e::Symbol {
                    label: e::Label(s.label),
                    address: s.address,
                })
            }
        }
        let opts = e::Options {
            symbols: &symbols,
            branches: policy,
        };
        // Statements in block order and each block's base and range.
        let mut statements = Vec::new();
        let mut ranges = Vec::new();
        let total = match source {
            Source::Items(blocks, count) => {
                let blocks = input(blocks, count)?;
                let total = blocks
                    .iter()
                    .try_fold(0usize, |v, b| v.checked_add(b.count))
                    .ok_or(e::Error::Overflow)?;
                let mut start = 0;
                for b in blocks {
                    ranges.push((b.base, start..start + b.count));
                    start += b.count;
                }
                total
            }
            Source::Streams(streams, count) => {
                for s in input(streams, count)? {
                    let start = statements.len();
                    if let Err(f) = decode_stream(s, &mut statements) {
                        (*result).statement = f.statement;
                        return Err(f.reason);
                    }
                    ranges.push((s.base, start..statements.len()));
                }
                statements.len()
            }
        };
        (*result).mappings = total;
        if total > map_cap {
            return Ok(9);
        }
        if total != 0 && map.is_null() {
            return Ok(15);
        }
        let associations = input(pairs, pair_count)?;
        let mut pairs = Vec::new();
        pairs
            .try_reserve_exact(pair_count)
            .map_err(|_| e::Error::Scratch(pair_count))?;
        for p in associations {
            let target = match p.kind {
                0 if p.address == 0 => e::PageTarget::Label(e::Label(p.label)),
                1 if p.label == 0 => e::PageTarget::Absolute(p.address),
                2 if p.label == 0 => e::PageTarget::Source(p.address),
                _ => {
                    (*result).statement = p.statement;
                    return Err(e::Error::Operand);
                }
            };
            pairs.push(e::PagePair {
                statement: p.statement,
                target,
                addend: p.addend,
            });
        }
        if let Source::Items(blocks, count) = source {
            statements
                .try_reserve_exact(total)
                .map_err(|_| e::Error::Scratch(total))?;
            for b in input(blocks, count)? {
                for item in input(b.items, b.count)? {
                    (*result).statement = statements.len();
                    match item.statement() {
                        Ok(s) => statements.push(s),
                        Err(rc) => return Ok(rc),
                    }
                }
            }
        }
        let groups: Vec<_> = ranges
            .into_iter()
            .map(|(base, range)| e::Block {
                base,
                statements: &statements[range],
            })
            .collect();
        let mut mappings = vec![e::Mapping::default(); total];
        let n = match e::assemble_with_pairs(&groups, &mut mappings, &mut [], opts, &pairs) {
            Err(e::Failure {
                reason: e::Error::Capacity(n),
                ..
            }) => n,
            Err(err) => {
                (*result).statement = err.statement;
                return Err(err.reason);
            }
            Ok(n) => n,
        };
        (*result).size = n;
        (*result).statement = 0;
        if let Some(extra) = options.as_mut() {
            // A small request can have gigabytes of alignment padding. Sizing
            // must not allocate or touch those bytes.
            extra.record_count = e::layout_record_count(&groups, &mappings)?;
            if n > cap || extra.record_count > extra.record_capacity {
                return Ok(8);
            }
            if (extra.record_count != 0 && extra.records.is_null()) || (n != 0 && out.is_null()) {
                return Ok(15);
            }
            // Metadata inspection needs the final encoding. Stage it so querying
            // sizes cannot modify a caller's output on a short record buffer.
            let mut staged = Vec::new();
            staged
                .try_reserve_exact(n)
                .map_err(|_| e::Error::Scratch(n))?;
            staged.resize(n, 0u8);
            if let Err(err) =
                e::assemble_with_pairs(&groups, &mut mappings, &mut staged, opts, &pairs)
            {
                (*result).statement = err.statement;
                return Err(err.reason);
            }
            let mut records = Vec::new();
            records
                .try_reserve_exact(extra.record_count)
                .map_err(|_| e::Error::Scratch(extra.record_count))?;
            if let Err(err) =
                e::visit_layout_with_pairs(&groups, &mappings, &staged, opts, &pairs, |r| {
                    records.push(Record::from_record(r, &mappings))
                })
            {
                (*result).statement = err.statement;
                return Err(err.reason);
            }
            if records.len() != extra.record_count {
                return Err(e::Error::Context);
            }
            if n != 0 {
                ptr::copy_nonoverlapping(staged.as_ptr(), out, n)
            }
            for (k, record) in records.into_iter().enumerate() {
                extra.records.add(k).write(record)
            }
        } else {
            if n > cap {
                return Ok(8);
            }
            if let Err(err) =
                e::assemble_with_pairs(&groups, &mut mappings, output(out, n)?, opts, &pairs)
            {
                (*result).statement = err.statement;
                return Err(err.reason);
            }
        }
        for (k, m) in mappings.iter().enumerate() {
            let (source_ip, source_len) = m.source.unwrap_or_default();
            map.add(k).write(Mapping {
                ip: m.ip,
                source_ip,
                source_len,
                block: m.block,
                index: m.index,
                offset: m.offset,
                len: m.len,
                label: m.label.map_or(0, |l| l.0),
                has_label: m.label.is_some() as u8,
                widened: m.widened as u8,
                group_len: m.group_len,
                group_index: m.group_index,
            })
        }
        Ok(0)
    })
}

impl Mapping {
    fn import(&self) -> e::Mapping {
        e::Mapping {
            block: self.block,
            index: self.index,
            ip: self.ip,
            offset: self.offset,
            len: self.len,
            source: (self.source_len != 0).then_some((self.source_ip, self.source_len)),
            label: (self.has_label != 0).then_some(e::Label(self.label)),
            widened: self.widened != 0,
            group_len: self.group_len,
            group_index: self.group_index,
            ..e::Mapping::default()
        }
    }
}

unsafe fn mappings(map: *const Mapping, count: usize) -> e::Result<Vec<e::Mapping>> {
    let rows = unsafe { input(map, count)? };
    let mut out = Vec::new();
    out.try_reserve_exact(rows.len())
        .map_err(|_| e::Error::Scratch(rows.len()))?;
    out.extend(rows.iter().map(Mapping::import));
    Ok(out)
}

/// Translate a code-relative boundary of a linear source block through the
/// mappings of a layout. Interior offsets return `VA_CONTEXT`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_map_offset(
    map: *const Mapping,
    count: usize,
    block: usize,
    old_base: u64,
    new_base: u64,
    offset: u64,
    out: *mut u64,
) -> i32 {
    if out.is_null() || (count != 0 && map.is_null()) {
        return 15;
    }
    guard(|| unsafe {
        let rows = mappings(map, count)?;
        out.write(e::map_offset(&rows, block, old_base, new_base, offset)?);
        Ok(0)
    })
}

/// The same for one relocated source stream, following the profile's IP
/// wrap. The block must contain exactly the stream's decoded instructions.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_stream_map_offset(
    profile: Profile,
    bytes: *const u8,
    len: usize,
    ip: u64,
    base: u64,
    map: *const Mapping,
    count: usize,
    block: usize,
    offset: u64,
    out: *mut u64,
) -> i32 {
    if out.is_null() || (count != 0 && map.is_null()) || (len != 0 && bytes.is_null()) {
        return 15;
    }
    guard(|| unsafe {
        let stream = e::CodeBlock {
            profile: profile.try_into()?,
            bytes: input(bytes, len)?,
            ip,
            base,
        };
        let rows = mappings(map, count)?;
        out.write(stream.map_offset(&rows, block, offset)?);
        Ok(0)
    })
}

#[cfg(test)]
mod staged_tests {
    use super::*;

    #[test]
    fn active_results_commit_only_on_success() {
        let mut switch = vec![0x45, 80, 0, 0, 0];
        switch.resize(5 + 80 * 4, 0);
        for (profile, data) in [
            (e::x86::DEFAULT, &[0x48, 0x01, 0xd8][..]),
            (e::arm::A64, &[0x1f, 0x20, 0x03, 0xd5]),
            (e::cil::DEFAULT, &switch),
        ] {
            let (i, _) = e::step(profile, data, 0, e::State::default(), true).unwrap();
            let view = Instruction::export(i, Cursor::default()).unwrap();
            let mut text = [0; 4096];
            let line = e::format_into(&i, e::Syntax::Default, &mut text).unwrap();
            for (print, expected) in [(true, line.as_bytes()), (false, data)] {
                let call = |out, cap, n: &mut usize| unsafe {
                    if print {
                        va_format(&view, 0, out, cap, n)
                    } else {
                        va_encode(&view, 0, out, cap, n)
                    }
                };
                let len = expected.len();
                let mut n = 0;
                let mut out = vec![0xcc; len + 8];
                assert_eq!(call(ptr::null_mut(), 0, &mut n), 8);
                assert_eq!(n, len);
                assert_eq!(call(out.as_mut_ptr(), len - 1, &mut n), 8);
                assert_eq!(n, len);
                assert!(out.iter().all(|&b| b == 0xcc));
                for cap in [len, len + 8] {
                    assert_eq!(call(out.as_mut_ptr(), cap, &mut n), 0);
                    assert_eq!(n, len);
                    assert_eq!(&out[..n], expected);
                    assert_eq!(&out[n..], &[0xcc; 8]);
                }
            }
        }
    }

    #[test]
    fn exact_inline_limit_and_first_spill() {
        for len in [0, 7, 8, 9] {
            let calls = std::cell::Cell::new(0);
            let mut dst = [0xcc; 12];
            let mut size = usize::MAX;
            let status = unsafe {
                staged_output::<8>(dst.as_mut_ptr(), dst.len(), &mut size, |buffer| {
                    calls.set(calls.get() + 1);
                    buffer
                        .get_mut(..len)
                        .ok_or(e::Error::Capacity(len))?
                        .fill(8);
                    Ok(len)
                })
            };
            assert_eq!(status, Ok(0));
            assert_eq!(calls.get(), if len > 8 { 2 } else { 1 });
            assert_eq!(size, len);
            assert!(dst[..size].iter().all(|&b| b == 8));
            assert!(dst[size..].iter().all(|&b| b == 0xcc));
        }
    }
}
