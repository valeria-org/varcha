//! Profile-aware validation. Persistent indices address borrowed sections or
//! normalized declarations in scratch. One expression stack is live at a time.
use super::*;
mod gc_types;
mod types;
use super::super::reference::{ANY, ARRAY, EQ, EXTERN, FUNC, I31, NOEXTERN, NOFUNC, NONE, STRUCT};
use types::{Types, needs_init, nonnull, reference};
const ANYREF: Ty = 0x6e;
const EQREF: Ty = 0x6d;
const I31REF: Ty = 0x6c;
const STRUCTREF: Ty = 0x6b;
const ARRAYREF: Ty = 0x6a;
const NULLREF: Ty = 0x71;
const EXN: Ty = exception::EXN as Ty;
const EXNREF: Ty = exception::EXNREF as Ty;
const NOEXN: Ty = exception::NOEXN as Ty;
const NULLEXNREF: Ty = exception::NULLEXNREF as Ty;
const NULLFUNC: Ty = 0x73;
const NULLEXTERN: Ty = 0x72;
pub(crate) mod stack;
use stack::check_function;

/// An error in a parsed module. Section and function indices use the binary IDs
/// and zero-based code-section ordinals (excluding imports), respectively.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Diagnostic {
    /// Validation or framing error class.
    pub error: Error,
    /// Byte offset in the module, or in the supplied expression when replacing.
    pub offset: usize,
    /// Binary section ID where the error was reported.
    pub section: u8,
    /// Zero-based defined function ordinal when inside a code body.
    pub function: Option<u32>,
    /// Whether `offset` is relative to a caller-supplied replacement slice.
    pub replacement: bool,
}

impl Diagnostic {
    fn at(section: u8, offset: usize) -> Self {
        Self {
            error: Error::Invalid,
            offset,
            section,
            function: None,
            replacement: false,
        }
    }
    fn with(self, error: Error) -> Self {
        Self { error, ..self }
    }
}

impl core::fmt::Display for Diagnostic {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{} in section {}", self.error, self.section)?;
        if let Some(n) = self.function {
            write!(f, ", body {n}")?;
        }
        let source = if self.replacement {
            "replacement"
        } else {
            "module"
        };
        write!(f, " at {source} byte {}", self.offset)
    }
}
impl core::error::Error for Diagnostic {}

type Checked<T> = core::result::Result<T, Diagnostic>;

impl Module<'_> {
    /// Conservative byte bound for validate (pass zero) or replace_checked
    /// (pass the new expression length). Large data/custom payloads do not
    /// contribute. Alternatively retry on Scratch with a larger byte buffer.
    pub fn validation_scratch(&self, replacement_len: usize) -> Result<usize> {
        let mut persistent = Slots::new(self)?.len;
        let width = types::width(self.profile);
        let mut arity = 1usize;
        let mut temporary = 0usize;
        for s in self.sections() {
            let gc = self.profile.options & GC != 0;
            if gc && matches!(s.id, 4 | 6 | 9) {
                temporary = temporary.max(stack::constant_bound(s.payload.len())?);
            }
            if !matches!(s.id, 1..=3 | 6 | 7 | 9 | 10) {
                continue;
            }
            let mut r = reader(s.payload);
            // A malformed count needs no entries. Let validation report its
            // location instead of failing an otherwise unrelated size query.
            let Ok(count) = r.index() else { continue };
            let count = count as usize;
            if gc && s.id == 1 {
                // Recursive group counts need not equal flattened type counts.
                let bytes = ((r.b.len() - r.pos) / 2)
                    .checked_mul(4)
                    .ok_or(Error::Overflow)?;
                persistent = persistent.checked_add(bytes).ok_or(Error::Overflow)?;
                if let Ok(max) = gc_types::arity(&mut r, self.profile, count) {
                    arity = arity.max(max);
                }
                continue;
            }
            if s.id == 1 && self.profile != MVP {
                // In dead code even a single block can materialize all its
                // parameters. Count only complete, bounded signature vectors.
                let mut sigs = reader(&r.b[r.pos..]);
                for _ in 0..count {
                    let Ok(size) = signature_bound(&mut sigs, self.profile, None) else {
                        break;
                    };
                    arity = arity.max(size);
                }
            }
            if s.id == 10 {
                for n in 0..self.count {
                    let body = self.read_body(n, &mut r, s)?;
                    let groups = reader(body.locals).index()? as usize;
                    let stack =
                        stack::bound(self.profile, arity, body.expression, replacement_len)?;
                    let body_size = groups
                        .checked_mul(4 + width)
                        .and_then(|v| v.checked_add(stack))
                        .ok_or(Error::Overflow)?;
                    temporary = temporary.max(body_size);
                }
                continue;
            }
            // Limit vector counts by minimum entry sizes before estimating.
            let (min, slot) = match s.id {
                1 | 7 => (3, 4),
                2 => (4, 4.max(width)),
                3 => (1, 4),
                6 => (5, width),
                _ => (3, width),
            };
            let size = count
                .min((r.b.len() - r.pos) / min)
                .checked_mul(slot)
                .ok_or(Error::Overflow)?;
            if s.id == 7 {
                temporary = temporary.max(size);
            } else {
                persistent = persistent.checked_add(size).ok_or(Error::Overflow)?;
            }
        }
        persistent.checked_add(temporary).ok_or(Error::Overflow)
    }

    /// Check all sections, signatures, indices and expression types under the parsed profile.
    /// Scratch is measured in bytes and may be clobbered even on failure.
    /// Scratch(n) gives a lower bound needed to continue, not a final size.
    pub fn validate(&self, scratch: &mut [u8]) -> Checked<()> {
        self.check_module(None, None, scratch)
    }

    /// Validate the prospective whole module before writing a single byte.
    /// Can repair a type-invalid old body if the source framing is valid.
    /// Other sections are copied verbatim, including opaque custom data.
    #[cfg(feature = "encode")]
    pub fn replace_checked(
        &self,
        index: u32,
        expression: &[u8],
        scratch: &mut [u8],
        out: &mut [u8],
    ) -> Checked<usize> {
        let mut d = Diagnostic::at(10, self.code.map_or(0, |s| s.offset));
        d.function = Some(index);
        let body = self.body(index).map_err(|e| d.with(e))?;
        d.offset = body.offset;
        self.check_module(Some((index, expression)), None, scratch)?;
        self.write_expression(body, expression, out)
            .map_err(|e| d.with(e))
    }

    /// Replace the type-index vector of an existing tag section. Imports
    /// are unchanged. Recheck all users before writing. Allow up to four
    /// additional scratch bytes per new declaration over validation_scratch.
    /// A diagnostic in the replacement refers to its encoded payload offset.
    #[cfg(feature = "encode")]
    pub fn replace_tags_checked(
        &self,
        types: &[u32],
        scratch: &mut [u8],
        out: &mut [u8],
    ) -> Checked<usize> {
        let section = self
            .sections()
            .find(|s| s.id == 13)
            .ok_or_else(|| Diagnostic::at(13, 0).with(Error::Context))?;
        let d = Diagnostic::at(13, section.offset);
        let mut count_buf = [0; 5];
        let count = uleb32(types.len(), &mut count_buf).map_err(|e| d.with(e))?;
        self.check_module(None, Some(types), scratch)?;
        let mut tmp = [0; 5];
        let mut payload = count.len();
        for &idx in types {
            let width = uleb32(idx as usize, &mut tmp).map_err(|e| d.with(e))?.len();
            payload = payload
                .checked_add(1 + width)
                .ok_or_else(|| d.with(Error::Overflow))?;
        }
        let mut size_buf = [0; 5];
        let size = uleb32(payload, &mut size_buf).map_err(|e| d.with(e))?;
        let n = (self.bytes.len() - section.bytes.len())
            .checked_add(payload)
            .and_then(|n| n.checked_add(1 + size.len()))
            .ok_or_else(|| d.with(Error::Overflow))?;
        let out = out.get_mut(..n).ok_or_else(|| d.with(Error::Capacity(n)))?;
        let mut pos = 0;
        let mut emit = |bytes: &[u8]| {
            out[pos..pos + bytes.len()].copy_from_slice(bytes);
            pos += bytes.len();
        };
        emit(&self.bytes[..section.offset + 1]);
        emit(size);
        emit(count);
        for &idx in types {
            emit(&[0]);
            emit(uleb32(idx as usize, &mut tmp).map_err(|e| d.with(e))?);
        }
        emit(&self.bytes[section.offset + section.bytes.len()..]);
        Ok(n)
    }

    fn check_module(
        &self,
        edit: Option<(u32, &[u8])>,
        new_tags: Option<&[u32]>,
        scratch: &mut [u8],
    ) -> Checked<()> {
        let mut at = Diagnostic::at(0, 0);
        let mut slots = Slots::new(self).map_err(|e| at.with(e))?;
        let extra = new_tags
            .map_or(0, <[u32]>::len)
            .checked_mul(4)
            .ok_or_else(|| at.with(Error::Overflow))?;
        let bytes = slots
            .len
            .checked_add(extra)
            .ok_or_else(|| at.with(Error::Overflow))?;
        slots.len = bytes;
        slots.tag_bytes += extra;
        if bytes > scratch.len() {
            return Err(at.with(Error::Scratch(bytes)));
        }
        let mut env = Catalog::new(self.profile, slots);
        for s in self.sections() {
            at = Diagnostic::at(s.id, s.offset + s.bytes.len() - s.payload.len());
            if s.id == 13
                && let Some(types) = new_tags
            {
                at.replacement = true;
                let width = |n: u32| (32 - n.leading_zeros()).max(1).div_ceil(7) as usize;
                at.offset = width(types.len() as u32);
                for &ty in types {
                    env.add_tag_type(ty, scratch).map_err(|e| at.with(e))?;
                    at.offset = at
                        .offset
                        .checked_add(1 + width(ty))
                        .ok_or_else(|| at.with(Error::Overflow))?;
                }
                continue;
            }
            env.section(self, s, edit, scratch, &mut at)
                .map_err(|e| at.with(e))?;
        }
        if let Some((count, position)) = env.data_count
            && count != env.data_segments
        {
            return Err(position.with(Error::Context));
        }
        Ok(())
    }
}

const I32: Ty = 0x7f;
const I64: Ty = 0x7e;
const F32: Ty = 0x7d;
const F64: Ty = 0x7c;
const V128: Ty = 0x7b;
const FUNCREF: Ty = 0x70;
const EXTERNREF: Ty = 0x6f;
const EMPTY: u8 = 0x40;
// The type section has at least three bytes per entry within a u32 span.
// A valid function type index therefore always has its high bit clear.
const DECLARED: u32 = 1 << 31;
const MUTABLE: Ty = 0x80;

fn ref_type(r: &mut Read<'_>, profile: Profile) -> Result<Ty> {
    if profile == MVP {
        return if Ty::from(r.byte()?) == FUNCREF {
            Ok(FUNCREF)
        } else {
            Err(Error::Invalid)
        };
    }
    let ty = r.value(profile)?;
    if reference(ty) {
        Ok(ty)
    } else {
        Err(Error::Invalid)
    }
}

fn name_bytes<'a>(r: &mut Read<'a>) -> Result<&'a [u8]> {
    let size = r.index()? as usize;
    let bytes = r.take(size)?;
    core::str::from_utf8(bytes).map_err(|_| Error::Invalid)?;
    Ok(bytes)
}

fn global_type(r: &mut Read<'_>, profile: Profile) -> Result<Ty> {
    let ty = r.value(profile)?;
    match r.byte()? {
        0 => Ok(ty),
        1 => Ok(ty | MUTABLE),
        _ => Err(Error::Invalid),
    }
}

fn limits(r: &mut Read<'_>, profile: Profile, table: bool) -> Result<Ty> {
    let flags = r.byte()?;
    let shared = flags & 2 != 0;
    if flags & !7 != 0 || shared && (table || flags & 1 == 0) {
        return Err(Error::Invalid);
    }
    let wide = flags & 4 != 0;
    if wide && profile.options & MEMORY64 == 0 || shared && profile.options & THREADS == 0 {
        return Err(Error::Profile);
    }
    let bits = if wide { 64 } else { 32 };
    let min = r.leb(bits, false)?;
    let max = if flags & 1 != 0 {
        r.leb(bits, false)?
    } else {
        min
    };
    if min > max || !table && max > 1u64 << (bits - 16) {
        return Err(Error::Range);
    }
    Ok(if wide { I64 } else { I32 })
}

#[derive(Clone, Copy)]
struct Signature<'a> {
    params: Types<'a>,
    results: Types<'a>,
}

// Normalize two-byte exception references to private one-byte stack tags.
// Each compressed signature starts at the same offset as its wire form.
// Single-byte-only modules keep borrowing the type section directly.
fn signature_bound(
    r: &mut Read<'_>,
    profile: Profile,
    mut out: Option<&mut [u8]>,
) -> Result<usize> {
    let mut dst = r.pos;
    if r.byte()? != 0x60 {
        return Err(Error::Invalid);
    }
    if let Some(b) = out.as_mut() {
        b[dst] = 0x60;
    }
    dst += 1;
    let mut arity = 0;
    for _ in 0..2 {
        let start = r.pos;
        let count = r.index()? as usize;
        if let Some(b) = out.as_mut() {
            b[dst..dst + r.pos - start].copy_from_slice(&r.b[start..r.pos]);
        }
        dst += r.pos - start;
        arity = arity.max(count);
        for _ in 0..count {
            let ty = r.value(profile)?;
            if let Some(b) = out.as_mut() {
                b[dst] = ty as u8;
            }
            dst += 1;
        }
    }
    Ok(arity)
}

fn signature<'a>(r: &mut Read<'a>, check: Option<Profile>) -> Result<Signature<'a>> {
    if r.byte()? != 0x60 {
        return Err(Error::Invalid);
    }
    let n = r.index()? as usize;
    let params = r.take(n)?;
    let n = r.index()? as usize;
    if check == Some(MVP) && n > 1 {
        return Err(Error::Profile);
    }
    let results = r.take(n)?;
    if let Some(p) = check
        && !params.iter().chain(results).all(|&v| value_type(v, p))
    {
        return Err(Error::Invalid);
    }
    Ok(Signature {
        params: Types::Plain(params),
        results: Types::Plain(results),
    })
}

// Reserve independent table and memory spaces before mixed imports. Each
// import is at least four bytes and can contribute at most one entry to either
// space. Payload sizes bound even malformed counts without scanning names.
#[derive(Clone, Copy, Default)]
struct Slots {
    tables: usize,
    memories: usize,
    tag_bytes: usize,
    normalized: usize,
    dictionary: usize,
    len: usize,
}
impl Slots {
    fn new(module: &Module<'_>) -> Result<Self> {
        let mut slots = Self::default();
        let eh = module.profile.options & EXCEPTIONS != 0;
        for section in module
            .sections()
            .filter(|s| matches!(s.id, 1 | 2 | 4 | 5 | 13))
        {
            if section.id == 1 {
                if module.profile.options & FUNCTION_REFERENCES != 0 {
                    let gc = module.profile.options & GC != 0;
                    slots.normalized = section
                        .payload
                        .len()
                        .checked_mul(if gc { 16 } else { 8 })
                        .ok_or(Error::Overflow)?;
                    let mut r = reader(section.payload);
                    if let Ok(n) = r.index() {
                        slots.dictionary = (n as usize)
                            .min((r.b.len() - r.pos) / if gc { 2 } else { 3 })
                            .checked_mul(8)
                            .ok_or(Error::Overflow)?;
                    }
                } else if eh && section.payload.iter().any(|b| matches!(b, 0x63 | 0x64)) {
                    slots.normalized = section.payload.len();
                }
                continue;
            }
            let mut r = reader(section.payload);
            let Ok(n) = r.index() else { continue };
            let min = match section.id {
                2 => 4,
                4 => 3,
                _ => 2,
            };
            let count = (n as usize).min((r.b.len() - r.pos) / min);
            if matches!(section.id, 2 | 4) {
                slots.tables = slots.tables.checked_add(count).ok_or(Error::Overflow)?;
            }
            if matches!(section.id, 2 | 5) {
                slots.memories = slots.memories.checked_add(count).ok_or(Error::Overflow)?;
            }
            if eh && matches!(section.id, 2 | 13) {
                let bytes = count.checked_mul(4).ok_or(Error::Overflow)?;
                slots.tag_bytes = slots.tag_bytes.checked_add(bytes).ok_or(Error::Overflow)?;
            }
        }
        if module.profile == MVP {
            slots.tables = slots.tables.min(1);
        }
        if module.profile.options & MULTI_MEMORY == 0 {
            slots.memories = slots.memories.min(1);
        }
        slots.tables = slots
            .tables
            .checked_mul(types::width(module.profile))
            .ok_or(Error::Overflow)?;
        slots.len = slots
            .tables
            .checked_add(slots.memories)
            .and_then(|n| n.checked_add(slots.tag_bytes))
            .and_then(|n| n.checked_add(slots.normalized))
            .and_then(|n| n.checked_add(slots.dictionary))
            .ok_or(Error::Overflow)?;
        Ok(slots)
    }
}

// Table and memory slots precede four bytes per type offset and function
// type index, then one tag per element type. Globals grow from the other end.
// The unoccupied middle is shared by the export sort and individual bodies.
struct Catalog<'a> {
    profile: Profile,
    slots: Slots,
    type_data: &'a [u8],
    types: usize,
    functions: usize,
    globals: usize,
    imported_funcs: usize,
    imported_globals: usize,
    tables: usize,
    memories: usize,
    tags: usize,
    elements: usize,
    data_count: Option<(u32, Diagnostic)>,
    data_segments: u32,
}

struct Context<'a> {
    profile: Profile,
    type_data: &'a [u8],
    types: &'a [[u8; 4]],
    functions: &'a [[u8; 4]],
    globals: &'a [u8],
    tables: &'a [u8],
    memories: &'a [u8],
    tags: &'a [[u8; 4]],
    elements: &'a [u8],
    data: u32,
}

impl<'a> Context<'a> {
    fn resolve(&self, ty: Ty) -> Result<Ty> {
        if let Some(n) = reference::index(ty) {
            let encoded = self.types.get(n as usize).ok_or(Error::Range)?;
            Ok(reference::indexed(u32::from_le_bytes(*encoded), ty & 1 == 0) | (ty & MUTABLE))
        } else {
            Ok(ty)
        }
    }
    fn func_ref(&self, index: u32) -> Result<Ty> {
        let ty = self.function_type(index)? & !DECLARED;
        if self.profile.options & FUNCTION_REFERENCES != 0 {
            self.resolve(reference::indexed(ty, false))
        } else {
            Ok(FUNCREF)
        }
    }
    fn signature(&self, index: u32) -> Result<Signature<'a>> {
        if self.profile.options & GC != 0 {
            let d = self.definition(index, 0x60)?;
            return Ok(Signature {
                params: d.fields,
                results: d.results,
            });
        }
        let offset = self.types.get(index as usize).ok_or(Error::Range)?;
        if self.profile.options & FUNCTION_REFERENCES != 0 {
            return Ok(types::wide_signature(
                self.type_data,
                u32::from_le_bytes(*offset),
            ));
        }
        let mut r = reader(self.type_data);
        r.pos = u32::from_le_bytes(*offset) as usize;
        signature(&mut r, None)
    }
    fn function_type(&self, index: u32) -> Result<u32> {
        self.functions
            .get(index as usize)
            .copied()
            .map(u32::from_le_bytes)
            .ok_or(Error::Range)
    }
    fn tag(&self, index: u32) -> Result<Types<'a>> {
        let ty = *self.tags.get(index as usize).ok_or(Error::Range)?;
        Ok(self.signature(u32::from_le_bytes(ty))?.params)
    }
    fn function(&self, index: u32) -> Result<Signature<'a>> {
        self.signature(self.function_type(index)? & !DECLARED)
    }
    fn global(&self, index: u32) -> Result<Ty> {
        let w = types::width(self.profile);
        let count = if w == 1 {
            self.globals.len()
        } else {
            self.globals.len() >> 3
        };
        let pos = count
            .checked_sub(index as usize)
            .and_then(|n| n.checked_sub(1))
            .ok_or(Error::Range)?;
        types::item(self.globals, pos, w)
    }
    fn memory(&self, index: u32) -> Result<Ty> {
        self.memories
            .get(index as usize)
            .copied()
            .map(Ty::from)
            .ok_or(Error::Range)
    }
    fn address(&self, i: &Instruction<'_>) -> Result<Ty> {
        let [_, Operand::Index(index), Operand::Imm(offset), ..] = i.operands() else {
            return Err(Error::Operand);
        };
        let ty = self.memory(*index)?;
        if ty == I32 && *offset > u64::from(u32::MAX) {
            return Err(Error::Range);
        }
        Ok(ty)
    }
    fn table(&self, index: u32) -> Result<(Ty, Ty)> {
        let ty = types::item(self.tables, index as usize, types::width(self.profile))?;
        Ok((if ty & MUTABLE == 0 { I32 } else { I64 }, ty & !MUTABLE))
    }
    fn element(&self, index: u32) -> Result<Ty> {
        types::item(self.elements, index as usize, types::width(self.profile))
    }
    fn data(&self, index: u32) -> Result<()> {
        if index < self.data {
            Ok(())
        } else {
            Err(Error::Range)
        }
    }
}

fn adjust(error: Error, used: usize) -> Error {
    match error {
        Error::Scratch(n) => used.checked_add(n).map_or(Error::Overflow, Error::Scratch),
        _ => error,
    }
}

impl<'a> Catalog<'a> {
    fn new(profile: Profile, slots: Slots) -> Self {
        Self {
            profile,
            slots,
            type_data: &[],
            types: 0,
            functions: 0,
            globals: 0,
            imported_funcs: 0,
            imported_globals: 0,
            tables: 0,
            memories: 0,
            tags: 0,
            elements: 0,
            data_count: None,
            data_segments: 0,
        }
    }
    // All counts advance only after their space has been reserved.
    fn front(&self) -> usize {
        self.slots.len
            + (self.types + self.functions) * 4
            + self.elements * types::width(self.profile)
    }
    fn used(&self) -> usize {
        self.front() + self.globals * types::width(self.profile)
    }
    fn storage<'b>(&self, buf: &'b mut [u8], count: usize) -> Result<&'b mut [u8]> {
        let need = self.used().checked_add(count).ok_or(Error::Overflow)?;
        if need > buf.len() {
            return Err(Error::Scratch(need));
        }
        let end = buf.len() - self.globals * types::width(self.profile);
        Ok(&mut buf[self.front()..end])
    }
    fn context<'b>(&self, buf: &'b mut [u8]) -> (Context<'b>, &'b mut [u8])
    where
        'a: 'b,
    {
        let (head, rest) = buf.split_at_mut(self.front());
        let (work, globals) =
            rest.split_at_mut(rest.len() - self.globals * types::width(self.profile));
        let (tables, head) = head.split_at(self.slots.tables);
        let (memories, head) = head.split_at(self.slots.memories);
        let (tags, head) = head.split_at(self.slots.tag_bytes);
        let (_, head) = head.split_at(self.slots.dictionary);
        let (normalized, head) = head.split_at(self.slots.normalized);
        let (head, elements) =
            head.split_at(head.len() - self.elements * types::width(self.profile));
        let (types, functions) = head.as_chunks::<4>().0.split_at(self.types);
        (
            Context {
                type_data: if normalized.is_empty() {
                    self.type_data
                } else {
                    normalized
                },
                types,
                functions,
                globals,
                profile: self.profile,
                tables: &tables[..self.tables * types::width(self.profile)],
                memories: &memories[..self.memories],
                tags: &tags.as_chunks::<4>().0[..self.tags],
                elements,
                data: self.data_count.map_or(0, |(count, _)| count),
            },
            work,
        )
    }
    fn add_function(&mut self, ty: u32, buf: &mut [u8]) -> Result<()> {
        if self.profile.options & GC != 0 {
            self.context(buf).0.signature(ty)?;
        }
        if ty as usize >= self.types {
            return Err(Error::Range);
        }
        self.storage(buf, 4)?[..4].copy_from_slice(&ty.to_le_bytes());
        self.functions += 1;
        Ok(())
    }
    fn add_global(&mut self, ty: Ty, buf: &mut [u8]) -> Result<()> {
        let width = types::width(self.profile);
        let work = self.storage(buf, width)?;
        let pos = work.len() - width;
        types::store(&mut work[pos..], ty);
        self.globals += 1;
        Ok(())
    }

    fn declare(&self, n: u32, buf: &mut [u8]) -> Result<()> {
        if n as usize >= self.functions {
            return Err(Error::Range);
        }
        let start = self.slots.len + (self.types + n as usize) * 4;
        buf[start + 3] |= (DECLARED >> 24) as u8;
        Ok(())
    }

    fn add_tag(&mut self, r: &mut Read<'_>, buf: &mut [u8]) -> Result<()> {
        if self.profile.options & EXCEPTIONS == 0 {
            return Err(Error::Profile);
        }
        if r.byte()? != 0 {
            return Err(Error::Invalid);
        }
        self.add_tag_type(r.index()?, buf)
    }
    fn add_tag_type(&mut self, ty: u32, buf: &mut [u8]) -> Result<()> {
        if !self.context(buf).0.signature(ty)?.results.is_empty() {
            return Err(Error::Operand);
        }
        if self.tags >= self.slots.tag_bytes / 4 {
            return Err(Error::Truncated);
        }
        let start = self.slots.tables + self.slots.memories + self.tags * 4;
        buf[start..start + 4].copy_from_slice(&ty.to_le_bytes());
        self.tags += 1;
        Ok(())
    }

    fn add_table(
        &mut self,
        r: &mut Read<'_>,
        buf: &mut [u8],
        imported: bool,
        base: usize,
        at: &mut Diagnostic,
    ) -> Result<()> {
        if self.profile == MVP && self.tables != 0 {
            return Err(Error::Context);
        }
        let initialized = !imported
            && self.profile.options & FUNCTION_REFERENCES != 0
            && r.b.get(r.pos) == Some(&0x40);
        if initialized && r.take(2)? != [0x40, 0] {
            return Err(Error::Invalid);
        }
        let ty = self.context(buf).0.resolve(ref_type(r, self.profile)?)?;
        let addr = limits(r, self.profile, true)?;
        if initialized {
            self.initializer(buf, r, ty, base, at)?;
        } else if !imported && needs_init(ty) {
            return Err(Error::Operand);
        }
        let w = types::width(self.profile);
        let pos = self.tables * w;
        if pos >= self.slots.tables {
            return Err(Error::Truncated);
        }
        types::store(
            &mut buf[pos..pos + w],
            ty | if addr == I64 { MUTABLE } else { 0 },
        );
        self.tables += 1;
        Ok(())
    }
    fn add_memory(&mut self, r: &mut Read<'_>, buf: &mut [u8]) -> Result<()> {
        if self.profile.options & MULTI_MEMORY == 0 && self.memories != 0 {
            return Err(Error::Context);
        }
        let addr = limits(r, self.profile, false)?;
        if self.memories >= self.slots.memories {
            return Err(Error::Truncated);
        }
        buf[self.slots.tables + self.memories] = addr as u8;
        self.memories += 1;
        Ok(())
    }

    fn section(
        &mut self,
        module: &Module<'a>,
        s: Section<'a>,
        edit: Option<(u32, &[u8])>,
        buf: &mut [u8],
        at: &mut Diagnostic,
    ) -> Result<()> {
        let mut r = reader(s.payload);
        let base = at.offset;
        if s.id == 0 {
            name_bytes(&mut r)?;
            return Ok(());
        }
        if s.id == 1 {
            self.type_data = r.b;
            let end = self.slots.len - self.slots.normalized;
            buf[end - self.slots.dictionary..end].fill(0);
        }
        let count = match s.id {
            8 => 1,
            12 => {
                self.data_count = Some((r.index()?, *at));
                0
            }
            _ => r.index()?,
        };
        if s.id == 11 {
            self.data_segments = count;
        }
        if s.id == 7 {
            let bytes = (count as usize).checked_mul(4).ok_or(Error::Overflow)?;
            if count as usize > (r.b.len() - r.pos) / 3 {
                return Err(Error::Truncated);
            }
            self.storage(buf, bytes)?;
        }
        for n in 0..count {
            at.offset = base + r.pos;
            match s.id {
                1 if self.profile.options & GC != 0 => self.rec_group(buf, &mut r)?,
                1 => {
                    let mut offset = r.pos as u32;
                    if self.profile.options & FUNCTION_REFERENCES != 0 {
                        let (head, offsets) = buf.split_at_mut(self.slots.len);
                        let (head, normalized) =
                            head.split_at_mut(head.len() - self.slots.normalized);
                        let (_, dict) = head.split_at_mut(head.len() - self.slots.dictionary);
                        offset = types::intern(
                            &mut r,
                            self.profile,
                            &offsets.as_chunks::<4>().0[..self.types],
                            normalized,
                            dict,
                        )?;
                    } else if self.slots.normalized == 0 {
                        signature(&mut r, Some(self.profile))?;
                    } else {
                        let normalized =
                            &mut buf[self.slots.len - self.slots.normalized..self.slots.len];
                        signature_bound(&mut r, self.profile, Some(normalized))?;
                    }
                    self.storage(buf, 4)?[..4].copy_from_slice(&offset.to_le_bytes());
                    self.types += 1;
                }
                2 => {
                    name_bytes(&mut r)?;
                    name_bytes(&mut r)?;
                    match r.byte()? {
                        0 => {
                            self.add_function(r.index()?, buf)?;
                            self.imported_funcs += 1;
                        }
                        1 => self.add_table(&mut r, buf, true, base, at)?,
                        2 => self.add_memory(&mut r, buf)?,
                        3 => {
                            let ty = self
                                .context(buf)
                                .0
                                .resolve(global_type(&mut r, self.profile)?)?;
                            self.add_global(ty, buf)?;
                            self.imported_globals += 1;
                        }
                        4 => self.add_tag(&mut r, buf)?,
                        _ => return Err(Error::Invalid),
                    }
                }
                3 => self.add_function(r.index()?, buf)?,
                4 => self.add_table(&mut r, buf, false, base, at)?,
                5 => self.add_memory(&mut r, buf)?,
                13 => self.add_tag(&mut r, buf)?,
                6 => {
                    let ty = self
                        .context(buf)
                        .0
                        .resolve(global_type(&mut r, self.profile)?)?;
                    self.initializer(buf, &mut r, ty & !MUTABLE, base, at)?;
                    self.add_global(ty, buf)?;
                }
                7 => {
                    let pos = self.front() + n as usize * 4;
                    buf[pos..pos + 4].copy_from_slice(&(r.pos as u32).to_le_bytes());
                    name_bytes(&mut r)?;
                    let kind = r.byte()?;
                    let bound = match kind {
                        0 => self.functions,
                        1 => self.tables,
                        2 => self.memories,
                        3 => self.globals,
                        4 if self.profile.options & EXCEPTIONS != 0 => self.tags,
                        4 => return Err(Error::Profile),
                        _ => return Err(Error::Invalid),
                    };
                    let index = r.index()?;
                    if index as usize >= bound {
                        return Err(Error::Range);
                    }
                    if kind == 0 {
                        self.declare(index, buf)?;
                    }
                }
                8 => {
                    let sig = self.context(buf).0.function(r.index()?)?;
                    if !sig.params.is_empty() || !sig.results.is_empty() {
                        return Err(Error::Operand);
                    }
                }
                9 => self.element(&mut r, buf, base, at)?,
                11 => self.data(&mut r, buf, base, at)?,
                10 => {
                    at.function = Some(n);
                    let body = module.read_body(n, &mut r, s)?;
                    let (ctx, work) = self.context(buf);
                    let index = u32::try_from(self.imported_funcs + n as usize)
                        .map_err(|_| Error::Overflow)?;
                    let sig = ctx.function(index)?;
                    let replacement = edit.filter(|(index, _)| *index == n).map(|p| p.1);
                    check_function(&ctx, sig, body, replacement, work, at)
                        .map_err(|e| adjust(e, self.used()))?;
                }
                _ => return Err(Error::Unsupported),
            }
        }
        at.offset = base + r.pos;
        if r.pos != r.b.len() {
            return Err(Error::Invalid);
        }
        if s.id == 7 && count > 1 {
            self.unique_exports(buf, &r, count as usize, base, at)?;
        }
        Ok(())
    }

    fn element(
        &mut self,
        r: &mut Read<'_>,
        buf: &mut [u8],
        base: usize,
        at: &mut Diagnostic,
    ) -> Result<()> {
        let flags = r.index()?;
        if flags > 7 || self.profile == MVP && flags != 0 {
            return Err(Error::Invalid);
        }
        let active = flags & 1 == 0;
        let expressions = flags & 4 != 0;
        let table = if active {
            let index = if flags & 2 == 0 { 0 } else { r.index()? };
            let (addr, ty) = self.context(buf).0.table(index)?;
            self.initializer(buf, r, addr, base, at)?;
            Some(ty)
        } else {
            None
        };
        let ty = if !expressions {
            if flags != 0 && r.byte()? != 0 {
                return Err(Error::Invalid);
            }
            // Index segments (0..3) contain only ref.func values. Core 3
            // assigns them (ref func). The shorthand expression segment
            // (4) can also contain ref.null and retains (ref null func).
            if self.profile.options & FUNCTION_REFERENCES != 0 {
                FUNC
            } else {
                FUNCREF
            }
        } else if flags == 4 {
            FUNCREF
        } else {
            self.context(buf).0.resolve(ref_type(r, self.profile)?)?
        };
        if table.is_some_and(|t| !self.context(buf).0.subtype(ty, t)) {
            return Err(Error::Operand);
        }
        for _ in 0..r.index()? {
            at.offset = base + r.pos;
            if expressions {
                self.initializer(buf, r, ty, base, at)?;
            } else {
                self.declare(r.index()?, buf)?;
            }
        }
        let width = types::width(self.profile);
        types::store(&mut self.storage(buf, width)?[..width], ty);
        self.elements += 1;
        Ok(())
    }

    fn data(
        &self,
        r: &mut Read<'_>,
        buf: &mut [u8],
        base: usize,
        at: &mut Diagnostic,
    ) -> Result<()> {
        let memory = match r.index()? {
            0 => Some(0),
            1 if self.profile != MVP => None,
            2 if self.profile != MVP => Some(r.index()?),
            _ => return Err(Error::Invalid),
        };
        if let Some(index) = memory {
            let addr = self.context(buf).0.memory(index)?;
            self.initializer(buf, r, addr, base, at)?;
        }
        let n = r.index()? as usize;
        r.take(n)?;
        Ok(())
    }

    fn initializer(
        &self,
        buf: &mut [u8],
        r: &mut Read<'_>,
        expected: Ty,
        base: usize,
        at: &mut Diagnostic,
    ) -> Result<()> {
        if self.profile.options & GC != 0 && reference(expected) {
            return self.gc_initializer(buf, r, expected, base, at);
        }
        // All supported binary constant operators have signature (t,t) -> t.
        // No conversions or discards are allowed, so every value in any valid
        // expression must match its single result. Only the height is needed.
        let extended = self.profile.options & EXTENDED_CONST != 0;
        let mut height = 0usize;
        loop {
            at.offset = base + r.pos;
            let i = decode(
                self.profile,
                &r.b[r.pos..],
                r.pos as u64,
                State::default(),
                true,
            )?
            .0;
            if !i.available {
                return Err(Error::Profile);
            }
            r.pos += i.bytes.len();
            let actual = match (i.code, i.operands[0]) {
                (11, _) if extended => {
                    return if height == 1 {
                        Ok(())
                    } else {
                        Err(Error::Operand)
                    };
                }
                (0x6a..=0x6c | 0x7c..=0x7e, _) if extended => {
                    let ty = if i.code < 0x7c { I32 } else { I64 };
                    if expected != ty || height < 2 {
                        return Err(Error::Operand);
                    }
                    height -= 1;
                    continue;
                }
                (0xfd0c, _) => V128,
                (0xd0, Operand::Imm(ty)) => ty,
                (0xd0, Operand::Index(n)) => {
                    self.context(buf).0.resolve(reference::indexed(n, true))?
                }
                (0xd2, Operand::Index(idx)) => {
                    self.declare(idx, buf)?;
                    self.context(buf).0.func_ref(idx)?
                }
                (0x41..=0x44, _) => [I32, I64, F32, F64][i.code as usize - 0x41],
                // Catalog ordering exposes imports in tables, earlier definitions
                // in globals and all definitions in element/data segments.
                (0x23, Operand::Index(idx))
                    if extended || (idx as usize) < self.imported_globals =>
                {
                    let v = self.context(buf).0.global(idx)?;
                    if v & MUTABLE != 0 {
                        return Err(Error::Context);
                    }
                    v
                }
                (0x23, _) => return Err(Error::Range),
                _ => return Err(Error::Context),
            };
            if !self.context(buf).0.subtype(actual, expected) {
                return Err(Error::Operand);
            }
            if !extended {
                return if r.byte()? == 11 {
                    Ok(())
                } else {
                    Err(Error::Context)
                };
            }
            height += 1;
        }
    }

    fn gc_initializer(
        &self,
        buf: &mut [u8],
        r: &mut Read<'_>,
        expected: Ty,
        base: usize,
        at: &mut Diagnostic,
    ) -> Result<()> {
        // Constructors can mix field types and nest. First verify the
        // constant subset and collect ref.func declarations. Then check
        // the expression with the same typed stack as a function body.
        let start = r.pos;
        let extended = self.profile.options & EXTENDED_CONST != 0;
        loop {
            at.offset = base + r.pos;
            let i = decode(
                self.profile,
                &r.b[r.pos..],
                r.pos as u64,
                State::default(),
                true,
            )?
            .0;
            if !i.available {
                return Err(Error::Profile);
            }
            r.pos += i.bytes.len();
            match (i.code, i.operands[0]) {
                (11, _) => break,
                (0xd2, Operand::Index(n)) => self.declare(n, buf)?,
                (0x23, Operand::Index(n)) => {
                    if !extended && n as usize >= self.imported_globals {
                        return Err(Error::Range);
                    }
                    if self.context(buf).0.global(n)? & MUTABLE != 0 {
                        return Err(Error::Context);
                    }
                }
                (
                    0x41..=0x44
                    | 0xfd0c
                    | 0xd0
                    | 0xfb00
                    | 0xfb01
                    | 0xfb06..=0xfb08
                    | 0xfb1a..=0xfb1c,
                    _,
                ) => (),
                (0x6a..=0x6c | 0x7c..=0x7e, _) if extended => (),
                _ => return Err(Error::Context),
            }
        }
        at.offset = base + start;
        let (ctx, work) = self.context(buf);
        stack::constant(&ctx, expected, &r.b[start..r.pos], work, at)
            .map_err(|e| adjust(e, self.used()))
    }

    fn unique_exports(
        &self,
        buf: &mut [u8],
        r: &Read<'_>,
        count: usize,
        base: usize,
        at: &mut Diagnostic,
    ) -> Result<()> {
        // Sort offsets, not strings. Names and lengths were checked above.
        let positions = buf[self.front()..][..count * 4].as_chunks_mut::<4>().0;
        let name = |p: &[u8; 4]| {
            let mut entry = reader(r.b);
            entry.pos = u32::from_le_bytes(*p) as usize;
            name_bytes(&mut entry).expect("previously checked export name")
        };
        positions.sort_unstable_by_key(name);
        for pair in positions.windows(2) {
            if name(&pair[0]) == name(&pair[1]) {
                let second = u32::from_le_bytes(pair[0]).max(u32::from_le_bytes(pair[1]));
                at.offset = base + second as usize;
                return Err(Error::Context);
            }
        }
        Ok(())
    }
}
