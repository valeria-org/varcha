//! Borrowed core module framing and profile-aware type validation.
//! Custom sections and unrelated code bodies stay byte-exact.
use super::*;
pub(crate) mod validate;
pub use validate::Diagnostic;

/// A framed WebAssembly binary section borrowed from a module.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Section<'a> {
    /// Numeric binary section ID (`0..=13`).
    pub id: u8,
    /// Byte offset of the section ID within the module.
    pub offset: usize,
    /// Complete section bytes including ID and length field.
    pub bytes: &'a [u8],
    /// Section payload bytes following the length field.
    pub payload: &'a [u8],
}
/// One defined function body from the code section, excluding imports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Body<'a> {
    /// Index within the code section, excluding all imports.
    pub index: u32,
    /// Absolute offset of the body's size field.
    pub offset: usize,
    /// Complete body bytes including the size field, locals, and expression.
    pub bytes: &'a [u8],
    /// Includes the local declaration vector count.
    pub locals: &'a [u8],
    /// Encoded body instruction sequence ending with `end` (`0x0b`).
    pub expression: &'a [u8],
}
/// A borrowed, structurally parsed WebAssembly core binary module.
#[derive(Clone, Copy, Debug)]
pub struct Module<'a> {
    bytes: &'a [u8],
    profile: Profile,
    code: Option<Section<'a>>,
    count: u32,
}
fn reader(b: &[u8]) -> Read<'_> {
    Read {
        b,
        pos: 0,
        last: true,
    }
}
fn section<'a>(r: &mut Read<'a>) -> Result<Section<'a>> {
    let offset = r.pos;
    let id = r.byte()?;
    let n = r.index()? as usize;
    let payload = r.take(n)?;
    Ok(Section {
        id,
        offset,
        bytes: &r.b[offset..r.pos],
        payload,
    })
}
impl<'a> Module<'a> {
    /// Check header, section order and lengths, code count and local framing.
    /// Section contents other than the code and function vectors stay opaque.
    pub fn parse(bytes: &'a [u8], profile: Profile) -> Result<Self> {
        check(profile)?;
        let mut r = reader(bytes);
        if r.take(4)? != b"\0asm" {
            return Err(Error::Invalid);
        }
        if r.take(4)? != [1, 0, 0, 0] {
            return Err(Error::Unsupported);
        }
        let mut prior = 0;
        let mut declared = 0;
        let mut module = Self {
            bytes,
            profile,
            code: None,
            count: 0,
        };
        while r.pos < bytes.len() {
            let s = section(&mut r)?;
            let rank = match s.id {
                0 => continue,
                1..=5 => s.id,
                13 if profile.options & EXCEPTIONS != 0 => 6,
                13 => return Err(Error::Profile),
                6..=9 => s.id + 1,
                12 if profile.mode == 2 => 11,
                10 => 12,
                11 => 13,
                _ => return Err(Error::Unsupported),
            };
            if rank <= prior {
                return Err(Error::Invalid);
            }
            prior = rank;
            let mut list = reader(s.payload);
            match s.id {
                3 => {
                    declared = list.index()?;
                    for _ in 0..declared {
                        list.index()?;
                    }
                    if list.pos != s.payload.len() {
                        return Err(Error::Invalid);
                    }
                }
                10 => {
                    module.code = Some(s);
                    module.count = list.index()?;
                    if module.count != declared {
                        return Err(Error::Invalid);
                    }
                    for n in 0..module.count {
                        module.read_body(n, &mut list, s)?;
                    }
                    if list.pos != s.payload.len() {
                        return Err(Error::Invalid);
                    }
                }
                _ => (),
            }
        }
        if module.count != declared {
            return Err(Error::Invalid);
        }
        Ok(module)
    }
    /// Iterate over every section in binary order, including custom sections.
    pub fn sections(&self) -> impl Iterator<Item = Section<'a>> + 'a {
        let mut r = reader(self.bytes);
        r.pos = 8;
        core::iter::from_fn(move || {
            if r.pos == r.b.len() {
                None
            } else {
                section(&mut r).ok()
            }
        })
    }
    /// Return the number of defined function bodies in the code section.
    pub const fn count(&self) -> u32 {
        self.count
    }

    /// Checked type-index list of the declared exception tags. Imported
    /// tags, which precede these in tag index space, are excluded.
    pub fn tag_types(&self) -> Result<impl ExactSizeIterator<Item = u32> + 'a> {
        let mut r = reader(
            self.sections()
                .find(|s| s.id == 13)
                .map_or(&[0][..], |s| s.payload),
        );
        let count = r.index()?;
        let start = r.pos;
        for _ in 0..count {
            if r.byte()? != 0 {
                return Err(Error::Invalid);
            }
            r.index()?;
        }
        if r.pos != r.b.len() {
            return Err(Error::Invalid);
        }
        r.pos = start;
        Ok((0..count).map(move |_| {
            r.pos += 1;
            r.index().expect("checked immutable tag vector")
        }))
    }
    /// Walk defined functions in code-section order, excluding imports.
    /// The module parser has already checked all body boundaries.
    pub fn bodies(&self) -> impl Iterator<Item = Body<'a>> + 'a {
        let module = *self;
        let mut r = reader(self.code.map_or(&[][..], |s| s.payload));
        let mut index = 0;
        core::iter::from_fn(move || {
            if index >= module.count {
                return None;
            }
            if index == 0 {
                r.index().ok()?;
            }
            let body = module.read_body(index, &mut r, module.code?).ok()?;
            index += 1;
            Some(body)
        })
    }
    fn read_body(&self, index: u32, r: &mut Read<'a>, code: Section<'a>) -> Result<Body<'a>> {
        let start = r.pos;
        let len = r.index()? as usize;
        let blob = r.take(len)?;
        let mut locals = reader(blob);
        let count = locals.index()?;
        let mut total = 0u32;
        for _ in 0..count {
            total = total.checked_add(locals.index()?).ok_or(Error::Overflow)?;
            if self.profile == MVP {
                if !matches!(locals.byte()?, 0x7c..=0x7f) {
                    return Err(Error::Invalid);
                }
            } else {
                locals.value(self.profile)?;
            }
        }
        if locals.pos == len || blob.last() != Some(&11) {
            return Err(Error::Truncated);
        }
        Ok(Body {
            index,
            offset: code.offset + code.bytes.len() - code.payload.len() + start,
            bytes: &r.b[start..r.pos],
            locals: &blob[..locals.pos],
            expression: &blob[locals.pos..],
        })
    }
    /// Look up defined function body `index` (zero-based, excluding imports).
    pub fn body(&self, index: u32) -> Result<Body<'a>> {
        if index >= self.count {
            return Err(Error::Range);
        }
        let s = self.code.ok_or(Error::Context)?;
        let mut r = reader(s.payload);
        r.index()?;
        for n in 0..index {
            self.read_body(n, &mut r, s)?;
        }
        self.read_body(index, &mut r, s)
    }
    /// Check expression closure and branch depth. This does not type-check the operand stack.
    pub fn check_body(&self, index: u32, stack: &mut [Frame]) -> Result<()> {
        check_expr(self.profile, self.body(index)?.expression, stack)
    }
    /// Replace a single expression. Retain the local declarations and recompute
    /// both nested lengths. The caller owns any references inside custom sections.
    #[cfg(feature = "encode")]
    pub fn replace_expression(
        &self,
        index: u32,
        expression: &[u8],
        stack: &mut [Frame],
        out: &mut [u8],
    ) -> Result<usize> {
        let old = self.body(index)?;
        check_expr(self.profile, expression, stack)?;
        self.write_expression(old, expression, out)
    }

    #[cfg(feature = "encode")]
    fn write_expression(&self, old: Body<'a>, expression: &[u8], out: &mut [u8]) -> Result<usize> {
        let s = self.code.ok_or(Error::Context)?;
        let mut m = [0; 5];
        let mut k = [0; 5];
        let body_size = old
            .locals
            .len()
            .checked_add(expression.len())
            .ok_or(Error::Overflow)?;
        let body_field = uleb32(body_size, &mut m)?;
        let payload_size = (s.payload.len() - old.bytes.len())
            .checked_add(body_size)
            .and_then(|v| v.checked_add(body_field.len()))
            .ok_or(Error::Overflow)?;
        let section_field = uleb32(payload_size, &mut k)?;
        let parts = [
            &self.bytes[..s.offset + 1],
            section_field,
            &self.bytes[s.offset + s.bytes.len() - s.payload.len()..old.offset],
            body_field,
            old.locals,
            expression,
            &self.bytes[old.offset + old.bytes.len()..],
        ];
        let size = parts
            .iter()
            .try_fold(0usize, |acc, b| acc.checked_add(b.len()))
            .ok_or(Error::Overflow)?;
        if size > out.len() {
            return Err(Error::Capacity(size));
        }
        let mut pos = 0;
        for part in parts {
            out[pos..pos + part.len()].copy_from_slice(part);
            pos += part.len();
        }
        Ok(size)
    }
}
fn check_expr(profile: Profile, bytes: &[u8], stack: &mut [Frame]) -> Result<()> {
    let mut expr = Expression::new(stack);
    let mut pos = 0;
    while pos < bytes.len() {
        let i = expr.step(profile, &bytes[pos..], pos as u64, true)?;
        if !i.available {
            return Err(Error::Profile);
        }
        pos += i.bytes.len();
    }
    expr.finish()
}
#[cfg(feature = "encode")]
pub(super) fn uleb32(n: usize, b: &mut [u8; 5]) -> Result<&[u8]> {
    let mut v = u32::try_from(n).map_err(|_| Error::Overflow)?;
    let mut pos = 0;
    loop {
        let part = (v & 127) as u8;
        v >>= 7;
        b[pos] = if v == 0 { part } else { part | 128 };
        pos += 1;
        if v == 0 {
            return Ok(&b[..pos]);
        }
    }
}

/// Independent WebAssembly index space selector for [`remap`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Space {
    /// Type index space.
    Type,
    /// Function index space (imports followed by definitions).
    Function,
    /// Global index space (imports followed by definitions).
    Global,
    /// Local variable index space (parameters followed by declared locals).
    Local,
    /// Table index space (imports followed by definitions).
    Table,
    /// Linear memory index space (imports followed by definitions).
    Memory,
    /// Element segment index space.
    Element,
    /// Data segment index space.
    Data,
    /// Exception tag index space (imports followed by definitions).
    Tag,
}
/// Translate explicit indices. The caller supplies an independent map for
/// each space. Structured depths remain relative to their enclosing frames.
#[cfg(feature = "relocate")]
pub fn remap(i: &mut Instruction<'_>, map: impl Fn(Space, u32) -> Result<u32>) -> Result<()> {
    remap_inner(i, map, None)
}

/// As remap, with storage for resized type and catch vectors. Supply a deterministic
/// index translation: entries may be queried twice for sizing and writing.
/// The returned instruction borrows the new payload. Depths stay relative
/// to the original control structure.
#[cfg(feature = "relocate")]
pub fn remap_with_catches<'a>(
    i: &mut Instruction<'a>,
    map: impl Fn(Space, u32) -> Result<u32>,
    storage: &'a mut [u8],
) -> Result<()> {
    remap_inner(i, map, Some(storage))
}

/// Remap borrowed block/select heap indices as well as catch tag indices.
#[cfg(feature = "relocate")]
pub use remap_with_catches as remap_with_storage;

#[cfg(feature = "relocate")]
fn remap_inner<'a>(
    i: &mut Instruction<'a>,
    map: impl Fn(Space, u32) -> Result<u32>,
    storage: Option<&'a mut [u8]>,
) -> Result<()> {
    use Space::*;
    let mut updated = i.operands;
    for (n, op) in updated.iter_mut().enumerate() {
        if let Operand::Signed(v) = op
            && matches!(i.code, 2..=4 | 0x1f)
            && *v >= 0
        {
            *v = i64::from(map(Type, u32::try_from(*v).map_err(|_| Error::Range)?)?);
            continue;
        }
        let Operand::Index(x) = op else { continue };
        let space = match (i.code, n) {
            (8, 0) => Tag,
            (0x10 | 0x12 | 0xd2, 0) => Function,
            (0x11 | 0x13..=0x15 | 0xd0 | 0xfb00..=0xfb0e | 0xfb10..=0xfb17, 0)
            | (0xfb11, 1)
            | (0xfb18 | 0xfb19, 2 | 3) => Type,
            (0xfb02..=0xfb05, 1) => continue, // field ordinal stays local to the type
            (0xfb09 | 0xfb12, 1) => Data,
            (0xfb0a | 0xfb13, 1) => Element,
            (0x11 | 0x13, 1) => Table,
            (0x20..=0x22, 0) => Local,
            (0x23 | 0x24, 0) => Global,
            (0x25 | 0x26 | 0xfc0f..=0xfc11, 0) | (0xfc0c, 1) | (0xfc0e, 0 | 1) => Table,
            (code, 1) if atomic::lookup(code).is_some_and(|op| op.align.is_some()) => Memory,
            (code, 1)
                if simd::lookup(code)
                    .is_some_and(|op| matches!(op.shape, simd::Shape::Memory { .. })) =>
            {
                Memory
            }
            (0x28..=0x3e, 1) | (0x3f | 0x40 | 0xfc0b, 0) | (0xfc08, 1) | (0xfc0a, 0 | 1) => Memory,
            (0xfc08 | 0xfc09, 0) => Data,
            (0xfc0c | 0xfc0d, 0) => Element,
            _ => return Err(Error::Operand),
        };
        *x = map(space, *x)?;
    }
    let mut probe = *i;
    probe.operands = updated;
    let length = |item: &Instruction<'_>| match encode(item, i.ip, &mut []) {
        Err(Error::Capacity(n)) => Ok(n as u64),
        Err(e) => Err(e),
        Ok(_) => Err(Error::Invalid),
    };
    probe.advance = length(&probe)?;
    let mut typed = None;
    let mut prefix = 0;
    if matches!(i.code, 2..=4 | 0x1c | 0x1f)
        && i.profile.options & FUNCTION_REFERENCES != 0
        && let Operand::Bytes(b) = i.operands[0]
    {
        let mut changed = false;
        let (_, size) = reference::translate(
            i.profile,
            b,
            |n| {
                let mapped = map(Type, n)?;
                changed |= mapped != n;
                if storage.is_none() && mapped != n {
                    return Err(Error::Context);
                }
                Ok(mapped)
            },
            None,
        )?;
        if changed {
            typed = Some(b);
            prefix = size;
        }
    }
    let (type_buf, storage) = if let Some(b) = storage {
        let (types, catches) = b.split_at_mut(prefix.min(b.len()));
        (Some(types), Some(catches))
    } else {
        (None, None)
    };
    if i.code == 0x1f {
        use exception::Catch;
        let clauses = exception::catches(i)?;
        if let Some(buf) = storage {
            let translated = clauses.map(|clause| {
                Ok(match clause {
                    Catch::Tag { tag, depth } => Catch::Tag {
                        tag: map(Tag, tag)?,
                        depth,
                    },
                    Catch::TagRef { tag, depth } => Catch::TagRef {
                        tag: map(Tag, tag)?,
                        depth,
                    },
                    other => other,
                })
            });
            probe.operands[1] =
                Operand::Bytes(exception::payload(translated, buf).map_err(|e| {
                    match e {
                        Error::Capacity(n) => prefix
                            .checked_add(n)
                            .map_or(Error::Overflow, Error::Capacity),
                        e => e,
                    }
                })?);
            probe.advance = length(&probe)?;
        } else {
            // A borrowed immutable payload cannot be modified in-place.
            for tag in clauses.filter_map(Catch::tag) {
                if map(Tag, tag)? != tag {
                    return Err(Error::Context);
                }
            }
        }
    }
    if let (Some(b), Some(dst)) = (typed, type_buf) {
        if dst.len() < prefix {
            return Err(Error::Capacity(prefix));
        }
        let (_, actual) = reference::translate(i.profile, b, |n| map(Type, n), Some(dst))?;
        if actual != prefix {
            return Err(Error::Context);
        }
        probe.operands[0] = Operand::Bytes(dst);
        probe.advance = length(&probe)?;
    }
    *i = probe;
    Ok(())
}
