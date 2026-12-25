//! Compact one-byte tags for existing profiles. Indexed references add a
//! canonical signature offset above the tag byte. They never use host pointers.
use super::*;

pub(super) fn width(p: Profile) -> usize {
    if p.options & FUNCTION_REFERENCES != 0 {
        8
    } else {
        1
    }
}

pub(super) fn load(src: &[u8]) -> Ty {
    if src.len() == 1 {
        src[0].into()
    } else {
        Ty::from_le_bytes(src.try_into().unwrap())
    }
}

pub(super) fn store(dst: &mut [u8], ty: Ty) {
    if dst.len() == 1 {
        dst[0] = ty as u8
    } else {
        dst.copy_from_slice(&ty.to_le_bytes())
    }
}

pub(super) fn item(src: &[u8], n: usize, w: usize) -> Result<Ty> {
    if w == 1 {
        if n >= src.len() {
            return Err(Error::Range);
        }
        Ok(Ty::from(src[n]))
    } else {
        let count = src.len() >> 3;
        if n >= count {
            return Err(Error::Range);
        }
        Ok(Ty::from_le_bytes(
            src[n << 3..(n << 3) + 8].try_into().unwrap(),
        ))
    }
}

#[derive(Clone, Copy)]
pub(super) enum Types<'a> {
    Plain(&'a [u8]),
    Wide(&'a [[u8; 8]], u32),
    Group(&'a [[u8; 8]], u32),
    One(Ty),
}

impl Types<'_> {
    pub(super) const EMPTY: Self = Self::Plain(&[]);
    pub(super) fn len(self) -> usize {
        match self {
            Self::Plain(b) => b.len(),
            Self::Wide(b, _) | Self::Group(b, _) => b.len(),
            Self::One(_) => 1,
        }
    }
    pub(super) fn is_empty(self) -> bool {
        self.len() == 0
    }
    pub(super) fn get(self, n: usize) -> Option<Ty> {
        match self {
            Self::Plain(b) => b.get(n).copied().map(Ty::from),
            Self::One(ty) => (n == 0).then_some(ty),
            Self::Group(b, base) => {
                let ty = Ty::from_le_bytes(*b.get(n)?);
                if let Some(id) = reference::index(ty) {
                    return Some(
                        reference::indexed(gc_types::expand(base, id), ty & 1 == 0)
                            | (ty & MUTABLE),
                    );
                }
                Some(ty)
            }
            Self::Wide(b, id) => {
                let ty = Ty::from_le_bytes(*b.get(n)?);
                if reference::index(ty) == Some(u32::MAX) {
                    Some(reference::indexed(id, ty & 1 == 0))
                } else {
                    Some(ty)
                }
            }
        }
    }
    pub(super) fn split_last(self) -> Option<(Ty, Self)> {
        let n = self.len().checked_sub(1)?;
        let last = self.get(n)?;
        Some((
            last,
            match self {
                Self::Plain(b) => Self::Plain(&b[..n]),
                Self::One(_) => Self::EMPTY,
                Self::Wide(b, id) => Self::Wide(&b[..n], id),
                Self::Group(b, id) => Self::Group(&b[..n], id),
            },
        ))
    }
}

pub(super) fn reference(ty: Ty) -> bool {
    ty >= 256
        || matches!(
            ty,
            FUNCREF
                | EXTERNREF
                | EXN
                | EXNREF
                | NULLEXNREF
                | NOEXN
                | FUNC
                | EXTERN
                | NOFUNC
                | NOEXTERN
                | NULLFUNC
                | NULLEXTERN
                | ANY
                | EQ
                | ARRAY
                | STRUCT
                | I31
                | NONE
                | ANYREF
                | EQREF
                | ARRAYREF
                | STRUCTREF
                | I31REF
                | NULLREF
        )
}

pub(super) fn nonnull(ty: Ty) -> Ty {
    match ty {
        FUNCREF => FUNC,
        NULLFUNC => NOFUNC,
        EXTERNREF => EXTERN,
        NULLEXTERN => NOEXTERN,
        EXNREF => EXN,
        NULLEXNREF => NOEXN,
        ANYREF => ANY,
        EQREF => EQ,
        ARRAYREF => ARRAY,
        STRUCTREF => STRUCT,
        I31REF => I31,
        NULLREF => NONE,
        256.. => ty | 1,
        _ => ty,
    }
}

pub(super) fn needs_init(ty: Ty) -> bool {
    reference(ty) && nonnull(ty) == ty
}

pub(super) fn subtype(actual: Ty, expected: Ty) -> bool {
    if actual == expected {
        return true;
    }
    if !reference(actual) || !reference(expected) || needs_init(expected) && !needs_init(actual) {
        return false;
    }
    let actual = nonnull(actual);
    let expected = nonnull(expected);
    actual == expected
        || matches!(
            (actual, expected),
            (NOEXN, EXN) | (NOEXTERN, EXTERN) | (NOFUNC, FUNC | 256..) | (256.., FUNC)
        )
}

// Each normalized entry begins at eight times its original wire offset.
// A signature uses two u32 lengths and one u64 per type, bounded by the
// three-byte minimum header and at least one source byte per value.
pub(super) fn wide_signature(data: &[u8], id: u32) -> Signature<'_> {
    let mut b = &data[id as usize * 8..];
    let mut vector = || {
        let n = u32::from_le_bytes(b[..4].try_into().unwrap()) as usize;
        let (items, rest) = b[4..].split_at(n * 8);
        b = rest;
        Types::Wide(items.as_chunks::<8>().0, id)
    };
    Signature {
        params: vector(),
        results: vector(),
    }
}

// Canonicalize plain 0x60 function definitions. A self-reference uses a
// placeholder so equal implicit singleton recursive groups compare equal.
// Explicit recursive groups, sub declarations and GC types are out of scope.
pub(super) fn intern(
    r: &mut Read<'_>,
    p: Profile,
    previous: &[[u8; 4]],
    normalized: &mut [u8],
    dictionary: &mut [u8],
) -> Result<u32> {
    let id = r.pos as u32;
    if r.byte()? != 0x60 {
        return Err(Error::Unsupported);
    }
    let start = id as usize * 8;
    let mut end = start;
    for _ in 0..2 {
        let count = r.index()?;
        normalized[end..end + 4].copy_from_slice(&count.to_le_bytes());
        end += 4;
        for _ in 0..count {
            let mut ty = r.value(p)?;
            if let Some(n) = reference::index(ty) {
                let canonical = if n as usize == previous.len() {
                    u32::MAX
                } else {
                    u32::from_le_bytes(*previous.get(n as usize).ok_or(Error::Range)?)
                };
                ty = reference::indexed(canonical, ty & 1 == 0);
            }
            store(&mut normalized[end..end + 8], ty);
            end += 8;
        }
    }
    // A structural comparison resolves hash collisions. Offsets are nonzero
    // because the type section starts with a count. At most half the slots
    // are occupied, including on malformed section counts.
    let bytes = &normalized[start..end];
    let buckets = dictionary.as_chunks_mut::<4>().0;
    let hash = bytes.iter().fold(2166136261u32, |h, &v| {
        (h ^ u32::from(v)).wrapping_mul(16777619)
    });
    if buckets.is_empty() {
        return Err(Error::Truncated);
    }
    let mut slot = hash as usize % buckets.len();
    loop {
        let candidate = u32::from_le_bytes(buckets[slot]);
        if candidate == 0 {
            buckets[slot] = id.to_le_bytes();
            return Ok(id);
        }
        let offset = candidate as usize * 8;
        if normalized[offset..].starts_with(bytes) {
            return Ok(candidate);
        }
        slot = (slot + 1) % buckets.len();
    }
}
