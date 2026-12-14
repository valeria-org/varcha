//! Canonicalization of Core 3.0 recursive groups. Internal references use
//! group-relative indices. Earlier groups use their canonical member IDs.
use super::*;

// Every member has at least two bytes on the wire. This leaves the top
// bit available for references relative to the enclosing group.
const LOCAL: u32 = 1 << 31;
const NO_PARENT: u32 = u32::MAX;
const RECORD: usize = 16;
pub(super) const PACK8: Ty = 0x78;
pub(super) const PACK16: Ty = 0x77;

pub(super) fn expand(base: u32, id: u32) -> u32 {
    if id & LOCAL != 0 {
        base + (id & !LOCAL)
    } else {
        id
    }
}
pub(super) fn storage(t: Ty) -> Ty {
    t & !MUTABLE
}
pub(super) fn packed(t: Ty) -> bool {
    matches!(storage(t), PACK8 | PACK16)
}
pub(super) fn unpack(t: Ty) -> Ty {
    if packed(t) { I32 } else { storage(t) }
}

fn group_count(r: &mut Read<'_>) -> Result<usize> {
    let n = if r.b.get(r.pos) == Some(&0x4e) {
        r.pos += 1;
        r.index()? as usize
    } else {
        1
    };
    if n > (r.b.len() - r.pos) / 2 {
        return Err(Error::Truncated);
    }
    Ok(n)
}

struct Header {
    kind: u8,
    final_: bool,
    parent: Option<u32>,
    left: u32,
    right: u32,
}

fn member(
    r: &mut Read<'_>,
    profile: Profile,
    mut emit: impl FnMut(Ty) -> Result<()>,
) -> Result<Header> {
    let mut kind = r.byte()?;
    let final_ = kind != 0x50;
    let mut parent = None;
    if matches!(kind, 0x4f | 0x50) {
        match r.index()? {
            0 => (),
            1 => parent = Some(r.index()?),
            _ => return Err(Error::Invalid),
        }
        kind = r.byte()?;
    }
    let left = match kind {
        0x60 | 0x5f => r.index()?,
        0x5e => 1,
        _ => return Err(Error::Invalid),
    };
    for _ in 0..left {
        let mut ty = if kind != 0x60 && matches!(r.b.get(r.pos), Some(0x77 | 0x78)) {
            r.byte()?.into()
        } else {
            r.value(profile)?
        };
        if kind != 0x60 {
            match r.byte()? {
                0 => (),
                1 => ty |= MUTABLE,
                _ => return Err(Error::Invalid),
            }
        }
        emit(ty)?;
    }
    let right = if kind == 0x60 { r.index()? } else { 0 };
    for _ in 0..right {
        emit(r.value(profile)?)?;
    }
    Ok(Header {
        kind,
        final_,
        parent,
        left,
        right,
    })
}

/// Measure only complete signatures. The validation pass diagnoses malformed types.
pub(super) fn arity(r: &mut Read<'_>, p: Profile, count: usize) -> Result<usize> {
    let mut max = 1;
    for _ in 0..count {
        for _ in 0..group_count(r)? {
            let h = member(r, p, |_| Ok(()))?;
            if h.kind == 0x60 {
                max = max.max(h.left.max(h.right) as usize);
            }
        }
    }
    Ok(max)
}

fn get(b: &[u8]) -> u32 {
    u32::from_le_bytes(b[..4].try_into().unwrap())
}
fn put(b: &mut [u8], v: u32) {
    b[..4].copy_from_slice(&v.to_le_bytes());
}

// The first quarter is a pair of u32s (record location and group base)
// per possible type. The remainder holds canonical keys. Twelve bytes per
// source byte covers a group count, 16 bytes per member and 8 per value.
// Starting each key at its wire offset * 12 also bounds truncated inputs.
fn intern(
    r: &mut Read<'_>,
    p: Profile,
    first: usize,
    n: usize,
    normalized: &mut [u8],
    dictionary: &mut [u8],
    ids: &mut [[u8; 4]],
) -> Result<()> {
    if n == 0 {
        return Ok(());
    }
    let (info, stream) = normalized.split_at_mut(normalized.len() / 4);
    let pos = r.pos * 12;
    put(&mut stream[pos..], n as u32);
    let mut end = pos + 4;
    let relative = |id: u32| -> Result<u32> {
        if (id as usize) < first {
            Ok(u32::from_le_bytes(ids[id as usize]))
        } else if (id as usize) < first + n {
            Ok(LOCAL | (id - first as u32))
        } else {
            Err(Error::Range)
        }
    };
    for idx in first..first + n {
        let offset = end;
        put(
            &mut info[idx * 8..],
            u32::try_from(offset).map_err(|_| Error::Overflow)?,
        );
        put(&mut info[idx * 8 + 4..], first as u32);
        end += RECORD;
        let h = member(r, p, |mut ty| {
            if let Some(id) = reference::index(ty) {
                ty = reference::indexed(relative(id)?, ty & 1 == 0) | (ty & MUTABLE);
            }
            types::store(&mut stream[end..end + 8], ty);
            end += 8;
            Ok(())
        })?;
        let parent = match h.parent {
            None => NO_PARENT,
            Some(id) if (id as usize) < idx => relative(id)?,
            Some(_) => return Err(Error::Range),
        };
        let b = &mut stream[offset..end];
        b[..4].copy_from_slice(&[h.kind, u8::from(h.final_), 0, 0]);
        put(&mut b[4..], parent);
        put(&mut b[8..], h.left);
        put(&mut b[12..], h.right);
    }
    let key = &stream[pos..end];
    let hash = key.iter().fold(2166136261u32, |h, &v| {
        (h ^ u32::from(v)).wrapping_mul(16777619)
    });
    let buckets = dictionary.as_chunks_mut::<4>().0;
    if buckets.is_empty() {
        return Err(Error::Truncated);
    }
    let mut slot = hash as usize % buckets.len();
    let canonical = loop {
        let entry = u32::from_le_bytes(buckets[slot]);
        if entry == 0 {
            buckets[slot] = (first as u32 + 1).to_le_bytes();
            break first as u32;
        }
        let start = get(&info[(entry - 1) as usize * 8..]) as usize - 4;
        if stream[start..].starts_with(key) {
            break entry - 1;
        }
        slot = (slot + 1) % buckets.len();
    };
    for (j, id) in ids[first..first + n].iter_mut().enumerate() {
        *id = (canonical + j as u32).to_le_bytes();
    }
    Ok(())
}

pub(super) struct Definition<'a> {
    pub kind: u8,
    final_: bool,
    parent: Option<u32>,
    pub fields: Types<'a>,
    pub results: Types<'a>,
}

impl<'a> Context<'a> {
    /// id is canonical and has already passed bounds validation.
    fn declaration(&self, id: u32) -> Definition<'a> {
        let (info, stream) = self.type_data.split_at(self.type_data.len() / 4);
        let rec = &info[id as usize * 8..];
        let base = get(&rec[4..]);
        let b = &stream[get(rec) as usize..];
        let parent = get(&b[4..]);
        let left = get(&b[8..]) as usize;
        let right = get(&b[12..]) as usize;
        let (fields, results) = b[RECORD..].split_at(left * 8);
        Definition {
            kind: b[0],
            final_: b[1] != 0,
            parent: (parent != NO_PARENT).then(|| expand(base, parent)),
            fields: Types::Group(fields.as_chunks::<8>().0, base),
            results: Types::Group(results[..right * 8].as_chunks::<8>().0, base),
        }
    }

    pub(super) fn definition(&self, index: u32, kind: u8) -> Result<Definition<'a>> {
        let stored = self.types.get(index as usize).ok_or(Error::Range)?;
        let d = self.declaration(u32::from_le_bytes(*stored));
        if d.kind != kind {
            return Err(Error::Operand);
        }
        Ok(d)
    }

    fn category(&self, ty: Ty) -> Ty {
        if let Some(id) = reference::index(ty) {
            match self.declaration(id).kind {
                0x5e => ARRAY,
                0x5f => STRUCT,
                _ => FUNC,
            }
        } else {
            nonnull(ty)
        }
    }

    pub(super) fn top_type(&self, ty: Ty) -> Ty {
        match self.category(ty) {
            FUNC | NOFUNC => FUNCREF,
            EXTERN | NOEXTERN => EXTERNREF,
            EXN | NOEXN => EXNREF,
            _ => ANYREF,
        }
    }

    pub(super) fn subtype(&self, actual: Ty, expected: Ty) -> bool {
        if actual == expected {
            return true;
        }
        if self.profile.options & GC == 0 {
            return types::subtype(actual, expected);
        }
        if !reference(actual) || !reference(expected) || needs_init(expected) && !needs_init(actual)
        {
            return false;
        }
        let a = nonnull(actual);
        let b = nonnull(expected);
        if a == b {
            return true;
        }
        match a {
            NONE => return self.top_type(b) == ANYREF,
            NOFUNC => return self.top_type(b) == FUNCREF,
            NOEXTERN => return b == EXTERN,
            NOEXN => return b == EXN,
            _ => (),
        }
        if let Some(target) = reference::index(b) {
            let mut cursor = reference::index(a);
            // Parents are strictly earlier. Even malformed cyclic declarations
            // are rejected before this iterative traversal can be reached.
            while let Some(id) = cursor {
                if id == target {
                    return true;
                }
                if id < target {
                    return false;
                }
                cursor = self.declaration(id).parent;
            }
            return false;
        }
        let kind = self.category(a);
        kind == b || matches!((kind, b), (I31 | STRUCT | ARRAY, EQ | ANY) | (EQ, ANY))
    }

    pub(super) fn fits_types(&self, actual: Types<'_>, expected: Types<'_>) -> bool {
        actual.len() == expected.len()
            && (0..actual.len())
                .all(|n| self.subtype(actual.get(n).unwrap(), expected.get(n).unwrap()))
    }

    fn check_parent(&self, index: usize) -> Result<()> {
        let child = self.declaration(u32::from_le_bytes(self.types[index]));
        let Some(parent_id) = child.parent else {
            return Ok(());
        };
        let parent = self.declaration(parent_id);
        if parent.final_ || parent.kind != child.kind {
            return Err(Error::Context);
        }
        if child.kind == 0x60 {
            if !self.fits_types(parent.fields, child.fields)
                || !self.fits_types(child.results, parent.results)
            {
                return Err(Error::Operand);
            }
        } else {
            for n in 0..parent.fields.len() {
                let a = child.fields.get(n).ok_or(Error::Operand)?;
                let b = parent.fields.get(n).unwrap();
                // Packed storage is invariant. Immutable reference fields
                // can narrow. Mutable fields must agree in both directions.
                if (a & MUTABLE) != (b & MUTABLE)
                    || !self.subtype(storage(a), storage(b))
                    || (a & MUTABLE) != 0 && !self.subtype(storage(b), storage(a))
                {
                    return Err(Error::Operand);
                }
            }
        }
        Ok(())
    }
}

impl Catalog<'_> {
    pub(super) fn rec_group(&mut self, buf: &mut [u8], r: &mut Read<'_>) -> Result<()> {
        let n = group_count(r)?;
        self.storage(buf, n.checked_mul(4).ok_or(Error::Overflow)?)?;
        let (head, ids) = buf.split_at_mut(self.slots.len);
        let (head, normalized) = head.split_at_mut(head.len() - self.slots.normalized);
        let (_, dictionary) = head.split_at_mut(head.len() - self.slots.dictionary);
        let first = self.types;
        intern(
            r,
            self.profile,
            first,
            n,
            normalized,
            dictionary,
            ids.as_chunks_mut::<4>().0,
        )?;
        self.types += n;
        let ctx = self.context(buf).0;
        for idx in first..first + n {
            ctx.check_parent(idx)?;
        }
        Ok(())
    }
}
