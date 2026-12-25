use super::*;
struct Head {
    bytes: [u8; 32],
    len: usize,
}
impl Head {
    fn heap(&mut self, heap: reference::HeapType) {
        let mut b = [0; 6];
        let len = heap.put(&mut b, 0);
        for &v in &b[..len] {
            self.byte(v)
        }
    }
    fn byte(&mut self, v: u8) {
        self.bytes[self.len] = v;
        self.len += 1
    }
    fn unsigned(&mut self, mut v: u64) {
        while v >= 128 {
            self.byte(v as u8 | 128);
            v >>= 7
        }
        self.byte(v as u8)
    }
    fn signed(&mut self, mut v: i64) {
        loop {
            let byte = v as u8 & 127;
            v >>= 7;
            if (v == 0 && byte & 64 == 0) || (v == -1 && byte & 64 != 0) {
                self.byte(byte);
                break;
            }
            self.byte(byte | 128)
        }
    }
    fn index(&mut self, x: u32, allowed: bool) -> Result<()> {
        if x != 0 && !allowed {
            return Err(Error::Profile);
        }
        self.unsigned(x as u64);
        Ok(())
    }
    fn memarg(&mut self, p: Profile, align: u64, memory: u32, offset: u64) -> Result<()> {
        if align >= 64 || p.options & MEMORY64 == 0 && offset > u32::MAX as u64 {
            return Err(Error::Range);
        }
        if memory > 0 {
            self.unsigned(align | 64);
            self.index(memory, p.options & MULTI_MEMORY != 0)?
        } else {
            self.unsigned(align)
        }
        self.unsigned(offset);
        Ok(())
    }
}
/// Canonical scalar LEBs. Preserve the borrowed br_table payload, including padding.
pub fn encode(i: &Instruction<'_>, _: u64, out: &mut [u8]) -> Result<usize> {
    let p = i.profile;
    check(p)?;
    let c = i.code;
    if name(c).is_none() || i.modifiers != 0 {
        return Err(Error::Invalid);
    }
    if !i.available || !supported(c, p) {
        return Err(Error::Profile);
    }
    let mut h = Head {
        bytes: [0; 32],
        len: 0,
    };
    let ops = i.operands();
    if i.operands[ops.len()..].iter().any(|o| *o != Operand::None) {
        return Err(Error::Operand);
    }
    if let Some(op) = gc::lookup(c) {
        use gc::Immediate;
        h.byte(0xfb);
        h.unsigned((c & 255).into());
        match op.checked(i)? {
            Immediate::Heap(heap) => h.heap(heap),
            Immediate::Branch { depth, from, to } => {
                h.byte(u8::from(from.nullable) | (u8::from(to.nullable) << 1));
                h.unsigned(depth.into());
                h.heap(from.heap);
                h.heap(to.heap);
            }
            _ => {
                for arg in ops {
                    h.unsigned(match arg {
                        Operand::Index(n) => u64::from(*n),
                        Operand::Imm(n) => *n,
                        _ => return Err(Error::Operand),
                    });
                }
            }
        }
        return emit(out, &h.bytes[..h.len]);
    }
    if let Some(op) = atomic::lookup(c) {
        h.byte(0xfe);
        h.unsigned((c & 255).into());
        match op.immediate(p, ops)? {
            atomic::Immediate::Fence => h.byte(0),
            atomic::Immediate::Memory { memory, offset } => {
                h.memarg(p, op.align.ok_or(Error::Operand)?.into(), memory, offset)?
            }
        }
        return emit(out, &h.bytes[..h.len]);
    }
    if let Some((sub, op)) = simd::resolve(c) {
        use simd::Immediate;
        h.byte(0xfd);
        h.unsigned(sub.into());
        match op.immediate(p, ops)? {
            Immediate::None => (),
            Immediate::Vector(bytes) | Immediate::Shuffle(bytes) => {
                for &b in bytes {
                    h.byte(b);
                }
            }
            Immediate::Lane(index) => h.byte(index),
            Immediate::Memory {
                align,
                memory,
                offset,
                lane,
            } => {
                h.memarg(p, align.into(), memory, offset)?;
                if let Some(index) = lane {
                    h.byte(index);
                }
            }
        }
        return emit(out, &h.bytes[..h.len]);
    }
    let mut tail = Head {
        bytes: [0; 32],
        len: 0,
    };
    let mut payload = &[][..];
    let mut typed = None;
    if c >= 0xfc00 {
        h.byte(0xfc);
        h.byte(c as u8)
    } else {
        h.byte(c as u8)
    }
    let multi = p.options & MULTI_MEMORY != 0;
    use Operand::{Bytes, Depth, Imm, Index, Signed};
    match (c, ops) {
        (2..=4, [block]) | (0x1f, [block, Bytes(_)]) => {
            exception::check_block(*block, p)?;
            match block {
                Signed(t) => h.signed(*t),
                Bytes(b) => {
                    let mut buf = [0; 6];
                    let Bytes(canonical) = reference::RefType::parse(p, b)?.operand(p, &mut buf)?
                    else {
                        unreachable!()
                    };
                    for &v in canonical {
                        h.byte(v);
                    }
                }
                _ => return Err(Error::Operand),
            }
            if let Some(Bytes(bytes)) = ops.get(1) {
                h.unsigned(exception::catches(i)?.len() as u64);
                payload = bytes;
            }
        }
        (12 | 13 | 0xd5 | 0xd6, [Depth(d)]) => h.unsigned(*d as u64),
        (14, [Bytes(b), Depth(d)]) => {
            let mut count = 0u32;
            for v in depths(b) {
                v?;
                count = count.checked_add(1).ok_or(Error::Overflow)?
            }
            h.unsigned(count as u64);
            payload = b;
            tail.unsigned(*d as u64)
        }
        (
            8 | 0x10 | 0x12 | 0x14 | 0x15 | 0x20..=0x26 | 0xd2 | 0xfc09 | 0xfc0d | 0xfc0f..=0xfc11,
            [Index(x)],
        ) => h.unsigned(*x as u64),
        (0x11 | 0x13, [Index(x), Index(y)]) => {
            h.unsigned(*x as u64);
            h.index(*y, p.mode > 1)?
        }
        (0x1c, [Bytes(b)]) => {
            let (n, len) = reference::translate(p, b, Ok, None).map_err(|_| Error::Operand)?;
            h.unsigned(n as u64);
            if len != b.len() {
                typed = Some((*b, len))
            } else {
                payload = b
            }
        }
        (0x28..=0x3e, [Imm(a), Index(m), Imm(off)]) => h.memarg(p, *a, *m, *off)?,
        (0x3f | 0x40 | 0xfc0b, [Index(m)]) => h.index(*m, multi)?,
        (0x41 | 0x42, [Signed(v)]) => {
            if c == 0x41 && i32::try_from(*v).is_err() {
                return Err(Error::Range);
            }
            h.signed(*v)
        }
        (0x43 | 0x44, [Imm(v)]) => {
            let n = if c == 0x43 {
                if *v > u32::MAX as u64 {
                    return Err(Error::Range);
                }
                4
            } else {
                8
            };
            for b in &v.to_le_bytes()[..n] {
                h.byte(*b)
            }
        }
        (0xd0, [Imm(v @ (0x6f | 0x70))]) => h.byte(*v as u8),
        (0xd0, [Imm(v @ (0x6a..=0x6e | 0x71))]) if p.options & GC != 0 => h.byte(*v as u8),
        (0xd0, [Imm(0x6a..=0x6e | 0x71)]) => return Err(Error::Profile),
        (0xd0, [Index(n)]) if p.options & FUNCTION_REFERENCES != 0 => h.signed(i64::from(*n)),
        (0xd0, [Imm(v @ (0x72 | 0x73))]) if p.options & FUNCTION_REFERENCES != 0 => {
            h.byte(*v as u8)
        }
        (0xd0, [Index(_) | Imm(0x72 | 0x73)]) => return Err(Error::Profile),
        (0xd0, [Imm(v @ (0x69 | 0x74))]) if p.options & EXCEPTIONS != 0 => h.byte(*v as u8),
        (0xd0, [Imm(0x69 | 0x74)]) => return Err(Error::Profile),
        (0xfc08 | 0xfc0a | 0xfc0c | 0xfc0e, [Index(x), Index(y)]) => {
            h.index(*x, c != 0xfc0a || multi)?;
            h.index(*y, c >= 0xfc0c || multi)?
        }
        (
            0
            | 1
            | 5
            | 10
            | 11
            | 15
            | 0x1a
            | 0x1b
            | 0x45..=0xc4
            | 0xd1
            | 0xd3
            | 0xd4
            | 0xfc00..=0xfc07,
            [],
        ) => (),
        _ => return Err(Error::Operand),
    }
    let n = typed
        .map_or(payload.len(), |(_, len)| len)
        .checked_add(h.len + tail.len)
        .ok_or(Error::Overflow)?;
    if out.len() < n {
        return Err(Error::Capacity(n));
    }
    out[..h.len].copy_from_slice(&h.bytes[..h.len]);
    if let Some((b, _)) = typed {
        reference::translate(p, b, Ok, Some(&mut out[h.len..n]))?;
        return Ok(n);
    }
    out[h.len..n - tail.len].copy_from_slice(payload);
    out[n - tail.len..n].copy_from_slice(&tail.bytes[..tail.len]);
    Ok(n)
}
