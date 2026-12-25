//! Operand and control type checker. Values grow from the start of the buffer, control
//! frames from the end. Neither deep nesting nor calls recurse on the host.
use super::*;
mod gc_ops;

const UNKNOWN: Ty = 0;
const FUNCTION: u8 = 0;
const LOOP: u8 = 3;
const IF: u8 = 4;
const ELSE: u8 = 5;
const DEAD: u8 = 0x80;
// MVP control frames hold an inline result type and u32 height. Extended
// frames can carry a type index and use a native height for multi-result calls.
const SMALL: usize = 6;
const LARGE: usize = 6 + size_of::<usize>();

pub(super) fn constant_bound(len: usize) -> Result<usize> {
    len.checked_mul(8)
        .and_then(|n| n.checked_add(LARGE))
        .ok_or(Error::Overflow)
}

pub(super) fn constant(
    ctx: &Context<'_>,
    ty: Ty,
    expression: &[u8],
    buf: &mut [u8],
    at: &mut Diagnostic,
) -> Result<()> {
    let frame_pos = buf.len();
    let mut machine = Stack {
        ctx,
        function: Signature {
            params: Types::EMPTY,
            results: Types::One(ty),
        },
        buf,
        width: LARGE,
        item_width: 8,
        top: 0,
        depth: 0,
        frame_pos,
        cur: Control::EMPTY,
        initialized: &mut [],
        assigned: 0,
    };
    machine.check(
        &Locals {
            params: Types::EMPTY,
            groups: &[],
            group_count: 0,
            stride: 12,
        },
        expression,
        at,
    )
}

pub(super) fn bound(
    profile: Profile,
    arity: usize,
    code: &[u8],
    replacement: usize,
) -> Result<usize> {
    let frame = if profile == MVP { SMALL } else { LARGE };
    let item_width = types::width(profile);
    // Openers occupy at least two bytes. Allow an extra result vector at
    // calls, frame changes and br_if. Counting candidate bytes is a bound
    // even if the body contains an undecodable expression being repaired.
    let budget = |len: usize, candidates: usize| {
        let extra = candidates
            .checked_mul(arity)
            .and_then(|n| n.checked_mul(item_width))
            .ok_or(Error::Overflow)?;
        len.checked_mul(frame / 2)
            .and_then(|n| n.checked_add(frame))
            .and_then(|n| n.checked_add(extra))
            .ok_or(Error::Overflow)
    };
    if profile == MVP {
        return budget(code.len().max(replacement), 0);
    }
    // A flat sequence of operators needs no nesting allowance. Avoid
    // multiplying an entire existing body by the largest signature.
    let mut opens = 0usize;
    let mut candidates = 0usize;
    for &byte in code {
        opens += usize::from(matches!(byte, 2..=4 | 0x1f));
        candidates += usize::from(
            matches!(byte, 2..=5 | 11 | 13 | 16 | 17 | 0x1f)
                || item_width > 1 && matches!(byte, 20 | 0xd5 | 0xd6)
                || profile.options & GC != 0 && byte == 0xfb,
        );
    }
    let controls = (1 + opens.min(code.len() / 2))
        .checked_mul(frame)
        .ok_or(Error::Overflow)?;
    let known = candidates
        .checked_mul(arity - 1)
        .and_then(|n| n.checked_add(code.len()))
        .and_then(|n| n.checked_mul(item_width))
        .and_then(|n| n.checked_add(controls))
        .ok_or(Error::Overflow)?;
    let stack = known.max(budget(replacement, replacement)?);
    if profile.options & (FUNCTION_REFERENCES | EXCEPTIONS) != 0 {
        let writes = code
            .iter()
            .filter(|&&b| matches!(b, 0x21 | 0x22))
            .count()
            .min(code.len() / 2);
        let entries = writes
            .max(replacement / 2)
            .checked_mul(8)
            .ok_or(Error::Overflow)?;
        return stack.checked_add(entries).ok_or(Error::Overflow);
    }
    Ok(stack)
}

struct Locals<'a> {
    params: Types<'a>,
    groups: &'a [u8],
    group_count: usize,
    stride: usize,
}

impl Locals<'_> {
    #[inline]
    fn get(&self, n: u32) -> Result<Ty> {
        if let Types::Plain(b) = self.params {
            if let Some(&ty) = b.get(n as usize) {
                return Ok(Ty::from(ty));
            }
        } else if let Some(ty) = self.params.get(n as usize) {
            return Ok(ty);
        }
        let n = n - self.params.len() as u32;
        if self.group_count == 0 {
            return Err(Error::Range);
        }
        if self.group_count == 1 {
            let limit = u32::from_le_bytes([
                self.groups[0],
                self.groups[1],
                self.groups[2],
                self.groups[3],
            ]);
            if n < limit {
                return Ok(if self.stride == 5 {
                    Ty::from(self.groups[4])
                } else {
                    types::load(&self.groups[4..self.stride])
                });
            }
            return Err(Error::Range);
        }
        // A group holds an exclusive local index followed by the value type.
        // Parameter types stay borrowed, and repeated declarations never expand.
        let (mut lo, mut hi) = (0, self.group_count);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let off = mid * self.stride;
            let limit = u32::from_le_bytes(self.groups[off..][..4].try_into().unwrap());
            if n < limit { hi = mid } else { lo = mid + 1 }
        }
        let group = self.groups[lo * self.stride..]
            .get(..self.stride)
            .ok_or(Error::Range)?;
        Ok(if self.stride == 5 {
            Ty::from(group[4])
        } else {
            types::load(&group[4..])
        })
    }
}

pub(super) fn check_function(
    ctx: &Context<'_>,
    sig: Signature<'_>,
    body: Body<'_>,
    replacement: Option<&[u8]>,
    work: &mut [u8],
    at: &mut Diagnostic,
) -> Result<()> {
    at.replacement = false;
    let offset = body.offset + (body.bytes.len() - body.expression.len());
    at.offset = offset - body.locals.len();
    let mut r = reader(body.locals);
    let groups = r.index()? as usize;
    let item_width = types::width(ctx.profile);
    let stride = 4 + item_width;
    let size = groups.checked_mul(stride).ok_or(Error::Overflow)?;
    if size > work.len() {
        return Err(Error::Scratch(size));
    }
    let (locals, stack) = work.split_at_mut(size);
    let mut nondefault = false;
    let mut limit = 0u32;
    for group in locals.chunks_exact_mut(stride) {
        limit = limit.checked_add(r.index()?).ok_or(Error::Overflow)?;
        group[..4].copy_from_slice(&limit.to_le_bytes());
        let ty = ctx.resolve(r.value(ctx.profile)?)?;
        types::store(&mut group[4..], ty);
        nondefault |= needs_init(ty);
    }
    let locals = Locals {
        params: sig.params,
        groups: locals,
        group_count: groups,
        stride,
    };
    at.replacement = replacement.is_some();
    at.offset = if at.replacement { 0 } else { offset };
    let expression = replacement.unwrap_or(body.expression);
    u32::try_from(expression.len()).map_err(|_| Error::Overflow)?;
    // Non-defaultable locals require a dominating assignment in this or an
    // outer frame. Bound storage by writes, never by a compressed local count.
    let tracker = if nondefault {
        expression
            .iter()
            .filter(|&&b| matches!(b, 0x21 | 0x22))
            .count()
            .min(expression.len() / 2)
            .checked_mul(8)
            .ok_or(Error::Overflow)?
    } else {
        0
    };
    let used = size.checked_add(tracker).ok_or(Error::Overflow)?;
    if stack.len() < tracker {
        return Err(Error::Scratch(used));
    }
    let (initialized, stack) = stack.split_at_mut(tracker);
    let frame_pos = stack.len();
    let mut machine = Stack {
        ctx,
        function: sig,
        item_width,
        width: if ctx.profile == MVP { SMALL } else { LARGE },
        buf: stack,
        top: 0,
        depth: 0,
        frame_pos,
        cur: Control::EMPTY,
        initialized: initialized.as_chunks_mut::<8>().0,
        assigned: 0,
    };
    machine
        .check(&locals, expression, at)
        .map_err(|e| adjust(e, used))
}

struct Stack<'a, 'b> {
    ctx: &'a Context<'a>,
    function: Signature<'a>,
    buf: &'b mut [u8],
    width: usize,
    item_width: usize,
    top: usize,
    depth: usize,
    frame_pos: usize,
    cur: Control,
    initialized: &'b mut [[u8; 8]],
    assigned: usize,
}

#[derive(Clone, Copy)]
struct Control {
    kind: u8,
    inline: u8,
    index: u32,
    height: usize,
    dead: bool,
}

impl Control {
    const EMPTY: Self = Self {
        kind: 0,
        inline: 0,
        index: 0,
        height: 0,
        dead: false,
    };
}

impl<'a> Stack<'a, '_> {
    #[cold]
    fn reserve(&self, extra: usize) -> Result<()> {
        let used_frames = self.buf.len() - self.frame_pos;
        let need = (self.top + used_frames)
            .checked_add(extra)
            .ok_or(Error::Overflow)?;
        if need > self.buf.len() {
            return Err(Error::Scratch(need));
        }
        Ok(())
    }

    #[inline]
    fn decode_frame(&self, pos: usize) -> Control {
        let b = &self.buf[pos..pos + self.width];
        let index = u32::from_le_bytes([b[2], b[3], b[4], b[5]]);
        let height = if self.width == SMALL {
            index as usize
        } else {
            let mut height = [0; size_of::<usize>()];
            height.copy_from_slice(&b[6..]);
            usize::from_le_bytes(height)
        };
        Control {
            kind: b[0] & !DEAD,
            inline: b[1],
            index,
            height,
            dead: b[0] & DEAD != 0,
        }
    }

    #[inline]
    fn enter(&mut self, kind: u8, inline: u8, index: u32) -> Result<()> {
        if self.frame_pos - self.top < self.width {
            self.reserve(self.width)?;
        }
        self.depth += 1;
        self.frame_pos -= self.width;
        let b = &mut self.buf[self.frame_pos..self.frame_pos + self.width];
        b[0] = kind;
        b[1] = inline;
        if self.width == SMALL {
            b[2..6].copy_from_slice(
                &u32::try_from(self.top)
                    .map_err(|_| Error::Overflow)?
                    .to_le_bytes(),
            );
        } else {
            b[2..6].copy_from_slice(&index.to_le_bytes());
            b[6..].copy_from_slice(&self.top.to_le_bytes());
        }
        self.cur = Control {
            kind,
            inline,
            index,
            height: self.top,
            dead: false,
        };
        Ok(())
    }

    #[inline]
    fn frame(&self, level: u32) -> Result<Control> {
        if level == 0 && self.depth > 0 {
            return Ok(self.cur);
        }
        if level as usize >= self.depth {
            return Err(Error::Range);
        }
        Ok(self.decode_frame(self.frame_pos + (level as usize) * self.width))
    }

    #[inline]
    fn signature(&self, f: Control) -> Result<Signature<'a>> {
        if f.kind == FUNCTION {
            return Ok(self.function);
        }
        if f.inline == 0 {
            return self.ctx.signature(f.index);
        }
        let results = match f.inline {
            EMPTY => Types::EMPTY,
            0x63 | 0x64 => Types::One(
                self.ctx
                    .resolve(reference::indexed(f.index, f.inline == 0x63))?,
            ),
            _ => Types::One(f.inline.into()),
        };
        Ok(Signature {
            params: Types::EMPTY,
            results,
        })
    }

    #[inline]
    fn label(&self, level: u32) -> Result<Types<'a>> {
        let f = self.frame(level)?;
        let ty = self.signature(f)?;
        Ok(if f.kind == LOOP {
            ty.params
        } else {
            ty.results
        })
    }

    #[inline]
    fn unreachable(&mut self) -> Result<()> {
        if self.depth == 0 {
            return Err(Error::Range);
        }
        self.top = self.cur.height;
        self.cur.dead = true;
        self.buf[self.frame_pos] |= DEAD;
        Ok(())
    }

    #[inline]
    fn push(&mut self, ty: Ty) -> Result<()> {
        if self.item_width == 1 {
            if self.top >= self.frame_pos {
                self.reserve(1)?;
            }
            self.buf[self.top] = ty as u8;
            self.top += 1;
            return Ok(());
        }
        if self.frame_pos - self.top < self.item_width {
            self.reserve(self.item_width)?;
        }
        types::store(&mut self.buf[self.top..][..self.item_width], ty);
        self.top += self.item_width;
        Ok(())
    }

    #[inline]
    fn push_types(&mut self, list: Types<'_>) -> Result<()> {
        if list.is_empty() {
            return Ok(());
        }
        let n = if self.item_width == 1 {
            list.len()
        } else {
            list.len()
                .checked_mul(self.item_width)
                .ok_or(Error::Overflow)?
        };
        if self.frame_pos - self.top < n {
            self.reserve(n)?;
        }
        let dst = &mut self.buf[self.top..][..n];
        if let (Types::Plain(values), 1) = (list, self.item_width) {
            dst.copy_from_slice(values);
        } else {
            for (i, b) in dst.chunks_exact_mut(self.item_width).enumerate() {
                types::store(b, list.get(i).unwrap());
            }
        }
        self.top += n;
        Ok(())
    }

    #[inline]
    fn pop(&mut self, ty: Ty) -> Result<Ty> {
        if self.depth == 0 {
            return Err(Error::Range);
        }
        if self.item_width == 1 {
            if self.top == self.cur.height {
                return if self.cur.dead {
                    Ok(ty)
                } else {
                    Err(Error::Operand)
                };
            }
            self.top -= 1;
            let actual = Ty::from(self.buf[self.top]);
            if actual == ty || actual == UNKNOWN {
                return Ok(ty);
            }
            return if ty == UNKNOWN || self.ctx.subtype(actual, ty) {
                Ok(actual)
            } else {
                Err(Error::Operand)
            };
        }
        if self.top == self.cur.height {
            return if self.cur.dead {
                Ok(ty)
            } else {
                Err(Error::Operand)
            };
        }
        self.top -= self.item_width;
        let actual = types::load(&self.buf[self.top..][..self.item_width]);
        if actual == ty || actual == UNKNOWN {
            Ok(ty)
        } else if ty == UNKNOWN || self.ctx.subtype(actual, ty) {
            Ok(actual)
        } else {
            Err(Error::Operand)
        }
    }

    #[inline]
    fn pop_types(&mut self, list: Types<'_>) -> Result<()> {
        if list.is_empty() {
            return Ok(());
        }
        if self.depth == 0 {
            return Err(Error::Range);
        }
        let f = self.cur;
        if let (Types::Plain(expected), 1) = (list, self.item_width)
            && !f.dead
            && self.top - f.height >= expected.len()
        {
            let start = self.top - expected.len();
            for (&actual, &exp) in self.buf[start..self.top].iter().zip(expected.iter()) {
                if actual != exp
                    && actual != 0
                    && !self.ctx.subtype(Ty::from(actual), Ty::from(exp))
                {
                    return Err(Error::Operand);
                }
            }
            self.top = start;
            return Ok(());
        }
        let available = if self.item_width == 1 {
            self.top - f.height
        } else {
            (self.top - f.height) >> 3
        };
        if available < list.len() && !f.dead {
            return Err(Error::Operand);
        }
        let consumed = available.min(list.len());
        let start = self.top - consumed * self.item_width;
        for (i, b) in self.buf[start..self.top]
            .chunks_exact(self.item_width)
            .enumerate()
        {
            let actual = types::load(b);
            if actual != UNKNOWN
                && !self
                    .ctx
                    .subtype(actual, list.get(list.len() - consumed + i).unwrap())
            {
                return Err(Error::Operand);
            }
        }
        self.top = start;
        Ok(())
    }

    fn pop_many(&mut self, list: &[Ty]) -> Result<()> {
        for &ty in list.iter().rev() {
            self.pop(ty)?;
        }
        Ok(())
    }

    #[inline]
    fn leave(&mut self, is_else: bool) -> Result<()> {
        if self.depth == 0 {
            return Err(Error::Range);
        }
        let f = self.cur;
        let sig = self.signature(f)?;
        // An omitted else is an empty arm with the same input and output types.
        if is_else && f.kind != IF
            || !is_else && f.kind == IF && !self.ctx.fits_types(sig.params, sig.results)
        {
            return Err(Error::Context);
        }
        self.pop_types(sig.results)?;
        if self.top != f.height {
            return Err(Error::Operand);
        }
        while self.assigned > 0
            && self.initialized[self.assigned - 1][4..] == (self.depth as u32).to_le_bytes()
        {
            self.assigned -= 1;
        }
        self.depth -= 1;
        self.frame_pos += self.width;
        if self.depth > 0 {
            self.cur = self.decode_frame(self.frame_pos);
        }
        if is_else {
            self.enter(ELSE, f.inline, f.index)?;
            self.push_types(sig.params)
        } else if f.kind != FUNCTION {
            self.push_types(sig.results)
        } else {
            Ok(())
        }
    }

    fn check(&mut self, locals: &Locals<'_>, bytes: &[u8], at: &mut Diagnostic) -> Result<()> {
        self.enter(FUNCTION, EMPTY, 0)?;
        let ctx = self.ctx;
        let p = ctx.profile;
        let multi = p.options & MULTI_MEMORY != 0;
        let mut r = Read {
            b: bytes,
            pos: 0,
            last: true,
        };
        let base_offset = at.offset;
        while r.pos < r.b.len() {
            let op_pos = r.pos;
            if let Err(e) = self.step_op(&mut r, locals, p, multi, base_offset, op_pos) {
                at.offset = base_offset + op_pos;
                return Err(e);
            }
        }
        at.offset = base_offset + r.pos;
        if self.depth != 0 {
            return Err(Error::Truncated);
        }
        Ok(())
    }

    #[inline]
    fn step_op(
        &mut self,
        r: &mut Read<'_>,
        locals: &Locals<'_>,
        p: Profile,
        multi: bool,
        base_offset: usize,
        op_pos: usize,
    ) -> Result<()> {
        if self.depth == 0 {
            return Err(Error::Context);
        }
        let ctx = self.ctx;
        let op = r.byte()?;
        match op {
            0x00 => self.unreachable()?,
            0x01 => {}
            0x02..=0x04
                if !(matches!(r.b.get(op_pos + 1), Some(0x63 | 0x64))
                    && p.options & (EXCEPTIONS | FUNCTION_REFERENCES) != 0) =>
            {
                let t = r.leb(33, true)? as i64;
                if !block_type(t, p) || t < 0 && r.pos - op_pos != 2 {
                    return Err(Error::Invalid);
                }
                if op == 0x04 {
                    self.pop(I32)?;
                }
                if t < 0 {
                    self.enter(op, (128 + t) as u8, 0)?;
                } else {
                    let sig = ctx.signature(t as u32)?;
                    self.pop_types(sig.params)?;
                    self.enter(op, 0, t as u32)?;
                    self.push_types(sig.params)?;
                }
            }
            0x05 => self.leave(true)?,
            0x0b => self.leave(false)?,
            0x0c => {
                let ty = self.label(r.index()?)?;
                self.pop_types(ty)?;
                self.unreachable()?;
            }
            0x0d => {
                let ty = self.label(r.index()?)?;
                self.pop(I32)?;
                self.pop_types(ty)?;
                self.push_types(ty)?;
            }
            0x0e => {
                let count = r.index()?;
                let start = r.pos;
                for _ in 0..count {
                    r.index()?;
                }
                let v = &r.b[start..r.pos];
                let default = r.index()?;
                let ty = self.label(default)?;
                self.pop(I32)?;
                for d in depths(v) {
                    let target = self.label(d?)?;
                    if target.len() != ty.len() || p == MVP && !ctx.fits_types(target, ty) {
                        return Err(Error::Operand);
                    }
                    let saved = self.top;
                    self.pop_types(target)?;
                    self.top = saved;
                }
                self.pop_types(ty)?;
                self.unreachable()?;
            }
            0x0f => {
                self.pop_types(self.function.results)?;
                self.unreachable()?;
            }
            0x10 => {
                let target = ctx.function(r.index()?)?;
                self.pop_types(target.params)?;
                self.push_types(target.results)?;
            }
            0x11 => {
                let index = r.index()?;
                let table = r.reserved(p.mode > 1)?;
                let (addr, ty) = ctx.table(table)?;
                if !ctx.subtype(ty, FUNCREF) {
                    return Err(Error::Operand);
                }
                self.pop(addr)?;
                let target = ctx.signature(index)?;
                self.pop_types(target.params)?;
                self.push_types(target.results)?;
            }
            0x1a => {
                self.pop(UNKNOWN)?;
            }
            0x1b => {
                self.pop(I32)?;
                let ty = self.pop(UNKNOWN)?;
                let ty = self.pop(ty)?;
                if reference(ty) {
                    return Err(Error::Operand);
                }
                self.push(ty)?;
            }
            0x20..=0x22 => {
                let n = r.index()?;
                let ty = locals.get(n)?;
                if op != 0x20 {
                    self.pop(ty)?;
                }
                if needs_init(ty) && n as usize >= locals.params.len() {
                    if op == 0x20 {
                        if !self.initialized[..self.assigned]
                            .iter()
                            .any(|row| row[..4] == n.to_le_bytes())
                        {
                            return Err(Error::Context);
                        }
                    } else {
                        let slot = self
                            .initialized
                            .get_mut(self.assigned)
                            .ok_or(Error::Overflow)?;
                        slot[..4].copy_from_slice(&n.to_le_bytes());
                        slot[4..].copy_from_slice(&(self.depth as u32).to_le_bytes());
                        self.assigned += 1;
                    }
                }
                if op != 0x21 {
                    self.push(ty)?;
                }
            }
            0x23 => {
                let ty = ctx.global(r.index()?)?;
                self.push(ty & !MUTABLE)?;
            }
            0x24 => {
                let ty = ctx.global(r.index()?)?;
                if ty & MUTABLE == 0 {
                    return Err(Error::Context);
                }
                self.pop(ty & !MUTABLE)?;
            }
            0x28..=0x3e => {
                let (alignment, memory, offset) = r.memarg_raw(p, 63)?;
                let addr = ctx.memory(memory)?;
                if addr == I32 && offset > u64::from(u32::MAX) {
                    return Err(Error::Range);
                }
                let (ty, max) = MEMORY_TABLE[(op - 0x28) as usize];
                if alignment > max {
                    return Err(Error::Invalid);
                }
                if op >= 0x36 {
                    self.pop(Ty::from(ty))?;
                }
                self.pop(addr)?;
                if op < 0x36 {
                    self.push(Ty::from(ty))?;
                }
            }
            0x3f => {
                let addr = ctx.memory(r.reserved(multi)?)?;
                self.push(addr)?;
            }
            0x40 => {
                let addr = ctx.memory(r.reserved(multi)?)?;
                self.pop(addr)?;
                self.push(addr)?;
            }
            0x41 => {
                r.leb(32, true)?;
                self.push(I32)?;
            }
            0x42 => {
                r.leb(64, true)?;
                self.push(I64)?;
            }
            0x43 => {
                r.take(4)?;
                self.push(F32)?;
            }
            0x44 => {
                r.take(8)?;
                self.push(F64)?;
            }
            0x45..=0xc4 => {
                if !supported_single(op, p) {
                    return Err(Error::Profile);
                }
                let (inp, cnt, out_ty) = NUMERIC_TABLE[(op - 0x45) as usize];
                if self.item_width == 1 && !self.cur.dead {
                    if cnt == 2 && self.top - self.cur.height >= 2 {
                        let a = self.buf[self.top - 1];
                        let b = self.buf[self.top - 2];
                        if (a == inp || a == 0) && (b == inp || b == 0) {
                            self.buf[self.top - 2] = out_ty;
                            self.top -= 1;
                            return Ok(());
                        }
                    } else if cnt == 1 && self.top - self.cur.height >= 1 {
                        let a = self.buf[self.top - 1];
                        if a == inp || a == 0 {
                            self.buf[self.top - 1] = out_ty;
                            return Ok(());
                        }
                    }
                }
                for _ in 0..cnt {
                    self.pop(Ty::from(inp))?;
                }
                self.push(Ty::from(out_ty))?;
            }
            _ => {
                let i = decode(
                    p,
                    &r.b[op_pos..],
                    (base_offset + op_pos) as u64,
                    State::default(),
                    true,
                )?
                .0;
                if !i.available {
                    return Err(Error::Profile);
                }
                self.apply(locals, &i)?;
                r.pos = op_pos + i.bytes.len();
            }
        }
        Ok(())
    }

    fn apply(&mut self, locals: &Locals<'_>, i: &Instruction<'_>) -> Result<()> {
        use Operand::*;
        let ctx = self.ctx;
        match (i.code, i.operands()) {
            (0, _) => self.unreachable(),
            (1, _) => Ok(()),
            (2..=4 | 0x1f, [block, ..]) => {
                if i.code == 0x1f {
                    for clause in exception::catches(i)? {
                        let label = self.label(clause.depth())?;
                        let params = if let Some(tag) = clause.tag() {
                            ctx.tag(tag)?
                        } else {
                            Types::EMPTY
                        };
                        let expected = if clause.has_ref() {
                            let Some((ty, prefix)) = label.split_last() else {
                                return Err(Error::Operand);
                            };
                            if !ctx.subtype(EXN, ty) {
                                return Err(Error::Operand);
                            }
                            prefix
                        } else {
                            label
                        };
                        if !ctx.fits_types(params, expected) {
                            return Err(Error::Operand);
                        }
                    }
                }
                if i.code == 4 {
                    self.pop(I32)?;
                }
                if let Bytes(bytes) = block {
                    let t = reference::RefType::parse(ctx.profile, bytes)?.tag();
                    if let Some(index) = reference::index(t) {
                        ctx.resolve(t)?;
                        return self.enter(i.code as u8, bytes[0], index);
                    }
                    return self.enter(i.code as u8, t as u8, 0);
                }
                let Signed(t) = block else {
                    return Err(Error::Operand);
                };
                if *t < 0 {
                    return self.enter(i.code as u8, (128 + t) as u8, 0);
                }
                let sig = ctx.signature(*t as u32)?;
                self.pop_types(sig.params)?;
                self.enter(i.code as u8, 0, *t as u32)?;
                self.push_types(sig.params)
            }
            (5 | 11, _) => self.leave(i.code == 5),
            (8, [Index(n)]) => {
                self.pop_types(ctx.tag(*n)?)?;
                self.unreachable()
            }
            (10, []) => {
                self.pop(EXNREF)?;
                self.unreachable()
            }
            (12 | 13, [Depth(depth)]) => {
                let ty = self.label(*depth)?;
                if i.code == 13 {
                    self.pop(I32)?;
                    self.pop_types(ty)?;
                    self.push_types(ty)
                } else {
                    self.pop_types(ty)?;
                    self.unreachable()
                }
            }
            (14, [Bytes(v), Depth(default)]) => {
                let ty = self.label(*default)?;
                self.pop(I32)?;
                for d in depths(v) {
                    let target = self.label(d?)?;
                    if target.len() != ty.len() || ctx.profile == MVP && !ctx.fits_types(target, ty)
                    {
                        return Err(Error::Operand);
                    }
                    // Core 2 compares each target with the same input stack.
                    // Unknown types in unreachable code can match either arm.
                    let saved = self.top;
                    self.pop_types(target)?;
                    self.top = saved;
                }
                self.pop_types(ty)?;
                self.unreachable()
            }
            (15, _) => {
                self.pop_types(self.function.results)?;
                self.unreachable()
            }
            (16..=21, [Index(index), rest @ ..]) => {
                let target = if matches!(i.code, 16 | 18) {
                    ctx.function(*index)?
                } else if matches!(i.code, 20 | 21) {
                    let expected = ctx.resolve(reference::indexed(*index, true))?;
                    self.pop(expected)?;
                    ctx.signature(*index)?
                } else {
                    let [Index(table)] = rest else {
                        return Err(Error::Operand);
                    };
                    let (addr, ty) = ctx.table(*table)?;
                    if !ctx.subtype(ty, FUNCREF) {
                        return Err(Error::Operand);
                    }
                    self.pop(addr)?;
                    ctx.signature(*index)?
                };
                self.pop_types(target.params)?;
                if matches!(i.code, 18 | 19 | 21) {
                    if !ctx.fits_types(target.results, self.function.results) {
                        return Err(Error::Operand);
                    }
                    self.unreachable()
                } else {
                    self.push_types(target.results)
                }
            }
            (0x1a, _) => self.pop(UNKNOWN).map(|_| ()),
            (0x1b, _) => {
                self.pop(I32)?;
                let ty = self.pop(UNKNOWN)?;
                let ty = self.pop(ty)?;
                if reference(ty) {
                    return Err(Error::Operand);
                }
                self.push(ty)
            }
            (0x1c, [Bytes(bytes)]) => {
                let mut r = reader(bytes);
                let ty = ctx.resolve(r.value(ctx.profile).map_err(|_| Error::Operand)?)?;
                if r.pos != bytes.len() {
                    return Err(Error::Operand);
                }
                self.pop_many(&[ty, ty, I32])?;
                self.push(ty)
            }
            (0x1c, _) => Err(Error::Operand),
            (0x20..=0x22, [Index(n)]) => {
                let ty = locals.get(*n)?;
                if i.code != 0x20 {
                    self.pop(ty)?;
                }
                if needs_init(ty) && *n as usize >= locals.params.len() {
                    if i.code == 0x20 {
                        if !self.initialized[..self.assigned]
                            .iter()
                            .any(|row| row[..4] == n.to_le_bytes())
                        {
                            return Err(Error::Context);
                        }
                    } else {
                        let slot = self
                            .initialized
                            .get_mut(self.assigned)
                            .ok_or(Error::Overflow)?;
                        slot[..4].copy_from_slice(&n.to_le_bytes());
                        slot[4..].copy_from_slice(&(self.depth as u32).to_le_bytes());
                        self.assigned += 1;
                    }
                }
                if i.code != 0x21 {
                    self.push(ty)?;
                }
                Ok(())
            }
            (0x23 | 0x24, [Index(n)]) => {
                let ty = ctx.global(*n)?;
                if i.code == 0x23 {
                    self.push(ty & !MUTABLE)
                } else if ty & MUTABLE != 0 {
                    self.pop(ty & !MUTABLE).map(|_| ())
                } else {
                    Err(Error::Context)
                }
            }
            (0x25 | 0x26, [Index(n)]) => {
                let (addr, ty) = ctx.table(*n)?;
                if i.code == 0x25 {
                    self.pop(addr)?;
                    self.push(ty)
                } else {
                    self.pop_many(&[addr, ty])
                }
            }
            (0x28..=0x3e, [Imm(alignment), ..]) => {
                let addr = ctx.address(i)?;
                let (ty, max) = memory_type(i.code);
                if *alignment > u64::from(max) {
                    return Err(Error::Invalid);
                }
                if i.code >= 0x36 {
                    self.pop(ty)?;
                }
                self.pop(addr)?;
                if i.code < 0x36 {
                    self.push(ty)?;
                }
                Ok(())
            }
            (0x3f | 0x40, [Index(n)]) => {
                let addr = ctx.memory(*n)?;
                if i.code == 0x40 {
                    self.pop(addr)?;
                }
                self.push(addr)
            }
            (0x41..=0x44, _) => self.push([I32, I64, F32, F64][i.code as usize - 0x41]),
            (0x45..=0xc4 | 0xfc00..=0xfc07, _) => {
                let (input, count, output) = numeric(i.code);
                for _ in 0..count {
                    self.pop(input)?;
                }
                self.push(output)
            }
            (0xd0, [Imm(ty)]) => self.push(*ty),
            (0xd0, [Index(n)]) => self.push(ctx.resolve(reference::indexed(*n, true))?),
            (0xd1, _) => {
                let v = self.pop(UNKNOWN)?;
                if v != UNKNOWN && !reference(v) {
                    return Err(Error::Operand);
                }
                self.push(I32)
            }
            (0xd2, [Index(n)]) => {
                if ctx.function_type(*n)? & DECLARED == 0 {
                    return Err(Error::Context);
                }
                self.push(ctx.func_ref(*n)?)
            }
            (0xd3, _) => {
                self.pop_many(&[EQREF, EQREF])?;
                self.push(I32)
            }
            (0xfb00..=0xfb1e, _) => self.gc(i),
            (0xd4..=0xd6, operands) => {
                let ty = self.pop(UNKNOWN)?;
                if ty != UNKNOWN && !reference(ty) {
                    return Err(Error::Operand);
                }
                let refined = nonnull(ty);
                if i.code == 0xd4 {
                    return self.push(refined);
                }
                let [Depth(depth)] = operands else {
                    return Err(Error::Operand);
                };
                let label = self.label(*depth)?;
                if i.code == 0xd5 {
                    self.pop_types(label)?;
                    self.push_types(label)?;
                    self.push(refined)
                } else {
                    let (last, prefix) = label.split_last().ok_or(Error::Operand)?;
                    if !reference(last) || refined != UNKNOWN && !ctx.subtype(refined, last) {
                        return Err(Error::Operand);
                    }
                    self.pop_types(prefix)?;
                    self.push_types(prefix)
                }
            }
            (0xfc08, [Index(data), Index(mem)]) => {
                ctx.data(*data)?;
                self.pop_many(&[ctx.memory(*mem)?, I32, I32])
            }
            (0xfc09, [Index(data)]) => ctx.data(*data),
            (0xfc0a, [Index(dst), Index(src)]) => {
                let d = ctx.memory(*dst)?;
                let s = ctx.memory(*src)?;
                self.pop_many(&[d, s, copy_length(d, s)])
            }
            (0xfc0b, [Index(mem)]) => {
                let addr = ctx.memory(*mem)?;
                self.pop_many(&[addr, I32, addr])
            }
            (0xfc0c, [Index(elem), Index(table)]) => {
                let (addr, ty) = ctx.table(*table)?;
                if !ctx.subtype(ctx.element(*elem)?, ty) {
                    return Err(Error::Operand);
                }
                self.pop_many(&[addr, I32, I32])
            }
            (0xfc0d, [Index(elem)]) => ctx.element(*elem).map(|_| ()),
            (0xfc0e, [Index(dst), Index(src)]) => {
                let (d, dt) = ctx.table(*dst)?;
                let (s, st) = ctx.table(*src)?;
                if !ctx.subtype(st, dt) {
                    return Err(Error::Operand);
                }
                self.pop_many(&[d, s, copy_length(d, s)])
            }
            (0xfc0f..=0xfc11, [Index(n)]) => {
                let (addr, ty) = ctx.table(*n)?;
                if i.code == 0xfc11 {
                    return self.pop_many(&[addr, ty, addr]);
                }
                if i.code == 0xfc0f {
                    self.pop_many(&[ty, addr])?;
                }
                self.push(addr)
            }
            _ => self.prefixed(i),
        }
    }

    fn prefixed(&mut self, i: &Instruction<'_>) -> Result<()> {
        let (inputs, result) = if let Some(op) = atomic::lookup(i.code) {
            (op.inputs, op.result)
        } else {
            let op = simd::lookup(i.code).ok_or(Error::Unsupported)?;
            (op.inputs, op.result)
        };
        let ctx = self.ctx;
        let ty = |v| -> Result<Ty> {
            Ok(match v {
                simd::Value::I32 => I32,
                simd::Value::I64 => I64,
                simd::Value::F32 => F32,
                simd::Value::F64 => F64,
                simd::Value::V128 => V128,
                simd::Value::Address => ctx.address(i)?,
            })
        };
        for &v in inputs.iter().rev() {
            self.pop(ty(v)?)?;
        }
        if let Some(result) = result {
            self.push(ty(result)?)?;
        }
        Ok(())
    }
}

fn copy_length(destination: Ty, source: Ty) -> Ty {
    if destination == I64 && source == I64 {
        I64
    } else {
        I32
    }
}

pub(crate) const fn memory_type(op: u32) -> (Ty, u8) {
    match op {
        0x28 | 0x36 => (I32, 2),
        0x29 | 0x37 => (I64, 3),
        0x2a | 0x38 => (F32, 2),
        0x2b | 0x39 => (F64, 3),
        0x2c | 0x2d | 0x3a => (I32, 0),
        0x2e | 0x2f | 0x3b => (I32, 1),
        0x30 | 0x31 | 0x3c => (I64, 0),
        0x32 | 0x33 | 0x3d => (I64, 1),
        0x34 | 0x35 | 0x3e => (I64, 2),
        _ => unreachable!(),
    }
}

const MEMORY_TABLE: [(u8, u8); 23] = {
    let mut table = [(0u8, 0u8); 23];
    let mut i = 0;
    while i < 23 {
        let (ty, max) = memory_type(0x28 + i as u32);
        table[i] = (ty as u8, max);
        i += 1;
    }
    table
};

const fn numeric(op: u32) -> (Ty, u8, Ty) {
    match op {
        0x45 | 0x67..=0x69 => (I32, 1, I32),
        0x46..=0x4f | 0x6a..=0x78 => (I32, 2, I32),
        0x50 | 0xa7 => (I64, 1, I32),
        0x51..=0x5a => (I64, 2, I32),
        0x5b..=0x60 => (F32, 2, I32),
        0x61..=0x66 => (F64, 2, I32),
        0x79..=0x7b => (I64, 1, I64),
        0x7c..=0x8a => (I64, 2, I64),
        0x8b..=0x91 => (F32, 1, F32),
        0x92..=0x98 => (F32, 2, F32),
        0x99..=0x9f => (F64, 1, F64),
        0xa0..=0xa6 => (F64, 2, F64),
        0xa8 | 0xa9 | 0xbc => (F32, 1, I32),
        0xaa | 0xab => (F64, 1, I32),
        0xac | 0xad => (I32, 1, I64),
        0xae | 0xaf => (F32, 1, I64),
        0xb0 | 0xb1 | 0xbd => (F64, 1, I64),
        0xb2 | 0xb3 | 0xbe => (I32, 1, F32),
        0xb4 | 0xb5 => (I64, 1, F32),
        0xb6 => (F64, 1, F32),
        0xb7 | 0xb8 => (I32, 1, F64),
        0xb9 | 0xba | 0xbf => (I64, 1, F64),
        0xbb => (F32, 1, F64),
        0xc0..=0xc1 => (I32, 1, I32),
        0xc2..=0xc4 => (I64, 1, I64),
        0xfc00..=0xfc01 => (F32, 1, I32),
        0xfc02..=0xfc03 => (F64, 1, I32),
        0xfc04..=0xfc05 => (F32, 1, I64),
        0xfc06..=0xfc07 => (F64, 1, I64),
        _ => unreachable!(),
    }
}

const NUMERIC_TABLE: [(u8, u8, u8); 128] = {
    let mut table = [(0u8, 0u8, 0u8); 128];
    let mut i = 0;
    while i < 128 {
        let (inp, cnt, out) = numeric(0x45 + i as u32);
        table[i] = (inp as u8, cnt, out as u8);
        i += 1;
    }
    table
};
