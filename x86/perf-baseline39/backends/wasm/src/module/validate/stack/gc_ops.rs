//! Core 3.0 GC operand typing, including segment and field constraints.
use super::*;
use gc_types::{packed, storage, unpack};

fn writable(field: Ty) -> Result<()> {
    if field & MUTABLE != 0 {
        Ok(())
    } else {
        Err(Error::Context)
    }
}

impl Stack<'_, '_> {
    fn pop_repeat(&mut self, ty: Ty, count: u32) -> Result<()> {
        let frame = self.frame(0)?;
        let available = (self.top - frame.height) / self.item_width;
        if !frame.dead && count as usize > available {
            return Err(Error::Operand);
        }
        // A polymorphic prefix in dead code cannot require billions of pops.
        for _ in 0..available.min(count as usize) {
            self.pop(ty)?;
        }
        Ok(())
    }

    pub(super) fn gc(&mut self, i: &Instruction<'_>) -> Result<()> {
        use gc::Immediate::*;
        let ctx = self.ctx;
        let arg = gc::lookup(i.code)
            .ok_or(Error::Unsupported)?
            .immediate(i.operands())?;
        let id = |n| ctx.resolve(reference::indexed(n, true));
        let field = |n| ctx.definition(n, 0x5e)?.fields.get(0).ok_or(Error::Operand);
        match (i.code, arg) {
            (0xfb00 | 0xfb01, Type(n)) => {
                let fields = ctx.definition(n, 0x5f)?.fields;
                for k in (0..fields.len()).rev() {
                    let ty = unpack(fields.get(k).unwrap());
                    if i.code == 0xfb00 {
                        self.pop(ty)?;
                    } else if needs_init(ty) {
                        return Err(Error::Operand);
                    }
                }
                self.push(nonnull(id(n)?))
            }
            (0xfb02..=0xfb05, Field { ty, field }) => {
                let f = ctx
                    .definition(ty, 0x5f)?
                    .fields
                    .get(field as usize)
                    .ok_or(Error::Range)?;
                if i.code == 0xfb05 {
                    writable(f)?;
                    self.pop_many(&[id(ty)?, unpack(f)])
                } else {
                    if packed(f) != (i.code != 0xfb02) {
                        return Err(Error::Operand);
                    }
                    self.pop(id(ty)?)?;
                    self.push(unpack(f))
                }
            }
            (0xfb06 | 0xfb07, Type(n)) => {
                let t = unpack(field(n)?);
                self.pop(I32)?;
                if i.code == 0xfb06 {
                    self.pop(t)?;
                } else if needs_init(t) {
                    return Err(Error::Operand);
                }
                self.push(nonnull(id(n)?))
            }
            (0xfb08, Fixed { ty, count }) => {
                self.pop_repeat(unpack(field(ty)?), count)?;
                self.push(nonnull(id(ty)?))
            }
            (0xfb09 | 0xfb12, Data { ty, data }) => {
                let f = field(ty)?;
                ctx.data(data)?;
                if reference(unpack(f)) {
                    return Err(Error::Operand);
                }
                self.array_segment(i.code == 0xfb09, f, id(ty)?)
            }
            (0xfb0a | 0xfb13, Element { ty, element }) => {
                let f = field(ty)?;
                if !ctx.subtype(ctx.element(element)?, unpack(f)) {
                    return Err(Error::Operand);
                }
                self.array_segment(i.code == 0xfb0a, f, id(ty)?)
            }
            (0xfb0b..=0xfb0d, Type(n)) => {
                let f = field(n)?;
                if packed(f) != (i.code != 0xfb0b) {
                    return Err(Error::Operand);
                }
                self.pop_many(&[id(n)?, I32])?;
                self.push(unpack(f))
            }
            (0xfb0e | 0xfb10, Type(n)) => {
                let f = field(n)?;
                writable(f)?;
                if i.code == 0xfb10 {
                    self.pop(I32)?;
                }
                self.pop_many(&[id(n)?, I32, unpack(f)])
            }
            (0xfb0f, None) => {
                self.pop(ARRAYREF)?;
                self.push(I32)
            }
            (
                0xfb11,
                Copy {
                    destination,
                    source,
                },
            ) => {
                let dst = field(destination)?;
                let src = field(source)?;
                writable(dst)?;
                if !ctx.subtype(storage(src), storage(dst)) {
                    return Err(Error::Operand);
                }
                self.pop_many(&[id(destination)?, I32, id(source)?, I32, I32])
            }
            (0xfb14..=0xfb17, Heap(heap)) => {
                let ty = ctx.resolve(
                    reference::RefType {
                        heap,
                        nullable: i.code & 1 != 0,
                    }
                    .tag(),
                )?;
                self.pop(ctx.top_type(ty))?;
                self.push(if i.code <= 0xfb15 { I32 } else { ty })
            }
            (0xfb18 | 0xfb19, Branch { depth, from, to }) => {
                let src = ctx.resolve(from.tag())?;
                let dst = ctx.resolve(to.tag())?;
                if !ctx.subtype(dst, src) {
                    return Err(Error::Operand);
                }
                let rest = if to.nullable { nonnull(src) } else { src };
                let (taken, fall) = if i.code == 0xfb18 {
                    (dst, rest)
                } else {
                    (rest, dst)
                };
                let (last, prefix) = self.label(depth)?.split_last().ok_or(Error::Operand)?;
                if !ctx.subtype(taken, last) {
                    return Err(Error::Operand);
                }
                self.pop(src)?;
                self.pop_types(prefix)?;
                self.push_types(prefix)?;
                self.push(fall)
            }
            (0xfb1a | 0xfb1b, None) => {
                let (from, to) = if i.code == 0xfb1a {
                    (EXTERNREF, ANYREF)
                } else {
                    (ANYREF, EXTERNREF)
                };
                let input = self.pop(UNKNOWN)?;
                if input != UNKNOWN && !ctx.subtype(input, from) {
                    return Err(Error::Operand);
                }
                self.push(if input == UNKNOWN || needs_init(input) {
                    nonnull(to)
                } else {
                    to
                })
            }
            (0xfb1c, None) => {
                self.pop(I32)?;
                self.push(I31)
            }
            (0xfb1d | 0xfb1e, None) => {
                self.pop(I31REF)?;
                self.push(I32)
            }
            _ => Err(Error::Operand),
        }
    }

    fn array_segment(&mut self, create: bool, field: Ty, ty: Ty) -> Result<()> {
        if create {
            self.pop_many(&[I32, I32])?;
            self.push(nonnull(ty))
        } else {
            writable(field)?;
            self.pop_many(&[ty, I32, I32, I32])
        }
    }
}
