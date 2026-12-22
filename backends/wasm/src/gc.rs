//! Core 3.0 GC operators. The FB prefix is followed by a u32 subopcode.
//! The unprefixed ref.eq (D3) is also gated by GC.
use super::*;
use reference::{HeapType, RefType};

/// Immediate operand shape of a `0xfb` GC operator.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Shape {
    /// No immediate operands.
    None,
    /// One type index.
    Type,
    /// Type index and struct field ordinal.
    Field,
    /// Array type index and fixed element count.
    Fixed,
    /// Array type index and data segment index.
    Data,
    /// Array type index and element segment index.
    Element,
    /// Destination and source array type indices.
    Copy,
    /// One abstract or concrete heap type.
    Heap,
    /// Cast flags, label depth, source heap type, and target heap type.
    Branch,
}

/// Static descriptor for one `0xfb` GC operator.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Operator {
    /// Canonical instruction mnemonic.
    pub name: &'static str,
    /// Immediate operand shape.
    pub shape: Shape,
    /// None for struct.new and array.new_fixed. These depend on a
    /// declaration or the element count respectively.
    pub pop: Option<u16>,
    /// None if the stack transfer depends on a control-flow edge.
    pub push: Option<u16>,
}

/// Typed immediate operand for a `0xfb` GC operator.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Immediate {
    /// No immediate operands.
    None,
    /// Single type index.
    Type(u32),
    /// Struct type index and field ordinal.
    Field {
        /// Struct type index.
        ty: u32,
        /// Field ordinal within the struct.
        field: u32,
    },
    /// Array type index and fixed element count.
    Fixed {
        /// Array type index.
        ty: u32,
        /// Number of elements consumed from the stack.
        count: u32,
    },
    /// Array type index and data segment index.
    Data {
        /// Array type index.
        ty: u32,
        /// Data segment index.
        data: u32,
    },
    /// Array type index and element segment index.
    Element {
        /// Array type index.
        ty: u32,
        /// Element segment index.
        element: u32,
    },
    /// Destination and source array type indices for `array.copy`.
    Copy {
        /// Destination array type index.
        destination: u32,
        /// Source array type index.
        source: u32,
    },
    /// The subopcode specifies whether the reference is nullable.
    Heap(HeapType),
    /// Immediate operands for `br_on_cast` and `br_on_cast_fail`.
    Branch {
        /// Target label depth.
        depth: u32,
        /// Source reference type.
        from: RefType,
        /// Target reference type.
        to: RefType,
    },
}

/// Lookup by FB subopcode. The full instruction ID is 0xfb00 + sub.
pub fn operator(sub: u32) -> Option<Operator> {
    let (name, shape, pop, push) = match sub {
        0 => ("struct.new", Shape::Type, None, Some(1)),
        1 => ("struct.new_default", Shape::Type, Some(0), Some(1)),
        2 => ("struct.get", Shape::Field, Some(1), Some(1)),
        3 => ("struct.get_s", Shape::Field, Some(1), Some(1)),
        4 => ("struct.get_u", Shape::Field, Some(1), Some(1)),
        5 => ("struct.set", Shape::Field, Some(2), Some(0)),
        6 => ("array.new", Shape::Type, Some(2), Some(1)),
        7 => ("array.new_default", Shape::Type, Some(1), Some(1)),
        8 => ("array.new_fixed", Shape::Fixed, None, Some(1)),
        9 => ("array.new_data", Shape::Data, Some(2), Some(1)),
        10 => ("array.new_elem", Shape::Element, Some(2), Some(1)),
        11 => ("array.get", Shape::Type, Some(2), Some(1)),
        12 => ("array.get_s", Shape::Type, Some(2), Some(1)),
        13 => ("array.get_u", Shape::Type, Some(2), Some(1)),
        14 => ("array.set", Shape::Type, Some(3), Some(0)),
        15 => ("array.len", Shape::None, Some(1), Some(1)),
        16 => ("array.fill", Shape::Type, Some(4), Some(0)),
        17 => ("array.copy", Shape::Copy, Some(5), Some(0)),
        18 => ("array.init_data", Shape::Data, Some(4), Some(0)),
        19 => ("array.init_elem", Shape::Element, Some(4), Some(0)),
        20 | 21 => ("ref.test", Shape::Heap, Some(1), Some(1)),
        22 | 23 => ("ref.cast", Shape::Heap, Some(1), Some(1)),
        24 => ("br_on_cast", Shape::Branch, Some(1), None),
        25 => ("br_on_cast_fail", Shape::Branch, Some(1), None),
        26 => ("any.convert_extern", Shape::None, Some(1), Some(1)),
        27 => ("extern.convert_any", Shape::None, Some(1), Some(1)),
        28 => ("ref.i31", Shape::None, Some(1), Some(1)),
        29 => ("i31.get_s", Shape::None, Some(1), Some(1)),
        30 => ("i31.get_u", Shape::None, Some(1), Some(1)),
        _ => return None,
    };
    Some(Operator {
        name,
        shape,
        pop,
        push,
    })
}

pub(super) fn lookup(code: u32) -> Option<Operator> {
    operator(code.checked_sub(0xfb00)?)
}

fn heap(operand: Operand<'_>) -> Result<HeapType> {
    match operand {
        Operand::Index(n) => Ok(HeapType::Type(n)),
        Operand::Imm(v) => HeapType::abstract_type(u8::try_from(v).map_err(|_| Error::Range)?)
            .map_err(|_| Error::Operand),
        _ => Err(Error::Operand),
    }
}

impl Immediate {
    fn enabled(self, p: Profile) -> bool {
        p.options & GC != 0
            && match self {
                Self::Heap(h) => h.enabled(p),
                Self::Branch { from, to, .. } => from.heap.enabled(p) && to.heap.enabled(p),
                _ => true,
            }
    }

    fn operands(self) -> ([Operand<'static>; 4], usize) {
        use Operand::{Depth, Imm, Index, None};
        match self {
            Self::None => ([None; 4], 0),
            Self::Type(n) => ([Index(n), None, None, None], 1),
            Self::Field { ty: a, field: b }
            | Self::Data { ty: a, data: b }
            | Self::Element { ty: a, element: b }
            | Self::Copy {
                destination: a,
                source: b,
            } => ([Index(a), Index(b), None, None], 2),
            Self::Fixed { ty, count } => ([Index(ty), Imm(count.into()), None, None], 2),
            Self::Heap(h) => ([h.operand(), None, None, None], 1),
            Self::Branch { depth, from, to } => {
                let flags = u64::from(from.nullable) | (u64::from(to.nullable) << 1);
                (
                    [
                        Imm(flags),
                        Depth(depth),
                        from.heap.operand(),
                        to.heap.operand(),
                    ],
                    4,
                )
            }
        }
    }
}

impl Operator {
    /// Check the immediate shape, independently of module index bounds.
    pub fn immediate(self, ops: &[Operand<'_>]) -> Result<Immediate> {
        use Operand::{Depth, Imm, Index};
        Ok(match (self.shape, ops) {
            (Shape::None, []) => Immediate::None,
            (Shape::Type, [Index(n)]) => Immediate::Type(*n),
            (Shape::Field, [Index(t), Index(f)]) => Immediate::Field { ty: *t, field: *f },
            (Shape::Data, [Index(t), Index(x)]) => Immediate::Data { ty: *t, data: *x },
            (Shape::Element, [Index(t), Index(x)]) => Immediate::Element {
                ty: *t,
                element: *x,
            },
            (Shape::Copy, [Index(d), Index(s)]) => Immediate::Copy {
                destination: *d,
                source: *s,
            },
            (Shape::Fixed, [Index(t), Imm(n)]) => Immediate::Fixed {
                ty: *t,
                count: u32::try_from(*n).map_err(|_| Error::Range)?,
            },
            (Shape::Heap, [h]) => Immediate::Heap(heap(*h)?),
            (Shape::Branch, [Imm(flags), Depth(d), a, b]) if *flags < 4 => Immediate::Branch {
                depth: *d,
                from: RefType {
                    nullable: flags & 1 != 0,
                    heap: heap(*a)?,
                },
                to: RefType {
                    nullable: flags & 2 != 0,
                    heap: heap(*b)?,
                },
            },
            _ => return Err(Error::Operand),
        })
    }

    pub(super) fn build(
        self,
        p: Profile,
        code: u32,
        ops: &[Operand<'_>],
    ) -> Result<Instruction<'static>> {
        let immediate = self.immediate(ops)?;
        let mut i = Instruction::new(p, 0, &[], code, self.name);
        let (operands, len) = immediate.operands();
        i.operands[..len].copy_from_slice(&operands[..len]);
        i.available = immediate.enabled(p);
        if self.shape == Shape::Branch {
            i.flow = Flow::Conditional
        }
        #[cfg(feature = "info")]
        {
            i.effects.pop = match immediate {
                Immediate::Fixed { count, .. } => u16::try_from(count).ok(),
                _ => self.pop,
            };
            i.effects.push = self.push;
            i.effects.reads = (1 << len) - 1;
        }
        Ok(i)
    }

    pub(super) fn read(
        self,
        p: Profile,
        sub: u32,
        r: &mut Read<'_>,
    ) -> Result<Instruction<'static>> {
        let mut ops = [Operand::None; 4];
        let len = match self.shape {
            Shape::None => 0,
            Shape::Type => {
                ops[0] = Operand::Index(r.index()?);
                1
            }
            Shape::Field | Shape::Element | Shape::Copy | Shape::Data | Shape::Fixed => {
                ops[0] = Operand::Index(r.index()?);
                let n = r.index()?;
                ops[1] = if self.shape == Shape::Fixed {
                    Operand::Imm(n.into())
                } else {
                    Operand::Index(n)
                };
                2
            }
            Shape::Heap => {
                ops[0] = HeapType::read(r)?.operand();
                1
            }
            Shape::Branch => {
                let flags = r.byte()?;
                if flags > 3 {
                    return Err(Error::Invalid);
                }
                ops[0] = Operand::Imm(flags.into());
                ops[1] = Operand::Depth(r.index()?);
                ops[2] = HeapType::read(r)?.operand();
                ops[3] = HeapType::read(r)?.operand();
                4
            }
        };
        self.build(p, 0xfb00 | sub, &ops[..len])
    }

    #[cfg(feature = "encode")]
    pub(super) fn checked(self, i: &Instruction<'_>) -> Result<Immediate> {
        let arg = self.immediate(i.operands())?;
        if !arg.enabled(i.profile) {
            return Err(Error::Profile);
        }
        Ok(arg)
    }
}

/// Assemble a `0xfb` GC instruction from its wire subopcode and typed immediate.
#[cfg(feature = "asm")]
pub fn assemble(p: Profile, sub: u32, arg: Immediate) -> Result<Instruction<'static>> {
    check(p)?;
    let op = operator(sub).ok_or(Error::Unsupported)?;
    let (ops, n) = arg.operands();
    if op.immediate(&ops[..n])? != arg {
        return Err(Error::Operand);
    }
    let mut i = op.build(p, 0xfb00 | sub, &ops[..n])?;
    match encode(&i, 0, &mut []) {
        Err(Error::Capacity(n)) => {
            i.advance = n as u64;
            Ok(i)
        }
        Err(e) => Err(e),
        Ok(_) => Err(Error::Invalid),
    }
}

#[cfg(feature = "format")]
pub(super) fn format(
    i: &Instruction<'_>,
    op: Operator,
    out: &mut varcha_core::printing::Printer<'_, '_>,
) -> core::fmt::Result {
    use core::fmt::Write;
    use varcha_core::printing::Role;
    out.tag(Role::Mnemonic, op.name)?;
    match op.immediate(i.operands()).map_err(|_| core::fmt::Error)? {
        Immediate::Branch { depth, from, to } => {
            out.write_char(' ')?;
            out.operand(1);
            out.tag(Role::Depth, depth)?;
            out.clear_operand();
            out.write_char(' ')?;
            out.operand(2);
            out.tag(Role::Index, from)?;
            out.clear_operand();
            out.write_char(' ')?;
            out.operand(3);
            out.tag(Role::Index, to)?;
        }
        Immediate::Heap(heap) => {
            out.write_char(' ')?;
            out.operand(0);
            out.tag(
                Role::Index,
                RefType {
                    heap,
                    nullable: i.code & 1 != 0,
                },
            )?;
        }
        _ => {
            for (n, item) in i.operands().iter().enumerate() {
                out.clear_operand();
                out.write_char(' ')?;
                out.operand(n);
                match item {
                    Operand::Index(v) => out.tag(Role::Index, v)?,
                    Operand::Imm(v) => out.unsigned(*v)?,
                    _ => return Err(core::fmt::Error),
                }
            }
        }
    }
    Ok(())
}
