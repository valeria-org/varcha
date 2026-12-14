//! GC descriptors and typed immediates. No output contains a borrowed input.
use super::*;
use e::wasm::{
    gc::{self, Immediate, Shape},
    reference::{self, HeapType, RefType},
};

#[repr(C)]
pub struct Descriptor {
    name: Name,
    code: u32,
    shape: u32,
    pop: i32,
    push: i32,
}

fn shape(s: Shape) -> u32 {
    match s {
        Shape::None => 0,
        Shape::Type => 1,
        Shape::Field => 2,
        Shape::Fixed => 3,
        Shape::Data => 4,
        Shape::Element => 5,
        Shape::Copy => 6,
        Shape::Heap => 7,
        Shape::Branch => 8,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_wasm_gc(subopcode: u32, out: *mut Descriptor) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| {
        let op = gc::operator(subopcode).ok_or(e::Error::Unsupported)?;
        unsafe {
            out.write(Descriptor {
                name: op.name.into(),
                code: 0xfb00 | subopcode,
                shape: shape(op.shape),
                pop: op.pop.map_or(-1, i32::from),
                push: op.push.map_or(-1, i32::from),
            });
        }
        Ok(0)
    })
}

#[derive(Clone, Copy, Default, PartialEq)]
#[repr(C)]
pub struct Heap {
    abstract_type: u32,
    index: u32,
    nullable: u32,
}

impl From<RefType> for Heap {
    fn from(v: RefType) -> Self {
        let (abstract_type, index) = match v.heap {
            HeapType::Type(n) => (0, n),
            HeapType::Exn => (0x69, 0),
            HeapType::Array => (0x6a, 0),
            HeapType::Struct => (0x6b, 0),
            HeapType::I31 => (0x6c, 0),
            HeapType::Eq => (0x6d, 0),
            HeapType::Any => (0x6e, 0),
            HeapType::Extern => (0x6f, 0),
            HeapType::Func => (0x70, 0),
            HeapType::None => (0x71, 0),
            HeapType::NoExtern => (0x72, 0),
            HeapType::NoFunc => (0x73, 0),
            HeapType::NoExn => (0x74, 0),
        };
        Self {
            abstract_type,
            index,
            nullable: u32::from(v.nullable),
        }
    }
}

impl Heap {
    fn parse(self) -> e::Result<RefType> {
        let heap = if self.abstract_type == 0 {
            HeapType::Type(self.index)
        } else {
            let byte = u8::try_from(self.abstract_type).map_err(|_| e::Error::Operand)?;
            let p = e::wasm::DEFAULT
                .with_options(e::wasm::GC | e::wasm::FUNCTION_REFERENCES | e::wasm::EXCEPTIONS);
            RefType::parse(p, &[byte])
                .map_err(|_| e::Error::Operand)?
                .heap
        };
        Ok(RefType {
            heap,
            nullable: self.nullable != 0,
        })
    }
}

#[derive(Clone, Copy, Default, PartialEq)]
#[repr(C)]
pub struct Argument {
    shape: u32,
    type_index: u32,
    field: u32,
    count: u32,
    data: u32,
    element: u32,
    source_type: u32,
    depth: u32,
    source: Heap,
    target: Heap,
}

impl Argument {
    fn export(kind: Shape, value: Immediate) -> Self {
        let mut out = Self {
            shape: shape(kind),
            ..Self::default()
        };
        match value {
            Immediate::None => (),
            Immediate::Type(n) => out.type_index = n,
            Immediate::Field { ty, field } => {
                out.type_index = ty;
                out.field = field;
            }
            Immediate::Fixed { ty, count } => {
                out.type_index = ty;
                out.count = count;
            }
            Immediate::Data { ty, data } => {
                out.type_index = ty;
                out.data = data;
            }
            Immediate::Element { ty, element } => {
                out.type_index = ty;
                out.element = element;
            }
            Immediate::Copy {
                destination,
                source,
            } => {
                out.type_index = destination;
                out.source_type = source;
            }
            Immediate::Heap(heap) => {
                out.target = RefType {
                    heap,
                    nullable: false,
                }
                .into()
            }
            Immediate::Branch { depth, from, to } => {
                out.depth = depth;
                out.source = from.into();
                out.target = to.into();
            }
        }
        out
    }
    fn parse(self, kind: Shape) -> e::Result<Immediate> {
        let Self {
            type_index: ty,
            field,
            count,
            data,
            element,
            source_type,
            depth,
            source,
            target,
            ..
        } = self;
        let v = match kind {
            Shape::None => Immediate::None,
            Shape::Type => Immediate::Type(ty),
            Shape::Field => Immediate::Field { ty, field },
            Shape::Fixed => Immediate::Fixed { ty, count },
            Shape::Data => Immediate::Data { ty, data },
            Shape::Element => Immediate::Element { ty, element },
            Shape::Copy => Immediate::Copy {
                destination: ty,
                source: source_type,
            },
            Shape::Heap => Immediate::Heap(target.parse()?.heap),
            Shape::Branch => Immediate::Branch {
                depth,
                from: source.parse()?,
                to: target.parse()?,
            },
        };
        // Require an exact shape and canonical unused fields. In particular
        // reject nullable > 1 and a simultaneous byte and nonzero index.
        if self != Self::export(kind, v) {
            return Err(e::Error::Operand);
        }
        Ok(v)
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_wasm_gc_immediate_of(
    view: *const Instruction,
    out: *mut Argument,
) -> i32 {
    if view.is_null() || out.is_null() {
        return 15;
    }
    guard(|| unsafe {
        let i = (*view).import()?;
        let sub = i.code.checked_sub(0xfb00).ok_or(e::Error::Unsupported)?;
        let op = gc::operator(sub).ok_or(e::Error::Unsupported)?;
        if i.modifiers != 0
            || i.operands[i.operands().len()..]
                .iter()
                .any(|o| *o != e::Operand::None)
        {
            return Err(e::Error::Operand);
        }
        let checked = e::wasm::instruction(i.profile, i.code, i.operands())?;
        let arg = op.immediate(checked.operands())?;
        out.write(Argument::export(op.shape, arg));
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_wasm_gc_make(
    profile: Profile,
    subopcode: u32,
    arg: Argument,
    out: *mut u8,
    cap: usize,
    needed: *mut usize,
) -> i32 {
    if invalid(out, cap) || needed.is_null() {
        return 15;
    }
    guard(|| unsafe {
        needed.write(0);
        let op = gc::operator(subopcode).ok_or(e::Error::Unsupported)?;
        let i = gc::assemble(profile.try_into()?, subopcode, arg.parse(op.shape)?)?;
        publish(out, cap, needed, |dst| e::wasm::encode(&i, 0, dst))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_wasm_ref_eq(
    profile: Profile,
    out: *mut u8,
    cap: usize,
    needed: *mut usize,
) -> i32 {
    if invalid(out, cap) || needed.is_null() {
        return 15;
    }
    guard(|| unsafe {
        needed.write(0);
        let i = reference::assemble(profile.try_into()?, reference::Operator::Eq)?;
        publish(out, cap, needed, |dst| e::wasm::encode(&i, 0, dst))
    })
}
