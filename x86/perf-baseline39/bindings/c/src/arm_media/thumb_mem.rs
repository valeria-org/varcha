//! Typed T32 wide scalar memory requests and effects.
use super::*;
use arm::thumb_mem::{self, Address::*, Kind, Op, Stack};

#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct Request {
    kind: u8,
    address: u8,
    rt: u8,
    rt2: u8,
    base: u8,
    index: u8,
    lsl: u8,
    reserved: u8,
    displacement: i32,
    target: u32,
}

impl From<Op> for Request {
    fn from(op: Op) -> Self {
        let mut r = Self {
            kind: op.kind as u8,
            rt: op.rt,
            rt2: op.rt2.unwrap_or(0),
            ..Default::default()
        };
        if !matches!(op.address, Literal { .. }) {
            r.base = op.address.base();
        }
        match op.address {
            Offset { displacement, .. } => r.displacement = displacement,
            Pre { displacement, .. } => {
                r.address = 1;
                r.displacement = displacement;
            }
            Post { displacement, .. } => {
                r.address = 2;
                r.displacement = displacement;
            }
            Register { index, lsl, .. } => {
                r.address = 3;
                r.index = index;
                r.lsl = lsl;
            }
            Unprivileged { offset, .. } => {
                r.address = 4;
                r.displacement = offset.into();
            }
            Literal { target } => {
                r.address = 5;
                r.target = target;
            }
        }
        r
    }
}

impl Request {
    fn op(self) -> e::Result<Op> {
        let kind = *Kind::ALL
            .get(usize::from(self.kind))
            .ok_or(e::Error::Operand)?;
        let base = self.base;
        let displacement = self.displacement;
        let address = match self.address {
            0 => Offset { base, displacement },
            1 => Pre { base, displacement },
            2 => Post { base, displacement },
            3 => Register {
                base,
                index: self.index,
                lsl: self.lsl,
            },
            4 => Unprivileged {
                base,
                offset: u8::try_from(displacement).map_err(|_| e::Error::Range)?,
            },
            5 => Literal {
                target: self.target,
            },
            _ => return Err(e::Error::Operand),
        };
        let op = Op {
            kind,
            rt: self.rt,
            rt2: matches!(kind, Kind::Ldrd | Kind::Strd).then_some(self.rt2),
            address,
        };
        // Every inactive field, including 'reserved', must be zero.
        if self != Self::from(op) {
            return Err(e::Error::Operand);
        }
        Ok(op)
    }
}

#[repr(C)]
pub struct Info {
    op: Request,
    gpr_read: u16,
    gpr_written: u16,
    writeback: i32,
    bytes: u8,
    load: u8,
    signed_load: u8,
    stack: u8,
    negative_zero: u8,
    updates_base: u8,
    constrained: u8,
    reserved: u8,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_thumb_mem_make(
    profile: Profile,
    origin: Cursor,
    request: *const Request,
    out: *mut Instruction,
) -> i32 {
    if request.is_null()
        || out.is_null()
        || unsafe { (*out).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let p = profile.try_into()?;
        let i = (*request).op()?.assemble(
            p,
            origin.ip,
            e::State {
                a: origin.a,
                b: origin.b,
            },
        )?;
        out.write(Instruction::export(i, origin)?);
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_thumb_mem_query(view: *const Instruction, out: *mut Info) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let i = (*view).original()?;
        let meta = thumb_mem::info(&i).ok_or(e::Error::Unsupported)?;
        let kind = meta.op.kind;
        let wb = meta.op.address.writeback();
        out.write(Info {
            op: meta.op.into(),
            gpr_read: meta.gpr_read,
            gpr_written: meta.gpr_written,
            writeback: wb.unwrap_or(0),
            updates_base: wb.is_some() as u8,
            bytes: kind.bytes(),
            load: kind.load() as u8,
            signed_load: kind.signed() as u8,
            stack: match meta.stack {
                None => 0,
                Some(Stack::Push) => 1,
                Some(Stack::Pop) => 2,
            },
            negative_zero: meta.negative_zero as u8,
            constrained: meta.constrained as u8,
            reserved: 0,
        });
        Ok(0)
    })
}
