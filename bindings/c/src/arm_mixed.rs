//! Mixed-width A64 SIMD&FP selectors. Only checked fixed IDs and public
//! numeric register views cross the ABI.
use super::*;
use FpView::*;
use Operation::*;
use e::arm::{
    self, FpView,
    simd::{
        self,
        mixed::{self, Destination, Form, Operation, Registers, Shape},
    },
};

// Keep the operation IDs independent of Rust's enum representation.
const OPS: &[Operation] = &[
    Fcvtns, Fcvtnu, Fcvtps, Fcvtpu, Fcvtms, Fcvtmu, Fcvtzs, Fcvtzu, Fcvtas, Fcvtau, Scvtf, Ucvtf,
    Luti2, Luti4, Famax, Famin, Fscale, Fcvtn, Fcvtn2, F1cvtl, F1cvtl2, F2cvtl, F2cvtl2, Bf1cvtl,
    Bf1cvtl2, Bf2cvtl, Bf2cvtl2, Fdot, Fmlalb, Fmlalt, Fmlallbb, Fmlallbt, Fmlalltb, Fmlalltt,
    Fmmla,
];

pub(super) fn fp(view: u8) -> e::Result<FpView> {
    [
        B, H, S, D, Q, V8B, V16B, V4H, V8H, V2S, V4S, V1D, V2D, V1Q, V2H,
    ]
    .get(usize::from(view))
    .copied()
    .ok_or(e::Error::Operand)
}

#[repr(C)]
pub struct Register {
    view: u8,
    index: u8,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_fp_register(view: u8, index: u8, out: *mut Operand) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| {
        let operand = simd::reg(fp(view)?, index)?;
        unsafe { out.write(operand.into()) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_fp_identify(id: u16, out: *mut Register) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| {
        let (view, index) = arm::fp_register(id).ok_or(e::Error::Operand)?;
        unsafe {
            out.write(Register {
                view: view as u8,
                index,
            })
        };
        Ok(0)
    })
}

#[repr(C)]
pub struct Descriptor {
    name: Name,
    options: u64,
    code: u32,
    operation: u8,
    shape: u8,
    dst: u8,
    src: u8,
    destination: u8,
    uses_fpcr: u8,
    uses_fpmr: u8,
    element_bytes: u8,
    table_count: u8,
    segments: u8,
    reserved: [u8; 2],
}

impl TryFrom<Form> for Descriptor {
    type Error = e::Error;
    fn try_from(f: Form) -> e::Result<Self> {
        let (dst, src) = f.views();
        let operation = OPS
            .iter()
            .position(|op| *op == f.operation())
            .ok_or(e::Error::Unsupported)?
            + 1;
        let (shape, element_bytes, table_count, segments) = match f.shape() {
            Shape::Pair => (1, 0, 0, 0),
            Shape::Three => (2, 0, 0, 0),
            Shape::Indexed { bytes } => (3, bytes, 0, 0),
            Shape::Lookup { count, segments } => (4, 0, count, segments),
        };
        let destination = match f.destination() {
            Destination::Replace => 0,
            Destination::Accumulate => 1,
            Destination::PreserveLow64 => 2,
            Destination::MergeIfEnabled => 3,
        };
        Ok(Self {
            name: f.mnemonic().into(),
            options: f.options(),
            code: f.code(),
            operation: operation as u8,
            shape,
            dst: dst as u8,
            src: src as u8,
            destination,
            uses_fpcr: f.uses_fpcr() as u8,
            uses_fpmr: f.uses_fpmr() as u8,
            element_bytes,
            table_count,
            segments,
            reserved: [0; 2],
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_mixed_at(index: usize, out: *mut Descriptor) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| {
        let Some(form) = mixed::forms().nth(index) else {
            return Ok(16);
        };
        unsafe { out.write(form.try_into()?) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_mixed_from_code(code: u32, out: *mut Descriptor) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| {
        let form = Form::from_code(code).ok_or(e::Error::Unsupported)?;
        unsafe { out.write(form.try_into()?) };
        Ok(0)
    })
}

/// Required Profile.extensions mask, separate from Descriptor.options.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_mixed_extensions(code: u32, out: *mut u64) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| {
        let form = Form::from_code(code).ok_or(e::Error::Unsupported)?;
        unsafe { out.write(form.extensions()) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_mixed_select(
    operation: u8,
    dst: u8,
    src: u8,
    indexed: u8,
    out: *mut Descriptor,
) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| {
        if indexed > 1 || operation == 0 {
            return Err(e::Error::Operand);
        }
        let op = OPS
            .get(usize::from(operation - 1))
            .copied()
            .ok_or(e::Error::Operand)?;
        let form = Form::select(op, fp(dst)?, fp(src)?, indexed != 0)?;
        unsafe { out.write(form.try_into()?) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_mixed_query(view: *const Instruction, out: *mut Descriptor) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let i = (*view).original()?;
        let form = Form::of(&i).ok_or(e::Error::Unsupported)?;
        out.write(form.try_into()?);
        Ok(0)
    })
}

#[derive(Clone, Copy, Default)]
#[repr(C)]
pub struct Fields {
    shape: u8,
    d: u8,
    n: u8,
    m: u8,
    index: u8,
    reserved: [u8; 3],
}

impl TryFrom<Fields> for Registers {
    type Error = e::Error;
    fn try_from(fields: Fields) -> e::Result<Self> {
        let Fields {
            shape,
            d,
            n,
            m,
            index,
            reserved,
        } = fields;
        if reserved != [0; 3] {
            return Err(e::Error::Operand);
        }
        Ok(match shape {
            1 if m == 0 && index == 0 => Self::Pair { d, n },
            2 if index == 0 => Self::Three { d, n, m },
            3 => Self::Indexed {
                d,
                n,
                m,
                lane: index,
            },
            4 => Self::Lookup {
                d,
                first: n,
                indices: m,
                segment: index,
            },
            _ => return Err(e::Error::Operand),
        })
    }
}

pub(super) fn export(i: e::Instruction<'static>) -> e::Result<Instruction> {
    Instruction::export(
        i,
        Cursor {
            ip: i.ip,
            ..Cursor::default()
        },
    )
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_mixed_assemble(
    profile: Profile,
    ip: u64,
    code: u32,
    fields: Fields,
    out: *mut Instruction,
) -> i32 {
    if out.is_null() || unsafe { (*out).size } as usize != size_of::<Instruction>() {
        return 15;
    }
    guard(|| {
        let form = Form::from_code(code).ok_or(e::Error::Unsupported)?;
        let i = form.assemble(profile.try_into()?, ip, fields.try_into()?)?;
        unsafe { out.write(export(i)?) };
        Ok(0)
    })
}

fn build(
    p: e::Profile,
    ip: u64,
    code: u32,
    args: &[e::Operand<'_>],
) -> e::Result<e::Instruction<'static>> {
    Form::from_code(code).ok_or(e::Error::Unsupported)?;
    simd::assemble(p, ip, simd::Op::from_code(code), args)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_mixed_make(
    profile: Profile,
    ip: u64,
    code: u32,
    args: *const Operand,
    count: usize,
    out: *mut Instruction,
) -> i32 {
    if out.is_null()
        || unsafe { (*out).size } as usize != size_of::<Instruction>()
        || (count != 0 && args.is_null())
    {
        return 15;
    }
    guard(|| unsafe {
        let mut ops = [e::Operand::None; 5];
        if count > ops.len() {
            return Err(e::Error::Operand);
        }
        for (src, dst) in input(args, count)?.iter().zip(&mut ops) {
            if !matches!(src.kind, 1 | 2) {
                return Err(e::Error::Operand);
            }
            *dst = src.import()?;
        }
        let i = build(profile.try_into()?, ip, code, &ops[..count])?;
        out.write(export(i)?);
        Ok(0)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn descriptor_ids_and_options_round_trip() {
        let mut d: Descriptor = mixed::forms().next().unwrap().try_into().unwrap();
        let mut count = 0;
        for form in mixed::forms() {
            assert_eq!(unsafe { va_arm_mixed_at(count, &mut d) }, 0);
            assert_eq!(d.code, form.code());
            assert_eq!(d.options, form.options());
            let mut extension = u64::MAX;
            assert_eq!(
                unsafe { va_arm_mixed_extensions(d.code, &mut extension) },
                0
            );
            assert_eq!(extension, form.extensions());
            let (dst, src) = form.views();
            assert_eq!((fp(d.dst), fp(d.src)), (Ok(dst), Ok(src)));
            assert_eq!(OPS[usize::from(d.operation - 1)], form.operation());
            let indexed = u8::from(d.shape == 3);
            assert_eq!(
                unsafe { va_arm_mixed_select(d.operation, d.dst, d.src, indexed, &mut d) },
                0
            );
            assert_eq!(d.code, form.code());
            count += 1;
        }
        assert_eq!(count, 107);
        let mut unchanged = 1;
        assert_eq!(unsafe { va_arm_mixed_extensions(0, &mut unchanged) }, 4);
        assert_eq!(unchanged, 1);
        assert_eq!(
            unsafe { va_arm_mixed_extensions(d.code, ptr::null_mut()) },
            15
        );
        let saved = d.code;
        assert_eq!(unsafe { va_arm_mixed_at(usize::MAX, &mut d) }, 16);
        assert_eq!(unsafe { va_arm_mixed_select(0, 0, 0, 0, &mut d) }, 6);
        assert_eq!(unsafe { va_arm_mixed_select(1, 2, 1, 2, &mut d) }, 6);
        assert_eq!(unsafe { va_arm_mixed_select(255, 0, 0, 0, &mut d) }, 6);
        assert_eq!(unsafe { va_arm_mixed_from_code(0x1eea005f, &mut d) }, 4);
        assert_eq!(d.code, saved);
        assert_eq!(unsafe { va_arm_mixed_at(0, ptr::null_mut()) }, 15);
    }

    #[test]
    fn reject_invalid_templates_without_replacing_outputs() {
        let profile = arm::A64.with_options(arm::FPRCVT);
        let form = Form::select(Fcvtns, S, H, false).unwrap();
        let mut out = export(
            form.assemble(profile, 4, Registers::Pair { d: 2, n: 1 })
                .unwrap(),
        )
        .unwrap();
        let mut meta: Descriptor = Form::select(Fdot, V4S, V16B, true)
            .unwrap()
            .try_into()
            .unwrap();
        let code = meta.code;
        let p = profile.into();
        let valid = Fields {
            shape: 1,
            d: 3,
            n: 31,
            ..Default::default()
        };
        for invalid in [
            Fields { m: 1, ..valid },
            Fields { index: 1, ..valid },
            Fields { d: 32, ..valid },
            Fields { shape: 0, ..valid },
            Fields { shape: 3, ..valid },
            Fields {
                reserved: [0, 0, 1],
                ..valid
            },
        ] {
            assert_eq!(
                unsafe { va_arm_mixed_assemble(p, 8, form.code(), invalid, &mut out) },
                6
            );
        }
        let args = out.operands;
        assert_eq!(
            unsafe { va_arm_mixed_make(p, 8, form.code(), args.as_ptr(), 5, &mut out) },
            6
        );
        assert_eq!(
            unsafe { va_arm_mixed_make(p, 8, form.code(), ptr::null(), 2, &mut out) },
            15
        );
        assert_eq!(
            unsafe { va_arm_mixed_make(p, 8, 0x4e809400, args.as_ptr(), 2, &mut out) },
            4
        );
        assert_eq!(out.origin.ip, 4);
        out.operands[4] = args[0];
        assert_eq!(unsafe { va_arm_mixed_query(&out, &mut meta) }, 6);
        out.operands = args;
        out.modifiers = 1;
        assert_eq!(unsafe { va_arm_mixed_query(&out, &mut meta) }, 6);
        out.modifiers = 0;
        out.available = 0;
        assert_eq!(unsafe { va_arm_mixed_query(&out, &mut meta) }, 5);
        out.size = 0;
        assert_eq!(unsafe { va_arm_mixed_query(&out, &mut meta) }, 15);
        assert_eq!(
            unsafe { va_arm_mixed_assemble(p, 8, form.code(), valid, &mut out) },
            15
        );
        assert_eq!(meta.code, code);
    }
}
