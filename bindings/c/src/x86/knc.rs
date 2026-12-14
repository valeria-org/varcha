use super::*;
use e::x86::{
    Conversion, KncForm, MvexOptions, MvexRounding, MvexTransform, Register, Swizzle, knc_form,
    mvex_options,
};

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Options {
    mask: u8,
    transform: u8,
    eviction: u8,
    reserved: u8,
}

#[repr(C)]
pub struct Info {
    name: Name,
    code: u32,
    opcode_map: u8,
    opcode: u8,
    pp: u8,
    w: u8,
    group: u8,
    mvex: u8,
    requires_mask: u8,
    writes_mask: u8,
    options: Options,
}

impl From<MvexOptions> for Options {
    fn from(value: MvexOptions) -> Self {
        let transform = match value.transform {
            MvexTransform::Identity => 0,
            MvexTransform::Memory(c) => c as u8,
            MvexTransform::Register(s) => 8 + s as u8,
            MvexTransform::Control {
                rounding: None,
                sae,
            } => 16 + u8::from(sae),
            MvexTransform::Control {
                rounding: Some(r),
                sae,
            } => 18 + r as u8 + 4 * u8::from(sae),
        };
        Self {
            mask: value.mask,
            transform,
            eviction: value.eviction.into(),
            reserved: 0,
        }
    }
}
impl TryFrom<Options> for MvexOptions {
    type Error = e::Error;
    fn try_from(v: Options) -> e::Result<Self> {
        use Conversion::*;
        use MvexRounding::*;
        use Swizzle::*;
        if v.reserved != 0 || v.eviction > 1 {
            return Err(e::Error::Operand);
        }
        let t = v.transform;
        let transform = match t {
            0 => MvexTransform::Identity,
            1..=7 => MvexTransform::Memory(
                [
                    Identity,
                    BroadcastOne,
                    BroadcastFour,
                    Float16,
                    Uint8,
                    Sint8,
                    Uint16,
                    Sint16,
                ][t as usize],
            ),
            8..=15 => MvexTransform::Register(
                [Dcba, Cdab, Badc, Dacb, Aaaa, Bbbb, Cccc, Dddd][t as usize - 8],
            ),
            16 | 17 => MvexTransform::Control {
                rounding: None,
                sae: t == 17,
            },
            18..=25 => MvexTransform::Control {
                rounding: Some([Nearest, Down, Up, TowardZero][(t as usize - 18) & 3]),
                sae: t >= 22,
            },
            _ => return Err(e::Error::Operand),
        };
        Ok(Self {
            mask: v.mask,
            eviction: v.eviction != 0,
            transform,
        })
    }
}
impl Info {
    fn new(k: KncForm, options: Options) -> Self {
        Self {
            name: k.mnemonic().into(),
            code: k.code(),
            opcode_map: k.opcode_map(),
            opcode: k.opcode(),
            pp: k.pp(),
            w: k.w().into(),
            group: k.group().unwrap_or(255),
            mvex: k.is_mvex().into(),
            requires_mask: k.requires_mask().into(),
            writes_mask: k.writes_mask().into(),
            options,
        }
    }
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_knc_at(index: usize, out: *mut Info) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| {
        let Some(k) = KncForm::all().nth(index) else {
            return Ok(16);
        };
        unsafe { out.write(Info::new(k, Options::default())) };
        Ok(0)
    })
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_knc_query(view: *const Instruction, out: *mut Info) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| {
        let i = unsafe { (*view).original()? };
        if i.profile.target != e::Target::X86 {
            return Err(e::Error::Unsupported);
        }
        let k = knc_form(&i).ok_or(e::Error::Unsupported)?;
        unsafe { out.write(Info::new(k, mvex_options(&i).unwrap_or_default().into())) };
        Ok(0)
    })
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_knc_make(
    profile: Profile,
    code: u32,
    args: *const Operand,
    count: usize,
    options: Options,
    out: *mut Instruction,
) -> i32 {
    if out.is_null()
        || unsafe { (*out).size } as usize != size_of::<Instruction>()
        || (count != 0 && args.is_null())
    {
        return 15;
    }
    guard(|| unsafe {
        let k = KncForm::from_code(code).ok_or(e::Error::Operand)?;
        let mut operands = [e::Operand::None; 4];
        if count > operands.len() {
            return Err(e::Error::Operand);
        }
        for (slot, arg) in operands.iter_mut().zip(input(args, count)?) {
            if !matches!(arg.kind, 1..=5) || arg.kind == 5 && arg.has_target > 1 {
                return Err(e::Error::Operand);
            }
            *slot = arg.import()?;
        }
        let i = k.build(profile.try_into()?, &operands[..count], options.try_into()?)?;
        out.write(Instruction::export(i, Cursor::default())?);
        Ok(0)
    })
}
/// Select a Knights Corner form by its published name, as `x86::select_knc`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_select_knc(
    profile: Profile,
    name: Name,
    args: *const Operand,
    count: usize,
    options: Options,
    out: *mut Instruction,
) -> i32 {
    if out.is_null()
        || unsafe { (*out).size } as usize != size_of::<Instruction>()
        || (count != 0 && args.is_null())
        || name.data.is_null()
    {
        return 15;
    }
    guard(|| unsafe {
        let text =
            std::str::from_utf8(input(name.data, name.len)?).map_err(|_| e::Error::Operand)?;
        let mut operands = [e::Operand::None; 4];
        if count > operands.len() {
            return Err(e::Error::Operand);
        }
        for (slot, arg) in operands.iter_mut().zip(input(args, count)?) {
            if !matches!(arg.kind, 1..=5) || arg.kind == 5 && arg.has_target > 1 {
                return Err(e::Error::Operand);
            }
            *slot = arg.import()?;
        }
        let i = e::x86::select_knc(
            profile.try_into()?,
            text,
            &operands[..count],
            options.try_into()?,
        )?;
        out.write(Instruction::export(i, Cursor::default())?);
        Ok(0)
    })
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_zmm(index: u8, out: *mut Operand) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| {
        unsafe { out.write(Register::zmm(index)?.operand().into()) };
        Ok(0)
    })
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_opmask(index: u8, out: *mut Operand) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| {
        unsafe { out.write(Register::opmask(index)?.operand().into()) };
        Ok(0)
    })
}
