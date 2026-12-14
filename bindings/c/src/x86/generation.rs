//! x86 processor generations before CPUID and the matching models.
use super::*;
use e::x86::{GENERATION_MODELS, Generation};

fn value(g: Generation) -> u32 {
    g as u32
}

/// Name and profile bits of one generation, as `Generation::name`,
/// `excluded_by` and `profile_bits`.
#[repr(C)]
pub struct GenerationInfo {
    name: Name,
    excluded_by: u64,
    profile_bits: u64,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_generation_at(generation: u32, out: *mut GenerationInfo) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| {
        let Some(&g) = Generation::ALL.get(generation as usize) else {
            return Ok(16);
        };
        unsafe {
            out.write(GenerationInfo {
                name: g.name().into(),
                excluded_by: g.excluded_by(),
                profile_bits: g.profile_bits(),
            })
        };
        Ok(0)
    })
}

/// The generation that introduced a decoded or constructed instruction's
/// form, prefixes and segment registers, as `x86::generation`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_generation_query(
    view: *const Instruction,
    generation: *mut u32,
) -> i32 {
    if view.is_null()
        || generation.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let v = &*view;
        if v.profile.target != e::Target::X86 as u16 {
            return Err(e::Error::Unsupported);
        }
        let g = e::x86::generation(&v.original()?).ok_or(e::Error::Unsupported)?;
        generation.write(value(g));
        Ok(0)
    })
}

/// The generation of a form ID under a profile's mode, as `form_generation`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_form_generation(
    profile: Profile,
    code: u32,
    generation: *mut u32,
) -> i32 {
    if generation.is_null() {
        return 15;
    }
    guard(|| {
        let p: e::Profile = profile.try_into()?;
        if p.target != e::Target::X86 {
            return Err(e::Error::Unsupported);
        }
        let g = e::x86::form_generation(p, code)?;
        unsafe { generation.write(value(g)) };
        Ok(0)
    })
}

/// The newest generation a valid x86 profile admits, as `profile_generation`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_profile_generation(profile: Profile, generation: *mut u32) -> i32 {
    if generation.is_null() {
        return 15;
    }
    guard(|| {
        let p: e::Profile = profile.try_into()?;
        if p.target != e::Target::X86 {
            return Err(e::Error::Unsupported);
        }
        e::check_profile(p)?;
        unsafe { generation.write(value(e::x86::profile_generation(p))) };
        Ok(0)
    })
}

/// A processor model without CPUID, or the 80486 that added it.
#[repr(C)]
pub struct GenerationModel {
    name: Name,
    profile: Profile,
    generation: u32,
}

/// Enumerate `GENERATION_MODELS` with the decode profile at a mode.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_generation_model_at(
    index: usize,
    mode: u32,
    out: *mut GenerationModel,
) -> i32 {
    if out.is_null() {
        return 15;
    }
    guard(|| {
        let Some(model) = GENERATION_MODELS.get(index) else {
            return Ok(16);
        };
        let profile = model.profile(mode)?.into();
        unsafe {
            out.write(GenerationModel {
                name: model.name.into(),
                profile,
                generation: value(model.generation),
            })
        };
        Ok(0)
    })
}

// The header numbers the generations in this order.
const _: () = {
    use Generation::*;
    assert!(I8086 as u32 == 0 && I80186 as u32 == 1 && I80286 as u32 == 2);
    assert!(I80386 as u32 == 3 && I80486 as u32 == 4 && Cpuid as u32 == 5 && Feature as u32 == 6);
};
