//! A64 per-form effects coverage. See `va_arm_effect_audit` in the header.
use super::*;
use e::arm::audit::{self, Category, Coverage, Gap, Source};

/// Coverage and detail per category, indexed by `va_arm_effect_category`.
#[repr(C)]
pub struct EffectAudit {
    coverage: [u8; 6],
    detail: [u8; 6],
    complete: u8,
    reserved: [u8; 3],
}

fn source(s: Source) -> u8 {
    match s {
        Source::Operands => 1,
        Source::Scalar64 => 2,
        Source::Simd => 3,
        Source::FpControls => 4,
        Source::Saturation => 5,
        Source::Streaming => 6,
        Source::Load => 7,
        Source::FpAtomic => 8,
        Source::Mops => 9,
        Source::Mte => 10,
        Source::Pauth => 11,
        Source::Sve => 12,
        Source::Sme => 13,
        Source::SveFp => 14,
        Source::SmeFp => 15,
        Source::Apple => 16,
    }
}

fn gap(g: Gap) -> u8 {
    match g {
        Gap::Exception => 1,
        Gap::SystemOperation => 2,
        Gap::Hint => 3,
        Gap::SveFpStatus => 4,
        Gap::SmeFpStatus => 5,
        Gap::StreamingLegality => 6,
        Gap::Vendor => 7,
    }
}

/// Which query describes each effect category of an A64 form, or why the
/// category stays unknown. The answer depends on the form ID alone.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_audit(view: *const Instruction, out: *mut EffectAudit) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let v = &*view;
        if v.profile.target != e::Target::Arm as u16 || v.profile.mode != 64 {
            return Err(e::Error::Unsupported);
        }
        let a = audit::audit(&v.original()?).ok_or(e::Error::Unsupported)?;
        let mut record = EffectAudit {
            coverage: [0; 6],
            detail: [0; 6],
            complete: a.complete().into(),
            reserved: [0; 3],
        };
        for (k, category) in Category::ALL.into_iter().enumerate() {
            (record.coverage[k], record.detail[k]) = match a.get(category) {
                Coverage::None => (0, 0),
                Coverage::Known(s) => (1, source(s)),
                Coverage::Unknown(g) => (2, gap(g)),
            };
        }
        out.write(record);
        Ok(0)
    })
}

// The decoded modifier names in the header mirror these Rust constants.
const _: () = {
    use e::arm::{COPY_UNUSED, INDEXED, LINK, MATRIX, PAGE, POST_INDEX, SCALABLE, WRITEBACK};
    assert!(WRITEBACK == 1 << 8 && POST_INDEX == 1 << 9 && PAGE == 1 << 11);
    assert!(SCALABLE == 1 << 14 && LINK == 1 << 15 && INDEXED == 1 << 28);
    assert!(COPY_UNUSED == 31 << 32 && MATRIX == 1 << 42);
};
