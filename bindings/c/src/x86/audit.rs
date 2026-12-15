//! x86 per-form effects coverage, MXCSR uses and x87 state uses.
use super::*;
use e::x86::audit::{self, Coverage, Gap, Source};

/// One category: `va_x86_coverage_kind` and its source or gap.
#[repr(C)]
pub struct CoverageRecord {
    kind: u8,
    detail: u8,
}

/// Coverage of each category, as `x86::audit::Audit`.
#[repr(C)]
pub struct EffectAudit {
    registers: CoverageRecord,
    memory: CoverageRecord,
    stack: CoverageRecord,
    flags: CoverageRecord,
    x87: CoverageRecord,
    mxcsr: CoverageRecord,
    complete: u8,
    reserved: [u8; 3],
}

fn source(s: Source) -> u8 {
    match s {
        Source::Usage => 1,
        Source::Flags => 2,
        Source::X87 => 3,
        Source::Mxcsr => 4,
    }
}

// Explicit values: a new Rust reason must not renumber the header.
fn gap(g: Gap) -> u8 {
    match g {
        Gap::Interrupt => 1,
        Gap::FarTransfer => 2,
        Gap::SystemCall => 3,
        Gap::VmTransfer => 4,
        Gap::Enclave => 5,
        Gap::Smm => 6,
        Gap::XState => 7,
        Gap::Transaction => 8,
        Gap::Snp => 9,
        Gap::MsrList => 10,
        Gap::BoundsTable => 11,
        Gap::BitString => 12,
        Gap::Tile => 13,
        Gap::Lwp => 14,
        Gap::HiddenState => 15,
        Gap::ShadowStack => 16,
        Gap::PadLock => 17,
        Gap::Historical => 18,
        Gap::RepeatF2 => 19,
        Gap::Knc => 20,
        Gap::CacheLine => 21,
        Gap::MxcsrClass => 22,
        Gap::Unclassified => 23,
    }
}

impl From<Coverage> for CoverageRecord {
    fn from(c: Coverage) -> Self {
        let (kind, detail) = match c {
            Coverage::None => (0, 0),
            Coverage::Known(s) => (1, source(s)),
            Coverage::Unknown(g) => (2, gap(g)),
        };
        Self { kind, detail }
    }
}

fn x86_view<'a>(view: *const Instruction) -> e::Result<e::Instruction<'a>> {
    let i = unsafe { (*view).original()? };
    if i.profile.target != e::Target::X86 {
        return Err(e::Error::Unsupported);
    }
    Ok(i)
}

fn valid(view: *const Instruction) -> bool {
    !view.is_null() && unsafe { (*view).size } as usize == size_of::<Instruction>()
}

/// Which query reports each effect category of an x86 form, or why the
/// category stays unknown.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_audit(view: *const Instruction, out: *mut EffectAudit) -> i32 {
    if !valid(view) || out.is_null() {
        return 15;
    }
    guard(|| unsafe {
        let a = audit::audit(&x86_view(view)?)?;
        out.write(EffectAudit {
            registers: a.registers.into(),
            memory: a.memory.into(),
            stack: a.stack.into(),
            flags: a.flags.into(),
            x87: a.x87.into(),
            mxcsr: a.mxcsr.into(),
            complete: a.complete().into(),
            reserved: [0; 3],
        });
        Ok(0)
    })
}

#[repr(C)]
pub struct Mxcsr {
    rounding: u8,
    daz: u8,
    ftz: u8,
    exceptions: u8,
    image: u8,
}

/// MXCSR uses of an SSE, AVX or AVX-512 floating-point form, as `x86::mxcsr`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_mxcsr_query(view: *const Instruction, out: *mut Mxcsr) -> i32 {
    if !valid(view) || out.is_null() {
        return 15;
    }
    guard(|| unsafe {
        let m = e::x86::mxcsr(&x86_view(view)?).ok_or(e::Error::Unsupported)?;
        out.write(Mxcsr {
            rounding: m.rounding.into(),
            daz: m.daz.into(),
            ftz: m.ftz.into(),
            exceptions: m.exceptions,
            image: m.image.map_or(0, |a| a as u8),
        });
        Ok(0)
    })
}

#[repr(C)]
pub struct X87State {
    control: u8,
    tags: u8,
    status: u8,
    top_reset: u8,
}

/// x87 control, tag and status word uses, as `x86::x87_state`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x87_state_query(view: *const Instruction, out: *mut X87State) -> i32 {
    if !valid(view) || out.is_null() {
        return 15;
    }
    guard(|| unsafe {
        let s = e::x86::x87_state(&x86_view(view)?).ok_or(e::Error::Unsupported)?;
        out.write(X87State {
            control: s.control.map_or(0, |a| a as u8),
            tags: s.tags.map_or(0, |a| a as u8),
            status: s.status.map_or(0, |a| a as u8),
            top_reset: s.top_reset.into(),
        });
        Ok(0)
    })
}

// The MXCSR exception names in the header mirror these Rust constants.
const _: () = {
    use e::x86::{MXCSR_DE, MXCSR_IE, MXCSR_OE, MXCSR_PE, MXCSR_UE, MXCSR_ZE};
    assert!(MXCSR_IE == 1 && MXCSR_DE == 2 && MXCSR_ZE == 4);
    assert!(MXCSR_OE == 8 && MXCSR_UE == 16 && MXCSR_PE == 32);
};
