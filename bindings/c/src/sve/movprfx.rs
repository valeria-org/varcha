//! A64 MOVPRFX. Both checks and emission use the current operand views.
use super::*;
use sve::movprfx::{self, Prefix, Verdict, Violation};

#[repr(C)]
pub struct Kind {
    element_bits: u16,
    policy: u8,
    predicate: u8,
}

impl Kind {
    fn checked(self) -> e::Result<Prefix> {
        match self.policy {
            0 if self.element_bits == 0 && self.predicate == 0 => Ok(Prefix::Unpredicated),
            1 => Ok(Prefix::Merge(lane(self.element_bits)?, self.predicate)),
            2 => Ok(Prefix::Zero(lane(self.element_bits)?, self.predicate)),
            _ => Err(e::Error::Operand),
        }
    }
}

#[repr(C)]
pub struct Info {
    verdict: u8,
    violation: u8,
    operand: u8,
    reserved: u8,
}

impl From<Verdict> for Info {
    fn from(result: Verdict) -> Self {
        let (verdict, violation, operand) = match result {
            Verdict::Compatible => (0, 0, u8::MAX),
            Verdict::Unverified => (2, 0, u8::MAX),
            Verdict::Rejected(reason) => {
                let (violation, operand) = match reason {
                    Violation::Follower => (1, u8::MAX),
                    Violation::Destination => (2, u8::MAX),
                    Violation::SourceOverlap(n) => (3, n as u8),
                    Violation::UnpredicatedRequired => (4, u8::MAX),
                    Violation::Predicate => (5, u8::MAX),
                    Violation::ElementSize => (6, u8::MAX),
                };
                (1, violation, operand)
            }
        };
        Self {
            verdict,
            violation,
            operand,
            reserved: 0,
        }
    }
}

// For output views only the size field is initialized by the caller.
unsafe fn valid(view: *const Instruction) -> bool {
    !view.is_null() && unsafe { (*view).size } as usize == size_of::<Instruction>()
}

fn export(prefix: e::Instruction<'_>) -> e::Result<Instruction> {
    Instruction::export(
        prefix,
        Cursor {
            ip: prefix.ip,
            ..Cursor::default()
        },
    )
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_movprfx_make(
    profile: Profile,
    ip: u64,
    kind: Kind,
    dst: u8,
    source: u8,
    out: *mut Instruction,
) -> i32 {
    if !unsafe { valid(out) } {
        return 15;
    }
    guard(|| {
        let prefix = kind
            .checked()?
            .assemble(profile.try_into()?, ip, dst, source)?;
        unsafe { out.write(export(prefix)?) };
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_movprfx_prepend(
    kind: Kind,
    source: u8,
    consumer: *const Instruction,
    out: *mut Instruction,
) -> i32 {
    if !unsafe { valid(consumer) && valid(out) } {
        return 15;
    }
    guard(|| unsafe {
        // Keep the original consumer and all its backing storage with its owner.
        let [prefix, _] = kind.checked()?.prepend(source, &(*consumer).import()?)?;
        out.write(export(prefix)?);
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_movprfx_query(
    prefix: *const Instruction,
    consumer: *const Instruction,
    out: *mut Info,
) -> i32 {
    if out.is_null() || !unsafe { valid(prefix) && valid(consumer) } {
        return 15;
    }
    guard(|| unsafe {
        let result = movprfx::classify(&(*prefix).import()?, &(*consumer).import()?)?;
        out.write(result.into());
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_movprfx_encode_pair(
    prefix: *const Instruction,
    consumer: *const Instruction,
    out: *mut u8,
    cap: usize,
    needed: *mut usize,
) -> i32 {
    if needed.is_null()
        || (cap != 0 && out.is_null())
        || !unsafe { valid(prefix) && valid(consumer) }
    {
        return 15;
    }
    guard(|| unsafe {
        needed.write(0);
        let pair = [(*prefix).import()?, (*consumer).import()?];
        let mut bytes = [0; 8];
        let n = movprfx::encode_pair(&pair, &mut bytes)?;
        needed.write(n);
        if n > cap {
            return Ok(8);
        }
        ptr::copy_nonoverlapping(bytes.as_ptr(), out, n);
        Ok(0)
    })
}
