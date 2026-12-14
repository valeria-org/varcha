//! A64 scalable selection by name and element arrangement, the scalable
//! form index and the SME tile and length helpers.
use super::*;
use e::arm::{Arrangement, ScalableIndex, ScalableIndexStorage, sme, sve};
use std::sync::RwLock;

const PREDICATE: u8 = 1;
const SHIFT: u8 = 2;
const REGISTERS: u8 = 4;
const GROUP: u8 = 8;
const ZA: u8 = 16;
const ORIENTATION: u8 = 32;
const EXTEND: u8 = 64;

/// `va_arm_arrangement`. Each `require` bit enables one optional constraint.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct ArrangementRecord {
    element_bits: [u16; 5],
    za_bits: u16,
    registers: [u8; 5],
    stride: [u8; 5],
    require: u8,
    uniform: u8,
    predicate: u8,
    shift: u8,
    vgx: u8,
    slices: u8,
    orientation: u8,
    extend: u8,
    address_bits: u8,
    reserved: [u8; 3],
}

impl TryFrom<&ArrangementRecord> for Arrangement {
    type Error = i32;
    fn try_from(r: &ArrangementRecord) -> Result<Self, i32> {
        let need = |bit: u8, unused: bool| r.require & bit != 0 || unused;
        // A constraint's fields are zero unless its bit is set.
        let clean = r.require & !0x7f == 0
            && r.reserved == [0; 3]
            && r.uniform <= 1
            && need(PREDICATE, r.predicate == 0)
            && need(SHIFT, r.shift == 0)
            && need(REGISTERS, r.registers == [0; 5] && r.stride == [0; 5])
            && need(GROUP, r.vgx == 0 && r.slices == 0)
            && need(ZA, r.za_bits == 0)
            && need(ORIENTATION, r.orientation == 0)
            && need(EXTEND, r.extend == 0 && r.address_bits == 0);
        if !clean {
            return Err(15);
        }
        let mut a = if r.uniform != 0 {
            if r.element_bits[1..] != [0; 4] {
                return Err(15);
            }
            Arrangement::uniform(r.element_bits[0])
        } else {
            Arrangement::elements(r.element_bits)
        };
        if r.require & PREDICATE != 0 {
            a = a.with_predicate(match r.predicate {
                1 => sve::Policy::Merge,
                2 => sve::Policy::Zero,
                _ => return Err(15),
            });
        }
        if r.require & SHIFT != 0 {
            a = a.with_shift(r.shift);
        }
        if r.require & REGISTERS != 0 {
            a = a.with_registers(r.registers, r.stride);
        }
        if r.require & GROUP != 0 {
            a = a.with_group(r.vgx, r.slices);
        }
        if r.require & ZA != 0 {
            a = a.with_za(r.za_bits);
        }
        if r.require & ORIENTATION != 0 {
            a = a.with_orientation(match r.orientation {
                0 => sme::Orientation::None,
                1 => sme::Orientation::Horizontal,
                2 => sme::Orientation::Vertical,
                _ => return Err(15),
            });
        }
        if r.require & EXTEND != 0 {
            a = a.with_extend(
                match r.extend {
                    0 => sve::Extend::None,
                    1 => sve::Extend::Uxtw,
                    2 => sve::Extend::Sxtw,
                    _ => return Err(15),
                },
                r.address_bits,
            );
        }
        Ok(a)
    }
}

impl From<Arrangement> for ArrangementRecord {
    fn from(a: Arrangement) -> Self {
        let mut r = Self {
            element_bits: a.element_bits(),
            uniform: a.is_uniform().into(),
            ..Self::default()
        };
        if r.uniform != 0 {
            r.element_bits[1..].fill(0);
        }
        if let Some(policy) = a.predicate() {
            r.require |= PREDICATE;
            r.predicate = policy as u8;
        }
        if let Some(bits) = a.shift() {
            r.require |= SHIFT;
            r.shift = bits;
        }
        if let Some((registers, stride)) = a.registers() {
            r.require |= REGISTERS;
            (r.registers, r.stride) = (registers, stride);
        }
        if let Some((vgx, slices)) = a.group() {
            r.require |= GROUP;
            (r.vgx, r.slices) = (vgx, slices);
        }
        if let Some(bits) = a.za_bits() {
            r.require |= ZA;
            r.za_bits = bits;
        }
        if let Some(o) = a.orientation() {
            r.require |= ORIENTATION;
            r.orientation = o as u8;
        }
        if let Some((extend, bits)) = a.extend() {
            r.require |= EXTEND;
            (r.extend, r.address_bits) = (extend as u8, bits);
        }
        r
    }
}

// The library keeps one sorted index of the scalable form IDs, as for the
// x86 vector catalog, so repeated selection avoids the encoding-space walk.
fn with_index<T>(f: impl FnOnce(Option<ScalableIndex<'_>>) -> T) -> T {
    static INDEX: RwLock<ScalableIndexStorage> = RwLock::new(ScalableIndexStorage::empty());
    if let Ok(table) = INDEX.read()
        && let Some(index) = table.get()
    {
        return f(Some(index));
    }
    if let Ok(mut table) = INDEX.write()
        && let Ok(index) = table.get_or_build()
    {
        return f(Some(index));
    }
    f(None)
}

/// Select an SVE or SME form by name, operands and element arrangement, as
/// `arm::select_arranged`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_select_arranged(
    profile: Profile,
    ip: u64,
    name: Name,
    args: *const Operand,
    count: usize,
    arrangement: *const ArrangementRecord,
    out: *mut Instruction,
) -> i32 {
    if out.is_null()
        || arrangement.is_null()
        || unsafe { (*out).size } as usize != size_of::<Instruction>()
        || (name.len != 0 && name.data.is_null())
        || (count != 0 && args.is_null())
    {
        return 15;
    }
    guard(|| unsafe {
        let wanted = match Arrangement::try_from(&*arrangement) {
            Ok(a) => a,
            Err(rc) => return Ok(rc),
        };
        let mut operands = [e::Operand::None; 5];
        if count > operands.len() {
            return Err(e::Error::Operand);
        }
        let text =
            std::str::from_utf8(input(name.data, name.len)?).map_err(|_| e::Error::Operand)?;
        for (slot, arg) in operands.iter_mut().zip(input(args, count)?) {
            if !matches!(arg.kind, 1..=5 | 7) {
                return Err(e::Error::Operand);
            }
            *slot = arg.import()?;
        }
        let p = profile.try_into()?;
        let args = &operands[..count];
        let i = with_index(|index| match index {
            Some(index) => index.select(p, ip, text, args, wanted),
            None => e::arm::select_arranged(p, ip, text, args, wanted),
        })?;
        out.write(Instruction::export(
            i,
            Cursor {
                ip,
                ..Cursor::default()
            },
        )?);
        Ok(0)
    })
}

/// The arrangement of a decoded or assembled SVE or SME instruction, as
/// `Arrangement::of`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_arrangement_query(
    view: *const Instruction,
    out: *mut ArrangementRecord,
) -> i32 {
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
        let a = Arrangement::of(&v.original()?).ok_or(e::Error::Unsupported)?;
        out.write(a.into());
        Ok(0)
    })
}

/// The scalable form IDs with a canonical name, or all of them for a NULL
/// name, sorted by name and then ID, as `ScalableIndex::named` and `codes`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_scalable_forms(
    name: *const Name,
    codes: *mut u32,
    capacity: usize,
    needed: *mut usize,
) -> i32 {
    if needed.is_null()
        || (capacity != 0 && codes.is_null())
        || (!name.is_null() && unsafe { (*name).len != 0 && (*name).data.is_null() })
    {
        return 15;
    }
    guard(|| unsafe {
        let text = match name.as_ref() {
            None => None,
            Some(n) => {
                Some(std::str::from_utf8(input(n.data, n.len)?).map_err(|_| e::Error::Operand)?)
            }
        };
        let list = |index: ScalableIndex<'_>| -> e::Result<i32> {
            let count = match text {
                None => index.codes().len(),
                Some(t) => index.named(t).count(),
            };
            needed.write(count);
            if capacity < count {
                return Ok(8);
            }
            let found: &mut dyn Iterator<Item = u32> = match text {
                None => &mut index.codes().iter().copied(),
                Some(t) => &mut index.named(t),
            };
            for (k, code) in found.enumerate() {
                codes.add(k).write(code);
            }
            Ok(0)
        };
        with_index(|index| match index {
            Some(index) => list(index),
            None => {
                // The shared index is unavailable after lock poisoning.
                let n = match ScalableIndex::build(&mut []) {
                    Err(e::Error::Scratch(n)) => n,
                    Err(other) => return Err(other),
                    Ok(_) => 0,
                };
                let mut local = vec![0u32; n];
                list(ScalableIndex::build(&mut local)?)
            }
        })
    })
}

/// The ZA tile number of a register ID, as `sme::tile_index`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_sme_tile_index(id: u16, index: *mut u8) -> i32 {
    if index.is_null() {
        return 15;
    }
    guard(|| {
        let n = sme::tile_index(id).ok_or(e::Error::Operand)?;
        unsafe { index.write(n) };
        Ok(0)
    })
}

/// Whether an SME form accepts a streaming vector length in bits, as
/// `sme::Info::accepts_length`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_sme_accepts_length(
    view: *const Instruction,
    bits: u16,
    accepted: *mut u8,
) -> i32 {
    if view.is_null()
        || accepted.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let v = &*view;
        if v.profile.target != e::Target::Arm as u16 || v.profile.mode != 64 {
            return Err(e::Error::Unsupported);
        }
        let f = sme::info(&v.original()?).ok_or(e::Error::Unsupported)?;
        accepted.write(f.accepts_length(bits).into());
        Ok(0)
    })
}
