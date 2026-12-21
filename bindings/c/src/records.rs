//! Packed x86 records across the C boundary. The library owns the layout.
//! C callers copy and store the opaque value and read it through the
//! accessors below, so the packing can change between library builds.
use super::*;
use std::mem::{align_of, transmute};

/// Opaque packed x86 record. See `va_x86_inst` in the header.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct X86Inst {
    opaque: [u64; 6],
}

// The packed record holds only integers and has no padding, so every bit
// pattern is a valid value and the two types can be exchanged directly.
const _: () = assert!(
    size_of::<e::x86::Inst>() == size_of::<X86Inst>()
        && align_of::<e::x86::Inst>() <= align_of::<X86Inst>()
);

impl X86Inst {
    fn new(i: e::x86::Inst) -> Self {
        // SAFETY: equal sizes checked above, and both are plain integer data.
        unsafe { transmute::<e::x86::Inst, Self>(i) }
    }
    pub(super) fn get(&self) -> e::x86::Inst {
        // SAFETY: as above. The packed record accepts any bit pattern.
        unsafe { transmute::<Self, e::x86::Inst>(*self) }
    }
}

/// Header fields of a packed x86 record.
#[derive(Clone, Copy, Default)]
#[repr(C)]
pub struct X86Header {
    size: u32,
    code: u32,
    ip: u64,
    modifiers: u64,
    len: u8,
    opcode_offset: u8,
    flow: u8,
    available: u8,
    mode: u8,
    operand_count: u8,
}

impl BatchRecord for X86Inst {
    fn visit(
        p: e::Profile,
        bytes: &[u8],
        at: &mut e::Checkpoint,
        last: bool,
        limit: usize,
        emit: impl FnMut(Self),
    ) -> e::Result<usize> {
        if p.target != e::Target::X86 {
            return Err(e::Error::Unsupported);
        }
        // One specialized loop per mode so each keeps its own frame and
        // constant address mask, matching the per-mode Rust readers.
        match p.mode {
            64 => visit_x86::<64>(p, bytes, at, last, limit, emit),
            32 => visit_x86::<32>(p, bytes, at, last, limit, emit),
            16 => visit_x86::<16>(p, bytes, at, last, limit, emit),
            _ => Err(e::Error::Profile),
        }
    }
}

#[inline(never)]
fn visit_x86<const MODE: u32>(
    p: e::Profile,
    bytes: &[u8],
    at: &mut e::Checkpoint,
    last: bool,
    limit: usize,
    mut emit: impl FnMut(X86Inst),
) -> e::Result<usize> {
    let p = e::Profile { mode: MODE, ..p };
    let reader = e::x86::CompactDecoder::new(p)?;
    e::visit_records(&reader, bytes, at, last, limit, |_, i| {
        emit(X86Inst::new(i));
        Ok(())
    })
}

/// Decode packed records with the cursor, stride and partial-result rules
/// of `va_scan`. A valid non-x86 profile returns `VA_UNSUPPORTED`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_decode(
    profile: Profile,
    bytes: *const u8,
    len: usize,
    last: u8,
    cursor: *mut Cursor,
    out: *mut X86Inst,
    stride: usize,
    capacity: usize,
    written: *mut usize,
    needed: *mut usize,
) -> i32 {
    unsafe {
        batch(
            profile, bytes, len, last, cursor, out, stride, capacity, written, needed,
        )
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_inst_header(inst: *const X86Inst, out: *mut X86Header) -> i32 {
    if inst.is_null() || out.is_null() {
        return 15;
    }
    guard(|| unsafe {
        let i = (*inst).get();
        out.write(X86Header {
            size: size_of::<X86Header>() as u32,
            code: i.code(),
            ip: i.ip(),
            modifiers: i.modifiers(),
            len: i.len() as u8,
            opcode_offset: i.opcode_offset() as u8,
            flow: i.flow() as u8,
            available: i.is_available() as u8,
            mode: i.mode() as u8,
            operand_count: i.operand_count() as u8,
        });
        Ok(0)
    })
}

/// Write up to `capacity` explicit operands. `count` receives the number of
/// explicit operands, which can exceed the capacity.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_inst_operands(
    inst: *const X86Inst,
    out: *mut Operand,
    capacity: usize,
    count: *mut usize,
) -> i32 {
    if inst.is_null() || count.is_null() || (capacity != 0 && out.is_null()) {
        return 15;
    }
    guard(|| unsafe {
        let i = (*inst).get();
        let n = i.operand_count();
        for (k, o) in i.operands().into_iter().take(n.min(capacity)).enumerate() {
            out.add(k).write(Operand::from(o));
        }
        count.write(n);
        Ok(if n > capacity { 8 } else { 0 })
    })
}

/// Static mnemonic text, valid while the library stays loaded.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_inst_mnemonic(inst: *const X86Inst, out: *mut Name) -> i32 {
    if inst.is_null() || out.is_null() {
        return 15;
    }
    guard(|| unsafe {
        let name = (*inst).get().mnemonic();
        if name.is_empty() {
            return Err(e::Error::Invalid);
        }
        out.write(Name::from(name));
        Ok(0)
    })
}

/// Expand into the general record with effects. `bytes` supplies the
/// original encoding, or NULL with `len` zero for an edited record. A NULL
/// `origin` uses position zero at the record's IP.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_inst_expand(
    profile: Profile,
    inst: *const X86Inst,
    bytes: *const u8,
    len: usize,
    origin: *const Cursor,
    out: *mut Instruction,
) -> i32 {
    if inst.is_null()
        || out.is_null()
        || unsafe { (*out).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let p: e::Profile = profile.try_into()?;
        let i = (*inst).get();
        let source = input(bytes, len)?;
        if !source.is_empty() && source.len() < i.len() {
            return Err(e::Error::Truncated);
        }
        let effects = e::x86_effects(p, &i, None)?;
        let mut full = i.to_instruction(p, source);
        full.effects = effects;
        let at = if origin.is_null() {
            Cursor {
                ip: i.ip(),
                ..Cursor::default()
            }
        } else {
            origin.read()
        };
        out.write(Instruction::export(full, at)?);
        Ok(0)
    })
}

/// Pack the edited fields of a general x86 record. Effects are not kept.
/// `VA_OPERAND` means the record has no exact packed form.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_inst_pack(view: *const Instruction, out: *mut X86Inst) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let mut i = (*view).import()?;
        if i.profile.target != e::Target::X86 {
            return Err(e::Error::Unsupported);
        }
        i.mnemonic = e::x86::form_name(i.profile, i.code, i.modifiers).ok_or(e::Error::Operand)?;
        out.write(X86Inst::new(e::x86::Inst::from_instruction(&i)?));
        Ok(0)
    })
}

/// Opaque Arm record (A64, A32, T32 and Thumb-16). See `va_arm_inst` in the
/// header. The words come from `arm::Inst::to_bits`, which validates them on
/// the way back in.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct ArmInst {
    bits: [u64; 4],
}

impl ArmInst {
    pub(super) fn get(&self) -> e::Result<e::arm::Inst> {
        e::arm::Inst::from_bits(self.bits).ok_or(e::Error::Invalid)
    }
}

/// Header fields of an Arm record.
#[derive(Clone, Copy, Default)]
#[repr(C)]
pub struct ArmHeader {
    size: u32,
    code: u32,
    ip: u64,
    modifiers: u64,
    word: u32,
    flow: u8,
    available: u8,
    operand_count: u8,
    reserved: u8,
}

impl BatchRecord for ArmInst {
    fn visit(
        p: e::Profile,
        bytes: &[u8],
        at: &mut e::Checkpoint,
        last: bool,
        limit: usize,
        mut emit: impl FnMut(Self),
    ) -> e::Result<usize> {
        if p.target != e::Target::Arm {
            return Err(e::Error::Unsupported);
        }
        let reader = e::arm::CompactDecoder::new(p)?;
        e::visit_records(&reader, bytes, at, last, limit, |_, i| {
            emit(Self { bits: i.to_bits() });
            Ok(())
        })
    }
}

/// Decode Arm records with the cursor, stride and partial-result rules of
/// `va_scan`. A valid non-Arm profile returns `VA_UNSUPPORTED`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_decode(
    profile: Profile,
    bytes: *const u8,
    len: usize,
    last: u8,
    cursor: *mut Cursor,
    out: *mut ArmInst,
    stride: usize,
    capacity: usize,
    written: *mut usize,
    needed: *mut usize,
) -> i32 {
    unsafe {
        batch(
            profile, bytes, len, last, cursor, out, stride, capacity, written, needed,
        )
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_inst_header(inst: *const ArmInst, out: *mut ArmHeader) -> i32 {
    if inst.is_null() || out.is_null() {
        return 15;
    }
    guard(|| unsafe {
        let i = (*inst).get()?;
        out.write(ArmHeader {
            size: size_of::<ArmHeader>() as u32,
            code: i.code(),
            ip: i.ip(),
            modifiers: i.modifiers(),
            word: i.word(),
            flow: i.flow() as u8,
            available: i.is_available() as u8,
            operand_count: i.operand_count() as u8,
            reserved: 0,
        });
        Ok(0)
    })
}

/// Write up to `capacity` explicit operands. `count` receives the number of
/// explicit operands, which can exceed the capacity.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_inst_operands(
    inst: *const ArmInst,
    out: *mut Operand,
    capacity: usize,
    count: *mut usize,
) -> i32 {
    if inst.is_null() || count.is_null() || (capacity != 0 && out.is_null()) {
        return 15;
    }
    guard(|| unsafe {
        let i = (*inst).get()?;
        let ops = i.operands();
        let n = i.operand_count();
        for (k, o) in ops.into_iter().take(n.min(capacity)).enumerate() {
            out.add(k).write(Operand::from(o));
        }
        count.write(n);
        Ok(if n > capacity { 8 } else { 0 })
    })
}

/// Static mnemonic text, valid while the library stays loaded.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_inst_mnemonic(inst: *const ArmInst, out: *mut Name) -> i32 {
    if inst.is_null() || out.is_null() {
        return 15;
    }
    guard(|| unsafe {
        let name = (*inst).get()?.mnemonic();
        if name.is_empty() {
            return Err(e::Error::Invalid);
        }
        out.write(Name::from(name));
        Ok(0)
    })
}

/// Expand into the general record including effects. `bytes` supplies the
/// original word, or NULL with `len` zero. A NULL `origin` uses position zero
/// at the record's IP.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_inst_expand(
    profile: Profile,
    inst: *const ArmInst,
    bytes: *const u8,
    len: usize,
    origin: *const Cursor,
    out: *mut Instruction,
) -> i32 {
    if inst.is_null()
        || out.is_null()
        || unsafe { (*out).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let p: e::Profile = profile.try_into()?;
        e::arm::check_profile(p)?;
        let i = (*inst).get()?;
        if p.mode != i.mode() {
            return Err(e::Error::Profile);
        }
        let source = input(bytes, len)?;
        if !source.is_empty() && source.len() < i.len() {
            return Err(e::Error::Truncated);
        }
        let full = i.to_instruction(p, source);
        let at = if origin.is_null() {
            Cursor {
                ip: i.ip(),
                ..Cursor::default()
            }
        } else {
            origin.read()
        };
        out.write(Instruction::export(full, at)?);
        Ok(0)
    })
}

/// Pack the current fields of a general Arm record into an owned 32-byte
/// record. Ordinary effects are rebuilt on expansion.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_inst_pack(view: *const Instruction, out: *mut ArmInst) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let i = (*view).import()?;
        if i.profile.target != e::Target::Arm {
            return Err(e::Error::Unsupported);
        }
        out.write(ArmInst {
            bits: e::arm::Inst::from_instruction(&i)?.to_bits(),
        });
        Ok(0)
    })
}

/// Opaque 32-byte CIL record. See `va_cil_inst` in the header. The words come
/// from `cil::Inst::to_bits`, which validates them on the way back in.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct CilInst {
    words: [u64; 4],
}

impl CilInst {
    pub(super) fn get(&self) -> e::Result<e::cil::Inst> {
        e::cil::Inst::from_bits(self.words).ok_or(e::Error::Invalid)
    }
}

/// Header fields of an owned CIL record.
#[derive(Clone, Copy, Default)]
#[repr(C)]
pub struct CilHeader {
    size: u32,
    code: u32,
    ip: u64,
    advance: u64,
    len: u8,
    opcode_offset: u8,
    flow: u8,
    available: u8,
    operand_count: u8,
    reserved: [u8; 3],
}

impl BatchRecord for CilInst {
    fn visit(
        p: e::Profile,
        bytes: &[u8],
        at: &mut e::Checkpoint,
        last: bool,
        limit: usize,
        mut emit: impl FnMut(Self),
    ) -> e::Result<usize> {
        if p.target != e::Target::Cil {
            return Err(e::Error::Unsupported);
        }
        let reader = e::cil::CompactDecoder::new(p)?;
        e::visit_records(&reader, bytes, at, last, limit, |_, i| {
            emit(Self { words: i.to_bits() });
            Ok(())
        })
    }
}

/// Decode owned CIL records with the cursor, stride and partial-result rules of
/// `va_scan`. A valid non-CIL profile returns `VA_UNSUPPORTED`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_cil_decode(
    profile: Profile,
    bytes: *const u8,
    len: usize,
    last: u8,
    cursor: *mut Cursor,
    out: *mut CilInst,
    stride: usize,
    capacity: usize,
    written: *mut usize,
    needed: *mut usize,
) -> i32 {
    unsafe {
        batch(
            profile, bytes, len, last, cursor, out, stride, capacity, written, needed,
        )
    }
}

/// Header fields of an owned CIL record.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_cil_inst_header(inst: *const CilInst, out: *mut CilHeader) -> i32 {
    if inst.is_null() || out.is_null() {
        return 15;
    }
    guard(|| unsafe {
        let i = (*inst).get()?;
        out.write(CilHeader {
            size: size_of::<CilHeader>() as u32,
            code: i.code(),
            ip: i.ip(),
            advance: i.advance(),
            len: i.len() as u8,
            opcode_offset: i.opcode_offset() as u8,
            flow: i.flow() as u8,
            available: i.is_available() as u8,
            operand_count: i.operand_count() as u8,
            reserved: [0; 3],
        });
        Ok(0)
    })
}

/// Write up to `capacity` explicit operands of an owned CIL record.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_cil_inst_operands(
    inst: *const CilInst,
    out: *mut Operand,
    capacity: usize,
    count: *mut usize,
) -> i32 {
    if inst.is_null() || count.is_null() || (capacity != 0 && out.is_null()) {
        return 15;
    }
    guard(|| unsafe {
        let i = (*inst).get()?;
        let ops = i.operands();
        let n = i.operand_count();
        for (k, o) in ops.into_iter().take(n.min(capacity)).enumerate() {
            out.add(k).write(Operand::from(o));
        }
        count.write(n);
        Ok(if n > capacity { 8 } else { 0 })
    })
}

/// Static mnemonic text of an owned CIL record, valid while the library stays loaded.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_cil_inst_mnemonic(inst: *const CilInst, out: *mut Name) -> i32 {
    if inst.is_null() || out.is_null() {
        return 15;
    }
    guard(|| unsafe {
        let name = (*inst).get()?.mnemonic();
        if name.is_empty() {
            return Err(e::Error::Invalid);
        }
        out.write(Name::from(name));
        Ok(0)
    })
}

/// Expand an owned CIL record into the general record. `bytes` supplies the
/// original encoded bytes (or prefix bytes), or NULL with `len` zero.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_cil_inst_expand(
    profile: Profile,
    inst: *const CilInst,
    bytes: *const u8,
    len: usize,
    origin: *const Cursor,
    out: *mut Instruction,
) -> i32 {
    if inst.is_null()
        || out.is_null()
        || unsafe { (*out).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let p: e::Profile = profile.try_into()?;
        e::check_profile(p)?;
        let i = (*inst).get()?;
        if p != i.profile() {
            return Err(e::Error::Profile);
        }
        let source = input(bytes, len)?;
        if !source.is_empty() && source.len() < i.len() {
            return Err(e::Error::Truncated);
        }
        let full = i.to_instruction(p, source);
        let at = if origin.is_null() {
            Cursor {
                ip: i.ip(),
                ..Cursor::default()
            }
        } else {
            origin.read()
        };
        out.write(Instruction::export(full, at)?);
        Ok(0)
    })
}

/// Pack a non-switch general CIL record into an owned 32-byte record.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_cil_inst_pack(view: *const Instruction, out: *mut CilInst) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let i = (*view).import()?;
        if i.profile.target != e::Target::Cil {
            return Err(e::Error::Unsupported);
        }
        out.write(CilInst {
            words: e::cil::Inst::from_instruction(&i)?.to_bits(),
        });
        Ok(0)
    })
}

/// Encode an owned CIL record at address `ip`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_cil_inst_encode(
    inst: *const CilInst,
    ip: u64,
    out: *mut u8,
    cap: usize,
    written: *mut usize,
) -> i32 {
    if inst.is_null() || written.is_null() || (cap != 0 && out.is_null()) {
        return 15;
    }
    guard(|| unsafe {
        written.write(0);
        let i = (*inst).get()?;
        let mut tmp = [0u8; 32];
        let n = e::cil::encode_inst(&i, ip, &mut tmp)?;
        written.write(n);
        if cap < n {
            return Ok(8);
        }
        ptr::copy_nonoverlapping(tmp.as_ptr(), out, n);
        Ok(0)
    })
}
