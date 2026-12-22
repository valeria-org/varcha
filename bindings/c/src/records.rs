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

/// Owned 32-byte legacy EVM record.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct EvmInst {
    evm_words: [u64; 4],
}

impl EvmInst {
    pub(super) fn get(&self) -> e::Result<e::evm::Inst> {
        e::evm::Inst::from_bits(self.evm_words).ok_or(e::Error::Invalid)
    }
}

/// Header fields of an owned EVM record.
#[derive(Clone, Copy, Default)]
#[repr(C)]
pub struct EvmHeader {
    evm_size: u32,
    evm_code: u32,
    evm_ip: u64,
    evm_advance: u64,
    evm_len: u8,
    evm_raw_len: u8,
    evm_fork: u8,
    evm_flow: u8,
    evm_available: u8,
    evm_short: u8,
    evm_operand_count: u8,
    evm_reserved: u8,
}

impl BatchRecord for EvmInst {
    fn visit(
        p: e::Profile,
        bytes: &[u8],
        at: &mut e::Checkpoint,
        last: bool,
        limit: usize,
        mut emit: impl FnMut(Self),
    ) -> e::Result<usize> {
        if p.target != e::Target::Evm {
            return Err(e::Error::Unsupported);
        }
        let reader = e::evm::CompactDecoder::new(p)?;
        e::visit_records(&reader, bytes, at, last, limit, |_, i| {
            emit(Self {
                evm_words: i.to_bits(),
            });
            Ok(())
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_evm_decode(
    profile: Profile,
    bytes: *const u8,
    len: usize,
    last: u8,
    cursor: *mut Cursor,
    out: *mut EvmInst,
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
pub unsafe extern "C" fn va_evm_inst_header(inst: *const EvmInst, out: *mut EvmHeader) -> i32 {
    if inst.is_null() || out.is_null() {
        return 15;
    }
    guard(|| unsafe {
        let i = (*inst).get()?;
        out.write(EvmHeader {
            evm_size: size_of::<EvmHeader>() as u32,
            evm_code: i.code(),
            evm_ip: i.ip(),
            evm_advance: i.advance(),
            evm_len: i.len() as u8,
            evm_raw_len: i.raw_len() as u8,
            evm_fork: i.fork() as u8,
            evm_flow: i.flow() as u8,
            evm_available: u8::from(i.is_available()),
            evm_short: u8::from(i.is_short()),
            evm_operand_count: i.operand_count() as u8,
            evm_reserved: 0,
        });
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_evm_inst_operands(
    inst: *const EvmInst,
    out: *mut Operand,
    capacity: usize,
    count: *mut usize,
) -> i32 {
    if inst.is_null() || count.is_null() || (capacity != 0 && out.is_null()) {
        return 15;
    }
    guard(|| unsafe {
        let i = (*inst).get()?;
        let n = i.operand_count();
        for (k, o) in i.operands().into_iter().take(n.min(capacity)).enumerate() {
            out.add(k).write(Operand::from(o));
        }
        count.write(n);
        Ok(if n > capacity { 8 } else { 0 })
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_evm_inst_mnemonic(inst: *const EvmInst, out: *mut Name) -> i32 {
    if inst.is_null() || out.is_null() {
        return 15;
    }
    guard(|| unsafe {
        out.write(Name::from((*inst).get()?.mnemonic()));
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_evm_inst_expand(
    profile: Profile,
    inst: *const EvmInst,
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
        e::evm::check_profile(p)?;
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

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_evm_inst_pack(view: *const Instruction, out: *mut EvmInst) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let i = (*view).import()?;
        if i.profile.target != e::Target::Evm {
            return Err(e::Error::Unsupported);
        }
        out.write(EvmInst {
            evm_words: e::evm::Inst::from_instruction(&i)?.to_bits(),
        });
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_evm_inst_to_bits(inst: *const EvmInst, out: *mut u64) -> i32 {
    if inst.is_null() || out.is_null() {
        return 15;
    }
    guard(|| unsafe {
        let words = (*inst).get()?.to_bits();
        ptr::copy_nonoverlapping(words.as_ptr(), out, 4);
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_evm_inst_from_bits(words: *const u64, out: *mut EvmInst) -> i32 {
    if words.is_null() || out.is_null() {
        return 15;
    }
    guard(|| unsafe {
        let raw = slice::from_raw_parts(words, 4);
        let arr: [u64; 4] = raw.try_into().map_err(|_| e::Error::Invalid)?;
        let inst = e::evm::Inst::from_bits(arr).ok_or(e::Error::Invalid)?;
        out.write(EvmInst {
            evm_words: inst.to_bits(),
        });
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_evm_inst_effects(inst: *const EvmInst, out: *mut Effects) -> i32 {
    if inst.is_null() || out.is_null() {
        return 15;
    }
    guard(|| unsafe {
        out.write(e::evm::effects_inst(&(*inst).get()?).into());
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_evm_inst_format(
    inst: *const EvmInst,
    out: *mut u8,
    cap: usize,
    needed: *mut usize,
) -> i32 {
    if inst.is_null() || needed.is_null() {
        return 15;
    }
    guard(|| unsafe {
        needed.write(0);
        let i = (*inst).get()?;
        staged_output::<128>(out, cap, needed, |dst| {
            let mut sink = e::Buffer::new(dst);
            e::evm::format_inst(&i, &mut sink).map_err(|_| e::Error::Unsupported)?;
            sink.finish().map(str::len)
        })
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_evm_inst_encode(
    inst: *const EvmInst,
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
        staged_output::<33>(out, cap, written, |dst| e::evm::encode_inst(&i, ip, dst))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_evm_inst_push_value(inst: *const EvmInst, out: *mut u8) -> i32 {
    if inst.is_null() || out.is_null() {
        return 15;
    }
    guard(|| unsafe {
        let val = (*inst).get()?.push_value()?;
        ptr::copy_nonoverlapping(val.as_ptr(), out, 32);
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_evm_inst_is_short(inst: *const EvmInst, out: *mut u8) -> i32 {
    if inst.is_null() || out.is_null() {
        return 15;
    }
    guard(|| unsafe {
        out.write(u8::from((*inst).get()?.is_short()));
        Ok(0)
    })
}

/// Owned 32-byte Lua/LuaJIT record.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct LuaInst {
    lua_words: [u64; 4],
}

impl LuaInst {
    pub(super) fn get(&self) -> e::Result<e::lua::Inst> {
        e::lua::Inst::from_bits(self.lua_words).ok_or(e::Error::Invalid)
    }
}

/// Header fields of an owned Lua/LuaJIT record.
#[derive(Clone, Copy, Default)]
#[repr(C)]
pub struct LuaHeader {
    lua_size: u32,
    lua_code: u32,
    lua_ip: u64,
    lua_advance: u64,
    lua_modifiers: u64,
    lua_len: u8,
    lua_opcode: u8,
    lua_flow: u8,
    lua_available: u8,
    lua_operand_count: u8,
    lua_extra_words: u8,
    lua_reserved: [u8; 2],
}

impl BatchRecord for LuaInst {
    fn visit(
        p: e::Profile,
        bytes: &[u8],
        at: &mut e::Checkpoint,
        last: bool,
        limit: usize,
        mut emit: impl FnMut(Self),
    ) -> e::Result<usize> {
        if p.target != e::Target::Lua {
            return Err(e::Error::Unsupported);
        }
        let reader = e::lua::CompactDecoder::new(p)?;
        e::visit_records(&reader, bytes, at, last, limit, |_, i| {
            emit(Self {
                lua_words: i.to_bits(),
            });
            Ok(())
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_lua_decode(
    profile: Profile,
    bytes: *const u8,
    len: usize,
    last: u8,
    cursor: *mut Cursor,
    out: *mut LuaInst,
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
pub unsafe extern "C" fn va_lua_inst_header(inst: *const LuaInst, out: *mut LuaHeader) -> i32 {
    if inst.is_null() || out.is_null() {
        return 15;
    }
    guard(|| unsafe {
        let i = (*inst).get()?;
        let mut cap_buf = [0u8; 16];
        let cap_len = i.capture_bytes(&mut cap_buf);
        let extra = if i.companion_word().is_some() {
            1
        } else {
            (cap_len / 4) as u8
        };
        out.write(LuaHeader {
            lua_size: size_of::<LuaHeader>() as u32,
            lua_code: i.code(),
            lua_ip: i.ip(),
            lua_advance: i.advance(),
            lua_modifiers: i.modifiers(),
            lua_len: i.len() as u8,
            lua_opcode: i.opcode(),
            lua_flow: i.flow() as u8,
            lua_available: u8::from(i.is_available()),
            lua_operand_count: i.operand_count() as u8,
            lua_extra_words: extra,
            lua_reserved: [0; 2],
        });
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_lua_inst_operands(
    inst: *const LuaInst,
    out: *mut Operand,
    capacity: usize,
    count: *mut usize,
) -> i32 {
    if inst.is_null() || count.is_null() || (capacity != 0 && out.is_null()) {
        return 15;
    }
    guard(|| unsafe {
        let i = (*inst).get()?;
        let n = i.operand_count();
        for (k, o) in i.operands().into_iter().take(n.min(capacity)).enumerate() {
            out.add(k).write(Operand::from(o));
        }
        count.write(n);
        Ok(if n > capacity { 8 } else { 0 })
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_lua_inst_mnemonic(inst: *const LuaInst, out: *mut Name) -> i32 {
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

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_lua_inst_expand(
    profile: Profile,
    inst: *const LuaInst,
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
        e::lua::check_profile(p)?;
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

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_lua_inst_pack(view: *const Instruction, out: *mut LuaInst) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let i = (*view).import()?;
        if i.profile.target != e::Target::Lua {
            return Err(e::Error::Unsupported);
        }
        out.write(LuaInst {
            lua_words: e::lua::Inst::from_instruction(&i)?.to_bits(),
        });
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_lua_inst_to_bits(inst: *const LuaInst, out: *mut u64) -> i32 {
    if inst.is_null() || out.is_null() {
        return 15;
    }
    guard(|| unsafe {
        let words = (*inst).get()?.to_bits();
        ptr::copy_nonoverlapping(words.as_ptr(), out, 4);
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_lua_inst_from_bits(words: *const u64, out: *mut LuaInst) -> i32 {
    if words.is_null() || out.is_null() {
        return 15;
    }
    guard(|| unsafe {
        let raw = slice::from_raw_parts(words, 4);
        let arr: [u64; 4] = raw.try_into().map_err(|_| e::Error::Invalid)?;
        let inst = e::lua::Inst::from_bits(arr).ok_or(e::Error::Invalid)?;
        out.write(LuaInst {
            lua_words: inst.to_bits(),
        });
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_lua_inst_effects(inst: *const LuaInst, out: *mut Effects) -> i32 {
    if inst.is_null() || out.is_null() {
        return 15;
    }
    guard(|| unsafe {
        out.write(e::lua::effects_inst(&(*inst).get()?).into());
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_lua_inst_format(
    inst: *const LuaInst,
    out: *mut u8,
    cap: usize,
    needed: *mut usize,
) -> i32 {
    if inst.is_null() || needed.is_null() {
        return 15;
    }
    guard(|| unsafe {
        needed.write(0);
        let i = (*inst).get()?;
        staged_output::<128>(out, cap, needed, |dst| {
            let mut sink = e::Buffer::new(dst);
            e::lua::format_inst(&i, &mut sink).map_err(|_| e::Error::Unsupported)?;
            sink.finish().map(str::len)
        })
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_lua_inst_encode(
    inst: *const LuaInst,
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
        staged_output::<24>(out, cap, written, |dst| e::lua::encode_inst(&i, ip, dst))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_lua_inst_capture_bytes(
    inst: *const LuaInst,
    out: *mut u8,
    len: *mut usize,
) -> i32 {
    if inst.is_null() || out.is_null() || len.is_null() {
        return 15;
    }
    guard(|| unsafe {
        let mut buf = [0u8; 16];
        let n = (*inst).get()?.capture_bytes(&mut buf);
        ptr::copy_nonoverlapping(buf.as_ptr(), out, n);
        len.write(n);
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_lua_inst_companion_word(
    inst: *const LuaInst,
    has_word: *mut u8,
    out: *mut u32,
) -> i32 {
    if inst.is_null() || has_word.is_null() || out.is_null() {
        return 15;
    }
    guard(|| unsafe {
        let w = (*inst).get()?.companion_word();
        has_word.write(u8::from(w.is_some()));
        out.write(w.unwrap_or(0));
        Ok(0)
    })
}

/// Owned 32-byte CPython record.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct CpythonInst {
    cpython_words: [u64; 4],
}

impl CpythonInst {
    pub(super) fn get(&self) -> e::Result<e::cpython::Inst> {
        e::cpython::Inst::from_bits(self.cpython_words).ok_or(e::Error::Invalid)
    }
}

/// Header fields of an owned CPython record.
#[derive(Clone, Copy, Default)]
#[repr(C)]
pub struct CpythonHeader {
    cpython_size: u32,
    cpython_code: u32,
    cpython_baseline: u32,
    cpython_ip: u64,
    cpython_advance: u64,
    cpython_modifiers: u64,
    cpython_len: u8,
    cpython_opcode_offset: u8,
    cpython_flow: u8,
    cpython_available: u8,
    cpython_operand_count: u8,
    cpython_reserved: [u8; 3],
    cpython_cache_words: usize,
}

impl BatchRecord for CpythonInst {
    fn visit(
        p: e::Profile,
        bytes: &[u8],
        at: &mut e::Checkpoint,
        last: bool,
        limit: usize,
        mut emit: impl FnMut(Self),
    ) -> e::Result<usize> {
        if p.target != e::Target::CPython {
            return Err(e::Error::Unsupported);
        }
        let reader = e::cpython::CompactDecoder::new(p)?;
        e::visit_records(&reader, bytes, at, last, limit, |_, i| {
            emit(Self {
                cpython_words: i.to_bits(),
            });
            Ok(())
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_cpython_decode(
    profile: Profile,
    bytes: *const u8,
    len: usize,
    last: u8,
    cursor: *mut Cursor,
    out: *mut CpythonInst,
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
pub unsafe extern "C" fn va_cpython_inst_header(
    inst: *const CpythonInst,
    out: *mut CpythonHeader,
) -> i32 {
    if inst.is_null() || out.is_null() {
        return 15;
    }
    guard(|| unsafe {
        let i = (*inst).get()?;
        out.write(CpythonHeader {
            cpython_size: size_of::<CpythonHeader>() as u32,
            cpython_code: i.code(),
            cpython_baseline: u32::from(i.baseline_code()),
            cpython_ip: i.ip(),
            cpython_advance: i.advance(),
            cpython_modifiers: i.modifiers(),
            cpython_len: i.len() as u8,
            cpython_opcode_offset: i.opcode_offset() as u8,
            cpython_flow: i.flow() as u8,
            cpython_available: u8::from(i.is_available()),
            cpython_operand_count: i.operand_count() as u8,
            cpython_reserved: [0; 3],
            cpython_cache_words: i.cache_words(),
        });
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_cpython_inst_operands(
    inst: *const CpythonInst,
    out: *mut Operand,
    capacity: usize,
    count: *mut usize,
) -> i32 {
    if inst.is_null() || count.is_null() || (capacity != 0 && out.is_null()) {
        return 15;
    }
    guard(|| unsafe {
        let i = (*inst).get()?;
        let n = i.operand_count();
        for (k, o) in i.operands().into_iter().take(n.min(capacity)).enumerate() {
            out.add(k).write(Operand::from(o));
        }
        count.write(n);
        Ok(if n > capacity { 8 } else { 0 })
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_cpython_inst_mnemonic(inst: *const CpythonInst, out: *mut Name) -> i32 {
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

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_cpython_inst_expand(
    profile: Profile,
    inst: *const CpythonInst,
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
        e::cpython::check_profile(p)?;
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

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_cpython_inst_pack(
    view: *const Instruction,
    out: *mut CpythonInst,
) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let i = (*view).import()?;
        if i.profile.target != e::Target::CPython {
            return Err(e::Error::Unsupported);
        }
        out.write(CpythonInst {
            cpython_words: e::cpython::Inst::from_instruction(&i)?.to_bits(),
        });
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_cpython_inst_to_bits(inst: *const CpythonInst, out: *mut u64) -> i32 {
    if inst.is_null() || out.is_null() {
        return 15;
    }
    guard(|| unsafe {
        let words = (*inst).get()?.to_bits();
        ptr::copy_nonoverlapping(words.as_ptr(), out, 4);
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_cpython_inst_from_bits(
    words: *const u64,
    out: *mut CpythonInst,
) -> i32 {
    if words.is_null() || out.is_null() {
        return 15;
    }
    guard(|| unsafe {
        let raw = slice::from_raw_parts(words, 4);
        let arr: [u64; 4] = raw.try_into().map_err(|_| e::Error::Invalid)?;
        let inst = e::cpython::Inst::from_bits(arr).ok_or(e::Error::Invalid)?;
        out.write(CpythonInst {
            cpython_words: inst.to_bits(),
        });
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_cpython_inst_effects(
    inst: *const CpythonInst,
    out: *mut Effects,
) -> i32 {
    if inst.is_null() || out.is_null() {
        return 15;
    }
    guard(|| unsafe {
        out.write(e::cpython::effects_inst(&(*inst).get()?).into());
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_cpython_inst_format(
    inst: *const CpythonInst,
    out: *mut u8,
    cap: usize,
    needed: *mut usize,
) -> i32 {
    if inst.is_null() || needed.is_null() {
        return 15;
    }
    guard(|| unsafe {
        needed.write(0);
        let i = (*inst).get()?;
        staged_output::<128>(out, cap, needed, |dst| {
            let mut sink = e::Buffer::new(dst);
            e::cpython::format_inst(&i, &mut sink).map_err(|_| e::Error::Unsupported)?;
            sink.finish().map(str::len)
        })
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_cpython_inst_encode(
    inst: *const CpythonInst,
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
        staged_output::<32>(out, cap, written, |dst| {
            e::cpython::encode_inst(&i, ip, dst)
        })
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_cpython_inst_cache_bytes(
    inst: *const CpythonInst,
    out: *mut u8,
    cap: usize,
    needed: *mut usize,
) -> i32 {
    if inst.is_null() || needed.is_null() || (cap != 0 && out.is_null()) {
        return 15;
    }
    guard(|| unsafe {
        let i = (*inst).get()?;
        let bytes = i.cache_bytes();
        needed.write(bytes.len());
        if cap < bytes.len() {
            return Ok(8);
        }
        if !bytes.is_empty() {
            ptr::copy_nonoverlapping(bytes.as_ptr(), out, bytes.len());
        }
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_cpython_inst_reconstruct_bytes(
    inst: *const CpythonInst,
    out: *mut u8,
    len: *mut usize,
) -> i32 {
    if inst.is_null() || out.is_null() || len.is_null() {
        return 15;
    }
    guard(|| unsafe {
        let mut buf = [0u8; 28];
        let n = (*inst).get()?.reconstruct_bytes(&mut buf);
        ptr::copy_nonoverlapping(buf.as_ptr(), out, n);
        len.write(n);
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_cpython_inst_arg(
    inst: *const CpythonInst,
    has_arg: *mut u8,
    out: *mut u32,
) -> i32 {
    if inst.is_null() || has_arg.is_null() || out.is_null() {
        return 15;
    }
    guard(|| unsafe {
        let a = (*inst).get()?.arg();
        has_arg.write(u8::from(a.is_some()));
        out.write(a.unwrap_or(0));
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_cpython_inst_target(
    inst: *const CpythonInst,
    has_target: *mut u8,
    out: *mut u64,
) -> i32 {
    if inst.is_null() || has_target.is_null() || out.is_null() {
        return 15;
    }
    guard(|| unsafe {
        let t = (*inst).get()?.target();
        has_target.write(u8::from(t.is_some()));
        out.write(t.unwrap_or(0));
        Ok(0)
    })
}

/// Owned 32-byte WebAssembly record.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct WasmInst {
    wasm_words: [u64; 4],
}

impl WasmInst {
    pub(super) fn get(&self) -> e::Result<e::wasm::Inst> {
        e::wasm::Inst::from_bits(self.wasm_words).ok_or(e::Error::Invalid)
    }
}

/// Header fields of an owned WebAssembly record.
#[derive(Clone, Copy, Default)]
#[repr(C)]
pub struct WasmHeader {
    wasm_size: u32,
    wasm_code: u32,
    wasm_ip: u64,
    wasm_advance: u64,
    wasm_modifiers: u64,
    wasm_len: u8,
    wasm_opcode_offset: u8,
    wasm_flow: u8,
    wasm_available: u8,
    wasm_operand_count: u8,
    wasm_reserved: [u8; 3],
}

impl BatchRecord for WasmInst {
    fn visit(
        p: e::Profile,
        bytes: &[u8],
        at: &mut e::Checkpoint,
        last: bool,
        limit: usize,
        mut emit: impl FnMut(Self),
    ) -> e::Result<usize> {
        if p.target != e::Target::Wasm {
            return Err(e::Error::Unsupported);
        }
        let reader = e::wasm::CompactDecoder::new(p)?;
        e::visit_records(&reader, bytes, at, last, limit, |_, i| {
            emit(Self {
                wasm_words: i.to_bits(),
            });
            Ok(())
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_wasm_decode(
    profile: Profile,
    bytes: *const u8,
    len: usize,
    last: u8,
    cursor: *mut Cursor,
    out: *mut WasmInst,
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
pub unsafe extern "C" fn va_wasm_inst_header(inst: *const WasmInst, out: *mut WasmHeader) -> i32 {
    if inst.is_null() || out.is_null() {
        return 15;
    }
    guard(|| unsafe {
        let i = (*inst).get()?;
        out.write(WasmHeader {
            wasm_size: size_of::<WasmHeader>() as u32,
            wasm_code: i.code(),
            wasm_ip: i.ip(),
            wasm_advance: i.advance(),
            wasm_modifiers: i.modifiers(),
            wasm_len: i.len() as u8,
            wasm_opcode_offset: i.opcode_offset() as u8,
            wasm_flow: i.flow() as u8,
            wasm_available: u8::from(i.is_available()),
            wasm_operand_count: i.operand_count() as u8,
            wasm_reserved: [0; 3],
        });
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_wasm_inst_operands(
    inst: *const WasmInst,
    out: *mut Operand,
    capacity: usize,
    count: *mut usize,
    storage: *mut u8,
    storage_cap: usize,
    storage_needed: *mut usize,
) -> i32 {
    if inst.is_null()
        || count.is_null()
        || storage_needed.is_null()
        || (capacity != 0 && out.is_null())
        || (storage_cap != 0 && storage.is_null())
    {
        return 15;
    }
    guard(|| unsafe {
        let i = (*inst).get()?;
        let n = i.operand_count();
        let ops = i.operands();
        let req = ops.iter().take(n).try_fold(0usize, |sum, op| match op {
            e::Operand::Bytes(b) => sum.checked_add(b.len()).ok_or(e::Error::Overflow),
            _ => Ok(sum),
        })?;
        count.write(n);
        storage_needed.write(req);
        if n > capacity || req > storage_cap {
            return Ok(8);
        }
        let mut offset = 0usize;
        for (k, op) in ops.into_iter().take(n).enumerate() {
            let mut slot = Operand::from(op);
            if let e::Operand::Bytes(b) = op {
                slot.data = if b.is_empty() {
                    ptr::null()
                } else {
                    let dst = storage.add(offset);
                    ptr::copy_nonoverlapping(b.as_ptr(), dst, b.len());
                    offset += b.len();
                    dst
                };
            }
            out.add(k).write(slot);
        }
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_wasm_inst_mnemonic(inst: *const WasmInst, out: *mut Name) -> i32 {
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

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_wasm_inst_expand(
    profile: Profile,
    inst: *const WasmInst,
    bytes: *const u8,
    len: usize,
    origin: *const Cursor,
    storage: *mut u8,
    storage_cap: usize,
    storage_needed: *mut usize,
    out: *mut Instruction,
) -> i32 {
    if inst.is_null()
        || out.is_null()
        || storage_needed.is_null()
        || unsafe { (*out).size } as usize != size_of::<Instruction>()
        || (storage_cap != 0 && storage.is_null())
    {
        return 15;
    }
    guard(|| unsafe {
        let p: e::Profile = profile.try_into()?;
        e::wasm::check_profile(p)?;
        let i = (*inst).get()?;
        if p != i.profile() {
            return Err(e::Error::Profile);
        }
        let source = input(bytes, len)?;
        if !source.is_empty() && source.len() < i.len() {
            return Err(e::Error::Truncated);
        }
        let full = i.to_instruction(p, source);
        let req = full
            .operands()
            .iter()
            .try_fold(0usize, |sum, op| match op {
                e::Operand::Bytes(b) => sum.checked_add(b.len()).ok_or(e::Error::Overflow),
                _ => Ok(sum),
            })?;
        storage_needed.write(req);
        if req > storage_cap {
            return Ok(8);
        }
        let at = if origin.is_null() {
            Cursor {
                ip: i.ip(),
                ..Cursor::default()
            }
        } else {
            origin.read()
        };
        let mut staged = Instruction::export(full, at)?;
        let mut offset = 0usize;
        for (slot, op) in staged.operands.iter_mut().zip(full.operands()) {
            if let e::Operand::Bytes(b) = op {
                slot.data = if b.is_empty() {
                    ptr::null()
                } else {
                    let dst = storage.add(offset);
                    ptr::copy_nonoverlapping(b.as_ptr(), dst, b.len());
                    offset += b.len();
                    dst
                };
            }
        }
        out.write(staged);
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_wasm_inst_pack(view: *const Instruction, out: *mut WasmInst) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let i = (*view).import()?;
        if i.profile.target != e::Target::Wasm {
            return Err(e::Error::Unsupported);
        }
        out.write(WasmInst {
            wasm_words: e::wasm::Inst::from_instruction(&i)?.to_bits(),
        });
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_wasm_inst_to_bits(inst: *const WasmInst, out: *mut u64) -> i32 {
    if inst.is_null() || out.is_null() {
        return 15;
    }
    guard(|| unsafe {
        let words = (*inst).get()?.to_bits();
        ptr::copy_nonoverlapping(words.as_ptr(), out, 4);
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_wasm_inst_from_bits(words: *const u64, out: *mut WasmInst) -> i32 {
    if words.is_null() || out.is_null() {
        return 15;
    }
    guard(|| unsafe {
        let raw = slice::from_raw_parts(words, 4);
        let arr: [u64; 4] = raw.try_into().map_err(|_| e::Error::Invalid)?;
        let inst = e::wasm::Inst::from_bits(arr).ok_or(e::Error::Invalid)?;
        out.write(WasmInst {
            wasm_words: inst.to_bits(),
        });
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_wasm_inst_effects(inst: *const WasmInst, out: *mut Effects) -> i32 {
    if inst.is_null() || out.is_null() {
        return 15;
    }
    guard(|| unsafe {
        out.write(e::wasm::effects_inst(&(*inst).get()?).into());
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_wasm_inst_format(
    inst: *const WasmInst,
    out: *mut u8,
    cap: usize,
    needed: *mut usize,
) -> i32 {
    if inst.is_null() || needed.is_null() {
        return 15;
    }
    guard(|| unsafe {
        needed.write(0);
        let i = (*inst).get()?;
        staged_output::<128>(out, cap, needed, |dst| {
            let mut sink = e::Buffer::new(dst);
            e::wasm::format_inst(&i, &mut sink).map_err(|_| e::Error::Unsupported)?;
            sink.finish().map(str::len)
        })
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_wasm_inst_encode(
    inst: *const WasmInst,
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
        staged_output::<32>(out, cap, written, |dst| e::wasm::encode_inst(&i, ip, dst))
    })
}

/// Owned 32-byte RISC-V record.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct RiscvInst {
    riscv_words: [u64; 4],
}

impl RiscvInst {
    pub(super) fn get(&self) -> e::Result<e::riscv::Inst> {
        e::riscv::Inst::from_bits(self.riscv_words).ok_or(e::Error::Invalid)
    }
}

/// Header fields of an owned RISC-V record.
#[derive(Clone, Copy, Default)]
#[repr(C)]
pub struct RiscvHeader {
    riscv_size: u32,
    riscv_code: u32,
    riscv_ip: u64,
    riscv_advance: u64,
    riscv_modifiers: u64,
    riscv_word: u32,
    riscv_len: u8,
    riscv_flow: u8,
    riscv_available: u8,
    riscv_operand_count: u8,
    riscv_compressed: u8,
    riscv_reserved: [u8; 3],
}

/// Decoded RISC-V register, CSR, and immediate field accessors of an owned `RiscvInst`.
#[derive(Clone, Copy, Default)]
#[repr(C)]
pub struct RiscvFields {
    rv_word: u32,
    is_compressed: u8,
    rv_rd: u16,
    has_rd: u8,
    raw_rs1: u8,
    has_rs1: u8,
    raw_rs2: u8,
    has_rs2: u8,
    raw_rs3: u8,
    has_rs3: u8,
    rv_csr: u16,
    has_rv_csr: u8,
    rv_imm: i64,
    has_imm: u8,
}

impl BatchRecord for RiscvInst {
    fn visit(
        p: e::Profile,
        bytes: &[u8],
        at: &mut e::Checkpoint,
        last: bool,
        limit: usize,
        mut emit: impl FnMut(Self),
    ) -> e::Result<usize> {
        if p.target != e::Target::Riscv {
            return Err(e::Error::Unsupported);
        }
        let reader = e::riscv::CompactDecoder::new(p)?;
        e::visit_records(&reader, bytes, at, last, limit, |_, i| {
            emit(Self {
                riscv_words: i.to_bits(),
            });
            Ok(())
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_riscv_decode(
    profile: Profile,
    bytes: *const u8,
    len: usize,
    last: u8,
    cursor: *mut Cursor,
    out: *mut RiscvInst,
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
pub unsafe extern "C" fn va_riscv_inst_header(
    inst: *const RiscvInst,
    out: *mut RiscvHeader,
) -> i32 {
    if inst.is_null() || out.is_null() {
        return 15;
    }
    guard(|| unsafe {
        let i = (*inst).get()?;
        out.write(RiscvHeader {
            riscv_size: size_of::<RiscvHeader>() as u32,
            riscv_code: i.code(),
            riscv_ip: i.ip(),
            riscv_advance: i.advance(),
            riscv_modifiers: i.modifiers(),
            riscv_word: i.word(),
            riscv_len: i.len() as u8,
            riscv_flow: i.flow() as u8,
            riscv_available: u8::from(i.is_available()),
            riscv_operand_count: i.operand_count() as u8,
            riscv_compressed: u8::from(i.is_compressed()),
            riscv_reserved: [0; 3],
        });
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_riscv_inst_fields(
    inst: *const RiscvInst,
    out: *mut RiscvFields,
) -> i32 {
    if inst.is_null() || out.is_null() {
        return 15;
    }
    guard(|| unsafe {
        let i = (*inst).get()?;
        let rd = i.rd();
        let rs1 = i.raw_rs1();
        let rs2 = i.raw_rs2();
        let rs3 = i.raw_rs3();
        let csr = i.csr();
        let imm = i.imm();
        out.write(RiscvFields {
            rv_word: i.word(),
            is_compressed: u8::from(i.is_compressed()),
            rv_rd: rd.unwrap_or(0),
            has_rd: u8::from(rd.is_some()),
            raw_rs1: rs1.unwrap_or(0),
            has_rs1: u8::from(rs1.is_some()),
            raw_rs2: rs2.unwrap_or(0),
            has_rs2: u8::from(rs2.is_some()),
            raw_rs3: rs3.unwrap_or(0),
            has_rs3: u8::from(rs3.is_some()),
            rv_csr: csr.unwrap_or(0),
            has_rv_csr: u8::from(csr.is_some()),
            rv_imm: imm.unwrap_or(0),
            has_imm: u8::from(imm.is_some()),
        });
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_riscv_inst_operands(
    inst: *const RiscvInst,
    out: *mut Operand,
    capacity: usize,
    count: *mut usize,
) -> i32 {
    if inst.is_null() || count.is_null() || (capacity != 0 && out.is_null()) {
        return 15;
    }
    guard(|| unsafe {
        let i = (*inst).get()?;
        let n = i.operand_count();
        for (k, o) in i.operands().into_iter().take(n.min(capacity)).enumerate() {
            out.add(k).write(Operand::from(o));
        }
        count.write(n);
        Ok(if n > capacity { 8 } else { 0 })
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_riscv_inst_mnemonic(inst: *const RiscvInst, out: *mut Name) -> i32 {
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

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_riscv_inst_expand(
    profile: Profile,
    inst: *const RiscvInst,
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
        e::riscv::check_profile(p)?;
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

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_riscv_inst_pack(view: *const Instruction, out: *mut RiscvInst) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let i = (*view).import()?;
        if i.profile.target != e::Target::Riscv {
            return Err(e::Error::Unsupported);
        }
        out.write(RiscvInst {
            riscv_words: e::riscv::Inst::from_instruction(&i)?.to_bits(),
        });
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_riscv_inst_to_bits(inst: *const RiscvInst, out: *mut u64) -> i32 {
    if inst.is_null() || out.is_null() {
        return 15;
    }
    guard(|| unsafe {
        let words = (*inst).get()?.to_bits();
        ptr::copy_nonoverlapping(words.as_ptr(), out, 4);
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_riscv_inst_from_bits(words: *const u64, out: *mut RiscvInst) -> i32 {
    if words.is_null() || out.is_null() {
        return 15;
    }
    guard(|| unsafe {
        let raw = slice::from_raw_parts(words, 4);
        let arr: [u64; 4] = raw.try_into().map_err(|_| e::Error::Invalid)?;
        let inst = e::riscv::Inst::from_bits(arr).ok_or(e::Error::Invalid)?;
        out.write(RiscvInst {
            riscv_words: inst.to_bits(),
        });
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_riscv_inst_effects(
    inst: *const RiscvInst,
    out: *mut riscv::RiscvEffect,
) -> i32 {
    if inst.is_null() || out.is_null() {
        return 15;
    }
    guard(|| unsafe {
        out.write(e::riscv::effects_inst(&(*inst).get()?).into());
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_riscv_inst_format(
    inst: *const RiscvInst,
    out: *mut u8,
    cap: usize,
    needed: *mut usize,
) -> i32 {
    if inst.is_null() || needed.is_null() {
        return 15;
    }
    guard(|| unsafe {
        needed.write(0);
        let i = (*inst).get()?;
        staged_output::<128>(out, cap, needed, |dst| {
            let mut sink = e::Buffer::new(dst);
            e::riscv::format_inst(&i, &mut sink).map_err(|_| e::Error::Unsupported)?;
            sink.finish().map(str::len)
        })
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_riscv_inst_encode(
    inst: *const RiscvInst,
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
        staged_output::<4>(out, cap, written, |dst| e::riscv::encode_inst(&i, ip, dst))
    })
}

/// Owned 32-byte MIPS record (standard MIPS32/64, microMIPS, MIPS16e/MIPS16e2).
#[derive(Clone, Copy)]
#[repr(C)]
pub struct MipsInst {
    mips_words: [u64; 4],
}

impl MipsInst {
    pub(super) fn get(&self) -> e::Result<e::mips::Inst> {
        e::mips::Inst::from_bits(self.mips_words)
    }
}

/// Header fields of an owned MIPS record.
#[derive(Clone, Copy, Default)]
#[repr(C)]
pub struct MipsHeader {
    mips_size: u32,
    mips_code: u32,
    mips_ip: u64,
    mips_advance: u64,
    mips_modifiers: u64,
    mips_next_ip: u64,
    mips_state_a: u64,
    mips_state_b: u64,
    mips_len: u8,
    mips_flow: u8,
    mips_available: u8,
    mips_operand_count: u8,
    mips_wire: [u8; 4],
}

impl BatchRecord for MipsInst {
    fn visit(
        p: e::Profile,
        bytes: &[u8],
        at: &mut e::Checkpoint,
        last: bool,
        limit: usize,
        mut emit: impl FnMut(Self),
    ) -> e::Result<usize> {
        if p.target != e::Target::Mips {
            return Err(e::Error::Unsupported);
        }
        let reader = e::mips::CompactDecoder::new(p)?;
        e::visit_records(&reader, bytes, at, last, limit, |_, i| {
            emit(Self {
                mips_words: i.to_bits(),
            });
            Ok(())
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_mips_select(
    profile: Profile,
    ip: u64,
    mnemonic: Name,
    operands: *const Operand,
    count: usize,
    out: *mut Instruction,
) -> i32 {
    if out.is_null()
        || unsafe { (*out).size } as usize != size_of::<Instruction>()
        || (mnemonic.len != 0 && mnemonic.data.is_null())
        || (count != 0 && operands.is_null())
    {
        return 15;
    }
    guard(|| unsafe {
        if count > 5 {
            return Err(e::Error::Operand);
        }
        let name = std::str::from_utf8(input(mnemonic.data, mnemonic.len)?)
            .map_err(|_| e::Error::Operand)?;
        let mut args = [e::Operand::None; 5];
        for (slot, op) in args.iter_mut().zip(input(operands, count)?) {
            *slot = op.import()?;
        }
        let i = e::mips::select(profile.try_into()?, ip, name, &args[..count])?;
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

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_mips_decode(
    profile: Profile,
    bytes: *const u8,
    len: usize,
    last: u8,
    cursor: *mut Cursor,
    out: *mut MipsInst,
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
pub unsafe extern "C" fn va_mips_decode_state(
    profile: Profile,
    bytes: *const u8,
    len: usize,
    last: u8,
    cursor: *mut Cursor,
    out: *mut MipsInst,
    needed: *mut usize,
) -> i32 {
    if cursor.is_null() || out.is_null() || needed.is_null() || (len != 0 && bytes.is_null()) {
        return 15;
    }
    guard(|| unsafe {
        needed.write(0);
        let p: e::Profile = profile.try_into()?;
        if p.target != e::Target::Mips {
            return Err(e::Error::Unsupported);
        }
        let reader = e::mips::CompactDecoder::new(p)?;
        let c = cursor.read();
        let state = e::State { a: c.a, b: c.b };
        match reader.decode_inst_state(input(bytes, len)?, c.ip, state, last != 0) {
            Ok((inst, next)) => {
                let position = c
                    .position
                    .checked_add(inst.len())
                    .ok_or(e::Error::Overflow)?;
                cursor.write(Cursor {
                    ip: p.next_ip(c.ip, inst.advance()),
                    a: next.a,
                    b: next.b,
                    position,
                });
                out.write(MipsInst {
                    mips_words: inst.to_bits(),
                });
                Ok(0)
            }
            Err(e::Error::NeedMore(n)) => {
                needed.write(n);
                Ok(1)
            }
            Err(err) => Err(err),
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_mips_inst_header(inst: *const MipsInst, out: *mut MipsHeader) -> i32 {
    if inst.is_null() || out.is_null() {
        return 15;
    }
    guard(|| unsafe {
        let i = (*inst).get()?;
        let state = i.state();
        let (wire, len) = i.wire_bytes();
        out.write(MipsHeader {
            mips_size: size_of::<MipsHeader>() as u32,
            mips_code: i.code(),
            mips_ip: i.ip(),
            mips_advance: i.advance(),
            mips_modifiers: i.modifiers(),
            mips_next_ip: i.next_ip(),
            mips_state_a: state.a,
            mips_state_b: state.b,
            mips_len: len as u8,
            mips_flow: i.flow() as u8,
            mips_available: u8::from(i.is_available()),
            mips_operand_count: i.operand_count() as u8,
            mips_wire: wire,
        });
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_mips_inst_profile(inst: *const MipsInst, out: *mut Profile) -> i32 {
    if inst.is_null() || out.is_null() {
        return 15;
    }
    guard(|| unsafe {
        out.write((*inst).get()?.profile().into());
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_mips_inst_next_ip(inst: *const MipsInst, out: *mut u64) -> i32 {
    if inst.is_null() || out.is_null() {
        return 15;
    }
    guard(|| unsafe {
        out.write((*inst).get()?.next_ip());
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_mips_inst_operand_count(inst: *const MipsInst, out: *mut usize) -> i32 {
    if inst.is_null() || out.is_null() {
        return 15;
    }
    guard(|| unsafe {
        out.write((*inst).get()?.operand_count());
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_mips_inst_operands(
    inst: *const MipsInst,
    out: *mut Operand,
    capacity: usize,
    count: *mut usize,
) -> i32 {
    if inst.is_null() || count.is_null() || (capacity != 0 && out.is_null()) {
        return 15;
    }
    guard(|| unsafe {
        let i = (*inst).get()?;
        let n = i.operand_count();
        for (k, o) in i.operands().into_iter().take(n.min(capacity)).enumerate() {
            out.add(k).write(Operand::from(o));
        }
        count.write(n);
        Ok(if n > capacity { 8 } else { 0 })
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_mips_inst_mnemonic(inst: *const MipsInst, out: *mut Name) -> i32 {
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

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_mips_inst_expand(
    profile: Profile,
    inst: *const MipsInst,
    bytes: *const u8,
    len: usize,
    origin: *const Cursor,
    out: *mut Instruction,
) -> i32 {
    if inst.is_null()
        || out.is_null()
        || unsafe { (*out).size } as usize != size_of::<Instruction>()
        || (len != 0 && bytes.is_null())
    {
        return 15;
    }
    guard(|| unsafe {
        let p: e::Profile = profile.try_into()?;
        e::mips::check_profile(p)?;
        let i = (*inst).get()?;
        if p != i.profile() {
            return Err(e::Error::Profile);
        }
        let source = input(bytes, len)?;
        if !source.is_empty() && source.len() < i.len() {
            return Err(e::Error::Truncated);
        }
        let mut full = i.to_instruction();
        if !source.is_empty() {
            full.bytes = &source[..i.len()];
        }
        let state = i.state();
        let at = if origin.is_null() {
            Cursor {
                ip: i.ip(),
                a: state.a,
                b: state.b,
                position: 0,
            }
        } else {
            origin.read()
        };
        out.write(Instruction::export(full, at)?);
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_mips_inst_pack(view: *const Instruction, out: *mut MipsInst) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let i = (*view).original()?;
        if i.profile.target != e::Target::Mips {
            return Err(e::Error::Unsupported);
        }
        out.write(MipsInst {
            mips_words: e::mips::Inst::from_instruction(&i)?.to_bits(),
        });
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_mips_inst_to_bits(inst: *const MipsInst, out: *mut u64) -> i32 {
    if inst.is_null() || out.is_null() {
        return 15;
    }
    guard(|| unsafe {
        let words = (*inst).get()?.to_bits();
        ptr::copy_nonoverlapping(words.as_ptr(), out, 4);
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_mips_inst_from_bits(words: *const u64, out: *mut MipsInst) -> i32 {
    if words.is_null() || out.is_null() {
        return 15;
    }
    guard(|| unsafe {
        let raw = slice::from_raw_parts(words, 4);
        let arr: [u64; 4] = raw.try_into().map_err(|_| e::Error::Invalid)?;
        let inst = e::mips::Inst::from_bits(arr)?;
        out.write(MipsInst {
            mips_words: inst.to_bits(),
        });
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_mips_inst_effects(inst: *const MipsInst, out: *mut Effects) -> i32 {
    if inst.is_null() || out.is_null() {
        return 15;
    }
    guard(|| unsafe {
        out.write(e::mips::effects_inst(&(*inst).get()?).into());
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_mips_inst_format(
    inst: *const MipsInst,
    out: *mut u8,
    cap: usize,
    needed: *mut usize,
) -> i32 {
    if inst.is_null() || needed.is_null() {
        return 15;
    }
    guard(|| unsafe {
        needed.write(0);
        let i = (*inst).get()?;
        staged_output::<128>(out, cap, needed, |dst| {
            let mut sink = e::Buffer::new(dst);
            e::mips::format_inst(&i, e::Syntax::Default, &mut sink)
                .map_err(|_| e::Error::Unsupported)?;
            sink.finish().map(str::len)
        })
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_mips_inst_encode(
    inst: *const MipsInst,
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
        staged_output::<4>(out, cap, written, |dst| {
            if ip == i.ip() {
                e::mips::encode_inst(&i, dst)
            } else {
                if !i.is_available() {
                    return Err(e::Error::Profile);
                }
                e::mips::encode(&i.to_instruction(), ip, dst)
            }
        })
    })
}

/// Owned 32-byte Power record (VLE, classic, and POWER10 prefixed).
#[derive(Clone, Copy)]
#[repr(C)]
pub struct PowerInst {
    power_words: [u64; 4],
}

impl PowerInst {
    pub(super) fn get(&self) -> e::Result<e::power::Inst> {
        e::power::Inst::from_bits(self.power_words)
    }
}

/// Header fields of an owned Power record.
#[derive(Clone, Copy, Default)]
#[repr(C)]
pub struct PowerHeader {
    power_size: u32,
    power_code: u32,
    power_ip: u64,
    power_advance: u64,
    power_modifiers: u64,
    power_next_ip: u64,
    power_len: u8,
    power_flow: u8,
    power_available: u8,
    power_operand_count: u8,
    power_reserved: [u8; 4],
    power_wire: [u8; 8],
}

impl BatchRecord for PowerInst {
    fn visit(
        p: e::Profile,
        bytes: &[u8],
        at: &mut e::Checkpoint,
        last: bool,
        limit: usize,
        mut emit: impl FnMut(Self),
    ) -> e::Result<usize> {
        if p.target != e::Target::Power {
            return Err(e::Error::Unsupported);
        }
        let reader = e::power::CompactDecoder::new(p)?;
        e::visit_records(&reader, bytes, at, last, limit, |_, i| {
            emit(Self {
                power_words: i.to_bits(),
            });
            Ok(())
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_power_select(
    profile: Profile,
    ip: u64,
    mnemonic: Name,
    operands: *const Operand,
    count: usize,
    out: *mut Instruction,
) -> i32 {
    if out.is_null()
        || unsafe { (*out).size } as usize != size_of::<Instruction>()
        || (mnemonic.len != 0 && mnemonic.data.is_null())
        || (count != 0 && operands.is_null())
    {
        return 15;
    }
    guard(|| unsafe {
        if count > 5 {
            return Err(e::Error::Operand);
        }
        let name = std::str::from_utf8(input(mnemonic.data, mnemonic.len)?)
            .map_err(|_| e::Error::Operand)?;
        let mut args = [e::Operand::None; 5];
        for (slot, op) in args.iter_mut().zip(input(operands, count)?) {
            *slot = op.import()?;
        }
        let i = e::power::select(profile.try_into()?, ip, name, &args[..count])?;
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

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_power_decode(
    profile: Profile,
    bytes: *const u8,
    len: usize,
    last: u8,
    cursor: *mut Cursor,
    out: *mut PowerInst,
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
pub unsafe extern "C" fn va_power_inst_header(
    inst: *const PowerInst,
    out: *mut PowerHeader,
) -> i32 {
    if inst.is_null() || out.is_null() {
        return 15;
    }
    guard(|| unsafe {
        let i = (*inst).get()?;
        let (wire, len) = i.wire_bytes();
        out.write(PowerHeader {
            power_size: size_of::<PowerHeader>() as u32,
            power_code: i.code(),
            power_ip: i.ip(),
            power_advance: i.advance(),
            power_modifiers: i.modifiers(),
            power_next_ip: i.next_ip(),
            power_len: len as u8,
            power_flow: i.flow() as u8,
            power_available: u8::from(i.is_available()),
            power_operand_count: i.operand_count() as u8,
            power_reserved: [0; 4],
            power_wire: wire,
        });
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_power_inst_profile(inst: *const PowerInst, out: *mut Profile) -> i32 {
    if inst.is_null() || out.is_null() {
        return 15;
    }
    guard(|| unsafe {
        out.write((*inst).get()?.profile().into());
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_power_inst_next_ip(inst: *const PowerInst, out: *mut u64) -> i32 {
    if inst.is_null() || out.is_null() {
        return 15;
    }
    guard(|| unsafe {
        out.write((*inst).get()?.next_ip());
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_power_inst_operand_count(
    inst: *const PowerInst,
    out: *mut usize,
) -> i32 {
    if inst.is_null() || out.is_null() {
        return 15;
    }
    guard(|| unsafe {
        out.write((*inst).get()?.operand_count());
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_power_inst_operands(
    inst: *const PowerInst,
    out: *mut Operand,
    capacity: usize,
    count: *mut usize,
) -> i32 {
    if inst.is_null() || count.is_null() || (capacity != 0 && out.is_null()) {
        return 15;
    }
    guard(|| unsafe {
        let i = (*inst).get()?;
        let n = i.operand_count();
        for (k, o) in i.operands().into_iter().take(n.min(capacity)).enumerate() {
            out.add(k).write(Operand::from(o));
        }
        count.write(n);
        Ok(if n > capacity { 8 } else { 0 })
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_power_inst_mnemonic(inst: *const PowerInst, out: *mut Name) -> i32 {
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

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_power_inst_expand(
    profile: Profile,
    inst: *const PowerInst,
    bytes: *const u8,
    len: usize,
    origin: *const Cursor,
    out: *mut Instruction,
) -> i32 {
    if inst.is_null()
        || out.is_null()
        || unsafe { (*out).size } as usize != size_of::<Instruction>()
        || (len != 0 && bytes.is_null())
    {
        return 15;
    }
    guard(|| unsafe {
        let p: e::Profile = profile.try_into()?;
        e::power::check_profile(p)?;
        let i = (*inst).get()?;
        if p != i.profile() {
            return Err(e::Error::Profile);
        }
        let source = input(bytes, len)?;
        if !source.is_empty() && source.len() < i.len() {
            return Err(e::Error::Truncated);
        }
        let mut full = i.expand();
        if !source.is_empty() {
            full.bytes = &source[..i.len()];
        }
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

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_power_inst_pack(view: *const Instruction, out: *mut PowerInst) -> i32 {
    if view.is_null()
        || out.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        let i = (*view).original()?;
        if i.profile.target != e::Target::Power {
            return Err(e::Error::Unsupported);
        }
        out.write(PowerInst {
            power_words: e::power::Inst::from_instruction(&i)?.to_bits(),
        });
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_power_inst_to_bits(inst: *const PowerInst, out: *mut u64) -> i32 {
    if inst.is_null() || out.is_null() {
        return 15;
    }
    guard(|| unsafe {
        let words = (*inst).get()?.to_bits();
        ptr::copy_nonoverlapping(words.as_ptr(), out, 4);
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_power_inst_from_bits(words: *const u64, out: *mut PowerInst) -> i32 {
    if words.is_null() || out.is_null() {
        return 15;
    }
    guard(|| unsafe {
        let raw = slice::from_raw_parts(words, 4);
        let arr: [u64; 4] = raw.try_into().map_err(|_| e::Error::Invalid)?;
        let inst = e::power::Inst::from_bits(arr)?;
        out.write(PowerInst {
            power_words: inst.to_bits(),
        });
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_power_inst_effects(inst: *const PowerInst, out: *mut Effects) -> i32 {
    if inst.is_null() || out.is_null() {
        return 15;
    }
    guard(|| unsafe {
        out.write(e::power::effects_inst(&(*inst).get()?).into());
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_power_inst_format(
    inst: *const PowerInst,
    out: *mut u8,
    cap: usize,
    needed: *mut usize,
) -> i32 {
    if inst.is_null() || needed.is_null() {
        return 15;
    }
    guard(|| unsafe {
        needed.write(0);
        let i = (*inst).get()?;
        staged_output::<128>(out, cap, needed, |dst| {
            let mut sink = e::Buffer::new(dst);
            e::power::format_inst(&i, e::Syntax::Default, &mut sink)
                .map_err(|_| e::Error::Unsupported)?;
            sink.finish().map(str::len)
        })
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_power_inst_encode(
    inst: *const PowerInst,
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
        staged_output::<8>(out, cap, written, |dst| {
            if ip == i.ip() {
                e::power::encode_inst(&i, dst)
            } else {
                e::power::encode(&i.expand(), ip, dst)
            }
        })
    })
}
