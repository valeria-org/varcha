//! The usage visit of the packed [`Inst`] record.
//!
//! For the forms with [`effects::packed::USAGE`] the visit below repeats
//! `fast::usage` on the packed operands, with the effects, stack and
//! implicit uses taken from the rule template. Every other form expands
//! the record and takes the general visit, so the events and summary
//! always equal the query on `Inst::to_instruction`.
//!
//! The visit state lives in scalars and the summary is assembled once at
//! the end, so that no aggregate is stored and reloaded field by field.
use super::*;
use effects::packed::{
    self as rules, IMPLICIT_DIVIDE, IMPLICIT_INT3, IMPLICIT_MULTIPLY, IMPLICIT_NONE,
    IMPLICIT_SPLIT, IMPLICIT_WIDEN, STACK_NONE, STACK_PUSH,
};

/// Uses of a packed record. Equals [usage] on
/// `i.to_instruction(profile, &[])`: `profile` supplies the decoding
/// options and mode, as for the expanded record. The common integer and
/// SSE move forms are visited from the packed fields. The others expand
/// the record.
#[inline]
pub fn usage_inst(i: &Inst, profile: Profile, visit: impl FnMut(Usage)) -> Result<UsageSummary> {
    usage_inst_with_stack(i, profile, profile.mode, visit)
}

/// As [usage_inst], with an explicit stack-address size in bits. Equals
/// [usage_with_stack] on `i.to_instruction(profile, &[])`.
#[inline]
pub fn usage_inst_with_stack(
    i: &Inst,
    profile: Profile,
    stack_bits: u32,
    mut visit: impl FnMut(Usage),
) -> Result<UsageSummary> {
    let code = i.code();
    let modifiers = i.modifiers();
    let e = rules::select_usage(code, modifiers);
    // The templates hold up to three operands, with no StringMemory (kind 7)
    // and never Memory (kind 5) in operand slot 2 (which only an edited
    // record of these forms can hold).
    let kinds = i.raw_kinds();
    let k2 = kinds >> 6;
    if e == 0 || kinds >= 512 || (kinds & (kinds >> 1) & (kinds >> 2) & 0o111) != 0 || k2 == 5 {
        return expanded_cold(
            i,
            profile.target,
            profile.mode,
            profile.options,
            profile.extensions,
            profile.extensions_1,
            profile.extensions_2,
            stack_bits,
            &mut visit,
        );
    }
    check(profile)?;
    if !matches!((profile.mode, stack_bits), (16 | 32, 16 | 32) | (64, 64)) {
        return Err(Error::Profile);
    }
    let k0 = kinds & 7;
    let k1 = (kinds >> 3) & 7;
    let n = usize::from(k0 != 0) + usize::from(k1 != 0) + usize::from(k2 != 0);
    // Scalars, so that the summary is not assembled from a stored copy.
    let (
        Effects {
            read,
            written,
            cleared,
            set,
            undefined,
            reads,
            writes,
            ..
        },
        stack_kind,
        implicit_kind,
    ) = rules::effects_inst(e, i, n, profile.mode, None);
    let mut u = Packed {
        visit: &mut visit,
        op: (code & 0x3ff) as u16,
        mode: profile.mode as u16,
        stack_bits: stack_bits as u16,
        modifiers,
        unknown: 0,
    };
    // Visit operands 0, 1, 2 in order with a single address path: at most one
    // operand is Memory (kind 5), and it is always slot 0 or slot 1.
    let mut sp = false;
    let mut reg_slot = 0u32;
    if k0 == 1 {
        sp |= u.reg_operand::<0>(i.raw_slot(0), reads, writes, code)?;
        reg_slot = 1;
    } else if k0 == 6 {
        reg_slot = 1;
    }
    if k0 == 5 || k1 == 5 {
        let slot = u8::from(k1 == 5);
        let write = writes & (1 << slot) != 0;
        let read_op = reads & (1 << slot) != 0;
        let mut access = if !(read_op | write) {
            Address
        } else if write {
            if read_op { ReadWrite } else { Write }
        } else {
            Read
        };
        if (slot == 0)
            & (read_op | write)
            & (((u.op.wrapping_sub(0x140) < 16) & !((width_of(code) == 32) & (u.mode == 64)))
                | ((u.op & !1) == 0x1bc))
        {
            access = ConditionalWrite;
        }
        let bits = address_bits(profile, modifiers);
        u.address(i.raw_address(), access, slot, bits, code)?;
    }
    if k1 == 1 {
        sp |= u.reg_operand::<1>(i.raw_slot(reg_slot), reads, writes, code)?;
        reg_slot += 1;
    } else if k1 == 6 {
        reg_slot += 1;
    }
    if k2 == 1 {
        sp |= u.reg_operand::<2>(i.raw_slot(reg_slot), reads, writes, code)?;
    }
    let mut stack_delta = Some(0);
    if sp {
        stack_delta = explicit_delta(i, n, code, stack_bits as u16)?;
        if stack_delta.is_none() {
            u.unknown |= UNKNOWN_STACK;
        }
    }
    if stack_kind != STACK_NONE {
        let bytes = u.stack(stack_kind == STACK_PUSH, i, k0, width_of(code))?;
        stack_delta = stack_delta.map(|_| bytes);
    }
    if implicit_kind != IMPLICIT_NONE {
        u.unknown = implicit_cold(implicit_kind, width_of(code), u.mode, u.unknown, u.visit)?;
        if implicit_kind == IMPLICIT_INT3 {
            stack_delta = None;
        }
    }
    let invalid = if i.is_available() && modifiers & (INVALID_LOCK | INVALID_ENCODING) == 0 {
        0
    } else {
        INVALID_USAGE
    };
    Ok(UsageSummary {
        effects: Effects {
            read,
            written,
            cleared,
            set,
            undefined,
            reads,
            writes,
            pop: None,
            push: None,
        },
        stack_delta,
        unknown: u.unknown | invalid,
    })
}

#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn expanded_cold(
    i: &Inst,
    target: Target,
    mode: u32,
    options: u64,
    extensions: u64,
    extensions_1: u64,
    extensions_2: u64,
    stack_bits: u32,
    visit: &mut dyn FnMut(Usage),
) -> Result<UsageSummary> {
    let profile = Profile {
        target,
        mode,
        options,
        extensions,
        extensions_1,
        extensions_2,
    };
    usage_with_stack(&i.to_instruction(profile, &[]), stack_bits, visit)
}

#[cold]
#[inline(never)]
fn index_cold(r: R) -> u8 {
    r.index()
}

#[inline(always)]
fn is_sp_bp(r: R) -> bool {
    let id = r.id();
    if id <= 128 {
        ((id - 1) & 30) == 4
    } else {
        matches!(index_cold(r), 4 | 5)
    }
}

#[cold]
#[inline(never)]
fn lea_reg_cold(r: R, width: u16) -> Result<R> {
    if width < r.bits() {
        R::gpr(r.index(), width)
    } else {
        Ok(r)
    }
}

#[inline(always)]
fn lea_reg(r: R, width: u16) -> Result<R> {
    let id = r.id();
    if id <= 128 {
        let bits = 8u16 << ((id - 1) >> 5);
        if width < bits {
            R::gpr(((id - 1) & 31) as u8, width)
        } else {
            Ok(r)
        }
    } else {
        lea_reg_cold(r, width)
    }
}

#[cold]
#[inline(never)]
fn fix_modrm16(m: &mut Memory) {
    if let Some((_, base, index)) = modrm16_pair(m.base, m.index) {
        (m.base, m.index) = (base, index);
    }
}

// As `fast::explicit_delta`, on the first `n` packed operands.
#[cold]
#[inline(never)]
fn explicit_delta(i: &Inst, n: usize, code: u32, stack_bits: u16) -> Result<Option<i64>> {
    let sp = R::gpr(4, stack_bits)?;
    let ops = [i.operand(0), i.operand(1), i.operand(2)];
    let g = ((code >> 10) & 15) as u8;
    Ok(explicit_delta_ops(&ops[..n], code, g, stack_bits, sp))
}

fn explicit_delta_ops(
    ops: &[Operand<'static>],
    code: u32,
    g: u8,
    stack_bits: u16,
    sp: R,
) -> Option<i64> {
    let [Operand::Reg(dst @ (5 | 37 | 69 | 101)), rest @ ..] = ops else {
        return None;
    };
    let size = width_of(code);
    if size < stack_bits && size == 32 {
        return None;
    }
    let op = forms::key(code);
    let name = effects::fast::delta_name(op, g);
    let same = |o: &Operand<'_>| *o == Operand::Reg(*dst);
    if name == "mov" && matches!(rest, [src] if same(src)) {
        return Some(0);
    }
    if matches!(op, 0xc0 | 0xc1)
        && effects::count_of(code, ops.last().copied(), None)
            .is_some_and(|n| n == 0 || g < 2 && u16::from(n).is_multiple_of(size))
    {
        return Some(0);
    }
    if *dst != sp.id() && !(sp == R::SP && *dst == R::ESP.id()) {
        return None;
    }
    let delta = match (name, rest) {
        ("inc", []) => 1,
        ("dec", []) => -1,
        ("lea", [Operand::Mem(m)]) if m.base == *dst && m.index == 0 && m.target.is_none() => {
            m.displacement
        }
        ("add" | "sub", [operand]) => {
            let imm = match operand {
                Operand::Signed(v) => *v,
                Operand::Imm(v) => *v as i64,
                _ => return None,
            };
            if name == "sub" {
                imm.wrapping_neg()
            } else {
                imm
            }
        }
        _ => return None,
    };
    Some(match stack_bits {
        16 => i64::from(delta as i16),
        32 => i64::from(delta as i32),
        _ => delta,
    })
}

struct Packed<'a, F: FnMut(Usage)> {
    visit: &'a mut F,
    op: u16,
    mode: u16,
    stack_bits: u16,
    modifiers: u64,
    unknown: u32,
}

impl<F: FnMut(Usage)> Packed<'_, F> {
    /// Visit explicit register operand `N`. Returns whether it writes SPL, SP,
    /// ESP or RSP.
    #[inline(always)]
    fn reg_operand<const N: u8>(
        &mut self,
        id: u16,
        reads: u8,
        writes: u8,
        code: u32,
    ) -> Result<bool> {
        let write = writes & (1 << N) != 0;
        let read = reads & (1 << N) != 0;
        if !(read | write) {
            return Ok(false);
        }
        let mut a = if write {
            if read { ReadWrite } else { Write }
        } else {
            Read
        };
        // CMOV r32 clears the high half even on a failed condition.
        // BSF and BSR leave the destination undefined on a zero source.
        if (N == 0)
            & (((self.op.wrapping_sub(0x140) < 16) & !((width_of(code) == 32) & (self.mode == 64)))
                | ((self.op & !1) == 0x1bc))
        {
            a = ConditionalWrite;
        }
        self.reg_with_write(R::from_id(id)?, a, write, UseRole::Operand, Some(N));
        Ok(write && matches!(id, 5 | 37 | 69 | 101))
    }

    #[inline(always)]
    fn reg_with_write(
        &mut self,
        r: R,
        access: Access,
        writes: bool,
        role: UseRole,
        operand: Option<u8>,
    ) {
        let id = r.id();
        // The 64-bit register of a 32-bit one is 32 IDs higher.
        let zero_extends_to = if writes & (self.mode == 64) & (id.wrapping_sub(65) < 32) {
            Some(R(id + 32))
        } else {
            None
        };
        if id >= 261 && r.is_tmm() {
            self.unknown |= UNKNOWN_WIDTH;
        }
        (self.visit)(Usage::Register(RegisterUse {
            register: r,
            access,
            role,
            operand,
            zero_extends_to,
        }));
    }

    #[inline(always)]
    fn segment_use(&mut self, reg: R, operand: Option<u8>) {
        if self.mode != 64 || matches!(reg, R::FS | R::GS) {
            self.reg_with_write(reg, Read, false, UseRole::Segment, operand);
        }
    }

    #[inline(always)]
    fn mem(&mut self, m: MemoryUse) {
        if m.memory.width == 0 && m.access != Address {
            self.unknown |= UNKNOWN_WIDTH;
        }
        (self.visit)(Usage::Memory(m))
    }

    #[inline(always)]
    fn address(&mut self, mut m: Memory, access: Access, n: u8, bits: u8, code: u32) -> Result<()> {
        m.scale = m.scale.max(1);
        if bits == 16 && m.index != 0 {
            fix_modrm16(&mut m);
        }
        let index = Some(n);
        let vsib_bits = if !(133..=228).contains(&m.index) {
            0
        } else if self.op & 1 == 0 {
            32
        } else {
            64
        };
        let segment = if self.op == 0x8d {
            let width = width_of(code);
            if m.base != 0 {
                let r = lea_reg(R::from_id(m.base)?, width)?;
                self.reg_with_write(r, Read, false, UseRole::AddressBase, index);
            }
            if m.index != 0 {
                let r = lea_reg(R::from_id(m.index)?, width)?;
                self.reg_with_write(r, Read, false, UseRole::AddressIndex, index);
            }
            None
        } else if self.op == 0x11f || self.op == 0x90 {
            None
        } else {
            let mut default = R::DS;
            if m.base != 0 {
                let r = R::from_id(m.base)?;
                if is_sp_bp(r) {
                    default = R::SS;
                }
                self.reg_with_write(r, Read, false, UseRole::AddressBase, index);
            }
            if m.index != 0 {
                let r = R::from_id(m.index)?;
                self.reg_with_write(r, Read, false, UseRole::AddressIndex, index);
            }
            if (self.op & !0x18) == 0x1a3 {
                self.unknown |= UNKNOWN_MEMORY;
            }
            let s = match (self.modifiers & SEGMENT_MASK) >> 8 {
                0 => default,
                0x26 => R::ES,
                0x2e => R::CS,
                0x36 => R::SS,
                0x3e => R::DS,
                0x64 => R::FS,
                0x65 => R::GS,
                _ => return Err(Error::Operand),
            };
            self.segment_use(s, index);
            Some(s)
        };
        self.mem(MemoryUse {
            memory: m,
            access,
            role: UseRole::Operand,
            operand: index,
            segment,
            address_bits: bits,
            vsib_bits,
        });
        Ok(())
    }

    /// The push or pop of the rule. Returns the stack adjustment.
    #[inline(always)]
    fn stack(&mut self, push: bool, i: &Inst, k0: u32, size: u16) -> Result<i64> {
        let sp = R::gpr(4, self.stack_bits)?;
        // Rel32 CALL still pushes a 64-bit return address in long mode.
        let width = if self.op == 0xe8 && self.mode == 64 && size == 32 {
            64
        } else {
            size
        };
        let stride = i64::from(width / 8);
        self.reg_with_write(sp, ReadWrite, true, UseRole::Stack, None);
        self.segment_use(R::SS, None);
        self.mem(MemoryUse {
            memory: sp.memory(if push { -stride } else { 0 }, width),
            access: if push { Write } else { Read },
            role: UseRole::Stack,
            operand: None,
            segment: Some(R::SS),
            address_bits: self.stack_bits as u8,
            vsib_bits: 0,
        });
        let immediate = if self.op == 0xc2 {
            if k0 != 2 {
                return Err(Error::Operand);
            }
            i64::from(u16::try_from(i.first_imm()).map_err(|_| Error::Operand)?)
        } else {
            0
        };
        let bytes = stride + immediate;
        Ok(if push { -bytes } else { bytes })
    }
}

#[cold]
#[inline(never)]
fn implicit_cold(
    kind: u8,
    size: u16,
    mode: u16,
    mut unknown: u32,
    visit: &mut dyn FnMut(Usage),
) -> Result<u32> {
    let mut emit = |r: R, access: Access| {
        let writes = !matches!(access, Read | ConditionalRead | Address);
        let id = r.id();
        let zero_extends_to = if writes && mode == 64 && (65..=96).contains(&id) {
            Some(R(id + 32))
        } else {
            None
        };
        if r.is_tmm() {
            unknown |= UNKNOWN_WIDTH;
        }
        visit(Usage::Register(RegisterUse {
            register: r,
            access,
            role: UseRole::Implicit,
            operand: None,
            zero_extends_to,
        }));
    };
    let a = |n| R::gpr(n, size);
    match kind {
        IMPLICIT_WIDEN => {
            let low = R::gpr(0, size / 2)?;
            emit(low, Read);
            let high = if size == 16 { R::AH } else { a(0)? };
            emit(high, Write);
        }
        IMPLICIT_SPLIT => {
            let (acc, data) = (a(0)?, a(2)?);
            emit(acc, Read);
            emit(data, Write);
        }
        IMPLICIT_MULTIPLY => {
            let acc = a(0)?;
            emit(acc, Read);
            if size == 8 {
                emit(R::AX, Write);
            } else {
                let (acc, data) = (a(0)?, a(2)?);
                emit(acc, Write);
                emit(data, Write);
            }
        }
        IMPLICIT_DIVIDE => {
            if size == 8 {
                emit(R::AX, ReadWrite);
            } else {
                let (acc, data) = (a(0)?, a(2)?);
                emit(acc, ReadWrite);
                emit(data, ReadWrite);
            }
        }
        IMPLICIT_INT3 => {
            unknown |= UNKNOWN_STACK | UNKNOWN_REGISTERS | UNKNOWN_MEMORY;
        }
        _ => {}
    }
    Ok(unknown)
}
