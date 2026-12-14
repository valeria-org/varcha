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
    self as rules, IMPLICIT_DIVIDE, IMPLICIT_MULTIPLY, IMPLICIT_NONE, IMPLICIT_SPLIT,
    IMPLICIT_WIDEN, STACK_NONE, STACK_PUSH, USAGE,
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
    let e = rules::select(code, modifiers);
    // The templates hold up to three operands. A second memory operand,
    // which only an edited record of these forms can hold, takes the
    // general visit.
    let n = i.operand_count();
    let kinds = [i.op_kind(0), i.op_kind(1), i.op_kind(2)];
    if e & USAGE == 0 || n > 3 || kinds.contains(&OpKind::StringMemory) {
        return expanded(i, &profile, stack_bits, &mut visit);
    }
    check(profile)?;
    if !matches!((profile.mode, stack_bits), (16 | 32, 16 | 32) | (64, 64)) {
        return Err(Error::Profile);
    }
    // Scalars, so that the summary is not assembled from a stored copy.
    let Effects {
        read,
        written,
        cleared,
        set,
        undefined,
        reads,
        writes,
        ..
    } = rules::effects(
        e,
        code,
        n,
        || i.flow(),
        || rules::registers(i),
        || rules::last(i, n),
        None,
    );
    let mut u = Packed {
        visit: &mut visit,
        op: forms::key(code),
        mode: profile.mode as u16,
        bits: address_bits(profile, modifiers),
        stack_bits: stack_bits as u16,
        modifiers,
        unknown: if i.is_available() && modifiers & (INVALID_LOCK | INVALID_ENCODING) == 0 {
            0
        } else {
            INVALID_USAGE
        },
    };
    let width = width_of(code);
    // Operands past the count have no kind and no uses.
    let mut sp = u.operand(i, 0, kinds[0], reads, writes, width)?;
    sp |= u.operand(i, 1, kinds[1], reads, writes, width)?;
    sp |= u.operand(i, 2, kinds[2], reads, writes, width)?;
    let mut stack_delta = Some(0);
    if sp {
        let pointer = R::gpr(4, stack_bits as u16)?;
        let g = ((code >> 10) & 15) as u8;
        let ops = [i.operand(0), i.operand(1), i.operand(2)];
        stack_delta = explicit_delta(&ops[..n], code, g, stack_bits as u16, pointer);
        if stack_delta.is_none() {
            u.unknown |= UNKNOWN_STACK;
        }
    }
    let rule = rules::rule_of(e);
    if rule.stack != STACK_NONE {
        let bytes = u.stack(rule.stack == STACK_PUSH, i, width)?;
        stack_delta = stack_delta.map(|_| bytes);
    }
    if rule.implicit != IMPLICIT_NONE {
        u.implicit(rule.implicit, width)?;
    }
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
        unknown: u.unknown,
    })
}

#[inline(never)]
fn expanded(
    i: &Inst,
    profile: &Profile,
    stack_bits: u32,
    visit: &mut dyn FnMut(Usage),
) -> Result<UsageSummary> {
    usage_with_stack(&i.to_instruction(*profile, &[]), stack_bits, visit)
}

/// `Register::index` with the general-purpose registers, IDs 1 to 128,
/// computed directly.
#[inline(always)]
fn index_of(r: R) -> u8 {
    if r.id() <= 128 {
        ((r.id() - 1) % 32) as u8
    } else {
        r.index()
    }
}

/// `Register::bits` with the general-purpose registers computed directly.
#[inline(always)]
fn bits_of(r: R) -> u16 {
    if r.id() <= 128 {
        8 << ((r.id() - 1) / 32)
    } else {
        r.bits()
    }
}

// As `fast::explicit_delta`, on the first `n` packed operands.
#[cold]
#[inline(never)]
fn explicit_delta(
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
    bits: u8,
    stack_bits: u16,
    modifiers: u64,
    unknown: u32,
}

impl<F: FnMut(Usage)> Packed<'_, F> {
    /// Visit explicit operand `n`. Returns whether it writes SPL, SP, ESP
    /// or RSP.
    #[inline(always)]
    fn operand(
        &mut self,
        i: &Inst,
        n: u8,
        kind: OpKind,
        reads: u8,
        writes: u8,
        width: u16,
    ) -> Result<bool> {
        if !matches!(kind, OpKind::Register | OpKind::Memory) {
            return Ok(false);
        }
        let write = writes & (1 << n) != 0;
        let mut access = Access::from_masks(reads & (1 << n) != 0, write);
        // CMOV r32 clears the high half even on a failed condition.
        if access.is_some()
            && n == 0
            && matches!(self.op, 0x140..=0x14f)
            && !(width == 32 && self.mode == 64)
        {
            access = Some(ConditionalWrite);
        }
        match (kind, access) {
            (OpKind::Register, Some(a)) => {
                let id = i.op_register(usize::from(n));
                self.reg(R::from_id(id)?, a, UseRole::Operand, Some(n));
                Ok(write && matches!(id, 5 | 37 | 69 | 101))
            }
            (OpKind::Memory, a) => {
                // The packed memory operand, as `Inst::operand` builds it.
                let m = Memory {
                    base: i.memory_base(),
                    index: i.memory_index(),
                    scale: i.memory_scale(),
                    displacement: i.memory_displacement(),
                    width: i.memory_width(),
                    target: i.memory_target(),
                };
                self.address(m, a.unwrap_or(Address), n, width)?;
                Ok(false)
            }
            _ => Ok(false),
        }
    }

    #[inline(always)]
    fn reg(&mut self, r: R, access: Access, role: UseRole, operand: Option<u8>) {
        let writes = !matches!(access, Read | ConditionalRead | Address);
        // The 64-bit register of a 32-bit one is 32 IDs higher.
        let zero_extends_to = if writes && self.mode == 64 && (65..=96).contains(&r.id()) {
            Some(R(r.id() + 32))
        } else {
            None
        };
        if r.is_tmm() {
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
            self.reg(reg, Read, UseRole::Segment, operand);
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
    fn address(&mut self, mut m: Memory, access: Access, n: u8, width: u16) -> Result<()> {
        m.scale = m.scale.max(1);
        if self.bits == 16
            && m.index != 0
            && let Some((_, base, index)) = modrm16_pair(m.base, m.index)
        {
            (m.base, m.index) = (base, index);
        }
        let index = Some(n);
        let mut default = R::DS;
        let vsib_bits = if !(133..=228).contains(&m.index) {
            0
        } else if self.op & 1 == 0 {
            32
        } else {
            64
        };
        if m.base != 0 {
            let mut r = R::from_id(m.base)?;
            if matches!(index_of(r), 4 | 5) {
                default = R::SS;
            }
            if self.op == 0x8d && width < bits_of(r) {
                r = R::gpr(index_of(r), width)?;
            }
            self.reg(r, Read, UseRole::AddressBase, index);
        }
        if m.index != 0 {
            let mut r = R::from_id(m.index)?;
            if self.op == 0x8d && width < bits_of(r) {
                r = R::gpr(index_of(r), width)?;
            }
            self.reg(r, Read, UseRole::AddressIndex, index);
        }
        let segment = if self.op == 0x8d {
            None
        } else {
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
            address_bits: self.bits,
            vsib_bits,
        });
        Ok(())
    }

    /// The push or pop of the rule. Returns the stack adjustment.
    #[inline(always)]
    fn stack(&mut self, push: bool, i: &Inst, size: u16) -> Result<i64> {
        let sp = R::gpr(4, self.stack_bits)?;
        // Rel32 CALL still pushes a 64-bit return address in long mode.
        let width = if self.op == 0xe8 && self.mode == 64 && size == 32 {
            64
        } else {
            size
        };
        let stride = i64::from(width / 8);
        self.reg(sp, ReadWrite, UseRole::Stack, None);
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
            let Operand::Imm(v) = i.operand(0) else {
                return Err(Error::Operand);
            };
            i64::from(u16::try_from(v).map_err(|_| Error::Operand)?)
        } else {
            0
        };
        let bytes = stride + immediate;
        Ok(if push { -bytes } else { bytes })
    }

    #[inline(always)]
    fn implicit(&mut self, kind: u8, size: u16) -> Result<()> {
        let a = |n| R::gpr(n, size);
        let implicit = UseRole::Implicit;
        match kind {
            IMPLICIT_WIDEN => {
                let low = R::gpr(0, size / 2)?;
                self.reg(low, Read, implicit, None);
                let high = if size == 16 { R::AH } else { a(0)? };
                self.reg(high, Write, implicit, None);
            }
            IMPLICIT_SPLIT => {
                let (acc, data) = (a(0)?, a(2)?);
                self.reg(acc, Read, implicit, None);
                self.reg(data, Write, implicit, None);
            }
            IMPLICIT_MULTIPLY => {
                let acc = a(0)?;
                self.reg(acc, Read, implicit, None);
                if size == 8 {
                    self.reg(R::AX, Write, implicit, None);
                } else {
                    let (acc, data) = (a(0)?, a(2)?);
                    self.reg(acc, Write, implicit, None);
                    self.reg(data, Write, implicit, None);
                }
            }
            IMPLICIT_DIVIDE => {
                if size == 8 {
                    self.reg(R::AX, ReadWrite, implicit, None);
                } else {
                    let (acc, data) = (a(0)?, a(2)?);
                    self.reg(acc, ReadWrite, implicit, None);
                    self.reg(data, ReadWrite, implicit, None);
                }
            }
            _ => {}
        }
        Ok(())
    }
}
