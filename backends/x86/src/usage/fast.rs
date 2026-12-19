//! The general visit specialized to the forms of `effects::fast`.
//!
//! The visit below repeats `Uses::collect` for those forms with every check
//! that cannot apply to them removed: names, families, writemasks, VSIB
//! families, tiles and far transfers. It is generic over the visitor, so the
//! callback can be inlined. Far CALL and JMP take the general path. The
//! unit tests in `effects::fast` compare both paths.
use super::*;
use effects::fast::Kind;

struct Fast<'a, F: FnMut(Usage)> {
    visit: &'a mut F,
    i: &'a Instruction<'a>,
    op: u16,
    g: u8,
    mode: u16,
    bits: u8,
    stack_bits: u16,
    summary: UsageSummary,
}

/// The visit of `visit_uses` for a fast form, or `None` before any event
/// if the form needs the general path. The profile and stack width are
/// already checked.
#[inline]
pub(super) fn usage<F: FnMut(Usage)>(
    i: &Instruction<'_>,
    stack_bits: u32,
    visit: &mut F,
) -> Option<Result<UsageSummary>> {
    let k = effects::fast::recipe(i);
    let op = forms::key(i.code);
    let g = ((i.code >> 10) & 15) as u8;
    if k == Kind::None || op == 0xff && matches!(g, 3 | 5) {
        return None;
    }
    let effects = effects::fast::effects(i, k, None);
    let mut u = Fast {
        visit,
        i,
        op,
        g,
        mode: i.profile.mode as u16,
        bits: address_bits(i.profile, i.modifiers),
        stack_bits: stack_bits as u16,
        summary: UsageSummary {
            effects,
            stack_delta: Some(0),
            unknown: if i.available && i.modifiers & (INVALID_LOCK | INVALID_ENCODING) == 0 {
                0
            } else {
                INVALID_USAGE
            },
        },
    };
    Some(u.collect().map(|()| u.summary))
}

impl<F: FnMut(Usage)> Fast<'_, F> {
    fn collect(&mut self) -> Result<()> {
        let i = self.i;
        let wide32 = width(i) == 32 && self.mode == 64;
        for (index, operand) in i.operands().iter().enumerate() {
            let n = index as u8;
            let e = &self.summary.effects;
            let mut access = Access::from_masks(e.reads & (1 << n) != 0, e.writes & (1 << n) != 0);
            // CMOV r32 clears the high half even on a failed condition.
            // BSF and BSR leave the destination undefined on a zero source.
            if access.is_some()
                && n == 0
                && (matches!(self.op, 0x140..=0x14f) && !wide32 || matches!(self.op, 0x1bc | 0x1bd))
            {
                access = Some(ConditionalWrite);
            }
            match (*operand, access) {
                (Operand::Reg(id), Some(a)) => {
                    self.reg(R::from_id(id)?, a, UseRole::Operand, Some(n));
                }
                (Operand::Mem(m), a) => self.address(m, a.unwrap_or(Address), n)?,
                _ => {}
            }
        }
        self.stack()?;
        self.implicit()
    }

    fn reg(&mut self, r: R, access: Access, role: UseRole, operand: Option<u8>) {
        let writes = !matches!(access, Read | ConditionalRead | Address);
        let zero_extends_to = if writes && self.mode == 64 && (65..=96).contains(&r.id()) {
            R::gpr(r.index(), 64).ok()
        } else {
            None
        };
        if r.is_tmm() {
            self.summary.unknown |= UNKNOWN_WIDTH;
        }
        (self.visit)(Usage::Register(RegisterUse {
            register: r,
            access,
            role,
            operand,
            zero_extends_to,
        }));
    }

    fn segment_use(&mut self, reg: R, operand: Option<u8>) {
        if self.mode != 64 || matches!(reg, R::FS | R::GS) {
            self.reg(reg, Read, UseRole::Segment, operand);
        }
    }

    fn mem(&mut self, m: MemoryUse) {
        if m.memory.width == 0 && m.access != Address {
            self.summary.unknown |= UNKNOWN_WIDTH;
        }
        (self.visit)(Usage::Memory(m))
    }

    fn address(&mut self, mut m: Memory, access: Access, n: u8) -> Result<()> {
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
        if matches!(self.op, 0x90 | 0x11f) {
            self.mem(MemoryUse {
                memory: m,
                access: Address,
                role: UseRole::Operand,
                operand: index,
                segment: None,
                address_bits: self.bits,
                vsib_bits,
            });
            return Ok(());
        }
        for (id, role) in [
            (m.base, UseRole::AddressBase),
            (m.index, UseRole::AddressIndex),
        ] {
            if id == 0 {
                continue;
            }
            let mut r = R::from_id(id)?;
            if role == UseRole::AddressBase && matches!(r.index(), 4 | 5) {
                default = R::SS;
            }
            if self.op == 0x8d && width(self.i) < r.bits() {
                r = R::gpr(r.index(), width(self.i))?;
            }
            self.reg(r, Read, role, index);
        }
        if matches!(self.op, 0x1a3 | 0x1ab | 0x1b3 | 0x1bb) {
            self.summary.unknown |= UNKNOWN_MEMORY;
        }
        let segment = if self.op == 0x8d {
            None
        } else {
            let s = match (self.i.modifiers & SEGMENT_MASK) >> 8 {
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

    fn slot(&mut self, base: R, displacement: i64, width: u16, access: Access) {
        self.mem(MemoryUse {
            memory: base.memory(displacement, width),
            access,
            role: UseRole::Stack,
            operand: None,
            segment: Some(R::SS),
            address_bits: self.stack_bits as u8,
            vsib_bits: 0,
        });
    }

    // As `Uses::explicit_delta`, with the operation from `delta_name`.
    fn explicit_delta(&self, sp: R) -> Option<i64> {
        let i = self.i;
        let [Operand::Reg(dst @ (5 | 37 | 69 | 101)), rest @ ..] = i.operands() else {
            return None;
        };
        let size = width(i);
        if size < self.stack_bits && size == 32 {
            return None;
        }
        let name = effects::fast::delta_name(self.op, self.g);
        let same = |o: &Operand<'_>| *o == Operand::Reg(*dst);
        if name == "mov" && matches!(rest, [src] if same(src)) {
            return Some(0);
        }
        if matches!(self.op, 0xc0 | 0xc1)
            && effects::shift_count(i, None)
                .is_some_and(|n| n == 0 || self.g < 2 && u16::from(n).is_multiple_of(size))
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
        Some(match self.stack_bits {
            16 => i64::from(delta as i16),
            32 => i64::from(delta as i32),
            _ => delta,
        })
    }

    fn stack(&mut self) -> Result<()> {
        let i = self.i;
        let size = width(i);
        let sp = R::gpr(4, self.stack_bits)?;
        if writes_stack_pointer(i, self.summary.effects.writes) {
            if let Some(delta) = self.explicit_delta(sp) {
                self.summary.stack_delta = Some(delta);
            } else {
                self.summary.unknown |= UNKNOWN_STACK;
                self.summary.stack_delta = None;
            }
        }
        let push = match (self.op, self.g) {
            (0x50 | 0x68 | 0x6a | 0xe8, _) | (0xff, 2 | 6) => true,
            (0x58 | 0xc2 | 0xc3, _) => false,
            _ => return Ok(()),
        };
        // Rel32 CALL still pushes a 64-bit return address in long mode.
        let width = if self.op == 0xe8 && self.mode == 64 && size == 32 {
            64
        } else {
            size
        };
        let stride = i64::from(width / 8);
        self.reg(sp, ReadWrite, UseRole::Stack, None);
        self.segment_use(R::SS, None);
        if push {
            self.slot(sp, -stride, width, Write);
        } else {
            self.slot(sp, 0, width, Read);
        }
        let immediate = if self.op == 0xc2 {
            let Operand::Imm(v) = i.operands[0] else {
                return Err(Error::Operand);
            };
            i64::from(u16::try_from(v).map_err(|_| Error::Operand)?)
        } else {
            0
        };
        if self.summary.stack_delta.is_some() {
            let bytes = stride + immediate;
            self.summary.stack_delta = Some(if push { -bytes } else { bytes });
        }
        Ok(())
    }

    fn implicit(&mut self) -> Result<()> {
        let size = width(self.i);
        let a = |n| R::gpr(n, size);
        let implicit = UseRole::Implicit;
        match (self.op, self.g) {
            (0x98, _) => {
                let low = R::gpr(0, size / 2)?;
                self.reg(low, Read, implicit, None);
                let high = if size == 16 { R::AH } else { a(0)? };
                self.reg(high, Write, implicit, None);
            }
            (0x99, _) => {
                let (acc, data) = (a(0)?, a(2)?);
                self.reg(acc, Read, implicit, None);
                self.reg(data, Write, implicit, None);
            }
            (0xf6 | 0xf7, 4 | 5) => {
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
            (0xf6 | 0xf7, 6 | 7) => {
                if size == 8 {
                    self.reg(R::AX, ReadWrite, implicit, None);
                } else {
                    let (acc, data) = (a(0)?, a(2)?);
                    self.reg(acc, ReadWrite, implicit, None);
                    self.reg(data, ReadWrite, implicit, None);
                }
            }
            (0xcc, _) => {
                self.summary.stack_delta = None;
                self.summary.unknown |= UNKNOWN_STACK | UNKNOWN_REGISTERS | UNKNOWN_MEMORY;
            }
            _ => {}
        }
        Ok(())
    }
}
