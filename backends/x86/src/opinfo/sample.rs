//! Representative operands for one form. The search proposes operands from
//! the form's own slots and accepts only what the checked constructor
//! (`from_code`) and the encoder accept. Nothing here encodes by itself.
use super::super::*;
use forms::{Form, Slot};

/// Operand shape of a representative instruction.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum OperandShape {
    /// Every ModRM.rm operand is a register.
    Register,
    /// The ModRM.rm operand, or the only explicit address, is memory.
    Memory,
}

// Register numbering schemes. Some forms require distinct registers,
// others even pairs, groups of four or identical fields.
#[derive(Clone, Copy)]
enum Scheme {
    Distinct,
    Even,
    Quad,
    Zero,
}
impl Scheme {
    const ALL: [Self; 4] = [Self::Distinct, Self::Even, Self::Quad, Self::Zero];
    fn index(self, position: usize) -> u8 {
        let k = position as u8;
        match self {
            Self::Distinct => k + 1,
            Self::Even => 2 * k,
            Self::Quad => 4 * k,
            Self::Zero => 0,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Address {
    Plain,
    Indexed,
    Vsib(u8),
}

const VSIB: [Address; 4] = [
    Address::Plain,
    Address::Vsib(16),
    Address::Vsib(32),
    Address::Vsib(64),
];

fn class(bytes: u8, index: u8) -> Option<Register> {
    match bytes {
        1 | 2 | 4 | 8 => Register::gpr(index, u16::from(bytes) * 8).ok(),
        16 => Register::xmm(index).ok(),
        32 => Register::ymm(index).ok(),
        64 => Register::zmm(index).ok(),
        _ => None,
    }
}

// Register fields stay below 8 so that the representative encodes in
// every mode, unless the scheme deliberately selects a pair or group.
fn reg(bytes: u8, index: u8) -> Option<Operand<'static>> {
    class(bytes, index & 7).map(Register::operand)
}

struct Builder {
    p: Profile,
    f: Form,
    mods: u64,
    scheme: Scheme,
    address: Address,
    memory: bool,
}

impl Builder {
    fn address_bits(&self) -> u8 {
        address_bits(self.p, self.mods)
    }
    fn memory(&self, bits: u16) -> Option<Operand<'static>> {
        let addr = self.address_bits();
        let base = Register::gpr(3, u16::from(addr)).ok()?;
        let mut m = base.memory(0, bits);
        match self.address {
            Address::Plain => {}
            Address::Indexed => m.index = Register::gpr(6, u16::from(addr)).ok()?.id(),
            Address::Vsib(n) => m.index = class(n, 5)?.id(),
        }
        Some(Operand::Mem(m))
    }
    fn slot(&self, slot: Slot, position: usize) -> Option<Operand<'static>> {
        let f = self.f;
        let n = self.scheme.index(position);
        let bits = self.address_bits();
        Some(match slot {
            Slot::Rm(size) if self.memory => {
                self.memory(f.memory_bits(f.memory_size(size, self.mods)))?
            }
            Slot::Rm(size) => {
                if mpx::kind(f.op, f.g) == Some(MpxOp::Bndmov) {
                    Register::bnd(n & 3).ok()?.operand()
                } else {
                    reg(size, n)?
                }
            }
            Slot::Reg(size) => reg(size, n)?,
            Slot::VSource => reg(map38::source_size(f), n)?,
            Slot::Embedded => {
                // Index zero of 90 is NOP, so XCHG needs another register.
                reg(f.size, if n == 0 { 1 } else { n })?
            }
            Slot::Bnd => Register::bnd(n & 3).ok()?.operand(),
            Slot::Mask | Slot::RmMask | Slot::VMask => Register::opmask(n & 7).ok()?.operand(),
            Slot::Mmx => Register::mm(n & 7).ok()?.operand(),
            Slot::RmMmx if self.memory => {
                self.memory(u16::from(f.memory_size(8, self.mods)) * 8)?
            }
            Slot::RmMmx => Register::mm(n & 7).ok()?.operand(),
            Slot::Tile | Slot::RmTile | Slot::VTile => Register::tmm(n & 7).ok()?.operand(),
            Slot::Stack => Register::st(1).ok()?.operand(),
            Slot::Segment => Register::DS.operand(),
            Slot::System => {
                let bits = u16::from(f.size) * 8;
                if f.op >= 0x124 {
                    Register::tr(6).ok()?.operand()
                } else if f.op & 1 != 0 {
                    Register::dr(0, bits).ok()?.operand()
                } else if f.g == 1 {
                    Register::cr(8, bits).ok()?.operand()
                } else {
                    Register::cr(0, bits).ok()?.operand()
                }
            }
            Slot::Fixed(r) => r.operand(),
            Slot::StringMem(index) => strings::memory(index, bits, f.size),
            Slot::Xlat => strings::xlat(bits),
            Slot::One => Operand::Imm(1),
            Slot::Unsigned(_) => Operand::Imm(1),
            Slot::Signed(_) => Operand::Signed(1),
            Slot::Relative(_) => Operand::Target(0x40),
            Slot::AbsoluteTarget => Operand::Target(0x1000),
            Slot::FarPointer => {
                let pointer = if f.size == 2 {
                    FarPointer::new16(8, 0x100)
                } else {
                    FarPointer::new32(8, 0x100)
                };
                pointer.operand()
            }
            Slot::Absolute => {
                let m = Memory {
                    displacement: 0x100,
                    width: u16::from(f.size) * 8,
                    scale: 1,
                    ..Default::default()
                };
                Operand::Mem(m)
            }
            Slot::Empty => return None,
        })
    }
}

/// Whether a ModRM.rm slot can take a memory operand.
pub(super) fn has_memory(f: Form) -> bool {
    f.slots
        .iter()
        .any(|s| matches!(s, Slot::Rm(_) | Slot::RmMmx))
}

/// Whether the form takes a displacement-only (moffs) address.
pub(super) fn has_address(f: Form) -> bool {
    f.slots.iter().any(|s| matches!(s, Slot::Absolute))
}

fn attempt(p: Profile, code: u32, mods: u64, ops: &[Operand<'_>]) -> Option<Instruction<'static>> {
    // An address register narrower than the mode selects 67h. The
    // constructor infers the same modifier, so request it explicitly.
    let mut mods = mods;
    for op in ops {
        if let Operand::Mem(m) = op
            && m.base != 0
            && Register::from_id(m.base).is_ok_and(|r| u32::from(r.bits()) != p.mode)
        {
            mods |= ADDR_OVERRIDE;
        }
    }
    let i = from_code(p, code, mods, ops).ok()?;
    let mut out = [0; 15];
    encode(&i, 0, &mut out).ok()?;
    Some(i)
}

/// Build one representative instruction of the requested shape. The
/// modifiers are the form's own. A writemask, a repeat prefix or 67h is
/// added only if the form needs it, and `wide` tries 67h first. Returns
/// None if no candidate passes the checked constructor and the encoder.
#[inline(never)]
pub(super) fn build(
    p: Profile,
    f: Form,
    code: u32,
    mods: u64,
    shape: OperandShape,
    wide: bool,
) -> Option<Instruction<'static>> {
    let memory = shape == OperandShape::Memory;
    if memory && !has_memory(f) && !has_address(f) {
        return None;
    }
    if !memory && !has_memory(f) && has_address(f) {
        // Displacement-only accumulator moves are always memory.
        return None;
    }
    // A writemask or a repeat prefix is part of a few forms' identity.
    let aux: &[u64] = if f.is_evex_vector() || knc::contains(f.op) || amx::contains(f.op) {
        &[0, 1 << 16]
    } else {
        &[0, HINT_F3, HINT_F2]
    };
    let addresses: &[Address] = if !memory {
        &[Address::Plain]
    } else if map2::vsib(f.op) || knc::index_size(f) != 0 {
        &VSIB[1..]
    } else if mpx::kind(f.op, f.g).is_some() || amx::contains(f.op) {
        &[Address::Plain, Address::Indexed]
    } else {
        &VSIB[..1]
    };
    let ndd = usize::from(mods & NDD != 0);
    let widths = if wide {
        [ADDR_OVERRIDE, 0]
    } else {
        [0, ADDR_OVERRIDE]
    };
    for &extra in aux {
        for width in widths {
            for &address in addresses {
                for scheme in Scheme::ALL {
                    let b = Builder {
                        p,
                        f,
                        mods: mods | extra | width,
                        scheme,
                        address,
                        memory,
                    };
                    let mut ops = [Operand::None; 5];
                    let mut count = 0;
                    if ndd != 0 {
                        let Some(dst) = reg(f.size, scheme.index(0)) else {
                            continue;
                        };
                        ops[0] = dst;
                        count = 1;
                    }
                    let mut complete = true;
                    for (k, &slot) in f.slots.iter().enumerate() {
                        if slot == Slot::Empty {
                            break;
                        }
                        match b.slot(slot, k + ndd) {
                            Some(op) => {
                                ops[count] = op;
                                count += 1;
                            }
                            None => {
                                complete = false;
                                break;
                            }
                        }
                    }
                    if !complete {
                        continue;
                    }
                    if let Some(i) = tails(&b, code, &ops, count) {
                        return Some(i);
                    }
                }
            }
        }
    }
    None
}

// Trailing operands that no slot describes: an immediate control byte,
// an /is4 register, or both. Some forms place /is4 before the last slot.
fn tails(
    b: &Builder,
    code: u32,
    ops: &[Operand<'static>; 5],
    count: usize,
) -> Option<Instruction<'static>> {
    let is4 = reg(b.f.size, b.scheme.index(count)).unwrap_or(Operand::None);
    let candidates: [&[Operand<'static>]; 4] =
        [&[], &[Operand::Imm(1)], &[is4], &[is4, Operand::Imm(1)]];
    for tail in candidates {
        if count + tail.len() > 5 || tail.contains(&Operand::None) {
            continue;
        }
        let mut all = *ops;
        all[count..count + tail.len()].copy_from_slice(tail);
        let n = count + tail.len();
        if let Some(i) = attempt(b.p, code, b.mods, &all[..n]) {
            return Some(i);
        }
        if !tail.is_empty() && tail[0] == is4 && count >= 3 {
            all.swap(count - 1, count);
            if let Some(i) = attempt(b.p, code, b.mods, &all[..n]) {
                return Some(i);
            }
        }
    }
    None
}
