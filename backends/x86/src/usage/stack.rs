//! Addresses are relative to the register values before the instruction.
//! The stack-address size follows SS.B outside 64-bit mode, independently of 67.
use super::*;

impl Uses<'_> {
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

    pub(super) fn dynamic_stack(&mut self) {
        self.summary.unknown |= UNKNOWN_STACK;
        self.summary.stack_delta = None;
    }

    // Constant displacement of an explicitly written stack pointer. A
    // narrow update can wrap within one part of SP, and an ESP write in
    // long mode clears the high half even for an otherwise identical value.
    fn explicit_delta(&self, sp: R) -> Option<i64> {
        let i = self.i;
        let [Operand::Reg(dst @ (5 | 37 | 69 | 101)), rest @ ..] = i.operands() else {
            return None;
        };
        let size = width(i);
        if size < self.stack_bits && (size == 32 || i.modifiers & ZU != 0) {
            return None;
        }
        let same = |o: &Operand<'_>| *o == Operand::Reg(*dst);
        if matches!(self.name, "mov" | "xchg") && matches!(rest, [src] if same(src)) {
            return Some(0);
        }
        // APX NDD encodes the old value as a separate source. A zero
        // count on a different source can still replace the pointer.
        let args = if i.modifiers & NDD != 0 {
            let (src, args) = rest.split_first()?;
            if !same(src) {
                return None;
            }
            args
        } else {
            rest
        };
        if matches!(self.op, 0xc0 | 0xc1 | 0x1a4 | 0x1ac | 0x424 | 0x42c)
            && effects::shift_count(i, None).is_some_and(|n| {
                n == 0
                    || matches!(self.op, 0xc0 | 0xc1)
                        && self.g < 2
                        && u16::from(n).is_multiple_of(size)
            })
        {
            return Some(0);
        }
        // A complete ESP update determines SP too. A partial SP update
        // does not determine the delta of ESP when the low half wraps.
        if *dst != sp.id() && !(sp == R::SP && *dst == R::ESP.id()) {
            return None;
        }
        let delta = match (self.name, args) {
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
                if self.name == "sub" {
                    imm.wrapping_neg()
                } else {
                    imm
                }
            }
            _ => return None,
        };
        // Choose the signed representative modulo the stack address width.
        Some(match self.stack_bits {
            16 => i64::from(delta as i16),
            32 => i64::from(delta as i32),
            _ => delta,
        })
    }

    pub(super) fn stack(&mut self) -> Result<()> {
        let i = self.i;
        let size = width(i);
        let mode = self.mode();
        let sp = R::gpr(4, self.stack_bits)?;
        // An explicit write to (E)SP can replace the adjusted pointer
        // itself. Do not promise a fixed arithmetic increment for it.
        if i.operands().iter().enumerate().any(|(n, o)| {
            self.summary.effects.writes & (1 << n) != 0
                && matches!(o, Operand::Reg(5 | 37 | 69 | 101))
        }) {
            if let Some(delta) = self.explicit_delta(sp) {
                self.summary.stack_delta = Some(delta);
            } else {
                self.dynamic_stack();
            }
        }
        let pair = forms::stack_pair(self.op, self.g, i.modifiers);
        // Intel PUSH permits a 16-bit store in a 32-bit segment slot.
        // The layout and the four-byte SP decrement remain deterministic.
        if size == 32 && matches!(self.op, 0x06 | 0x0e | 0x16 | 0x1e | 0x1a0 | 0x1a8) {
            self.summary.unknown |= UNKNOWN_WIDTH;
        }
        let (push, count) = match (self.op, self.g) {
            (0x06 | 0x0e | 0x16 | 0x1e | 0x50 | 0x68 | 0x6a | 0x9c | 0xe8 | 0x1a0 | 0x1a8, _)
            | (0xff, 2 | 6) => (true, if pair { 2 } else { 1 }),
            (0x07 | 0x0f | 0x17 | 0x1f | 0x58 | 0x8f | 0x9d | 0xc2 | 0xc3 | 0x1a1 | 0x1a9, _) => {
                (false, if pair { 2 } else { 1 })
            }
            (0x60 | 0x61, _) => {
                let save = self.op == 0x60;
                for g in 0..8 {
                    if save || g != 4 {
                        self.implicit_reg(R::gpr(g, size)?, if save { Read } else { Write });
                    }
                }
                (save, 8)
            }
            (0xc8, _) => {
                let Operand::Imm(level) = i.operands[1] else {
                    return Err(Error::Operand);
                };
                (true, (level & 31) as i64 + 1)
            }
            (0xc9, _) => {
                let bp = R::gpr(5, self.stack_bits)?;
                self.reg(sp, Write, UseRole::Stack, None);
                self.reg(bp, Read, UseRole::Stack, None);
                self.reg(R::gpr(5, size)?, Write, UseRole::Stack, None);
                self.segment_use(R::SS, None, false);
                self.slot(bp, 0, size, Read);
                self.dynamic_stack();
                return Ok(());
            }
            // Ordinary far transfers replace the visible CS selector. A
            // CALL also pushes the old selector, even for an indirect target.
            (0x9a, _) | (0xff, 3) => {
                self.implicit_reg(R::CS, ReadWrite);
                (true, 2)
            }
            (0xea, _) | (0xff, 5) => {
                self.implicit_reg(R::CS, Write);
                // Legacy protected mode also permits a task gate or TSS.
                // The ordinary far jump itself has no stack frame.
                if mode != 64 {
                    self.summary.unknown |= UNKNOWN_STACK | UNKNOWN_REGISTERS | UNKNOWN_MEMORY;
                }
                return Ok(());
            }
            (0xca | 0xcb, _) => {
                self.implicit_reg(R::CS, Write);
                (false, 2)
            }
            (0xcf, _) => {
                self.implicit_reg(R::CS, Write);
                if mode == 64 {
                    self.implicit_reg(R::SS, Write);
                    self.implicit_reg(R::gpr(4, size)?, Write);
                }
                (false, if mode == 64 { 5 } else { 3 })
            }
            _ if matches!(self.name, "uiret" | "eretu" | "erets") => {
                self.summary.unknown |= UNKNOWN_STACK | UNKNOWN_REGISTERS | UNKNOWN_MEMORY;
                let count = if self.name == "uiret" {
                    3
                } else {
                    let a = if self.name == "erets" { Read } else { Write };
                    self.implicit_reg(R::CS, a);
                    self.implicit_reg(R::SS, a);
                    6
                };
                (false, count)
            }
            _ => return Ok(()),
        };
        // Rel32 CALL still pushes a 64-bit return address in long mode.
        let width = if self.op == 0xe8 && mode == 64 && size == 32
            || matches!(self.name, "uiret" | "eretu" | "erets")
        {
            64
        } else {
            size
        };
        let stride = i64::from(width / 8);
        self.reg(sp, ReadWrite, UseRole::Stack, None);
        self.segment_use(R::SS, None, false);
        let frame = self.op == 0xc8;
        let bp = R::gpr(5, self.stack_bits)?;
        if frame {
            self.implicit_reg(R::gpr(5, size)?, ReadWrite);
            if size != self.stack_bits {
                self.implicit_reg(R::gpr(4, size)?, ReadWrite);
                if count > 2 {
                    self.implicit_reg(bp, ReadWrite);
                }
            }
        }
        for j in 0..count {
            if self.op == 0x61 && j == 3 {
                continue;
            } // POPA skips the saved SP slot
            if frame && j > 0 && j < count - 1 {
                self.slot(bp, -stride * j, width, Read);
            }
            if push {
                self.slot(sp, -stride * (j + 1), width, Write);
            } else {
                self.slot(sp, stride * j, width, Read);
            }
        }
        let immediate = if matches!(self.op, 0xc2 | 0xc8 | 0xca) {
            let Operand::Imm(v) = i.operands[0] else {
                return Err(Error::Operand);
            };
            i64::from(u16::try_from(v).map_err(|_| Error::Operand)?)
        } else {
            0
        };
        if self.summary.stack_delta.is_some() {
            let bytes = stride * count + immediate;
            self.summary.stack_delta = Some(if push { -bytes } else { bytes });
        }
        // Give the ordinary frame size. Privilege changes, task gates and
        // nested returns can also load a new stack and additional state.
        if matches!(self.op, 0x9a | 0xca | 0xcb | 0xcf) || self.op == 0xff && self.g == 3 {
            self.summary.unknown |= UNKNOWN_STACK | UNKNOWN_REGISTERS | UNKNOWN_MEMORY;
        }
        Ok(())
    }
}
