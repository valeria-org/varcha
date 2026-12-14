//! Older and vendor-specific encodings, including partial state transfers.
use super::*;

impl Uses<'_> {
    pub(super) fn historical(&mut self, op: HistoricalOp) -> Result<()> {
        use HistoricalOp::*;
        let acc = || R::gpr(0, width(self.i));
        match op {
            Cmpxchg486 => self.implicit_reg(acc()?, ReadConditionalWrite),
            Xbts | Ibts => {
                self.implicit_reg(acc()?, Read);
                self.implicit_reg(R::CL, Read);
                if self
                    .i
                    .operands()
                    .iter()
                    .any(|o| matches!(o, Operand::Mem(_)))
                {
                    self.summary.unknown |= UNKNOWN_MEMORY;
                }
            }
            Rdudbg | Wrudbg => {
                self.implicit_reg(R::EAX, Read);
                self.implicit_reg(R::ECX, Read);
                if op == Rdudbg {
                    self.implicit_reg(R::EDX, Write);
                    self.implicit_reg(R::EBX, Write);
                } else {
                    self.implicit_reg(R::EDX, ReadConditionalWrite);
                    self.implicit_reg(R::EBX, ConditionalReadWrite);
                }
            }
            Loadall286 | Loadall386 | Storeall => {
                if op == Loadall386 {
                    self.implicit_reg(R::ES, Read);
                    self.implicit_reg(R::EDI, Read);
                }
                self.summary.unknown |= UNKNOWN_MEMORY | UNKNOWN_REGISTERS;
                if op != Storeall {
                    self.dynamic_stack();
                }
            }
            Altinst => {
                self.implicit_reg(R::EAX, Read);
                self.summary.unknown |= UNKNOWN_REGISTERS;
            }
            Jmpe => self.summary.unknown |= UNKNOWN_REGISTERS,
            Umov | Pcommit | Cl1invmb => {}
        }
        Ok(())
    }

    pub(super) fn cyrix(&mut self) -> Result<()> {
        let Some(e) = cyrix_effects(self.i) else {
            self.summary.unknown |= UNKNOWN_REGISTERS | UNKNOWN_MEMORY;
            return Ok(());
        };
        for j in 0..8 {
            let bit = 1 << j;
            if let Some(a) = Access::from_masks(e.gpr_read & bit != 0, e.gpr_written & bit != 0) {
                self.implicit_reg(R::gpr(j, 32)?, a);
            }
            if let Some(a) = Access::from_masks(e.mm_read & bit != 0, e.mm_written & bit != 0) {
                self.implicit_reg(R::mm(j)?, a);
            }
        }
        if let Some(a) = Access::from_masks(e.st0_read, e.st0_written) {
            self.implicit_reg(R::ST0, a);
        }
        if self.i.operands().is_empty() && !e.st0_read {
            self.summary.unknown |= UNKNOWN_REGISTERS;
        }
        Ok(())
    }

    pub(super) fn padlock(&mut self, info: PadLockInfo) -> Result<()> {
        // The per-family metadata is a union of possible accesses. Widths
        // and indirect pointer-table loads require external state.
        self.summary.unknown |= UNKNOWN_MEMORY | UNKNOWN_CONDITION | UNKNOWN_WIDTH;
        let Some(e) = info.access else {
            self.summary.unknown |= UNKNOWN_REGISTERS;
            return Ok(());
        };
        // VIA 5.1 and Zhaoxin 4.1-4.3: F3 is mandatory but CX is an
        // operand size in bits (at least 256), not a repeat count.
        let sized = matches!(info.op, PadLockOp::Montmul2 | PadLockOp::Xmodexp);
        let context = info.op == PadLockOp::Montmul;
        let rep = info.repeat != Repeat::Once && !sized && !context;
        for j in 0..8 {
            let bit = 1 << j;
            let base = R::gpr(j, info.address_bits.into())?;
            if let Some(a) = Access::from_masks(e.gpr_read & bit != 0, e.gpr_written & bit != 0) {
                let r = if info.op == PadLockOp::Xstore && matches!(j, 0 | 2) {
                    R::gpr(j, 32)?
                } else {
                    base
                };
                let a = if matches!(j, 2 | 7) && info.op == PadLockOp::Xstore && !rep {
                    // VIA can return zero bytes without advancing DI.
                    // Zhaoxin, unlike VIA, clears all but two bits of DX.
                    ReadConditionalWrite
                } else if context {
                    // EAX, ECX and EDX updates are vendor-dependent. The
                    // initial state, bit size and context pointer are inputs.
                    match a {
                        ReadWrite => ReadConditionalWrite,
                        Write => ConditionalWrite,
                        _ => a,
                    }
                } else if !rep {
                    a
                } else if j == 1 && a == ReadWrite
                    || j == 0 && matches!(info.op, PadLockOp::Xsha1 | PadLockOp::Xsha256)
                {
                    // AX is a mode input for the hash engines. Before
                    // Wudaokou it can select padding even when CX is zero.
                    ReadConditionalWrite
                } else {
                    a.conditional()
                };
                self.implicit_reg(r, a);
            }
            for (mask, access) in [(e.memory_read, Read), (e.memory_written, Write)] {
                if mask & bit != 0 {
                    self.indirect(
                        base,
                        R::ES,
                        0,
                        if rep
                            || info.op == PadLockOp::Xstore
                            || sized && j == 6 && access == Read
                            || context && access == Write
                        {
                            // Non-REP XSTORE can have no output. An
                            // interrupted modular operation may read scratch.
                            access.conditional()
                        } else {
                            access
                        },
                    );
                }
            }
        }
        Ok(())
    }
}
