//! On-demand A64 scalar register and branch effects.
//!
//! The ordinary operand masks describe roles in the canonical instruction.
//! These queries additionally distinguish W and X uses, remove accesses
//! to the zero register, and include implicit link-register writes.
//! See [info] for the family boundary.
use super::*;
use a64::base::{self, Kind};
use varcha_core::Effects;

/// Bit n denotes Wn or Xn for n < 31. Bit 31 denotes WSP or SP.
/// The width-specific fields include base and index registers, writeback,
/// complete LS64 register lists and registers hidden by RET or CMP.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Info {
    /// Registers read as 32-bit W views.
    pub w_read: u32,
    /// Registers read as 64-bit X views.
    pub x_read: u32,
    /// Writing a W register also clears the upper half of the X register.
    /// The same rule applies to WSP and SP.
    pub w_written: u32,
    /// Registers written as 64-bit X views, excluding the implicit link register.
    pub x_written: u32,
    /// The implicit X30 value for BL and BLR, including address wraparound.
    pub link: Option<u64>,
    /// The encoded target is PC-relative, including ADR and ADRP.
    pub pc_relative: bool,
    /// A known result of the encoded NZCV test. Other forms have no result.
    pub condition_passed: Option<bool>,
    /// Effective flow. A resolved branch is Branch or Next.
    pub flow: Flow,
    /// Canonical operand indices and NZCV accesses for the selected path.
    /// Operand masks retain the syntactic roles of WZR and XZR.
    pub effects: Effects,
}

impl Info {
    fn register(&mut self, id: u16, read: bool, write: bool) -> Option<()> {
        let (reads, writes, bit) = match id {
            0..=30 => (&mut self.w_read, &mut self.w_written, id),
            32..=62 => (&mut self.x_read, &mut self.x_written, id - 32),
            WSP => (&mut self.w_read, &mut self.w_written, 31),
            SP => (&mut self.x_read, &mut self.x_written, 31),
            XZR | WZR => return Some(()),
            _ => return None,
        };
        if read {
            *reads |= 1 << bit;
        }
        if write {
            *writes |= 1 << bit;
        }
        Some(())
    }

    /// Physical registers read through either view.
    pub const fn gpr_read(&self) -> u32 {
        self.w_read | self.x_read
    }

    /// The implicit X30 write of BL and BLR, as a mask (bit 30), or zero.
    pub const fn implicit_x_written(&self) -> u32 {
        if self.link.is_some() { 1 << 30 } else { 0 }
    }

    /// Physical writes, including zero-extending W writes and link writes.
    pub const fn gpr_written(&self) -> u32 {
        self.w_written | self.x_written | self.implicit_x_written()
    }

    /// The PC contributes to a target, an address or a return address.
    /// This excludes ordinary sequential advancement.
    pub const fn pc_read(&self) -> bool {
        self.link.is_some()
            || (self.pc_relative
                && (!matches!(self.flow, Flow::Next) || self.condition_passed.is_none()))
    }
}

/// Evaluate an A64 condition against the low four NZCV bits, with N in
/// bit 3 and V in bit 0. Both AL and NV pass. Out-of-range inputs fail.
pub const fn condition_holds(cond: u8, nzcv: u8) -> Option<bool> {
    if cond >= 16 || nzcv >= 16 {
        return None;
    }
    let n = nzcv & NF as u8 != 0;
    let z = nzcv & ZF as u8 != 0;
    let c = nzcv & CF as u8 != 0;
    let v = nzcv & VF as u8 != 0;
    let yes = match cond >> 1 {
        0 => z,
        1 => c,
        2 => n,
        3 => v,
        4 => c && !z,
        5 => n == v,
        6 => n == v && !z,
        _ => return Some(true),
    };
    Some(yes != (cond & 1 != 0))
}

/// Nominal effects for a decoded or assembled A64 instruction. Covers the
/// common integer, address and branch layouts, [integer], [branch64], [load::Op], CRC32,
/// and [system] forms with general-register operands, plus `CHKFEAT X16`
/// (which reads and writes `X16`). For other system forms only the encoded
/// GPR roles and known NZCV effects are modeled. Access to the system
/// register itself remains in the operand masks. This query does not infer
/// privileges, traps or system resources from the selector.
/// Integer transfer register masks include address inputs even for prefetch.
/// For memory spans and overlap constraints see [load::effects]. Unavailable
/// forms retain nominal effects. Without FEAT_RPRFM a range hint is a no-op.
/// Check the instruction's availability before assuming execution.
///
/// Without known NZCV, reads include all possible source slots. AL and NV
/// are always resolved. Conditions on general registers remain conditional.
pub fn info(i: &Instruction<'_>) -> Option<Info> {
    analyze(i, None)
}

/// Refine [info] using NZCV before the instruction. A false conditional
/// compare reads neither comparison source and installs its four immediate
/// flags. A select reads only the chosen source. NZCV must be in 0..=15.
pub fn info_with_nzcv(i: &Instruction<'_>, nzcv: u8) -> Option<Info> {
    if nzcv > 15 {
        return None;
    }
    analyze(i, Some(nzcv))
}

fn analyze(i: &Instruction<'_>, nzcv: Option<u8>) -> Option<Info> {
    if i.profile.target != Target::Arm || i.profile.mode != 64 {
        return None;
    }
    let mut out = Info {
        effects: i.effects,
        flow: i.flow,
        ..Info::default()
    };
    let mut gpr_slots = u8::MAX;
    let predicated = if let Some(head) = base::select(&i.profile, i.code).ok()? {
        if head.code() != i.code || head.kind() == Kind::FpTransfer {
            return None;
        }
        out.pc_relative = matches!(
            head.kind(),
            Kind::Address | Kind::Branch | Kind::Compare | Kind::Test | Kind::Cond
        );
        if head.flow() == Flow::Call {
            out.link = Some(i.ip.wrapping_add(4));
        }
        matches!(head.kind(), Kind::Cond | Kind::Select | Kind::FlagCompare)
    } else if let Some(op) = load::Op::of(i) {
        // The uncommon transfer path includes LDPSW and the guarded stores.
        // LS64 lists and range-prefetch metadata are X-only. Reuse the
        // physical masks, including the empty RPRFM fallback.
        if op.ls64() || op == load::Op::RPRFM {
            let masks = load::effects(i)?;
            out.x_read = masks.gpr_read;
            out.x_written = masks.gpr_written;
            return Some(out);
        }
        false
    } else if let Some(form) = integer::Form::of(i) {
        form.conditional()
    } else if let Some(form) = branch64::Form::of(i) {
        out.pc_relative = true;
        form.uses_condition()
    } else if system::Hint::of(i).is_some_and(|h| h.immediate() == 40) {
        out.x_read = 1 << 16;
        out.x_written = 1 << 16;
        return Some(out);
    } else if let Some(form) = system::Form::of(i) {
        gpr_slots = form.gpr_slots()?;
        false
    } else if crypto::operation(i)?.options() == CRC32 {
        false
    } else {
        return None;
    };
    if predicated {
        let cc = condition(i)?;
        let selected = if cc >= 14 {
            Some(true)
        } else {
            nzcv.and_then(|f| condition_holds(cc, f))
        };
        out.condition_passed = selected;
        if let Some(passed) = selected {
            if out.pc_relative {
                out.flow = if passed { Flow::Branch } else { Flow::Next };
            } else if out.effects.writes != 0 {
                // CSEL, CSINC, CSINV and CSNEG write Rd in both cases.
                out.effects.reads = if passed { 2 } else { 4 };
            } else if !passed {
                // CCMP/CCMN replace NZCV with the immediate on the other path.
                let Imm(nzcv @ 0..=15) = i.operands[2] else {
                    return None;
                };
                out.effects.reads = 0;
                out.effects.written = 0;
                out.effects.set = nzcv as u32;
                out.effects.cleared = NZCV ^ nzcv as u32;
            }
        }
    }
    for (slot, operand) in i.operands().iter().enumerate() {
        if gpr_slots & (1 << slot) == 0 {
            continue;
        }
        match *operand {
            Reg(id) => out.register(
                id,
                out.effects.reads & (1 << slot) != 0,
                out.effects.writes & (1 << slot) != 0,
            )?,
            // A memory slot's read/write bits describe the memory access.
            // Its address dependencies are independent, even when the
            // operation is a prefetch or the transfer discards its result.
            Mem(m) if m.base == PC => out.pc_relative = true,
            Mem(m) => {
                out.register(m.base, true, i.modifiers & WRITEBACK != 0)?;
                if i.modifiers & INDEXED != 0 {
                    out.register(m.index, true, false)?;
                }
            }
            _ => {}
        }
    }
    Some(out)
}
