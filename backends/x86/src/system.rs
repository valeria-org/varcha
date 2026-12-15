//! Legacy 0F system instructions, descriptor operands and UD forms.
//! All checks describe decoded fields. No host register state is consulted.
use super::*;
use forms::{Form, NONE, Slot};

impl Register {
    /// Control register field. Reserved numbers can appear in structural decodes.
    pub const fn cr(index: u8, bits: u16) -> Result<Self> {
        Self::sys(index, bits, false)
    }
    /// Debug register field. DR4 and DR5 aliases depend on runtime CR4.DE.
    pub const fn dr(index: u8, bits: u16) -> Result<Self> {
        Self::sys(index, bits, true)
    }
    /// Historical test register field. TR0–2 are reserved on Intel486.
    pub const fn tr(index: u8) -> Result<Self> {
        if index >= 8 {
            return Err(Error::Operand);
        }
        Ok(Self(333 + index as u16))
    }
    /// Whether this is a historical test register TR0–TR7.
    pub const fn is_tr(self) -> bool {
        matches!(self.0, 333..=340)
    }
    const fn sys(index: u8, bits: u16, debug: bool) -> Result<Self> {
        // APX 3.1.2.1, REX2.R4 extends CR and DR fields even though
        // none of the high numbers is valid. Keep old IDs unchanged.
        if bits == 64 && index >= 16 && index < 32 {
            return Ok(Self(357 + (index - 16) as u16 + if debug { 16 } else { 0 }));
        }
        if index >= 16 || !matches!(bits, 32 | 64) {
            return Err(Error::Operand);
        }
        Ok(Self(
            269 + index as u16 + if debug { 16 } else { 0 } + if bits == 64 { 32 } else { 0 },
        ))
    }
    /// Whether this is a control register, including the reserved and REX2-extended numbers.
    pub const fn is_cr(self) -> bool {
        matches!(self.0,269..=284|301..=316|357..=372)
    }
    /// Whether this is a debug register, including the reserved and REX2-extended numbers.
    pub const fn is_dr(self) -> bool {
        matches!(self.0,285..=300|317..=332|373..=388)
    }
    /// Whether this is a control, debug or test register.
    pub const fn is_system(self) -> bool {
        self.is_cr() || self.is_dr() || self.is_tr()
    }
}

/// Non-MOV operations. `mov` accepts a CR/DR/TR as either source or destination.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SystemOp {
    /// LAR (0F 02): load access rights from a segment descriptor.
    Lar,
    /// LSL (0F 03): load a segment limit.
    Lsl,
    /// SYSCALL (0F 05): fast system call.
    Syscall,
    /// CLTS (0F 06): clear the task-switched flag in CR0.
    Clts,
    /// SYSRET (0F 07): return from SYSCALL to 32-bit code.
    Sysret,
    /// SYSRETQ (REX.W 0F 07): return from SYSCALL to 64-bit code.
    Sysretq,
    /// INVD (0F 08): invalidate caches without writing them back.
    Invd,
    /// WBINVD (0F 09): write back and invalidate caches.
    Wbinvd,
    /// WBNOINVD (F3 0F 09): write back caches without invalidating them.
    Wbnoinvd,
    /// UD2 (0F 0B): raise an invalid-opcode exception.
    Ud2,
    /// WRMSR (0F 30): write EDX:EAX to the MSR selected by ECX.
    Wrmsr,
    /// RDMSR (0F 32): read the MSR selected by ECX into EDX:EAX.
    Rdmsr,
    /// RDPMC (0F 33): read the performance counter selected by ECX into EDX:EAX.
    Rdpmc,
    /// SYSENTER (0F 34): fast system call through the SYSENTER MSRs.
    Sysenter,
    /// SYSEXIT (0F 35): return from SYSENTER to 32-bit code.
    Sysexit,
    /// SYSEXITQ (REX.W 0F 35): return from SYSENTER to 64-bit code.
    Sysexitq,
    /// GETSEC (0F 37): SMX leaf function selected by EAX.
    Getsec,
    /// GETSECQ (REX.W 0F 37): GETSEC with a 64-bit operand size.
    Getsecq,
    /// VMREAD (0F 78): read a VMCS field.
    Vmread,
    /// VMWRITE (0F 79): write a VMCS field.
    Vmwrite,
    /// RSM (0F AA): resume from system management mode.
    Rsm,
    /// LSS (0F B2): load a far pointer into SS and a register.
    Lss,
    /// LFS (0F B4): load a far pointer into FS and a register.
    Lfs,
    /// LGS (0F B5): load a far pointer into GS and a register.
    Lgs,
    /// UD1 (0F B9 /r): raise an invalid-opcode exception.
    Ud1,
    /// UD0 (0F FF): raise an invalid-opcode exception. With `SHORT_UD0` the form ends
    /// after 0F FF; otherwise it consumes ModRM.
    Ud0,
}
use SystemOp::*;
impl SystemOp {
    /// Every operation, in declaration order.
    pub const ALL: [Self; 26] = [
        Lar, Lsl, Syscall, Clts, Sysret, Sysretq, Invd, Wbinvd, Wbnoinvd, Ud2, Wrmsr, Rdmsr, Rdpmc,
        Sysenter, Sysexit, Sysexitq, Getsec, Getsecq, Vmread, Vmwrite, Rsm, Lss, Lfs, Lgs, Ud1,
        Ud0,
    ];
    /// Canonical mnemonic.
    pub const fn mnemonic(self) -> &'static str {
        match self {
            Lar => "lar",
            Lsl => "lsl",
            Syscall => "syscall",
            Clts => "clts",
            Sysret => "sysret",
            Sysretq => "sysretq",
            Invd => "invd",
            Wbinvd => "wbinvd",
            Wbnoinvd => "wbnoinvd",
            Ud2 => "ud2",
            Wrmsr => "wrmsr",
            Rdmsr => "rdmsr",
            Rdpmc => "rdpmc",
            Sysenter => "sysenter",
            Sysexit => "sysexit",
            Sysexitq => "sysexitq",
            Getsec => "getsec",
            Getsecq => "getsecq",
            Vmread => "vmread",
            Vmwrite => "vmwrite",
            Rsm => "rsm",
            Lss => "lss",
            Lfs => "lfs",
            Lgs => "lgs",
            Ud1 => "ud1",
            Ud0 => "ud0",
        }
    }
    #[cfg(feature = "encode")]
    /// Build a checked instruction from operands in Intel order. Operations without a fixed
    /// width take it from the first operand and return `Error::Operand` when there is none.
    /// Other failures come from the shared form checks, for example `Error::Operand` for
    /// operands that do not fit the form.
    pub fn build(self, p: Profile, ops: &[Operand<'_>]) -> Result<Instruction<'static>> {
        let op = match self {
            Lar => 0x102,
            Lsl => 0x103,
            Syscall => 0x105,
            Clts => 0x106,
            Sysret | Sysretq => 0x107,
            Invd => 0x108,
            Wbinvd | Wbnoinvd => 0x109,
            Ud2 => 0x10b,
            Wrmsr => 0x130,
            Rdmsr => 0x132,
            Rdpmc => 0x133,
            Sysenter => 0x134,
            Sysexit | Sysexitq => 0x135,
            Getsec | Getsecq => 0x137,
            Vmread => 0x178,
            Vmwrite => 0x179,
            Rsm => 0x1aa,
            Lss => 0x1b2,
            Lfs => 0x1b4,
            Lgs => 0x1b5,
            Ud1 => 0x1b9,
            Ud0 => 0x1ff,
        };
        let g = match self {
            Ud0 if p.extensions & SHORT_UD0 != 0 => 0,
            Wbnoinvd => 2,
            _ => NONE,
        };
        let size =
            if let Some(s) = size(op, g, p.mode, matches!(self, Sysretq | Sysexitq | Getsecq)) {
                s
            } else {
                construct::size_of(*ops.first().ok_or(Error::Operand)?)?
            };
        construct::make(p, op, g, size, 0, ops)
    }
}
/// Classify an x86 form ID as a [`SystemOp`], independent of availability. Returns `None`
/// for other targets and forms.
pub fn system_op(i: &Instruction<'_>) -> Option<SystemOp> {
    if i.profile.target != Target::X86 {
        return None;
    }
    kind(
        forms::key(i.code),
        ((i.code >> 10) & 15) as u8,
        (width(i) / 8) as u8,
    )
}
/// Implicit segment destination of a far-pointer load or LKGS.
pub fn loaded_segment(i: &Instruction<'_>) -> Option<Register> {
    if i.profile.target != Target::X86 {
        return None;
    }
    Some(match forms::key(i.code) {
        0xc4 => Register::ES,
        0xc5 => Register::DS,
        0x1b2 => Register::SS,
        0x1b4 => Register::FS,
        0x1b5 => Register::GS,
        0x100 if descriptor_op(i) == Some(DescriptorOp::Lkgs) => Register::GS,
        _ => return None,
    })
}

pub(super) fn contains(op: u16) -> bool {
    matches!(op,0x102|0x103|0x105..=0x109|0x10b|0x120..=0x124|0x126|0x130|0x132..=0x135|0x137|0x178|0x179|0x1aa|0x1b2|0x1b4|0x1b5|0x1b9|0x1ff)
}
pub(super) fn reg_move(op: u16) -> bool {
    matches!(op, 0x120..=0x124 | 0x126)
}
fn kind(op: u16, g: u8, s: u8) -> Option<SystemOp> {
    Some(match op {
        0x102 => Lar,
        0x103 => Lsl,
        0x105 => Syscall,
        0x106 => Clts,
        0x107 => {
            if s == 8 {
                Sysretq
            } else {
                Sysret
            }
        }
        0x108 => Invd,
        0x109 => {
            if g == 2 {
                Wbnoinvd
            } else {
                Wbinvd
            }
        }
        0x10b => Ud2,
        0x130 => Wrmsr,
        0x132 => Rdmsr,
        0x133 => Rdpmc,
        0x134 => Sysenter,
        0x135 => {
            if s == 8 {
                Sysexitq
            } else {
                Sysexit
            }
        }
        0x137 => {
            if s == 8 {
                Getsecq
            } else {
                Getsec
            }
        }
        0x178 => Vmread,
        0x179 => Vmwrite,
        0x1aa => Rsm,
        0x1b2 => Lss,
        0x1b4 => Lfs,
        0x1b5 => Lgs,
        0x1b9 => Ud1,
        0x1ff => Ud0,
        _ => return None,
    })
}
pub(super) fn size(op: u16, g: u8, mode: u32, w: bool) -> Option<u8> {
    Some(match op {
        0x124 | 0x126 => 4,
        0x120..=0x123 | 0x178 | 0x179 => {
            if mode == 64 {
                8
            } else {
                4
            }
        }
        0x107 | 0x135 | 0x137 => {
            if w {
                8
            } else {
                4
            }
        }
        0x105 | 0x106 | 0x108 | 0x109 | 0x10b | 0x130 | 0x132..=0x134 | 0x1aa => 1,
        0x1ff if g == 0 => 1,
        _ => return None,
    })
}
pub(super) fn form(op: u16, g: u8, size: u8, subop: u8) -> Result<Form> {
    use Slot::*;
    if subop != 0
        || !(g == NONE || matches!((op, g), (0x109, 2 | 3) | (0x120 | 0x122, 1) | (0x1ff, 0)))
    {
        return Err(Error::Operand);
    }
    let reg = Reg(size);
    let rm = Rm(size);
    let slots = match op {
        0x102 | 0x103 | 0x1b9 => [reg, rm, Empty],
        0x1ff if g != 0 => [reg, rm, Empty],
        0x120 | 0x121 | 0x124 => [rm, System, Empty],
        0x122 | 0x123 | 0x126 => [System, rm, Empty],
        0x178 => [rm, reg, Empty],
        0x179 => [reg, rm, Empty],
        0x1b2 | 0x1b4 | 0x1b5 => [reg, rm, Empty],
        _ => [Empty; 3],
    };
    let name = if reg_move(op) {
        "mov"
    } else {
        kind(op, g, size).ok_or(Error::Operand)?.mnemonic()
    };
    Ok(Form {
        op,
        g,
        size,
        name,
        slots,
        subop,
    })
}

pub(super) fn validate(f: Form, p: Profile, mods: u64) -> Result<()> {
    if f.op == 0x109 && f.g == 2 && p.extensions_1 & NO_WBNOINVD != 0
        || matches!(f.op, 0x1b2 | 0x1b4 | 0x1b5)
            && f.size == 8
            && p.extensions_1 & AMD_SEGMENT_LOAD != 0
    {
        return Err(Error::Profile);
    }
    let repeat = mods & (HINT_F2 | HINT_F3);
    let ignored = if matches!(repeat, HINT_F2 | HINT_F3) && hints::scalar_repeat(f.op) {
        repeat
    } else if f.op == 0x109 && f.g == NONE && p.extensions_1 & NO_WBNOINVD != 0 {
        HINT_F3
    } else {
        0
    };
    if matches!(f.op, 0x124 | 0x126)
        && p.options & STRICT_ENCODING != 0
        && (p.mode == 64 || p.extensions_1 & MOV_TR == 0)
    {
        return Err(Error::Invalid);
    }
    if mods & !(REX2 | ADDR_OVERRIDE | SEGMENT_MASK | ignored) != 0
        || p.mode != 64 && (f.size == 8 || mods & REX2 != 0)
        || mods & REX2 != 0
            && (apx::reserved_rex2(f.op) || matches!(f.op, 0x120 | 0x122) && f.g == 1)
        // The reader gives the long-mode LOCK alternate the REX.R form ID.
        || matches!(f.op, 0x120 | 0x122) && f.g == 1 && p.mode == 64
    {
        return Err(Error::Invalid);
    }
    if let Some(expected) = size(f.op, f.g, p.mode, f.size == 8) {
        if expected != f.size {
            return Err(Error::Operand);
        }
    } else if !matches!(f.size, 2 | 4 | 8) {
        return Err(Error::Operand);
    }
    Ok(())
}
pub(super) fn invalid_operand(op: u16, ops: &[Operand<'_>]) -> bool {
    if reg_move(op) {
        let Some(&Operand::Reg(id)) = ops.get(usize::from(op & 2 == 0)) else {
            return true;
        };
        let Ok(r) = Register::from_id(id) else {
            return true;
        };
        if op >= 0x124 {
            !r.is_tr() || r.index() < 3
        } else if op & 1 == 0 {
            !r.is_cr() || !matches!(r.index(), 0 | 2..=4 | 8)
        } else {
            !r.is_dr() || r.index() > 7
        }
    } else {
        matches!(op, 0x1b2 | 0x1b4 | 0x1b5) && !matches!(ops.get(1), Some(Operand::Mem(_)))
    }
}
pub(super) fn available(f: Form, i: &Instruction<'_>) -> bool {
    if invalid_operand(f.op, i.operands()) {
        return false;
    }
    let required = match f.op {
        0x124 | 0x126 => return i.profile.mode != 64 && i.profile.extensions_1 & MOV_TR != 0,
        0x105 | 0x107 => SYSCALL,
        0x109 if f.g == 2 => WBNOINVD,
        0x120 | 0x122 if f.g == 1 => ALT_MOV_CR8,
        0x130 | 0x132 => MSR,
        0x133 => RDPMC,
        0x134 | 0x135 => SEP,
        0x137 => SMX,
        0x1aa => SMM,
        0x1ff => return (f.g == 0) == (i.profile.extensions & SHORT_UD0 != 0),
        _ => 0,
    };
    i.profile.extensions & required == required
}
pub(super) fn effects(op: u16, mode: u32) -> Effects {
    let mut e = Effects::default();
    let flags = STATUS | AC | IF | DF;
    match op {
        0x102 | 0x103 => {
            e.reads = 2;
            e.writes = 1;
            e.written = ZF
        }
        // For system calls, 16/32-bit profiles assume legacy protected
        // mode. Only IF changes among the tracked flags. In 64-bit code
        // even SYSRET without REX.W restores flags from R11.
        0x105 if matches!(mode, 16 | 32) => e.cleared = IF,
        0x107 if matches!(mode, 16 | 32) => e.set = IF,
        0x105 => {
            e.read = flags;
            e.written = flags
        }
        0x107 | 0x1aa => e.written = flags,
        0x120..=0x124 | 0x126 => {
            e.reads = 2;
            e.writes = 1;
            e.undefined = STATUS
        }
        0x134 => e.cleared = IF,
        0x178 | 0x179 => {
            (e.reads, e.writes) = if op == 0x178 { (2, 1) } else { (3, 0) };
            e.written = CF | ZF;
            e.cleared = STATUS & !e.written;
        }
        0x1b2 | 0x1b4 | 0x1b5 => {
            e.reads = 2;
            e.writes = 1
        }
        _ => {}
    }
    e
}
