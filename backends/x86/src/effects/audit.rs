//! Per-form coverage of x86 effects for release gate A3. See EFFECTS.md.
//!
//! `audit` names, for each category, the public query that reports a form's
//! effects, states that the form has none, or gives the documented reason
//! the effects stay partly unknown. It derives the answer from the queries
//! themselves on the given instruction, so a form ID's row in EFFECTS.psv is
//! the union over its register and memory representatives.
use super::*;

/// An effect category.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Category {
    /// Explicit and implicit registers: general, vector, mask, segment,
    /// control, debug, bounds and tile registers and XCR0-governed state.
    Registers,
    /// Explicit and implicit data memory, excluding the stack.
    Memory,
    /// The stack pointer, stack memory and the stack adjustment.
    Stack,
    /// RFLAGS status flags, DF, IF and AC.
    Flags,
    /// x87 condition codes, TOP, control word, tag word and exception
    /// status, including MMX transitions.
    X87,
    /// MXCSR rounding, DAZ, FTZ, masks and exception flags.
    Mxcsr,
}

impl Category {
    /// Every category, in ledger column order.
    pub const ALL: [Self; 6] = [
        Self::Registers,
        Self::Memory,
        Self::Stack,
        Self::Flags,
        Self::X87,
        Self::Mxcsr,
    ];
    /// Lower-case name of the category, as used in EFFECTS.psv.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Registers => "registers",
            Self::Memory => "memory",
            Self::Stack => "stack",
            Self::Flags => "flags",
            Self::X87 => "x87",
            Self::Mxcsr => "mxcsr",
        }
    }
}

/// The public query that reports a category.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Source {
    /// `usage`, `usage_with_stack` and `usage_with_repeat`.
    Usage,
    /// `analyze`, `flags` and `flags_for`.
    Flags,
    /// `x87_condition`, `x87_stack` and `x87_state`.
    X87,
    /// `mxcsr`.
    Mxcsr,
}

impl Source {
    /// Lower-case name of the source, as used in EFFECTS.psv.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Usage => "usage",
            Self::Flags => "flags",
            Self::X87 => "x87",
            Self::Mxcsr => "mxcsr",
        }
    }
}

/// Why a category stays partly unknown. Each reason is documented in
/// EFFECTS.md. `Unclassified` never appears in the committed ledger.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Gap {
    /// INT n, INT3, INTO, INT1: gate type, stack switch and handler state.
    Interrupt,
    /// Far CALL, JMP, RET, IRET and the FRED returns: call and task gates,
    /// privilege changes and the loaded frame.
    FarTransfer,
    /// SYSENTER and SYSEXIT, and SYSCALL's MSR-selected targets.
    SystemCall,
    /// VMX, SVM and TDX transitions and VMCS or VMCB state.
    VmTransfer,
    /// SGX leaf functions, PCONFIG, GETSEC and SKINIT.
    Enclave,
    /// RSM restores the SMRAM state save map.
    Smm,
    /// XSAVE and XRSTOR: XCR0, IA32_XSS and EDX:EAX select components.
    XState,
    /// XABORT rolls back to the outermost XBEGIN.
    Transaction,
    /// SEV-SNP RMP and page validation operations.
    Snp,
    /// RDMSRLIST and WRMSRLIST tables.
    MsrList,
    /// MPX bounds-table accesses.
    BoundsTable,
    /// BT, BTS, BTR and BTC with memory and a register offset.
    BitString,
    /// TILELOADD and TILESTORED rows and AMX tile shapes.
    Tile,
    /// AMD lightweight profiling.
    Lwp,
    /// Hidden bases, user interrupts and suspend-tracking state.
    HiddenState,
    /// CET shadow-stack tokens and the SSP.
    ShadowStack,
    /// VIA and Zhaoxin PadLock data structures.
    PadLock,
    /// Historical, Cyrix and undocumented operations.
    Historical,
    /// F2 on a string operation that does not compare.
    RepeatF2,
    /// Knights Corner unaligned stream halves.
    Knc,
    /// CLZERO's cache-line size.
    CacheLine,
    /// AVX10.3 and AVX10_V2_AUX FP8, FP6 and FP4 conversions, the AVX10.2
    /// IBS and IUBS conversions, AVX-512ER approximations and XOP VFRCZ.
    MxcsrClass,
    /// Not documented. The ledger test rejects it.
    Unclassified,
}

impl Gap {
    /// Every gap, including `Unclassified`.
    pub const ALL: [Self; 23] = [
        Self::Interrupt,
        Self::FarTransfer,
        Self::SystemCall,
        Self::VmTransfer,
        Self::Enclave,
        Self::Smm,
        Self::XState,
        Self::Transaction,
        Self::Snp,
        Self::MsrList,
        Self::BoundsTable,
        Self::BitString,
        Self::Tile,
        Self::Lwp,
        Self::HiddenState,
        Self::ShadowStack,
        Self::PadLock,
        Self::Historical,
        Self::RepeatF2,
        Self::Knc,
        Self::CacheLine,
        Self::MxcsrClass,
        Self::Unclassified,
    ];
    /// Lower-case, hyphenated name of the gap, as used in EFFECTS.psv.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Interrupt => "interrupt",
            Self::FarTransfer => "far-transfer",
            Self::SystemCall => "system-call",
            Self::VmTransfer => "vm-transfer",
            Self::Enclave => "enclave",
            Self::Smm => "smm",
            Self::XState => "xstate",
            Self::Transaction => "transaction",
            Self::Snp => "snp",
            Self::MsrList => "msr-list",
            Self::BoundsTable => "bounds-table",
            Self::BitString => "bit-string",
            Self::Tile => "tile",
            Self::Lwp => "lwp",
            Self::HiddenState => "hidden-state",
            Self::ShadowStack => "shadow-stack",
            Self::PadLock => "padlock",
            Self::Historical => "historical",
            Self::RepeatF2 => "repeat-f2",
            Self::Knc => "knc",
            Self::CacheLine => "cache-line",
            Self::MxcsrClass => "mxcsr-class",
            Self::Unclassified => "unclassified",
        }
    }
}

/// How one effect category of a form is covered.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Coverage {
    /// The instruction has no effect in this category.
    None,
    /// The query reports the category.
    Known(Source),
    /// The instruction has or may have effects no query models.
    Unknown(Gap),
}

impl Coverage {
    /// Combine the coverage of two representatives of one form.
    pub fn union(self, other: Self) -> Self {
        match (self, other) {
            (Self::Unknown(g), _) | (_, Self::Unknown(g)) => Self::Unknown(g),
            (Self::Known(s), _) | (_, Self::Known(s)) => Self::Known(s),
            _ => Self::None,
        }
    }
}

/// Coverage of every effect category for one instruction, as [`audit()`] returns it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Audit {
    /// Coverage of [`Category::Registers`].
    pub registers: Coverage,
    /// Coverage of [`Category::Memory`].
    pub memory: Coverage,
    /// Coverage of [`Category::Stack`].
    pub stack: Coverage,
    /// Coverage of [`Category::Flags`].
    pub flags: Coverage,
    /// Coverage of [`Category::X87`].
    pub x87: Coverage,
    /// Coverage of [`Category::Mxcsr`].
    pub mxcsr: Coverage,
}

impl Audit {
    /// The coverage of one category.
    pub const fn get(&self, c: Category) -> Coverage {
        match c {
            Category::Registers => self.registers,
            Category::Memory => self.memory,
            Category::Stack => self.stack,
            Category::Flags => self.flags,
            Category::X87 => self.x87,
            Category::Mxcsr => self.mxcsr,
        }
    }
    /// No category is unknown.
    pub fn complete(&self) -> bool {
        Category::ALL
            .iter()
            .all(|&c| !matches!(self.get(c), Coverage::Unknown(_)))
    }
    /// Combine two audits category by category with [`Coverage::union`].
    pub fn union(self, o: Self) -> Self {
        Self {
            registers: self.registers.union(o.registers),
            memory: self.memory.union(o.memory),
            stack: self.stack.union(o.stack),
            flags: self.flags.union(o.flags),
            x87: self.x87.union(o.x87),
            mxcsr: self.mxcsr.union(o.mxcsr),
        }
    }
}

fn form_name(i: &Instruction<'_>) -> Result<&'static str> {
    forms::form(
        forms::key(i.code),
        ((i.code >> 10) & 15) as u8,
        forms::from_size_tag(((i.code >> 14) & 15) as u8),
        address_bits(i.profile, i.modifiers),
        i.modifiers,
        ((i.code >> 27) & 7) as u8,
    )
    .map(|f| f.name)
}

/// The documented family of an instruction whose usage, flags or x87
/// effects are only partly modeled.
fn family(i: &Instruction<'_>, name: &str) -> Option<Gap> {
    use Gap::*;
    let op = forms::key(i.code);
    let g = ((i.code >> 10) & 15) as u8;
    Some(match (op, g, name) {
        (0xcc..=0xce | 0xf1, ..) => Interrupt,
        (0x9a | 0xca | 0xcb | 0xcf | 0xea, ..) | (0xff, 3 | 5, _) => FarTransfer,
        (_, _, "uiret" | "eretu" | "erets") => FarTransfer,
        (_, _, "syscall" | "sysret" | "sysretq" | "sysenter" | "sysexit" | "sysexitq") => {
            SystemCall
        }
        (
            _,
            _,
            "vmlaunch" | "vmresume" | "vmrun" | "vmcall" | "vmmcall" | "vmgexit" | "seamcall"
            | "seamret" | "tdcall" | "seamops" | "vmfunc" | "vmload" | "vmsave" | "vmxon"
            | "vmxoff" | "vmptrld" | "vmptrst" | "vmclear",
        ) => VmTransfer,
        (_, _, "getsec" | "getsecq" | "skinit" | "encls" | "enclu" | "enclv" | "pconfig") => {
            Enclave
        }
        (_, _, "rsm") => Smm,
        (0xc6, 7, _) => Transaction,
        (_, _, "psmash" | "rmpadjust" | "rmpupdate" | "rmpquery" | "pvalidate") => Snp,
        (_, _, "rdmsrlist" | "wrmsrlist") => MsrList,
        (_, _, "bndldx" | "bndstx") => BoundsTable,
        (0x1a3 | 0x1ab | 0x1b3 | 0x1bb, ..) => BitString,
        (0xc4a | 0xc4b, ..) => Tile,
        _ if amx::pair(op) => Tile,
        (_, _, "llwpcb" | "lwpins" | "lwpval") => Lwp,
        (
            _,
            _,
            "swapgs" | "stgi" | "clgi" | "testui" | "clui" | "stui" | "xsusldtrk" | "xresldtrk"
            | "senduipi",
        ) => HiddenState,
        (_, _, "setssbsy" | "clrssbsy" | "saveprevssp" | "rstorssp" | "incsspd" | "incsspq") => {
            ShadowStack
        }
        (_, _, "clzero") => CacheLine,
        (_, _, "undoc") => Historical,
        _ if name.starts_with("xsave") || name.starts_with("xrstor") => XState,
        _ if padlock_info(i).is_some() => PadLock,
        _ if historical_op(i).is_some() || cyrix_op(i).is_some() => Historical,
        _ if knc::contains(op) => Knc,
        _ if strings::opcode(op)
            && string_info(i).is_some_and(|s| s.repeat == Repeat::UnspecifiedF2) =>
        {
            RepeatF2
        }
        _ => return None,
    })
}

/// Coverage of each category for the instruction's form and operands.
/// Unavailable and structurally invalid forms report their nominal effects.
pub fn audit(i: &Instruction<'_>) -> Result<Audit> {
    let name = form_name(i)?;
    let gap = || Coverage::Unknown(family(i, name).unwrap_or(Gap::Unclassified));
    let (mut registers, mut memory, mut stack) = (false, false, false);
    let s = usage(i, |u| match u {
        Usage::Register(r) if r.role == UseRole::Stack => stack = true,
        Usage::Register(_) => registers = true,
        Usage::Memory(m) if m.role == UseRole::Stack => stack = true,
        Usage::Memory(m) => memory |= m.access != Access::Address,
    })?;
    let known = |any: bool, unknown: u32| {
        if s.unknown & unknown != 0 {
            gap()
        } else if any {
            Coverage::Known(Source::Usage)
        } else {
            Coverage::None
        }
    };
    let registers = known(registers, UNKNOWN_REGISTERS);
    let memory = known(memory, UNKNOWN_MEMORY);
    // A delta that depends on a register value (LEAVE, MOV to RSP) is
    // reported. An unmodeled frame is a gap.
    let stack = match family(i, name) {
        Some(g @ (Gap::Interrupt | Gap::FarTransfer | Gap::SystemCall | Gap::VmTransfer))
            if s.unknown & UNKNOWN_STACK != 0 =>
        {
            Coverage::Unknown(g)
        }
        Some(g @ (Gap::Smm | Gap::Enclave | Gap::Transaction | Gap::Historical))
            if s.unknown & UNKNOWN_STACK != 0 =>
        {
            Coverage::Unknown(g)
        }
        _ if stack || s.stack_delta != Some(0) => Coverage::Known(Source::Usage),
        _ => Coverage::None,
    };
    let e = s.effects;
    let f = flags(i, None);
    let any_flags = e.read | e.written | e.cleared | e.set | e.undefined | f.may_preserve != 0;
    let flags = match family(i, name) {
        // `analyze` reports the flags image of interrupt delivery and of the
        // VM entries VMLAUNCH, VMRESUME and VMRUN. Other VM transitions, SMM
        // and enclave entry replace RFLAGS bits that it does not report.
        Some(Gap::VmTransfer) if matches!(name, "vmlaunch" | "vmresume" | "vmrun") => {
            Coverage::Known(Source::Flags)
        }
        Some(g @ (Gap::VmTransfer | Gap::Smm | Gap::Enclave)) => Coverage::Unknown(g),
        _ if any_flags => Coverage::Known(Source::Flags),
        _ => Coverage::None,
    };
    let op = forms::key(i.code);
    // x87 escapes without a classified condition are historical forms.
    let escape = x87::is_opcode(op) || cyrix_op(i).is_some() && name.starts_with('f');
    let x87 = if escape && x87_condition(i).is_none() {
        Coverage::Unknown(Gap::Historical)
    } else if escape || x87_state(i).is_some() {
        Coverage::Known(Source::X87)
    } else {
        Coverage::None
    };
    let mxcsr = if mxcsr(i).is_some() {
        Coverage::Known(Source::Mxcsr)
    } else if op >= 0x200 && mxcsr::unclassified(name) {
        Coverage::Unknown(Gap::MxcsrClass)
    } else {
        Coverage::None
    };
    Ok(Audit {
        registers,
        memory,
        stack,
        flags,
        x87,
        mxcsr,
    })
}
