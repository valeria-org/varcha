use super::*;

/// Explicit LOCK prefix under the selected encoding rules.
/// This does not describe the implicit locking of a memory XCHG.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LockUse {
    /// The instruction has no explicit LOCK prefix.
    Absent,
    /// LOCK is present and the decoder found no rule that forbids it.
    Allowed,
    /// LOCK is present on a form or operand combination that forbids it.
    /// [`diagnostics`] then reports `Exception::InvalidOpcode`.
    Forbidden,
}

/// Architectural exception deduced from a checked encoding or CPL rule.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Exception {
    /// Invalid opcode (#UD), vector 6.
    InvalidOpcode = 6,
    /// General protection (#GP), vector 13.
    GeneralProtection = 13,
}

/// Separate from the decoded operation's nominal effects.
/// No exception means no covered rule identified one. This does
/// not decide whether execution succeeds or which hardware fault wins.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Diagnostics {
    /// Whether an explicit LOCK prefix is present and permitted.
    pub lock: LockUse,
    /// The classification of a 0F 0D or 0F 18–1F hint form, as [`hint_status`] returns it.
    pub hint: Option<HintStatus>,
    /// The HLE hint in effect, as [`hle`] returns it.
    pub hle: Option<Hle>,
    /// A known invalid operand, including a reserved segment field.
    pub invalid_operand: bool,
    /// A known legacy form is unavailable in the selected execution mode.
    pub invalid_mode: bool,
    /// True for a known CPL0 requirement. False makes no privilege guarantee.
    pub requires_ring0: bool,
    /// The exception a covered rule identifies for this instruction and CPL, if any.
    pub fault: Option<Exception>,
}

/// VMX execution state for the VMCALL diagnostic. Root denotes native
/// protected or 64-bit execution. RootCompatibility includes virtual-8086.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum VmxState {
    /// The VMX state is not known. The default.
    #[default]
    Unknown,
    /// Outside VMX operation.
    Outside,
    /// VMX root operation in native protected or 64-bit execution.
    Root,
    /// VMX non-root operation.
    NonRoot,
    /// VMX root operation in compatibility mode or virtual-8086 mode.
    RootCompatibility,
}

/// Execution facts the instruction and CPUID feature mask do not specify.
/// Missing fields mean unknown. No host state is sampled.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PrivilegeState {
    /// Whether MONITOR and MWAIT may run outside ring zero. Does not
    /// apply to MONITORX, MWAITX, UMONITOR or UMWAIT.
    pub monitor_user: Option<bool>,
    /// Current execution state for VMCALL.
    pub vmx: VmxState,
    /// Whether the processor is currently in system management mode.
    pub in_smm: Option<bool>,
    /// IA32_CORE_CAPABILITIES.RSM_IN_CPL0_ONLY.
    pub rsm_cpl0_only: Option<bool>,
}

/// Refine selected privilege checks with caller-provided execution facts.
/// A missing fault never guarantees successful execution. In particular
/// VMX exits and SMM state restoration are outside this result.
pub fn diagnostics_with(
    i: &Instruction<'_>,
    cpl: Option<u8>,
    state: PrivilegeState,
) -> Result<Diagnostics> {
    let mut d = diagnostics(i, cpl)?;
    let user = matches!(cpl, Some(1..=3));
    let fault = match fixed01_op(i) {
        Some(Fixed01::Monitor | Fixed01::Mwait) if state.monitor_user == Some(false) => {
            d.requires_ring0 = true;
            user.then_some(Exception::InvalidOpcode)
        }
        Some(Fixed01::Vmcall) => match state.vmx {
            VmxState::Outside | VmxState::RootCompatibility => Some(Exception::InvalidOpcode),
            VmxState::Root => {
                d.requires_ring0 = true;
                user.then_some(Exception::GeneralProtection)
            }
            VmxState::NonRoot | VmxState::Unknown => None,
        },
        _ if forms::key(i.code) == 0x1aa => {
            d.requires_ring0 = state.rsm_cpl0_only == Some(true);
            match state.in_smm {
                Some(false) => Some(Exception::InvalidOpcode),
                Some(true) if d.requires_ring0 && user => Some(Exception::GeneralProtection),
                _ => None,
            }
        }
        _ => None,
    };
    if i.available && d.fault.is_none() {
        d.fault = fault;
    }
    Ok(d)
}

/// Inspect a decoded instruction under the selected profile. Supply a protected
/// mode CPL in 0..=3 or None for unknown context. Bitness is not a CPU era.
/// Checks explicit LOCK, UDB, UD2, legacy 82h, memory-only CMPXCHG8B/16B,
/// AMD register PREFETCH and selected CPL0 requirements.
/// VMX and CET execution state are unknown, even if a profile has those features.
/// The GP exception from this function has error code zero.
pub fn diagnostics(i: &Instruction<'_>, cpl: Option<u8>) -> Result<Diagnostics> {
    if i.profile.target != Target::X86 {
        return Err(Error::Unsupported);
    }
    if cpl.is_some_and(|level| level > 3) {
        return Err(Error::Operand);
    }
    let lock = if i.modifiers & INVALID_LOCK != 0 {
        LockUse::Forbidden
    } else if i.modifiers & LOCK != 0 {
        LockUse::Allowed
    } else {
        LockUse::Absent
    };
    let op = forms::key(i.code);
    let group = (i.code >> 10) & 15;
    let fixed = fixed01_op(i);
    // VMX, OSXSAVE and CET state can affect exception priority. Report
    // the privilege requirement alone where the active state is unknown.
    // Historical privilege metadata does not establish an exception
    // priority on a specific stepping or in an alternate execution mode.
    let needs_state = matches!(
        historical_op(i),
        Some(
            HistoricalOp::Storeall
                | HistoricalOp::Loadall286
                | HistoricalOp::Loadall386
                | HistoricalOp::Cl1invmb
                | HistoricalOp::Rdudbg
                | HistoricalOp::Wrudbg
        )
    ) || matches!((op, group), (0x4f0 | 0x4f1, 2) | (0x465, 1))
        || cyrix_op(i).is_some_and(CyrixOp::requires_ring0)
        || matches!(op, 0x178 | 0x179)
        || matches!(
            state_op(i),
            Some(
                StateOp::Clrssbsy
                    | StateOp::Xrstors
                    | StateOp::Xrstors64
                    | StateOp::Xsaves
                    | StateOp::Xsaves64
                    | StateOp::Vmptrld
                    | StateOp::Vmptrst
                    | StateOp::Vmclear
                    | StateOp::Vmxon
            )
        )
        || fixed.is_some_and(|kind| {
            kind.requires_ring0()
                && !matches!(kind, Fixed01::Clac | Fixed01::Stac | Fixed01::Swapgs)
        });
    let requires_ring0 = needs_state
        || op == msr::SYSTEM
        || fixed.is_some_and(Fixed01::requires_ring0)
        || matches!(op, 0x124 | 0x126)
        || descriptor_op(i).is_some_and(DescriptorOp::requires_ring0)
        || key_locker_op(i) == Some(KeyLockerOp::Loadiwkey)
        || matches!(op, 0xf4 | map3a::HRESET_OP | 0x106..=0x109 | 0x120..=0x123 | 0x130 | 0x132 | 0x135)
        || matches!((op, group), (0x4f2 | 0x4f8, 2));
    let hint = hint_status(i);
    let bad_amd_prefetch =
        i.profile.options & AMD_PREFETCH != 0 && hint == Some(HintStatus::InvalidOperand);
    let bad_cmpxchg = op == 0x1c7 && group == 1 && matches!(i.operands[0], Operand::Reg(_));
    let bad_far = far::indirect(op, group as u8) && matches!(i.operands[0], Operand::Reg(_));
    let invalid_mode = forms::invalid_mode(i.profile, op)
        || i.profile.mode != 64 && fixed.is_some_and(Fixed01::long_only)
        || i.profile.mode == 64
            && matches!(
                historical_op(i),
                Some(HistoricalOp::Storeall | HistoricalOp::Cl1invmb | HistoricalOp::Altinst)
            )
        || x87::invalid_mode(i)
        || matches!(op, 0x124 | 0x126) && i.profile.mode == 64
        || (op == d3now::ESCAPE && d3now::invalid_mode(i))
        || descriptor_op(i) == Some(DescriptorOp::Lkgs) && i.profile.mode != 64;
    let bad_selector = op == d3now::ESCAPE && d3now_op(i).is_none();
    let bad_address =
        padlock::bad_address(op, group as u8, address_bits(i.profile, i.modifiers) / 8);
    let bad_prefix =
        padlock::bad_prefix(op, group as u8, i.modifiers) || apx::movbe_rep(op, i.modifiers);
    let bad_segment = segments::invalid_operand(i.profile, op, i.operands());
    let bad_registers = map38::overlap(op, i.operands())
        || i.modifiers & INVALID_ENCODING != 0
        || knc::contains(op) && knc::invalid(i)
        || mpx_op(i).is_some_and(|k| mpx::invalid_operand(k, i))
        || apx::movbe_register(op, i)
        || amx::overlap(op, i.operands())
        || system::invalid_operand(op, i.operands());
    let explicit_trap = matches!(op, 0x10b | 0x1b9 | 0x1ff) || (op == 0xd6 && i.profile.mode == 64);
    let fault = if lock == LockUse::Forbidden
        || matches!(fixed, Some(Fixed01::Clac | Fixed01::Stac | Fixed01::Enclv))
            && matches!(cpl, Some(1..=3))
        || rtm::missing(i.profile, op, group as u8, ((i.code >> 27) & 7) as u8)
        || group == 2 && rtm::forbidden_prefix(op, i.modifiers)
        || explicit_trap
        || bad_amd_prefetch
        || bad_cmpxchg
        || bad_far
        || bad_segment
        || bad_registers
        || bad_selector
        || bad_address
        || bad_prefix
        || invalid_mode
    {
        Some(Exception::InvalidOpcode)
    } else if i.available && requires_ring0 && !needs_state && matches!(cpl, Some(1..=3)) {
        Some(Exception::GeneralProtection)
    } else {
        None
    };
    Ok(Diagnostics {
        lock,
        hint,
        hle: hle(i),
        invalid_operand: bad_cmpxchg
            || bad_registers
            || bad_address
            || bad_selector
            || bad_segment
            || bad_far
            || hint == Some(HintStatus::InvalidOperand),
        invalid_mode,
        requires_ring0,
        fault,
    })
}
