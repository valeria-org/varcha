//! Private Mono F0 opcodes. An operation has one semantic identity but can
//! move between wire slots. Select the producer's profile before decoding.
use crate::{
    MONO, MONO_612, MONO_JUL_2002, MONO_JUN_2018, MONO_MAR_2004, MONO_MAY_2004, MONO_RUNTIME,
    MONO_SEP_2018,
};
use varcha_core::{Error, Flow, Profile, Result};
#[cfg(feature = "asm")]
use varcha_core::{Instruction, Operand};

/// Semantic identity, independent of the subopcode in a particular profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Operation {
    /// 1-argument conversion helper (`mono_func1`).
    Func1,
    /// 2-argument conversion helper (`mono_func2`).
    Func2,
    /// 2-argument void conversion helper (`mono_proc2`).
    Proc2,
    /// 3-argument void conversion helper (`mono_proc3`).
    Proc3,
    /// Release temporary conversion value (`mono_free`).
    Free,
    /// Direct internal call (`mono_icall`).
    Icall,
    /// Load address of object payload (`mono_objaddr`).
    Objaddr,
    /// Load runtime pointer constant (`mono_ldptr`).
    Ldptr,
    /// Load value-type address (`mono_vtaddr`).
    Vtaddr,
    /// Allocate runtime object (`mono_newobj`).
    Newobj,
    /// Return value-type object (`mono_retobj`).
    Retobj,
    /// Load native object representation (`mono_ldnativeobj`).
    Ldnativeobj,
    /// Historical checked `isinst` (`mono_cisinst`).
    Cisinst,
    /// Historical checked `castclass` (`mono_ccastclass`).
    Ccastclass,
    /// Save last-managed-frame marker (`mono_save_lmf`).
    SaveLmf,
    /// Restore last-managed-frame marker (`mono_restore_lmf`).
    RestoreLmf,
    /// Load `MonoClass*` constant (`mono_classconst`).
    Classconst,
    /// Branch-not-taken hint (`mono_not_taken`).
    NotTaken,
    /// Load thread-local slot (`mono_tls`).
    Tls,
    /// Load internal-call entry address (`mono_icall_addr`).
    IcallAddr,
    /// Dynamic call consuming two stack inputs (`mono_dyn_call`).
    DynCall,
    /// Emit memory barrier (`mono_memory_barrier`).
    MemoryBarrier,
    /// Attach thread to JIT (June 2018 `mono_jit_attach`).
    JitAttach,
    /// Detach thread from JIT (June 2018 `mono_jit_detach`).
    JitDetach,
    /// Load JIT internal-call entry address (`mono_jit_icall_addr`).
    JitIcallAddr,
    /// Load interruption-request flag address (`mono_ldptr_int_req_flag`).
    LdptrIntReqFlag,
    /// Load GC card-table address (`mono_ldptr_card_table`).
    LdptrCardTable,
    /// Load GC nursery start address (`mono_ldptr_nursery_start`).
    LdptrNurseryStart,
    /// Load GC nursery bitmask (`mono_ldptr_nursery_bits`).
    LdptrNurseryBits,
    /// Indirect call with extra runtime argument (`mono_calli_extra_arg`).
    CalliExtraArg,
    /// Load current app domain (`mono_lddomain`).
    Lddomain,
    /// Atomic 32-bit integer store (`mono_atomic_store_i4`).
    AtomicStoreI4,
    /// Push last OS error code (2018 `mono_get_last_error`).
    GetLastError,
    /// Save last OS error code (`mono_save_last_error`).
    SaveLastError,
    /// Load RGCTX generic context argument (`mono_get_rgctx_arg`).
    GetRgctxArg,
    /// Load profiler allocation-count pointer (`mono_ldptr_profiler_allocation_count`).
    LdptrProfilerAllocationCount,
    /// Load delegate target method pointer (`mono_ld_delegate_method_ptr`).
    LdDelegateMethodPtr,
    /// Rethrow exception operand (`mono_rethrow`).
    Rethrow,
    /// Load current stack pointer (`mono_get_sp`).
    GetSp,
    /// Load `MonoMethod*` constant (`mono_methodconst`).
    Methodconst,
    /// Load P/Invoke address cache entry (`mono_pinvoke_addr_cache`).
    PinvokeAddrCache,
    /// Remap overflow exception (`mono_remap_ovf_exc`).
    RemapOvfExc,
    /// Load virtual function pointer for delegate (`mono_ldvirtftn_delegate`).
    LdvirtftnDelegate,
}

use Operation::*;

/// Four-byte private values can be wrapper-data indices, flags or other
/// runtime-specific values. They are never resolved as ECMA metadata tokens.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    /// No operand bytes follow `F0 sub`.
    None,
    /// One-byte unsigned conversion identifier.
    Conversion,
    /// Four-byte opaque runtime-specific index or flag word.
    Index,
}

/// Descriptor of one assigned Mono `F0` subopcode in a specific profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Operator {
    /// Profile-independent semantic operation identity.
    pub operation: Operation,
    /// Mnemonic spelling from Mono's `opcode.def`.
    pub name: &'static str,
    /// Operand encoding shape following `F0 sub`.
    pub kind: Kind,
    /// Effective control-flow class observed in Mono's JIT.
    pub flow: Flow,
    /// Effective fixed pop and push counts, absent for variable calls.
    /// See [Self::declared_stack] for the opcode.def declaration.
    pub stack: Option<(u16, u16)>,
}

impl Operator {
    /// Original fixed stack arity from opcode.def. All five tables with
    /// DYN_CALL declare a single output. Their JITs use two inputs instead.
    pub const fn declared_stack(self) -> Option<(u16, u16)> {
        match self.operation {
            DynCall => Some((0, 1)),
            _ => self.stack,
        }
    }

    /// Original opcode.def control class, projecting ERROR onto Trap.
    pub const fn declared_flow(self) -> Flow {
        match self.operation {
            Icall | DynCall => Flow::Next,
            Ldnativeobj => Flow::Return,
            _ => self.flow,
        }
    }

    /// Number of bytes following F0 and its one-byte subopcode.
    pub const fn width(self) -> usize {
        match self.kind {
            Kind::None => 0,
            Kind::Conversion => 1,
            Kind::Index => 4,
        }
    }
}

// The 2002–2004 conversion helpers form three different prefixes to the
// same sequence starting at OBJADDR. Only the May 2004 map has both LMF ops.
const JULY: [Operation; 7] = [Func1, Proc3, Free, Objaddr, Ldptr, Vtaddr, Newobj];
const MARCH: [Operation; 12] = [
    Func1,
    Proc2,
    Proc3,
    Free,
    Objaddr,
    Ldptr,
    Vtaddr,
    Newobj,
    Retobj,
    Ldnativeobj,
    Cisinst,
    Ccastclass,
];
const MAY: [Operation; 15] = [
    Func1,
    Func2,
    Proc2,
    Proc3,
    Free,
    Objaddr,
    Ldptr,
    Vtaddr,
    Newobj,
    Retobj,
    Ldnativeobj,
    Cisinst,
    Ccastclass,
    SaveLmf,
    RestoreLmf,
];
const ICALL: [Operation; 37] = [
    Icall,
    Objaddr,
    Ldptr,
    Vtaddr,
    Newobj,
    Retobj,
    Ldnativeobj,
    Cisinst,
    Ccastclass,
    SaveLmf,
    RestoreLmf,
    Classconst,
    NotTaken,
    Tls,
    IcallAddr,
    DynCall,
    MemoryBarrier,
    JitAttach,
    JitDetach,
    JitIcallAddr,
    LdptrIntReqFlag,
    LdptrCardTable,
    LdptrNurseryStart,
    LdptrNurseryBits,
    CalliExtraArg,
    Lddomain,
    AtomicStoreI4,
    SaveLastError,
    GetRgctxArg,
    LdptrProfilerAllocationCount,
    LdDelegateMethodPtr,
    Rethrow,
    GetSp,
    Methodconst,
    PinvokeAddrCache,
    RemapOvfExc,
    LdvirtftnDelegate,
];

fn identity(p: Profile, sub: u8) -> Option<Operation> {
    let mode_idx = match p.with_options(0) {
        MONO_612 => 1,
        MONO => 2,
        MONO_RUNTIME => 3,
        MONO_JUL_2002 => 4,
        MONO_MAR_2004 => 5,
        MONO_MAY_2004 => 6,
        MONO_JUN_2018 => 7,
        MONO_SEP_2018 => 8,
        _ => return None,
    };
    identity_idx(mode_idx, sub)
}

const fn identity_idx(mode_idx: u8, sub: u8) -> Option<Operation> {
    let n = sub as usize;
    match mode_idx {
        4 => {
            if n < JULY.len() {
                Some(JULY[n])
            } else {
                None
            }
        }
        5 => {
            if n < MARCH.len() {
                Some(MARCH[n])
            } else {
                None
            }
        }
        6 => {
            if n < MAY.len() {
                Some(MAY[n])
            } else {
                None
            }
        }
        7 => {
            if sub > 0x1e {
                None
            } else if sub == 0x1b {
                Some(GetLastError)
            } else {
                Some(ICALL[n])
            }
        }
        8 => {
            if sub > 0x1f || sub == 0x11 || sub == 0x12 {
                None
            } else if sub == 0x1b {
                Some(GetLastError)
            } else {
                Some(ICALL[n])
            }
        }
        1 => {
            if sub > 0x20 || sub == 0x11 || sub == 0x12 {
                None
            } else {
                Some(ICALL[n])
            }
        }
        2 => {
            if sub > 0x23 || sub == 0x11 || sub == 0x12 {
                None
            } else {
                Some(ICALL[n])
            }
        }
        3 => {
            if n < ICALL.len() && sub != 0x11 && sub != 0x12 {
                Some(ICALL[n])
            } else {
                None
            }
        }
        _ => None,
    }
}

const fn op_meta(op: Operation) -> (usize, Flow, &'static str) {
    let width = match op {
        Func1 | Func2 | Proc2 | Proc3 => 1,
        Icall | Ldptr | Newobj | Retobj | Ldnativeobj | Cisinst | Ccastclass | Classconst | Tls
        | IcallAddr | MemoryBarrier | JitIcallAddr | CalliExtraArg | AtomicStoreI4
        | Methodconst | PinvokeAddrCache | RemapOvfExc => 4,
        _ => 0,
    };
    let flow = match op {
        Icall | DynCall | CalliExtraArg => Flow::Call,
        Retobj => Flow::Return,
        Rethrow => Flow::Trap,
        _ => Flow::Next,
    };
    (width, flow, op.name())
}

const OP_TABLE: [(usize, Flow, &str); 43] = [
    op_meta(Func1),
    op_meta(Func2),
    op_meta(Proc2),
    op_meta(Proc3),
    op_meta(Free),
    op_meta(Icall),
    op_meta(Objaddr),
    op_meta(Ldptr),
    op_meta(Vtaddr),
    op_meta(Newobj),
    op_meta(Retobj),
    op_meta(Ldnativeobj),
    op_meta(Cisinst),
    op_meta(Ccastclass),
    op_meta(SaveLmf),
    op_meta(RestoreLmf),
    op_meta(Classconst),
    op_meta(NotTaken),
    op_meta(Tls),
    op_meta(IcallAddr),
    op_meta(DynCall),
    op_meta(MemoryBarrier),
    op_meta(JitAttach),
    op_meta(JitDetach),
    op_meta(JitIcallAddr),
    op_meta(LdptrIntReqFlag),
    op_meta(LdptrCardTable),
    op_meta(LdptrNurseryStart),
    op_meta(LdptrNurseryBits),
    op_meta(CalliExtraArg),
    op_meta(Lddomain),
    op_meta(AtomicStoreI4),
    op_meta(GetLastError),
    op_meta(SaveLastError),
    op_meta(GetRgctxArg),
    op_meta(LdptrProfilerAllocationCount),
    op_meta(LdDelegateMethodPtr),
    op_meta(Rethrow),
    op_meta(GetSp),
    op_meta(Methodconst),
    op_meta(PinvokeAddrCache),
    op_meta(RemapOvfExc),
    op_meta(LdvirtftnDelegate),
];

const MONO_FAST: [[u8; 37]; 9] = {
    let mut table = [[0u8; 37]; 9];
    let mut m = 0usize;
    while m < 9 {
        let mut s = 0usize;
        while s < 37 {
            if let Some(op) = identity_idx(m as u8, s as u8) {
                table[m][s] = op as u8 + 1;
            }
            s += 1;
        }
        m += 1;
    }
    table
};

/// Single-lookup Mono `F0` metadata indexed by `profile_tag(p) & 0x0f` and subopcode.
#[inline(always)]
pub(crate) const fn fast_info(mode_idx: u8, sub: u8) -> Option<(usize, Flow, &'static str)> {
    if mode_idx >= 9 || sub >= 37 {
        return None;
    }
    let slot = MONO_FAST[mode_idx as usize][sub as usize];
    if slot == 0 {
        None
    } else {
        Some(OP_TABLE[(slot - 1) as usize])
    }
}

/// Look up the byte following F0. Unassigned slots return None.
pub fn operator(profile: Profile, sub: u8) -> Option<Operator> {
    checked_operator(profile, sub).ok()
}

/// As [operator], distinguishing invalid profiles from unassigned F0 slots.
pub fn checked_operator(profile: Profile, sub: u8) -> Result<Operator> {
    if profile.target != crate::Target::Cil {
        return Err(Error::Profile);
    }
    crate::check(profile)?;
    let op = identity(profile, sub).ok_or(Error::Unsupported)?;
    let kind = match op {
        Func1 | Func2 | Proc2 | Proc3 => Kind::Conversion,
        Icall | Ldptr | Newobj | Retobj | Ldnativeobj | Cisinst | Ccastclass | Classconst | Tls
        | IcallAddr | MemoryBarrier | JitIcallAddr | CalliExtraArg | AtomicStoreI4
        | Methodconst | PinvokeAddrCache | RemapOvfExc => Kind::Index,
        _ => Kind::None,
    };
    let flow = match op {
        Icall | DynCall | CalliExtraArg => Flow::Call,
        Retobj => Flow::Return,
        Rethrow => Flow::Trap,
        _ => Flow::Next,
    };
    let stack = match op {
        Icall | CalliExtraArg => None,
        // All pinned DYN_CALL handlers consume sp[0] and sp[1] after sp -= 2.
        DynCall | Proc2 | AtomicStoreI4 => Some((2, 0)),
        Func2 | LdvirtftnDelegate => Some((2, 1)),
        Proc3 => Some((3, 0)),
        Free | Retobj | Rethrow => Some((1, 0)),
        Func1 | Objaddr | Vtaddr | Ldnativeobj | Cisinst | Ccastclass | LdDelegateMethodPtr => {
            Some((1, 1))
        }
        SaveLmf | RestoreLmf | NotTaken | MemoryBarrier | JitAttach | JitDetach | SaveLastError
        | RemapOvfExc => Some((0, 0)),
        Ldptr
        | Newobj
        | Classconst
        | Tls
        | IcallAddr
        | JitIcallAddr
        | LdptrIntReqFlag
        | LdptrCardTable
        | LdptrNurseryStart
        | LdptrNurseryBits
        | Lddomain
        | GetLastError
        | GetRgctxArg
        | LdptrProfilerAllocationCount
        | GetSp
        | Methodconst
        | PinvokeAddrCache => Some((0, 1)),
    };
    Ok(Operator {
        operation: op,
        name: op.name(),
        kind,
        flow,
        stack,
    })
}

impl Operation {
    /// Return the subopcode if this profile assigns a slot to the operation.
    pub fn subopcode(self, profile: Profile) -> Option<u8> {
        crate::check(profile).ok()?;
        (0..=0x24).find(|&n| identity(profile, n) == Some(self))
    }

    /// Return Mono's canonical mnemonic spelling for this operation.
    pub const fn name(self) -> &'static str {
        match self {
            Func1 => "mono_func1",
            Func2 => "mono_func2",
            Proc2 => "mono_proc2",
            Proc3 => "mono_proc3",
            Free => "mono_free",
            Icall => "mono_icall",
            Objaddr => "mono_objaddr",
            Ldptr => "mono_ldptr",
            Vtaddr => "mono_vtaddr",
            Newobj => "mono_newobj",
            Retobj => "mono_retobj",
            Ldnativeobj => "mono_ldnativeobj",
            Cisinst => "mono_cisinst",
            Ccastclass => "mono_ccastclass",
            SaveLmf => "mono_save_lmf",
            RestoreLmf => "mono_restore_lmf",
            Classconst => "mono_classconst",
            NotTaken => "mono_not_taken",
            Tls => "mono_tls",
            IcallAddr => "mono_icall_addr",
            DynCall => "mono_dyn_call",
            MemoryBarrier => "mono_memory_barrier",
            JitAttach => "mono_jit_attach",
            JitDetach => "mono_jit_detach",
            JitIcallAddr => "mono_jit_icall_addr",
            LdptrIntReqFlag => "mono_ldptr_int_req_flag",
            LdptrCardTable => "mono_ldptr_card_table",
            LdptrNurseryStart => "mono_ldptr_nursery_start",
            LdptrNurseryBits => "mono_ldptr_nursery_bits",
            CalliExtraArg => "mono_calli_extra_arg",
            Lddomain => "mono_lddomain",
            AtomicStoreI4 => "mono_atomic_store_i4",
            GetLastError => "mono_get_last_error",
            SaveLastError => "mono_save_last_error",
            GetRgctxArg => "mono_get_rgctx_arg",
            LdptrProfilerAllocationCount => "mono_ldptr_profiler_allocation_count",
            LdDelegateMethodPtr => "mono_ld_delegate_method_ptr",
            Rethrow => "mono_rethrow",
            GetSp => "mono_get_sp",
            Methodconst => "mono_methodconst",
            PinvokeAddrCache => "mono_pinvoke_addr_cache",
            RemapOvfExc => "mono_remap_ovf_exc",
            LdvirtftnDelegate => "mono_ldvirtftn_delegate",
        }
    }
}

/// Typed operand passed to [`assemble`] for a Mono `F0` operation.
#[cfg(feature = "asm")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Argument {
    /// No operand.
    None,
    /// One-byte conversion identifier.
    Conversion(u8),
    /// Four-byte runtime-private index or flag value.
    Index(u32),
}

/// Select the wire slot by semantic identity in the requested dialect.
#[cfg(feature = "asm")]
pub fn assemble(p: Profile, op: Operation, arg: Argument) -> Result<Instruction<'static>> {
    crate::check(p)?;
    let sub = op.subopcode(p).ok_or(Error::Unsupported)?;
    let desc = operator(p, sub).ok_or(Error::Unsupported)?;
    let operand = match (desc.kind, arg) {
        (Kind::None, Argument::None) => Operand::None,
        (Kind::Conversion, Argument::Conversion(v)) => Operand::Imm(v.into()),
        (Kind::Index, Argument::Index(v)) => Operand::Index(v),
        _ => return Err(Error::Operand),
    };
    let mut i = crate::construct(p, 0xf000 | u32::from(sub), operand)?;
    i.advance = 2 + desc.width() as u64;
    Ok(i)
}
