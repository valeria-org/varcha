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
    Func1,
    Func2,
    Proc2,
    Proc3,
    Free,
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
    GetLastError,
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
}

use Operation::*;

/// Four-byte private values can be wrapper-data indices, flags or other
/// runtime-specific values. They are never resolved as ECMA metadata tokens.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    None,
    Conversion,
    Index,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Operator {
    pub operation: Operation,
    pub name: &'static str,
    pub kind: Kind,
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
    let n = usize::from(sub);
    match p.with_options(0) {
        MONO_JUL_2002 => JULY.get(n).copied(),
        MONO_MAR_2004 => MARCH.get(n).copied(),
        MONO_MAY_2004 => MAY.get(n).copied(),
        MONO_JUN_2018 if sub > 0x1e => None,
        MONO_SEP_2018 if sub > 0x1f => None,
        MONO_612 if sub > 0x20 => None,
        MONO if sub > 0x23 => None,
        MONO_JUN_2018 | MONO_SEP_2018 if sub == 0x1b => Some(GetLastError),
        MONO_JUN_2018 => ICALL.get(n).copied(),
        MONO_SEP_2018 | MONO_612 | MONO | MONO_RUNTIME if !matches!(sub, 0x11 | 0x12) => {
            ICALL.get(n).copied()
        }
        _ => None,
    }
}

/// Look up the byte following F0. Unassigned slots return None.
pub fn operator(profile: Profile, sub: u8) -> Option<Operator> {
    checked_operator(profile, sub).ok()
}

/// As [operator], distinguishing invalid profiles from unassigned F0 slots.
pub fn checked_operator(profile: Profile, sub: u8) -> Result<Operator> {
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

#[cfg(feature = "asm")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Argument {
    None,
    Conversion(u8),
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
