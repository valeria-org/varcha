//! VEX and APX-promoted AMX. See AMX.md for the architectural and historical instruction sets.
use super::*;
use forms::{Form, Slot};

/// The only supported VEX map 5 opcode is FD plus the historical F8/F9.
/// Its opcode numbers are disjoint from the tile operations in map 2.
pub(super) const BASE: u16 = 0xc00;
pub(super) fn contains(op: u16) -> bool {
    (BASE..BASE + 0x100).contains(&op)
}
pub(super) const fn map2(op: u16) -> bool {
    matches!(
        op,
        0x748..=0x74b | 0x75c | 0x75e | 0x75f | 0x76b | 0x76c | 0x76e | 0x76f
    )
}
pub(super) fn pair(op: u16) -> bool {
    matches!(op, 0xc6e | 0xc6f | 0xcf8 | 0xcf9)
}

/// Tests the form ID, independent of CPU availability.
pub fn is_amx(i: &Instruction<'_>) -> bool {
    i.profile.target == Target::X86 && contains(forms::key(i.code))
}

/// One tile operation. The low byte is the wire opcode, bits 8–9
/// select the mandatory prefix, and bit 10 distinguishes TILERELEASE.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u16)]
pub enum AmxOp {
    Ldtilecfg = 0x049,
    Sttilecfg = 0x149,
    Tilerelease = 0x449,
    Tilezero = 0x349,
    Tileloadd = 0x34b,
    Tileloaddt1 = 0x14b,
    Tilestored = 0x24b,
    Tdpbssd = 0x35e,
    Tdpbsud = 0x25e,
    Tdpbusd = 0x15e,
    Tdpbuud = 0x05e,
    Tdpbf16ps = 0x25c,
    Tdpfp16ps = 0x35c,
    Tcmmimfp16ps = 0x16c,
    Tcmmrlfp16ps = 0x06c,
    Tileloaddrs = 0x34a,
    Tileloaddrst1 = 0x14a,
    Tdpbf8ps = 0x0fd,
    Tdpbhf8ps = 0x3fd,
    Tdphbf8ps = 0x2fd,
    Tdphf8ps = 0x1fd,
    // Historical AMX-TF32 and AMX-TRANSPOSE.
    Tmmultf32ps = 0x148,
    Ttmmultf32ps = 0x048,
    Ttransposed = 0x25f,
    Tconjtfp16 = 0x16b,
    Tconjtcmmimfp16ps = 0x06b,
    Ttcmmimfp16ps = 0x36b,
    Ttcmmrlfp16ps = 0x26b,
    Ttdpbf16ps = 0x26c,
    Ttdpfp16ps = 0x36c,
    T2rpntlvwz0 = 0x06e,
    T2rpntlvwz0t1 = 0x06f,
    T2rpntlvwz1 = 0x16e,
    T2rpntlvwz1t1 = 0x16f,
    T2rpntlvwz0rs = 0x0f8,
    T2rpntlvwz0rst1 = 0x0f9,
    T2rpntlvwz1rs = 0x1f8,
    T2rpntlvwz1rst1 = 0x1f9,
}
use AmxOp::*;

impl AmxOp {
    pub const ALL: [Self; 38] = [
        Ldtilecfg,
        Sttilecfg,
        Tilerelease,
        Tilezero,
        Tileloadd,
        Tileloaddt1,
        Tilestored,
        Tdpbssd,
        Tdpbsud,
        Tdpbusd,
        Tdpbuud,
        Tdpbf16ps,
        Tdpfp16ps,
        Tcmmimfp16ps,
        Tcmmrlfp16ps,
        Tileloaddrs,
        Tileloaddrst1,
        Tdpbf8ps,
        Tdpbhf8ps,
        Tdphbf8ps,
        Tdphf8ps,
        Tmmultf32ps,
        Ttmmultf32ps,
        Ttransposed,
        Tconjtfp16,
        Tconjtcmmimfp16ps,
        Ttcmmimfp16ps,
        Ttcmmrlfp16ps,
        Ttdpbf16ps,
        Ttdpfp16ps,
        T2rpntlvwz0,
        T2rpntlvwz0t1,
        T2rpntlvwz1,
        T2rpntlvwz1t1,
        T2rpntlvwz0rs,
        T2rpntlvwz0rst1,
        T2rpntlvwz1rs,
        T2rpntlvwz1rst1,
    ];
    const fn spec(self) -> (&'static str, u64) {
        match self {
            Ldtilecfg => ("ldtilecfg", 0),
            Sttilecfg => ("sttilecfg", 0),
            Tilerelease => ("tilerelease", 0),
            Tilezero => ("tilezero", 0),
            Tileloadd => ("tileloadd", 0),
            Tileloaddt1 => ("tileloaddt1", 0),
            Tilestored => ("tilestored", 0),
            Tdpbssd => ("tdpbssd", AMX_INT8),
            Tdpbsud => ("tdpbsud", AMX_INT8),
            Tdpbusd => ("tdpbusd", AMX_INT8),
            Tdpbuud => ("tdpbuud", AMX_INT8),
            Tdpbf16ps => ("tdpbf16ps", AMX_BF16),
            Tdpfp16ps => ("tdpfp16ps", AMX_FP16),
            Tcmmimfp16ps => ("tcmmimfp16ps", AMX_COMPLEX),
            Tcmmrlfp16ps => ("tcmmrlfp16ps", AMX_COMPLEX),
            Tileloaddrs => ("tileloaddrs", AMX_MOVRS),
            Tileloaddrst1 => ("tileloaddrst1", AMX_MOVRS),
            Tdpbf8ps => ("tdpbf8ps", AMX_FP8),
            Tdpbhf8ps => ("tdpbhf8ps", AMX_FP8),
            Tdphbf8ps => ("tdphbf8ps", AMX_FP8),
            Tdphf8ps => ("tdphf8ps", AMX_FP8),
            Tmmultf32ps => ("tmmultf32ps", AMX_TF32),
            Ttmmultf32ps => ("ttmmultf32ps", AMX_TF32 | AMX_TRANSPOSE),
            Ttransposed => ("ttransposed", AMX_TRANSPOSE),
            Tconjtfp16 => ("tconjtfp16", AMX_TRANSPOSE | AMX_COMPLEX),
            Tconjtcmmimfp16ps => ("tconjtcmmimfp16ps", AMX_TRANSPOSE | AMX_COMPLEX),
            Ttcmmimfp16ps => ("ttcmmimfp16ps", AMX_TRANSPOSE | AMX_COMPLEX),
            Ttcmmrlfp16ps => ("ttcmmrlfp16ps", AMX_TRANSPOSE | AMX_COMPLEX),
            Ttdpbf16ps => ("ttdpbf16ps", AMX_TRANSPOSE | AMX_BF16),
            Ttdpfp16ps => ("ttdpfp16ps", AMX_TRANSPOSE | AMX_FP16),
            T2rpntlvwz0 => ("t2rpntlvwz0", AMX_TRANSPOSE),
            T2rpntlvwz0t1 => ("t2rpntlvwz0t1", AMX_TRANSPOSE),
            T2rpntlvwz1 => ("t2rpntlvwz1", AMX_TRANSPOSE),
            T2rpntlvwz1t1 => ("t2rpntlvwz1t1", AMX_TRANSPOSE),
            T2rpntlvwz0rs => ("t2rpntlvwz0rs", AMX_TRANSPOSE | AMX_MOVRS),
            T2rpntlvwz0rst1 => ("t2rpntlvwz0rst1", AMX_TRANSPOSE | AMX_MOVRS),
            T2rpntlvwz1rs => ("t2rpntlvwz1rs", AMX_TRANSPOSE | AMX_MOVRS),
            T2rpntlvwz1rst1 => ("t2rpntlvwz1rst1", AMX_TRANSPOSE | AMX_MOVRS),
        }
    }

    pub const fn name(self) -> &'static str {
        self.spec().0
    }
    /// Required bits of Profile::extensions on the AMX path. ACE1 also
    /// provides the configuration controls, TILERELEASE and TILEZERO.
    pub const fn extensions(self) -> u64 {
        AMX_TILE | self.spec().1
    }

    pub(super) fn lookup(op: u16, g: u8, subop: u8) -> Option<Self> {
        if g >= 4 || subop > 1 {
            return None;
        }
        let key = (op & 255) | u16::from(g) << 8 | u16::from(subop) << 10;
        Self::ALL.into_iter().find(|&x| x as u16 == key)
    }

    /// True for the tile-memory operations promoted by APX: the seven
    /// current forms and the eight historical AMX-TRANSPOSE pair loads,
    /// EVEX map 2 6E/6F and map 5 F8/F9 (LLVM 21 `T2RPNTLVW*_EVEX`).
    pub const fn supports_evex(self) -> bool {
        matches!(
            self,
            Ldtilecfg
                | Sttilecfg
                | Tileloadd
                | Tileloaddt1
                | Tileloaddrs
                | Tileloaddrst1
                | Tilestored
                | T2rpntlvwz0
                | T2rpntlvwz0t1
                | T2rpntlvwz1
                | T2rpntlvwz1t1
                | T2rpntlvwz0rs
                | T2rpntlvwz0rst1
                | T2rpntlvwz1rs
                | T2rpntlvwz1rst1
        )
    }

    /// Build a checked AMX operation from explicit operands in Intel order.
    /// Use width 512 for the configuration record and 0 for tile memory.
    /// Address registers 16 through 31 select the promoted EVEX encoding.
    #[cfg(feature = "encode")]
    pub fn build(self, p: Profile, args: &[Operand<'_>]) -> Result<Instruction<'static>> {
        self.build_with_prefix(p, args, if apx::egpr(args) { EVEX } else { 0 })
    }

    /// Request the promoted encoding explicitly, including with low registers.
    #[cfg(feature = "encode")]
    pub fn build_evex(self, p: Profile, args: &[Operand<'_>]) -> Result<Instruction<'static>> {
        self.build_with_prefix(p, args, EVEX)
    }

    #[cfg(feature = "encode")]
    fn build_with_prefix(
        self,
        p: Profile,
        args: &[Operand<'_>],
        mods: u64,
    ) -> Result<Instruction<'static>> {
        let key = self as u16;
        construct::make_with_subop(
            p,
            BASE | (key & 255),
            ((key >> 8) & 3) as u8,
            0,
            mods,
            args,
            (key >> 10) as u8,
        )
    }
}

pub(super) fn form(op: u16, g: u8, size: u8, subop: u8) -> Result<Form> {
    use Slot::*;
    if size != 0 {
        return Err(Error::Operand);
    }
    let kind = AmxOp::lookup(op, g, subop).ok_or(Error::Invalid)?;
    let slots = match kind {
        Ldtilecfg | Sttilecfg => [Rm(64), Empty, Empty],
        Tilerelease => [Empty; 3],
        Tilezero => [Tile, Empty, Empty],
        Tilestored => [Rm(0), Tile, Empty],
        Ttransposed | Tconjtfp16 => [Tile, RmTile, Empty],
        Tileloadd | Tileloaddt1 | Tileloaddrs | Tileloaddrst1 => [Tile, Rm(0), Empty],
        _ if pair(op) => [Tile, Rm(0), Empty],
        _ => [Tile, RmTile, VTile],
    };
    Ok(Form {
        op,
        g,
        size,
        subop,
        slots,
        name: kind.name(),
    })
}

/// A register file extension is reserved only where the field actually
/// selects a tile. For example, TILEZERO fixes r/m and ignores VEX.B.
pub(super) fn check_fields(f: Form, mr: u8, r: u8, b: u8, src: u8) -> Result<()> {
    use Slot::*;
    let ok = match f.slots {
        [Empty, ..] => mr == 0xc0,
        [Rm(64), ..] => mr < 0xc0 && mr & 0x38 == 0,
        [Tile, Empty, ..] => r == 0 && mr & 0xc7 == 0xc0,
        [Tile, RmTile, ..] => r == 0 && b == 0 && src < 8 && mr >= 0xc0,
        _ => r == 0 && mr < 0xc0 && mr & 7 == 4,
    };
    if ok { Ok(()) } else { Err(Error::Invalid) }
}

/// The even register is the explicit operand in a two-tile load. The
/// adjacent odd register is implicit, even when ModRM.reg bit 0 is set.
pub fn amx_destination_pair(i: &Instruction<'_>) -> Option<[Register; 2]> {
    if !is_amx(i) || !pair(forms::key(i.code)) {
        return None;
    }
    let Operand::Reg(id) = i.operands[0] else {
        return None;
    };
    let r = Register::from_id(id).ok()?;
    if !r.is_tmm() || r.index() & 1 != 0 {
        return None;
    }
    Some([r, Register::tmm(r.index() + 1).ok()?])
}

pub(super) fn overlap(op: u16, ops: &[Operand<'_>]) -> bool {
    contains(op)
        && matches!(ops, [Operand::Reg(a),Operand::Reg(b),Operand::Reg(c)] if a == b || a == c || b == c)
}

pub(super) fn validate(f: Form, p: Profile, mods: u64) -> Result<()> {
    if p.mode != 64
        || mods & !(ADDR_OVERRIDE | SEGMENT_MASK | EVEX) != 0
        || mods & EVEX != 0 && !AmxOp::lookup(f.op, f.g, f.subop).is_some_and(AmxOp::supports_evex)
    {
        return Err(Error::Invalid);
    }
    Ok(())
}

pub(super) fn available(f: Form, i: &Instruction<'_>) -> bool {
    let Some(kind) = AmxOp::lookup(f.op, f.g, f.subop) else {
        return false;
    };
    (i.profile.extensions & kind.extensions() == kind.extensions()
        || f.op == 0xc49 && i.profile.extensions_hi & ACE1 != 0)
        && (i.modifiers & EVEX == 0 || i.profile.options & APX != 0)
        && !overlap(f.op, i.operands())
}

pub(super) fn check_memory(f: Form, ops: &[Operand<'_>]) -> Result<()> {
    match (f.slots, ops) {
        ([Slot::Rm(64), ..], [Operand::Mem(_)]) => Ok(()),
        ([Slot::Rm(0), ..], [Operand::Mem(m), _])
        | ([_, Slot::Rm(0), ..], [_, Operand::Mem(m)])
            if m.target.is_none() =>
        {
            Ok(())
        }
        ([Slot::Rm(_), ..] | [_, Slot::Rm(_), ..], _) => Err(Error::Operand),
        _ => Ok(()),
    }
}

pub(super) fn effects(i: &Instruction<'_>, op: u16, g: u8) -> Effects {
    // All two-operand forms write operand 0 and read operand 1, including
    // the memory destination of TILESTORED. Three-operand forms accumulate.
    let (reads, writes) = match (op, g) {
        (0xc49, 0) if (i.code >> 27) & 7 == 1 => (0, 0),
        (0xc49, 0) => (1, 0),
        (0xc49, _) => (0, 1),
        (0xc4a | 0xc4b | 0xc5f, _) | (0xc6b, 1) => (2, 1),
        _ if pair(op) => (2, 1),
        _ => (7, 1),
    };
    Effects {
        reads,
        writes,
        ..Effects::default()
    }
}
