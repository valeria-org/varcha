//! Opt-in interpretations of legacy 0F opcodes. See HISTORICAL.md for the
//! distinction between old hardware, withdrawn instructions and dialects.
use super::*;
use forms::{Form, Slot};

/// Early 386 bit-string instructions, taking priority over CMPXCHG486A.
pub const XBTS: u64 = 1 << 29;
/// User-mode move encodings occupying the later SSE move opcodes.
pub const UMOV: u64 = 1 << 30;
/// Itanium IA-32 to IA-64 instruction-set transition.
pub const JMPE: u64 = 1 << 31;
/// Early 486 CMPXCHG opcodes.
pub const CMPXCHG486A: u64 = 1 << 32;
/// RD UDBG and WR UDBG in place of FEMMS and 3DNow!.
pub const UDBG: u64 = 1 << 33;
/// 286 STOREALL and LOADALL.
pub const LOADALL286: u64 = 1 << 34;
/// 386 LOADALL.
pub const LOADALL386: u64 = 1 << 35;
/// Intel's withdrawn persistent commit instruction.
pub const PCOMMIT: u64 = 1 << 36;
/// VIA alternate instruction set transition.
pub const ALTINST: u64 = 1 << 37;
/// Intel SCC message-buffer invalidation.
pub const CL1INVMB: u64 = 1 << 38;
/// Mask of optional legacy dialects. This is not a hardware preset.
pub const HISTORICAL: u64 = XBTS
    | UMOV
    | JMPE
    | CMPXCHG486A
    | UDBG
    | LOADALL286
    | LOADALL386
    | PCOMMIT
    | ALTINST
    | CL1INVMB;

/// Operations of the opt-in historical dialects. Each needs its bit in
/// `Profile::extensions_1`, given by [`HistoricalOp::extensions_1`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HistoricalOp {
    /// XBTS (0F A6): early 386 extract bit string. Needs [`XBTS`].
    Xbts,
    /// IBTS (0F A7): early 386 insert bit string. Needs [`XBTS`].
    Ibts,
    /// Early 486 CMPXCHG at 0F A6 and A7. Needs [`CMPXCHG486A`] without [`XBTS`].
    Cmpxchg486,
    /// UMOV (0F 10–13): user-mode move in either direction. Needs [`UMOV`].
    Umov,
    /// JMPE (0F B8 or 0F 00 /6): direct or indirect IA-32 to IA-64 transition. Needs
    /// [`JMPE`].
    Jmpe,
    /// STOREALL (0F 04): 286 store of all processor state. Needs [`LOADALL286`].
    Storeall,
    /// LOADALL (0F 05): 286 load of all processor state. Needs [`LOADALL286`].
    Loadall286,
    /// LOADALL (0F 07): 386 load of all processor state. Needs [`LOADALL386`].
    Loadall386,
    /// CL1INVMB (0F 0A): Intel SCC message-buffer invalidation. Needs [`CL1INVMB`].
    Cl1invmb,
    /// ALTINST (0F 3F): VIA alternate instruction set transition. Needs [`ALTINST`].
    Altinst,
    /// RD UDBG (0F 0E), spelled `rdudbg`. Needs [`UDBG`].
    Rdudbg,
    /// WR UDBG (0F 0F), spelled `wrudbg`. Needs [`UDBG`].
    Wrudbg,
    /// PCOMMIT (66 0F AE F8): Intel's withdrawn persistent commit. Needs [`PCOMMIT`].
    Pcommit,
}
use HistoricalOp::*;

impl HistoricalOp {
    /// Every operation, in declaration order.
    pub const ALL: [Self; 13] = [
        Xbts, Ibts, Cmpxchg486, Umov, Jmpe, Storeall, Loadall286, Loadall386, Cl1invmb, Altinst,
        Rdudbg, Wrudbg, Pcommit,
    ];

    /// Selector spelling. Decoded CMPXCHG and LOADALL use the base mnemonic.
    pub const fn mnemonic(self) -> &'static str {
        match self {
            Xbts => "xbts",
            Ibts => "ibts",
            Cmpxchg486 => "cmpxchg486",
            Umov => "umov",
            Jmpe => "jmpe",
            Storeall => "storeall",
            Loadall286 => "loadall286",
            Loadall386 => "loadall386",
            Cl1invmb => "cl1invmb",
            Altinst => "altinst",
            Rdudbg => "rdudbg",
            Wrudbg => "wrudbg",
            Pcommit => "pcommit",
        }
    }

    /// Required bit of Profile::extensions_1.
    pub const fn extensions_1(self) -> u64 {
        match self {
            Xbts | Ibts => XBTS,
            Cmpxchg486 => CMPXCHG486A,
            Umov => UMOV,
            Jmpe => JMPE,
            Storeall | Loadall286 => LOADALL286,
            Loadall386 => LOADALL386,
            Cl1invmb => CL1INVMB,
            Altinst => ALTINST,
            Rdudbg | Wrudbg => UDBG,
            Pcommit => PCOMMIT,
        }
    }

    pub(super) fn active(self, p: Profile) -> bool {
        p.extensions_1 & self.extensions_1() != 0
            && (p.mode != 64 || matches!(self, Rdudbg | Wrudbg | Pcommit))
            && !(self == Cmpxchg486 && p.extensions_1 & XBTS != 0)
    }

    // These fixed opcodes have no competing assignment in our ordinary map.
    // Retaining a shape does not enable its execution or assembly.
    fn unassigned(self) -> bool {
        matches!(self, Storeall | Cl1invmb | Altinst | Pcommit)
    }
}

// Use the otherwise unused 0F 04 namespace with nonzero subop. The ordinary
// unassigned 0F 04 (subop zero) must never become an instruction by accident.
pub(super) const KEY: u16 = 0x104;
#[derive(Clone, Copy, Eq, PartialEq)]
enum Shape {
    Fixed,
    RegRm,
    RmReg,
    Direct,
    Indirect,
    Commit,
}
use Shape::*;
#[derive(Clone, Copy)]
struct Recipe(HistoricalOp, u8, Shape);
// Append only. The index supplies the group and subop in stable form IDs.
const FORMS: [Recipe; 18] = [
    Recipe(Storeall, 0x04, Fixed),
    Recipe(Loadall286, 0x05, Fixed),
    Recipe(Loadall386, 0x07, Fixed),
    Recipe(Cl1invmb, 0x0a, Fixed),
    Recipe(Rdudbg, 0x0e, Fixed),
    Recipe(Wrudbg, 0x0f, Fixed),
    Recipe(Umov, 0x10, RmReg),
    Recipe(Umov, 0x11, RmReg),
    Recipe(Umov, 0x12, RegRm),
    Recipe(Umov, 0x13, RegRm),
    Recipe(Altinst, 0x3f, Fixed),
    Recipe(Xbts, 0xa6, RegRm),
    Recipe(Ibts, 0xa7, RmReg),
    Recipe(Cmpxchg486, 0xa6, RmReg),
    Recipe(Cmpxchg486, 0xa7, RmReg),
    Recipe(Pcommit, 0xae, Commit),
    Recipe(Jmpe, 0xb8, Direct),
    Recipe(Jmpe, 0x00, Indirect),
];

impl Recipe {
    fn size(self, p: Profile, os: bool) -> u8 {
        match self {
            Recipe(_, _, Fixed | Commit) => 0,
            Recipe(Umov, 0x10 | 0x12, _) | Recipe(Cmpxchg486, 0xa6, _) => 1,
            _ if (p.mode == 16) ^ os => 2,
            _ => 4,
        }
    }
}

fn recipe(g: u8, sub: u8) -> Option<Recipe> {
    if g >= 16 || sub == 0 {
        return None;
    }
    FORMS
        .get((usize::from(sub) - 1) * 16 + usize::from(g))
        .copied()
}

pub(super) fn selector(p: Profile, byte: u8, os: bool, rep: u8, mr: u8) -> Option<(u8, u8, u8)> {
    FORMS.iter().enumerate().find_map(|(idx, &r)| {
        if r.1 != byte || !r.0.unassigned() && !r.0.active(p) {
            return None;
        }
        match r.2 {
            Indirect if (mr >> 3) & 7 != 6 => return None,
            Commit if !os || rep != 0 || mr != 0xf8 => return None,
            _ => {}
        }
        Some((idx as u8 & 15, 1 + (idx as u8 >> 4), r.size(p, os)))
    })
}

/// Detect an old form by ID, including nonstandard encodings with an
/// otherwise ordinary mnemonic such as CMPXCHG.
pub fn historical_op(i: &Instruction<'_>) -> Option<HistoricalOp> {
    if i.profile.target != Target::X86 || forms::key(i.code) != KEY {
        return None;
    }
    recipe(((i.code >> 10) & 15) as u8, ((i.code >> 27) & 7) as u8).map(|r| r.0)
}

pub(super) fn form(g: u8, s: u8, subop: u8) -> Result<Form> {
    use Slot::{Empty, Reg, Rm, Unsigned};
    let r = recipe(g, subop).ok_or(Error::Unsupported)?;
    let name = match r.0 {
        Cmpxchg486 => "cmpxchg",
        Loadall286 | Loadall386 => "loadall",
        op => op.mnemonic(),
    };
    let slots = match r.2 {
        Fixed | Commit => [Empty; 3],
        RegRm => [Reg(s), Rm(s), Empty],
        RmReg => [Rm(s), Reg(s), Empty],
        // Intel IA-64 ADAG, JMPE. The encoded value is an unsigned CS
        // offset, not relative to the next instruction.
        Direct => [Unsigned(s), Empty, Empty],
        Indirect => [Rm(s), Empty, Empty],
    };
    Ok(Form {
        op: KEY,
        g,
        size: s,
        subop,
        name,
        slots,
    })
}

pub(super) fn validate(f: Form, p: Profile, mods: u64) -> Result<()> {
    let r = recipe(f.g, f.subop).ok_or(Error::Operand)?;
    if !r.0.active(p) {
        if !r.0.unassigned() {
            return Err(Error::Profile);
        }
        if p.options & STRICT_ENCODING != 0 {
            return Err(Error::Invalid);
        }
    }
    if f.size != r.size(p, false) && f.size != r.size(p, true) {
        return Err(Error::Operand);
    }
    let allowed =
        ADDR_OVERRIDE | SEGMENT_MASK | HINT_F2 | HINT_F3 | if r.0 == Cmpxchg486 { LOCK } else { 0 };
    if mods & !allowed != 0
        || mods & (HINT_F2 | HINT_F3) == (HINT_F2 | HINT_F3)
        || r.2 == Commit && mods & (HINT_F2 | HINT_F3) != 0
    {
        return Err(Error::Invalid);
    }
    Ok(())
}

// A caller may edit the profile independently of the form. Reject a
// modern form whose canonical bytes would decode as something else.
#[cfg(feature = "encode")]
pub(super) fn shadowed(f: Form, p: Profile, mods: u64) -> bool {
    if mods & APX_BITS != 0 {
        return false;
    }
    match f.op {
        0x105 => Loadall286.active(p),
        0x107 => Loadall386.active(p),
        d3now::FEMMS | d3now::ESCAPE => Rdudbg.active(p),
        0x210..=0x213 => Umov.active(p),
        0x1a6 | 0x1a7 => Xbts.active(p) || Cmpxchg486.active(p),
        forms::POP_COUNT => Jmpe.active(p),
        0x100 if f.g == 6 => Jmpe.active(p),
        _ => false,
    }
}

pub(super) fn commit(f: Form) -> bool {
    f.op == KEY && recipe(f.g, f.subop).is_some_and(|r| r.2 == Commit)
}

pub(super) fn flow(f: Form) -> Flow {
    match recipe(f.g, f.subop) {
        Some(Recipe(_, _, Direct)) => Flow::Branch,
        Some(Recipe(Altinst | Jmpe, _, _)) => Flow::Indirect,
        _ => Flow::Next,
    }
}

pub(super) fn effects(i: &Instruction<'_>) -> Effects {
    let mut e = Effects::default();
    match historical_op(i) {
        Some(Umov) => {
            e.reads = 2;
            e.writes = 1;
        }
        Some(k @ (Xbts | Ibts | Cmpxchg486)) => {
            e.reads = 3;
            e.writes = 1;
            if k == Cmpxchg486 {
                e.written = STATUS;
            }
        }
        Some(Jmpe) => e.reads = 1,
        _ => {}
    }
    e
}

#[cfg(feature = "encode")]
pub(super) fn encoding(f: Form) -> Result<(u8, u8, u8)> {
    let Recipe(_, byte, shape) = recipe(f.g, f.subop).ok_or(Error::Operand)?;
    Ok(match shape {
        Commit => (byte, 0, 0xf8),
        Indirect => (byte, 6, 0),
        _ => (byte, 0, 0),
    })
}

#[cfg(feature = "encode")]
impl HistoricalOp {
    /// Build a checked form. Supply zero bits for operandless operations.
    /// Direct JMPE takes an unsigned 16- or 32-bit CS offset as Operand::Imm.
    pub fn build(
        self,
        p: Profile,
        bits: u16,
        mods: u64,
        args: &[Operand<'_>],
    ) -> Result<Instruction<'static>> {
        if !self.active(p) {
            return Err(Error::Profile);
        }
        let index = FORMS
            .iter()
            .position(|r| {
                r.0 == self
                    && (bits == u16::from(r.size(p, false)) * 8
                        || bits == u16::from(r.size(p, true)) * 8)
                    && match r.2 {
                        Fixed | Commit => args.is_empty(),
                        RegRm => matches!(args, [Operand::Reg(_), _]),
                        RmReg => matches!(args, [_, Operand::Reg(_)]),
                        Direct => matches!(args, [Operand::Imm(_)]),
                        Indirect => matches!(args, [Operand::Reg(_) | Operand::Mem(_)]),
                    }
            })
            .ok_or(Error::Operand)?;
        construct::make_with_subop(
            p,
            KEY,
            index as u8 & 15,
            (bits / 8) as u8,
            mods,
            args,
            1 + (index as u8 >> 4),
        )
    }
}
