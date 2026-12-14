//! Optional historical opcode dialects. See CYRIX.md for sources and scope.
use super::*;
use forms::{Form, Slot, Slot::*};

/// SMM header pointer transfers.
pub const CYRIX_SHR: u64 = 1 << 40;
/// SMM selector and descriptor transfers plus SMINT 0F 38.
pub const CYRIX_SMM: u64 = 1 << 41;
/// MediaGX integrated functions interface.
pub const CYRIX_DDI: u64 = 1 << 42;
/// Extended MMX instruction set.
pub const CYRIX_EMMI: u64 = 1 << 43;
/// Cyrix x87 aliases and unidentified fixed ESC pairs.
pub const CYRIX_FPU: u64 = 1 << 44;
/// Debug management instructions. RDM takes priority over BB0_RESET.
pub const CYRIX_DMI: u64 = 1 << 45;
/// Earlier encoding of SMINT at 0F 7E.
pub const CYRIX_SMINT_0F7E: u64 = 1 << 46;
/// A broad historical decoding dialect, independent of CYRIX_D3NOW in
/// the low extension word. Does not select a specific chip or stepping.
pub const CYRIX: u64 = CYRIX_SHR | CYRIX_SMM | CYRIX_DDI | CYRIX_EMMI | CYRIX_FPU;
pub(super) const EXTENSIONS: u64 = CYRIX | CYRIX_DMI | CYRIX_SMINT_0F7E;

// Keep the internal key distinct from modern SIMD, SMM and x87 forms.
pub(super) const OP: u16 = 0x136;

/// Encoding identity, including distinct unknown operations spelled `undoc`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum CyrixOp {
    /// RDSHR (0F 36 /0): read the SMM header pointer into r/m32. Needs [`CYRIX_SHR`].
    Rdshr,
    /// WRSHR (0F 37 /0): write the SMM header pointer from r/m32. Needs [`CYRIX_SHR`].
    Wrshr,
    /// SMINT (0F 38): software SMM interrupt. Needs [`CYRIX_SMM`].
    Smint,
    /// DMINT (0F 39): debug management interrupt. Needs [`CYRIX_DMI`].
    Dmint,
    /// RDM (0F 3A): return from debug management mode. Needs [`CYRIX_DMI`], which takes
    /// priority over BB0_RESET at the same bytes.
    Rdm,
    /// BB0_RESET (0F 3A): MediaGX BLT buffer 0 pointer reset. Needs [`CYRIX_DDI`] without
    /// [`CYRIX_DMI`].
    Bb0Reset,
    /// BB1_RESET (0F 3B): MediaGX BLT buffer 1 pointer reset. Needs [`CYRIX_DDI`].
    Bb1Reset,
    /// CPU_WRITE (0F 3C): MediaGX write of EAX to the internal register addressed by EBX.
    /// Needs [`CYRIX_DDI`].
    CpuWrite,
    /// CPU_READ (0F 3D): MediaGX read of the internal register addressed by EBX into EAX.
    /// Needs [`CYRIX_DDI`].
    CpuRead,
    /// SVDC (0F 78): save a segment register and its descriptor to 10 bytes of memory.
    /// Needs [`CYRIX_SMM`].
    Svdc,
    /// RSDC (0F 79): restore a segment register and its descriptor from 10 bytes of memory.
    /// Needs [`CYRIX_SMM`].
    Rsdc,
    /// SVLDT (0F 7A /0): save LDTR and its descriptor to 10 bytes of memory. Needs [`CYRIX_SMM`].
    Svldt,
    /// RSLDT (0F 7B /0): restore LDTR and its descriptor from 10 bytes of memory. Needs
    /// [`CYRIX_SMM`].
    Rsldt,
    /// SVTS (0F 7C /0): save TR and its descriptor to 10 bytes of memory. Needs [`CYRIX_SMM`].
    Svts,
    /// RSTS (0F 7D /0): restore TR and its descriptor from 10 bytes of memory. Needs [`CYRIX_SMM`].
    Rsts,
    /// SMINT at its earlier encoding 0F 7E. Needs [`CYRIX_SMINT_0F7E`].
    Smint0f7e,
    /// EMMI PAVEB (0F 50): packed average of bytes. Needs [`CYRIX_EMMI`].
    Paveb,
    /// EMMI PADDSIW (0F 51): packed signed saturating word add into the implied destination,
    /// the MM register paired with the explicit destination. Needs [`CYRIX_EMMI`].
    Paddsiw,
    /// EMMI PMAGW (0F 52): packed word magnitude; each destination word may keep its old value.
    /// Needs [`CYRIX_EMMI`].
    Pmagw,
    /// EMMI PDISTIB (0F 54): packed byte distance accumulated into the implied destination.
    /// The source must be memory. Needs [`CYRIX_EMMI`].
    Pdistib,
    /// EMMI PSUBSIW (0F 55): packed signed saturating word subtract into the implied
    /// destination. Needs [`CYRIX_EMMI`].
    Psubsiw,
    /// EMMI PMVZB (0F 58): move bytes whose implied-register byte is zero. The source must be
    /// memory. Needs [`CYRIX_EMMI`].
    Pmvzb,
    /// EMMI PMULHRW (0F 59): packed word multiply, high result rounded. Needs [`CYRIX_EMMI`].
    Pmulhrw,
    /// EMMI PMVNZB (0F 5A): move bytes whose implied-register byte is not zero. The source
    /// must be memory. Needs [`CYRIX_EMMI`].
    Pmvnzb,
    /// EMMI PMVLZB (0F 5B): move bytes whose implied-register byte is negative. The source
    /// must be memory. Needs [`CYRIX_EMMI`].
    Pmvlzb,
    /// EMMI PMVGEZB (0F 5C): move bytes whose implied-register byte is zero or positive. The
    /// source must be memory. Needs [`CYRIX_EMMI`].
    Pmvgezb,
    /// EMMI PMULHRIW (0F 5D): packed word multiply, high result rounded, into the implied
    /// destination. Needs [`CYRIX_EMMI`].
    Pmulhriw,
    /// EMMI PMACHRIW (0F 5E): packed word multiply, high result rounded, accumulated into the
    /// implied destination. The source must be memory. Needs [`CYRIX_EMMI`].
    Pmachriw,
    /// Unidentified ESC pair D9 D7, spelled `undoc`. Needs [`CYRIX_FPU`].
    D9d7,
    /// Unidentified ESC pair D9 E2, spelled `undoc`. Needs [`CYRIX_FPU`].
    D9e2,
    /// FTSTP (D9 E6): compare ST(0) with 0.0, then pop. Needs [`CYRIX_FPU`].
    Ftstp,
    /// Unidentified ESC pair D9 E7, spelled `undoc`. Needs [`CYRIX_FPU`].
    D9e7,
    /// FRINT2 (DB FC): Cyrix round of ST(0) to an integer. Needs [`CYRIX_FPU`].
    Frint2,
    /// FRICHOP (DD FC): Cyrix round of ST(0) to an integer toward zero. Needs [`CYRIX_FPU`].
    Frichop,
    /// Unidentified ESC pair DE D8, spelled `undoc`. Needs [`CYRIX_FPU`].
    Ded8,
    /// Unidentified ESC pair DE DA, spelled `undoc`. Needs [`CYRIX_FPU`].
    Deda,
    /// Unidentified ESC pair DE DC, spelled `undoc`. Needs [`CYRIX_FPU`].
    Dedc,
    /// Unidentified ESC pair DE DD, spelled `undoc`. Needs [`CYRIX_FPU`].
    Dedd,
    /// Unidentified ESC pair DE DE, spelled `undoc`. Needs [`CYRIX_FPU`].
    Dede,
    /// FRINEAR (DF FC): Cyrix round of ST(0) to the nearest integer. Needs [`CYRIX_FPU`].
    Frinear,
}
use CyrixOp::*;

impl CyrixOp {
    /// Operation, two leading bytes in reading order and canonical mnemonic.
    pub const ALL: [(Self, u16, &'static str); 40] = [
        (Rdshr, 0x0f36, "rdshr"),
        (Wrshr, 0x0f37, "wrshr"),
        (Smint, 0x0f38, "smint"),
        (Dmint, 0x0f39, "dmint"),
        (Rdm, 0x0f3a, "rdm"),
        (Bb0Reset, 0x0f3a, "bb0_reset"),
        (Bb1Reset, 0x0f3b, "bb1_reset"),
        (CpuWrite, 0x0f3c, "cpu_write"),
        (CpuRead, 0x0f3d, "cpu_read"),
        (Svdc, 0x0f78, "svdc"),
        (Rsdc, 0x0f79, "rsdc"),
        (Svldt, 0x0f7a, "svldt"),
        (Rsldt, 0x0f7b, "rsldt"),
        (Svts, 0x0f7c, "svts"),
        (Rsts, 0x0f7d, "rsts"),
        (Smint0f7e, 0x0f7e, "smint"),
        (Paveb, 0x0f50, "paveb"),
        (Paddsiw, 0x0f51, "paddsiw"),
        (Pmagw, 0x0f52, "pmagw"),
        (Pdistib, 0x0f54, "pdistib"),
        (Psubsiw, 0x0f55, "psubsiw"),
        (Pmvzb, 0x0f58, "pmvzb"),
        (Pmulhrw, 0x0f59, "pmulhrw"),
        (Pmvnzb, 0x0f5a, "pmvnzb"),
        (Pmvlzb, 0x0f5b, "pmvlzb"),
        (Pmvgezb, 0x0f5c, "pmvgezb"),
        (Pmulhriw, 0x0f5d, "pmulhriw"),
        (Pmachriw, 0x0f5e, "pmachriw"),
        (D9d7, 0xd9d7, "undoc"),
        (D9e2, 0xd9e2, "undoc"),
        (Ftstp, 0xd9e6, "ftstp"),
        (D9e7, 0xd9e7, "undoc"),
        (Frint2, 0xdbfc, "frint2"),
        (Frichop, 0xddfc, "frichop"),
        (Ded8, 0xded8, "undoc"),
        (Deda, 0xdeda, "undoc"),
        (Dedc, 0xdedc, "undoc"),
        (Dedd, 0xdedd, "undoc"),
        (Dede, 0xdede, "undoc"),
        (Frinear, 0xdffc, "frinear"),
    ];

    /// Canonical mnemonic. Unidentified ESC pairs return `"undoc"`.
    pub const fn mnemonic(self) -> &'static str {
        Self::ALL[self as usize].2
    }

    /// Required bit in `Profile::extensions_1`.
    pub const fn extensions_1(self) -> u64 {
        match self {
            Rdshr | Wrshr => CYRIX_SHR,
            Smint | Svdc | Rsdc | Svldt | Rsldt | Svts | Rsts => CYRIX_SMM,
            Smint0f7e => CYRIX_SMINT_0F7E,
            Dmint | Rdm => CYRIX_DMI,
            Bb0Reset | Bb1Reset | CpuWrite | CpuRead => CYRIX_DDI,
            Paveb | Paddsiw | Pmagw | Pdistib | Psubsiw | Pmvzb | Pmulhrw | Pmvnzb | Pmvlzb
            | Pmvgezb | Pmulhriw | Pmachriw => CYRIX_EMMI,
            _ => CYRIX_FPU,
        }
    }

    /// Whether the operation requires ring zero. True for every operation outside the
    /// [`CYRIX_FPU`] and [`CYRIX_EMMI`] groups.
    pub const fn requires_ring0(self) -> bool {
        !matches!(self.extensions_1(), CYRIX_FPU | CYRIX_EMMI)
    }

    fn selected(self, p: Profile) -> bool {
        self.extensions_1() & p.extensions_1 != 0
            && !(self == Bb0Reset && p.extensions_1 & CYRIX_DMI != 0)
    }

    pub(super) fn size(self) -> u8 {
        match self {
            Rdshr | Wrshr => 4,
            Svdc | Rsdc | Svldt | Rsldt | Svts | Rsts => 10,
            _ if self.extensions_1() == CYRIX_EMMI => 8,
            _ if self.extensions_1() == CYRIX_FPU => 10,
            _ => 1,
        }
    }

    fn slots(self) -> [Slot; 3] {
        match self {
            Rdshr | Wrshr => [Rm(4), Empty, Empty],
            Svdc => [Rm(10), Segment, Empty],
            Rsdc => [Segment, Rm(10), Empty],
            Svldt | Rsldt | Svts | Rsts => [Rm(10), Empty, Empty],
            _ if self.extensions_1() == CYRIX_EMMI => [Mmx, RmMmx, Empty],
            _ => [Empty; 3],
        }
    }

    fn memory_only(self) -> Option<usize> {
        match self {
            Svdc | Svldt | Rsldt | Svts | Rsts => Some(0),
            Rsdc | Pdistib | Pmvzb | Pmvnzb | Pmvlzb | Pmvgezb | Pmachriw => Some(1),
            _ => None,
        }
    }

    /// Match this exact spelling of the operation to checked operands.
    #[cfg(feature = "encode")]
    pub fn build(self, p: Profile, args: &[Operand<'_>]) -> Result<Instruction<'static>> {
        let id = self as u8;
        construct::make_with_subop(p, OP, id >> 3, self.size(), 0, args, id & 7)
    }
}

fn lookup(g: u8, subop: u8) -> Option<CyrixOp> {
    CyrixOp::ALL
        .get(usize::from(g) * 8 + usize::from(subop))
        .map(|row| row.0)
}

/// Query a form even when its MMX or x87 prerequisite is unavailable.
pub fn cyrix_op(i: &Instruction<'_>) -> Option<CyrixOp> {
    if i.profile.target != Target::X86 || forms::key(i.code) != OP {
        return None;
    }
    let k = lookup(((i.code >> 10) & 15) as u8, ((i.code >> 27) & 7) as u8)?;
    (width(i) == u16::from(k.size()) * 8).then_some(k)
}

/// Match before expanding 0F38/0F3A as three-byte maps. This also resolves
/// the two meanings of 0F3A without consulting bytes from the next instruction.
pub(super) fn decode(p: Profile, first: u8, second: u8) -> Option<CyrixOp> {
    let pair = u16::from_be_bytes([first, second]);
    CyrixOp::ALL
        .iter()
        .find(|(k, bytes, _)| pair == *bytes && k.selected(p))
        .map(|row| row.0)
}

#[cfg(feature = "encode")]
pub(super) fn shadows(p: Profile, mut bytes: &[u8]) -> bool {
    while let [
        0x26 | 0x2e | 0x36 | 0x3e | 0x64..=0x67 | 0xf0 | 0xf2 | 0xf3,
        rest @ ..,
    ] = bytes
    {
        bytes = rest;
    }
    matches!(bytes, [a, b, ..] if decode(p, *a, *b).is_some())
}

pub(super) fn form(g: u8, size: u8, subop: u8) -> Result<Form> {
    let k = lookup(g, subop).ok_or(Error::Operand)?;
    if k.size() != size {
        return Err(Error::Operand);
    }
    Ok(Form {
        op: OP,
        g,
        size,
        subop,
        name: k.mnemonic(),
        slots: k.slots(),
    })
}

pub(super) fn esc(f: Form) -> bool {
    f.op == OP && lookup(f.g, f.subop).is_some_and(|k| k.extensions_1() == CYRIX_FPU)
}

pub(super) fn flow(f: Form) -> Flow {
    match lookup(f.g, f.subop) {
        Some(Rdm) => Flow::Return,
        Some(Smint | Smint0f7e | Dmint) => Flow::Trap,
        _ => Flow::Next,
    }
}

pub(super) fn available(f: Form, p: Profile) -> bool {
    lookup(f.g, f.subop).is_some_and(|k| {
        k.selected(p)
            && match k.extensions_1() {
                CYRIX_FPU => p.options & NO_X87 == 0,
                CYRIX_EMMI => p.options & MMX != 0,
                _ => true,
            }
    })
}

pub(super) fn check_modrm(f: Form, mr: u8) -> Result<()> {
    let k = lookup(f.g, f.subop).ok_or(Error::Invalid)?;
    let reg = (mr >> 3) & 7;
    if (matches!(k, Svdc | Rsdc) && reg > 5)
        || (matches!(k, Rdshr | Wrshr | Svldt | Rsldt | Svts | Rsts) && reg != 0)
        || (mr >= 0xc0 && k.memory_only().is_some())
    {
        return Err(Error::Invalid);
    }
    Ok(())
}

pub(super) fn check_memory(f: Form, ops: &[Operand<'_>]) -> Result<()> {
    let k = lookup(f.g, f.subop).ok_or(Error::Invalid)?;
    if let Some(idx) = k.memory_only()
        && !matches!(ops.get(idx), Some(Operand::Mem(_)))
    {
        return Err(Error::Invalid);
    }
    Ok(())
}

#[cfg(feature = "encode")]
pub(super) fn encoding(f: Form) -> Result<[u8; 2]> {
    let k = lookup(f.g, f.subop).ok_or(Error::Operand)?;
    Ok(CyrixOp::ALL[k as usize].1.to_be_bytes())
}

pub(super) fn effects(i: &Instruction<'_>) -> Effects {
    let mut e = Effects::default();
    let Some(k) = cyrix_op(i) else { return e };
    (e.reads, e.writes) = match k {
        Rdshr | Svldt | Svts => (0, 1),
        Wrshr | Rsldt | Rsts => (1, 0),
        Svdc | Rsdc => (2, 1),
        Paddsiw | Psubsiw | Pmulhriw | Pdistib | Pmachriw => (3, 0),
        _ if k.extensions_1() == CYRIX_EMMI => (3, 1),
        Rdm => {
            e.written = STATUS | IF | DF | AC;
            (0, 0)
        }
        _ => (0, 0),
    };
    // A reserved r/m number in a descriptor transfer is neither a
    // register nor a memory access. Keep the explicit segment role.
    if i.modifiers & INVALID_ENCODING != 0
        && let Some(n) = k.memory_only()
        && matches!(i.operands[n], Operand::Index(_))
    {
        e.reads &= !(1 << n);
        e.writes &= !(1 << n);
    }
    e
}

/// Additional fixed register effects. GPR and MM masks use register index
/// bits and describe implicit operands only. C masks use bits 0..3 for x87
/// C0..C3. This omits the management state and the registers inside it.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct CyrixEffects {
    /// Implicit general registers read, as a mask of register index bits (bit 0 is EAX).
    pub gpr_read: u8,
    /// Implicit general registers written, as a mask of register index bits.
    pub gpr_written: u8,
    /// Implied MM registers read, as a mask of register index bits.
    pub mm_read: u8,
    /// Implied MM registers written, as a mask of register index bits.
    pub mm_written: u8,
    /// The explicit destination can retain elements of the old value.
    pub conditional_write: bool,
    /// ST(0) is read.
    pub st0_read: bool,
    /// ST(0) is written.
    pub st0_written: bool,
    /// x87 condition codes written, with bits 0 to 3 for C0 to C3.
    pub c_written: u8,
    /// x87 condition codes cleared, with bits 0 to 3 for C0 to C3.
    pub c_cleared: u8,
    /// x87 condition codes left undefined, with bits 0 to 3 for C0 to C3.
    pub c_undefined: u8,
}

/// Unknown ESC pairs return None. Use `analyze` for explicit operands and
/// `x87_stack` for TOP movement on successful completion.
pub fn cyrix_effects(i: &Instruction<'_>) -> Option<CyrixEffects> {
    let mut e = CyrixEffects::default();
    match cyrix_op(i)? {
        CpuWrite => e.gpr_read = 0b1001,
        CpuRead => {
            e.gpr_read = 0b1000;
            e.gpr_written = 1;
        }
        k if k.extensions_1() == CYRIX_EMMI => {
            let Operand::Reg(id) = i.operands[0] else {
                return None;
            };
            let reg = Register::from_id(id).ok()?;
            if !reg.is_mm() {
                return None;
            }
            let mate = 1 << (reg.index() ^ 1);
            match k {
                Paddsiw | Psubsiw | Pmulhriw => e.mm_written = mate,
                Pdistib | Pmachriw => {
                    e.mm_read = mate;
                    e.mm_written = mate;
                }
                Pmvzb | Pmvnzb | Pmvlzb | Pmvgezb => {
                    e.mm_read = mate;
                    e.conditional_write = true;
                }
                Pmagw => e.conditional_write = true,
                _ => {}
            }
        }
        Ftstp => {
            e.st0_read = true;
            e.c_written = 0b1101;
            e.c_cleared = 2;
        }
        Frint2 | Frichop | Frinear => {
            e.st0_read = true;
            e.st0_written = true;
            e.c_written = 2;
            e.c_undefined = 0b1101;
        }
        k if k.extensions_1() == CYRIX_FPU => return None,
        _ => {}
    }
    Some(e)
}
