//! A64 memory tagging. Allocation tags occupy a separate architectural
//! space from ordinary data. A tag granule describes 16 bytes of data.
//! Use [info] for the direction, payload and footprint of tag accesses.
//! A memory operand's width counts ordinary data bits per element only.
//! Use [resolve_address] for a concrete address, tag count and writeback.
//!
//! The scope is the standalone FEAT_MTE and FEAT_MTE2 instructions from
//! Arm AARCHMRS 2026-03. MOPS sequences and system registers are separate.

use super::*;
use a64::gp;

/// Addressing modes with a signed, granule-scaled displacement.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Address {
    /// Post-index: access at the base, then write back base plus displacement.
    PostIndex = 1,
    /// Signed offset without writeback.
    Offset = 2,
    /// Pre-index: access at base plus displacement and write the address back.
    PreIndex = 3,
}
use Address::*;

/// A form includes its address mode. LDG uses a signed offset, and the
/// three bulk operations take a plain base with no offset field.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Op {
    /// ADDG: add an immediate offset and tag offset to a tagged address.
    Addg,
    /// SUBG: subtract an immediate offset and add a tag offset to a tagged address.
    Subg,
    /// SUBP: subtract two tagged pointers, ignoring the tags.
    Subp,
    /// SUBPS: SUBP that also sets NZCV. CMPP is SUBPS with XZR as the destination.
    Subps,
    /// IRG: insert a random allocation tag into an address.
    Irg,
    /// GMI: add a tag to an exclusion mask.
    Gmi,
    /// LDG: load an allocation tag into the tag bits of a register.
    Ldg,
    /// STG: store the allocation tag of one granule.
    Stg(Address),
    /// STZG: store the allocation tag of one granule and zero its data.
    Stzg(Address),
    /// ST2G: store the allocation tags of two granules.
    St2g(Address),
    /// STZ2G: store the allocation tags of two granules and zero their data.
    Stz2g(Address),
    /// STGP: store a register pair and the allocation tag of the address.
    Stgp(Address),
    /// LDGM: load a block of packed allocation tags (FEAT_MTE2).
    Ldgm,
    /// STGM: store a block of packed allocation tags (FEAT_MTE2).
    Stgm,
    /// STZGM: store one tag to every granule of a block and zero its data (FEAT_MTE2).
    Stzgm,
}
use Op::*;

/// Enumerate the 25 standalone MTE encodings, including three MTE2 forms.
pub fn forms() -> impl Iterator<Item = Op> {
    [Addg, Subg, Subp, Subps, Irg, Gmi, Ldg, Ldgm, Stgm, Stzgm]
        .into_iter()
        .chain(
            [PostIndex, Offset, PreIndex]
                .into_iter()
                .flat_map(|a| [Stg(a), Stzg(a), St2g(a), Stz2g(a), Stgp(a)]),
        )
}

impl Op {
    /// Lowercase mnemonic, for example `"stz2g"`.
    pub const fn mnemonic(self) -> &'static str {
        match self {
            Addg => "addg",
            Subg => "subg",
            Subp => "subp",
            Subps => "subps",
            Irg => "irg",
            Gmi => "gmi",
            Ldg => "ldg",
            Stg(_) => "stg",
            Stzg(_) => "stzg",
            St2g(_) => "st2g",
            Stz2g(_) => "stz2g",
            Stgp(_) => "stgp",
            Ldgm => "ldgm",
            Stgm => "stgm",
            Stzgm => "stzgm",
        }
    }

    /// The fixed bits of the encoding, without any operand fields.
    pub const fn code(self) -> u32 {
        match self {
            Addg => 0x9180_0000,
            Subg => 0xd180_0000,
            Subp => 0x9ac0_0000,
            Subps => 0xbac0_0000,
            Irg => 0x9ac0_1000,
            Gmi => 0x9ac0_1400,
            Stg(a) => 0xd920_0000 | (a as u32) << 10,
            Stzg(a) => 0xd960_0000 | (a as u32) << 10,
            St2g(a) => 0xd9a0_0000 | (a as u32) << 10,
            Stz2g(a) => 0xd9e0_0000 | (a as u32) << 10,
            Stgp(a) => 0x6800_0000 | (a as u32) << 23,
            Ldg => 0xd960_0000,
            Ldgm => 0xd9e0_0000,
            Stgm => 0xd9a0_0000,
            Stzgm => 0xd920_0000,
        }
    }

    /// Required option bit: [`crate::MTE2`] for LDGM, STGM and STZGM, otherwise [`crate::MTE`].
    pub const fn options(self) -> u64 {
        match self {
            Ldgm | Stgm | Stzgm => MTE2,
            _ => MTE,
        }
    }
    fn enabled(self, p: Profile) -> bool {
        p.options & (self.options() | MTE2) != 0
    }

    /// Resolve an exact form ID returned by [`Op::code`]. A word with operand bits set is
    /// not an ID.
    pub fn from_code(code: u32) -> Option<Self> {
        select(code)?.ok().filter(|op| op.code() == code)
    }
    /// The operation of a decoded or constructed A64 instruction, or None for other targets,
    /// modes and forms.
    pub fn of(i: &Instruction<'_>) -> Option<Self> {
        if i.profile.target != Target::Arm || i.profile.mode != 64 {
            return None;
        }
        Self::from_code(i.code)
    }

    /// A signed displacement is present only for these forms.
    pub const fn address(self) -> Option<Address> {
        match self {
            Ldg => Some(Offset),
            Stg(a) | Stzg(a) | St2g(a) | Stz2g(a) | Stgp(a) => Some(a),
            _ => None,
        }
    }
    fn modifiers(self) -> u64 {
        match self.address() {
            Some(PostIndex) => WRITEBACK | POST_INDEX,
            Some(PreIndex) => WRITEBACK,
            _ => 0,
        }
    }

    /// Construct a checked base and byte displacement. X0..X30 have
    /// register IDs 32..62. SP is [SP]. The base-only bulk forms have
    /// implementation-defined block sizes and require displacement zero.
    pub fn memory(self, base: u16, displacement: i64) -> Result<Memory> {
        x(Reg(base), true)?;
        let width = match self {
            Ldg | Stg(_) | St2g(_) | Stgm | Ldgm | Stzgm => 0,
            Stzg(_) => 128,
            Stz2g(_) => 256,
            Stgp(_) => 64,
            _ => return Err(Error::Operand),
        };
        if self.address().is_some() {
            if displacement & 15 != 0 {
                return Err(Error::Alignment);
            }
            let limit = if matches!(self, Stgp(_)) { 1024 } else { 4096 };
            if !(-limit..limit).contains(&displacement) {
                return Err(Error::Range);
            }
        } else if displacement != 0 {
            return Err(Error::Operand);
        }
        Ok(memory(base, displacement, width))
    }

    /// An editable example with distinct registers, at address zero.
    pub fn example(self) -> Instruction<'static> {
        let mut i = Instruction::new(A64.with_options(self.options()), 0, &[], 0, "");
        let fields = match self {
            Addg | Subg => 0x0002_0420,
            Subp | Subps | Irg | Gmi => 0x0002_0020,
            Stgp(_) => 0x0001_07e0,
            Stgm | Ldgm | Stzgm => 0x0000_03e0,
            _ => 0x0002_03e0,
        };
        self.apply(&mut i, self.code() | fields);
        i.advance = 4;
        i
    }

    /// Assemble explicit registers, byte offsets and unscaled tag increments.
    /// IRG accepts an omitted third operand and records it as explicit XZR.
    /// For CMPP use SUBPS with XZR in the destination slot.
    #[cfg(feature = "asm")]
    pub fn assemble(
        self,
        p: Profile,
        ip: u64,
        args: &[Operand<'_>],
    ) -> Result<Instruction<'static>> {
        validate(p, ip)?;
        if p.mode != 64 || !self.enabled(p) {
            return Err(Error::Profile);
        }
        if args.len() > 4 || args.contains(&Operand::None) {
            return Err(Error::Operand);
        }
        let mut request = Instruction::new(p, ip, &[], self.code(), self.mnemonic());
        request.operands[..args.len()].copy_from_slice(args);
        if self == Irg && args.len() == 2 {
            request.operands[2] = Reg(XZR)
        }
        request.modifiers = self.modifiers();
        let word = self.word(&request)?;
        let mut i = Instruction::new(p, ip, &[], 0, "");
        self.apply(&mut i, word);
        if request.operands != i.operands || request.modifiers != i.modifiers {
            return Err(Error::Operand);
        }
        i.advance = 4;
        Ok(i)
    }
}

fn indexed_mode(bits: u32) -> Option<Address> {
    match bits & 3 {
        1 => Some(PostIndex),
        2 => Some(Offset),
        3 => Some(PreIndex),
        _ => None,
    }
}

fn select(w: u32) -> Option<Result<Op>> {
    Some(Ok(match w >> 24 {
        0x91 | 0xd1 if w & 0x00c0_0000 == 0x0080_0000 => {
            if w & 0x4000_0000 == 0 {
                Addg
            } else {
                Subg
            }
        }
        0x9a | 0xba => match w & 0xffe0_fc00 {
            0x9ac0_0000 => Subp,
            0xbac0_0000 => Subps,
            0x9ac0_1000 => Irg,
            0x9ac0_1400 => Gmi,
            _ => return None,
        },
        0x68 | 0x69 if w & (1 << 22) == 0 => Stgp(indexed_mode(w >> 23)?),
        0xd9 if w & (1 << 21) != 0 => {
            let opc = w >> 22 & 3;
            if let Some(a) = indexed_mode(w >> 10) {
                match opc {
                    0 => Stg(a),
                    1 => Stzg(a),
                    2 => St2g(a),
                    _ => Stz2g(a),
                }
            } else if opc == 1 {
                Ldg
            } else {
                // The three bulk forms reserve all nine displacement bits.
                if w & 0x001f_f000 != 0 {
                    return Some(Err(Error::Invalid));
                }
                match opc {
                    0 => Stzgm,
                    2 => Stgm,
                    _ => Ldgm,
                }
            }
        }
        _ => return None,
    }))
}

pub(super) fn decode(i: &mut Instruction<'_>, w: u32) -> Option<Result<()>> {
    Some(select(w)?.map(|op| op.apply(i, w)))
}

/// The form ID, modifiers and availability of [decode], without operands.
pub(super) fn brief(p: &Profile, w: u32) -> Option<Result<a64::base::Head>> {
    Some(select(w)?.map(|op| {
        let (modifiers, available) = op.head(p, w);
        a64::base::Head::extended(op.code(), modifiers, available)
    }))
}

impl Op {
    fn head(self, p: &Profile, w: u32) -> (u64, bool) {
        // Arm marks the ADDG and SUBG op3 as (0)(0), distinct from fixed
        // zero. Leave the original bits in the replay bytes only.
        if matches!(self, Addg | Subg) && w & 0xc000 != 0 {
            return (self.modifiers() | MTE_SBZ, false);
        }
        (self.modifiers(), self.enabled(*p))
    }

    fn apply(self, i: &mut Instruction<'_>, w: u32) {
        let t = w & 31;
        let base = gp(w >> 5 & 31, true, true);
        let m = w >> 16 & 31;
        let code = self.code();
        let name = self.mnemonic();
        (i.modifiers, i.available) = self.head(&i.profile, w);
        match self {
            Addg | Subg => {
                let offset = (w >> 16 & 63) << 4;
                set(
                    i,
                    code,
                    name,
                    &[
                        Reg(gp(t, true, true)),
                        Reg(base),
                        Imm(offset.into()),
                        Imm((w >> 10 & 15).into()),
                    ],
                    2,
                    1,
                );
            }
            Irg | Gmi | Subp | Subps => {
                let dst = Reg(gp(t, true, self == Irg));
                let rhs = Reg(gp(m, true, matches!(self, Subp | Subps)));
                set(i, code, name, &[dst, Reg(base), rhs], 6, 1);
                if self == Subps {
                    i.effects.written = NZCV;
                }
            }
            Stgp(_) => {
                let mem = memory(base, sign(w >> 15, 7) << 4, 64);
                set(
                    i,
                    code,
                    name,
                    &[
                        Reg(gp(t, true, false)),
                        Reg(gp(w >> 10 & 31, true, false)),
                        Mem(mem),
                    ],
                    3,
                    4,
                );
            }
            _ => {
                let width = match self {
                    Stzg(_) => 128,
                    Stz2g(_) => 256,
                    _ => 0,
                };
                let mem = memory(base, sign(w >> 12, 9) << 4, width);
                let sp = matches!(self, Stg(_) | Stzg(_) | St2g(_) | Stz2g(_));
                // LDG preserves the non-tag bits of Xt. LDGM overwrites Xt.
                let (read, write) = match self {
                    Ldg => (3, 1),
                    Ldgm => (2, 1),
                    _ => (1, 2),
                };
                set(
                    i,
                    code,
                    name,
                    &[Reg(gp(t, true, sp)), Mem(mem)],
                    read,
                    write,
                );
            }
        }
    }
}

fn x(o: Operand<'_>, sp: bool) -> Result<u32> {
    match o {
        Reg(r @ 32..=62) => Ok(u32::from(r - 32)),
        Reg(SP) if sp => Ok(31),
        Reg(XZR) if !sp => Ok(31),
        _ => Err(Error::Operand),
    }
}

impl Op {
    fn address_bits(self, o: Operand<'_>) -> Result<u32> {
        let Mem(m) = o else {
            return Err(Error::Operand);
        };
        if m != self.memory(m.base, m.displacement)? {
            return Err(Error::Operand);
        }
        let base = x(Reg(m.base), true)? << 5;
        let units = (m.displacement >> 4) as u32;
        let off = if matches!(self, Stgp(_)) {
            (units & 127) << 15
        } else {
            (units & 511) << 12
        };
        Ok(base | off)
    }

    // Shared by construction, checked metadata on edited instructions
    // and encoding. Never truncate a foreign register ID or displacement.
    fn word(self, i: &Instruction<'_>) -> Result<u32> {
        if i.modifiers != self.modifiers()
            && !(matches!(self, Addg | Subg) && i.modifiers == MTE_SBZ)
        {
            return Err(Error::Operand);
        }
        let bits = match (self, i.operands) {
            (Addg | Subg, [d, n, Imm(bytes), Imm(tag), Operand::None]) => {
                if bytes & 15 != 0 {
                    return Err(Error::Alignment);
                }
                if bytes > 1008 || tag > 15 {
                    return Err(Error::Range);
                }
                x(d, true)? | x(n, true)? << 5 | (tag as u32) << 10 | (bytes as u32) << 12
            }
            (op @ (Irg | Gmi | Subp | Subps), [d, n, m, Operand::None, Operand::None]) => {
                x(d, op == Irg)? | x(n, true)? << 5 | x(m, matches!(op, Subp | Subps))? << 16
            }
            (Stgp(_), [a, b, m, Operand::None, Operand::None]) => {
                x(a, false)? | x(b, false)? << 10 | self.address_bits(m)?
            }
            (
                Ldg | Stg(_) | Stzg(_) | St2g(_) | Stz2g(_) | Ldgm | Stgm | Stzgm,
                [t, m, Operand::None, Operand::None, Operand::None],
            ) => {
                let sp = matches!(self, Stg(_) | Stzg(_) | St2g(_) | Stz2g(_));
                x(t, sp)? | self.address_bits(m)?
            }
            _ => return Err(Error::Operand),
        };
        Ok(self.code() | bits)
    }

    #[cfg(feature = "encode")]
    pub(super) fn encode(self, i: &Instruction<'_>) -> Result<u32> {
        if !self.enabled(i.profile) {
            return Err(Error::Profile);
        }
        if i.modifiers & MTE_SBZ != 0 {
            return Err(Error::Operand);
        }
        if !i.available {
            return Err(Error::Profile);
        }
        self.word(i)
    }
}

/// Allocation-tag operation. The data bus and tag storage are described
/// separately, including when a single instruction changes both.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Tags {
    /// No tag access.
    None,
    /// Merge the loaded tag into the original destination register.
    Load,
    /// Store the logical tag in the source register or SP.
    Store,
    /// STGP uses the effective address for the tag.
    StoreAddress,
    /// Read or write a packed block of four-bit tags.
    LoadPacked,
    /// Write a packed block of four-bit tags.
    StorePacked,
    /// STZGM uses bits 3..0 of Xt for every granule.
    StoreLowNibble,
}

/// Tag granules affected. Bulk instructions align the address down to
/// their runtime block size, 4 times 2 raised to the indicated BS field.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Block {
    /// No granule.
    None,
    /// One 16-byte granule.
    One,
    /// Two 16-byte granules.
    Two,
    /// GMID_EL1.BS for LDGM and STGM.
    Gmid,
    /// DCZID_EL0.BS for STZGM.
    Dczid,
}

/// Ordinary data written besides allocation tags.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum DataWrite {
    /// No data is written.
    None,
    /// The affected granules are zeroed.
    Zero,
    /// A register pair is stored (16 bytes).
    Pair,
}

/// Static access information. Physical register masks have one bit per X
/// register with SP in bit 31. XZR is omitted. The ordinary operand masks
/// and SUBPS flags remain in the instruction's generic effects.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Info {
    /// The operation.
    pub op: Op,
    /// X registers read, one bit per register with SP in bit 31.
    pub gpr_read: u32,
    /// X registers written, including base writeback, in the same layout as `gpr_read`.
    pub gpr_written: u32,
    /// Allocation-tag access.
    pub tags: Tags,
    /// Number of tag granules affected.
    pub block: Block,
    /// Ordinary data written.
    pub data_write: DataWrite,
    /// IRG, ADDG and SUBG consult GCR_EL1.Exclude.
    pub reads_exclude: bool,
    /// All MTE2 bulk transfers are undefined at EL0.
    pub privileged: bool,
    /// An ADDG or SUBG instruction has a nonzero op3 field.
    pub constrained: bool,
}

impl Info {
    /// None means the number of tags depends on a runtime block size.
    pub const fn granules(self) -> Option<u8> {
        match self.block {
            Block::None => Some(0),
            Block::One => Some(1),
            Block::Two => Some(2),
            Block::Gmid | Block::Dczid => None,
        }
    }

    /// Data bytes written, excluding allocation tags. STZGM requires the
    /// DCZID_EL0.BS value and therefore returns None.
    pub const fn written_bytes(self) -> Option<u8> {
        match self.data_write {
            DataWrite::None => Some(0),
            DataWrite::Pair => Some(16),
            DataWrite::Zero => match self.granules() {
                Some(n) => Some(16 * n),
                None => None,
            },
        }
    }
}

/// Checked metadata for decoded or constructed forms, including disabled
/// features. Invalid operand edits return None. Runtime feature controls,
/// register values, faults and alignment outcomes are outside this model.
pub fn info(i: &Instruction<'_>) -> Option<Info> {
    checked(i).ok()
}

fn checked(i: &Instruction<'_>) -> Result<Info> {
    let op = Op::of(i).ok_or(Error::Unsupported)?;
    op.word(i)?;
    let (tags, block, data_write) = match op {
        Ldg => (Tags::Load, Block::One, DataWrite::None),
        Stg(_) => (Tags::Store, Block::One, DataWrite::None),
        St2g(_) => (Tags::Store, Block::Two, DataWrite::None),
        Stzg(_) => (Tags::Store, Block::One, DataWrite::Zero),
        Stz2g(_) => (Tags::Store, Block::Two, DataWrite::Zero),
        Stgp(_) => (Tags::StoreAddress, Block::One, DataWrite::Pair),
        Ldgm => (Tags::LoadPacked, Block::Gmid, DataWrite::None),
        Stgm => (Tags::StorePacked, Block::Gmid, DataWrite::None),
        Stzgm => (Tags::StoreLowNibble, Block::Dczid, DataWrite::Zero),
        _ => (Tags::None, Block::None, DataWrite::None),
    };
    let bit = |r| match r {
        32..=62 => 1u32 << (r - 32),
        SP => 1 << 31,
        _ => 0,
    };
    let mut read = 0;
    let mut written = 0;
    for (n, arg) in i.operands().iter().enumerate() {
        match *arg {
            Reg(r)
                if n == 0 && matches!(op, Addg | Subg | Subp | Subps | Gmi | Irg | Ldg | Ldgm) =>
            {
                written |= bit(r);
                if op == Ldg {
                    read |= bit(r)
                }
            }
            Reg(r) => read |= bit(r),
            Mem(m) => {
                read |= bit(m.base);
                if i.modifiers & WRITEBACK != 0 {
                    written |= bit(m.base)
                }
            }
            _ => {}
        }
    }
    Ok(Info {
        op,
        gpr_read: read,
        gpr_written: written,
        tags,
        block,
        data_write,
        reads_exclude: matches!(op, Addg | Subg | Irg),
        privileged: op.options() == MTE2,
        constrained: i.modifiers & MTE_SBZ != 0,
    })
}

/// Nominal footprint of an allocation-tag transfer.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ResolvedAddress {
    /// First byte of data covered by the first tag, including any logical
    /// address tag. This is not a physical address of tag storage.
    pub address: u64,
    /// Number of 16-byte granules covered by the tag access.
    pub granules: u8,
    /// Ordinary data bytes written, excluding tag storage. Up to 2 KiB.
    pub written_bytes: u16,
    /// Base register ID and new value for pre- and post-indexed stores.
    pub writeback: Option<(u16, u64)>,
}

/// Resolve an MTE transfer using the original Xn or SP value. LDG rounds the
/// result down to its granule. Fixed-size stores require 16-byte alignment.
/// Pass `None` for these forms. For bulk transfers, pass the BS field of
/// GMID_EL1 (2..=6 for LDGM/STGM) or DCZID_EL0 (2..=9 for STZGM). The
/// transfer starts at the aligned block containing `base`.
///
/// The address uses wrapping 64-bit addition. No translation, memory access,
/// EL checks, conditional SP checks or runtime tag controls are modeled.
pub fn resolve_address(i: &Instruction<'_>, base: u64, bs: Option<u8>) -> Result<ResolvedAddress> {
    let details = checked(i)?;
    if details.block == Block::None {
        return Err(Error::Unsupported);
    }
    if !i.available || !details.op.enabled(i.profile) {
        return Err(Error::Profile);
    }
    let Some(Mem(m)) = i.operands().last() else {
        return Err(Error::Operand);
    };
    let adjusted = base.wrapping_add_signed(m.displacement);
    let mut address = if i.modifiers & POST_INDEX != 0 {
        base
    } else {
        adjusted
    };
    let granules = match (details.block, bs) {
        (Block::Gmid, Some(b @ 2..=6)) | (Block::Dczid, Some(b @ 2..=9)) => {
            address &= !((4u64 << b) - 1);
            1 << (b - 2)
        }
        (Block::Gmid | Block::Dczid, Some(_)) => return Err(Error::Range),
        (Block::One | Block::Two, None) => {
            if details.op == Ldg {
                address &= !15;
            } else if address & 15 != 0 {
                return Err(Error::Alignment);
            }
            if details.block == Block::One { 1 } else { 2 }
        }
        _ => return Err(Error::Context),
    };
    Ok(ResolvedAddress {
        address,
        granules,
        written_bytes: details
            .written_bytes()
            .map_or(16 * u16::from(granules), u16::from),
        writeback: (i.modifiers & WRITEBACK != 0).then_some((m.base, adjusted)),
    })
}
