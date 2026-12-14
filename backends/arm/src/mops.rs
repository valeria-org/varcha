//! A64 memory copy and set stages. See [forms] for the 132 encodings.
//! A stand-alone instruction can be decoded or reconstructed at its own
//! address. For stream validation use [Sequence] or [decode_group]. To move
//! a sequence, pass the complete triplet to the Arm group encoder.
//!
//! Memory operands hold only a base and have width zero. Sizes are dynamic,
//! and a stage can transfer zero bytes. Physical register updates, ordinary
//! data and allocation tags are distinguished by [info].

use super::*;
use Operation::*;
use Stage::*;

/// The operation determines the direction policy and operand order.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Operation {
    /// CPYF. Always forward.
    CopyForward,
    /// CPY. Direction depends on overlap and the implementation.
    Copy,
    /// SET. Repeat the low byte of the source register.
    Set,
    /// SETG. Write both data and allocation tags.
    SetTagged,
    /// SETGO. Write allocation tags only, without a fill register.
    SetTags,
}

/// One of the three instructions of a memory copy or set sequence.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Stage {
    /// The prologue (P suffix), for example CPYP or SETP.
    Prologue,
    /// The main stage (M suffix), for example CPYM or SETM.
    Main,
    /// The epilogue (E suffix), for example CPYE or SETE.
    Epilogue,
}

/// Encoded access requests. Effective privileges and actual cache behavior
/// also depend on runtime state.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Access {
    /// No access option.
    Normal,
    /// Unprivileged access (T).
    Unprivileged,
    /// Non-temporal access (N).
    NonTemporal,
    /// Unprivileged and non-temporal access (TN).
    UnprivilegedNonTemporal,
}

impl Access {
    const fn from_bits(bits: u32) -> Self {
        match bits & 3 {
            0 => Self::Normal,
            1 => Self::Unprivileged,
            2 => Self::NonTemporal,
            _ => Self::UnprivilegedNonTemporal,
        }
    }
}

/// A checked opcode, including stage and memory access options.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Form {
    operation: Operation,
    stage: Stage,
    flags: u8,
}

const STAGES: [Stage; 3] = [Prologue, Main, Epilogue];

/// The entire standalone instruction catalog, including the 12 SETGO forms.
pub fn forms() -> impl Iterator<Item = Form> {
    [CopyForward, Copy, Set, SetTagged, SetTags]
        .into_iter()
        .flat_map(|operation| {
            let count = if matches!(operation, CopyForward | Copy) {
                16
            } else {
                4
            };
            STAGES.into_iter().flat_map(move |stage| {
                (0..count).map(move |flags| Form {
                    operation,
                    stage,
                    flags,
                })
            })
        })
}

// Copy has separate read/write requests. Flags from low to high are WT,
// RT, WN, RN. Set has only a write request, T then N.
const COPY_NAMES: [[&str; 16]; 6] = [
    [
        "cpyfp",
        "cpyfpwt",
        "cpyfprt",
        "cpyfpt",
        "cpyfpwn",
        "cpyfpwtwn",
        "cpyfprtwn",
        "cpyfptwn",
        "cpyfprn",
        "cpyfpwtrn",
        "cpyfprtrn",
        "cpyfptrn",
        "cpyfpn",
        "cpyfpwtn",
        "cpyfprtn",
        "cpyfptn",
    ],
    [
        "cpyfm",
        "cpyfmwt",
        "cpyfmrt",
        "cpyfmt",
        "cpyfmwn",
        "cpyfmwtwn",
        "cpyfmrtwn",
        "cpyfmtwn",
        "cpyfmrn",
        "cpyfmwtrn",
        "cpyfmrtrn",
        "cpyfmtrn",
        "cpyfmn",
        "cpyfmwtn",
        "cpyfmrtn",
        "cpyfmtn",
    ],
    [
        "cpyfe",
        "cpyfewt",
        "cpyfert",
        "cpyfet",
        "cpyfewn",
        "cpyfewtwn",
        "cpyfertwn",
        "cpyfetwn",
        "cpyfern",
        "cpyfewtrn",
        "cpyfertrn",
        "cpyfetrn",
        "cpyfen",
        "cpyfewtn",
        "cpyfertn",
        "cpyfetn",
    ],
    [
        "cpyp", "cpypwt", "cpyprt", "cpypt", "cpypwn", "cpypwtwn", "cpyprtwn", "cpyptwn", "cpyprn",
        "cpypwtrn", "cpyprtrn", "cpyptrn", "cpypn", "cpypwtn", "cpyprtn", "cpyptn",
    ],
    [
        "cpym", "cpymwt", "cpymrt", "cpymt", "cpymwn", "cpymwtwn", "cpymrtwn", "cpymtwn", "cpymrn",
        "cpymwtrn", "cpymrtrn", "cpymtrn", "cpymn", "cpymwtn", "cpymrtn", "cpymtn",
    ],
    [
        "cpye", "cpyewt", "cpyert", "cpyet", "cpyewn", "cpyewtwn", "cpyertwn", "cpyetwn", "cpyern",
        "cpyewtrn", "cpyertrn", "cpyetrn", "cpyen", "cpyewtn", "cpyertn", "cpyetn",
    ],
];
const SET_NAMES: [[&str; 4]; 9] = [
    ["setp", "setpt", "setpn", "setptn"],
    ["setm", "setmt", "setmn", "setmtn"],
    ["sete", "setet", "seten", "setetn"],
    ["setgp", "setgpt", "setgpn", "setgptn"],
    ["setgm", "setgmt", "setgmn", "setgmtn"],
    ["setge", "setget", "setgen", "setgetn"],
    ["setgop", "setgopt", "setgopn", "setgoptn"],
    ["setgom", "setgomt", "setgomn", "setgomtn"],
    ["setgoe", "setgoet", "setgoen", "setgoetn"],
];

impl Form {
    /// Copy forms require a source memory access. Set forms use None.
    pub fn new(
        operation: Operation,
        stage: Stage,
        read: Option<Access>,
        write: Access,
    ) -> Result<Self> {
        let w = write as u8;
        let flags = match (operation, read) {
            (CopyForward | Copy, Some(read)) => {
                let r = read as u8;
                (w & 1) | ((r & 1) << 1) | ((w & 2) << 1) | ((r & 2) << 2)
            }
            (Set | SetTagged | SetTags, None) => w,
            _ => return Err(Error::Operand),
        };
        Ok(Self {
            operation,
            stage,
            flags,
        })
    }

    /// The operation.
    pub const fn operation(self) -> Operation {
        self.operation
    }
    /// The sequence stage.
    pub const fn stage(self) -> Stage {
        self.stage
    }
    /// The same operation and access options at another stage.
    pub const fn with_stage(self, stage: Stage) -> Self {
        Self { stage, ..self }
    }

    const fn copy(self) -> bool {
        matches!(self.operation, CopyForward | Copy)
    }

    /// The source access options of a copy, or None for set forms.
    pub const fn read_access(self) -> Option<Access> {
        let f = self.flags as u32;
        if self.copy() {
            Some(Access::from_bits(((f >> 1) & 1) | ((f >> 2) & 2)))
        } else {
            None
        }
    }

    /// The destination access options.
    pub const fn write_access(self) -> Access {
        let f = self.flags as u32;
        Access::from_bits(if self.copy() {
            (f & 1) | ((f >> 1) & 2)
        } else {
            f
        })
    }

    /// Minimum mask in Profile::options. MTE2 also satisfies MTE.
    pub const fn options(self) -> u64 {
        if matches!(self.operation, SetTagged | SetTags) {
            MTE
        } else {
            0
        }
    }

    /// Minimum mask in Profile::extensions. MOPS_GO also satisfies MOPS.
    pub const fn extensions(self) -> u64 {
        if matches!(self.operation, SetTags) {
            ext::MOPS_GO
        } else {
            ext::MOPS
        }
    }

    fn enabled(self, p: Profile) -> bool {
        p.extensions & (self.extensions() | ext::MOPS_GO) != 0
            && (self.options() == 0 || p.options & (MTE | MTE2) != 0)
    }

    /// Lowercase mnemonic, for example `"cpyfpwtrn"` or `"setgoe"`.
    pub const fn mnemonic(self) -> &'static str {
        let row = self.operation as usize * 3 + self.stage as usize;
        if self.copy() {
            COPY_NAMES[row][self.flags as usize]
        } else {
            SET_NAMES[row - 6][self.flags as usize]
        }
    }

    /// Find a form by mnemonic, ignoring ASCII case. Returns None for an unknown name.
    pub fn named(name: &str) -> Option<Self> {
        forms().find(|f| f.mnemonic().eq_ignore_ascii_case(name))
    }

    /// The form ID: the fixed encoding with every register field clear.
    pub const fn code(self) -> u32 {
        let base = match self.operation {
            CopyForward => 0x1900_0400,
            Copy => 0x1d00_0400,
            Set => 0x19c0_0400,
            SetTagged => 0x1dc0_0400,
            SetTags => 0x1ddf_0000,
        };
        let stage = (self.stage as u32) << if self.copy() { 22 } else { 14 };
        base | stage | ((self.flags as u32) << 12)
    }

    /// Resolve an exact form ID returned by [`Form::code`], or None.
    pub fn from_code(code: u32) -> Option<Self> {
        let form = select(code)?.ok()?;
        (form.code() == code).then_some(form)
    }

    /// The form of a decoded or constructed A64 instruction, or None for other targets, modes
    /// and words.
    pub fn of(i: &Instruction<'_>) -> Option<Self> {
        if i.profile.target == Target::Arm && i.profile.mode == 64 {
            Self::from_code(i.code)
        } else {
            None
        }
    }
}

fn select(w: u32) -> Option<Result<Form>> {
    let class = w & 0x3fe0_0c00;
    let (operation, stage, flags) = if w & 0x3b20_0c00 == 0x1900_0400 {
        let phase = w >> 22 & 3;
        let bit26 = w & (1 << 26) != 0;
        if phase != 3 {
            (if bit26 { Copy } else { CopyForward }, phase, w >> 12 & 15)
        } else {
            (
                if bit26 { SetTagged } else { Set },
                w >> 14 & 3,
                w >> 12 & 3,
            )
        }
    } else if class == 0x1dc0_0000 {
        (SetTags, w >> 14 & 3, w >> 12 & 3)
    } else {
        return None;
    };
    if w >> 30 != 0 || stage == 3 {
        return Some(Err(Error::Invalid));
    }
    Some(Ok(Form {
        operation,
        stage: STAGES[stage as usize],
        flags: flags as u8,
    }))
}

/// Architectural X-register numbers. Destination and count must be distinct
/// X0..X30. A copy uses a third distinct X0..X30 for its source address.
/// SET and SETG accept XZR (31) as a zero fill. SETGO takes no source.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Registers {
    /// Destination address register (Xd).
    pub destination: u8,
    /// Byte count register (Xn).
    pub count: u8,
    /// Source address register of a copy, or fill register of SET and SETG (Xs).
    /// None for SETGO.
    pub source: Option<u8>,
}

impl Registers {
    fn constrained(self, f: Form) -> bool {
        self.destination >= 31
            || self.count >= 31
            || self.destination == self.count
            || match self.source {
                None => f.operation != SetTags,
                Some(s) => {
                    f.operation == SetTags
                        || s > 31
                        || (f.copy() && s == 31)
                        || s == self.destination
                        || s == self.count
                }
            }
    }

    fn from_word(f: Form, word: u32) -> Self {
        Self {
            destination: (word & 31) as u8,
            count: (word >> 5 & 31) as u8,
            source: (f.operation != SetTags).then_some((word >> 16 & 31) as u8),
        }
    }

    #[cfg(feature = "encode")]
    fn word(self, f: Form) -> Result<u32> {
        if self.constrained(f) {
            return Err(Error::Operand);
        }
        Ok(f.code()
            | u32::from(self.destination)
            | (u32::from(self.count) << 5)
            | (u32::from(self.source.unwrap_or_default()) << 16))
    }

    fn from_operands(f: Form, args: &[Operand<'_>]) -> Result<Self> {
        let reg = |arg: Operand<'_>| match arg {
            Reg(id @ 32..=63) => Ok((id - 32) as u8),
            _ => Err(Error::Operand),
        };
        let addr = |arg: Operand<'_>| match arg {
            Mem(m) if m == memory(m.base, 0, 0) => reg(Reg(m.base)),
            _ => Err(Error::Operand),
        };
        let (destination, count, source) = match (f.operation, args) {
            (CopyForward | Copy, [d, s, n]) => (addr(*d)?, reg(*n)?, Some(addr(*s)?)),
            (Set | SetTagged, [d, n, s]) => (addr(*d)?, reg(*n)?, Some(reg(*s)?)),
            (SetTags, [d, n]) => (addr(*d)?, reg(*n)?, None),
            _ => return Err(Error::Operand),
        };
        Ok(Self {
            destination,
            count,
            source,
        })
    }
}

/// Static dependencies for one stage, assuming normal completion. Write
/// masks cover either implementation option. In option A, main and epilogue
/// update the count only. Bit n represents Xn, excluding XZR.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Info {
    /// The form.
    pub form: Form,
    /// The architectural register numbers of the explicit operands.
    pub registers: Registers,
    /// X registers read: the destination, count and source.
    pub gpr_read: u32,
    /// X registers written: the address registers and the count, under either
    /// implementation option.
    pub gpr_written: u32,
    /// GPR writes unique to implementation option B.
    pub option_b_only: u32,
    /// Whether the stage reads ordinary memory data. True for copies.
    pub reads_data: bool,
    /// Whether the stage writes ordinary memory data. False only for SETGO.
    pub writes_data: bool,
    /// Allocation tags come from the logical tag in the destination address.
    pub writes_tags: bool,
    /// Unit of the transfer, in bytes of address space. The runtime count
    /// register is in bytes even for tag operations.
    pub granule: u8,
    /// Register overlap, XZR writeback or a Should-Be-One violation.
    /// When set, the other fields describe nominal operand roles only.
    pub constrained: bool,
}

/// Inspect the selected form and explicit operands, including unavailable
/// forms. Malformed address shapes and unexpected operand slots return None.
pub fn info(i: &Instruction<'_>) -> Option<Info> {
    let form = Form::of(i)?;
    let registers = form.registers(i).ok()?;
    let bit = |n: u8| if n == 31 { 0 } else { 1u32 << n };
    let dst = bit(registers.destination);
    let count = bit(registers.count);
    let src = registers.source.map_or(0, bit);
    let pointers = if form.copy() { dst | src } else { dst };
    let tagged = matches!(form.operation, SetTagged | SetTags);
    Some(Info {
        form,
        registers,
        gpr_read: dst | count | src,
        gpr_written: pointers | count,
        option_b_only: if form.stage == Prologue { 0 } else { pointers },
        reads_data: form.copy(),
        writes_data: form.operation != SetTags,
        writes_tags: tagged,
        granule: if tagged { 16 } else { 1 },
        constrained: registers.constrained(form) || i.modifiers & MOPS_SBO != 0,
    })
}

pub(super) fn decode(i: &mut Instruction<'_>, word: u32) -> Option<Result<()>> {
    Some(select(word)?.map(|f| {
        f.apply(i, Registers::from_word(f, word));
        if sbo(f, word) {
            i.modifiers |= MOPS_SBO;
            i.available = false;
        }
    }))
}

// AARCHMRS memset_go marks every Rs bit with should_be_mask.
// This is a two-operand form even with noncanonical Rs.
fn sbo(f: Form, word: u32) -> bool {
    f.operation == SetTags && word >> 16 & 31 != 31
}

/// The form ID, modifiers and availability of [decode], without operands.
pub(super) fn brief(p: &Profile, word: u32) -> Option<Result<a64::base::Head>> {
    Some(select(word)?.map(|f| {
        let head = if sbo(f, word) {
            (WRITEBACK | MOPS_SBO, false)
        } else {
            let available = f.enabled(*p) && !Registers::from_word(f, word).constrained(f);
            (WRITEBACK, available)
        };
        a64::base::Head::extended(f.code(), head.0, head.1)
    }))
}

impl Form {
    fn registers(self, i: &Instruction<'_>) -> Result<Registers> {
        let sbo = self.operation == SetTags && i.modifiers == (WRITEBACK | MOPS_SBO);
        if (!sbo && i.modifiers != WRITEBACK) || i.operands[3..] != [Operand::None; 2] {
            return Err(Error::Operand);
        }
        let args = if self.operation == SetTags {
            if i.operands[2] != Operand::None {
                return Err(Error::Operand);
            }
            &i.operands[..2]
        } else {
            &i.operands[..3]
        };
        Registers::from_operands(self, args)
    }

    fn apply(self, i: &mut Instruction<'_>, r: Registers) {
        i.available = self.enabled(i.profile) && !r.constrained(self);
        i.modifiers = WRITEBACK;
        let dst = Mem(memory(32 + u16::from(r.destination), 0, 0));
        let count = Reg(32 + u16::from(r.count));
        let src = 32 + u16::from(r.source.unwrap_or_default());
        // Generic operand masks distinguish memory contents from the
        // physical base-register updates exposed by info().
        if self.copy() {
            set(
                i,
                self.code(),
                self.mnemonic(),
                &[dst, Mem(memory(src, 0, 0)), count],
                6,
                5,
            );
        } else if self.operation == SetTags {
            set(i, self.code(), self.mnemonic(), &[dst, count], 2, 3);
        } else {
            set(
                i,
                self.code(),
                self.mnemonic(),
                &[dst, count, Reg(src)],
                6,
                3,
            );
        }
        // C carries the implementation option. CPY can also carry a
        // backward direction in N. CPYF is always forward.
        let state = if self.operation == Copy { CF | NF } else { CF };
        if self.stage == Prologue {
            i.effects.written = state;
            i.effects.cleared = NZCV & !state;
        } else {
            i.effects.read = state;
        }
    }

    #[cfg(feature = "encode")]
    pub(super) fn encode(self, i: &Instruction<'_>) -> Result<u32> {
        if !self.enabled(i.profile) {
            return Err(Error::Profile);
        }
        if i.modifiers & MOPS_SBO != 0 {
            return Err(Error::Operand);
        }
        let word = self.registers(i)?.word(self)?;
        if !i.available {
            return Err(Error::Profile);
        }
        Ok(word)
    }

    /// Editable byte-free template at zero on a supporting profile.
    pub fn example(self) -> Instruction<'static> {
        let p = A64
            .with_options(self.options())
            .with_extensions(self.extensions());
        let mut i = Instruction::new(p, 0, &[], 0, "");
        self.apply(
            &mut i,
            Registers {
                destination: 0,
                count: 2,
                source: (self.operation != SetTags).then_some(1),
            },
        );
        i.advance = 4;
        i
    }

    /// Check a stage from numbered registers. Movement requires the group.
    #[cfg(feature = "asm")]
    pub fn build(self, p: Profile, ip: u64, r: Registers) -> Result<Instruction<'static>> {
        validate(p, ip)?;
        if p.mode != 64 || !self.enabled(p) {
            return Err(Error::Profile);
        }
        if r.constrained(self) {
            return Err(Error::Operand);
        }
        let mut i = Instruction::new(p, ip, &[], 0, "");
        self.apply(&mut i, r);
        i.advance = 4;
        Ok(i)
    }

    /// Build from explicit operands in assembly order. Memory operands are
    /// base-only, width zero, with base ID 32..62. Count is a Reg operand.
    #[cfg(feature = "asm")]
    pub fn assemble(
        self,
        p: Profile,
        ip: u64,
        args: &[Operand<'_>],
    ) -> Result<Instruction<'static>> {
        self.build(p, ip, Registers::from_operands(self, args)?)
    }

    /// Build the three consecutive stages from a prologue form.
    #[cfg(feature = "asm")]
    pub fn sequence(self, p: Profile, ip: u64, r: Registers) -> Result<[Instruction<'static>; 3]> {
        if self.stage != Prologue {
            return Err(Error::Context);
        }
        let at = |stage: Stage| {
            self.with_stage(stage).build(
                p,
                ip.checked_add(stage as u64 * 4).ok_or(Error::Overflow)?,
                r,
            )
        };
        Ok([at(Prologue)?, at(Main)?, at(Epilogue)?])
    }
}

/// A stream checker for contiguous MOPS triplets. It tracks the next stage,
/// address, profile and register roles. Call [Self::finish] at the end of the
/// input. Unlike Thumb predicate state this is optional: each A64 word is
/// independently decodable, including a standalone main or epilogue.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Sequence(Option<Expected>);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Expected {
    profile: Profile,
    ip: u64,
    form: Form,
    registers: Registers,
}

impl Sequence {
    /// The required next stage, or None outside a sequence.
    pub fn next(self) -> Option<(u64, Form)> {
        self.0.map(|e| (e.ip, e.form))
    }

    /// Check one instruction. Feature-disabled stages may be inspected.
    /// Constrained registers, gaps, reordering and intervening instructions
    /// are rejected. The caller retains the old state on error.
    pub fn advance(self, i: &Instruction<'_>) -> Result<Self> {
        let Some(form) = Form::of(i) else {
            self.finish()?;
            return Ok(self);
        };
        validate(i.profile, i.ip)?;
        if !matches!(i.bytes.len(), 0 | 4) {
            return Err(Error::Context);
        }
        let registers = form.registers(i)?;
        if registers.constrained(form) || i.modifiers & MOPS_SBO != 0 {
            return Err(Error::Operand);
        }
        let here = Expected {
            profile: i.profile,
            ip: i.ip,
            form,
            registers,
        };
        if let Some(expected) = self.0 {
            if here != expected {
                return Err(Error::Context);
            }
        } else if form.stage != Prologue {
            return Err(Error::Context);
        }
        let stage = match form.stage {
            Prologue => Main,
            Main => Epilogue,
            Epilogue => return Ok(Self::default()),
        };
        Ok(Self(Some(Expected {
            form: form.with_stage(stage),
            ip: i.ip.checked_add(4).ok_or(Error::Overflow)?,
            ..here
        })))
    }

    /// Reject a trailing prologue or a missing epilogue.
    pub fn finish(self) -> Result<()> {
        if self.0.is_some() {
            Err(Error::Context)
        } else {
            Ok(())
        }
    }
}

/// For layout. Return three for a prologue, zero for an unrelated form,
/// and a context error for a detached main or epilogue.
pub fn group_len(i: &Instruction<'_>) -> Result<usize> {
    match Form::of(i) {
        Some(f) if f.stage == Prologue => Ok(3),
        Some(_) => Err(Error::Context),
        None => Ok(0),
    }
}

/// Verify stage order and register, access, profile and address consistency.
pub fn check_group(group: &[Instruction<'_>]) -> Result<()> {
    if group.len() != 3 || group_len(&group[0])? != 3 {
        return Err(Error::Context);
    }
    group
        .iter()
        .try_fold(Sequence::default(), Sequence::advance)?
        .finish()
}

/// Read one complete 12-byte triplet. Additional input is left untouched.
/// Incomplete input returns NeedMore or Truncated, as in the single-word API.
pub fn decode_group(
    p: Profile,
    bytes: &[u8],
    ip: u64,
    final_input: bool,
) -> Result<[Instruction<'_>; 3]> {
    validate(p, ip)?;
    if p.mode != 64 {
        return Err(Error::Profile);
    }
    require(bytes, 12, final_input)?;
    let at = |n: usize| {
        let pc = ip.checked_add(n as u64).ok_or(Error::Overflow)?;
        super::decode(p, &bytes[n..], pc, State::default(), true).map(|p| p.0)
    };
    let group = [at(0)?, at(4)?, at(8)?];
    check_group(&group)?;
    Ok(group)
}

#[cfg(feature = "encode")]
pub(super) fn encode_group(group: &[Instruction<'_>], ip: u64, out: &mut [u8]) -> Result<usize> {
    check_group(group)?;
    let mut buffer = [0; 12];
    for (j, i) in group.iter().enumerate() {
        let mut moved = *i;
        moved.ip = ip.checked_add((4 * j) as u64).ok_or(Error::Overflow)?;
        super::encode(&moved, moved.ip, &mut buffer[j * 4..])?;
    }
    varcha_core::emit(out, &buffer)
}

#[cfg(feature = "format")]
pub(super) fn render<O: crate::print::out::Out>(
    f: Form,
    i: &Instruction<'_>,
    o: &mut O,
) -> core::fmt::Result {
    use varcha_core::printing::Role;
    f.registers(i).map_err(|_| core::fmt::Error)?;
    crate::print::out::text(o, Role::Mnemonic, f.mnemonic())?;
    for (slot, &arg) in i.operands().iter().enumerate() {
        o.separator(slot == 0)?;
        o.operand(slot);
        match arg {
            Mem(m) => {
                o.write_char('[')?;
                print::reg(o, m.base, true)?;
                o.write_str("]!")?;
            }
            Reg(id) => {
                print::reg(o, id, true)?;
                if slot == 1 || f.copy() {
                    o.write_char('!')?;
                }
            }
            _ => return Err(core::fmt::Error),
        }
    }
    Ok(())
}
