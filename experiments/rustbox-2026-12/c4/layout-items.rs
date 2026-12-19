#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]
//! Caller-owned block layout. Maps double as scratch storage.
use varcha_core::*;

/// A symbolic address, identified by number. Its address is the place of
/// the [Statement::Bind] for it or the address of its [Symbol].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Label(pub u32);
/// A label whose value is supplied by the linker instead of a Bind statement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Symbol {
    /// The label this symbol defines. No Bind statement may also define it.
    pub label: Label,
    /// The label's absolute address, used as given.
    pub address: u64,
}

/// Controls the changes allowed for an out-of-range direct branch.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum BranchPolicy {
    /// Keep a selected short form. Reject displacement overflow.
    Exact,
    /// Permit a wider direct form of the same instruction.
    #[default]
    Widen,
    /// Also permit direct sequences for limited-range branches.
    Direct,
    /// Also permit indirect transfers through readable inline addresses.
    Indirect,
    /// As Widen, first trying the shortest equivalent direct form.
    Relax,
    /// As Direct, first trying the shortest equivalent direct form.
    RelaxDirect,
    /// As Indirect, first trying the shortest equivalent direct form.
    RelaxIndirect,
    /// A64 only. Permit indirect veneers which overwrite X16 on the taken
    /// path. The caller guarantees that all indirect destinations are valid.
    A64VeneerIp0,
    /// As A64VeneerIp0, authorizing X17 instead of X16.
    A64VeneerIp1,
    /// As A64VeneerIp0, requiring an explicit compatible BTI instruction
    /// at every generated indirect destination inside the supplied layout.
    A64BtiIp0,
    /// As A64BtiIp0, authorizing X17 instead of X16.
    A64BtiIp1,
}
impl BranchPolicy {
    /// Architectural register authorized for a taken A64 veneer.
    pub const fn a64_scratch(self) -> Option<u8> {
        match self {
            Self::A64VeneerIp0 | Self::A64BtiIp0 => Some(16),
            Self::A64VeneerIp1 | Self::A64BtiIp1 => Some(17),
            _ => None,
        }
    }

    fn relax(self) -> bool {
        matches!(self, Self::Relax | Self::RelaxDirect | Self::RelaxIndirect)
    }
    fn expansion_policy(self) -> Self {
        match self {
            Self::Relax => Self::Widen,
            Self::RelaxDirect => Self::Direct,
            Self::RelaxIndirect => Self::Indirect,
            _ => self,
        }
    }
}
/// Settings for [layout_with]. The default widens branches and imports no
/// symbols.
#[derive(Clone, Copy, Debug, Default)]
pub struct Options<'a> {
    /// The changes layout may make to a direct branch that is out of range.
    pub branches: BranchPolicy,
    /// Labels with external addresses. Layout rejects a label that appears
    /// twice with `Overlap`.
    pub symbols: &'a [Symbol],
}
/// The sequence that layout emits in place of an instruction whose own
/// forms cannot reach its target, as recorded in [Mapping::expansion].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum Expansion {
    /// No expansion. The instruction is emitted in its own form.
    #[default]
    None,
    /// Original predicate, direct skip on fallthrough and direct transfer.
    CountedDirect,
    /// As CountedDirect, with an indirect transfer through an inline address.
    CountedIndirect,
    /// An indirect jump through an inline address.
    JumpIndirect,
    /// An indirect call through an inline address. The return address is a
    /// direct skip over the inline address.
    CallIndirect,
    /// An inverted conditional skip followed by an indirect jump through an
    /// inline address.
    ConditionalIndirect,
    /// An inverted conditional skip followed by a direct, unconditional branch.
    ConditionalDirect,
    /// A64 optional guard, ADRP and ADD into X16, then BR or BLR.
    A64PageIp0,
    /// As A64PageIp0 with X17.
    A64PageIp1,
    /// A64 optional guard, MOVZ and three MOVKs into X16, then BR or BLR.
    A64WideIp0,
    /// As A64WideIp0 with X17.
    A64WideIp1,
}
impl Expansion {
    /// Architectural register actually overwritten on a taken A64 veneer.
    pub const fn a64_scratch(self) -> Option<u8> {
        match self {
            Self::A64PageIp0 | Self::A64WideIp0 => Some(16),
            Self::A64PageIp1 | Self::A64WideIp1 => Some(17),
            _ => None,
        }
    }
}
/// One item of a [Block]. Each statement owns one map entry, and failures
/// name it by its flat index across all blocks.
#[derive(Clone, Copy, Debug)]
pub enum Statement<'a> {
    /// An instruction. With nonempty `bytes` it is a source instruction: its
    /// mapping records the original span, a control target at a moved
    /// instruction start follows that instruction, and a control target
    /// inside a moved instruction fails with `Context`. The engine decides
    /// which data addresses follow, as [Engine::follows_data] and
    /// [Engine::moved_address] describe. A constructed instruction keeps
    /// its operands.
    Instruction(Instruction<'a>),
    /// An instruction whose operand at the given index takes the address of
    /// the label: a direct target, a PC-relative memory target or another
    /// absolute address that [Engine::bind_address] stores. Other operands
    /// keep their values, even for a source instruction.
    Reference(Instruction<'a>, usize, Label),
    /// Defines the label at the address of the next byte. Emits nothing.
    Bind(Label),
    /// Raw bytes, emitted unchanged.
    Data(&'a [u8]),
    /// Padding up to the next output address that is a multiple of
    /// `alignment`.
    Align {
        /// The alignment in bytes. Layout rejects a value that is not a
        /// power of two with `Alignment`.
        alignment: u32,
        /// The value of every padding byte.
        fill: u8,
    },
}
impl<'a> Statement<'a> {
    /// The instruction of an Instruction or Reference statement, or `None`
    /// for other statements.
    pub fn instruction(self) -> Option<Instruction<'a>> {
        match self {
            Self::Instruction(i) | Self::Reference(i, ..) => Some(i),
            _ => None,
        }
    }
}
/// The instruction of a statement, without copying it.
fn stored<'s, 'a>(s: &'s Statement<'a>) -> Option<&'s Instruction<'a>> {
    match s {
        Statement::Instruction(i) | Statement::Reference(i, ..) => Some(i),
        _ => None,
    }
}
/// Statements placed contiguously from one output address. Layout packs
/// the blocks of one call into the output in slice order.
#[derive(Clone, Copy)]
pub struct Block<'a> {
    /// Output address of the first statement.
    pub base: u64,
    /// The statements, in output order.
    pub statements: &'a [Statement<'a>],
}
/// The placement of one statement. Layout fills one entry per statement in
/// flat statement order, so a flat index selects a statement's entry.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Mapping {
    /// Index of the statement's block in the slice of blocks.
    pub block: usize,
    /// Index of the statement within its block.
    pub index: usize,
    /// Output address of the statement's first byte: the block base plus
    /// the lengths of the statements before it in its block. Not reduced to
    /// a narrow address space.
    pub ip: u64,
    /// Byte offset of the statement in the packed output.
    pub offset: usize,
    /// Number of output bytes. Zero for a Bind and for an Align that needs
    /// no padding.
    pub len: usize,
    /// The original address and byte length of an instruction with source
    /// bytes. `None` for constructed instructions and other statements.
    pub source: Option<(u64, usize)>,
    /// The label that a Bind statement defines. `None` for other statements.
    pub label: Option<Label>,
    /// Whether layout replaced the instruction with the wider form of
    /// [Engine::promote], or of [Engine::promote_relaxed] under a relaxing
    /// policy. An expansion can follow a widening.
    pub widened: bool,
    /// The sequence emitted in place of the instruction, if any.
    pub expansion: Expansion,
    /// Zero for standalone instructions. Groups include the leader at index 0.
    pub group_len: u8,
    /// Position within the statement's group. Zero for the leader and for
    /// standalone statements.
    pub group_index: u8,
}
/// A layout error and the statement it concerns.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Failure {
    /// Flat index of the statement, counting every statement of every block
    /// in order, including labels, data and alignment. Layout reports the
    /// statement count for a short output, and zero for errors that concern
    /// the whole layout: a statement count overflow, a short map, a
    /// duplicate symbol, or sizes that do not settle.
    pub statement: usize,
    /// The error.
    pub reason: Error,
}
impl core::fmt::Display for Failure {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{} at statement {}", self.reason, self.statement)
    }
}
impl core::error::Error for Failure {}
/// The result of a layout operation, with [Failure] as the error.
pub type Outcome<T> = core::result::Result<T, Failure>;
fn problem(statement: usize, reason: Error) -> Failure {
    Failure { statement, reason }
}
/// The target-specific encoder that [layout_with] drives to size, widen,
/// expand and emit each instruction. Only [Engine::encode] and
/// [Engine::promote] are required. The other defaults shorten nothing,
/// expand nothing, form no groups and accept every move.
pub trait Engine {
    /// Encode `i` at output address `ip` into `output` and return the number
    /// of bytes written. With an empty `output`, report `Capacity` with the
    /// exact, nonzero length instead, which layout uses to size the
    /// statement. `Range`, or `Alignment` where [Engine::widens_alignment]
    /// allows, lets layout widen or expand the statement. `map` is the
    /// placement of the current pass.
    fn encode(
        &self,
        i: &Instruction<'_>,
        ip: u64,
        output: &mut [u8],
        map: &[Mapping],
    ) -> Result<usize>;
    /// Choose a shorter equivalent form before the first sizing pass.
    /// Must be deterministic and reversible by `promote_relaxed`.
    fn shorten(&self, _i: &mut Instruction<'_>) -> bool {
        false
    }
    /// Replace `i` with a wider form of the same instruction, such as a
    /// longer displacement, and return whether one exists. Layout asks when
    /// a statement that is neither widened nor expanded reports `Range`, or
    /// `Alignment` where [Engine::widens_alignment] allows, except under
    /// [BranchPolicy::Exact]. Relaxing policies ask [Engine::promote_relaxed]
    /// instead. Layout then applies the edit again to the stored statement
    /// in later passes, so the edit must be deterministic.
    fn promote(&self, i: &mut Instruction<'_>) -> bool;
    /// Additional reach alternatives permitted only in relaxing layouts.
    fn promote_relaxed(&self, i: &mut Instruction<'_>) -> bool {
        self.promote(i)
    }
    /// True for a short address form whose wider encoding can represent
    /// a less aligned data target. Control-flow alignment remains mandatory.
    fn widens_alignment(&self, _i: &Instruction<'_>) -> bool {
        false
    }
    /// The next expansion for `i`, which fails as [Engine::promote]
    /// describes and is already widened or expanded or cannot be widened.
    /// `previous` is its current expansion. `policy` is the layout's policy
    /// with each relaxing variant replaced by the policy it relaxes. Return
    /// `None` when no further expansion is permitted.
    fn expansion(
        &self,
        _i: &Instruction<'_>,
        _previous: Expansion,
        _policy: BranchPolicy,
    ) -> Option<Expansion> {
        None
    }
    /// Encode `i` as the sequence `kind` at output address `ip` into `out`
    /// and return the number of bytes written. As for [Engine::encode], an
    /// empty `out` reports `Capacity` with the exact length. The default
    /// reports `Unsupported`.
    fn expand(
        &self,
        _i: &Instruction<'_>,
        _ip: u64,
        _kind: Expansion,
        _out: &mut [u8],
    ) -> Result<usize> {
        Err(Error::Unsupported)
    }
    /// Estimate the encoded width with a nearby placeholder for a pending label.
    fn initial_size(&self, i: &Instruction<'_>) -> Option<usize> {
        usize::try_from(i.advance).ok()
    }
    /// Check that a standalone instruction with source bytes can be placed
    /// at a new address, and report an error such as `Context` for one that
    /// cannot move. Layout can ask several times for one statement, whether
    /// or not its address changes, and never asks for group members.
    fn moving(&self, _i: &Instruction<'_>) -> Result<()> {
        Ok(())
    }
    /// Validate dependencies across the stabilized output regions. Called
    /// before capacity checks or writes, including for a sizing-only pass.
    fn validate_layout(
        &self,
        _blocks: &[Block<'_>],
        _map: &[Mapping],
        _options: Options<'_>,
    ) -> Outcome<()> {
        Ok(())
    }
    /// Classify Target operands after edits. Derived flow metadata can be stale.
    fn control_target(&self, i: &Instruction<'_>) -> bool {
        matches!(i.flow, Flow::Branch | Flow::Conditional | Flow::Call)
    }
    /// Whether the PC-relative memory targets of a moved instruction follow
    /// moved code: a target at a moved instruction start follows that
    /// instruction and any other target stays, including one inside a
    /// moved instruction. False keeps every PC-relative data target.
    fn follows_data(&self, _i: &Instruction<'_>) -> bool {
        false
    }
    /// The absolute data address in memory operand `operand` of a moved
    /// instruction, when relocation redirects it as [Engine::follows_data]
    /// describes for PC-relative targets. `None` keeps the operand as it
    /// is. Layout asks only about memory without base, index or
    /// PC-relative target.
    fn moved_address(&self, _i: &Instruction<'_>, _operand: usize) -> Option<u64> {
        None
    }
    /// Store `address` in an operand that holds an absolute address but is
    /// neither a direct target nor PC-relative memory, such as an absolute
    /// memory address, an immediate or a far pointer offset. Report
    /// `Operand` for an operand that cannot hold one and `Range` for an
    /// address its field cannot represent.
    fn bind_address(&self, _i: &mut Instruction<'_>, _operand: usize, _address: u64) -> Result<()> {
        Err(Error::Operand)
    }
    /// True when neither the encoding of `i` nor its success can depend on
    /// its address or on other statements. After a pass in which every
    /// statement encoded, layout keeps the size of such an instruction
    /// without encoding it again until the final emission.
    fn position_independent(&self, _i: &Instruction<'_>) -> bool {
        false
    }
    /// Return zero for standalone instructions, or the number of fixed-width
    /// members (including the leader) that must be emitted together.
    fn group_len(&self, _i: &Instruction<'_>, _tail: &[Statement<'_>]) -> Result<usize> {
        Ok(0)
    }
    /// False when `group_len` returns zero for every statement of the
    /// current layout. Layout then does not ask for each instruction.
    fn implicit_groups(&self) -> bool {
        true
    }
    /// Encode a whole group, leader first, at the leader's output address
    /// `ip` into `out` and return the number of bytes written. Members keep
    /// their initial sizes, so the width must equal their sum, and an empty
    /// `out` reports `Capacity` with that width. Layout reports any other
    /// width as `Context`. Called by the default [Engine::encode_group_at].
    /// The default reports `Context`.
    fn encode_group(&self, _group: &[Instruction<'_>], _ip: u64, _out: &mut [u8]) -> Result<usize> {
        Err(Error::Context)
    }
    /// Request extra groups by flat statement index and member count.
    /// The callback accepts only adjacent plain instructions in a single
    /// block which do not already belong to another group.
    fn explicit_groups(&self, _mark: &mut dyn FnMut(usize, usize) -> Outcome<()>) -> Outcome<()> {
        Ok(())
    }
    /// Resolve grouped references against this pass's tentative placement.
    /// Return the failing member's flat statement index on error.
    fn encode_group_at(
        &self,
        group: &[Instruction<'_>],
        statement: usize,
        map: &[Mapping],
        _symbols: &[Symbol],
        out: &mut [u8],
    ) -> Outcome<usize> {
        let head = map
            .get(statement)
            .ok_or(problem(statement, Error::Context))?;
        self.encode_group(group, head.ip, out)
            .map_err(|e| problem(statement, e))
    }
}
/// Remap only instruction starts. Reject a jump into the middle of moved code.
pub fn resolve(map: &[Mapping], target: u64) -> Result<u64> {
    resolve_in(map, target, None)
}

/// The source address of the first entry at or after `k` that has one.
fn source_from(map: &[Mapping], k: usize, end: usize) -> Option<(usize, u64)> {
    (k..end).find_map(|j| map[j].source.map(|(ip, _)| (j, ip)))
}

/// The last entry whose source starts at or below `target`, for sources in
/// increasing map order. Probe outward from `hint` in growing steps, as
/// branch targets usually lie near the branch, then search the bracket.
fn floor(map: &[Mapping], target: u64, hint: usize) -> Option<usize> {
    // Every sourced entry below lo starts at or below target, every one at
    // or above hi starts above it, and best is the last such entry below lo.
    let (mut lo, mut hi, mut best) = (0, map.len(), None);
    let h = hint.min(map.len());
    match source_from(map, h, map.len()) {
        Some((k, ip)) if ip <= target => {
            (lo, best) = (k + 1, Some(k));
            let mut step = 1;
            while let Some(p) = lo.checked_add(step - 1).filter(|&p| p < hi) {
                match source_from(map, p, hi) {
                    None => break,
                    Some((j, ip)) if ip <= target => (lo, best) = (j + 1, Some(j)),
                    Some(_) => {
                        hi = p;
                        break;
                    }
                }
                step *= 2;
            }
        }
        // The entries from h are all above target or have no source.
        _ => {
            hi = h;
            let mut step = 1;
            while let Some(p) = hi.checked_sub(step) {
                match source_from(map, p, hi) {
                    Some((j, ip)) if ip <= target => {
                        (lo, best) = (j + 1, Some(j));
                        break;
                    }
                    _ => hi = p,
                }
                step *= 2;
            }
        }
    }
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let Some((k, old)) = source_from(map, mid, hi) else {
            hi = mid;
            continue;
        };
        if old <= target {
            best = Some(k);
            lo = k + 1;
        } else {
            hi = mid;
        }
    }
    best
}

/// As [resolve]. With `sorted`, the caller guarantees that source spans
/// appear in map order with increasing, disjoint addresses, which permits
/// a search near the given hint. Entries without a source are skipped.
fn resolve_in(map: &[Mapping], target: u64, sorted: Option<usize>) -> Result<u64> {
    search::<_, true>(map, target, sorted, target, |_, point| point.ip)
}

/// The search of [resolve_in]: `found` maps the entry whose source starts
/// at `target`, and `outside` is the result when no source contains it.
/// A `STRICT` search reports a target inside a moved instruction, or at a
/// group member after the first, with `Context`, as a control transfer
/// there cannot be preserved. Otherwise such a target is left outside, as
/// data that stays at its old address. Inlined so that each use keeps the
/// shape of a direct search.
#[inline(always)]
fn search<T, const STRICT: bool>(
    map: &[Mapping],
    target: u64,
    sorted: Option<usize>,
    outside: T,
    found: impl Fn(usize, &Mapping) -> T,
) -> Result<T> {
    let inside = |outside| {
        if STRICT {
            Err(Error::Context)
        } else {
            Ok(outside)
        }
    };
    if let Some(hint) = sorted {
        let Some(k) = floor(map, target, hint) else {
            return Ok(outside);
        };
        let point = map[k];
        let (old, len) = point.source.unwrap_or_default();
        if target == old {
            return if point.group_index != 0 {
                inside(outside)
            } else {
                Ok(found(k, &point))
            };
        }
        return if target - old < len as u64 {
            inside(outside)
        } else {
            Ok(outside)
        };
    }
    for (k, point) in map.iter().enumerate() {
        if let Some((old, len)) = point.source {
            if target == old {
                if point.group_index != 0 {
                    return inside(outside);
                }
                return Ok(found(k, point));
            }
            if target > old && target - old < len as u64 {
                return inside(outside);
            }
        }
    }
    Ok(outside)
}

/// The address of entry `k` in an address space of `mask + 1` bytes. A
/// block that starts inside that space and runs past its end wraps, so an
/// entry after the end lies at its low address. A block lifted above the
/// space keeps linear addresses. Blocks appear in map order.
fn wrapped(map: &[Mapping], k: usize, mask: u64) -> u64 {
    let ip = map[k].ip;
    if ip <= mask {
        return ip;
    }
    let first = map.partition_point(|e| e.block < map[k].block);
    if map[first].ip <= mask { ip & mask } else { ip }
}

/// The address a reference binds: a label's place, reduced for a wrapping
/// block as in [wrapped], or an imported symbol's address as given.
fn label_address(map: &[Mapping], symbols: &[Symbol], label: Label, mask: u64) -> Result<u64> {
    match map.iter().position(|e| e.label == Some(label)) {
        Some(k) => Ok(wrapped(map, k, mask)),
        None => symbols
            .iter()
            .find(|s| s.label == label)
            .map(|s| s.address)
            .ok_or(Error::Unbound),
    }
}

/// The new address of a control target that relocation redirects.
fn moved(map: &[Mapping], target: u64, sorted: Option<usize>, mask: u64) -> Result<u64> {
    let new = resolve_in(map, target, sorted)?;
    if new <= mask {
        return Ok(new);
    }
    beyond::<true>(map, target, sorted, mask)
}

/// The new address of a data address that relocation redirects: the moved
/// place of the instruction starting there, or the address itself. Out of
/// line, so that the branch path of [prepare_in] stays small.
#[inline(never)]
fn moved_data(map: &[Mapping], target: u64, sorted: Option<usize>, mask: u64) -> Result<u64> {
    let new = search::<_, false>(map, target, sorted, target, |_, point| point.ip)?;
    if new <= mask {
        return Ok(new);
    }
    beyond::<false>(map, target, sorted, mask)
}

/// As [moved] for a narrow layout whose new address lies past the end of
/// its address space: wrapped or lifted, as [wrapped] decides.
#[cold]
#[inline(never)]
fn beyond<const STRICT: bool>(
    map: &[Mapping],
    target: u64,
    sorted: Option<usize>,
    mask: u64,
) -> Result<u64> {
    search::<_, STRICT>(map, target, sorted, target, |k, _| wrapped(map, k, mask))
}

/// Whether the engine redirects an absolute data address of moved `i`.
#[inline(never)]
fn follows_address(engine: &impl Engine, i: &Instruction<'_>) -> bool {
    (0..i.operands.len())
        .any(|k| absolute_memory(&i.operands[k]) && engine.moved_address(i, k).is_some())
}

/// A memory operand without base, index or PC-relative target, which names
/// its address in the displacement. Only such an operand can hold an
/// absolute data address that relocation redirects.
fn absolute_memory(op: &Operand<'_>) -> bool {
    matches!(
        op,
        Operand::Mem(Memory {
            base: 0,
            index: 0,
            target: None,
            ..
        })
    )
}
fn promote(engine: &impl Engine, i: &mut Instruction<'_>, policy: BranchPolicy) -> bool {
    if policy.relax() {
        engine.promote_relaxed(i)
    } else {
        engine.promote(i)
    }
}

/// Look up a label in a placement with unique definitions and imports.
pub fn lookup_label(map: &[Mapping], symbols: &[Symbol], label: Label) -> Result<u64> {
    map.iter()
        .find(|e| e.label == Some(label))
        .map(|e| e.ip)
        .or_else(|| symbols.iter().find(|s| s.label == label).map(|s| s.address))
        .ok_or(Error::Unbound)
}

/// Apply promotion and the ordinary single-statement bindings for a pass.
/// The caller supplies the corresponding statement, its mapping and full map.
pub fn prepare<'a>(
    engine: &impl Engine,
    s: Statement<'a>,
    m: Mapping,
    map: &[Mapping],
    options: Options<'_>,
) -> Result<Instruction<'a>> {
    prepare_in(engine, s, m, map, options, None, true)
}

/// As [prepare], with the sorted-source guarantee and search hint of [resolve_in].
/// Without `redirects` the caller knows that the engine redirects no
/// absolute data address of a moved `s`.
fn prepare_in<'a>(
    engine: &impl Engine,
    s: Statement<'a>,
    m: Mapping,
    map: &[Mapping],
    options: Options<'_>,
    sorted: Option<usize>,
    redirects: bool,
) -> Result<Instruction<'a>> {
    let mut i = s.instruction().ok_or(Error::Invalid)?;
    prepare_edit(engine, &s, &mut i, m, map, options, sorted, redirects)?;
    Ok(i)
}

/// [prepare_in] on `i`, a copy of the instruction of `s`, in place. The
/// passes edit one scratch copy, so the 300-byte record is not moved again
/// through results and wrappers.
#[allow(clippy::too_many_arguments)]
fn prepare_edit<'a>(
    engine: &impl Engine,
    s: &Statement<'a>,
    i: &mut Instruction<'a>,
    m: Mapping,
    map: &[Mapping],
    options: Options<'_>,
    sorted: Option<usize>,
    redirects: bool,
) -> Result<()> {
    if m.source.is_some() && m.group_len == 0 {
        engine.moving(i)?;
    }
    if options.branches.relax() && m.group_len == 0 {
        engine.shorten(i);
    }
    if m.widened && !promote(engine, i, options.branches) {
        return Err(Error::Range);
    }
    // A narrow address space wraps. Its labels and moved targets take the
    // address after the wrap, as a branch's own IP arithmetic does.
    let mask = i.profile.next_ip(u64::MAX, 0);
    if let &Statement::Reference(_, index, label) = s {
        let address = label_address(map, options.symbols, label, mask)?;
        let slot = i.operands.get_mut(index).ok_or(Error::Operand)?;
        match slot {
            Operand::Target(t) => *t = address,
            Operand::Mem(mem) if mem.target.is_some() => mem.target = Some(address),
            _ => engine.bind_address(i, index, address)?,
        }
    } else if m.source.is_some() {
        // An address materialized by ADR(P) or a PC-relative data load can
        // coincide with moved code by accident. Only explicit labels may
        // redirect that data, unless the engine lets PC-relative targets or
        // absolute data addresses follow moved instruction starts.
        let control = engine.control_target(i);
        let data = engine.follows_data(i);
        for operand in &mut i.operands {
            match operand {
                Operand::Target(target) if control => *target = moved(map, *target, sorted, mask)?,
                Operand::Mem(Memory {
                    target: Some(target),
                    ..
                }) if data => *target = moved_data(map, *target, sorted, mask)?,
                _ => (),
            }
        }
        if redirects {
            follow_addresses(engine, i, map, sorted, mask)?
        }
    }
    Ok(())
}

/// Redirect the absolute data addresses of a moved instruction that the
/// engine names. Rare, so kept out of the common path.
#[inline(never)]
fn follow_addresses(
    engine: &impl Engine,
    i: &mut Instruction<'_>,
    map: &[Mapping],
    sorted: Option<usize>,
    mask: u64,
) -> Result<()> {
    for k in 0..i.operands.len() {
        if !absolute_memory(&i.operands[k]) {
            continue;
        }
        if let Some(address) = engine.moved_address(i, k) {
            let new = moved_data(map, address, sorted, mask)?;
            if new != address {
                engine.bind_address(i, k, new)?
            }
        }
    }
    Ok(())
}

/// [prepare_edit] on a copy of the instruction of `s` in `scratch`, which
/// the passes reuse for every edited statement.
#[allow(clippy::too_many_arguments)]
fn edited<'r, 'a>(
    engine: &impl Engine,
    s: &Statement<'a>,
    stored: &Instruction<'a>,
    scratch: &'r mut Option<Instruction<'a>>,
    m: Mapping,
    map: &[Mapping],
    options: Options<'_>,
    sorted: Option<usize>,
    redirects: bool,
) -> Result<&'r Instruction<'a>> {
    let i = scratch.insert(*stored);
    prepare_edit(engine, s, i, m, map, options, sorted, redirects)?;
    Ok(i)
}

/// As [prepare_in], without copying an instruction the pass leaves
/// unchanged: the stored instruction, or the edited copy in `scratch`.
/// With `redirects`, a moved statement with an absolute data address the
/// engine redirects is edited too. The check stays out of [prepared],
/// which every statement of every pass calls.
#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn prepared_with<'r, 'a>(
    engine: &impl Engine,
    s: &'r Statement<'a>,
    scratch: &'r mut Option<Instruction<'a>>,
    m: Mapping,
    map: &[Mapping],
    options: Options<'_>,
    sorted: Option<usize>,
    redirects: bool,
) -> Result<&'r Instruction<'a>> {
    if redirects
        && m.source.is_some()
        && let Statement::Instruction(i) = s
        && follows_address(engine, i)
    {
        return edited(engine, s, i, scratch, m, map, options, sorted, true);
    }
    prepared(engine, s, scratch, m, map, options, sorted)
}

/// As [prepare_in] for a statement whose absolute data addresses do not move.
fn prepared<'r, 'a>(
    engine: &impl Engine,
    s: &'r Statement<'a>,
    scratch: &'r mut Option<Instruction<'a>>,
    m: Mapping,
    map: &[Mapping],
    options: Options<'_>,
    sorted: Option<usize>,
) -> Result<&'r Instruction<'a>> {
    let stored = match s {
        Statement::Instruction(i) => i,
        Statement::Reference(i, ..) => {
            return edited(engine, s, i, scratch, m, map, options, sorted, false);
        }
        _ => return Err(Error::Invalid),
    };
    if options.branches.relax() && m.group_len == 0
        || m.widened
        || m.source.is_some()
            && stored.operands.iter().any(|op| {
                matches!(
                    op,
                    Operand::Target(_)
                        | Operand::Mem(Memory {
                            target: Some(_),
                            ..
                        })
                )
            })
            // Without a moving operand of the kind found, prepare_in only
            // copies the instruction.
            && (engine.control_target(stored) || engine.follows_data(stored))
    {
        return edited(engine, s, stored, scratch, m, map, options, sorted, false);
    }
    if m.source.is_some() && m.group_len == 0 {
        engine.moving(stored)?;
    }
    Ok(stored)
}

fn overlaps(a: u64, alen: usize, b: u64, blen: usize) -> bool {
    alen != 0
        && blen != 0
        && if a <= b {
            b - a < alen as u64
        } else {
            a - b < blen as u64
        }
}
fn address_mask(s: &Statement<'_>) -> Option<u64> {
    match s {
        Statement::Instruction(i) | Statement::Reference(i, ..) => {
            Some(i.profile.next_ip(u64::MAX, 0))
        }
        _ => None,
    }
}

// Keep map addresses linear, including explicitly lifted x86 origins. When
// a block starts inside a narrow address space, account for the low bytes
// it also occupies after wrap. Data and padding inherit an unambiguous width
// from their block. Unprofiled bytes always participate in the linear check.
fn wrapped_outputs<'a>(
    blocks: &'a [Block<'_>],
    map: &'a [Mapping],
) -> impl Iterator<Item = (usize, u64, usize)> + 'a {
    let mut at = 0;
    blocks.iter().flat_map(move |b| {
        let first = at;
        at += b.statements.len();
        let mut masks = b.statements.iter().filter_map(address_mask);
        let common = masks.next().filter(|m| masks.all(|other| other == *m));
        map[first..at].iter().filter_map(move |m| {
            let mask = address_mask(&b.statements[m.index]).or(common)?;
            if b.base > mask || m.len == 0 {
                return None;
            }
            // layout_with already checked the linear end for u64 overflow.
            let last = m.ip + m.len as u64 - 1;
            if last <= mask {
                return None;
            }
            let lo = m.ip.saturating_sub(mask + 1);
            Some((first + m.index, lo, (last - mask - lo) as usize))
        })
    })
}

fn items<'s, 'a>(blocks: &'s [Block<'a>]) -> impl Iterator<Item = (usize, &'s Statement<'a>)> {
    blocks.iter().flat_map(|b| b.statements.iter()).enumerate()
}
/// No bytes are emitted until all constraints and output capacity are checked.
/// The engine must return Capacity(exact_length) for valid requests with empty output.
pub fn layout(
    engine: &impl Engine,
    blocks: &[Block<'_>],
    map: &mut [Mapping],
    out: &mut [u8],
) -> Outcome<usize> {
    layout_with(engine, blocks, map, out, Options::default())
}

fn emit_statement(
    engine: &impl Engine,
    i: &Instruction<'_>,
    point: Mapping,
    map: &[Mapping],
    out: &mut [u8],
) -> Result<usize> {
    if point.expansion == Expansion::None {
        engine.encode(i, point.ip, out, map)
    } else {
        engine.expand(i, point.ip, point.expansion, out)
    }
}

const MAX_GROUP: usize = 5;

fn mark_groups(engine: &impl Engine, blocks: &[Block<'_>], map: &mut [Mapping]) -> Outcome<bool> {
    let implicit = engine.implicit_groups();
    let mut start = 0;
    for (block, b) in blocks.iter().enumerate() {
        for (index, s) in b.statements.iter().enumerate() {
            let n = start + index;
            map[n].block = block;
            map[n].index = index;
            if !implicit || map[n].group_index != 0 {
                continue;
            }
            let Some(i) = stored(s) else { continue };
            let len = engine
                .group_len(i, &b.statements[index + 1..])
                .map_err(|e| problem(n, e))?;
            if len == 0 {
                continue;
            }
            if !(2..=MAX_GROUP).contains(&len) || len > b.statements.len() - index {
                return Err(problem(n, Error::Context));
            }
            for (j, m) in map[n..n + len].iter_mut().enumerate() {
                if stored(&b.statements[index + j]).is_none() {
                    return Err(problem(n + j, Error::Context));
                }
                m.group_len = len as u8;
                m.group_index = j as u8;
            }
        }
        start += b.statements.len();
    }
    let mut explicit = false;
    engine.explicit_groups(&mut |n, len| {
        explicit = true;
        if !(2..=MAX_GROUP).contains(&len) {
            return Err(problem(n, Error::Context));
        }
        let members = map
            .get_mut(n..)
            .and_then(|tail| tail.get_mut(..len))
            .ok_or(problem(n, Error::Context))?;
        let block = members[0].block;
        for (j, m) in members.iter().enumerate() {
            if m.group_len != 0 {
                return Err(problem(n + j, Error::Overlap));
            }
            if m.block != block
                || !matches!(blocks[block].statements[m.index], Statement::Instruction(_))
            {
                return Err(problem(n + j, Error::Context));
            }
        }
        for (j, m) in members.iter_mut().enumerate() {
            m.group_len = len as u8;
            m.group_index = j as u8;
        }
        Ok(())
    })?;
    Ok(explicit)
}

fn emit_group(
    engine: &impl Engine,
    blocks: &[Block<'_>],
    n: usize,
    map: &[Mapping],
    options: Options<'_>,
    sorted: bool,
    out: &mut [u8],
) -> Outcome<usize> {
    let head = map[n];
    let len = usize::from(head.group_len);
    let statements = &blocks[head.block].statements[head.index..head.index + len];
    let mut group = [statements[0]
        .instruction()
        .ok_or(problem(n, Error::Context))?; MAX_GROUP];
    for (j, s) in statements.iter().enumerate() {
        group[j] = prepare_in(
            engine,
            *s,
            map[n + j],
            map,
            options,
            sorted.then_some(n + j),
            true,
        )
        .map_err(|e| problem(n + j, e))?;
    }
    let end = map[n + len - 1];
    let width = end.offset + end.len - head.offset;
    let writing = !out.is_empty();
    let dest = if writing {
        &mut out[head.offset..head.offset + width]
    } else {
        out
    };
    match engine.encode_group_at(&group[..len], n, map, options.symbols, dest) {
        Ok(w) if writing && w == width => Ok(w),
        Err(Failure {
            reason: Error::Capacity(w),
            ..
        }) if !writing && w == width => Ok(w),
        Ok(_)
        | Err(Failure {
            reason: Error::Capacity(_),
            ..
        }) => Err(problem(n, Error::Context)),
        Err(failure) => Err(failure),
    }
}

/// As [layout], with the branch policy and external symbols of `options`.
/// Places the statements of `blocks` in order, fills one entry of `map` per
/// statement and writes the packed bytes to the start of `out`, returning
/// their number. A short map fails with `Scratch` and a short output with
/// `Capacity`, each holding the required count. After `Capacity` the map
/// holds the final placement. A layout whose sizes do not settle within
/// the pass limit fails with `Range`.
pub fn layout_with(
    engine: &impl Engine,
    blocks: &[Block<'_>],
    map: &mut [Mapping],
    out: &mut [u8],
    options: Options<'_>,
) -> Outcome<usize> {
    let count = blocks
        .iter()
        .try_fold(0usize, |n, b| n.checked_add(b.statements.len()))
        .ok_or(problem(0, Error::Overflow))?;
    let map = map
        .get_mut(..count)
        .ok_or(problem(0, Error::Scratch(count)))?;
    for (n, s) in options.symbols.iter().enumerate() {
        if options.symbols[..n].iter().any(|e| e.label == s.label) {
            return Err(problem(0, Error::Overlap));
        }
    }
    let mut wrapped = None;
    // Whether an instruction has a narrower address space than 64 bits.
    // Otherwise no output can wrap and the final wrap check finds nothing.
    let mut narrow = false;
    // Whether any statement aligns. Otherwise placement reads only the map.
    let mut aligned = false;
    // Decoded streams list their sources in increasing, disjoint order.
    // While that holds, a new source cannot overlap any earlier one, and
    // target resolution can use a binary search.
    let mut sorted = true;
    let mut source_end = 0u64;
    // Whether a moved statement has an absolute data address the engine
    // redirects. Otherwise passes look for control targets only.
    let mut redirects = false;
    // A loop per block: the flattened iterator of `items` was not
    // inlined and cost a call per statement and pass.
    let mut next = 0;
    for b in blocks {
        for s in b.statements {
            let n = next;
            next += 1;
            let mut m = Mapping::default();
            match s {
                &Statement::Bind(label) => {
                    if map[..n].iter().any(|e| e.label == Some(label))
                        || options.symbols.iter().any(|e| e.label == label)
                    {
                        return Err(problem(n, Error::Overlap));
                    }
                    m.label = Some(label)
                }
                Statement::Align { alignment, .. } if !alignment.is_power_of_two() => {
                    return Err(problem(n, Error::Alignment));
                }
                Statement::Align { .. } => aligned = true,
                Statement::Data(bytes) => m.len = bytes.len(),
                Statement::Instruction(i) | Statement::Reference(i, ..) => {
                    narrow |= address_mask(s) != Some(u64::MAX);
                    // Only a relaxing layout estimates from a shortened copy.
                    let mut initial = None;
                    let mut shortened = false;
                    if options.branches.relax() {
                        let mut short = *i;
                        shortened = engine.shorten(&mut short);
                        initial = Some(short);
                    }
                    let estimate = shortened || i.bytes.is_empty();
                    if estimate {
                        m.len = engine
                            .initial_size(initial.as_ref().unwrap_or(i))
                            .ok_or(problem(n, Error::Overflow))?;
                    }
                    if !i.bytes.is_empty() {
                        let original = i.bytes.len();
                        if !estimate {
                            m.len = original;
                        }
                        i.ip.checked_add(original as u64)
                            .ok_or(problem(n, Error::Overflow))?;
                        // A narrower source cursor can wrap inside an instruction.
                        // Record the low tail [0, end) missing from the linear map.
                        let end = i.profile.next_ip(i.ip, original as u64);
                        if end != 0 && end < i.ip && i.profile.next_ip(i.ip, 0) == i.ip {
                            if wrapped.is_some() {
                                return Err(problem(n, Error::Overlap));
                            }
                            wrapped = Some((n, end));
                        }
                        let after = i.ip >= source_end;
                        if !(sorted && after)
                            && map[..n].iter().any(|e| {
                                e.source
                                    .is_some_and(|(ip, len)| overlaps(i.ip, original, ip, len))
                            })
                        {
                            return Err(problem(n, Error::Overlap));
                        }
                        sorted &= after && original != 0;
                        source_end = source_end.max(i.ip + original as u64);
                        m.source = Some((i.ip, original));
                        // Branch-free: most decoded statements have no such operand.
                        if i.operands
                            .iter()
                            .fold(false, |a, op| a | absolute_memory(op))
                        {
                            redirects |= matches!(s, Statement::Instruction(_))
                                && follows_address(engine, i);
                        }
                    }
                }
            }
            map[n] = m;
        }
    }
    if let Some((owner, end)) = wrapped {
        if let Some(n) = map
            .iter()
            .position(|m| m.source.is_some_and(|(ip, _)| ip < end))
        {
            return Err(problem(owner.max(n), Error::Overlap));
        }
        // As in prepare(), only implicit control targets must name an
        // instruction start. Data that names the low bytes stays there, and
        // explicit labels can legitimately name low addresses.
        for (n, s) in items(blocks) {
            if let Statement::Instruction(i) = s
                && map[n].source.is_some()
                && engine.control_target(i)
                && i.operands()
                    .iter()
                    .any(|op| matches!(op, Operand::Target(t) if *t < end))
            {
                return Err(problem(n, Error::Context));
            }
        }
    }
    let explicit_groups = mark_groups(engine, blocks, map)?;
    // Set after a pass in which every statement encoded. The size of a
    // position-independent instruction then stays as that pass found it.
    let mut settled = false;
    // A redirected absolute address can follow another statement, and
    // must then fit its field at that statement's final place.
    let reusable = |s: &Statement<'_>, m: Mapping| {
        matches!(s, Statement::Instruction(i) if engine.position_independent(i)
            && !(redirects && m.source.is_some() && follows_address(engine, i)))
            && m.expansion == Expansion::None
            && !m.widened
            && !options.branches.relax()
    };
    // A branch can widen once, then expand. Recompute sizes and alignment
    // before promotion so an unsettled preceding statement cannot force it.
    for _ in 0..count.saturating_mul(8).saturating_add(4) {
        let mut n = 0;
        let mut size = 0usize;
        for b in blocks {
            let mut ip = b.base;
            for s in b.statements {
                let m = &mut map[n];
                m.ip = ip;
                m.offset = size;
                if aligned && let Statement::Align { alignment, .. } = s {
                    m.len = (ip.wrapping_neg() & (*alignment as u64 - 1)) as usize;
                }
                ip = ip
                    .checked_add(m.len as u64)
                    .ok_or(problem(n, Error::Overflow))?;
                size = size.checked_add(m.len).ok_or(problem(n, Error::Overflow))?;
                n += 1;
            }
        }
        let mut changed = false;
        let mut pending = None;
        let mut candidate = None;
        let mut scratch = None;
        // A loop per block: the flattened iterator of `items` was not
        // inlined and cost a call per statement and pass.
        let mut next = 0;
        for b in blocks {
            for s in b.statements {
                let n = next;
                next += 1;
                if map[n].group_len != 0 {
                    if map[n].group_index == 0 {
                        match emit_group(engine, blocks, n, map, options, sorted, &mut []) {
                            Ok(_) => (),
                            // A signed addend on a forward label can underflow
                            // until an earlier branch reaches its final width.
                            Err(f)
                                if matches!(f.reason, Error::Range | Error::Alignment)
                                    || explicit_groups && f.reason == Error::Overflow =>
                            {
                                pending.get_or_insert(f);
                            }
                            Err(f) => return Err(f),
                        }
                    }
                    continue;
                }
                if stored(s).is_none() || settled && reusable(s, map[n]) {
                    continue;
                }
                let i = prepared_with(
                    engine,
                    s,
                    &mut scratch,
                    map[n],
                    map,
                    options,
                    sorted.then_some(n),
                    redirects,
                )
                .map_err(|e| problem(n, e))?;
                let len = match emit_statement(engine, i, map[n], map, &mut []) {
                    Err(Error::Capacity(len)) if len > 0 => len,
                    Err(reason @ (Error::Range | Error::Alignment)) => {
                        pending.get_or_insert(problem(n, reason));
                        if (reason == Error::Range || engine.widens_alignment(i))
                            && options.branches != BranchPolicy::Exact
                            && candidate.is_none()
                        {
                            let mut i = *i;
                            let mut point = map[n];
                            if !point.widened
                                && point.expansion == Expansion::None
                                && promote(engine, &mut i, options.branches)
                            {
                                point.widened = true;
                                candidate = Some((n, point));
                            } else if let Some(kind) = engine.expansion(
                                &i,
                                point.expansion,
                                options.branches.expansion_policy(),
                            ) {
                                point.expansion = kind;
                                candidate = Some((n, point));
                            }
                        }
                        continue;
                    }
                    Err(e) => return Err(problem(n, e)),
                    Ok(_) => return Err(problem(n, Error::Invalid)),
                };
                if len != map[n].len {
                    map[n].len = len;
                    changed = true
                }
            }
        }
        if changed {
            settled = pending.is_none();
            continue;
        }
        if let Some((n, point)) = candidate {
            map[n] = point;
            continue;
        }
        if let Some(e) = pending {
            return Err(e);
        }
        // Each block's entries are contiguous from its base, so entries of
        // two blocks overlap exactly when the nonempty block spans do. Only
        // then search for the first overlapping statement to report.
        let mut start = 0;
        let mut spans_overlap = false;
        for (k, b) in blocks.iter().enumerate() {
            let size_k: usize = map[start..start + b.statements.len()]
                .iter()
                .map(|m| m.len)
                .sum();
            let mut other_start = 0;
            for o in &blocks[..k] {
                let size_o: usize = map[other_start..other_start + o.statements.len()]
                    .iter()
                    .map(|m| m.len)
                    .sum();
                spans_overlap |= overlaps(b.base, size_k, o.base, size_o);
                other_start += o.statements.len();
            }
            start += b.statements.len();
        }
        if spans_overlap {
            for (n, m) in map.iter().enumerate() {
                if map[..n].iter().any(|other| {
                    other.block != m.block && overlaps(m.ip, m.len, other.ip, other.len)
                }) {
                    return Err(problem(n, Error::Overlap));
                }
            }
        }
        // Check the finalized widths, including promoted or expanded forms.
        // A single statement may be wider than its entire address space.
        let checked = if narrow { blocks } else { &[] };
        for (n, lo, len) in wrapped_outputs(checked, map) {
            if let Some(other) = map.iter().position(|m| overlaps(lo, len, m.ip, m.len)) {
                return Err(problem(n.max(other), Error::Overlap));
            }
            if wrapped_outputs(blocks, map)
                .take_while(|&(k, ..)| k < n)
                .any(|(_, addr, size)| overlaps(lo, len, addr, size))
            {
                return Err(problem(n, Error::Overlap));
            }
        }
        engine.validate_layout(blocks, map, options)?;
        if size > out.len() {
            return Err(problem(count, Error::Capacity(size)));
        }
        let mut scratch = None;
        // A loop per block: the flattened iterator of `items` was not
        // inlined and cost a call per statement and pass.
        let mut next = 0;
        for b in blocks {
            for s in b.statements {
                let n = next;
                next += 1;
                let m = map[n];
                if m.group_len != 0 {
                    if m.group_index == 0 {
                        emit_group(engine, blocks, n, map, options, sorted, out)?;
                    }
                    continue;
                }
                let dst = &mut out[m.offset..m.offset + m.len];
                match s {
                    Statement::Data(data) => dst.copy_from_slice(data),
                    Statement::Align { fill, .. } => dst.fill(*fill),
                    Statement::Bind(_) => (),
                    _ => {
                        let i = prepared_with(
                            engine,
                            s,
                            &mut scratch,
                            m,
                            map,
                            options,
                            sorted.then_some(n),
                            redirects,
                        )
                        .map_err(|e| problem(n, e))?;
                        let written =
                            emit_statement(engine, i, m, map, dst).map_err(|e| problem(n, e))?;
                        if written != m.len {
                            return Err(problem(n, Error::Invalid));
                        }
                    }
                }
            }
        }
        return Ok(size);
    }
    Err(problem(0, Error::Range))
}

/// Typed label builder over caller-owned slots.
pub struct Assembler<'buf, 'a> {
    slots: &'buf mut [Statement<'a>],
    len: usize,
    labels: u32,
}
impl<'buf, 'a> Assembler<'buf, 'a> {
    /// An empty builder over `slots` that numbers labels from zero.
    pub fn new(slots: &'buf mut [Statement<'a>]) -> Self {
        Self::with_label_base(slots, 0)
    }
    /// Allocate disjoint label ranges when composing independent blocks.
    pub fn with_label_base(slots: &'buf mut [Statement<'a>], first: u32) -> Self {
        Self {
            slots,
            len: 0,
            labels: first,
        }
    }
    /// Allocate the next label number. Fails with `Overflow` instead of
    /// issuing `u32::MAX`.
    pub fn label(&mut self) -> Result<Label> {
        let l = Label(self.labels);
        self.labels = self.labels.checked_add(1).ok_or(Error::Overflow)?;
        Ok(l)
    }
    /// Append a statement. Fails with `Scratch`, holding the required slot
    /// count, when every slot is in use. Statements are checked by layout,
    /// not here.
    pub fn push(&mut self, s: Statement<'a>) -> Result<()> {
        *self
            .slots
            .get_mut(self.len)
            .ok_or(Error::Scratch(self.len + 1))? = s;
        self.len += 1;
        Ok(())
    }
    /// Append [Statement::Instruction] for `i`.
    pub fn emit(&mut self, i: Instruction<'a>) -> Result<()> {
        self.push(Statement::Instruction(i))
    }
    /// Append [Statement::Reference], binding operand `operand` of `i` to `l`.
    pub fn reference(&mut self, i: Instruction<'a>, operand: usize, l: Label) -> Result<()> {
        self.push(Statement::Reference(i, operand, l))
    }
    /// Append [Statement::Bind], defining `l` at the current position.
    pub fn bind(&mut self, l: Label) -> Result<()> {
        self.push(Statement::Bind(l))
    }
    /// Append [Statement::Data] with `data`.
    pub fn data(&mut self, data: &'a [u8]) -> Result<()> {
        self.push(Statement::Data(data))
    }
    /// Append [Statement::Align]. Layout checks the alignment.
    pub fn align(&mut self, alignment: u32, fill: u8) -> Result<()> {
        self.push(Statement::Align { alignment, fill })
    }
    /// The statements appended so far, as one block at output address `base`.
    pub fn block(&self, base: u64) -> Block<'_> {
        Block {
            base,
            statements: &self.slots[..self.len],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The hinted search finds the last sourced entry at or below the
    /// target from every hint, with and without entries lacking a source.
    #[test]
    fn floor_matches_linear_search() {
        let mut seed = 0x2545_f491_4f6c_dd1du64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let mut map = [Mapping::default(); 400];
        for round in 0..3000 {
            // Most maps are short. Some are long enough for wide probes, and
            // some have large gaps between sources.
            let len = (next() % if round % 8 == 0 { 401 } else { 41 }) as usize;
            let mut ip = next() % 8;
            for m in &mut map[..len] {
                *m = Mapping::default();
                if next() % 4 != 0 {
                    let size = 1 + (next() % 5) as usize;
                    m.source = Some((ip, size));
                    ip += size as u64 + next() % 3;
                    if next() % 32 == 0 {
                        ip += next() % 5000;
                    }
                }
            }
            let map = &map[..len];
            let far: [u64; 16] = core::array::from_fn(|_| next() % (ip + 3));
            for target in (0..(ip + 3).min(400)).chain(far) {
                let expected = map
                    .iter()
                    .rposition(|m| m.source.is_some_and(|(s, _)| s <= target));
                for hint in (0..=len + 1).step_by(if len > 40 { 5 } else { 1 }) {
                    assert_eq!(
                        floor(map, target, hint),
                        expected,
                        "{map:?} {target} {hint}"
                    );
                }
            }
        }
    }
}
