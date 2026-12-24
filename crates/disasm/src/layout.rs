use super::*;
pub use varcha_layout::{
    Assembler, Block, BranchPolicy, Expansion, Failure, Label, Mapping, Options, Outcome, Scratch,
    Statement, Symbol,
};
#[cfg(feature = "arm")]
mod arm_branch;
#[cfg(feature = "arm")]
mod arm_literal;
#[cfg(feature = "arm")]
mod arm_predication;
#[cfg(feature = "arm")]
mod arm_veneer;
#[cfg(feature = "arm")]
pub use arm_veneer::{A64Veneer, a64_veneer_info};
#[cfg(feature = "x86")]
mod branch;
#[cfg(feature = "evm")]
#[rustfmt::skip]
mod evm_control;
mod page;
#[cfg(feature = "power")]
#[rustfmt::skip]
mod power_branch;
pub use page::{PagePair, PageTarget};
mod records;
#[cfg(feature = "riscv")]
mod riscv_branch;
#[cfg(any(feature = "cil", feature = "cpython", feature = "lua"))]
#[rustfmt::skip]
mod vm_bounds;
pub use records::*;
#[cfg(feature = "riscv")]
pub(crate) fn riscv_reference_operand(i: &Instruction<'_>, operand: usize) -> bool {
    (i.code == riscv::Form::Auipc as u32 && operand == 1)
        || (matches!(
            riscv::Form::from_code(i.code),
            Some(riscv::Form::Addi | riscv::Form::Jalr)
        ) && operand == 2)
}

struct Driver<'a> {
    _blocks: &'a [Block<'a>],
    pairs: &'a [PagePair],
    /// Whether `group_len` can be nonzero for the common target.
    groups: bool,
    #[cfg(feature = "arm")]
    veneers: bool,
}
impl varcha_layout::Engine for Driver<'_> {
    fn encode(
        &self,
        i: &Instruction<'_>,
        ip: u64,
        output: &mut [u8],
        _map: &[Mapping],
    ) -> Result<usize> {
        #[cfg(feature = "cil")]
        if i.profile.target == Target::Cil && i.code == 0x45 && !i.bytes.is_empty() {
            return cil::encode_mapped(i, ip, output, |t| varcha_layout::resolve(_map, t));
        }
        #[cfg(feature = "mips")]
        if i.profile.target == Target::Mips && i.modifiers & mips::FORBIDDEN_NEXT != 0 {
            // A compact branch does not own its successor. Check the actual
            // fallthrough address even across labels or adjacent blocks.
            let next = i.profile.next_ip(ip, 4);
            if let Some(successor) = _map
                .iter()
                .find(|m| m.ip == next && m.len != 0)
                .and_then(|m| self._blocks[m.block].statements[m.index].instruction())
            {
                mips::check_fallthrough(i, &successor)?;
            }
        }
        #[cfg(feature = "riscv")]
        if let Some(res) = riscv_branch::encode_pcrel(i, ip, output) {
            return res;
        }
        encode(i, ip, output)
    }
    #[cfg(feature = "x86")]
    fn shorten(&self, i: &mut Instruction<'_>) -> bool {
        i.profile.target == Target::X86 && (x86::shorten(i) || x86::set_relative_ip_width(i, 64))
    }
    #[cfg(feature = "x86")]
    fn promote_relaxed(&self, i: &mut Instruction<'_>) -> bool {
        self.promote(i) || (i.profile.target == Target::X86 && x86::set_relative_ip_width(i, 32))
    }
    fn promote(&self, i: &mut Instruction<'_>) -> bool {
        match i.profile.target {
            #[cfg(feature = "arm")]
            Target::Arm => {
                if self.veneers {
                    arm_veneer::promote_always(i)
                } else {
                    arm_branch::promote(i)
                }
            }
            #[cfg(feature = "power")]
            Target::Power => power_branch::promote(i),
            #[cfg(feature = "x86")]
            Target::X86 => x86::promote(i),
            #[cfg(feature = "cil")]
            Target::Cil => cil::promote(i),
            #[cfg(feature = "riscv")]
            Target::Riscv => riscv_branch::promote(i),
            _ => false,
        }
    }
    #[cfg(feature = "arm")]
    fn widens_alignment(&self, i: &Instruction<'_>) -> bool {
        i.profile.target == Target::Arm && i.profile.mode == 16 && i.code == 0xa000
    }
    fn initial_size(&self, i: &Instruction<'_>) -> Option<usize> {
        let mut placeholder = *i;
        // The end of a wordcode jump with all required EXTENDED_ARGs is a
        // zero displacement for both forward and backward forms.
        let target = i.ip;
        #[cfg(feature = "arm")]
        let target = if !self.pairs.is_empty()
            && i.profile.target == Target::Arm
            && i.profile.mode == 64
            && i.code == 0x9000_0000
        {
            i.ip & !4095
        } else {
            target
        };
        // Start at the minimum width so a forward reference just below a
        // PUSH boundary cannot stabilize at a larger, self-imposed size.
        #[cfg(feature = "evm")]
        let target = if i.profile.target == Target::Evm {
            0
        } else {
            target
        };
        #[cfg(feature = "cpython")]
        let target = if i.profile.target == Target::CPython && i.modifiers <= 3 {
            placeholder.ip = 0;
            2 * (1 + i.modifiers + cpython::cache_words_for(i.profile, i.code as u8) as u64)
        } else {
            target
        };
        #[cfg(feature = "riscv")]
        if i.profile.target == Target::Riscv
            && (i.code == riscv::Form::Auipc as u32 || riscv_branch::is_pcrel_lo(i))
        {
            return Some(4);
        }
        for op in &mut placeholder.operands {
            match op {
                Operand::Target(t) => *t = target,
                Operand::Mem(m) if m.target.is_some() => m.target = Some(i.ip),
                _ => (),
            }
        }
        match encode(&placeholder, placeholder.ip, &mut []) {
            Err(Error::Capacity(n)) => Some(n),
            _ => usize::try_from(i.advance).ok(),
        }
    }
    #[cfg(any(feature = "x86", feature = "arm", feature = "riscv", feature = "power"))]
    fn expansion(
        &self,
        i: &Instruction<'_>,
        previous: Expansion,
        policy: BranchPolicy,
    ) -> Option<Expansion> {
        match i.profile.target {
            #[cfg(feature = "arm")]
            Target::Arm if arm_literal::is_literal(i) => arm_literal::select(i, previous, policy),
            #[cfg(feature = "arm")]
            Target::Arm if self.veneers => arm_veneer::select(i, previous, policy),
            #[cfg(feature = "arm")]
            Target::Arm => arm_branch::select(i, previous, policy),
            #[cfg(feature = "riscv")]
            Target::Riscv => riscv_branch::select(i, previous, policy),
            #[cfg(feature = "power")]
            Target::Power => power_branch::select(i, previous, policy),
            #[cfg(feature = "x86")]
            Target::X86 => branch::select(i, previous, policy),
            _ => None,
        }
    }
    #[cfg(any(feature = "x86", feature = "arm", feature = "riscv", feature = "power"))]
    fn expand(
        &self,
        i: &Instruction<'_>,
        ip: u64,
        kind: Expansion,
        out: &mut [u8],
    ) -> Result<usize> {
        match i.profile.target {
            #[cfg(feature = "arm")]
            Target::Arm
                if matches!(
                    kind,
                    Expansion::ConditionalDirect | Expansion::CountedDirect
                ) =>
            {
                arm_branch::encode(i, ip, out)
            }
            #[cfg(feature = "arm")]
            Target::Arm if kind.a64_scratch().is_some() => arm_veneer::encode(i, ip, kind, out),
            #[cfg(feature = "arm")]
            Target::Arm if kind.a64_literal() => arm_literal::encode(i, ip, kind, out),
            #[cfg(feature = "riscv")]
            Target::Riscv if kind == Expansion::ConditionalDirect => {
                riscv_branch::encode(i, ip, out)
            }
            #[cfg(feature = "power")]
            Target::Power if kind == Expansion::CountedDirect => power_branch::encode(i, ip, out),
            #[cfg(feature = "x86")]
            Target::X86 => branch::encode(i, ip, kind, out),
            _ => Err(Error::Unsupported),
        }
    }
    fn moving(&self, _i: &Instruction<'_>) -> Result<()> {
        #[cfg(feature = "arm")]
        if _i.profile.target == Target::Arm {
            return arm::check_move(_i);
        }
        #[cfg(feature = "mips")]
        if _i.profile.target == Target::Mips {
            return mips::check_move(_i);
        }
        #[cfg(feature = "evm")]
        if _i.profile.target == Target::Evm {
            // A declared jump pair can only be checked after final placement.
            if matches!(_i.code, 0x56 | 0x57) || evm_control::declared(_i) {
                return Ok(());
            }
            return evm::check_move(_i);
        }
        Ok(())
    }
    fn validate_layout(
        &self,
        _blocks: &[Block<'_>],
        _map: &[Mapping],
        _options: Options<'_>,
    ) -> Outcome<()> {
        #[cfg(feature = "evm")]
        evm_control::validate(_blocks, _map, _options.symbols)?;
        #[cfg(any(feature = "cil", feature = "cpython", feature = "lua"))]
        vm_bounds::validate(_blocks, _map, _options.symbols)?;
        #[cfg(feature = "riscv")]
        riscv_branch::validate(_blocks, _map)?;
        #[cfg(feature = "arm")]
        if self.groups || !self.pairs.is_empty() {
            page::check_entries(self, _blocks, _map, _options)?;
        }
        #[cfg(feature = "arm")]
        arm_predication::check_entries(self, _blocks, _map, _options)?;
        #[cfg(feature = "arm")]
        if self.veneers {
            arm_veneer::validate(self, _blocks, _map, _options)?;
        }
        Ok(())
    }
    fn position_independent(&self, i: &Instruction<'_>) -> bool {
        // An x86 encoding uses its address only for relative branch and
        // IP-relative memory fields, both of which carry an absolute target.
        // Layout itself keeps re-encoding a moved absolute data address.
        i.profile.target == Target::X86
            && !i.operands.iter().any(|op| {
                matches!(
                    op,
                    Operand::Target(_)
                        | Operand::Mem(Memory {
                            target: Some(_),
                            ..
                        })
                )
            })
    }
    fn translation_invariant(&self, i: &Instruction<'_>) -> bool {
        // A relative branch or IP-relative field holds the target minus the
        // next IP, and nothing else in an x86 encoding uses the address.
        i.profile.target == Target::X86
    }
    fn follows_data(&self, i: &Instruction<'_>) -> bool {
        // RIP- and EIP-relative targets follow a moved instruction start,
        // as in iced's block encoder.
        i.profile.target == Target::X86
    }
    #[cfg(feature = "x86")]
    fn moved_address(&self, i: &Instruction<'_>, operand: usize) -> Option<u64> {
        x86_moved_address(i, operand)
    }
    fn bind_address(&self, i: &mut Instruction<'_>, operand: usize, address: u64) -> Result<()> {
        match i.profile.target {
            #[cfg(feature = "x86")]
            Target::X86 => x86::set_address(i, operand, address),
            #[cfg(feature = "riscv")]
            Target::Riscv if riscv_reference_operand(i, operand) => {
                i.operands[operand] = Operand::Target(address);
                Ok(())
            }
            _ => {
                let _ = (operand, address);
                Err(Error::Operand)
            }
        }
    }
    fn control_target(&self, i: &Instruction<'_>) -> bool {
        // Target is also used for materialized data addresses. Keep those
        // fixed unless a Reference explicitly requests rebinding.
        match i.profile.target {
            Target::Arm => !matches!(
                (i.profile.mode, i.code),
                (64, 0x10000000 | 0x90000000) | (32, 0x028f0000) | (16, 0xa000 | 0xf20f_0000)
            ),
            #[cfg(feature = "power")]
            Target::Power => !matches!(i.code, 0x0400001d | 0x4c000004), // PC-relative paddi, addpcis
            #[cfg(feature = "mips")]
            Target::Mips if i.profile.options & mips::MIPS16 != 0 => {
                !matches!(i.code, 0x0800 | 0xf0000800) // PC-relative ADDIU
            }
            #[cfg(feature = "mips")]
            Target::Mips if i.profile.options & mips::MICROMIPS != 0 => i.code >> 26 != 30, // ADDIUPC and R6 PCREL
            #[cfg(feature = "mips")]
            Target::Mips if i.code >> 26 == 59 => false, // PCREL computes data addresses.
            #[cfg(feature = "mips")]
            Target::Mips => true,
            #[cfg(feature = "evm")]
            Target::Evm => evm_control::declared(i),
            #[cfg(not(feature = "evm"))]
            Target::Evm => false,
            Target::Wasm => false,
            #[cfg(feature = "riscv")]
            Target::Riscv => i.code != riscv::Form::Auipc as u32,
            Target::X86 | Target::Cil | Target::CPython | Target::Lua => true,
            _ => false,
        }
    }
    fn implicit_groups(&self) -> bool {
        self.groups
    }
    fn group_len(&self, i: &Instruction<'_>, _tail: &[Statement<'_>]) -> Result<usize> {
        match i.profile.target {
            #[cfg(feature = "arm")]
            Target::Arm if i.profile.mode == 64 => return arm::mops::group_len(i),
            #[cfg(feature = "arm")]
            Target::Arm if i.profile.mode == 16 => {
                if i.code == 0xbf01 || arm::mve::starts_group(i) {
                    let members = _tail
                        .iter()
                        .take(5)
                        .take_while(|s| {
                            s.instruction()
                                .is_some_and(|m| m.modifiers & (arm::IN_IT | arm::IN_VPT) != 0)
                        })
                        .count();
                    return Ok(members + 1);
                }
                arm::check_move(i)?;
            }
            #[cfg(feature = "mips")]
            Target::Mips => {
                if i.modifiers & mips::DELAYED != 0 {
                    if !_tail
                        .first()
                        .and_then(|s| s.instruction())
                        .is_some_and(|m| m.modifiers & mips::SLOT != 0)
                    {
                        return Err(Error::Context);
                    }
                    return Ok(2);
                }
                mips::check_move(i)?;
            }
            _ => (),
        }
        Ok(0)
    }
    fn explicit_groups(&self, mark: &mut dyn FnMut(usize, usize) -> Outcome<()>) -> Outcome<()> {
        for pair in self.pairs {
            mark(pair.statement, 2)?;
        }
        Ok(())
    }
    #[cfg(feature = "arm")]
    fn encode_group_at(
        &self,
        group: &[Instruction<'_>],
        statement: usize,
        map: &[Mapping],
        symbols: &[Symbol],
        out: &mut [u8],
    ) -> Outcome<usize> {
        if let Some(pair) = self.pairs.iter().find(|p| p.statement == statement) {
            return pair.emit(group, map, symbols, out);
        }
        self.encode_group(group, map[statement].ip, out)
            .map_err(|reason| Failure { statement, reason })
    }
    fn encode_group(&self, group: &[Instruction<'_>], _ip: u64, _out: &mut [u8]) -> Result<usize> {
        match group.first().ok_or(Error::Context)?.profile.target {
            #[cfg(feature = "arm")]
            Target::Arm => arm::encode_group(group, _ip, _out),
            #[cfg(feature = "mips")]
            Target::Mips if group.len() == 2 => mips::encode_pair(&group[0], &group[1], _ip, _out),
            _ => Err(Error::Context),
        }
    }
}
/// The absolute address of an x86 memory operand that relocation
/// redirects, as [varcha_layout::Engine::moved_address] describes.
#[cfg(feature = "x86")]
fn x86_moved_address(i: &Instruction<'_>, operand: usize) -> Option<u64> {
    // Only an address in the code's own segment names moved code. In
    // 32- and 64-bit code CS, DS, ES and SS share base zero (the flat
    // model, architectural in long mode), while FS and GS have their
    // own bases. 16-bit code uses separate segments, so only an
    // explicit CS override addresses the code.
    let Operand::Mem(m) = i.operands[operand] else {
        return None;
    };
    if i.profile.target != Target::X86 || m.base != 0 || m.index != 0 || m.target.is_some() {
        return None;
    }
    let segment = (i.modifiers & x86::SEGMENT_MASK) >> 8;
    let code = if i.profile.mode == 16 {
        segment == 0x2e
    } else {
        !matches!(segment, 0x64 | 0x65)
    };
    code.then(|| x86::address_operand(i, operand).map(|(_, address)| address))
        .flatten()
}

/// Lay out the blocks in slice order. On success each statement owns one map
/// entry, including zero-length labels. Output contains no gaps between blocks.
/// For explicit A64 page associations use [assemble_with_pairs].
pub fn assemble(blocks: &[Block<'_>], map: &mut [Mapping], out: &mut [u8]) -> Outcome<usize> {
    assemble_with(blocks, map, out, Options::default())
}
/// As [assemble], with the branch policy and external symbols of `options`.
/// Fails with `Profile` at the first instruction that is unavailable on its
/// profile, has a different target than the instructions before it, or is
/// not A64 under an A64 veneer policy.
pub fn assemble_with(
    blocks: &[Block<'_>],
    map: &mut [Mapping],
    out: &mut [u8],
    options: Options<'_>,
) -> Outcome<usize> {
    assemble_with_pairs(blocks, map, out, options, &[])
}

/// Like [assemble_with], with opt-in A64 ADRP associations. Each pair marks
/// two adjacent plain instructions. No neighboring instructions are inferred.
/// Pass the same pairs and options to [visit_layout_with_pairs] for labels.
pub fn assemble_with_pairs(
    blocks: &[Block<'_>],
    map: &mut [Mapping],
    out: &mut [u8],
    options: Options<'_>,
    pairs: &[PagePair],
) -> Outcome<usize> {
    #[cfg(not(feature = "arm"))]
    if let Some(pair) = pairs.first() {
        return Err(Failure {
            statement: pair.statement,
            reason: Error::Profile,
        });
    }
    // Implicit references use one address space. A numeric coincidence in
    // a different architecture must never redirect a branch.
    let mut profile: Option<Profile> = None;
    for (statement, s) in blocks.iter().flat_map(|b| b.statements).enumerate() {
        if let Statement::Instruction(i) | Statement::Reference(i, ..) = s {
            if rejects(profile, i, options) {
                return Err(Failure {
                    statement,
                    reason: Error::Profile,
                });
            }
            profile = Some(i.profile);
        }
    }
    assemble_checked(blocks, map, out, options, pairs, profile)
}

/// Whether [assemble_with_pairs] rejects an instruction with `Profile`,
/// given the profile of the instructions before it.
pub(crate) fn rejects(
    previous: Option<Profile>,
    i: &Instruction<'_>,
    options: Options<'_>,
) -> bool {
    let incompatible = previous.is_some_and(|p| {
        p.target != i.profile.target
            || matches!(
                p.target,
                Target::Evm | Target::Lua | Target::Wasm | Target::CPython | Target::Cil
            ) && p != i.profile
    });
    let wrong_isa = options.branches.a64_scratch().is_some()
        && (!cfg!(feature = "arm") || i.profile.target != Target::Arm || i.profile.mode != 64);
    !i.available || incompatible || wrong_isa
}

/// [assemble_with_pairs] after its pair and statement checks. `profile` is
/// that of the instructions, all of which passed [rejects].
pub(crate) fn assemble_checked(
    blocks: &[Block<'_>],
    map: &mut [Mapping],
    out: &mut [u8],
    options: Options<'_>,
    pairs: &[PagePair],
    profile: Option<Profile>,
) -> Outcome<usize> {
    #[cfg(feature = "lua")]
    if let Some(p) = profile.filter(|p| p.target == Target::Lua) {
        check_lua_fragments(p, blocks)?;
    }
    varcha_layout::layout_with(
        &driver(blocks, pairs, profile, options),
        blocks,
        map,
        out,
        options,
    )
}

/// The layout engine for `blocks` of instructions under `profile`.
fn driver<'a>(
    blocks: &'a [Block<'a>],
    pairs: &'a [PagePair],
    profile: Option<Profile>,
    _options: Options<'_>,
) -> Driver<'a> {
    Driver {
        _blocks: blocks,
        pairs,
        // Only Arm and MIPS instructions form groups. All other targets
        // keep every statement standalone.
        #[cfg(feature = "mips")]
        groups: profile.is_some_and(|p| matches!(p.target, Target::Arm | Target::Mips)),
        #[cfg(not(feature = "mips"))]
        groups: profile.is_some_and(|p| p.target == Target::Arm),
        #[cfg(feature = "arm")]
        veneers: _options.branches.a64_scratch().is_some(),
    }
}

/// The map builder and the engine it builds with, for x86 statements that
/// [assemble_built] lays out after they are decoded one at a time. The
/// engine's blocks serve only targets that x86 never uses.
#[cfg(all(feature = "x86", feature = "relocate"))]
pub(crate) fn builder<'o>(
    pairs: &'o [PagePair],
    profile: Profile,
    options: Options<'o>,
) -> (varcha_layout::Builder<'o>, impl varcha_layout::Engine + 'o) {
    let engine = driver(&[], pairs, Some(profile), options);
    (varcha_layout::Builder::new(options), engine)
}

/// [assemble_checked] for x86 statements whose map entries `built`
/// filled while they were decoded, with the same result.
#[cfg(all(feature = "x86", feature = "relocate"))]
pub(crate) fn assemble_built(
    blocks: &[Block<'_>],
    map: &mut [Mapping],
    out: &mut [u8],
    options: Options<'_>,
    pairs: &[PagePair],
    profile: Option<Profile>,
    built: varcha_layout::Builder<'_>,
) -> Outcome<usize> {
    varcha_layout::layout_built(
        &driver(blocks, pairs, profile, options),
        blocks,
        map,
        out,
        built,
    )
}

// Lua skip, test and fallback words have fixed relative positions. Unlike
// ARM IT groups their members need no context to encode. Check the original
// and edited neighbors before relaxation, keeping labels, alignment directives
// and data from introducing an entry point or padding inside the group.
#[cfg(feature = "lua")]
fn check_lua_fragments(p: Profile, blocks: &[Block<'_>]) -> Outcome<()> {
    let mut at = 0;
    for b in blocks {
        let mut left = None;
        for s in b.statements {
            let right = match s {
                Statement::Instruction(i) | Statement::Reference(i, ..) => Some(i),
                _ => None,
            };
            if left.is_some() || right.is_some() {
                lua::pairs::check(p, left, right).map_err(|reason| Failure {
                    statement: at,
                    reason,
                })?;
            }
            left = right;
            at += 1;
        }
        if left.is_some() {
            lua::pairs::check(p, left, None).map_err(|reason| Failure {
                statement: at - 1,
                reason,
            })?;
        }
    }
    Ok(())
}
/// Allocate the packed output and map of [assemble], as
/// [assemble_owned_with] with default options.
#[cfg(feature = "alloc")]
pub fn assemble_owned(
    blocks: &[Block<'_>],
) -> Outcome<(alloc::vec::Vec<u8>, alloc::vec::Vec<Mapping>)> {
    assemble_owned_with(blocks, Options::default())
}
/// As [assemble_owned_with_pairs], without page pairs.
#[cfg(feature = "alloc")]
pub fn assemble_owned_with(
    blocks: &[Block<'_>],
    options: Options<'_>,
) -> Outcome<(alloc::vec::Vec<u8>, alloc::vec::Vec<Mapping>)> {
    assemble_owned_with_pairs(blocks, options, &[])
}

/// Allocate the packed output and map of [assemble_with_pairs].
#[cfg(feature = "alloc")]
#[inline(never)]
pub fn assemble_owned_with_pairs(
    blocks: &[Block<'_>],
    options: Options<'_>,
    pairs: &[PagePair],
) -> Outcome<(alloc::vec::Vec<u8>, alloc::vec::Vec<Mapping>)> {
    let count = blocks
        .iter()
        .try_fold(0usize, |n, b| n.checked_add(b.statements.len()))
        .ok_or(Failure {
            statement: 0,
            reason: Error::Overflow,
        })?;
    let mut map = alloc::vec![Mapping::default();count];
    let size = match assemble_with_pairs(blocks, &mut map, &mut [], options, pairs) {
        Err(Failure {
            reason: Error::Capacity(n),
            ..
        }) => n,
        other => other?,
    };
    let mut output = alloc::vec![0;size];
    assemble_with_pairs(blocks, &mut map, &mut output, options, pairs)?;
    Ok((output, map))
}
