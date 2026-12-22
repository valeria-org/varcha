//! Zero-heap static EVM bytecode analysis using caller-supplied scratch.
//!
//! Provides an O(n) `JUMPDEST` bitmap builder, adjacent `PUSH* + JUMP/JUMPI`
//! constant-target validation, and conservative basic-block stack-depth
//! interval propagation.

use crate::{Fork, fork, opcode, push_width};
use varcha_core::{Error, Flow, Profile, Result};

/// Maximum EVM operand stack depth defined by the Yellow Paper.
pub const MAX_STACK_DEPTH: u16 = 1024;

/// Return the number of bitmap bytes required to index `code_len` bytes.
#[inline]
pub const fn bitmap_len(code_len: usize) -> usize {
    code_len.div_ceil(8)
}

/// Borrowed `JUMPDEST` bitmap built into caller-supplied scratch storage.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct JumpdestMap<'a> {
    bits: &'a [u8],
    code_len: usize,
}

impl<'a> JumpdestMap<'a> {
    /// Return the length in bytes of the analyzed code buffer.
    #[inline]
    pub const fn code_len(&self) -> usize {
        self.code_len
    }

    /// Return the backing bitmap bytes.
    #[inline]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.bits
    }

    /// Return `true` iff `offset` is a `JUMPDEST` (`0x5b`) outside `PUSH` payloads.
    #[inline]
    pub const fn contains(&self, offset: usize) -> bool {
        if offset >= self.code_len {
            return false;
        }
        (self.bits[offset >> 3] & (1u8 << (offset & 7))) != 0
    }

    /// Return the total number of valid `JUMPDEST` offsets recorded.
    pub fn count(&self) -> usize {
        self.bits.iter().map(|b| b.count_ones() as usize).sum()
    }

    /// Iterate over every valid `JUMPDEST` offset in ascending order.
    pub fn iter(&self) -> impl Iterator<Item = usize> + '_ {
        let code_len = self.code_len;
        self.bits
            .iter()
            .enumerate()
            .flat_map(move |(byte_idx, &word)| {
                (0..8).filter_map(move |bit| {
                    if (word & (1u8 << bit)) != 0 {
                        let offset = (byte_idx << 3) | bit;
                        (offset < code_len).then_some(offset)
                    } else {
                        None
                    }
                })
            })
    }
}

/// Build a `JUMPDEST` bitmap for `code` inside caller-supplied `scratch`.
///
/// Correctly skips `PUSH1`..`PUSH32` immediate bytes, including a truncated
/// trailing `PUSH` at the end of `code`. Returns [`Error::Scratch`] with the
/// required byte count if `scratch` is shorter than [`bitmap_len`].
pub fn build_jumpdests<'a>(code: &[u8], scratch: &'a mut [u8]) -> Result<JumpdestMap<'a>> {
    let needed = bitmap_len(code.len());
    let bits = scratch.get_mut(..needed).ok_or(Error::Scratch(needed))?;
    bits.fill(0);
    let mut cursor = 0;
    while cursor < code.len() {
        let byte = code[cursor];
        if byte == 0x5b {
            bits[cursor >> 3] |= 1u8 << (cursor & 7);
            cursor += 1;
        } else if (0x60..=0x7f).contains(&byte) {
            let skip = 1 + usize::from(byte - 0x5f);
            cursor = cursor.saturating_add(skip);
        } else {
            cursor += 1;
        }
    }
    Ok(JumpdestMap {
        bits,
        code_len: code.len(),
    })
}

/// Control-flow kind of a statically recognized jump site.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JumpKind {
    /// Unconditional `JUMP` (`0x56`).
    Jump,
    /// Conditional `JUMPI` (`0x57`).
    Jumpi,
}

/// Validation status of a statically recognized `PUSH* + JUMP/JUMPI` target.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JumpStatus {
    /// Target fits in `usize` and lands on a valid `JUMPDEST` in the bitmap.
    Valid,
    /// Target fits in `usize` but is outside code or not a `JUMPDEST`.
    InvalidDest,
    /// Target exceeds `usize::MAX` and cannot address an in-image offset.
    OutOfRange,
}

/// One adjacent `PUSH* + JUMP/JUMPI` pair discovered during static scanning.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StaticJump {
    /// Byte offset of the `PUSH0`..`PUSH32` instruction.
    pub push_offset: usize,
    /// Byte offset of the immediately following `JUMP` or `JUMPI`.
    pub jump_offset: usize,
    /// Whether the jump is unconditional or conditional.
    pub kind: JumpKind,
    /// Constant 256-bit big-endian value pushed before the jump.
    pub raw_target: [u8; 32],
    /// Parsed `usize` offset when `raw_target` fits in `usize`.
    pub target: Option<usize>,
    /// Validation outcome against the [`JumpdestMap`].
    pub status: JumpStatus,
}

fn target_from_be(raw: &[u8; 32]) -> Option<usize> {
    let w = core::mem::size_of::<usize>();
    if raw[..32 - w].iter().any(|&b| b != 0) {
        return None;
    }
    let mut buf = [0u8; core::mem::size_of::<usize>()];
    buf.copy_from_slice(&raw[32 - w..]);
    Some(usize::from_be_bytes(buf))
}

fn read_push_value(code: &[u8], offset: usize, version: Fork) -> Option<([u8; 32], usize)> {
    let byte = code[offset];
    if byte == 0x5f && version >= Fork::Shanghai {
        return Some(([0u8; 32], 1));
    }
    if (0x60..=0x7f).contains(&byte) {
        let width = usize::from(byte - 0x5f);
        let avail = (code.len() - (offset + 1)).min(width);
        let mut val = [0u8; 32];
        val[32 - width..32 - width + avail].copy_from_slice(&code[offset + 1..offset + 1 + avail]);
        return Some((val, 1 + avail));
    }
    None
}

/// Scan `code` for adjacent `PUSH* + JUMP/JUMPI` pairs and validate each
/// target against `map`.
///
/// Writes discovered sites into `out` and returns the count. Returns
/// [`Error::Scratch`] with the required entry count if `out` is too small,
/// [`Error::Profile`] for invalid profiles, and [`Error::Context`] if `map`
/// was built for a different code length.
pub fn validate_jumps(
    profile: Profile,
    code: &[u8],
    map: &JumpdestMap<'_>,
    out: &mut [StaticJump],
) -> Result<usize> {
    let version = fork(profile)?;
    if map.code_len() != code.len() {
        return Err(Error::Context);
    }
    let mut cursor = 0;
    let mut count = 0;
    let mut prev_push: Option<(usize, [u8; 32])> = None;
    while cursor < code.len() {
        if let Some((raw, step)) = read_push_value(code, cursor, version) {
            prev_push = Some((cursor, raw));
            cursor += step;
            continue;
        }
        let byte = code[cursor];
        if (byte == 0x56 || byte == 0x57)
            && let Some((push_offset, raw_target)) = prev_push
        {
            let target = target_from_be(&raw_target);
            let status = match target {
                None => JumpStatus::OutOfRange,
                Some(t) if map.contains(t) => JumpStatus::Valid,
                Some(_) => JumpStatus::InvalidDest,
            };
            let kind = if byte == 0x56 {
                JumpKind::Jump
            } else {
                JumpKind::Jumpi
            };
            if let Some(slot) = out.get_mut(count) {
                *slot = StaticJump {
                    push_offset,
                    jump_offset: cursor,
                    kind,
                    raw_target,
                    target,
                    status,
                };
            }
            count += 1;
        }
        prev_push = None;
        cursor += 1;
    }
    if count > out.len() {
        return Err(Error::Scratch(count));
    }
    Ok(count)
}

/// Stack-depth summary and control-flow edges for one legacy EVM basic block.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BasicBlock {
    /// Inclusive start byte offset of the block.
    pub start: usize,
    /// Exclusive end byte offset of the block.
    pub end: usize,
    /// Number of decoded instructions in the block.
    pub inst_count: usize,
    /// Minimum entry stack height required to avoid underflow inside the block.
    pub min_stack: u16,
    /// Maximum net stack growth (`height - entry_height`) reached inside the block.
    pub max_growth: i32,
    /// Net stack height change (`exit_height - entry_height`) at block exit.
    pub delta: i32,
    /// Flow classification of the block's final instruction.
    pub end_flow: Flow,
    /// Fallthrough successor offset, if execution may continue sequentially.
    pub fallthrough: Option<usize>,
    /// Statically resolved `PUSH* + JUMP/JUMPI` target if valid in the bitmap.
    pub static_target: Option<usize>,
    /// True when the block ends with a `JUMP` or `JUMPI` without a valid static target.
    pub dynamic_jump: bool,
}

/// Conservative per-block stack interval propagated from entry offset `0`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BlockStackState {
    /// Block start offset, matching [`BasicBlock::start`].
    pub start: usize,
    /// Whether the block is reachable from offset `0` along fallthrough or valid static edges.
    pub reachable: bool,
    /// Lower bound on entry stack height (`u16::MAX` when unreachable).
    pub entry_min: u16,
    /// Upper bound on entry stack height (`0` when unreachable).
    pub entry_max: u16,
    /// True if executing this block may underflow the stack.
    pub underflow: bool,
    /// True if executing this block may exceed [`MAX_STACK_DEPTH`].
    pub overflow: bool,
    /// True if multiple control-flow edges merged into this block.
    pub joined: bool,
}

/// Aggregate result returned by [`analyze_stack`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StackAnalysis {
    /// Number of basic blocks stored in the caller's `blocks` and `states` slices.
    pub block_count: usize,
    /// True if any reachable block may underflow the stack.
    pub may_underflow: bool,
    /// True if any reachable block may overflow [`MAX_STACK_DEPTH`].
    pub may_overflow: bool,
    /// True if any reachable block ends in an unresolved dynamic jump.
    pub has_dynamic_jump: bool,
}

/// Partition `code` into basic blocks and summarize each block's stack bounds
/// and outgoing control-flow edges.
///
/// Writes blocks into `out` and returns the block count. Returns
/// [`Error::Scratch`] with the required entry count if `out` is too small.
pub fn build_blocks(
    profile: Profile,
    code: &[u8],
    map: &JumpdestMap<'_>,
    out: &mut [BasicBlock],
) -> Result<usize> {
    let version = fork(profile)?;
    if map.code_len() != code.len() {
        return Err(Error::Context);
    }
    let mut cursor = 0;
    let mut count = 0;
    while cursor < code.len() {
        let start = cursor;
        let mut inst_count = 0usize;
        let mut min_stack = 0i32;
        let mut max_growth = 0i32;
        let mut delta = 0i32;
        let mut end_flow = Flow::Next;
        let mut fallthrough = None;
        let mut static_target = None;
        let mut dynamic_jump = false;
        let mut prev_push: Option<[u8; 32]> = None;

        while cursor < code.len() {
            // Split before a JUMPDEST when it is not the block's first instruction.
            if cursor != start && map.contains(cursor) {
                end_flow = Flow::Next;
                fallthrough = Some(cursor);
                break;
            }
            let byte = code[cursor];
            let desc = opcode(byte, version);
            let available = desc.is_some_and(|op| version >= op.introduced);
            let flow = if available {
                desc.unwrap().flow
            } else {
                Flow::Trap
            };
            let (pop, push, depth) = if available {
                let op = desc.unwrap();
                (i32::from(op.pop), i32::from(op.push), i32::from(op.depth))
            } else {
                (0, 0, 0)
            };
            let req = depth - delta;
            if req > min_stack {
                min_stack = req;
            }
            delta += push - pop;
            if delta > max_growth {
                max_growth = delta;
            }
            inst_count += 1;

            let push_val = if available {
                read_push_value(code, cursor, version).map(|(v, _)| v)
            } else {
                None
            };
            let step = if let Some(width) = push_width(u32::from(byte)) {
                (1 + width).min(code.len() - cursor)
            } else {
                1
            };
            cursor += step;

            match flow {
                Flow::Indirect => {
                    end_flow = flow;
                    if let Some(raw) = prev_push
                        && let Some(t) = target_from_be(&raw)
                        && map.contains(t)
                    {
                        static_target = Some(t);
                    } else {
                        dynamic_jump = true;
                    }
                    break;
                }
                Flow::Conditional => {
                    end_flow = flow;
                    fallthrough = (cursor < code.len()).then_some(cursor);
                    if let Some(raw) = prev_push
                        && let Some(t) = target_from_be(&raw)
                        && map.contains(t)
                    {
                        static_target = Some(t);
                    } else {
                        dynamic_jump = true;
                    }
                    break;
                }
                Flow::Stop | Flow::Return | Flow::Trap => {
                    end_flow = flow;
                    break;
                }
                Flow::Next | Flow::Call | Flow::Branch => {
                    end_flow = flow;
                    prev_push = push_val;
                }
            }
        }

        if let Some(slot) = out.get_mut(count) {
            *slot = BasicBlock {
                start,
                end: cursor,
                inst_count,
                min_stack: min_stack.clamp(0, u16::MAX as i32) as u16,
                max_growth,
                delta,
                end_flow,
                fallthrough,
                static_target,
                dynamic_jump,
            };
        }
        count += 1;
    }
    if count > out.len() {
        return Err(Error::Scratch(count));
    }
    Ok(count)
}

fn join_edge(
    states: &mut [BlockStackState],
    blocks: &[BasicBlock],
    target: usize,
    edge_min: u16,
    edge_max: u16,
    widen: bool,
) -> bool {
    let Ok(idx) = blocks.binary_search_by_key(&target, |b| b.start) else {
        return false;
    };
    let s = &mut states[idx];
    if !s.reachable {
        s.reachable = true;
        s.entry_min = edge_min;
        s.entry_max = edge_max;
        return true;
    }
    s.joined = true;
    let mut changed = false;
    if edge_min < s.entry_min {
        s.entry_min = if widen { 0 } else { edge_min };
        changed = true;
    }
    if edge_max > s.entry_max {
        s.entry_max = if widen { MAX_STACK_DEPTH } else { edge_max };
        changed = true;
    }
    changed
}

/// Perform conservative stack-depth analysis over `code` using caller-supplied
/// `blocks` and `states` scratch slices.
///
/// Propagates stack-height intervals `[entry_min, entry_max]` from entry
/// offset `0` along fallthrough and valid static `PUSH* + JUMP/JUMPI` edges.
/// Returns [`Error::Scratch`] with the required block count if either scratch
/// slice is too small.
pub fn analyze_stack(
    profile: Profile,
    code: &[u8],
    map: &JumpdestMap<'_>,
    blocks: &mut [BasicBlock],
    states: &mut [BlockStackState],
) -> Result<StackAnalysis> {
    let n = build_blocks(profile, code, map, blocks)?;
    if states.len() < n {
        return Err(Error::Scratch(n));
    }
    if n == 0 {
        return Ok(StackAnalysis {
            block_count: 0,
            may_underflow: false,
            may_overflow: false,
            has_dynamic_jump: false,
        });
    }
    for (s, b) in states[..n].iter_mut().zip(blocks[..n].iter()) {
        *s = BlockStackState {
            start: b.start,
            reachable: false,
            entry_min: u16::MAX,
            entry_max: 0,
            underflow: false,
            overflow: false,
            joined: false,
        };
    }
    states[0].reachable = true;
    states[0].entry_min = 0;
    states[0].entry_max = 0;

    let max_exact_passes = 8usize;
    let mut pass = 0usize;
    loop {
        let widen = pass >= max_exact_passes;
        let mut changed = false;
        for i in 0..n {
            let s = states[i];
            if !s.reachable {
                continue;
            }
            let b = blocks[i];
            let underflow = s.entry_min < b.min_stack;
            let overflow =
                i64::from(s.entry_max) + i64::from(b.max_growth) > i64::from(MAX_STACK_DEPTH);
            states[i].underflow |= underflow;
            states[i].overflow |= overflow;
            // If every path into this block underflows before exit, do not propagate.
            if s.entry_max < b.min_stack {
                continue;
            }
            let live_min = i32::from(s.entry_min.max(b.min_stack));
            let live_max = i32::from(s.entry_max);
            let exit_min = (live_min + b.delta).clamp(0, i32::from(MAX_STACK_DEPTH)) as u16;
            let exit_max = (live_max + b.delta).clamp(0, i32::from(MAX_STACK_DEPTH)) as u16;
            let bs = &blocks[..n];
            let ss = &mut states[..n];
            if let Some(ft) = b.fallthrough {
                changed |= join_edge(ss, bs, ft, exit_min, exit_max, widen);
            }
            if let Some(tgt) = b.static_target {
                changed |= join_edge(ss, bs, tgt, exit_min, exit_max, widen);
            }
        }
        if !changed {
            break;
        }
        pass += 1;
    }

    let mut may_underflow = false;
    let mut may_overflow = false;
    let mut has_dynamic_jump = false;
    for (s, b) in states[..n].iter().zip(blocks[..n].iter()) {
        if s.reachable {
            may_underflow |= s.underflow;
            may_overflow |= s.overflow;
            has_dynamic_jump |= b.dynamic_jump;
        }
    }
    Ok(StackAnalysis {
        block_count: n,
        may_underflow,
        may_overflow,
        has_dynamic_jump,
    })
}
