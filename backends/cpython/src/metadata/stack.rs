//! Zero-heap evaluation-stack height analysis for CPython 3.11 and 3.12 code objects.
use super::exceptions;
use crate::{check, flow, parse, stack_io_for};
use varcha_core::{Error, Flow, Profile, Result};

const END: u32 = u32::MAX;
const FLAG_START: u8 = 1;
const FLAG_TARGET: u8 = 2;
const FLAG_VISITED: u8 = 4;

// Per 2-byte word: height (u32 LE), worklist link (u32 LE), flags (u8).
const HEIGHTS_OFFSET_PER_WORD: usize = 4;
const NEXT_OFFSET_PER_WORD: usize = 4;
const FLAGS_OFFSET_PER_WORD: usize = 1;
const BYTES_PER_WORD: usize =
    HEIGHTS_OFFSET_PER_WORD + NEXT_OFFSET_PER_WORD + FLAGS_OFFSET_PER_WORD;

/// Incoming evaluation-stack heights for reachable instructions in a code object.
#[derive(Debug)]
pub struct StackMap<'a> {
    /// Maximum observed evaluation-stack height across reachable instructions
    /// and seeded exception-handler entries.
    pub max_stack: u32,
    /// Number of reachable logical instructions visited.
    pub reachable: usize,
    /// Total number of logical instructions decoded in the bytecode stream.
    pub total: usize,
    heights: &'a [u8],
    flags: &'a [u8],
}

impl StackMap<'_> {
    /// Return the incoming evaluation-stack height before the reachable
    /// instruction at byte `offset`.
    ///
    /// Returns `None` for unreachable instructions, odd offsets, interior
    /// `EXTENDED_ARG` or `CACHE` words, or offsets past the end of bytecode.
    pub fn height(&self, offset: u64) -> Option<u32> {
        if offset & 1 != 0 {
            return None;
        }
        let word = usize::try_from(offset / 2).ok()?;
        let &flag = self.flags.get(word)?;
        if flag & (FLAG_START | FLAG_VISITED) != (FLAG_START | FLAG_VISITED) {
            return None;
        }
        let start = word * 4;
        Some(u32::from_ne_bytes(
            self.heights[start..start + 4]
                .try_into()
                .expect("height slot width"),
        ))
    }
}

/// Return the scratch buffer size in bytes required by [`analyze_stack`] for a
/// bytecode stream of length `code_len`.
pub fn stack_scratch(code_len: usize) -> Result<usize> {
    let words = code_len.div_ceil(2);
    words.checked_mul(BYTES_PER_WORD).ok_or(Error::Overflow)
}

fn read_u32(buf: &[u8], word: usize) -> u32 {
    let at = word * 4;
    u32::from_ne_bytes(buf[at..at + 4].try_into().expect("u32 slot"))
}

fn write_u32(buf: &mut [u8], word: usize, value: u32) {
    let at = word * 4;
    buf[at..at + 4].copy_from_slice(&value.to_ne_bytes());
}

struct Worklist<'a> {
    head: u32,
    heights: &'a mut [u8],
    links: &'a mut [u8],
    flags: &'a mut [u8],
    limit: u32,
    max_stack: u32,
    reachable: usize,
}

impl Worklist<'_> {
    fn seed(&mut self, offset: u64, height: u32) -> Result<()> {
        if offset & 1 != 0 {
            return Err(Error::Alignment);
        }
        if height > self.limit {
            return Err(Error::Range);
        }
        let word = usize::try_from(offset / 2).map_err(|_| Error::Range)?;
        let flag = self.flags.get_mut(word).ok_or(Error::Range)?;
        if *flag & FLAG_START == 0 {
            return Err(Error::Invalid);
        }
        if *flag & FLAG_VISITED != 0 {
            let existing = read_u32(self.heights, word);
            if existing != height {
                return Err(Error::Invalid);
            }
            return Ok(());
        }
        *flag |= FLAG_VISITED;
        write_u32(self.heights, word, height);
        write_u32(self.links, word, self.head);
        self.head = word as u32;
        self.max_stack = self.max_stack.max(height);
        self.reachable += 1;
        Ok(())
    }

    fn pop(&mut self) -> Option<(usize, u32)> {
        if self.head == END {
            return None;
        }
        let word = self.head as usize;
        self.head = read_u32(self.links, word);
        Some((word, read_u32(self.heights, word)))
    }

    fn step(&mut self, height: u32, pop: u16, push: u16) -> Result<u32> {
        let after_pop = height.checked_sub(u32::from(pop)).ok_or(Error::Invalid)?;
        let next = after_pop
            .checked_add(u32::from(push))
            .ok_or(Error::Overflow)?;
        if next > self.limit {
            return Err(Error::Range);
        }
        self.max_stack = self.max_stack.max(next);
        Ok(next)
    }
}

/// Analyze and validate evaluation-stack heights across basic blocks and
/// exception-table edges using caller-supplied scratch memory.
///
/// Validates instruction framing, 2-byte wordcode alignment, that jump and
/// exception boundaries do not land inside `EXTENDED_ARG` or `CACHE` runs,
/// absence of stack underflow, consistent heights at join points, and
/// `max_stack <= stacksize`.
///
/// Pass `Some(&[])` for a known empty exception table; `None` returns
/// [`Error::Context`]. Use [`stack_scratch`] to size `scratch`.
pub fn analyze_stack<'a>(
    profile: Profile,
    code: &[u8],
    exception_table: Option<&[u8]>,
    stacksize: u32,
    scratch: &'a mut [u8],
) -> Result<StackMap<'a>> {
    check(profile)?;
    let len = code.len() as u64;
    let ex_iter = exceptions(exception_table, len)?;
    if code.is_empty() {
        if ex_iter.clone().next().is_some() {
            return Err(Error::Range);
        }
        return Ok(StackMap {
            max_stack: 0,
            reachable: 0,
            total: 0,
            heights: &[],
            flags: &[],
        });
    }
    if code.len() & 1 != 0 {
        return Err(Error::Truncated);
    }
    let words = code.len() / 2;
    let needed = stack_scratch(code.len())?;
    let buf = scratch.get_mut(..needed).ok_or(Error::Scratch(needed))?;
    let (heights, rest) = buf.split_at_mut(words * 4);
    let (links, flags) = rest.split_at_mut(words * 4);
    flags.fill(0);

    // Pass 1: decode every logical group, mark starts and jump targets.
    let mut ip = 0u64;
    let mut total = 0usize;
    while ip < len {
        let parsed = parse(profile, &code[ip as usize..], ip, true)?;
        let word = (ip / 2) as usize;
        flags[word] |= FLAG_START;
        if let Some(target) = parsed.target {
            if target & 1 != 0 {
                return Err(Error::Alignment);
            }
            if target >= len {
                return Err(Error::Range);
            }
            flags[(target / 2) as usize] |= FLAG_TARGET;
        }
        ip += parsed.end as u64;
        total += 1;
    }

    // Validate exception boundaries and mark handler targets.
    for entry in ex_iter.clone() {
        let e = entry?;
        if e.start >= len || e.target >= len || e.end > len {
            return Err(Error::Range);
        }
        flags[(e.start / 2) as usize] |= FLAG_TARGET;
        flags[(e.target / 2) as usize] |= FLAG_TARGET;
        if e.end < len {
            flags[(e.end / 2) as usize] |= FLAG_TARGET;
        }
    }

    // Every marked target must be a logical instruction start.
    if flags
        .iter()
        .any(|&f| f & FLAG_TARGET != 0 && f & FLAG_START == 0)
    {
        return Err(Error::Invalid);
    }

    let mut work = Worklist {
        head: END,
        heights,
        links,
        flags,
        limit: stacksize,
        max_stack: 0,
        reachable: 0,
    };

    // Seed entry block and all exception handlers.
    work.seed(0, 0)?;
    for entry in ex_iter {
        let e = entry?;
        let handler_height = e
            .depth
            .checked_add(u32::from(e.lasti))
            .and_then(|h| h.checked_add(1))
            .ok_or(Error::Overflow)?;
        work.seed(e.target, handler_height)?;
    }

    let baseline = profile.with_options(0);
    while let Some((word, height)) = work.pop() {
        let cur_ip = (word as u64) * 2;
        let parsed = parse(profile, &code[cur_ip as usize..], cur_ip, true)?;
        let raw_opcode = code[cur_ip as usize + parsed.offset];
        let next_ip = cur_ip + parsed.end as u64;
        let kind = flow(baseline, parsed.code);

        // RETURN_GENERATOR yields to the caller and resumes at the next
        // instruction (always POP_TOP) with the sent value on top of stack.
        if parsed.code == 75 {
            let resumed = work.step(height, 0, 1)?;
            if next_ip >= len {
                return Err(Error::Range);
            }
            work.seed(next_ip, resumed)?;
            continue;
        }

        match kind {
            Flow::Branch => {
                let (pop, push) = stack_io_for(profile, raw_opcode, parsed.arg, Some(true))
                    .ok_or(Error::Context)?;
                let out = work.step(height, pop, push)?;
                let target = parsed.target.ok_or(Error::Invalid)?;
                work.seed(target, out)?;
            }
            Flow::Conditional => {
                let (fall_pop, fall_push) =
                    stack_io_for(profile, raw_opcode, parsed.arg, Some(false))
                        .ok_or(Error::Context)?;
                let fall_out = work.step(height, fall_pop, fall_push)?;
                if next_ip >= len {
                    return Err(Error::Range);
                }
                work.seed(next_ip, fall_out)?;

                let (take_pop, take_push) =
                    stack_io_for(profile, raw_opcode, parsed.arg, Some(true))
                        .ok_or(Error::Context)?;
                let take_out = work.step(height, take_pop, take_push)?;
                let target = parsed.target.ok_or(Error::Invalid)?;
                work.seed(target, take_out)?;
            }
            Flow::Return => {
                let (pop, push) =
                    stack_io_for(profile, raw_opcode, parsed.arg, None).ok_or(Error::Context)?;
                let _ = work.step(height, pop, push)?;
            }
            Flow::Trap => {
                let (pop, push) =
                    stack_io_for(profile, raw_opcode, parsed.arg, None).ok_or(Error::Context)?;
                let _ = work.step(height, pop, push)?;
            }
            Flow::Next | Flow::Call | Flow::Indirect | Flow::Stop => {
                let (pop, push) =
                    stack_io_for(profile, raw_opcode, parsed.arg, None).ok_or(Error::Context)?;
                let out = work.step(height, pop, push)?;
                if next_ip >= len {
                    return Err(Error::Range);
                }
                work.seed(next_ip, out)?;
            }
        }
    }

    let max_stack = work.max_stack;
    let reachable = work.reachable;
    let (heights, rest) = buf.split_at(words * 4);
    let (_, flags) = rest.split_at(words * 4);
    Ok(StackMap {
        max_stack,
        reachable,
        total,
        heights,
        flags,
    })
}
