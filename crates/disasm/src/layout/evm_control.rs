//! Explicit EVM control declarations. A label on a plain PUSH is data.
//! Only a declared PUSH followed by JUMP or JUMPI proves the stack source.
use super::*;

pub(super) fn declared(i: &Instruction<'_>) -> bool {
    i.profile.target == Target::Evm
        && i.modifiers & evm::JUMP_TARGET != 0
        && evm::push_width(i.code).is_some()
}

fn error(statement: usize) -> Failure {
    Failure {
        statement,
        reason: Error::Context,
    }
}

fn instruction<'a>(blocks: &[Block<'a>], point: &Mapping) -> Option<Instruction<'a>> {
    blocks[point.block].statements[point.index].instruction()
}

fn destination(
    blocks: &[Block<'_>],
    map: &[Mapping],
    symbols: &[Symbol],
    n: usize,
    i: &Instruction<'_>,
) -> Outcome<()> {
    let point = map[n];
    let Operand::Target(old) = i.operands[0] else {
        return Err(error(n));
    };
    let address = match blocks[point.block].statements[point.index] {
        Statement::Reference(_, 0, label) => {
            varcha_layout::lookup_label(map, symbols, label).map_err(|_| error(n))?
        }
        Statement::Instruction(_) if point.source.is_some() => {
            // An unmapped old address coinciding with a new JUMPDEST is
            // still external. Require an explicit binding to redirect it.
            let dest = map
                .iter()
                .find(|m| m.source == Some((old, 1)))
                .ok_or(error(n))?;
            if !instruction(blocks, dest).is_some_and(|j| j.bytes == [0x5b]) {
                return Err(error(n));
            }
            dest.ip
        }
        Statement::Instruction(_) => old,
        _ => return Err(error(n)),
    };
    // A symbol or a literal 5b inside Data is insufficient. Verify the
    // target against a real instruction and check payload boundaries below.
    let valid = map.iter().any(|m| {
        m.ip == address && m.len == 1 && instruction(blocks, m).is_some_and(|j| j.code == 0x5b)
    });
    if valid { Ok(()) } else { Err(error(n)) }
}

// How many bytes are still consumed by a preceding raw PUSH? Padding is
// periodic, so its contribution takes constant time even for very large Align.
fn data_tail(data: &[u8], mut skip: usize) -> usize {
    while skip < data.len() {
        skip += 1 + evm::push_width(data[skip].into()).unwrap_or(0);
    }
    skip - data.len()
}

fn padding_tail(count: usize, fill: u8, skip: usize) -> usize {
    if skip >= count {
        return skip - count;
    }
    let stride = 1 + evm::push_width(fill.into()).unwrap_or(0);
    (stride - (count - skip) % stride) % stride
}

// Packed output order need not match address order. Walk each supplied
// contiguous region from its lowest address. A disjoint block begins a new
// region at a caller-declared code boundary. Labels never reset a pending PUSH.
fn boundaries(blocks: &[Block<'_>], map: &[Mapping]) -> Outcome<()> {
    let mut end = 0;
    let mut skip = 0;
    while let Some((first, head)) = map
        .iter()
        .enumerate()
        .filter(|(_, m)| m.len != 0 && m.ip >= end)
        .min_by_key(|(_, m)| m.ip)
    {
        if head.ip != end {
            skip = 0;
        }
        for (k, m) in map[first..]
            .iter()
            .take_while(|m| m.block == head.block)
            .enumerate()
        {
            match blocks[m.block].statements[m.index] {
                Statement::Data(data) => skip = data_tail(data, skip),
                Statement::Align { fill, .. } => skip = padding_tail(m.len, fill, skip),
                Statement::Bind(_) => (),
                _ if skip != 0 => return Err(error(first + k)),
                _ => (),
            }
            end = m.ip + m.len as u64;
        }
    }
    Ok(())
}

pub(super) fn validate(blocks: &[Block<'_>], map: &[Mapping], symbols: &[Symbol]) -> Outcome<()> {
    let mut pending = None;
    let mut control = false;
    for (n, m) in map.iter().enumerate() {
        let s = blocks[m.block].statements[m.index];
        if matches!(s, Statement::Bind(_)) {
            continue;
        }
        let Some(i) = s.instruction() else {
            if let Some((origin, _)) = pending {
                return Err(error(origin));
            }
            continue;
        };
        if i.profile.target != Target::Evm {
            // The facade checked that every typed instruction has one ISA.
            return Ok(());
        }
        if let Some((start, len)) = m.source
            && let Some(width) = evm::push_width(i.bytes[0].into())
            && len <= width
        {
            // The missing suffix is virtual zero padding at EOF, never an
            // independent source instruction in the same address space.
            if map.iter().any(|other| {
                other
                    .source
                    .is_some_and(|(addr, _)| addr > start && addr - start <= width as u64)
            }) {
                return Err(error(n));
            }
        }
        let jump = matches!(i.code, 0x56 | 0x57);
        if let Some((origin, source_end)) = pending.take() {
            if !jump || m.block != map[origin].block {
                return Err(error(origin));
            }
            if let (Some(expected), Some((old, _))) = (source_end, m.source)
                && expected != old
            {
                return Err(error(n));
            }
        } else if jump && m.source.is_some() {
            return Err(error(n));
        }
        if declared(&i) {
            destination(blocks, map, symbols, n, &i)?;
            control = true;
            pending = Some((n, m.source.map(|(start, len)| start + len as u64)));
        }
    }
    if let Some((origin, _)) = pending {
        return Err(error(origin));
    }
    if control {
        boundaries(blocks, map)?;
    }
    Ok(())
}
