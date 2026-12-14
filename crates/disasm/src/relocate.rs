use super::*;

/// A byte stream plus its old and intended address. Each block starts at a
/// verified instruction boundary. Keep each complete A64 MOPS group together.
#[derive(Clone, Copy, Debug)]
pub struct CodeBlock<'a> {
    pub profile: Profile,
    pub bytes: &'a [u8],
    pub ip: u64,
    pub base: u64,
}
impl<'a> CodeBlock<'a> {
    fn decoder(&self) -> Outcome<Decoder<'a>> {
        Decoder::with_ip(self.profile, self.bytes, self.ip).map_err(|reason| Failure {
            statement: 0,
            reason,
        })
    }
    /// Translate a boundary in this source stream to a byte offset in its
    /// relocated block. Accepts the exclusive end. The selected block must
    /// contain exactly the entries returned for this stream by [relocate]
    /// or its multi-block equivalent. Pass only the initialized map prefix.
    ///
    /// Source IPs follow the profile, including 16- and 32-bit x86 wrap.
    /// Returned offsets count emitted bytes, even when the new IP wraps.
    /// Interior offsets and inconsistent maps return [Error::Context].
    pub fn map_offset(&self, map: &[Mapping], block: usize, offset: u64) -> Result<u64> {
        check_profile(self.profile)?;
        if offset > self.bytes.len() as u64 {
            return Err(Error::Range);
        }
        let mut source = self.ip;
        let mut destination = self.base;
        let mut consumed = 0u64;
        let mut result = None;
        for (index, m) in map.iter().filter(|m| m.block == block).enumerate() {
            let (ip, len) = m.source.ok_or(Error::Context)?;
            if ip != source || len == 0 || m.index != index || m.ip != destination || m.len == 0 {
                return Err(Error::Context);
            }
            if consumed == offset {
                result = Some(destination - self.base);
            }
            source = self.profile.next_ip(source, len as u64);
            consumed = consumed.checked_add(len as u64).ok_or(Error::Overflow)?;
            destination = destination
                .checked_add(m.len as u64)
                .ok_or(Error::Overflow)?;
        }
        if consumed != self.bytes.len() as u64 || consumed == 0 {
            return Err(Error::Context);
        }
        if consumed == offset {
            return Ok(destination - self.base);
        }
        result.ok_or(Error::Context)
    }

    /// Fill caller slots and borrow only the initialized prefix. The required
    /// capacity is the total number of logical instructions in the input.
    pub fn decode_in<'b>(&self, slots: &'b mut [Statement<'a>]) -> Outcome<Block<'b>>
    where
        'a: 'b,
    {
        let mut count = 0;
        for result in self.decoder()? {
            let i = result.map_err(|f| Failure {
                statement: count,
                reason: f.error,
            })?;
            if let Some(slot) = slots.get_mut(count) {
                *slot = Statement::Instruction(i.edit())
            }
            count += 1
        }
        if slots.len() < count {
            return Err(Failure {
                statement: slots.len(),
                reason: Error::Scratch(count),
            });
        }
        Ok(Block {
            base: self.base,
            statements: &slots[..count],
        })
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Relocated {
    pub bytes: usize,
    pub instructions: usize,
}
/// Convert a single stream without a heap. For multiple caller-owned streams
/// use CodeBlock::decode_in for each and pass the resulting blocks to assemble.
pub fn relocate<'a>(
    input: CodeBlock<'a>,
    slots: &mut [Statement<'a>],
    map: &mut [Mapping],
    out: &mut [u8],
) -> Outcome<Relocated> {
    relocate_with(input, slots, map, out, Options::default())
}
pub fn relocate_with<'a>(
    input: CodeBlock<'a>,
    slots: &mut [Statement<'a>],
    map: &mut [Mapping],
    out: &mut [u8],
    options: Options<'_>,
) -> Outcome<Relocated> {
    relocate_with_pairs(input, slots, map, out, options, &[])
}

/// Relocate one stream with explicit A64 page associations. Statement indices
/// count decoded instructions. Use [PagePair::source] for moving targets.
pub fn relocate_with_pairs<'a>(
    input: CodeBlock<'a>,
    slots: &mut [Statement<'a>],
    map: &mut [Mapping],
    out: &mut [u8],
    options: Options<'_>,
    pairs: &[PagePair],
) -> Outcome<Relocated> {
    let b = input.decode_in(slots)?;
    let bytes = assemble_with_pairs(&[b], map, out, options, pairs)?;
    Ok(Relocated {
        bytes,
        instructions: b.statements.len(),
    })
}
#[cfg(feature = "alloc")]
pub fn relocate_owned(
    inputs: &[CodeBlock<'_>],
) -> Outcome<(alloc::vec::Vec<u8>, alloc::vec::Vec<Mapping>)> {
    relocate_owned_with(inputs, Options::default())
}
#[cfg(feature = "alloc")]
pub fn relocate_owned_with(
    inputs: &[CodeBlock<'_>],
    options: Options<'_>,
) -> Outcome<(alloc::vec::Vec<u8>, alloc::vec::Vec<Mapping>)> {
    relocate_owned_with_pairs(inputs, options, &[])
}

/// Relocate multiple streams. Page-pair indices count all decoded instructions
/// across the input slice. Both members must be in the same stream.
#[cfg(feature = "alloc")]
pub fn relocate_owned_with_pairs(
    inputs: &[CodeBlock<'_>],
    options: Options<'_>,
    pairs: &[PagePair],
) -> Outcome<(alloc::vec::Vec<u8>, alloc::vec::Vec<Mapping>)> {
    let mut data = alloc::vec::Vec::new();
    let mut ranges = alloc::vec::Vec::new();
    for input in inputs {
        let start = data.len();
        let d = input.decoder().map_err(|f| Failure {
            statement: start,
            reason: f.reason,
        })?;
        for result in d {
            let i = result.map_err(|f| Failure {
                statement: data.len(),
                reason: f.error,
            })?;
            data.push(Statement::Instruction(i.edit()))
        }
        ranges.push((input.base, start..data.len()))
    }
    let blocks: alloc::vec::Vec<_> = ranges
        .into_iter()
        .map(|(base, r)| Block {
            base,
            statements: &data[r],
        })
        .collect();
    assemble_owned_with_pairs(&blocks, options, pairs)
}

/// Translate code-relative boundaries in a linear source address space.
/// Use [CodeBlock::map_offset] for streams whose source IP can wrap.
/// Pass the successful map prefix only. The exclusive method end is valid,
/// while addresses inside an instruction need a target-specific policy.
pub fn map_offset(
    map: &[Mapping],
    block: usize,
    old_base: u64,
    new_base: u64,
    offset: u64,
) -> Result<u64> {
    let address = old_base.checked_add(offset).ok_or(Error::Overflow)?;
    let mut end = None;
    for m in map.iter().filter(|m| m.block == block) {
        if let Some((source, len)) = m.source {
            if source == address {
                return m.ip.checked_sub(new_base).ok_or(Error::Range);
            }
            if source.checked_add(len as u64) == Some(address) {
                end = Some(m.ip.checked_add(m.len as u64).ok_or(Error::Overflow)?)
            }
        }
    }
    end.ok_or(Error::Context)?
        .checked_sub(new_base)
        .ok_or(Error::Range)
}
