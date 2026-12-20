use super::*;

/// A byte stream plus its old and intended address. Each block starts at a
/// verified instruction boundary. Keep each complete A64 MOPS group together.
#[derive(Clone, Copy, Debug)]
pub struct CodeBlock<'a> {
    /// Profile of every instruction in the stream.
    pub profile: Profile,
    /// The source bytes: complete instructions, decoded in order.
    pub bytes: &'a [u8],
    /// Original address of the first byte.
    pub ip: u64,
    /// Output address of the first byte of the relocated block.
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
        Ok(self
            .decode_checked(slots, Options::default(), true, |_| ())?
            .0)
    }

    /// Decode an x86 stream through packed records for relocation. Layout
    /// never reads effects, so each statement is the full decoder's record
    /// without them: `each` receives the record and the bytes from its
    /// start, for `Inst::to_instruction`, which the caller expands where
    /// the statement belongs. `count` numbers the statements for failures.
    #[cfg(feature = "x86")]
    fn decode_x86(
        &self,
        mut each: impl FnMut(usize, &x86::Inst, &'a [u8]),
        count: &mut usize,
    ) -> Outcome<()> {
        // Validate exactly as the general stream decoder does.
        self.decoder().map_err(|f| Failure {
            statement: *count,
            reason: f.reason,
        })?;
        let d = x86::CompactDecoder::new(self.profile).map_err(|reason| Failure {
            statement: *count,
            reason,
        })?;
        let (mut at, mut ip) = (0, self.ip);
        while at < self.bytes.len() {
            let rest = &self.bytes[at..];
            let record = d.decode_inst(rest, ip, true).map_err(|reason| Failure {
                statement: *count,
                reason,
            })?;
            let len = record.len();
            each(*count, &record, rest);
            at += len;
            ip = self.profile.next_ip(ip, len as u64);
            *count += 1
        }
        Ok(())
    }

    /// As [Self::decode_in]. Also return the first statement that the layout
    /// statement check rejects under `options`, while it is still in cache.
    /// Unless `complete`, x86 statements omit effects, which layout never
    /// reads. `each` receives every statement stored in a slot, in order,
    /// while it is in cache.
    fn decode_checked<'b>(
        &self,
        slots: &'b mut [Statement<'a>],
        options: Options<'_>,
        complete: bool,
        mut each: impl FnMut(&Statement<'a>),
    ) -> Outcome<(Block<'b>, Option<usize>)>
    where
        'a: 'b,
    {
        let mut count = 0;
        let mut rejected = None;
        let mut keep = |count: usize, i: Instruction<'a>, slots: &mut [Statement<'a>]| {
            if let Some(slot) = slots.get_mut(count) {
                // Every instruction of one stream has the same profile.
                if rejected.is_none() && layout::rejects(Some(i.profile), &i, options) {
                    rejected = Some(count);
                }
                *slot = Statement::Instruction(i);
                each(slot)
            }
        };
        #[cfg(feature = "x86")]
        let packed = !complete && self.profile.target == Target::X86;
        #[cfg(not(feature = "x86"))]
        let packed = {
            let _ = complete;
            false
        };
        if packed {
            // Each record is expanded straight into its slot: a copy of
            // the 300-byte statement from the stack cost as much as the
            // expansion.
            #[cfg(feature = "x86")]
            self.decode_x86(
                |n, record, rest| {
                    if let Some(slot) = slots.get_mut(n) {
                        let i = expand(record, self.profile, rest, slot);
                        // Every instruction of one stream has the same profile.
                        if rejected.is_none() && layout::rejects(Some(i.profile), i, options) {
                            rejected = Some(n);
                        }
                        each(slot)
                    }
                },
                &mut count,
            )?
        } else {
            for result in self.decoder()? {
                let i = result.map_err(|f| Failure {
                    statement: count,
                    reason: f.error,
                })?;
                keep(count, i.edit(), slots);
                count += 1
            }
        }
        if slots.len() < count {
            return Err(Failure {
                statement: slots.len(),
                reason: Error::Scratch(count),
            });
        }
        let block = Block {
            base: self.base,
            statements: &slots[..count],
        };
        Ok((block, rejected))
    }
}
/// `record.to_instruction(profile, source)`, built in `slot` field by field
/// as `Inst::to_instruction` builds it. Returning the 300-byte record and
/// storing it in the slot cost a copy of each statement.
#[cfg(feature = "x86")]
#[inline(always)]
fn expand<'s, 'a>(
    record: &x86::Inst,
    profile: Profile,
    source: &'a [u8],
    slot: &'s mut Statement<'a>,
) -> &'s Instruction<'a> {
    let bytes = &source[..source.len().min(record.len())];
    let fresh = Instruction::new(
        profile,
        record.ip(),
        bytes,
        record.code(),
        record.mnemonic(),
    );
    *slot = Statement::Instruction(fresh);
    let Statement::Instruction(i) = slot else {
        unreachable!("the slot was just set")
    };
    i.advance = record.len() as u64;
    i.opcode_offset = record.opcode_offset();
    i.operands = record.operands();
    i.modifiers = record.modifiers();
    i.flow = record.flow();
    i.available = record.is_available();
    i
}

/// The sizes of a successful [relocate], [relocate_with] or
/// [relocate_with_pairs].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Relocated {
    /// Number of bytes written to the start of the output.
    pub bytes: usize,
    /// Number of decoded instructions, which is also the number of slots
    /// and map entries used.
    pub instructions: usize,
}
/// Convert a single stream without a heap. For multiple caller-owned streams
/// use CodeBlock::decode_in for each and pass the resulting blocks to assemble.
/// The slots are scratch storage: afterwards they hold the decoded
/// statements, whose x86 effects are not computed. Use
/// [CodeBlock::decode_in] for complete records.
///
/// Each map entry also holds the [Scratch] storage of its instruction. An
/// x86 instruction's entry is built as soon as the instruction is decoded,
/// while it is in cache. An instruction without relative targets is
/// encoded then, once. One with a relative branch or IP-relative operand is
/// encoded in the first sizing pass and again only when a later pass
/// changes the distance to its target. The output copies those encodings.
/// A failed layout may use the map as scratch, and so may a failure in
/// decoding here. After `Capacity` the map holds the final placement.
pub fn relocate<'a>(
    input: CodeBlock<'a>,
    slots: &mut [Statement<'a>],
    map: &mut [Mapping],
    out: &mut [u8],
) -> Outcome<Relocated> {
    relocate_with(input, slots, map, out, Options::default())
}
/// As [relocate], with the branch policy and external symbols of `options`.
pub fn relocate_with<'a>(
    input: CodeBlock<'a>,
    slots: &mut [Statement<'a>],
    map: &mut [Mapping],
    out: &mut [u8],
    options: Options<'_>,
) -> Outcome<Relocated> {
    relocate_with_pairs(input, slots, map, out, options, &[])
}

#[cfg(feature = "x86")]
#[inline(never)]
fn relocate_x86_with_pairs<'a>(
    input: CodeBlock<'a>,
    slots: &mut [Statement<'a>],
    map: &mut [Mapping],
    out: &mut [u8],
    options: Options<'_>,
    pairs: &[PagePair],
) -> Outcome<Relocated> {
    let (mut built, engine) = layout::builder(pairs, input.profile, options);
    let (b, rejected) = decode_x86_built(&input, slots, map, options, &mut built, &engine)?;
    precede(pairs, rejected)?;
    let profile = (!b.statements.is_empty()).then_some(input.profile);
    let bytes = layout::assemble_built(&[b], map, out, options, pairs, profile, built)?;
    Ok(Relocated {
        bytes,
        instructions: b.statements.len(),
    })
}

#[cfg(feature = "x86")]
#[inline(never)]
fn decode_x86_built<'a, 'b>(
    input: &CodeBlock<'a>,
    slots: &'b mut [Statement<'a>],
    map: &mut [Mapping],
    options: Options<'_>,
    built: &mut varcha_layout::Builder<'_>,
    engine: &impl varcha_layout::Engine,
) -> Outcome<(Block<'b>, Option<usize>)>
where
    'a: 'b,
{
    input.decode_checked(slots, options, false, |s| built.push(engine, s, map))
}

#[inline(never)]
fn decode_generic_checked<'a, 'b>(
    input: &CodeBlock<'a>,
    slots: &'b mut [Statement<'a>],
    options: Options<'_>,
) -> Outcome<(Block<'b>, Option<usize>)>
where
    'a: 'b,
{
    input.decode_checked(slots, options, false, |_| ())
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
    // An x86 statement's map entry is built as soon as the statement is
    // decoded, while it is in cache, which spares layout a second pass
    // over the slots.
    #[cfg(feature = "x86")]
    if input.profile.target == Target::X86 {
        return relocate_x86_with_pairs(input, slots, map, out, options, pairs);
    }
    let (b, rejected) = decode_generic_checked(&input, slots, options)?;
    precede(pairs, rejected)?;
    let profile = (!b.statements.is_empty()).then_some(input.profile);
    let bytes = layout::assemble_checked(&[b], map, out, options, pairs, profile)?;
    Ok(Relocated {
        bytes,
        instructions: b.statements.len(),
    })
}

/// The checks of assemble_with_pairs, in its order, with the statement
/// check already made during decoding.
fn precede(pairs: &[PagePair], rejected: Option<usize>) -> Outcome<()> {
    #[cfg(not(feature = "arm"))]
    if let Some(pair) = pairs.first() {
        return Err(Failure {
            statement: pair.statement,
            reason: Error::Profile,
        });
    }
    let _ = pairs;
    if let Some(statement) = rejected {
        return Err(Failure {
            statement,
            reason: Error::Profile,
        });
    }
    Ok(())
}
/// Relocate several streams into allocated output, as
/// [relocate_owned_with] with default options.
#[cfg(feature = "alloc")]
pub fn relocate_owned(
    inputs: &[CodeBlock<'_>],
) -> Outcome<(alloc::vec::Vec<u8>, alloc::vec::Vec<Mapping>)> {
    relocate_owned_with(inputs, Options::default())
}
/// As [relocate_owned_with_pairs], without page pairs. Each stream becomes
/// one block at its base. Returns the packed output and one mapping per
/// decoded instruction.
#[cfg(feature = "alloc")]
pub fn relocate_owned_with(
    inputs: &[CodeBlock<'_>],
    options: Options<'_>,
) -> Outcome<(alloc::vec::Vec<u8>, alloc::vec::Vec<Mapping>)> {
    relocate_owned_with_pairs(inputs, options, &[])
}

#[cfg(all(feature = "alloc", feature = "x86"))]
#[inline(never)]
fn decode_owned_x86<'a>(
    input: &CodeBlock<'a>,
    data: &mut alloc::vec::Vec<Statement<'a>>,
) -> Outcome<()> {
    let mut count = data.len();
    input.decode_x86(
        |_, record, rest| {
            data.push(Statement::Instruction(
                record.to_instruction(input.profile, rest),
            ))
        },
        &mut count,
    )
}

#[cfg(feature = "alloc")]
#[inline(never)]
fn decode_owned_generic<'a>(
    input: &CodeBlock<'a>,
    data: &mut alloc::vec::Vec<Statement<'a>>,
) -> Outcome<()> {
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
    Ok(())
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
        // The statements stay internal, so x86 skips effects as above.
        #[cfg(feature = "x86")]
        if input.profile.target == Target::X86 {
            decode_owned_x86(input, &mut data)?;
            ranges.push((input.base, start..data.len()));
            continue;
        }
        decode_owned_generic(input, &mut data)?;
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

#[cfg(all(test, feature = "x86"))]
mod tests {
    use super::*;

    /// The general path: decode into the slots, then the checked assembler.
    fn reference<'a>(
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

    /// Relocation checks statements while decoding, with the same result,
    /// output, map and error precedence as the general path.
    #[test]
    fn decoding_check_matches_assembler_check() {
        // A short jump, an AVX add, which needs a feature, and a return.
        let code: &[u8] = &[0xeb, 0x04, 0xc5, 0xf8, 0x58, 0xc1, 0xc3];
        let profiles = [
            x86::DEFAULT,
            x86::DEFAULT.with_options(0),
            Profile::new(Target::X86, 32),
        ];
        let pairs = [PagePair::absolute(1, 0x1000, 0)];
        for profile in profiles {
            for branches in [
                BranchPolicy::Widen,
                BranchPolicy::Exact,
                BranchPolicy::A64VeneerIp0,
            ] {
                for pairs in [&[][..], &pairs[..]] {
                    for slots in [1, 3, 4] {
                        for base in [0x2000, 0x1000_0000] {
                            let input = CodeBlock {
                                profile,
                                bytes: code,
                                ip: 0x1000,
                                base,
                            };
                            let options = Options {
                                branches,
                                symbols: &[],
                            };
                            let mut a = (
                                [Statement::Data(&[]); 4],
                                [Mapping::default(); 4],
                                [0u8; 32],
                            );
                            let mut b = (
                                [Statement::Data(&[]); 4],
                                [Mapping::default(); 4],
                                [0u8; 32],
                            );
                            let x = relocate_with_pairs(
                                input,
                                &mut a.0[..slots],
                                &mut a.1,
                                &mut a.2,
                                options,
                                pairs,
                            );
                            let y = reference(
                                input,
                                &mut b.0[..slots],
                                &mut b.1,
                                &mut b.2,
                                options,
                                pairs,
                            );
                            assert_eq!(x, y, "{profile:?} {branches:?} {pairs:?} {slots}");
                            // Relocation builds the map while it decodes, so
                            // a failure before layout leaves it unspecified.
                            if !matches!(y, Err(f) if matches!(f.reason, Error::Profile | Error::Scratch(_)))
                            {
                                assert_eq!(a.1, b.1);
                            }
                            assert_eq!(a.2, b.2);
                        }
                    }
                }
            }
        }
    }
}
