//! Inspect finalized bytes, including expanded transfers, in packed output order.
use super::*;

/// What the bytes of a [Part] hold.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum PartKind {
    /// One encoded instruction. An expanded transfer reports one part per
    /// emitted instruction.
    Instruction = 1,
    /// The bytes of a Data statement.
    Data,
    /// The fill bytes of an Align statement.
    Padding,
    /// The inline 8-byte little-endian address of an x86 indirect expansion.
    Literal,
}
/// A span of the packed output that belongs to one statement. Data and
/// Align statements report one part even when they emit no bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Part {
    /// Flat index of the statement that emitted the bytes.
    pub statement: usize,
    /// What the bytes hold.
    pub kind: PartKind,
    /// Output address of the first byte, linear as in [Mapping::ip].
    pub ip: u64,
    /// Byte offset of the first byte in the packed output.
    pub offset: usize,
    /// Number of bytes.
    pub len: usize,
}
/// How a [Fixup] field encodes its target.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum FieldKind {
    /// Signed byte displacement added to base modulo 2^address_bits.
    Relative = 1,
    /// Little-endian absolute address.
    Absolute,
    /// Use the target's encoder to change a bitfield or a scaled offset.
    Instruction,
    /// Big-endian address in a labeled or declared control EVM PUSH.
    #[cfg(feature = "evm")]
    BigEndian,
}
/// Locations are packed output byte offsets. Fields are observations of the
/// finalized encoding. Only explicitly labeled data is interpreted as an address.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Fixup {
    /// Flat index of the statement whose output holds the field.
    pub statement: usize,
    /// How the field encodes `target`.
    pub kind: FieldKind,
    /// Byte offset of the field in the packed output. For an Instruction
    /// field, the offset of the whole instruction.
    pub offset: usize,
    /// Length of the field in bytes. For an Instruction field, the length of
    /// the whole instruction.
    pub len: usize,
    /// The address the field is relative to. For a Relative field, the
    /// address the displacement is added to, such as the end of an x86
    /// instruction. For an Instruction field, the instruction's address or,
    /// for an A64 page field, the 4 KiB page the field is relative to. Zero
    /// for Absolute fields and for fields holding absolute bits, such as
    /// A64 MOVZ and MOVK.
    pub base: u64,
    /// Arithmetic width for relative fixups. Zero for other field kinds.
    pub address_bits: u8,
    /// The full address the field encodes, decoded from the output.
    pub target: u64,
    /// The label that names the target: that of a Reference statement, or
    /// of a page pair with a label target when visited with
    /// [visit_layout_with_pairs]. `None` for the local edges of an
    /// expansion and for fields the label does not name.
    pub label: Option<Label>,
}
/// An item that [visit_layout] reports, in packed output order. Each part
/// precedes the fixups of the fields inside it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Record {
    /// A span of output bytes.
    Part(Part),
    /// An address field inside the preceding part.
    Fixup(Fixup),
}

/// Count the visitor records without allocating or materializing any output.
/// The map must come from a successful layout or its final Capacity check.
pub fn layout_record_count(blocks: &[Block<'_>], map: &[Mapping]) -> Result<usize> {
    let mut total = 0usize;
    let mut points = map.iter();
    for (block, b) in blocks.iter().enumerate() {
        for (index, s) in b.statements.iter().enumerate() {
            let m = points.next().ok_or(Error::Context)?;
            if (m.block, m.index) != (block, index) {
                return Err(Error::Context);
            }
            // The final BR or BLR of an A64 veneer has no address field.
            // Other expanded parts each have one field, including literals.
            let records = match m.expansion {
                Expansion::JumpIndirect | Expansion::ConditionalDirect => 4,
                Expansion::CountedDirect
                | Expansion::CallIndirect
                | Expansion::ConditionalIndirect => 6,
                Expansion::CountedIndirect => 8,
                // ADRP and the first low field carry the address. A final
                // load at offset zero has none.
                Expansion::A64LiteralPage | Expansion::A64LiteralIp0 | Expansion::A64LiteralIp1 => {
                    match m.len {
                        8 => 4,
                        12 => 5,
                        _ => return Err(Error::Context),
                    }
                }
                Expansion::A64PageIp0
                | Expansion::A64PageIp1
                | Expansion::A64WideIp0
                | Expansion::A64WideIp1 => {
                    #[cfg(feature = "arm")]
                    {
                        let i = s.instruction().ok_or(Error::Context)?;
                        let info = a64_veneer_info(&i, m.ip, m.expansion)?;
                        if m.len != info.len_bytes() {
                            return Err(Error::Context);
                        }
                        2 * (m.len / 4) - 1
                    }
                    #[cfg(not(feature = "arm"))]
                    return Err(Error::Profile);
                }
                Expansion::None => match s {
                    Statement::Bind(_) => 0,
                    Statement::Data(_) | Statement::Align { .. } => 1,
                    Statement::Instruction(i) | Statement::Reference(i, ..) => {
                        match i.profile.target {
                            Target::Arm if page::grouped(i, *m) => 2,
                            #[cfg(feature = "cil")]
                            Target::Cil if i.code == 0x45 => 1 + cil::switch_targets(i)?.len(),
                            #[cfg(feature = "evm")]
                            Target::Evm => {
                                1 + usize::from(
                                    matches!(s, Statement::Reference(..))
                                        || evm_control::declared(i),
                                )
                            }
                            #[cfg(feature = "riscv")]
                            Target::Riscv if riscv_pcrel_reference(s) => 2,
                            _ => {
                                1 + i
                                    .operands
                                    .iter()
                                    .filter(|o| {
                                        matches!(
                                            o,
                                            Operand::Target(_)
                                                | Operand::Mem(Memory {
                                                    target: Some(_),
                                                    ..
                                                })
                                        )
                                    })
                                    .count()
                                    + usize::from(absolute_reference(s).is_some())
                            }
                        }
                    }
                },
            };
            total = total.checked_add(records).ok_or(Error::Overflow)?;
        }
    }
    if points.next().is_some() {
        return Err(Error::Context);
    }
    Ok(total)
}

#[cfg(feature = "riscv")]
fn riscv_pcrel_reference(s: &Statement<'_>) -> bool {
    match s {
        Statement::Reference(i, slot, _) if i.profile.target == Target::Riscv => {
            (i.code == riscv::Form::Auipc as u32
                && *slot == 1
                && !matches!(i.operands[1], Operand::Target(_)))
                || (matches!(
                    riscv::Form::from_code(i.code),
                    Some(riscv::Form::Addi | riscv::Form::Jalr)
                ) && *slot == 2
                    && !matches!(i.operands[2], Operand::Target(_)))
        }
        _ => false,
    }
}

/// The operand of a reference that binds an absolute address other than a
/// direct or PC-relative target: an x86 absolute memory address, address
/// immediate or far pointer offset. Its fixup is reported in operand order.
fn absolute_reference(s: &Statement<'_>) -> Option<usize> {
    match s {
        #[cfg(feature = "x86")]
        Statement::Reference(i, operand, _)
            if i.profile.target == Target::X86 && x86::address_operand(i, *operand).is_some() =>
        {
            Some(*operand)
        }
        _ => None,
    }
}

#[cfg(feature = "x86")]
fn x86_record(
    p: Part,
    profile: Profile,
    b: &[u8],
    label: Option<Label>,
    absolute: Option<usize>,
    visit: &mut impl FnMut(Record),
) -> Result<usize> {
    let (i, f) = x86::decode_fields(profile, b, p.ip, true)?;
    let len = i.bytes.len();
    visit(Record::Part(Part { len, ..p }));
    for (k, op) in i.operands().iter().enumerate() {
        if absolute == Some(k) {
            // The label names this operand only. The field holds the
            // address the decoder reads back at its full width.
            let (_, target) = x86::address_operand(&i, k).ok_or(Error::Context)?;
            let field = x86::address_span(&i, &f, k).ok_or(Error::Context)?;
            visit(Record::Fixup(Fixup {
                statement: p.statement,
                kind: FieldKind::Absolute,
                offset: p.offset + field.offset as usize,
                len: field.len as usize,
                base: 0,
                address_bits: 0,
                target,
                label,
            }));
            continue;
        }
        let (target, span) = match op {
            Operand::Target(t) => (*t, f.immediate),
            Operand::Mem(Memory {
                target: Some(t), ..
            }) => (*t, f.displacement),
            _ => continue,
        };
        let field = span.ok_or(Error::Context)?;
        let label = if absolute.is_some() { None } else { label };
        let (kind, base, address_bits) = if x86::is_jmpabs(&i) {
            (FieldKind::Absolute, 0, 0)
        } else {
            let bits = match op {
                Operand::Target(_) => x86::relative_target_bits(&i, field.len),
                _ => x86::address_bits(profile, i.modifiers),
            };
            let next = p.ip.wrapping_add(len as u64) & (u64::MAX >> (64 - bits));
            (FieldKind::Relative, next, bits)
        };
        visit(Record::Fixup(Fixup {
            statement: p.statement,
            kind,
            offset: p.offset + field.offset as usize,
            len: field.len as usize,
            base,
            address_bits,
            target,
            label,
        }))
    }
    Ok(len)
}

fn instruction(
    p: Part,
    m: Mapping,
    i: &Instruction<'_>,
    data: &[u8],
    binding: Option<(usize, Label)>,
    _absolute: Option<usize>,
    visit: &mut impl FnMut(Record),
) -> Result<()> {
    let label = binding.map(|(_, l)| l);
    let _ref_slot = binding.map(|(slot, _)| slot);
    #[cfg(feature = "arm")]
    if m.expansion.a64_scratch().is_some() {
        return arm_veneer::observe(p, m.expansion, i, data, label, visit);
    }
    #[cfg(feature = "arm")]
    if m.expansion.a64_literal() {
        return arm_literal::observe(p, m.expansion, i, data, label, visit);
    }
    #[cfg(feature = "x86")]
    if i.profile.target == Target::X86 {
        let literal = !matches!(m.expansion, Expansion::None | Expansion::CountedDirect);
        let code_len = p
            .len
            .checked_sub(if literal { 8 } else { 0 })
            .ok_or(Error::Context)?;
        let mut pos = 0;
        let mut part_index = 0;
        while pos < code_len {
            let part = Part {
                offset: p.offset + pos,
                ip: p.ip.checked_add(pos as u64).ok_or(Error::Overflow)?,
                ..p
            };
            let (dest, absolute) = match m.expansion {
                Expansion::None => (label, _absolute),
                Expansion::CountedDirect if part_index == 2 => (label, None),
                _ => (None, None),
            };
            pos += x86_record(part, i.profile, &data[pos..code_len], dest, absolute, visit)?;
            part_index += 1;
        }
        if literal {
            let tail = Part {
                kind: PartKind::Literal,
                ip: p.ip.checked_add(pos as u64).ok_or(Error::Overflow)?,
                offset: p.offset + pos,
                len: 8,
                ..p
            };
            visit(Record::Part(tail));
            let addr = u64::from_le_bytes(data[pos..].try_into().map_err(|_| Error::Context)?);
            visit(Record::Fixup(Fixup {
                statement: p.statement,
                kind: FieldKind::Absolute,
                offset: tail.offset,
                len: 8,
                base: 0,
                address_bits: 0,
                target: addr,
                label,
            }));
        }
        return Ok(());
    }
    if matches!(
        m.expansion,
        Expansion::ConditionalDirect | Expansion::CountedDirect
    ) {
        return direct_sequence(p, i.profile, data, label, m.expansion, visit);
    }
    visit(Record::Part(p));
    #[cfg(feature = "evm")]
    if i.profile.target == Target::Evm && (label.is_some() || evm_control::declared(i)) {
        if data.is_empty()
            || !(0x5f..=0x7f).contains(&data[0])
            || data.len() != usize::from(data[0] - 0x5f) + 1
        {
            return Err(Error::Context);
        }
        let target = data[1..]
            .iter()
            .try_fold(0u64, |v, b| v.checked_mul(256).map(|a| a + *b as u64))
            .ok_or(Error::Overflow)?;
        visit(Record::Fixup(Fixup {
            statement: p.statement,
            kind: FieldKind::BigEndian,
            offset: p.offset + 1,
            len: p.len - 1,
            base: 0,
            address_bits: 0,
            target,
            label,
        }));
        return Ok(());
    }
    #[cfg(feature = "riscv")]
    if i.profile.target == Target::Riscv
        && label.is_some()
        && ((i.code == riscv::Form::Auipc as u32 && _ref_slot == Some(1))
            || (matches!(
                riscv::Form::from_code(i.code),
                Some(riscv::Form::Addi | riscv::Form::Jalr)
            ) && _ref_slot == Some(2)))
    {
        let (fresh, _) = step(i.profile, data, p.ip, State::default(), true)?;
        if fresh.bytes.len() != data.len() {
            return Err(Error::Context);
        }
        let (base, target) = if i.code == riscv::Form::Auipc as u32 {
            let Operand::Imm(hi20) = fresh.operands[1] else {
                return Err(Error::Context);
            };
            let disp = (((hi20 as u32) << 12) as i32) as i64;
            (p.ip, i.profile.next_ip(p.ip, disp as u64))
        } else {
            let Operand::Signed(lo12) = fresh.operands[2] else {
                return Err(Error::Context);
            };
            let auipc_ip = i.profile.next_ip(p.ip, (-4i64) as u64);
            (auipc_ip, lo12 as u64)
        };
        visit(Record::Fixup(Fixup {
            statement: p.statement,
            kind: FieldKind::Instruction,
            offset: p.offset,
            len: p.len,
            base,
            address_bits: 0,
            target,
            label,
        }));
        return Ok(());
    }
    let has_addr = i.operands.iter().any(|o| {
        matches!(
            o,
            Operand::Target(_)
                | Operand::Mem(Memory {
                    target: Some(_),
                    ..
                })
        )
    });
    #[cfg(feature = "cil")]
    let has_addr = has_addr || (i.profile.target == Target::Cil && i.code == 0x45);
    if !has_addr {
        return Ok(());
    }
    let state = match i.profile.target {
        #[cfg(feature = "arm")]
        Target::Arm => arm::predicate_state(i),
        _ => State::default(),
    };
    let (fresh, _) = step(i.profile, data, p.ip, state, true)?;
    if fresh.bytes.len() != data.len() {
        return Err(Error::Context);
    }
    #[cfg(feature = "cil")]
    let base = p.ip.wrapping_add(p.len as u64);
    #[cfg(feature = "cil")]
    if i.profile.target == Target::Cil && i.code == 0x45 {
        for (index, target) in cil::switch_targets(&fresh)?.enumerate() {
            visit(Record::Fixup(Fixup {
                statement: p.statement,
                kind: FieldKind::Relative,
                offset: p.offset + 5 + index * 4,
                len: 4,
                base,
                address_bits: 64,
                target,
                label,
            }));
        }
        return Ok(());
    }
    for op in fresh.operands() {
        let target = match op {
            Operand::Target(t)
            | Operand::Mem(Memory {
                target: Some(t), ..
            }) => *t,
            _ => continue,
        };
        #[cfg(not(feature = "cil"))]
        let (kind, offset, len, base) = (FieldKind::Instruction, p.offset, p.len, p.ip);
        #[cfg(feature = "cil")]
        let (kind, offset, len, base) = if i.profile.target == Target::Cil {
            let head = fresh.opcode_offset + 1;
            (FieldKind::Relative, p.offset + head, p.len - head, base)
        } else {
            (FieldKind::Instruction, p.offset, p.len, p.ip)
        };
        visit(Record::Fixup(Fixup {
            statement: p.statement,
            kind,
            offset,
            len,
            base,
            address_bits: if kind == FieldKind::Relative { 64 } else { 0 },
            target,
            label,
        }))
    }
    Ok(())
}

// Each instruction has one encoded target. Local edges (the inverted guard
// on Arm or a predicate and a skip on Power) do not carry the source label.
fn direct_sequence(
    p: Part,
    profile: Profile,
    data: &[u8],
    label: Option<Label>,
    expansion: Expansion,
    visit: &mut impl FnMut(Record),
) -> Result<()> {
    let mut pos = 0;
    let end = profile.next_ip(p.ip, p.len as u64);
    let taken = match profile.target {
        Target::Arm if expansion == Expansion::ConditionalDirect => end,
        Target::Arm => profile.next_ip(p.ip, 8),
        #[cfg(feature = "riscv")]
        Target::Riscv => profile.next_ip(p.ip, 8),
        #[cfg(feature = "wip-power")]
        Target::Power => profile.next_ip(p.ip, 8),
        _ => return Err(Error::Context),
    };
    let mut field = |flow, local: Option<u64>| {
        let ip = p.ip.checked_add(pos as u64).ok_or(Error::Overflow)?;
        let (ins, _) = step(profile, &data[pos..], ip, State::default(), true)?;
        let Some(&Operand::Target(target)) = ins.operands().last() else {
            return Err(Error::Context);
        };
        if ins.flow != flow || local.is_some_and(|expected| target != expected) {
            return Err(Error::Context);
        }
        let len = ins.bytes.len();
        let offset = p.offset + pos;
        visit(Record::Part(Part {
            ip,
            offset,
            len,
            ..p
        }));
        visit(Record::Fixup(Fixup {
            statement: p.statement,
            kind: FieldKind::Instruction,
            offset,
            len,
            base: ip,
            address_bits: 0,
            target,
            label: if local.is_none() { label } else { None },
        }));
        pos += len;
        Ok(())
    };
    field(Flow::Conditional, Some(taken))?;
    if expansion == Expansion::CountedDirect {
        field(Flow::Branch, Some(end))?;
    }
    field(Flow::Branch, None)?;
    if pos != data.len() {
        return Err(Error::Context);
    }
    Ok(())
}

/// Visit parts and fixups for the successful output of assemble_with. Pass the
/// original blocks and the used prefixes of the map and packed output.
/// For explicit page pairs this recovers both fields and the full address.
/// Use [visit_layout_with_pairs] to retain their symbolic labels too.
pub fn visit_layout(
    blocks: &[Block<'_>],
    map: &[Mapping],
    out: &[u8],
    visit: impl FnMut(Record),
) -> Outcome<()> {
    visit_inner(blocks, map, out, None, visit)
}

/// Visit a result of [assemble_with_pairs]. Supply the original options and
/// pair list. Each member has one Instruction fixup with the full address and
/// the same optional label. The first base is the page containing ADRP, the
/// second is the target page. The per-member offsets cover whole instructions.
pub fn visit_layout_with_pairs(
    blocks: &[Block<'_>],
    map: &[Mapping],
    out: &[u8],
    options: Options<'_>,
    pairs: &[PagePair],
    visit: impl FnMut(Record),
) -> Outcome<()> {
    for (k, pair) in pairs.iter().enumerate() {
        let statement = pair.statement;
        let failure = |reason| Failure { statement, reason };
        let m = *map.get(statement).ok_or_else(|| failure(Error::Context))?;
        let i = blocks
            .get(m.block)
            .and_then(|b| b.statements.get(m.index))
            .and_then(|s| s.instruction())
            .ok_or_else(|| failure(Error::Context))?;
        if !page::grouped(&i, m) || m.group_index != 0 {
            return Err(failure(Error::Context));
        }
        if pairs[..k]
            .iter()
            .any(|earlier| earlier.statement == statement)
        {
            return Err(failure(Error::Overlap));
        }
    }
    visit_inner(blocks, map, out, Some((pairs, options.symbols)), visit)
}

fn visit_inner(
    blocks: &[Block<'_>],
    map: &[Mapping],
    out: &[u8],
    _labels: Option<(&[PagePair], &[Symbol])>,
    mut visit: impl FnMut(Record),
) -> Outcome<()> {
    let mut n = 0;
    let mut pos = 0;
    for (block, b) in blocks.iter().enumerate() {
        let mut ip = b.base;
        for (index, s) in b.statements.iter().enumerate() {
            let failure = |reason| Failure {
                statement: n,
                reason,
            };
            let m = *map.get(n).ok_or_else(|| failure(Error::Context))?;
            if (m.block, m.index, m.offset, m.ip) != (block, index, pos, ip) {
                return Err(failure(Error::Context));
            }
            let end = pos
                .checked_add(m.len)
                .ok_or_else(|| failure(Error::Overflow))?;
            let data = out.get(pos..end).ok_or_else(|| failure(Error::Truncated))?;
            let p = Part {
                statement: n,
                kind: PartKind::Instruction,
                ip,
                offset: pos,
                len: m.len,
            };
            match s {
                Statement::Bind(_) => (),
                Statement::Data(_) => visit(Record::Part(Part {
                    kind: PartKind::Data,
                    ..p
                })),
                Statement::Align { .. } => visit(Record::Part(Part {
                    kind: PartKind::Padding,
                    ..p
                })),
                #[cfg(feature = "arm")]
                Statement::Instruction(i) if page::grouped(i, m) => {
                    if m.group_index == 0 {
                        page::observe(n, b.statements, map, out, _labels, &mut visit)
                            .map_err(failure)?;
                    } else if m.group_index != 1
                        || index == 0
                        || !b.statements[index - 1].instruction().is_some_and(|head| {
                            page::grouped(&head, map[n - 1]) && map[n - 1].group_index == 0
                        })
                    {
                        return Err(failure(Error::Context));
                    }
                }
                Statement::Instruction(i) => {
                    instruction(p, m, i, data, None, None, &mut visit).map_err(failure)?
                }
                Statement::Reference(i, slot, l) => {
                    let absolute = absolute_reference(s);
                    instruction(p, m, i, data, Some((*slot, *l)), absolute, &mut visit)
                        .map_err(failure)?
                }
            }
            ip = ip
                .checked_add(m.len as u64)
                .ok_or_else(|| failure(Error::Overflow))?;
            pos = end;
            n += 1;
        }
    }
    if n != map.len() || pos != out.len() {
        return Err(Failure {
            statement: n,
            reason: Error::Context,
        });
    }
    Ok(())
}
