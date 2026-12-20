//! Explicit instruction-only A64 long transfers. Only the taken path
//! materializes an address. BLR is always last, so its LR points past the
//! entire expansion and never at address data or a local skip.
use super::*;
use Operand::{Imm, Reg, Target as To};

/// Resource and placement information for one generated A64 veneer.
/// All counts are in four-byte instructions. These effects exclude the
/// destination's own behavior. On fallthrough no general register is written.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct A64Veneer {
    /// Architectural register number, 16 (IP0) or 17 (IP1).
    pub scratch: u8,
    /// Guard instructions before the address sequence, zero to two.
    pub guard_words: u8,
    /// Two for ADRP plus ADD, four for MOVZ plus three MOVKs.
    pub address_words: u8,
    /// X registers written on the taken path, including LR for calls.
    pub gpr_written: u32,
    /// Next branch type, 01 for BR via IP0/IP1 and 10 for BLR.
    pub btype: u8,
    /// Value written to X30 by the final BLR. BR leaves X30 untouched.
    pub return_ip: Option<u64>,
}

impl A64Veneer {
    /// Complete sequence size, including a possible conditional guard.
    pub fn len_bytes(self) -> usize {
        (usize::from(self.guard_words) + usize::from(self.address_words) + 1) * 4
    }
}

fn always(i: &Instruction<'_>) -> bool {
    matches!(i.code, 0x5400_0000 | 0x5400_0010) && arm::condition(i).is_some_and(|c| c >= 14)
}

// B.AL and B.NV both branch unconditionally. Do not invert either.
// Try ordinary B before using any scratch register.
pub(super) fn promote_always(i: &mut Instruction<'_>) -> bool {
    if !always(i) || !matches!(i.operands[0], To(_)) {
        return false;
    }
    let mut check = *i;
    check.operands[0] = To(i.ip);
    if arm::encode(&check, i.ip, &mut [0; 4]).is_err() {
        return false;
    }
    i.code = 0x1400_0000;
    i.mnemonic = "b";
    i.modifiers = 0;
    i.flow = Flow::Branch;
    true
}

pub(super) fn select(
    i: &Instruction<'_>,
    previous: Expansion,
    policy: BranchPolicy,
) -> Option<Expansion> {
    use Expansion::*;
    let ip0 = policy.a64_scratch()? == 16;
    if previous == Expansion::None {
        if let Some(direct) = arm_branch::select(i, previous, BranchPolicy::Direct) {
            return Some(direct);
        }
        if !matches!(i.code, 0x1400_0000 | 0x9400_0000) {
            return Option::None;
        }
    }
    match previous {
        None | ConditionalDirect | CountedDirect => Some(if ip0 { A64PageIp0 } else { A64PageIp1 }),
        A64PageIp0 => Some(A64WideIp0),
        A64PageIp1 => Some(A64WideIp1),
        _ => Option::None,
    }
}

fn slot(i: &Instruction<'_>) -> Result<usize> {
    arm::branch64::Form::of(i).ok_or(Error::Operand)?;
    i.operands()
        .iter()
        .position(|o| matches!(o, To(_)))
        .ok_or(Error::Operand)
}

/// Inspect an emitted or proposed veneer using the original instruction, its
/// output IP and the map's expansion kind. The original target may be a label
/// placeholder. Reach and final landing checks belong to layout.
pub fn a64_veneer_info(i: &Instruction<'_>, ip: u64, expansion: Expansion) -> Result<A64Veneer> {
    if i.profile.target != Target::Arm || i.profile.mode != 64 || !i.available {
        return Err(Error::Profile);
    }
    let scratch = expansion.a64_scratch().ok_or(Error::Operand)?;
    let address_words = if matches!(expansion, Expansion::A64PageIp0 | Expansion::A64PageIp1) {
        2
    } else {
        4
    };
    let mut template = *i;
    template.operands[slot(i)?] = To(ip);
    arm::encode(&template, ip, &mut [0; 4])?;
    let guard_words = if matches!(i.code, 0x1400_0000 | 0x9400_0000) || always(i) {
        0
    } else {
        arm_branch::guard_count(i).ok_or(Error::Operand)?
    };
    let call = i.code == 0x9400_0000;
    let end = ip
        .checked_add(u64::from(guard_words + address_words + 1) * 4)
        .ok_or(Error::Overflow)?;
    Ok(A64Veneer {
        scratch,
        guard_words,
        address_words,
        gpr_written: (1 << scratch) | (u32::from(call) << 30),
        btype: if call { 2 } else { 1 },
        return_ip: call.then_some(end),
    })
}

pub(super) fn encode(
    i: &Instruction<'_>,
    ip: u64,
    expansion: Expansion,
    out: &mut [u8],
) -> Result<usize> {
    let info = a64_veneer_info(i, ip, expansion)?;
    let mut bytes = [0; 28];
    let (guard, target) = if info.guard_words != 0 {
        arm_branch::guard(i, ip, u64::from(info.address_words + 1) * 4, &mut bytes)?
    } else {
        let To(target) = i.operands[0] else {
            return Err(Error::Operand);
        };
        (0, target)
    };
    if target & 3 != 0 {
        return Err(Error::Alignment);
    }
    let base = ip + guard as u64;
    let reg = Reg(32 + u16::from(info.scratch));
    if info.address_words == 2 {
        // Reuse the page association's checked, nonwrapping signed reach.
        let mut high = Instruction::new(i.profile, base, &[], 0x9000_0000, "adrp");
        high.modifiers = arm::PAGE;
        high.operands[..2].copy_from_slice(&[reg, To(base & !4095)]);
        let mut low = Instruction::new(i.profile, base + 4, &[], 0x9100_0000, "add");
        low.operands[..4].copy_from_slice(&[reg, reg, Imm(0), Imm(0)]);
        arm::page::Head::new(high)?
            .pair(low)?
            .encode(base, target, &mut bytes[guard..])?;
    } else {
        // Fixed four-word address sequence. No literal or data read is needed.
        for n in 0..4 {
            let at = base + 4 * n;
            let (code, name) = if n == 0 {
                (0xd280_0000, "movz")
            } else {
                (0xf280_0000, "movk")
            };
            let mut word = Instruction::new(i.profile, at, &[], code, name);
            let shift = n * 16;
            word.operands[..3].copy_from_slice(&[reg, Imm(target >> shift & 65535), Imm(shift)]);
            arm::encode(&word, at, &mut bytes[guard + 4 * n as usize..])?;
        }
    }
    let offset = info.len_bytes() - 4;
    let at = ip + offset as u64;
    let mut transfer = Instruction::new(i.profile, at, &[], 0xd61f_0000, "br");
    if info.return_ip.is_some() {
        transfer.code = 0xd63f_0000;
        transfer.mnemonic = "blr";
        transfer.modifiers = arm::LINK;
    }
    transfer.operands[0] = reg;
    arm::encode(&transfer, at, &mut bytes[offset..])?;
    emit(out, &bytes[..info.len_bytes()])
}

// Guarded pages admit BR IP0/IP1 at BTI c, j or jc and BLR at c or jc.
// The strict policy intentionally requires an explicit instruction, even
// where an implementation accepts additional indirect landing instructions.
fn landing(i: &Instruction<'_>, call: bool) -> bool {
    match arm::system::Hint::of(i).map(|h| h.immediate()) {
        Some(34 | 38) => true,
        Some(36) => !call,
        _ => false,
    }
}

#[inline(never)]
pub(super) fn validate(
    driver: &Driver<'_>,
    blocks: &[Block<'_>],
    map: &[Mapping],
    options: Options<'_>,
) -> Outcome<()> {
    use varcha_layout::Engine;
    if !map.iter().any(|m| m.expansion.a64_scratch().is_some()) {
        return Ok(());
    }
    let strict = matches!(
        options.branches,
        BranchPolicy::A64BtiIp0 | BranchPolicy::A64BtiIp1
    );
    for (statement, &s) in blocks.iter().flat_map(|b| b.statements).enumerate() {
        let Some(i) = s.instruction() else { continue };
        if !driver.control_target(&i) || !i.operands().iter().any(|o| matches!(o, To(_))) {
            continue;
        }
        let source = map[statement];
        let fail = |reason| Failure { statement, reason };
        let prepared = varcha_layout::prepare(driver, s, source, map, options).map_err(fail)?;
        let indirect = source.expansion.a64_scratch().is_some();
        for operand in prepared.operands() {
            let &To(target) = operand else { continue };
            let Some(point) = map
                .iter()
                .find(|m| target >= m.ip && target - m.ip < m.len as u64)
            else {
                if indirect && strict {
                    return Err(fail(Error::Context));
                }
                continue;
            };
            // Prevent numeric and imported direct targets from bypassing the
            // guard or materialization. A landing must be an instruction start.
            if point.ip != target && (indirect || point.expansion.a64_scratch().is_some()) {
                return Err(fail(Error::Context));
            }
            if !indirect {
                continue;
            }
            let dest = blocks[point.block].statements[point.index]
                .instruction()
                .ok_or_else(|| fail(Error::Context))?;
            if point.group_index != 0 || strict && !landing(&dest, prepared.code == 0x9400_0000) {
                return Err(fail(Error::Context));
            }
        }
    }
    Ok(())
}

pub(super) fn observe(
    part: Part,
    expansion: Expansion,
    i: &Instruction<'_>,
    data: &[u8],
    label: Option<Label>,
    visit: &mut impl FnMut(Record),
) -> Result<()> {
    let info = a64_veneer_info(i, part.ip, expansion)?;
    if data.len() != info.len_bytes() {
        return Err(Error::Context);
    }
    let guard = usize::from(info.guard_words);
    let at = |word: usize| part.ip + word as u64 * 4;
    let decode = |word: usize| {
        step(
            i.profile,
            &data[word * 4..],
            at(word),
            State::default(),
            true,
        )
        .map(|p| p.0)
    };
    let target = if info.address_words == 2 {
        arm::page::Head::new(decode(guard)?)?
            .pair(decode(guard + 1)?)?
            .address()
    } else {
        let mut target = 0;
        for n in 0..4 {
            let Imm(bits) = decode(guard + n)?.operands[1] else {
                return Err(Error::Context);
            };
            target |= bits << (16 * n);
        }
        target
    };
    // Reconstruct from the actual emitted fields, checking the complete
    // register, link, shift, predicate and local-edge sequence before visiting.
    let mut original = *i;
    original.operands[slot(i)?] = To(target);
    let mut check = [0; 28];
    let len = encode(&original, part.ip, expansion, &mut check)?;
    if &check[..len] != data {
        return Err(Error::Context);
    }
    let words = len / 4;
    for n in 0..words {
        let offset = part.offset + n * 4;
        visit(Record::Part(Part {
            ip: at(n),
            offset,
            len: 4,
            ..part
        }));
        if n + 1 == words {
            break; // BR and BLR consume a register, with no encoded address.
        }
        let (base, target, label) = if n < guard {
            (
                at(n),
                if n == 0 && guard == 2 {
                    at(2)
                } else {
                    at(words)
                },
                None,
            )
        } else if info.address_words == 2 {
            let page = if n == guard { at(n) } else { target };
            (page & !4095, target, label)
        } else {
            (0, target, label)
        };
        visit(Record::Fixup(Fixup {
            statement: part.statement,
            kind: FieldKind::Instruction,
            offset,
            len: 4,
            base,
            address_bits: 0,
            target,
            label,
        }));
    }
    Ok(())
}
