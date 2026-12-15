//! A64 literal loads beyond the 1 MiB reach of their 19-bit word offset.
//! ADRP materializes the datum's 4 KiB page in a base register, and an
//! unsigned-offset load of the same kind adds the low twelve address bits.
//! When those bits are not a multiple of the datum size, ADD applies them
//! and the load uses offset zero. A load into a general-purpose register
//! uses its own destination as the base, so no other register changes.
//! SIMD&FP loads and PRFM use the scratch register of an A64 veneer policy.
use super::*;
use Operand::{Imm, Mem, Reg, Target as To};

/// The unsigned-offset form that replaces a literal form.
struct Literal {
    code: u32,
    name: &'static str,
    /// Datum size in bytes, which scales the unsigned offset.
    size: u64,
    /// The X register of a general-purpose destination other than the zero
    /// register. It can hold the page address before the load.
    base: Option<u16>,
}

fn literal(i: &Instruction<'_>) -> Option<Literal> {
    if i.profile.target != Target::Arm || i.profile.mode != 64 {
        return None;
    }
    let (code, name, size) = match i.code {
        0x1800_0000 => (0xb940_0000, "ldr", 4),
        0x5800_0000 => (0xf940_0000, "ldr", 8),
        0x9800_0000 => (0xb980_0000, "ldrsw", 4),
        0xd800_0000 => (0xf980_0000, "prfm", 8),
        0x1c00_0000 => (0xbd40_0000, "ldr", 4),
        0x5c00_0000 => (0xfd40_0000, "ldr", 8),
        0x9c00_0000 => (0x3dc0_0000, "ldr", 16),
        _ => return None,
    };
    let base = match (i.code, i.operands[0]) {
        (0x1800_0000, Reg(r @ 0..=30)) => Some(r + 32),
        (0x5800_0000 | 0x9800_0000, Reg(r @ 32..=62)) => Some(r),
        _ => None,
    };
    Some(Literal {
        code,
        name,
        size,
        base,
    })
}

/// Whether `i` is an A64 literal load or literal PRFM.
pub(super) fn is_literal(i: &Instruction<'_>) -> bool {
    literal(i).is_some()
}

/// A general-purpose load expands under the direct policies and the A64
/// veneer policies. SIMD&FP loads and PRFM need a veneer policy's scratch
/// register. There is no further expansion.
pub(super) fn select(
    i: &Instruction<'_>,
    previous: Expansion,
    policy: BranchPolicy,
) -> Option<Expansion> {
    let l = literal(i)?;
    if previous != Expansion::None {
        return None;
    }
    let scratch = policy.a64_scratch();
    if l.base.is_some()
        && (scratch.is_some() || matches!(policy, BranchPolicy::Direct | BranchPolicy::Indirect))
    {
        return Some(Expansion::A64LiteralPage);
    }
    Some(match scratch? {
        16 => Expansion::A64LiteralIp0,
        _ => Expansion::A64LiteralIp1,
    })
}

/// Emit the expansion of literal load `i`, whose memory operand carries the
/// final datum address, at `ip`. The datum must be word aligned, as for the
/// literal form, and its page within 4 GiB of the page of `ip`.
pub(super) fn encode(
    i: &Instruction<'_>,
    ip: u64,
    kind: Expansion,
    out: &mut [u8],
) -> Result<usize> {
    let l = literal(i).ok_or(Error::Operand)?;
    let Mem(memory) = i.operands[1] else {
        return Err(Error::Operand);
    };
    let target = memory.target.ok_or(Error::Operand)?;
    let base = match kind {
        Expansion::A64LiteralPage => l.base.ok_or(Error::Operand)?,
        Expansion::A64LiteralIp0 => 32 + 16,
        Expansion::A64LiteralIp1 => 32 + 17,
        _ => return Err(Error::Operand),
    };
    if ip & 3 != 0 || target & 3 != 0 {
        return Err(Error::Alignment);
    }
    let at = |words: u64| ip.checked_add(4 * words).ok_or(Error::Overflow);
    at(2)?;
    let mut bytes = [0; 12];
    let mut high = Instruction::new(i.profile, ip, &[], 0x9000_0000, "adrp");
    high.modifiers = arm::PAGE;
    high.operands[..2].copy_from_slice(&[Reg(base), To(target & !4095)]);
    arm::encode(&high, ip, &mut bytes[..4])?;
    let low = target & 4095;
    let (offset, words) = if low % l.size == 0 {
        (low, 1)
    } else {
        let mut add = Instruction::new(i.profile, at(1)?, &[], 0x9100_0000, "add");
        add.operands[..4].copy_from_slice(&[Reg(base), Reg(base), Imm(low), Imm(0)]);
        arm::encode(&add, at(1)?, &mut bytes[4..8])?;
        (0, 2)
    };
    let mut load = Instruction::new(i.profile, at(words)?, &[], l.code, l.name);
    load.operands[0] = i.operands[0];
    load.operands[1] = Mem(Memory {
        base,
        displacement: offset as i64,
        width: memory.width,
        ..Memory::default()
    });
    let end = 4 * words as usize;
    arm::encode(&load, at(words)?, &mut bytes[end..end + 4])?;
    emit(out, &bytes[..end + 4])
}

/// Visit the parts and address fields of an emitted literal expansion,
/// after checking that re-encoding its decoded address reproduces `data`.
/// ADRP and the first low field each carry the datum address and the label.
/// The bases are the page of ADRP and the page of the datum, as for an
/// explicit page association. A final load at offset zero has no field.
pub(super) fn observe(
    part: Part,
    expansion: Expansion,
    i: &Instruction<'_>,
    data: &[u8],
    label: Option<Label>,
    visit: &mut impl FnMut(Record),
) -> Result<()> {
    if !matches!(data.len(), 8 | 12) {
        return Err(Error::Context);
    }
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
    let To(page) = decode(0)?.operands[1] else {
        return Err(Error::Context);
    };
    let low = match decode(1)?.operands {
        [_, Mem(m), ..] => u64::try_from(m.displacement).map_err(|_| Error::Context)?,
        [_, _, Imm(bits), ..] => bits,
        _ => return Err(Error::Context),
    };
    let target = page.checked_add(low).ok_or(Error::Context)?;
    let mut original = *i;
    let Mem(ref mut memory) = original.operands[1] else {
        return Err(Error::Context);
    };
    memory.target = Some(target);
    let mut check = [0; 12];
    let len = encode(&original, part.ip, expansion, &mut check)?;
    if &check[..len] != data {
        return Err(Error::Context);
    }
    for n in 0..len / 4 {
        let offset = part.offset + n * 4;
        visit(Record::Part(Part {
            ip: at(n),
            offset,
            len: 4,
            ..part
        }));
        if n == 2 {
            break;
        }
        visit(Record::Fixup(Fixup {
            statement: part.statement,
            kind: FieldKind::Instruction,
            offset,
            len: 4,
            base: if n == 0 { at(0) } else { target } & !4095,
            address_bits: 0,
            target,
            label,
        }));
    }
    Ok(())
}
