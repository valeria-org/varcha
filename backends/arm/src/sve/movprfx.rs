//! Validate an adjacent SVE MOVPRFX and its consumer.
//!
//! The single-instruction decoder remains structural. A successful decode
//! of both words says nothing about whether they may be used together. See
//! the backend's MOVPRFX guide for the scope of the pairing checks.
use super::*;

/// A violated pairing constraint. These describe static relationships.
/// Hardware behavior on a specific CPU requires separate evidence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Violation {
    /// This instruction class cannot consume MOVPRFX.
    Follower,
    /// The consumer's destination is not the prefix's destination.
    Destination,
    /// Another input aliases the destination. The index is zero-based in
    /// the consumer's operand array, including its destination.
    SourceOverlap(usize),
    /// The consumer accepts only an unpredicated MOVPRFX, for example because
    /// it has no merging governing predicate.
    UnpredicatedRequired,
    /// The consumer's governing predicate differs from the prefix's.
    Predicate,
    /// The predicated prefix's element size differs from the consumer's,
    /// taken as the wider of its destination and first source.
    ElementSize,
}

/// Only [Verdict::Compatible] permits checked emission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Verdict {
    /// Every checked constraint holds.
    Compatible,
    /// The pair breaks the given constraint.
    Rejected(Violation),
    /// The pair is outside the corroborated set or evidence conflicts.
    Unverified,
}

/// Typed MOVPRFX selection. Predicate indices are limited to P0–P7.
#[cfg(feature = "asm")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Prefix {
    /// MOVPRFX Zd, Zn.
    Unpredicated,
    /// MOVPRFX Zd.T, Pg/M, Zn.T with the element size and governing
    /// predicate number.
    Merge(Element, u8),
    /// MOVPRFX Zd.T, Pg/Z, Zn.T with the element size and governing
    /// predicate number.
    Zero(Element, u8),
}

#[cfg(feature = "asm")]
impl Prefix {
    /// Build just the prefix. Use [Self::prepend] for a checked pair.
    pub fn assemble(
        self,
        profile: Profile,
        ip: u64,
        dst: u8,
        source: u8,
    ) -> Result<Instruction<'static>> {
        let d = z(dst)?;
        let n = z(source)?;
        match self {
            Self::Unpredicated => super::assemble(profile, ip, Op(0x0420_bc00), &[d, n]),
            Self::Merge(size, pg) | Self::Zero(size, pg) => {
                let merge = u32::from(matches!(self, Self::Merge(..)));
                let op = size.op(0x0410_2000 | merge << 16);
                super::assemble(profile, ip, op, &[d, p(pg)?, n])
            }
        }
    }

    /// The prefix is placed four bytes before an existing typed consumer
    /// and inherits its destination. Unsupported cases return `Unsupported`,
    /// confirmed mismatches return `Context`.
    pub fn prepend<'a>(
        self,
        source: u8,
        consumer: &Instruction<'a>,
    ) -> Result<[Instruction<'a>; 2]> {
        let Reg(id) = consumer.operands[0] else {
            return Err(Error::Operand);
        };
        let dst = z_index(id).ok_or(Error::Operand)?;
        let prefix = self.assemble(consumer.profile, consumer.ip.wrapping_sub(4), dst, source)?;
        let pair = [prefix, *consumer];
        require_pair(classify(&pair[0], &pair[1])?)?;
        Ok(pair)
    }
}

fn require_pair(verdict: Verdict) -> Result<()> {
    match verdict {
        Verdict::Compatible => Ok(()),
        Verdict::Rejected(_) => Err(Error::Context),
        Verdict::Unverified => Err(Error::Unsupported),
    }
}

/// Check a physically adjacent pair. Both instructions must be valid in
/// the same enabled profile. The result describes only the relationship
/// between the two encodings, independent of the current streaming state.
pub fn classify(prefix: &Instruction<'_>, consumer: &Instruction<'_>) -> Result<Verdict> {
    inspect(prefix, consumer).map(|(verdict, _)| verdict)
}

/// Check and emit both words atomically. Failure leaves `out` untouched.
pub fn encode_pair(pair: &[Instruction<'_>; 2], out: &mut [u8]) -> Result<usize> {
    let (verdict, bytes) = inspect(&pair[0], &pair[1])?;
    require_pair(verdict)?;
    varcha_core::emit(out, &bytes)
}

fn inspect(prefix: &Instruction<'_>, consumer: &Instruction<'_>) -> Result<(Verdict, [u8; 8])> {
    if prefix.profile != consumer.profile || prefix.profile.mode != 64 {
        return Err(Error::Profile);
    }
    if prefix.ip.wrapping_add(4) != consumer.ip {
        return Err(Error::Context);
    }
    let mut bytes = [0; 8];
    crate::encode(prefix, prefix.ip, &mut bytes[..4])?;
    let head = Op::instruction_form(prefix).ok_or(Error::Operand)?;
    if head.name != "movprfx" {
        return Err(Error::Operand);
    }
    crate::encode(consumer, consumer.ip, &mut bytes[4..])?;
    let predicate = match head.args[1] {
        Pg(..) => Some((prefix.operands[1], (prefix.code >> 22 & 3) as u8)),
        _ => None,
    };
    Ok((relationship(prefix.operands[0], predicate, consumer), bytes))
}

// A tied operand reuses the destination field. It is the value produced
// by MOVPRFX and is deliberately excluded from the overlap test.
fn overlaps(arg: Arg, operand: Operand<'_>, dst: u8) -> bool {
    let Reg(id) = operand else { return false };
    match arg {
        VecReg(_, 0) => false,
        VecReg(..) | Indexed(..) => z_index(id) == Some(dst),
        Scalar(..) => fp_register(id).is_some_and(|(_, n)| n == dst),
        _ => false,
    }
}

fn relationship(
    dst: Operand<'_>,
    predicate: Option<(Operand<'_>, u8)>,
    i: &Instruction<'_>,
) -> Verdict {
    use Verdict::*;
    use Violation::*;

    // Arm removed merging REVD's MOVPRFX permission in the 2024-12
    // correction. Single-vector SCLAMP and UCLAMP require a plain prefix.
    if i.modifiers & MATRIX != 0 {
        if i.code == 0x052e_8000 || !matches!(i.operands[0], Reg(96..=127)) {
            return Rejected(Follower);
        }
        if i.code & !0x00c0_0400 != 0x4400_c000 {
            return Unverified;
        }
        if i.operands[0] != dst {
            return Rejected(Destination);
        }
        for (n, &arg) in i.operands.iter().enumerate().take(3).skip(1) {
            if arg == dst {
                return Rejected(SourceOverlap(n));
            }
        }
        return if predicate.is_some() {
            Rejected(UnpredicatedRequired)
        } else {
            Compatible
        };
    }
    let Some(f) = Op::instruction_form(i) else {
        return Unverified;
    };
    if f.name == "movprfx" {
        return Rejected(Follower);
    }
    let [VecReg(size, 0), arg1, arg2, ..] = f.args else {
        return Rejected(Follower);
    };

    // DDI 0487M.d C3.9.10 requires explicit MOVPRFX permission. Paired
    // FCVTNT (C8.2.176) has none. Keep the more specific operand and
    // predication diagnoses when they also apply.
    if f.name == "fcvtnt" && matches!(arg1, Pair(_)) {
        if i.operands[0] != dst {
            return Rejected(Destination);
        }
        if predicate.is_some() {
            return Rejected(UnpredicatedRequired);
        }
        if let (Reg(d), Reg(n)) = (dst, i.operands[1]) {
            // Pair sources are validated as even Z indices by encode.
            if d == n || d == n + 1 {
                return Rejected(SourceOverlap(1));
            }
        }
        return Rejected(Follower);
    }

    // Zeroing CPY discards the previous destination, even for its MOV alias.
    // A read of Zd alone is insufficient. Narrowing into the top half,
    // insertion, table extension, crypto and fault-first loads are not
    // members of the compatible destructive classes.
    if f.writes != 1
        || (f.reads & 1 == 0 && !f.args[1..].iter().any(|a| matches!(a, VecReg(_, 0))))
        || matches!(arg1, Pg(Policy::Zero, ..))
        || matches!(
            f.name,
            "aesd"
                | "aese"
                | "aesimc"
                | "aesmc"
                | "sm4e"
                | "fcvtlt"
                | "fcvtnt"
                | "bfcvtnt"
                | "fcvtxnt"
                | "sli"
                | "sri"
                | "tbx"
                | "tbxq"
        )
        || matches!(arg1, VecReg(src, 5) if src > size)
    {
        return Rejected(Follower);
    }

    if i.operands[0] != dst {
        return Rejected(Destination);
    }
    let Reg(id) = dst else {
        return Unverified;
    };
    let Some(z) = z_index(id) else {
        return Unverified;
    };
    for (n, &arg) in f.args.iter().enumerate().skip(1) {
        if overlaps(arg, i.operands[n], z) {
            return Rejected(SourceOverlap(n));
        }
    }
    if let Some((pg, width)) = predicate {
        // A filter or a predicate data operand is not a governing merge
        // predicate. CLASTA, CLASTB and destructive SPLICE need a plain prefix.
        if !matches!(arg1, Pg(Policy::Merge, ..)) {
            return Rejected(UnpredicatedRequired);
        }
        if i.operands[1] != pg {
            return Rejected(Predicate);
        }
        // Include the first source, which can be wider for conversion.
        // A fixed .D shift-count vector is the second source.
        let required = match arg2 {
            VecReg(s, _) | Scalar(s, _) => size.max(s),
            _ => size,
        };
        if width != required {
            return Rejected(ElementSize);
        }
    }
    Compatible
}
