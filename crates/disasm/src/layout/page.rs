//! Explicit A64 page associations. No recognition of adjacent instructions by default.
use super::*;

/// How a page pair obtains its full target before the signed addend.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PageTarget {
    /// An internal Bind or externally supplied Symbol.
    Label(Label),
    /// An absolute address. Numeric coincidences with moved code are ignored.
    Absolute(u64),
    /// Look up this original instruction start in the source map.
    /// Missing sources and interior group members are errors.
    Source(u64),
}

/// Associate two adjacent ordinary instructions in one block. The flat index
/// counts all preceding statements, including labels, data and alignment.
/// The first is A64 ADRP, the second is 64-bit unshifted ADD immediate or
/// a single unsigned-offset scalar or FP/SIMD load/store through the same Xn.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PagePair {
    /// Flat index of the ADRP. The second member is the next statement.
    pub statement: usize,
    /// How the full target address is found.
    pub target: PageTarget,
    /// Signed byte adjustment to the resolved address, applied before splitting.
    pub addend: i64,
}

impl PagePair {
    /// Refer to a label defined in any block or in the external symbol table.
    pub const fn new(statement: usize, label: Label, addend: i64) -> Self {
        Self {
            statement,
            target: PageTarget::Label(label),
            addend,
        }
    }

    /// Retain the supplied address independently of instruction movement.
    pub const fn absolute(statement: usize, address: u64, addend: i64) -> Self {
        Self {
            statement,
            target: PageTarget::Absolute(address),
            addend,
        }
    }

    /// Follow the supplied original instruction start through relocation.
    pub const fn source(statement: usize, address: u64, addend: i64) -> Self {
        Self {
            statement,
            target: PageTarget::Source(address),
            addend,
        }
    }

    /// Evaluate this association against a placed map and its external symbols.
    pub fn address(&self, map: &[Mapping], symbols: &[Symbol]) -> Result<u64> {
        let base = match self.target {
            PageTarget::Label(label) => varcha_layout::lookup_label(map, symbols, label)?,
            PageTarget::Absolute(address) => address,
            PageTarget::Source(old) => {
                let address = varcha_layout::resolve(map, old)?;
                if !map
                    .iter()
                    .any(|m| m.source.is_some_and(|(ip, _)| ip == old))
                {
                    return Err(Error::Unbound);
                }
                address
            }
        };
        base.checked_add_signed(self.addend).ok_or(Error::Overflow)
    }

    #[cfg(feature = "arm")]
    pub(super) fn emit(
        self,
        group: &[Instruction<'_>],
        map: &[Mapping],
        symbols: &[Symbol],
        out: &mut [u8],
    ) -> Outcome<usize> {
        let statement = self.statement;
        let head = |reason| Failure { statement, reason };
        let tail = |reason| Failure {
            statement: statement + 1,
            reason,
        };
        let [high, low] = group else {
            return Err(head(Error::Context));
        };
        let pair = arm::page::Head::new(*high)
            .map_err(head)?
            .pair(*low)
            .map_err(tail)?;
        let ip = map.get(statement).ok_or_else(|| head(Error::Context))?.ip;
        let address = self.address(map, symbols).map_err(head)?;
        if ip & 3 == 0 && !address.is_multiple_of(u64::from(pair.scale())) {
            return Err(tail(Error::Alignment));
        }
        pair.encode(ip, address, out).map_err(head)
    }
}

/// resolve() protects original group members. A constructed branch, a
/// symbolic reference or an unrelated absolute target can still land inside
/// an emitted ADRP pair or MOPS triplet. Check the final placement after
/// all expansions have settled.
#[cfg(feature = "arm")]
#[inline(never)]
pub(super) fn check_entries(
    driver: &Driver<'_>,
    blocks: &[Block<'_>],
    map: &[Mapping],
    options: Options<'_>,
) -> Outcome<()> {
    use varcha_layout::Engine;
    // The final map includes both implicit and explicit groups. Restrict
    // repeated lookups to the region containing the group heads.
    let head = |m: &Mapping| m.group_len > 1 && m.group_index == 0;
    let Some(first) = map.iter().position(head) else {
        return Ok(());
    };
    let last = map.iter().rposition(head).unwrap_or(first);
    let groups = &map[first..=last];
    for (statement, &s) in blocks.iter().flat_map(|b| b.statements).enumerate() {
        let Some(i) = s.instruction() else { continue };
        if i.profile.target != Target::Arm
            || i.profile.mode != 64
            || !driver.control_target(&i)
            || !i.operands().iter().any(|x| matches!(x, Operand::Target(_)))
        {
            continue;
        }
        let fail = |reason| Failure { statement, reason };
        let prepared =
            varcha_layout::prepare(driver, s, map[statement], map, options).map_err(fail)?;
        for op in prepared.operands() {
            if let Operand::Target(t) = op
                && groups
                    .iter()
                    .any(|m| head(m) && *t > m.ip && *t - m.ip < 4 * u64::from(m.group_len))
            {
                return Err(fail(Error::Context));
            }
        }
    }
    Ok(())
}

/// A64's implicit MOPS groups have three members. Only explicit page
/// associations can produce a two-member A64 group.
pub(super) fn grouped(i: &Instruction<'_>, m: Mapping) -> bool {
    i.profile.target == Target::Arm && i.profile.mode == 64 && m.group_len == 2
}

/// Report both instructions and their complete target from the emitted bytes.
/// Re-encode the input templates with that address to verify all other fields.
#[cfg(feature = "arm")]
pub(super) fn observe(
    n: usize,
    statements: &[Statement<'_>],
    map: &[Mapping],
    out: &[u8],
    labels: Option<(&[PagePair], &[Symbol])>,
    visit: &mut impl FnMut(Record),
) -> Result<()> {
    let high = map[n];
    let low = *map.get(n + 1).ok_or(Error::Context)?;
    if high.group_index != 0
        || low.group_index != 1
        || low.group_len != 2
        || high.block != low.block
        || high.index.checked_add(1) != Some(low.index)
        || high.ip.checked_add(4) != Some(low.ip)
        || high.offset.checked_add(4) != Some(low.offset)
        || high.len != 4
        || low.len != 4
        || high.expansion != Expansion::None
        || low.expansion != Expansion::None
    {
        return Err(Error::Context);
    }
    let Some(Statement::Instruction(a)) = statements.get(high.index) else {
        return Err(Error::Context);
    };
    let Some(Statement::Instruction(b)) = statements.get(low.index) else {
        return Err(Error::Context);
    };
    let bytes = out
        .get(high.offset..)
        .and_then(|b| b.get(..8))
        .ok_or(Error::Truncated)?;
    let (a1, _) = step(a.profile, &bytes[..4], high.ip, State::default(), true)?;
    let (b1, _) = step(b.profile, &bytes[4..], low.ip, State::default(), true)?;
    let target = arm::page::Head::new(a1)?.pair(b1)?.address();
    let mut check = [0; 8];
    arm::page::Head::new(*a)?
        .pair(*b)?
        .encode(high.ip, target, &mut check)?;
    if check != bytes {
        return Err(Error::Context);
    }
    let mut label = None;
    if let Some((pairs, symbols)) = labels {
        let pair = pairs
            .iter()
            .find(|p| p.statement == n)
            .ok_or(Error::Context)?;
        if pair.address(map, symbols)? != target {
            return Err(Error::Context);
        }
        if let PageTarget::Label(l) = pair.target {
            label = Some(l);
        }
    }
    for (m, base) in [(high, high.ip & !4095), (low, target & !4095)] {
        let statement = n + usize::from(m.group_index);
        visit(Record::Part(Part {
            statement,
            kind: PartKind::Instruction,
            ip: m.ip,
            offset: m.offset,
            len: m.len,
        }));
        visit(Record::Fixup(Fixup {
            statement,
            kind: FieldKind::Instruction,
            offset: m.offset,
            len: m.len,
            base,
            address_bits: 0,
            target,
            label,
        }));
    }
    Ok(())
}
