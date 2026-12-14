//! Protect the entry point of a Thumb IT or VPT / VPST sequence even
//! for explicit imports or newly assembled branches with absolute operands.
use super::*;
use varcha_layout::Engine;

pub(super) fn check_entries(
    driver: &Driver<'_>,
    blocks: &[Block<'_>],
    map: &[Mapping],
    options: Options<'_>,
) -> Outcome<()> {
    let member = |point: &Mapping| {
        point.group_len != 0
            && blocks[point.block].statements[point.index]
                .instruction()
                .is_some_and(|i| i.profile.target == Target::Arm && i.profile.mode == 16)
    };
    if !map.iter().any(member) {
        return Ok(());
    }

    // Mappings keep linear addresses. A final instruction can straddle
    // wrap, but every instruction start must fit the architectural address.
    for (n, m) in map.iter().enumerate() {
        if m.ip > u32::MAX as u64 && member(m) {
            return Err(Failure {
                statement: n,
                reason: Error::Range,
            });
        }
    }

    for (statement, &s) in blocks.iter().flat_map(|b| b.statements).enumerate() {
        let Some(i) = s.instruction() else { continue };
        if i.profile.target != Target::Arm
            || !matches!(i.profile.mode, 16 | 32)
            || !driver.control_target(&i)
            || !i.operands().iter().any(|o| matches!(o, Operand::Target(_)))
        {
            continue;
        }
        let fail = |reason| Failure { statement, reason };
        let enters = |source: bool, target: u64| {
            map.iter().filter(|m| member(m)).any(|m| {
                let (ip, n) = if source {
                    let Some(span) = m.source else {
                        return false;
                    };
                    span
                } else {
                    (m.ip, m.len)
                };
                let delta = target.wrapping_sub(ip) as u32;
                (delta != 0 || m.group_index != 0) && (delta as usize) < n
            })
        };
        // Include wrapped low bytes of moved source instructions. An
        // explicit reference overrides its placeholder and only binds output.
        if map[statement].source.is_some()
            && matches!(s, Statement::Instruction(_))
            && i.operands()
                .iter()
                .any(|o| matches!(o,Operand::Target(t) if enters(true,*t)))
        {
            return Err(fail(Error::Context));
        }
        let resolved =
            varcha_layout::prepare(driver, s, map[statement], map, options).map_err(fail)?;
        if resolved
            .operands()
            .iter()
            .any(|o| matches!(o,Operand::Target(t) if enters(false,*t)))
        {
            return Err(fail(Error::Context));
        }
    }
    Ok(())
}
