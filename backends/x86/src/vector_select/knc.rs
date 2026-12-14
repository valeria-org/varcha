//! Knights Corner selection by published name. The candidates come from
//! `KncForm::named`. Each one is checked by the form's own builder.
use super::*;

/// Select a Knights Corner encoding by case-insensitive published name, as
/// [select_vector] does for the modern catalog. Supply Intel-order operands
/// and the MVEX mask, transform and eviction controls. Every form with that
/// name which builds is a candidate. The shortest encoding wins, then the
/// lower form ID. A direct mask branch takes its short form, which layout
/// may widen. Unpublished selectors named `undoc` have no name selector.
/// Use `KncForm::build` or `from_code` for them.
pub fn select_knc(
    p: Profile,
    name: &str,
    args: &[Operand<'_>],
    options: MvexOptions,
) -> Result<Instruction<'static>> {
    check(p)?;
    if name.eq_ignore_ascii_case("undoc") {
        return Err(Error::Unsupported);
    }
    let mut best: Option<(usize, u32, Instruction<'static>)> = None;
    let mut failure = Error::Unsupported;
    for form in KncForm::named(name) {
        let i = match form.build(p, args, options) {
            Ok(i) => i,
            Err(e) => {
                // Keep the most specific reason: a range or profile failure
                // on a form whose operands otherwise fit.
                failure = match (failure, e) {
                    (Error::Range, _) => Error::Range,
                    (_, Error::Range) => Error::Range,
                    (Error::Profile, _) | (_, Error::Profile) => Error::Profile,
                    _ => Error::Operand,
                };
                continue;
            }
        };
        let n = length(&i)?;
        if best
            .as_ref()
            .is_some_and(|&(m, code, _)| (n, i.code) >= (m, code))
        {
            continue;
        }
        best = Some((n, i.code, i));
    }
    best.map(|(_, _, i)| i).ok_or(failure)
}

// Measure without a final address, as checked construction does.
fn length(i: &Instruction<'_>) -> Result<usize> {
    let mut probe = *i;
    for arg in &mut probe.operands {
        match arg {
            Operand::Target(t) => *t = 0,
            Operand::Mem(m) if m.target.is_some() => m.target = Some(0),
            _ => {}
        }
    }
    encode(&probe, 0, &mut [0; 15])
}
