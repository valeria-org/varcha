//! A64 catalogs whose canonical operands never carry a condition code.
use super::*;

pub(super) fn candidates(
    p: Profile,
    ip: u64,
    name: &str,
    args: &[Operand<'_>],
    cc: Option<u8>,
    mut consider: impl FnMut(Result<Instruction<'static>>) -> Result<()>,
) -> Result<()> {
    let is = |s: &str| name.eq_ignore_ascii_case(s);
    let mut offer = |r| {
        if cc.is_some() {
            consider(Err(Error::Operand))
        } else {
            consider(r)
        }
    };
    let Some(prefix) = name.as_bytes().first_chunk::<2>() else {
        return Ok(());
    };
    let prefix = prefix.map(|c| c.to_ascii_lowercase());
    if matches!(&prefix, b"cp" | b"se")
        && let Some(form) = mops::Form::named(name)
    {
        return offer(form.assemble(p, ip, args));
    }
    if matches!(
        &prefix,
        b"pa" | b"au" | b"xp" | b"br" | b"bl" | b"re" | b"er" | b"ld"
    ) && let Some(form) = pauth::Form::named(name, false)
    {
        return offer(form.assemble(p, ip, args));
    }
    if matches!(&prefix, b"ad" | b"su" | b"ir" | b"gm" | b"ld" | b"st")
        && let Some(op) = mte::forms()
            .find(|f| is(f.mnemonic()) && matches!(f.address(), None | Some(mte::Address::Offset)))
    {
        return offer(op.assemble(p, ip, args));
    }
    if matches!(
        &prefix,
        b"ae" | b"pm" | b"sh" | b"eo" | b"bc" | b"ra" | b"xa" | b"sm" | b"cr"
    ) && let Some(op) = crypto::forms().find(|op| is(op.mnemonic()))
    {
        return offer(crypto::assemble(p, ip, op, args));
    }
    // Arm's immediate spelling of DSB nXS: #16, #20, #24 or #28 names the
    // OSH, NSH, ISH or SY barrier with nXS (form 0xd503323f). No ordinary
    // DSB option is that large, so the request names one form.
    if is("dsb")
        && let [Imm(n @ (16 | 20 | 24 | 28))] = args
        && let Some(form) = system::Form::from_code(0xd503_323f)
    {
        return offer(form.assemble(p, ip, &[Imm(n - 14)]));
    }
    // Apple AMX takes one X register, or no operand for AMXSET and AMXCLR.
    if &prefix == b"am"
        && let Some(op) = apple::AmxOp::named(name)
    {
        let xt = match args {
            [] => None,
            [Reg(r @ 32..=63)] => Some((r - 32) as u8),
            _ => return offer(Err(Error::Operand)),
        };
        return offer(apple::assemble(p, ip, op, xt));
    }
    let mut known = false;
    let mut tried = false;
    for form in system::forms().filter(|f| is(f.mnemonic())) {
        known = true;
        // An MSR field selector is independent of feature availability.
        // A disabled, unrelated field must not mask a malformed request.
        if is("msr") {
            match (args.first(), form.field()) {
                (Some(Imm(id)), Some(field)) if *id == u64::from(field) => {}
                (Some(Reg(_)), None) => {}
                _ => continue,
            }
        }
        // DSB nXS and ordinary DSB overlap in four numeric selectors.
        // With XS enabled, the caller must disambiguate by form.
        if is("dsb") && form.extensions() == ext::XS && p.extensions & ext::XS == 0 {
            continue;
        }
        tried = true;
        let result = if (is("isb") || is("clrex")) && args.is_empty() {
            form.assemble(p, ip, &[Imm(15)])
        } else if let (true, [a, b, c, d]) = (is("sys"), args) {
            form.assemble(p, ip, &[*a, *b, *c, *d, Reg(XZR)])
        } else {
            form.assemble(p, ip, args)
        };
        offer(result)?;
    }
    if known && !tried {
        offer(Err(Error::Operand))?;
    }
    Ok(())
}

// Only consult the optional HINT spellings after the other catalogs have
// declined the name. An assigned hint still assembles on a core that treats
// it as a no-op. Keyword-bearing forms can be requested via their imm7.
pub(super) fn hint(
    p: Profile,
    ip: u64,
    name: &str,
    args: &[Operand<'_>],
    cc: Option<u8>,
) -> Result<Instruction<'static>> {
    if name.eq_ignore_ascii_case("hint") {
        let [Imm(n)] = args else {
            return Err(Error::Operand);
        };
        if cc.is_some() {
            return Err(Error::Operand);
        }
        let h = u8::try_from(*n)
            .ok()
            .and_then(system::Hint::from_immediate)
            .ok_or(Error::Range)?;
        return h.assemble(p, ip);
    }
    for h in (0..128).filter_map(system::Hint::from_immediate) {
        if let Some((mnemonic, keyword)) = h.spelling()
            && name.eq_ignore_ascii_case(mnemonic)
            && (keyword.is_empty() || keyword == "x16")
        {
            if cc.is_some() || !matches!((keyword, args), ("", []) | ("x16", [Reg(48)])) {
                return Err(Error::Operand);
            }
            return h.assemble(p, ip);
        }
    }
    Err(Error::Unsupported)
}
