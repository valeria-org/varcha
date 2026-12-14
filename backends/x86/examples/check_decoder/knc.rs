use super::*;
use varcha_x86::{MvexTransform, knc_form, mvex_options};

pub(super) fn check(i: &Instruction<'_>, row: &[&str], _bytes: &[u8]) -> Option<&'static str> {
    let Some(k) = knc_form(i) else {
        return Some("KNC form");
    };
    let tags: Vec<_> = row[4].split_whitespace().collect();
    let relaxed = tags.contains(&"decopt=NoInvalidCheck");
    if i.available == relaxed || k.is_mvex() != row[1].starts_with("MVEX_") {
        return Some("KNC availability");
    }
    if let Some(opt) = mvex_options(i) {
        let mem = i.operands().iter().any(|a| matches!(a, Operand::Mem(_)));
        let indexed=i.operands().iter().any(|a|matches!(a,Operand::Mem(m) if Register::from_id(m.index).is_ok_and(|r|r.bits()==512)));
        if opt.eviction != tags.contains(&"eh")
            || indexed != tags.contains(&"vsib32")
            || opt.mask != decorators(row[4]).mask
        {
            return Some("KNC mask or hint");
        }
        let (transform, rc, sae) = match opt.transform {
            MvexTransform::Memory(c) => (
                Some(["mident", "bcst1", "bcst4", "f16", "u8", "s8", "u16", "s16"][c as usize]),
                None,
                false,
            ),
            MvexTransform::Register(s) => (
                Some(
                    [
                        "dcba", "cdab", "badc", "dacb", "aaaa", "bbbb", "cccc", "dddd",
                    ][s as usize],
                ),
                None,
                false,
            ),
            MvexTransform::Identity => (Some(if mem { "mident" } else { "dcba" }), None, false),
            MvexTransform::Control { rounding, sae } => (
                None,
                rounding.map(|v| ["rn", "rd", "ru", "rz"][v as usize]),
                sae,
            ),
        };
        if transform != field(row[4], "mvex-")
            || rc != field(row[4], "rc-")
            || sae != tags.contains(&"sae")
        {
            return Some("MVEX transform");
        }
    }
    #[cfg(feature = "encode")]
    {
        let mut out = [0x55; 15];
        let encoded = varcha_x86::encode(i, i.ip, &mut out);
        if relaxed {
            if encoded != Err(Error::Profile) || out != [0x55; 15] {
                return Some("KNC invalid edit");
            }
        } else {
            let Ok(n) = encoded else {
                return Some("KNC encode");
            };
            let expected = field(row[4], "enc=").map(hex);
            if out[..n] != *expected.as_deref().unwrap_or(_bytes) {
                return Some("KNC canonical");
            }
            let Ok(built) = k.build(i.profile, i.operands(), mvex_options(i).unwrap_or_default())
            else {
                return Some("KNC assembly");
            };
            let mut rebuilt = [0; 15];
            // Branch prediction prefixes are supplied by the template.
            let prefix = usize::from(i.modifiers & varcha_x86::SEGMENT_MASK != 0);
            let Ok(m) = varcha_x86::encode(&built, i.ip + prefix as u64, &mut rebuilt) else {
                return Some("KNC reassembly");
            };
            if built.code != i.code || built.effects != i.effects || out[prefix..n] != rebuilt[..m]
            {
                return Some("KNC rebuilt form");
            }
        }
    }
    None
}
