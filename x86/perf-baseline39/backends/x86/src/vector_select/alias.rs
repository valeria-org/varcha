//! Handwritten Intel/AMD pseudo-operations. Keep the final imm8 in the
//! instruction so edits, exact reconstruction and formatting use the same
//! representation as a canonical spelling.
use super::{Error, Result, VectorMnemonic};

const FP: [&str; 32] = [
    "eq", "lt", "le", "unord", "neq", "nlt", "nle", "ord", "eq_uq", "nge", "ngt", "false",
    "neq_oq", "ge", "gt", "true", "eq_os", "lt_oq", "le_oq", "unord_s", "neq_us", "nlt_uq",
    "nle_uq", "ord_s", "eq_us", "nge_uq", "ngt_uq", "false_os", "neq_os", "ge_oq", "gt_oq",
    "true_us",
];
const INTEGER: [&str; 8] = ["eq", "lt", "le", "false", "neq", "nlt", "nle", "true"];
const XOP: [&str; 8] = ["lt", "le", "gt", "ge", "eq", "neq", "false", "true"];

fn predicate(s: &str, head: &str, tail: &str, names: &[&str]) -> Option<u8> {
    let end = s.len().checked_sub(tail.len())?;
    if !s.get(..head.len())?.eq_ignore_ascii_case(head) || !s.get(end..)?.eq_ignore_ascii_case(tail)
    {
        return None;
    }
    let cc = s.get(head.len()..end)?;
    names
        .iter()
        .position(|v| cc.eq_ignore_ascii_case(v))
        .map(|k| k as u8)
}

fn control(s: &str) -> Option<(&'static str, u8)> {
    // All four legacy FP spellings use just the first eight predicates.
    for name in [
        "cmppd", "cmpps", "cmpsd", "cmpss", "vcmppd", "vcmpps", "vcmpsd", "vcmpss", "vcmpph",
        "vcmpsh",
    ] {
        let (head, tail) = name.split_at(name.len() - 2);
        let fp = if head == "cmp" { &FP[..8] } else { &FP[..] };
        if let Some(imm) = predicate(s, head, tail, fp) {
            return Some((name, imm));
        }
    }
    for name in [
        "vpcmpb", "vpcmpw", "vpcmpd", "vpcmpq", "vpcmpub", "vpcmpuw", "vpcmpud", "vpcmpuq",
        "vpcomb", "vpcomw", "vpcomd", "vpcomq", "vpcomub", "vpcomuw", "vpcomud", "vpcomuq",
    ] {
        let (head, tail) = name.split_at(5);
        let names = if head == "vpcmp" { &INTEGER } else { &XOP };
        if let Some(imm) = predicate(s, head, tail, names) {
            return Some((name, imm));
        }
    }
    for name in ["pclmulqdq", "vpclmulqdq"] {
        let head = &name[..name.len() - 3];
        if let Some(k) = predicate(s, head, "dq", &["lqlq", "hqlq", "lqhq", "hqhq"]) {
            return Some((name, (k & 1) | ((k & 2) << 3)));
        }
    }
    None
}

// Assemblers can use x/y/z to select a *source* length when the destination
// register or a broadcast memory reference leaves the length ambiguous.
fn width(s: &str) -> Option<(&str, u16)> {
    let (last, _) = s.as_bytes().split_last()?;
    let bits = match last.to_ascii_lowercase() {
        b'x' => 128,
        b'y' => 256,
        b'z' => 512,
        _ => return None,
    };
    let base = s.get(..s.len() - 1)?;
    let widths = [
        "vcvtdq2ph",
        "vcvtneps2bf16",
        "vcvtpd2dq",
        "vcvtpd2ph",
        "vcvtpd2ps",
        "vcvtpd2udq",
        "vcvtps2phx",
        "vcvtqq2ph",
        "vcvtqq2ps",
        "vcvttpd2dq",
        "vcvttpd2udq",
        "vcvtudq2ph",
        "vcvtuqq2ph",
        "vcvtuqq2ps",
        "vfpclasspd",
        "vfpclassph",
        "vfpclassps",
    ];
    widths
        .into_iter()
        .find(|k| k.eq_ignore_ascii_case(base))
        .map(|k| (k, bits))
}

pub(super) fn named(
    text: &str,
    lookup: impl Fn(&str) -> Result<VectorMnemonic>,
) -> Result<VectorMnemonic> {
    // Prefer real instruction names, notably VPCMPEQB/W/D/Q and VCVTPS2PHX.
    match lookup(text) {
        Err(Error::Unsupported) => {}
        result => return result,
    }
    if let Some((base, bits)) = width(text) {
        return VectorMnemonic::collect(lookup(base)?.candidates().filter(|c| c.bits() == bits));
    }
    let (name, imm) = control(text).ok_or(Error::Unsupported)?;
    let mut op = lookup(name)?;
    op.immediate = Some(imm);
    Ok(op)
}
