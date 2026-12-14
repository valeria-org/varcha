//! Optional spellings: comparison pseudo-instructions, alternative
//! condition codes and forced GAS size suffixes. None of these run with
//! the default options.
use super::options::FormatOptions;
use super::out::Out;
use super::{Ctx, suffix};
use crate::*;

// SDM Vol. 2A, CMPPS imm8 predicates. Legacy SSE encodes the first eight.
const CMP: [&str; 32] = [
    "eq", "lt", "le", "unord", "neq", "nlt", "nle", "ord", "eq_uq", "nge", "ngt", "false",
    "neq_oq", "ge", "gt", "true", "eq_os", "lt_oq", "le_oq", "unord_s", "neq_us", "nlt_uq",
    "nle_uq", "ord_s", "eq_us", "nge_uq", "ngt_uq", "false_os", "neq_os", "ge_oq", "gt_oq",
    "true_us",
];
// VPCMP[U]B/W/D/Q imm8 predicates.
const PCMP: [&str; 8] = ["eq", "lt", "le", "false", "neq", "nlt", "nle", "true"];
// XOP VPCOM[U]B/W/D/Q imm8 predicates.
const PCOM: [&str; 8] = ["lt", "le", "gt", "ge", "eq", "neq", "false", "true"];

/// A comparison whose immediate selects a named predicate. The caller
/// drops the immediate operand.
pub(super) fn comparison(
    i: &Instruction<'_>,
    key: u16,
) -> Option<(&'static str, &'static str, &'static str)> {
    let Some(Operand::Imm(imm)) = i.operands().last() else {
        return None;
    };
    let imm = *imm as usize;
    let name = i.mnemonic;
    if knc::contains(key) {
        return super::knc_comparison(i);
    }
    match name {
        "cmpps" | "cmppd" | "cmpss" | "cmpsd" if !strings::opcode(key) && imm < 8 => {
            Some(("cmp", CMP[imm], &name[3..]))
        }
        "vcmpps" | "vcmppd" | "vcmpss" | "vcmpsd" | "vcmpph" | "vcmpsh" if imm < 32 => {
            Some(("vcmp", CMP[imm], &name[4..]))
        }
        "pclmulqdq" | "vpclmulqdq" => {
            let selector = match imm {
                0x00 => "lqlq",
                0x01 => "hqlq",
                0x10 => "lqhq",
                0x11 => "hqhq",
                _ => return None,
            };
            Some((&name[..name.len() - 3], selector, "dq"))
        }
        "vpcomb" | "vpcomw" | "vpcomd" | "vpcomq" | "vpcomub" | "vpcomuw" | "vpcomud"
        | "vpcomuq"
            if imm < 8 =>
        {
            Some(("vpcom", PCOM[imm], &name[5..]))
        }
        // LLVM MC 21 has no FALSE or TRUE alias for VPCMP. Keep those immediates.
        "vpcmpb" | "vpcmpw" | "vpcmpd" | "vpcmpq" | "vpcmpub" | "vpcmpuw" | "vpcmpud"
        | "vpcmpuq"
            if imm < 8 && imm & 3 != 3 =>
        {
            Some(("vpcmp", PCMP[imm], &name[5..]))
        }
        _ => None,
    }
}

/// The x87 operations whose register pair is the default ST(1), ST(0).
pub(super) fn bare_x87(i: &Instruction<'_>) -> bool {
    let st1 = Register::ST0.id() + 1;
    let ops = i.operands();
    matches!(
        i.mnemonic,
        "faddp" | "fmulp" | "fsubp" | "fsubrp" | "fdivp" | "fdivrp"
    ) && matches!(ops, [Operand::Reg(a), Operand::Reg(b)] if *a == st1 && *b == Register::ST0.id())
        || matches!(i.mnemonic, "fxch" | "fcom" | "fcomp" | "fucom" | "fucomp")
            && matches!(ops, [Operand::Reg(a), Operand::Reg(b)] if *a == Register::ST0.id() && *b == st1)
}

const FAMILIES: [&str; 8] = [
    "cfcmov", "cmov", "setzu", "set", "loop", "ccmp", "ctest", "j",
];

/// Write a mnemonic with the selected condition-code spelling.
pub(super) fn condition<'s, O: Out<'s>>(
    out: &mut O,
    f: &FormatOptions<'_>,
    name: &'static str,
    _key: u16,
) {
    for family in FAMILIES {
        if let Some(cc) = name.strip_prefix(family) {
            let spelled = f.conditions.spell(cc);
            if spelled != cc {
                out.raw(family);
                return out.raw(spelled);
            }
        }
    }
    // CMPccXADD
    if let Some(cc) = name
        .strip_prefix("cmp")
        .and_then(|r| r.strip_suffix("xadd"))
    {
        let spelled = f.conditions.spell(cc);
        if spelled != cc {
            out.raw("cmp");
            out.raw(spelled);
            return out.raw("xadd");
        }
    }
    out.raw(name)
}

/// REPE and REPNE follow the E and NE choices.
pub(super) fn repeat(f: &FormatOptions<'_>, label: &'static str) -> &'static str {
    match (label, f.conditions.spell(&label[3..])) {
        ("repe", "z") => "repz",
        ("repne", "nz") => "repnz",
        (label, _) => label,
    }
}

/// GAS: add the operation-size suffix where the operands do not need one.
pub(super) fn forced_suffix<'s, O: Out<'s>>(out: &mut O, c: &Ctx<'_, '_>, i: &Instruction<'_>) {
    let size = c.size;
    if !matches!(size, 8 | 16 | 32 | 64) || i.modifiers & EVEX != 0 {
        return;
    }
    let mut integer = false;
    for op in i.operands() {
        match op {
            Operand::Reg(id) => {
                let Ok(r) = Register::from_id(*id) else {
                    return;
                };
                if r.bits() > 64
                    || r.is_mm()
                    || r.is_st()
                    || r.is_opmask()
                    || r.is_bnd()
                    || r.is_tmm()
                {
                    return;
                }
                integer |= !r.segment_field() && !r.is_system();
            }
            Operand::Mem(m) => integer |= matches!(m.width, 8 | 16 | 32 | 64),
            Operand::Target(_) | Operand::Bytes(_) => return,
            _ => {}
        }
    }
    let name = i.mnemonic.as_bytes();
    // Integer operations whose AT&T spelling takes a width suffix in GNU as
    // and LLVM MC. System, cache and state operations do not.
    let listed = matches!(
        name,
        b"adcx"
            | b"adox"
            | b"andn"
            | b"bextr"
            | b"blcfill"
            | b"blci"
            | b"blcic"
            | b"blcmsk"
            | b"blcs"
            | b"blsfill"
            | b"blsi"
            | b"blsic"
            | b"blsmsk"
            | b"blsr"
            | b"bswap"
            | b"bt"
            | b"btc"
            | b"btr"
            | b"bts"
            | b"bzhi"
            | b"call"
            | b"cmpxchg"
            | b"cvtsi2sd"
            | b"cvtsi2ss"
            | b"in"
            | b"jmp"
            | b"lar"
            | b"lds"
            | b"les"
            | b"lfs"
            | b"lgs"
            | b"lss"
            | b"lsl"
            | b"leave"
            | b"lzcnt"
            | b"movabs"
            | b"movnti"
            | b"mulx"
            | b"nop"
            | b"out"
            | b"pdep"
            | b"pext"
            | b"popcnt"
            | b"ret"
            | b"rorx"
            | b"sarx"
            | b"shlx"
            | b"shrx"
            | b"t1mskc"
            | b"tzcnt"
            | b"tzmsk"
            | b"xadd"
    ) || name.starts_with(b"cmov")
        || name.starts_with(b"set") && name != b"setssbsy";
    // A data16 or data32 prefix already spells these widths.
    let stack = matches!(name, b"ret" | b"leave") && (i.profile.mode == 16) == (size == 16);
    if listed
        && (integer && !matches!(name, b"ret" | b"leave") || stack)
        && !x87::is_opcode(c.key)
        && !vector::is_vector(c.key)
    {
        out.raw(suffix(size));
    }
}
