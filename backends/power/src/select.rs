//! Mnemonic-based instruction selection across classic Power, POWER8–10,
//! VMX/VSX/MMA, system/SPR aliases, and VLE.

use crate::{
    VLE, VMX128, address, check, classic, decode_words, encode, extended, fetch_words, fp, integer,
    system, vector, vle, vmx128,
};
use Operand::{Imm, Mem, Reg, Signed, Target as To};
use varcha_core::{Error, Instruction, Memory, Operand, Profile, Result, State};

fn finish(i: Instruction<'static>) -> Result<Instruction<'static>> {
    let mut raw = [0u8; 8];
    let len = encode(&i, i.ip, &mut raw)?;
    let (w0, w1, flen) = fetch_words(i.profile, &raw[..len], i.ip, State::default(), true)?;
    debug_assert_eq!(len, flen);
    let decoded = decode_words(i.profile, i.ip, w0, w1, len, &[])?;
    if decoded.code != i.code
        || decoded.mnemonic != i.mnemonic
        || decoded.operands != i.operands
        || decoded.modifiers != i.modifiers
    {
        return Err(Error::Operand);
    }
    Ok(decoded)
}

fn map_unavail(r: Result<Instruction<'static>>) -> Result<Instruction<'static>> {
    match r {
        Ok(i) => finish(i),
        Err(Error::Unsupported) => Err(Error::Profile),
        Err(e) => Err(e),
    }
}

fn is_known_classic(name: &str) -> bool {
    matches!(
        name,
        "nop"
            | "xnop"
            | "li"
            | "lis"
            | "la"
            | "mr"
            | "mr."
            | "not"
            | "not."
            | "blr"
            | "blrl"
            | "bctr"
            | "bctrl"
            | "beq"
            | "bne"
            | "blt"
            | "ble"
            | "bgt"
            | "bge"
            | "bso"
            | "bns"
            | "bdnz"
            | "bdz"
            | "cmpw"
            | "cmpd"
            | "cmplw"
            | "cmpld"
            | "trap"
            | "rotlwi"
            | "rotlwi."
            | "rotrwi"
            | "rotrwi."
            | "slwi"
            | "slwi."
            | "srwi"
            | "srwi."
            | "clrlwi"
            | "clrlwi."
            | "lwsync"
            | "ptesync"
            | "phwsync"
            | "plwsync"
            | "stncisync"
            | "stcisync"
            | "stsync"
            | "mtcr"
            | "lnia"
            | "vmr"
            | "vnot"
            | "xxmr"
            | "xxlnot"
    ) || classic::Op::select(name, false).is_some()
        || classic::Op::select(name, true).is_some()
        || integer::alu::Op::select(name).is_some()
        || integer::select_code(name).is_some()
        || fp::select_op(name).is_some()
        || extended::Op::select(name).is_some()
        || system::Op::select(name).is_some()
        || spr_alias(name).is_some()
        || vector::select_code(name).is_some()
        || vmx128::is_known_name(name)
}

fn is_known_vle(name: &str) -> bool {
    matches!(
        name,
        "se_nop"
            | "se_beq"
            | "se_bne"
            | "se_blt"
            | "se_ble"
            | "se_bgt"
            | "se_bge"
            | "se_bso"
            | "se_bns"
            | "e_beq"
            | "e_bne"
            | "e_blt"
            | "e_ble"
            | "e_bgt"
            | "e_bge"
            | "e_bso"
            | "e_bns"
            | "e_beql"
            | "e_bnel"
            | "e_bltl"
            | "e_blel"
            | "e_bgtl"
            | "e_bgel"
            | "e_bsol"
            | "e_bnsl"
            | "e_bdnz"
            | "e_bdz"
            | "e_bdnzl"
            | "e_bdzl"
            | "e_crmove"
            | "e_crnot"
            | "e_crclr"
            | "e_crset"
            | "e_rotlwi"
            | "e_clrlwi"
            | "e_clrrwi"
    ) || vle::select_code(name).is_some()
}

fn spr_alias(name: &str) -> Option<(system::Spr, bool)> {
    let (write, stem) = if let Some(rest) = name.strip_prefix("mf") {
        (false, rest)
    } else {
        let rest = name.strip_prefix("mt")?;
        (true, rest)
    };
    let stem = if stem == "hdisr" { "hdsisr" } else { stem };
    let spr = system::Spr::select(stem, write)?;
    spr.has_alias(write).then_some((spr, write))
}

fn cr_branch_alias(name: &str) -> Option<(u64, u64)> {
    Some(match name {
        "blt" => (12, 0),
        "bgt" => (12, 1),
        "beq" => (12, 2),
        "bso" => (12, 3),
        "bge" => (4, 0),
        "ble" => (4, 1),
        "bne" => (4, 2),
        "bns" => (4, 3),
        _ => return None,
    })
}

fn vle_branch_alias(name: &str) -> Option<(u32, u64, u64, bool)> {
    Some(match name {
        "se_bge" => (vle::SE_BC, 0, 0, false),
        "se_ble" => (vle::SE_BC, 0, 1, false),
        "se_bne" => (vle::SE_BC, 0, 2, false),
        "se_bns" => (vle::SE_BC, 0, 3, false),
        "se_blt" => (vle::SE_BC, 1, 0, false),
        "se_bgt" => (vle::SE_BC, 1, 1, false),
        "se_beq" => (vle::SE_BC, 1, 2, false),
        "se_bso" => (vle::SE_BC, 1, 3, false),
        "e_bge" => (vle::E_BC, 0, 0, true),
        "e_ble" => (vle::E_BC, 0, 1, true),
        "e_bne" => (vle::E_BC, 0, 2, true),
        "e_bns" => (vle::E_BC, 0, 3, true),
        "e_blt" => (vle::E_BC, 1, 0, true),
        "e_bgt" => (vle::E_BC, 1, 1, true),
        "e_beq" => (vle::E_BC, 1, 2, true),
        "e_bso" => (vle::E_BC, 1, 3, true),
        "e_bgel" => (vle::E_BCL, 0, 0, true),
        "e_blel" => (vle::E_BCL, 0, 1, true),
        "e_bnel" => (vle::E_BCL, 0, 2, true),
        "e_bnsl" => (vle::E_BCL, 0, 3, true),
        "e_bltl" => (vle::E_BCL, 1, 0, true),
        "e_bgtl" => (vle::E_BCL, 1, 1, true),
        "e_beql" => (vle::E_BCL, 1, 2, true),
        "e_bsol" => (vle::E_BCL, 1, 3, true),
        _ => return None,
    })
}

fn select_vle(
    profile: Profile,
    ip: u64,
    name: &str,
    operands: &[Operand<'_>],
) -> Result<Instruction<'static>> {
    match name {
        "se_nop" if operands.is_empty() => {
            return vle::from_code(profile, ip, 0x4400, &[Reg(0), Reg(0)]).and_then(finish);
        }
        "e_sc" if operands.is_empty() => {
            return vle::from_code(profile, ip, 0x7c00_0048, &[Imm(0)]).and_then(finish);
        }
        "e_bdnz" | "e_bdz" | "e_bdnzl" | "e_bdzl" => {
            let [To(dst)] = operands else {
                return Err(Error::Operand);
            };
            let (code, bo) = match name {
                "e_bdnz" => (vle::E_BC, 2),
                "e_bdz" => (vle::E_BC, 3),
                "e_bdnzl" => (vle::E_BCL, 2),
                _ => (vle::E_BCL, 3),
            };
            return vle::from_code(profile, ip, code, &[Imm(bo), Imm(0), To(*dst)])
                .and_then(finish);
        }
        "e_crmove" => {
            let [bt, ba] = operands else {
                return Err(Error::Operand);
            };
            return vle::from_code(profile, ip, 0x7c00_0382, &[*bt, *ba, *ba]).and_then(finish);
        }
        "e_crnot" => {
            let [bt, ba] = operands else {
                return Err(Error::Operand);
            };
            return vle::from_code(profile, ip, 0x7c00_0042, &[*bt, *ba, *ba]).and_then(finish);
        }
        "e_crclr" => {
            let [bt] = operands else {
                return Err(Error::Operand);
            };
            return vle::from_code(profile, ip, 0x7c00_0182, &[*bt, *bt, *bt]).and_then(finish);
        }
        "e_crset" => {
            let [bt] = operands else {
                return Err(Error::Operand);
            };
            return vle::from_code(profile, ip, 0x7c00_0242, &[*bt, *bt, *bt]).and_then(finish);
        }
        "e_rotlwi" => {
            let [ra, rs, sh] = operands else {
                return Err(Error::Operand);
            };
            return vle::from_code(profile, ip, 0x7400_0001, &[*ra, *rs, *sh, Imm(0), Imm(31)])
                .and_then(finish);
        }
        "e_clrlwi" => {
            let [ra, rs, n] = operands else {
                return Err(Error::Operand);
            };
            return vle::from_code(profile, ip, 0x7400_0001, &[*ra, *rs, Imm(0), *n, Imm(31)])
                .and_then(finish);
        }
        "e_clrrwi" => {
            let [ra, rs, Imm(n)] = operands else {
                return Err(Error::Operand);
            };
            if *n > 31 {
                return Err(Error::Range);
            }
            return vle::from_code(
                profile,
                ip,
                0x7400_0001,
                &[*ra, *rs, Imm(0), Imm(0), Imm(31 - n)],
            )
            .and_then(finish);
        }
        _ => {}
    }
    if let Some((code, bo, bit, allow_cr)) = vle_branch_alias(name) {
        let (cr, dst) = match operands {
            [To(dst)] => (0, *dst),
            [Imm(cr), To(dst)] if allow_cr => (*cr, *dst),
            _ => return Err(Error::Operand),
        };
        if cr > 3 {
            return Err(Error::Range);
        }
        return vle::from_code(profile, ip, code, &[Imm(bo), Imm(cr * 4 + bit), To(dst)])
            .and_then(finish);
    }
    if let Some(code) = vle::select_code(name) {
        return vle::from_code(profile, ip, code, operands).and_then(finish);
    }
    if is_known_classic(name) {
        Err(Error::Profile)
    } else {
        Err(Error::Unsupported)
    }
}

fn select_classic_alias(
    profile: Profile,
    ip: u64,
    name: &str,
    operands: &[Operand<'_>],
) -> Option<Result<Instruction<'static>>> {
    let cl = |code, args: &[Operand<'_>]| {
        map_unavail(
            classic::Op::from_code(code)
                .unwrap()
                .assemble(profile, ip, args),
        )
    };
    let int = |code, args: &[Operand<'_>]| map_unavail(integer::from_code(profile, ip, code, args));
    let ext = |code, args: &[Operand<'_>]| {
        map_unavail(
            extended::Op::from_code(code)
                .unwrap()
                .assemble(profile, ip, args),
        )
    };
    let vec = |code, args: &[Operand<'_>]| {
        map_unavail(vector::assemble(
            profile,
            ip,
            vector::Op::from_code(code).unwrap(),
            args,
        ))
    };

    Some(match name {
        "nop" => {
            if !operands.is_empty() {
                return Some(Err(Error::Operand));
            }
            int(24 << 26, &[Reg(0), Reg(0), Imm(0)])
        }
        "xnop" => {
            if !operands.is_empty() {
                return Some(Err(Error::Operand));
            }
            int(26 << 26, &[Reg(0), Reg(0), Imm(0)])
        }
        "li" | "lis" => {
            let [rt, imm] = operands else {
                return Some(Err(Error::Operand));
            };
            let op = if name == "li" { 14 } else { 15 };
            int(op << 26, &[*rt, Reg(0), *imm])
        }
        "la" => {
            let [rt, Mem(m)] = operands else {
                return Some(Err(Error::Operand));
            };
            if m.scale != 0 || m.target.is_some() {
                return Some(Err(Error::Operand));
            }
            int(14 << 26, &[*rt, Reg(m.base), Signed(m.displacement)])
        }
        "mr" | "mr." => {
            let [ra, rs] = operands else {
                return Some(Err(Error::Operand));
            };
            let rc = u32::from(name.ends_with('.'));
            int(31 << 26 | 444 << 1 | rc, &[*ra, *rs, *rs])
        }
        "not" | "not." => {
            let [ra, rs] = operands else {
                return Some(Err(Error::Operand));
            };
            let rc = u32::from(name.ends_with('.'));
            int(31 << 26 | 124 << 1 | rc, &[*ra, *rs, *rs])
        }
        "blr" | "blrl" | "bctr" | "bctrl" => {
            if !operands.is_empty() {
                return Some(Err(Error::Operand));
            }
            let code = match name {
                "blr" => 0x4c00_0020,
                "blrl" => 0x4c00_0021,
                "bctr" => 0x4c00_0420,
                _ => 0x4c00_0421,
            };
            cl(code, &[Imm(20), Imm(0), Imm(0)])
        }
        "bdnz" | "bdz" => {
            let [To(dst)] = operands else {
                return Some(Err(Error::Operand));
            };
            let bo = if name == "bdnz" { 16 } else { 18 };
            cl(16 << 26, &[Imm(bo), Imm(0), To(*dst)])
        }
        "cmpwi" | "cmpdi" | "cmplwi" | "cmpldi" if operands.len() == 2 => {
            let code = match name {
                "cmplwi" => 10 << 26,
                "cmpldi" => 10 << 26 | 1 << 21,
                "cmpwi" => 11 << 26,
                _ => 11 << 26 | 1 << 21,
            };
            cl(code, &[Imm(0), operands[0], operands[1]])
        }
        "cmpw" | "cmpd" | "cmplw" | "cmpld" => {
            let (code, l) = match name {
                "cmpw" => (31 << 26, 0),
                "cmpd" => (31 << 26, 1),
                "cmplw" => (31 << 26 | 32 << 1, 0),
                _ => (31 << 26 | 32 << 1, 1),
            };
            match operands {
                [ra, rb] => int(code, &[Imm(0), Imm(l), *ra, *rb]),
                [bf, ra, rb] => int(code, &[*bf, Imm(l), *ra, *rb]),
                _ => return Some(Err(Error::Operand)),
            }
        }
        "trap" => {
            if !operands.is_empty() {
                return Some(Err(Error::Operand));
            }
            ext(31 << 26 | 4 << 1, &[Imm(31), Reg(0), Reg(0)])
        }
        "rotlwi" | "rotlwi." => {
            let [ra, rs, sh] = operands else {
                return Some(Err(Error::Operand));
            };
            let rc = u32::from(name.ends_with('.'));
            cl(21 << 26 | rc, &[*ra, *rs, *sh, Imm(0), Imm(31)])
        }
        "rotrwi" | "rotrwi." => {
            let [ra, rs, Imm(n)] = operands else {
                return Some(Err(Error::Operand));
            };
            if *n > 31 {
                return Some(Err(Error::Range));
            }
            let rc = u32::from(name.ends_with('.'));
            cl(
                21 << 26 | rc,
                &[*ra, *rs, Imm((32 - n) & 31), Imm(0), Imm(31)],
            )
        }
        "slwi" | "slwi." => {
            let [ra, rs, Imm(n)] = operands else {
                return Some(Err(Error::Operand));
            };
            if *n > 31 {
                return Some(Err(Error::Range));
            }
            let rc = u32::from(name.ends_with('.'));
            cl(21 << 26 | rc, &[*ra, *rs, Imm(*n), Imm(0), Imm(31 - n)])
        }
        "srwi" | "srwi." => {
            let [ra, rs, Imm(n)] = operands else {
                return Some(Err(Error::Operand));
            };
            if *n > 31 {
                return Some(Err(Error::Range));
            }
            let rc = u32::from(name.ends_with('.'));
            cl(
                21 << 26 | rc,
                &[*ra, *rs, Imm((32 - n) & 31), Imm(*n), Imm(31)],
            )
        }
        "clrlwi" | "clrlwi." => {
            let [ra, rs, Imm(n)] = operands else {
                return Some(Err(Error::Operand));
            };
            if *n > 31 {
                return Some(Err(Error::Range));
            }
            let rc = u32::from(name.ends_with('.'));
            cl(21 << 26 | rc, &[*ra, *rs, Imm(0), Imm(*n), Imm(31)])
        }
        "sync" if operands.is_empty() => int(31 << 26 | 598 << 1, &[]),
        "lwsync" => {
            if !operands.is_empty() {
                return Some(Err(Error::Operand));
            }
            int(31 << 26 | 598 << 1, &[Imm(1), Imm(0)])
        }
        "ptesync" => {
            if !operands.is_empty() {
                return Some(Err(Error::Operand));
            }
            int(31 << 26 | 598 << 1, &[Imm(2), Imm(0)])
        }
        "phwsync" => {
            if !operands.is_empty() {
                return Some(Err(Error::Operand));
            }
            int(31 << 26 | 598 << 1, &[Imm(4), Imm(0)])
        }
        "plwsync" => {
            if !operands.is_empty() {
                return Some(Err(Error::Operand));
            }
            int(31 << 26 | 598 << 1, &[Imm(5), Imm(0)])
        }
        "stncisync" => {
            if !operands.is_empty() {
                return Some(Err(Error::Operand));
            }
            int(31 << 26 | 598 << 1, &[Imm(1), Imm(1)])
        }
        "stcisync" => {
            if !operands.is_empty() {
                return Some(Err(Error::Operand));
            }
            int(31 << 26 | 598 << 1, &[Imm(0), Imm(2)])
        }
        "stsync" => {
            if !operands.is_empty() {
                return Some(Err(Error::Operand));
            }
            int(31 << 26 | 598 << 1, &[Imm(0), Imm(3)])
        }
        "sc" if operands.is_empty() => ext(17 << 26 | 2, &[Imm(0)]),
        "pnop" if operands.is_empty() => ext(0x0700_0000, &[Imm(0)]),
        "mtcr" => {
            let [rs] = operands else {
                return Some(Err(Error::Operand));
            };
            int(31 << 26 | 144 << 1, &[Imm(255), *rs])
        }
        "lnia" => {
            let [rt] = operands else {
                return Some(Err(Error::Operand));
            };
            let target = address(profile, ip.wrapping_add(4));
            int(integer::alu::ADDPCIS, &[*rt, To(target)])
        }
        "lbarx" | "lharx" | "lwarx" | "ldarx" | "lqarx" if operands.len() == 2 => {
            let code = integer::select_code(name).unwrap();
            int(code, &[operands[0], operands[1], Imm(0)])
        }
        "vmr" => {
            let [d, s] = operands else {
                return Some(Err(Error::Operand));
            };
            vec(vector::VOR.code(), &[*d, *s, *s])
        }
        "vnot" => {
            let [d, s] = operands else {
                return Some(Err(Error::Operand));
            };
            vec(0x1000_0504, &[*d, *s, *s])
        }
        "xxmr" => {
            let [d, s] = operands else {
                return Some(Err(Error::Operand));
            };
            vec(vector::XXLOR.code(), &[*d, *s, *s])
        }
        "xxlnot" => {
            let [d, s] = operands else {
                return Some(Err(Error::Operand));
            };
            vec(0xf000_0510, &[*d, *s, *s])
        }
        _ => {
            if let Some((bo, bit)) = cr_branch_alias(name) {
                let (cr, dst) = match operands {
                    [To(dst)] => (0, *dst),
                    [Imm(cr), To(dst)] => (*cr, *dst),
                    _ => return Some(Err(Error::Operand)),
                };
                if cr > 7 {
                    return Some(Err(Error::Range));
                }
                return Some(cl(16 << 26, &[Imm(bo), Imm(cr * 4 + bit), To(dst)]));
            }
            return None;
        }
    })
}

/// Select and round-trip-validate a Power instruction by ASCII mnemonic and operands.
///
/// Accepts case-insensitive exact mnemonics across classic Power, POWER8–10
/// (including prefixed forms), integer/ALU, scalar FP, extended (DFP, quad,
/// Book I control), system/SPR aliases, VMX/VSX/MMA, and VLE (when `VLE` is
/// enabled on `profile`), plus standard PowerPC aliases.
///
/// Returns [`Error::Profile`] for forms unavailable under `profile`,
/// [`Error::Unsupported`] for unknown mnemonics, and an owned
/// [`Instruction<'static>`] with empty `bytes` on success.
pub fn select(
    profile: Profile,
    ip: u64,
    mnemonic: &str,
    operands: &[Operand<'_>],
) -> Result<Instruction<'static>> {
    check(profile, ip)?;
    if operands.len() > 5 || operands.contains(&Operand::None) {
        return Err(Error::Operand);
    }
    let mut buf = [0u8; 24];
    if mnemonic.len() > buf.len() {
        return Err(Error::Unsupported);
    }
    for (dst, src) in buf.iter_mut().zip(mnemonic.bytes()) {
        *dst = src.to_ascii_lowercase();
    }
    let name = core::str::from_utf8(&buf[..mnemonic.len()]).map_err(|_| Error::Unsupported)?;

    if profile.options & VLE != 0 {
        return select_vle(profile, ip, name, operands);
    }

    if profile.options & VMX128 != 0
        && let Some(res) = vmx128::select_by_name(profile, ip, name, operands)
    {
        return res.and_then(finish);
    }

    if let Some(res) = select_classic_alias(profile, ip, name, operands) {
        return res;
    }

    // Exact classic forms (including scalar POWER10 prefixed with R=0/1).
    let prefix_relative = if name == "paddi" {
        matches!(operands.get(2), Some(To(_)))
    } else {
        matches!(
            operands.get(1),
            Some(Mem(Memory {
                target: Some(_),
                ..
            }))
        )
    };
    if let Some(op) = classic::Op::select(name, prefix_relative) {
        return map_unavail(op.assemble(profile, ip, operands));
    }

    // Integer ALU and non-ALU forms (indexed, atomic, pair, multiple, string, rotate, CR, sync).
    if let Some(op) = integer::alu::Op::select(name) {
        return map_unavail(op.assemble(profile, ip, operands));
    }
    if let Some(code) = integer::select_code(name)
        && !(name == "mftb" && operands.len() == 1)
    {
        return map_unavail(integer::from_code(profile, ip, code, operands));
    }

    // Scalar binary floating point and prefixed FP.
    if let Some((op, rc)) = fp::select_op(name) {
        return map_unavail(fp::assemble(profile, ip, op, rc, operands));
    }

    // Extended (DFP, quad precision, Book I control, BCTAR[L], PNOP).
    if let Some(op) = extended::Op::select(name) {
        return map_unavail(op.assemble(profile, ip, operands));
    }

    // System instructions (cache, TLB, SLB, MSR, MFSPR/MTSPR).
    if let Some(op) = system::Op::select(name) {
        return map_unavail(op.assemble(profile, ip, operands));
    }

    // SPR mnemonic aliases (mflr, mtlr, mfctr, mtctr, mfxer, mtxer, mftb, mfhdisr, ...).
    if let Some((spr, write)) = spr_alias(name) {
        let [Reg(gpr)] = operands else {
            return Err(Error::Operand);
        };
        if *gpr >= 32 {
            return Err(Error::Operand);
        }
        return map_unavail(spr.assemble(profile, ip, write, *gpr as u8));
    }

    // Vector (VMX, VSX, POWER8/9/10, 8LS/8RR prefixed, and MMA).
    if let Some(code) = vector::select_code(name) {
        return map_unavail(vector::assemble(
            profile,
            ip,
            vector::Op::from_code(code)?,
            operands,
        ));
    }

    if is_known_vle(name) || vmx128::is_known_name(name) {
        Err(Error::Profile)
    } else {
        Err(Error::Unsupported)
    }
}
