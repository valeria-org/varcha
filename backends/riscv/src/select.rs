//! Instruction selection and PC-relative address helpers for RISC-V.
//!
//! [`select`] picks the shortest valid encoding (compressed 16-bit when enabled
//! by `profile` and operands fit, otherwise 32-bit) for a case-insensitive
//! ASCII mnemonic and explicit operands.

use crate::codec::{decode_word, encode_word, populate};
use crate::forms::Form;
use crate::{MOD_COMPRESSED, REG_RA, REG_SP, REG_ZERO, check_profile, ext};
use varcha_core::{Error, Instruction, Operand, Profile, Result};

fn build(
    profile: Profile,
    ip: u64,
    form: Form,
    args: &[Operand<'_>],
    modifiers: u64,
) -> Result<Instruction<'static>> {
    let mut i = Instruction::new(profile, ip, &[], form as u32, form.mnemonic());
    if args.len() > 5 {
        return Err(Error::Operand);
    }
    i.operands[..args.len()].copy_from_slice(args);
    i.modifiers = modifiers
        | if form.is_compressed() {
            MOD_COMPRESSED
        } else {
            0
        };
    let (word, len) = encode_word(&i, ip)?;
    let dec = decode_word(&profile, ip, word, len)?;
    Ok(populate(profile, ip, &[], dec))
}

#[inline]
fn has_zca(p: Profile) -> bool {
    p.extensions & (ext::C | ext::ZCA) != 0
}

#[inline]
fn has_zcf(p: Profile) -> bool {
    p.mode == 32
        && (p.extensions & ext::ZCF != 0
            || (p.extensions & ext::C != 0 && p.extensions & ext::F != 0))
}

#[inline]
fn has_zcd(p: Profile) -> bool {
    p.extensions & ext::ZCD != 0 || (p.extensions & ext::C != 0 && p.extensions & ext::D != 0)
}

#[inline]
fn has_zcb(p: Profile) -> bool {
    p.extensions & ext::ZCB != 0
}

#[inline]
fn is_creg(op: Operand<'_>) -> bool {
    matches!(op, Operand::Reg(8..=15))
}

#[inline]
fn is_cfreg(op: Operand<'_>) -> bool {
    matches!(op, Operand::Reg(40..=47))
}

/// Select the canonical shortest RISC-V instruction matching `mnemonic` and `args`.
///
/// Supports all architectural base/extension mnemonics, explicit `c.*` forms,
/// and standard pseudo-instructions (`nop`, `mv`, `li`, `j`, `jal`, `jr`,
/// `jalr`, `ret`, `neg`, `negw`, `not`, `sext.w`, `seqz`, `snez`, `sltz`,
/// `sgtz`, `beqz`, `bnez`, `blez`, `bgez`, `bltz`, `bgtz`, `bgt`, `ble`,
/// `bgtu`, `bleu`, `fmv.*`, `fabs.*`, `fneg.*`, `csrr`, `csrw`, `csrs`,
/// `csrc`, `csrwi`, `csrsi`, `csrci`).
pub fn select(
    profile: Profile,
    ip: u64,
    mnemonic: &str,
    args: &[Operand<'_>],
) -> Result<Instruction<'static>> {
    check_profile(profile)?;
    if args.len() > 5 || args.contains(&Operand::None) {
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

    // --- Pseudo-instructions & auto-compressing common mnemonics ---
    match name {
        "nop" if args.is_empty() => {
            return if has_zca(profile) {
                build(profile, ip, Form::CNop, &[], 0)
            } else {
                build(
                    profile,
                    ip,
                    Form::Addi,
                    &[
                        Operand::Reg(REG_ZERO),
                        Operand::Reg(REG_ZERO),
                        Operand::Signed(0),
                    ],
                    0,
                )
            };
        }
        "mv" if args.len() == 2 => {
            if has_zca(profile)
                && matches!(args[1], Operand::Reg(1..=31))
                && matches!(args[0], Operand::Reg(0..=31))
            {
                return build(profile, ip, Form::CMv, args, 0);
            }
            return build(
                profile,
                ip,
                Form::Addi,
                &[args[0], args[1], Operand::Signed(0)],
                0,
            );
        }
        "li" if args.len() == 2 => {
            let imm = match args[1] {
                Operand::Signed(v) => v,
                Operand::Imm(v) => i64::try_from(v).map_err(|_| Error::Range)?,
                _ => return Err(Error::Operand),
            };
            if has_zca(profile)
                && matches!(args[0], Operand::Reg(0..=31))
                && (-32..=31).contains(&imm)
            {
                return build(profile, ip, Form::CLi, &[args[0], Operand::Signed(imm)], 0);
            }
            return build(
                profile,
                ip,
                Form::Addi,
                &[args[0], Operand::Reg(REG_ZERO), Operand::Signed(imm)],
                0,
            );
        }
        "addi" if args.len() == 3 => {
            let imm = match args[2] {
                Operand::Signed(v) => v,
                Operand::Imm(v) => i64::try_from(v).map_err(|_| Error::Range)?,
                _ => return Err(Error::Operand),
            };
            if has_zca(profile) {
                if args[0] == Operand::Reg(REG_ZERO)
                    && args[1] == Operand::Reg(REG_ZERO)
                    && imm == 0
                {
                    return build(profile, ip, Form::CNop, &[], 0);
                }
                if args[0] == Operand::Reg(REG_SP)
                    && args[1] == Operand::Reg(REG_SP)
                    && imm != 0
                    && imm & 0xf == 0
                    && (-512..=496).contains(&imm)
                {
                    return build(
                        profile,
                        ip,
                        Form::CAddi16sp,
                        &[args[0], args[1], Operand::Signed(imm)],
                        0,
                    );
                }
                if is_creg(args[0])
                    && args[1] == Operand::Reg(REG_SP)
                    && (4..=1020).contains(&imm)
                    && imm & 3 == 0
                {
                    return build(
                        profile,
                        ip,
                        Form::CAddi4spn,
                        &[args[0], args[1], Operand::Imm(imm as u64)],
                        0,
                    );
                }
                if args[0] == args[1]
                    && matches!(args[0], Operand::Reg(1..=31))
                    && imm != 0
                    && (-32..=31).contains(&imm)
                {
                    return build(
                        profile,
                        ip,
                        Form::CAddi,
                        &[args[0], args[1], Operand::Signed(imm)],
                        0,
                    );
                }
            }
            return build(
                profile,
                ip,
                Form::Addi,
                &[args[0], args[1], Operand::Signed(imm)],
                0,
            );
        }
        "addiw" if args.len() == 3 => {
            let imm = match args[2] {
                Operand::Signed(v) => v,
                Operand::Imm(v) => i64::try_from(v).map_err(|_| Error::Range)?,
                _ => return Err(Error::Operand),
            };
            if has_zca(profile)
                && args[0] == args[1]
                && matches!(args[0], Operand::Reg(1..=31))
                && (-32..=31).contains(&imm)
            {
                return build(
                    profile,
                    ip,
                    Form::CAddiw,
                    &[args[0], args[1], Operand::Signed(imm)],
                    0,
                );
            }
            return build(
                profile,
                ip,
                Form::Addiw,
                &[args[0], args[1], Operand::Signed(imm)],
                0,
            );
        }
        "add" if args.len() == 3 => {
            if has_zca(profile) {
                if args[0] == args[1]
                    && matches!(args[0], Operand::Reg(0..=31))
                    && matches!(args[2], Operand::Reg(1..=31))
                {
                    return build(profile, ip, Form::CAdd, args, 0);
                }
                if args[0] == args[2]
                    && matches!(args[0], Operand::Reg(0..=31))
                    && matches!(args[1], Operand::Reg(1..=31))
                {
                    return build(profile, ip, Form::CAdd, &[args[0], args[2], args[1]], 0);
                }
            }
            return build(profile, ip, Form::Add, args, 0);
        }
        "sub" | "xor" | "or" | "and" | "subw" | "addw" | "mul" if args.len() == 3 => {
            let (cform, wform, ok_ext) = match name {
                "sub" => (Form::CSub, Form::Sub, has_zca(profile)),
                "xor" => (Form::CXor, Form::Xor, has_zca(profile)),
                "or" => (Form::COr, Form::Or, has_zca(profile)),
                "and" => (Form::CAnd, Form::And, has_zca(profile)),
                "subw" => (
                    Form::CSubw,
                    Form::Subw,
                    has_zca(profile) && profile.mode == 64,
                ),
                "addw" => (
                    Form::CAddw,
                    Form::Addw,
                    has_zca(profile) && profile.mode == 64,
                ),
                _ => (
                    Form::CMul,
                    Form::Mul,
                    has_zcb(profile) && profile.extensions & ext::M != 0,
                ),
            };
            if ok_ext && is_creg(args[0]) && is_creg(args[2]) {
                if args[0] == args[1] {
                    return build(profile, ip, cform, args, 0);
                }
                if matches!(name, "xor" | "or" | "and" | "addw" | "mul")
                    && args[0] == args[2]
                    && is_creg(args[1])
                {
                    return build(profile, ip, cform, &[args[0], args[2], args[1]], 0);
                }
            }
            return build(profile, ip, wform, args, 0);
        }
        "slli" | "srli" | "srai" if args.len() == 3 => {
            let (cform, wform) = match name {
                "slli" => (Form::CSlli, Form::Slli),
                "srli" => (Form::CSrli, Form::Srli),
                _ => (Form::CSrai, Form::Srai),
            };
            if has_zca(profile) && args[0] == args[1] {
                let ok_reg = if name == "slli" {
                    matches!(args[0], Operand::Reg(0..=31))
                } else {
                    is_creg(args[0])
                };
                if ok_reg && let Ok(i) = build(profile, ip, cform, args, 0) {
                    return Ok(i);
                }
            }
            return build(profile, ip, wform, args, 0);
        }
        "andi" if args.len() == 3 => {
            let imm = match args[2] {
                Operand::Signed(v) => v,
                Operand::Imm(v) => i64::try_from(v).map_err(|_| Error::Range)?,
                _ => return Err(Error::Operand),
            };
            if has_zca(profile)
                && args[0] == args[1]
                && is_creg(args[0])
                && (-32..=31).contains(&imm)
            {
                return build(
                    profile,
                    ip,
                    Form::CAndi,
                    &[args[0], args[1], Operand::Signed(imm)],
                    0,
                );
            }
            return build(
                profile,
                ip,
                Form::Andi,
                &[args[0], args[1], Operand::Signed(imm)],
                0,
            );
        }
        "lui" if args.len() == 2 => {
            if has_zca(profile)
                && matches!(args[0], Operand::Reg(r) if r != 2 && r < 32)
                && let Ok(i) = build(profile, ip, Form::CLui, args, 0)
            {
                return Ok(i);
            }
            return build(profile, ip, Form::Lui, args, 0);
        }
        "j" if args.len() == 1 => {
            if has_zca(profile)
                && let Ok(i) = build(profile, ip, Form::CJ, args, 0)
            {
                return Ok(i);
            }
            return build(
                profile,
                ip,
                Form::Jal,
                &[Operand::Reg(REG_ZERO), args[0]],
                0,
            );
        }
        "jal" if args.len() == 1 => {
            if has_zca(profile)
                && profile.mode == 32
                && let Ok(i) = build(profile, ip, Form::CJal, args, 0)
            {
                return Ok(i);
            }
            return build(profile, ip, Form::Jal, &[Operand::Reg(REG_RA), args[0]], 0);
        }
        "ret" if args.is_empty() => {
            return if has_zca(profile) {
                build(profile, ip, Form::CJr, &[Operand::Reg(REG_RA)], 0)
            } else {
                build(
                    profile,
                    ip,
                    Form::Jalr,
                    &[
                        Operand::Reg(REG_ZERO),
                        Operand::Reg(REG_RA),
                        Operand::Signed(0),
                    ],
                    0,
                )
            };
        }
        "jr" if args.len() == 1 => {
            if has_zca(profile) && matches!(args[0], Operand::Reg(1..=31)) {
                return build(profile, ip, Form::CJr, args, 0);
            }
            return build(
                profile,
                ip,
                Form::Jalr,
                &[Operand::Reg(REG_ZERO), args[0], Operand::Signed(0)],
                0,
            );
        }
        "jalr" if args.len() == 1 => {
            if has_zca(profile) && matches!(args[0], Operand::Reg(1..=31)) {
                return build(profile, ip, Form::CJalr, args, 0);
            }
            return build(
                profile,
                ip,
                Form::Jalr,
                &[Operand::Reg(REG_RA), args[0], Operand::Signed(0)],
                0,
            );
        }
        "jalr" if args.len() == 2 => {
            return build(
                profile,
                ip,
                Form::Jalr,
                &[args[0], args[1], Operand::Signed(0)],
                0,
            );
        }
        "ebreak" if args.is_empty() => {
            return if has_zca(profile) {
                build(profile, ip, Form::CEbreak, &[], 0)
            } else {
                build(profile, ip, Form::Ebreak, &[], 0)
            };
        }
        "neg" if args.len() == 2 => {
            return build(
                profile,
                ip,
                Form::Sub,
                &[args[0], Operand::Reg(REG_ZERO), args[1]],
                0,
            );
        }
        "negw" if args.len() == 2 => {
            return build(
                profile,
                ip,
                Form::Subw,
                &[args[0], Operand::Reg(REG_ZERO), args[1]],
                0,
            );
        }
        "not" if args.len() == 2 => {
            if has_zcb(profile) && args[0] == args[1] && is_creg(args[0]) {
                return build(profile, ip, Form::CNot, args, 0);
            }
            return build(
                profile,
                ip,
                Form::Xori,
                &[args[0], args[1], Operand::Signed(-1)],
                0,
            );
        }
        "sext.w" if args.len() == 2 => {
            return select(
                profile,
                ip,
                "addiw",
                &[args[0], args[1], Operand::Signed(0)],
            );
        }
        "zext.b" if args.len() == 2 => {
            if has_zcb(profile) && args[0] == args[1] && is_creg(args[0]) {
                return build(profile, ip, Form::CZextB, args, 0);
            }
            return build(
                profile,
                ip,
                Form::Andi,
                &[args[0], args[1], Operand::Signed(255)],
                0,
            );
        }
        "sext.b" if args.len() == 2 => {
            if has_zcb(profile)
                && profile.extensions & ext::ZBB != 0
                && args[0] == args[1]
                && is_creg(args[0])
            {
                return build(profile, ip, Form::CSextB, args, 0);
            }
            return build(profile, ip, Form::SextB, args, 0);
        }
        "sext.h" if args.len() == 2 => {
            if has_zcb(profile)
                && profile.extensions & ext::ZBB != 0
                && args[0] == args[1]
                && is_creg(args[0])
            {
                return build(profile, ip, Form::CSextH, args, 0);
            }
            return build(profile, ip, Form::SextH, args, 0);
        }
        "zext.h" if args.len() == 2 => {
            if has_zcb(profile)
                && profile.extensions & ext::ZBB != 0
                && args[0] == args[1]
                && is_creg(args[0])
            {
                return build(profile, ip, Form::CZextH, args, 0);
            }
            let form = if profile.mode == 32 {
                Form::ZextH32
            } else {
                Form::ZextH64
            };
            return build(profile, ip, form, args, 0);
        }
        "zext.w" if args.len() == 2 => {
            if has_zcb(profile) && profile.mode == 64 && args[0] == args[1] && is_creg(args[0]) {
                return build(profile, ip, Form::CZextW, args, 0);
            }
            return build(
                profile,
                ip,
                Form::AddUw,
                &[args[0], args[1], Operand::Reg(REG_ZERO)],
                0,
            );
        }
        "seqz" if args.len() == 2 => {
            return build(
                profile,
                ip,
                Form::Sltiu,
                &[args[0], args[1], Operand::Signed(1)],
                0,
            );
        }
        "snez" if args.len() == 2 => {
            return build(
                profile,
                ip,
                Form::Sltu,
                &[args[0], Operand::Reg(REG_ZERO), args[1]],
                0,
            );
        }
        "sltz" if args.len() == 2 => {
            return build(
                profile,
                ip,
                Form::Slt,
                &[args[0], args[1], Operand::Reg(REG_ZERO)],
                0,
            );
        }
        "sgtz" if args.len() == 2 => {
            return build(
                profile,
                ip,
                Form::Slt,
                &[args[0], Operand::Reg(REG_ZERO), args[1]],
                0,
            );
        }
        "beqz" if args.len() == 2 => {
            if has_zca(profile)
                && is_creg(args[0])
                && let Ok(i) = build(profile, ip, Form::CBeqz, args, 0)
            {
                return Ok(i);
            }
            return build(
                profile,
                ip,
                Form::Beq,
                &[args[0], Operand::Reg(REG_ZERO), args[1]],
                0,
            );
        }
        "bnez" if args.len() == 2 => {
            if has_zca(profile)
                && is_creg(args[0])
                && let Ok(i) = build(profile, ip, Form::CBnez, args, 0)
            {
                return Ok(i);
            }
            return build(
                profile,
                ip,
                Form::Bne,
                &[args[0], Operand::Reg(REG_ZERO), args[1]],
                0,
            );
        }
        "beq" if args.len() == 3 && args[1] == Operand::Reg(REG_ZERO) => {
            if has_zca(profile)
                && is_creg(args[0])
                && let Ok(i) = build(profile, ip, Form::CBeqz, &[args[0], args[2]], 0)
            {
                return Ok(i);
            }
            return build(profile, ip, Form::Beq, args, 0);
        }
        "bne" if args.len() == 3 && args[1] == Operand::Reg(REG_ZERO) => {
            if has_zca(profile)
                && is_creg(args[0])
                && let Ok(i) = build(profile, ip, Form::CBnez, &[args[0], args[2]], 0)
            {
                return Ok(i);
            }
            return build(profile, ip, Form::Bne, args, 0);
        }
        "bgez" if args.len() == 2 => {
            return build(
                profile,
                ip,
                Form::Bge,
                &[args[0], Operand::Reg(REG_ZERO), args[1]],
                0,
            );
        }
        "blez" if args.len() == 2 => {
            return build(
                profile,
                ip,
                Form::Bge,
                &[Operand::Reg(REG_ZERO), args[0], args[1]],
                0,
            );
        }
        "bltz" if args.len() == 2 => {
            return build(
                profile,
                ip,
                Form::Blt,
                &[args[0], Operand::Reg(REG_ZERO), args[1]],
                0,
            );
        }
        "bgtz" if args.len() == 2 => {
            return build(
                profile,
                ip,
                Form::Blt,
                &[Operand::Reg(REG_ZERO), args[0], args[1]],
                0,
            );
        }
        "bgt" if args.len() == 3 => {
            return build(profile, ip, Form::Blt, &[args[1], args[0], args[2]], 0);
        }
        "ble" if args.len() == 3 => {
            return build(profile, ip, Form::Bge, &[args[1], args[0], args[2]], 0);
        }
        "bgtu" if args.len() == 3 => {
            return build(profile, ip, Form::Bltu, &[args[1], args[0], args[2]], 0);
        }
        "bleu" if args.len() == 3 => {
            return build(profile, ip, Form::Bgeu, &[args[1], args[0], args[2]], 0);
        }
        // Auto-compress loads/stores
        "lw" | "sw" | "ld" | "sd" | "flw" | "fsw" | "fld" | "fsd" | "lbu" | "lhu" | "lh" | "sb"
        | "sh"
            if args.len() == 2 && matches!(args[1], Operand::Mem(_)) =>
        {
            if let Operand::Mem(m) = args[1] {
                let (c_sp, c_reg, wide, ok_sp, ok_reg) = match name {
                    "lw" => (
                        Some(Form::CLwsp),
                        Some(Form::CLw),
                        Form::Lw,
                        has_zca(profile),
                        has_zca(profile),
                    ),
                    "sw" => (
                        Some(Form::CSwsp),
                        Some(Form::CSw),
                        Form::Sw,
                        has_zca(profile),
                        has_zca(profile),
                    ),
                    "ld" => (
                        Some(Form::CLdsp),
                        Some(Form::CLd),
                        Form::Ld,
                        has_zca(profile) && profile.mode == 64,
                        has_zca(profile) && profile.mode == 64,
                    ),
                    "sd" => (
                        Some(Form::CSdsp),
                        Some(Form::CSd),
                        Form::Sd,
                        has_zca(profile) && profile.mode == 64,
                        has_zca(profile) && profile.mode == 64,
                    ),
                    "flw" => (
                        Some(Form::CFlwsp),
                        Some(Form::CFlw),
                        Form::Flw,
                        has_zcf(profile),
                        has_zcf(profile),
                    ),
                    "fsw" => (
                        Some(Form::CFswsp),
                        Some(Form::CFsw),
                        Form::Fsw,
                        has_zcf(profile),
                        has_zcf(profile),
                    ),
                    "fld" => (
                        Some(Form::CFldsp),
                        Some(Form::CFld),
                        Form::Fld,
                        has_zcd(profile),
                        has_zcd(profile),
                    ),
                    "fsd" => (
                        Some(Form::CFsdsp),
                        Some(Form::CFsd),
                        Form::Fsd,
                        has_zcd(profile),
                        has_zcd(profile),
                    ),
                    "lbu" => (None, Some(Form::CLbu), Form::Lbu, false, has_zcb(profile)),
                    "lhu" => (None, Some(Form::CLhu), Form::Lhu, false, has_zcb(profile)),
                    "lh" => (None, Some(Form::CLh), Form::Lh, false, has_zcb(profile)),
                    "sb" => (None, Some(Form::CSb), Form::Sb, false, has_zcb(profile)),
                    _ => (None, Some(Form::CSh), Form::Sh, false, has_zcb(profile)),
                };
                if ok_sp
                    && m.base == REG_SP
                    && let Some(cf) = c_sp
                    && let Ok(i) = build(profile, ip, cf, args, 0)
                {
                    return Ok(i);
                }
                let ok_r = is_creg(args[0]) || is_cfreg(args[0]);
                if ok_reg
                    && ok_r
                    && (8..=15).contains(&m.base)
                    && let Some(cf) = c_reg
                    && let Ok(i) = build(profile, ip, cf, args, 0)
                {
                    return Ok(i);
                }
                return build(profile, ip, wide, args, 0);
            }
        }
        // FP pseudo moves
        "fmv.s" if args.len() == 2 => {
            return build(profile, ip, Form::FsgnjS, &[args[0], args[1], args[1]], 0);
        }
        "fneg.s" if args.len() == 2 => {
            return build(profile, ip, Form::FsgnjnS, &[args[0], args[1], args[1]], 0);
        }
        "fabs.s" if args.len() == 2 => {
            return build(profile, ip, Form::FsgnjxS, &[args[0], args[1], args[1]], 0);
        }
        "fmv.d" if args.len() == 2 => {
            return build(profile, ip, Form::FsgnjD, &[args[0], args[1], args[1]], 0);
        }
        "fneg.d" if args.len() == 2 => {
            return build(profile, ip, Form::FsgnjnD, &[args[0], args[1], args[1]], 0);
        }
        "fabs.d" if args.len() == 2 => {
            return build(profile, ip, Form::FsgnjxD, &[args[0], args[1], args[1]], 0);
        }
        "fmv.h" if args.len() == 2 => {
            return build(profile, ip, Form::FsgnjH, &[args[0], args[1], args[1]], 0);
        }
        "fneg.h" if args.len() == 2 => {
            return build(profile, ip, Form::FsgnjnH, &[args[0], args[1], args[1]], 0);
        }
        "fabs.h" if args.len() == 2 => {
            return build(profile, ip, Form::FsgnjxH, &[args[0], args[1], args[1]], 0);
        }
        "fmv.q" if args.len() == 2 => {
            return build(profile, ip, Form::FsgnjQ, &[args[0], args[1], args[1]], 0);
        }
        "fneg.q" if args.len() == 2 => {
            return build(profile, ip, Form::FsgnjnQ, &[args[0], args[1], args[1]], 0);
        }
        "fabs.q" if args.len() == 2 => {
            return build(profile, ip, Form::FsgnjxQ, &[args[0], args[1], args[1]], 0);
        }
        // CSR aliases
        "csrr" if args.len() == 2 => {
            return build(
                profile,
                ip,
                Form::Csrrs,
                &[args[0], args[1], Operand::Reg(REG_ZERO)],
                0,
            );
        }
        "csrw" if args.len() == 2 => {
            return build(
                profile,
                ip,
                Form::Csrrw,
                &[Operand::Reg(REG_ZERO), args[0], args[1]],
                0,
            );
        }
        "csrs" if args.len() == 2 => {
            return build(
                profile,
                ip,
                Form::Csrrs,
                &[Operand::Reg(REG_ZERO), args[0], args[1]],
                0,
            );
        }
        "csrc" if args.len() == 2 => {
            return build(
                profile,
                ip,
                Form::Csrrc,
                &[Operand::Reg(REG_ZERO), args[0], args[1]],
                0,
            );
        }
        "csrwi" if args.len() == 2 => {
            return build(
                profile,
                ip,
                Form::Csrrwi,
                &[Operand::Reg(REG_ZERO), args[0], args[1]],
                0,
            );
        }
        "csrsi" if args.len() == 2 => {
            return build(
                profile,
                ip,
                Form::Csrrsi,
                &[Operand::Reg(REG_ZERO), args[0], args[1]],
                0,
            );
        }
        "csrci" if args.len() == 2 => {
            return build(
                profile,
                ip,
                Form::Csrrci,
                &[Operand::Reg(REG_ZERO), args[0], args[1]],
                0,
            );
        }
        "rdcycle" if args.len() == 1 => {
            return build(
                profile,
                ip,
                Form::Csrrs,
                &[args[0], Operand::Index(0xc00), Operand::Reg(REG_ZERO)],
                0,
            );
        }
        "rdtime" if args.len() == 1 => {
            return build(
                profile,
                ip,
                Form::Csrrs,
                &[args[0], Operand::Index(0xc01), Operand::Reg(REG_ZERO)],
                0,
            );
        }
        "rdinstret" if args.len() == 1 => {
            return build(
                profile,
                ip,
                Form::Csrrs,
                &[args[0], Operand::Index(0xc02), Operand::Reg(REG_ZERO)],
                0,
            );
        }
        "frflags" if args.len() == 1 => {
            return build(
                profile,
                ip,
                Form::Csrrs,
                &[args[0], Operand::Index(0x001), Operand::Reg(REG_ZERO)],
                0,
            );
        }
        "frrm" if args.len() == 1 => {
            return build(
                profile,
                ip,
                Form::Csrrs,
                &[args[0], Operand::Index(0x002), Operand::Reg(REG_ZERO)],
                0,
            );
        }
        "frcsr" if args.len() == 1 => {
            return build(
                profile,
                ip,
                Form::Csrrs,
                &[args[0], Operand::Index(0x003), Operand::Reg(REG_ZERO)],
                0,
            );
        }
        "fsflags" if args.len() == 2 => {
            return build(
                profile,
                ip,
                Form::Csrrw,
                &[args[0], Operand::Index(0x001), args[1]],
                0,
            );
        }
        "fsrm" if args.len() == 2 => {
            return build(
                profile,
                ip,
                Form::Csrrw,
                &[args[0], Operand::Index(0x002), args[1]],
                0,
            );
        }
        "fscsr" if args.len() == 2 => {
            return build(
                profile,
                ip,
                Form::Csrrw,
                &[args[0], Operand::Index(0x003), args[1]],
                0,
            );
        }
        "fence" if args.is_empty() => {
            return build(
                profile,
                ip,
                Form::Fence,
                &[Operand::Imm(0xf), Operand::Imm(0xf)],
                0,
            );
        }
        "sfence.vma" if args.is_empty() => {
            return build(
                profile,
                ip,
                Form::SfenceVma,
                &[Operand::Reg(REG_ZERO), Operand::Reg(REG_ZERO)],
                0,
            );
        }
        "sfence.vma" if args.len() == 1 => {
            return build(
                profile,
                ip,
                Form::SfenceVma,
                &[args[0], Operand::Reg(REG_ZERO)],
                0,
            );
        }
        "pack" if profile.mode == 32 && args.len() == 3 && args[2] == Operand::Reg(REG_ZERO) => {
            return build(profile, ip, Form::ZextH32, &[args[0], args[1]], 0);
        }
        "packw" if profile.mode == 64 && args.len() == 3 && args[2] == Operand::Reg(REG_ZERO) => {
            return build(profile, ip, Form::ZextH64, &[args[0], args[1]], 0);
        }
        _ => {}
    }

    // --- Direct match against canonical Form mnemonics ---
    let mut matched = None;
    for &form in crate::forms::ALL_FORMS {
        if form.mnemonic() == name && form.mode_req().allows(profile.mode) {
            matched = Some(form);
            break;
        }
    }
    let form = matched.ok_or(Error::Unsupported)?;

    // Support atomic suffixless call, plus allow `auipc`/`lui` Signed/Imm convenience? Keep explicit.
    build(profile, ip, form, args, 0)
}

/// Split a signed PC-relative displacement `target - ip` into `(hi20, lo12)`
/// for an `auipc + addi` or `auipc + jalr` instruction pair.
///
/// Accounts for sign extension of the low 12-bit immediate by adding `0x800`
/// before extracting the upper 20 bits.
fn split_pcrel(profile: Profile, ip: u64, target: u64) -> Result<(u32, i64)> {
    if profile.mode == 32 {
        let delta = (target as u32).wrapping_sub(ip as u32);
        let hi20 = delta.wrapping_add(0x800) >> 12;
        let lo12 = delta.wrapping_sub(hi20 << 12) as i32 as i64;
        Ok((hi20 & 0xfffff, lo12))
    } else {
        let delta = target.wrapping_sub(ip) as i64;
        let adj = delta.checked_add(0x800).ok_or(Error::Range)?;
        let hi = adj >> 12;
        if !(-0x80000..=0x7ffff).contains(&hi) {
            return Err(Error::Range);
        }
        let lo = delta - (hi << 12);
        debug_assert!((-2048..=2047).contains(&lo));
        Ok(((hi as u32) & 0xfffff, lo))
    }
}

/// Build an 8-byte PC-relative `auipc rd, hi20; addi rd, rd, lo12` pair
/// materializing `target` into GPR `rd` from instruction address `ip`.
///
/// Returns [`Error::Range`] when `target - ip` exceeds the signed 32-bit
/// reach of `auipc + addi` on RV64 (`[-0x8000_0800, 0x7fff_f7ff]`).
pub fn auipc_addi(
    profile: Profile,
    ip: u64,
    rd: u16,
    target: u64,
) -> Result<[Instruction<'static>; 2]> {
    check_profile(profile)?;
    if rd > 31 {
        return Err(Error::Operand);
    }
    let (hi20, lo12) = split_pcrel(profile, ip, target)?;
    let reg = Operand::Reg(rd);
    let auipc = build(
        profile,
        ip,
        Form::Auipc,
        &[reg, Operand::Imm(hi20 as u64)],
        0,
    )?;
    let ip2 = profile.next_ip(ip, 4);
    let addi = build(
        profile,
        ip2,
        Form::Addi,
        &[reg, reg, Operand::Signed(lo12)],
        0,
    )?;
    Ok([auipc, addi])
}

/// Build an 8-byte PC-relative `auipc temp, hi20; jalr rd, temp, lo12` pair
/// jumping or calling `target` from instruction address `ip`.
///
/// For `call`, pass `rd = REG_RA, temp = REG_RA`. For `tail`, pass
/// `rd = REG_ZERO, temp = REG_T1`.
pub fn auipc_jalr(
    profile: Profile,
    ip: u64,
    rd: u16,
    temp: u16,
    target: u64,
) -> Result<[Instruction<'static>; 2]> {
    check_profile(profile)?;
    if rd > 31 || temp > 31 {
        return Err(Error::Operand);
    }
    let (hi20, lo12) = split_pcrel(profile, ip, target)?;
    let auipc = build(
        profile,
        ip,
        Form::Auipc,
        &[Operand::Reg(temp), Operand::Imm(hi20 as u64)],
        0,
    )?;
    let ip2 = profile.next_ip(ip, 4);
    let jalr = build(
        profile,
        ip2,
        Form::Jalr,
        &[Operand::Reg(rd), Operand::Reg(temp), Operand::Signed(lo12)],
        0,
    )?;
    Ok([auipc, jalr])
}
