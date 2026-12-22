//! RISC-V assembly formatter consistent with LLVM 21 `llvm-mc`.
//!
//! By default emits ABI register names (`zero`, `ra`, `sp`, `a0`, `fa0`, ...)
//! and standard pseudo/alias forms (`nop`, `mv`, `li`, `j`, `jr`, `ret`,
//! `beqz`, `bnez`, `neg`, `not`, `seqz`, `snez`, `fmv.*`, `fabs.*`, `fneg.*`,
//! `csrr`, `csrw`, etc.). Setting [`crate::opt::NO_ALIASES`] or
//! [`varcha_core::printing::Options::no_aliases`] emits canonical mnemonics
//! (including `c.*` forms) and architectural `xN`/`fN` register names.

use crate::forms::Form;
use crate::regs::{csr_name, reg_name};
use crate::{
    MOD_AQ, MOD_FENCE_FM_MASK, MOD_FENCE_FM_SHIFT, MOD_RL, MOD_RM_MASK, MOD_RM_PRESENT,
    MOD_RM_SHIFT, REG_RA, REG_SP, REG_X0, opt,
};
use core::fmt::{self, Write};
use varcha_core::printing::{Printer, ReferenceKind, Role};
use varcha_core::{Instruction, Memory, Operand, Syntax};

const RM_NAMES: [&str; 8] = ["rne", "rtz", "rdn", "rup", "rmm", "", "", "dyn"];

/// Zfa `fli.*` immediate table strings matching LLVM 21 formatting.
const FLI_NAMES: [&str; 32] = [
    "-1.0",
    "min",
    "1.52587890625e-05",
    "3.0517578125e-05",
    "0.00390625",
    "0.0078125",
    "0.0625",
    "0.125",
    "0.25",
    "0.3125",
    "0.375",
    "0.4375",
    "0.5",
    "0.625",
    "0.75",
    "0.875",
    "1.0",
    "1.25",
    "1.5",
    "1.75",
    "2.0",
    "2.5",
    "3.0",
    "4.0",
    "8.0",
    "16.0",
    "128.0",
    "256.0",
    "32768.0",
    "65536.0",
    "inf",
    "nan",
];

/// Format `i` as plain text according to `syntax`.
pub fn format(i: &Instruction<'_>, syntax: Syntax, out: &mut dyn Write) -> fmt::Result {
    render(i, &mut Printer::plain(out, syntax))
}

/// Render `i` into a structured [`Printer`].
pub fn render(i: &Instruction<'_>, out: &mut Printer<'_, '_>) -> fmt::Result {
    let form = Form::from_code(i.code).ok_or(fmt::Error)?;
    let no_alias = out.options.no_aliases || (i.profile.options & opt::NO_ALIASES != 0);
    let abi = !no_alias;
    out.begin(i.profile.target);

    if !no_alias && try_render_alias(i, form, out, abi)? {
        return Ok(());
    }

    if no_alias
        && matches!(form, Form::CSlli | Form::CSrli | Form::CSrai)
        && i.operands[2] == Operand::Imm(0)
    {
        let hint = match form {
            Form::CSlli => "c.slli64",
            Form::CSrli => "c.srli64",
            _ => "c.srai64",
        };
        emit_1(out, hint, 0, i.operands[0], abi)?;
        return Ok(());
    }

    let mnemonic = form.mnemonic();
    if matches!(
        form,
        Form::LrW
            | Form::ScW
            | Form::AmoswapW
            | Form::AmoaddW
            | Form::AmoxorW
            | Form::AmoandW
            | Form::AmoorW
            | Form::AmominW
            | Form::AmomaxW
            | Form::AmominuW
            | Form::AmomaxuW
            | Form::LrD
            | Form::ScD
            | Form::AmoswapD
            | Form::AmoaddD
            | Form::AmoxorD
            | Form::AmoandD
            | Form::AmoorD
            | Form::AmominD
            | Form::AmomaxD
            | Form::AmominuD
            | Form::AmomaxuD
    ) {
        let aq = i.modifiers & MOD_AQ != 0;
        let rl = i.modifiers & MOD_RL != 0;
        out.group(Role::Mnemonic, |w| {
            w.write_str(mnemonic)?;
            match (aq, rl) {
                (true, true) => w.write_str(".aqrl"),
                (true, false) => w.write_str(".aq"),
                (false, true) => w.write_str(".rl"),
                (false, false) => Ok(()),
            }
        })?;
    } else {
        out.tag(Role::Mnemonic, mnemonic)?;
    }

    // Special syntax forms
    match form {
        Form::Fence => return render_fence(i, out),
        Form::SfenceVma | Form::SinvalVma => return render_sfence(i, out, abi, no_alias),
        Form::FliS | Form::FliD | Form::FliH | Form::FliQ => {
            let Operand::Index(idx) = i.operands[1] else {
                return Err(fmt::Error);
            };
            let name = FLI_NAMES.get(idx as usize).ok_or(fmt::Error)?;
            out.separator(true)?;
            out.operand(0);
            render_op(i.operands[0], 0, out, abi)?;
            out.separator(false)?;
            out.operand(1);
            out.tag(Role::Immediate, name)?;
            out.clear_operand();
            return Ok(());
        }
        Form::Csrrw | Form::Csrrs | Form::Csrrc | Form::Csrrwi | Form::Csrrsi | Form::Csrrci => {
            out.separator(true)?;
            out.operand(0);
            render_op(i.operands[0], 0, out, abi)?;
            out.separator(false)?;
            out.operand(1);
            render_csr(i.operands[1], i.profile.mode, out, abi)?;
            out.separator(false)?;
            out.operand(2);
            render_op(i.operands[2], 2, out, abi)?;
            out.clear_operand();
            return Ok(());
        }
        // Compressed read-modify-write forms omit the duplicate destination operand in assembly text.
        Form::CAddi
        | Form::CAddiw
        | Form::CAddi16sp
        | Form::CSlli
        | Form::CSrli
        | Form::CSrai
        | Form::CAndi
        | Form::CSub
        | Form::CXor
        | Form::COr
        | Form::CAnd
        | Form::CSubw
        | Form::CAddw
        | Form::CAdd
        | Form::CMul => {
            out.separator(true)?;
            out.operand(0);
            render_op(i.operands[0], 0, out, abi)?;
            out.separator(false)?;
            out.operand(2);
            render_op(i.operands[2], 2, out, abi)?;
            out.clear_operand();
            return Ok(());
        }
        Form::CZextB | Form::CSextB | Form::CZextH | Form::CSextH | Form::CZextW | Form::CNot => {
            out.separator(true)?;
            out.operand(0);
            render_op(i.operands[0], 0, out, abi)?;
            out.clear_operand();
            return Ok(());
        }
        _ => {}
    }

    // Standard operands
    let ops = i.operands();
    for (idx, &op) in ops.iter().enumerate() {
        out.separator(idx == 0)?;
        out.operand(idx);
        match op {
            Operand::Imm(v) if matches!(form, Form::Lui | Form::Auipc | Form::CLui) => {
                out.hex(v)?;
            }
            _ => render_op(op, idx, out, abi)?,
        }
    }

    // Optional explicit FP rounding mode. Most instructions omit dynamic
    // `rm == 7`; widening conversions where `llvm-mc` defaults omitted rm to
    // `rne` omit `rm == 0` and emit `dyn` for `rm == 7`.
    if has_rm(form) && i.modifiers & MOD_RM_PRESENT != 0 {
        let rm = ((i.modifiers & MOD_RM_MASK) >> MOD_RM_SHIFT) as usize;
        let emit = if fcvt_defaults_rne(form) {
            matches!(rm, 1..=4 | 7)
        } else {
            rm < 5
        };
        if emit {
            out.separator(ops.is_empty())?;
            out.clear_operand();
            out.tag(Role::Decorator, RM_NAMES[rm])?;
        }
    }
    out.clear_operand();
    Ok(())
}

fn render_op(op: Operand<'_>, _slot: usize, out: &mut Printer<'_, '_>, abi: bool) -> fmt::Result {
    match op {
        Operand::Reg(r) => out.tag(Role::Register, reg_name(r, abi).ok_or(fmt::Error)?),
        Operand::Imm(v) => out.unsigned(v),
        Operand::Signed(v) => out.integer(v),
        Operand::Target(addr) => out.address(addr, ReferenceKind::Target),
        Operand::Mem(m) => render_mem(m, out, abi),
        Operand::Index(v) => out.tag(Role::Index, v),
        _ => Err(fmt::Error),
    }
}

fn render_mem(m: Memory, out: &mut Printer<'_, '_>, abi: bool) -> fmt::Result {
    if m.displacement != 0 {
        out.signed(Role::Displacement, m.displacement, false)?;
    }
    out.write_char('(')?;
    out.tag(Role::Register, reg_name(m.base, abi).ok_or(fmt::Error)?)?;
    out.write_char(')')
}

fn fcvt_defaults_rne(form: Form) -> bool {
    matches!(
        form,
        Form::FcvtSH
            | Form::FcvtDH
            | Form::FcvtDS
            | Form::FcvtDW
            | Form::FcvtDWu
            | Form::FcvtQD
            | Form::FcvtQS
            | Form::FcvtQW
            | Form::FcvtQWu
            | Form::FcvtQL
            | Form::FcvtQLu
    )
}

fn render_csr(op: Operand<'_>, mode: u32, out: &mut Printer<'_, '_>, abi: bool) -> fmt::Result {
    let Operand::Index(csr) = op else {
        return Err(fmt::Error);
    };
    let rv32_only = matches!(csr, 0x310 | 0x31a | 0xb80 | 0xb82 | 0xc80 | 0xc81 | 0xc82);
    if abi
        && !(mode == 64 && rv32_only)
        && let Some(name) = csr_name(csr)
    {
        out.tag(Role::Register, name)
    } else {
        out.hex(u64::from(csr))
    }
}

fn render_fence(i: &Instruction<'_>, out: &mut Printer<'_, '_>) -> fmt::Result {
    let (Operand::Imm(pred), Operand::Imm(succ)) = (i.operands[0], i.operands[1]) else {
        return Err(fmt::Error);
    };
    let no_alias = out.options.no_aliases || (i.profile.options & opt::NO_ALIASES != 0);
    if !no_alias
        && pred == 0xf
        && succ == 0xf
        && (i.modifiers & MOD_FENCE_FM_MASK) >> MOD_FENCE_FM_SHIFT == 0
    {
        return Ok(());
    }
    out.separator(true)?;
    out.operand(0);
    render_iorw(pred, out)?;
    out.separator(false)?;
    out.operand(1);
    render_iorw(succ, out)?;
    out.clear_operand();
    Ok(())
}

fn render_iorw(mask: u64, out: &mut Printer<'_, '_>) -> fmt::Result {
    if mask == 0 {
        return out.tag(Role::Immediate, "0");
    }
    out.group(Role::Decorator, |w| {
        if mask & 8 != 0 {
            w.write_char('i')?;
        }
        if mask & 4 != 0 {
            w.write_char('o')?;
        }
        if mask & 2 != 0 {
            w.write_char('r')?;
        }
        if mask & 1 != 0 {
            w.write_char('w')?;
        }
        Ok(())
    })
}

fn render_sfence(
    i: &Instruction<'_>,
    out: &mut Printer<'_, '_>,
    abi: bool,
    no_alias: bool,
) -> fmt::Result {
    let (Operand::Reg(rs1), Operand::Reg(rs2)) = (i.operands[0], i.operands[1]) else {
        return Err(fmt::Error);
    };
    if !no_alias && rs1 == REG_X0 && rs2 == REG_X0 {
        return Ok(());
    }
    out.separator(true)?;
    out.operand(0);
    render_op(i.operands[0], 0, out, abi)?;
    if !no_alias && rs2 == REG_X0 {
        out.clear_operand();
        return Ok(());
    }
    out.separator(false)?;
    out.operand(1);
    render_op(i.operands[1], 1, out, abi)?;
    out.clear_operand();
    Ok(())
}

fn has_rm(form: Form) -> bool {
    matches!(
        form,
        Form::FmaddS
            | Form::FmaddD
            | Form::FmaddH
            | Form::FmaddQ
            | Form::FmsubS
            | Form::FmsubD
            | Form::FmsubH
            | Form::FmsubQ
            | Form::FnmsubS
            | Form::FnmsubD
            | Form::FnmsubH
            | Form::FnmsubQ
            | Form::FnmaddS
            | Form::FnmaddD
            | Form::FnmaddH
            | Form::FnmaddQ
            | Form::FaddS
            | Form::FaddD
            | Form::FaddH
            | Form::FaddQ
            | Form::FsubS
            | Form::FsubD
            | Form::FsubH
            | Form::FsubQ
            | Form::FmulS
            | Form::FmulD
            | Form::FmulH
            | Form::FmulQ
            | Form::FdivS
            | Form::FdivD
            | Form::FdivH
            | Form::FdivQ
            | Form::FsqrtS
            | Form::FsqrtD
            | Form::FsqrtH
            | Form::FsqrtQ
            | Form::FcvtSD
            | Form::FcvtSH
            | Form::FcvtSQ
            | Form::FcvtDS
            | Form::FcvtDH
            | Form::FcvtDQ
            | Form::FcvtHS
            | Form::FcvtHD
            | Form::FcvtHQ
            | Form::FcvtQS
            | Form::FcvtQD
            | Form::FcvtQH
            | Form::FroundS
            | Form::FroundD
            | Form::FroundH
            | Form::FroundQ
            | Form::FroundnxS
            | Form::FroundnxD
            | Form::FroundnxH
            | Form::FroundnxQ
            | Form::FcvtWS
            | Form::FcvtWuS
            | Form::FcvtLS
            | Form::FcvtLuS
            | Form::FcvtWD
            | Form::FcvtWuD
            | Form::FcvtLD
            | Form::FcvtLuD
            | Form::FcvtWH
            | Form::FcvtWuH
            | Form::FcvtLH
            | Form::FcvtLuH
            | Form::FcvtWQ
            | Form::FcvtWuQ
            | Form::FcvtLQ
            | Form::FcvtLuQ
            | Form::FcvtSW
            | Form::FcvtSWu
            | Form::FcvtSL
            | Form::FcvtSLu
            | Form::FcvtDW
            | Form::FcvtDWu
            | Form::FcvtDL
            | Form::FcvtDLu
            | Form::FcvtHW
            | Form::FcvtHWu
            | Form::FcvtHL
            | Form::FcvtHLu
            | Form::FcvtQW
            | Form::FcvtQWu
            | Form::FcvtQL
            | Form::FcvtQLu
            | Form::FcvtmodWD
    )
}

fn emit_0(out: &mut Printer<'_, '_>, name: &str) -> fmt::Result {
    out.tag(Role::Mnemonic, name)
}

fn emit_1(
    out: &mut Printer<'_, '_>,
    name: &str,
    slot: usize,
    op: Operand<'_>,
    abi: bool,
) -> fmt::Result {
    out.tag(Role::Mnemonic, name)?;
    out.separator(true)?;
    out.operand(slot);
    render_op(op, slot, out, abi)?;
    out.clear_operand();
    Ok(())
}

fn emit_2(
    out: &mut Printer<'_, '_>,
    name: &str,
    s0: usize,
    o0: Operand<'_>,
    s1: usize,
    o1: Operand<'_>,
    abi: bool,
) -> fmt::Result {
    out.tag(Role::Mnemonic, name)?;
    out.separator(true)?;
    out.operand(s0);
    render_op(o0, s0, out, abi)?;
    out.separator(false)?;
    out.operand(s1);
    render_op(o1, s1, out, abi)?;
    out.clear_operand();
    Ok(())
}

fn emit_3(
    out: &mut Printer<'_, '_>,
    name: &str,
    o0: Operand<'_>,
    o1: Operand<'_>,
    o2: Operand<'_>,
    abi: bool,
) -> fmt::Result {
    out.tag(Role::Mnemonic, name)?;
    out.separator(true)?;
    out.operand(0);
    render_op(o0, 0, out, abi)?;
    out.separator(false)?;
    out.operand(1);
    render_op(o1, 1, out, abi)?;
    out.separator(false)?;
    out.operand(2);
    render_op(o2, 2, out, abi)?;
    out.clear_operand();
    Ok(())
}

fn try_render_alias(
    i: &Instruction<'_>,
    form: Form,
    out: &mut Printer<'_, '_>,
    abi: bool,
) -> Result<bool, fmt::Error> {
    let o = &i.operands;
    match form {
        // --- Integer base aliases ---
        Form::Addi => match (o[0], o[1], o[2]) {
            (Operand::Reg(0), Operand::Reg(0), Operand::Signed(0)) => {
                emit_0(out, "nop")?;
                return Ok(true);
            }
            (Operand::Reg(rd), Operand::Reg(0), imm @ Operand::Signed(_)) => {
                emit_2(out, "li", 0, Operand::Reg(rd), 2, imm, abi)?;
                return Ok(true);
            }
            (Operand::Reg(rd), Operand::Reg(rs1), Operand::Signed(0)) => {
                emit_2(out, "mv", 0, Operand::Reg(rd), 1, Operand::Reg(rs1), abi)?;
                return Ok(true);
            }
            _ => {}
        },
        Form::Addiw => {
            if let (Operand::Reg(rd), Operand::Reg(rs1), Operand::Signed(0)) = (o[0], o[1], o[2]) {
                emit_2(
                    out,
                    "sext.w",
                    0,
                    Operand::Reg(rd),
                    1,
                    Operand::Reg(rs1),
                    abi,
                )?;
                return Ok(true);
            }
        }
        Form::Sub => {
            if let (Operand::Reg(rd), Operand::Reg(0), Operand::Reg(rs2)) = (o[0], o[1], o[2]) {
                emit_2(out, "neg", 0, Operand::Reg(rd), 2, Operand::Reg(rs2), abi)?;
                return Ok(true);
            }
        }
        Form::Subw => {
            if let (Operand::Reg(rd), Operand::Reg(0), Operand::Reg(rs2)) = (o[0], o[1], o[2]) {
                emit_2(out, "negw", 0, Operand::Reg(rd), 2, Operand::Reg(rs2), abi)?;
                return Ok(true);
            }
        }
        Form::Xori => {
            if let (Operand::Reg(rd), Operand::Reg(rs1), Operand::Signed(-1)) = (o[0], o[1], o[2]) {
                emit_2(out, "not", 0, Operand::Reg(rd), 1, Operand::Reg(rs1), abi)?;
                return Ok(true);
            }
        }
        Form::Sltiu => {
            if let (Operand::Reg(rd), Operand::Reg(rs1), Operand::Signed(1)) = (o[0], o[1], o[2]) {
                emit_2(out, "seqz", 0, Operand::Reg(rd), 1, Operand::Reg(rs1), abi)?;
                return Ok(true);
            }
        }
        Form::Sltu => {
            if let (Operand::Reg(rd), Operand::Reg(0), Operand::Reg(rs2)) = (o[0], o[1], o[2]) {
                emit_2(out, "snez", 0, Operand::Reg(rd), 2, Operand::Reg(rs2), abi)?;
                return Ok(true);
            }
        }
        Form::Slt => match (o[0], o[1], o[2]) {
            (Operand::Reg(rd), Operand::Reg(rs1), Operand::Reg(0)) => {
                emit_2(out, "sltz", 0, Operand::Reg(rd), 1, Operand::Reg(rs1), abi)?;
                return Ok(true);
            }
            (Operand::Reg(rd), Operand::Reg(0), Operand::Reg(rs2)) => {
                emit_2(out, "sgtz", 0, Operand::Reg(rd), 2, Operand::Reg(rs2), abi)?;
                return Ok(true);
            }
            _ => {}
        },
        Form::Beq => {
            if let (Operand::Reg(rs1), Operand::Reg(0), t) = (o[0], o[1], o[2]) {
                emit_2(out, "beqz", 0, Operand::Reg(rs1), 2, t, abi)?;
                return Ok(true);
            }
        }
        Form::Bne => {
            if let (Operand::Reg(rs1), Operand::Reg(0), t) = (o[0], o[1], o[2]) {
                emit_2(out, "bnez", 0, Operand::Reg(rs1), 2, t, abi)?;
                return Ok(true);
            }
        }
        Form::Bge => match (o[0], o[1], o[2]) {
            (Operand::Reg(rs1), Operand::Reg(0), t) => {
                emit_2(out, "bgez", 0, Operand::Reg(rs1), 2, t, abi)?;
                return Ok(true);
            }
            (Operand::Reg(0), Operand::Reg(rs2), t) => {
                emit_2(out, "blez", 1, Operand::Reg(rs2), 2, t, abi)?;
                return Ok(true);
            }
            _ => {}
        },
        Form::Blt => match (o[0], o[1], o[2]) {
            (Operand::Reg(rs1), Operand::Reg(0), t) => {
                emit_2(out, "bltz", 0, Operand::Reg(rs1), 2, t, abi)?;
                return Ok(true);
            }
            (Operand::Reg(0), Operand::Reg(rs2), t) => {
                emit_2(out, "bgtz", 1, Operand::Reg(rs2), 2, t, abi)?;
                return Ok(true);
            }
            _ => {}
        },
        Form::Jal => match (o[0], o[1]) {
            (Operand::Reg(0), t) => {
                emit_1(out, "j", 1, t, abi)?;
                return Ok(true);
            }
            (Operand::Reg(REG_RA), t) => {
                emit_1(out, "jal", 1, t, abi)?;
                return Ok(true);
            }
            _ => {}
        },
        Form::Jalr => match (o[0], o[1], o[2]) {
            (Operand::Reg(0), Operand::Reg(REG_RA), Operand::Signed(0)) => {
                emit_0(out, "ret")?;
                return Ok(true);
            }
            (Operand::Reg(0), Operand::Reg(rs1), Operand::Signed(0)) => {
                emit_1(out, "jr", 1, Operand::Reg(rs1), abi)?;
                return Ok(true);
            }
            (Operand::Reg(REG_RA), Operand::Reg(rs1), Operand::Signed(0)) => {
                emit_1(out, "jalr", 1, Operand::Reg(rs1), abi)?;
                return Ok(true);
            }
            _ => {}
        },

        // --- Compressed aliases (LLVM default style) ---
        Form::CNop => {
            emit_0(out, "nop")?;
            return Ok(true);
        }
        Form::CEbreak => {
            emit_0(out, "ebreak")?;
            return Ok(true);
        }
        Form::CAddi => {
            emit_3(out, "addi", o[0], o[1], o[2], abi)?;
            return Ok(true);
        }
        Form::CAddiw => {
            if matches!(o[2], Operand::Signed(0)) {
                emit_2(out, "sext.w", 0, o[0], 1, o[1], abi)?;
            } else {
                emit_3(out, "addiw", o[0], o[1], o[2], abi)?;
            }
            return Ok(true);
        }
        Form::CAddi16sp => {
            emit_3(
                out,
                "addi",
                Operand::Reg(REG_SP),
                Operand::Reg(REG_SP),
                o[2],
                abi,
            )?;
            return Ok(true);
        }
        Form::CAddi4spn => {
            emit_3(out, "addi", o[0], Operand::Reg(REG_SP), o[2], abi)?;
            return Ok(true);
        }
        Form::CLi => {
            emit_2(out, "li", 0, o[0], 1, o[1], abi)?;
            return Ok(true);
        }
        Form::CLui => {
            out.tag(Role::Mnemonic, "lui")?;
            out.separator(true)?;
            out.operand(0);
            render_op(o[0], 0, out, abi)?;
            out.separator(false)?;
            out.operand(1);
            if let Operand::Imm(v) = o[1] {
                out.hex(v)?;
            }
            out.clear_operand();
            return Ok(true);
        }
        Form::CJr => {
            if let Operand::Reg(REG_RA) = o[0] {
                emit_0(out, "ret")?;
            } else {
                emit_1(out, "jr", 0, o[0], abi)?;
            }
            return Ok(true);
        }
        Form::CJalr => {
            emit_1(out, "jalr", 0, o[0], abi)?;
            return Ok(true);
        }
        Form::CJ => {
            emit_1(out, "j", 0, o[0], abi)?;
            return Ok(true);
        }
        Form::CJal => {
            emit_1(out, "jal", 0, o[0], abi)?;
            return Ok(true);
        }
        Form::CBeqz => {
            emit_2(out, "beqz", 0, o[0], 1, o[1], abi)?;
            return Ok(true);
        }
        Form::CBnez => {
            emit_2(out, "bnez", 0, o[0], 1, o[1], abi)?;
            return Ok(true);
        }
        Form::CMv => {
            emit_2(out, "mv", 0, o[0], 1, o[1], abi)?;
            return Ok(true);
        }
        Form::CAdd => {
            emit_3(out, "add", o[0], o[1], o[2], abi)?;
            return Ok(true);
        }
        Form::CSub => {
            emit_3(out, "sub", o[0], o[1], o[2], abi)?;
            return Ok(true);
        }
        Form::CXor => {
            emit_3(out, "xor", o[0], o[1], o[2], abi)?;
            return Ok(true);
        }
        Form::COr => {
            emit_3(out, "or", o[0], o[1], o[2], abi)?;
            return Ok(true);
        }
        Form::CAnd => {
            emit_3(out, "and", o[0], o[1], o[2], abi)?;
            return Ok(true);
        }
        Form::CSubw => {
            emit_3(out, "subw", o[0], o[1], o[2], abi)?;
            return Ok(true);
        }
        Form::CAddw => {
            emit_3(out, "addw", o[0], o[1], o[2], abi)?;
            return Ok(true);
        }
        Form::CSlli => {
            emit_3(out, "slli", o[0], o[1], o[2], abi)?;
            return Ok(true);
        }
        Form::CSrli => {
            emit_3(out, "srli", o[0], o[1], o[2], abi)?;
            return Ok(true);
        }
        Form::CSrai => {
            emit_3(out, "srai", o[0], o[1], o[2], abi)?;
            return Ok(true);
        }
        Form::CAndi => {
            emit_3(out, "andi", o[0], o[1], o[2], abi)?;
            return Ok(true);
        }
        Form::CLw | Form::CLwsp => {
            emit_2(out, "lw", 0, o[0], 1, o[1], abi)?;
            return Ok(true);
        }
        Form::CLd | Form::CLdsp => {
            emit_2(out, "ld", 0, o[0], 1, o[1], abi)?;
            return Ok(true);
        }
        Form::CSw | Form::CSwsp => {
            emit_2(out, "sw", 0, o[0], 1, o[1], abi)?;
            return Ok(true);
        }
        Form::CSd | Form::CSdsp => {
            emit_2(out, "sd", 0, o[0], 1, o[1], abi)?;
            return Ok(true);
        }
        Form::CFld | Form::CFldsp => {
            emit_2(out, "fld", 0, o[0], 1, o[1], abi)?;
            return Ok(true);
        }
        Form::CFlw | Form::CFlwsp => {
            emit_2(out, "flw", 0, o[0], 1, o[1], abi)?;
            return Ok(true);
        }
        Form::CFsd | Form::CFsdsp => {
            emit_2(out, "fsd", 0, o[0], 1, o[1], abi)?;
            return Ok(true);
        }
        Form::CFsw | Form::CFswsp => {
            emit_2(out, "fsw", 0, o[0], 1, o[1], abi)?;
            return Ok(true);
        }
        Form::CLbu => {
            emit_2(out, "lbu", 0, o[0], 1, o[1], abi)?;
            return Ok(true);
        }
        Form::CLhu => {
            emit_2(out, "lhu", 0, o[0], 1, o[1], abi)?;
            return Ok(true);
        }
        Form::CLh => {
            emit_2(out, "lh", 0, o[0], 1, o[1], abi)?;
            return Ok(true);
        }
        Form::CSb => {
            emit_2(out, "sb", 0, o[0], 1, o[1], abi)?;
            return Ok(true);
        }
        Form::CSh => {
            emit_2(out, "sh", 0, o[0], 1, o[1], abi)?;
            return Ok(true);
        }
        Form::CZextB => {
            emit_2(out, "zext.b", 0, o[0], 1, o[1], abi)?;
            return Ok(true);
        }
        Form::CSextB => {
            emit_2(out, "sext.b", 0, o[0], 1, o[1], abi)?;
            return Ok(true);
        }
        Form::CZextH => {
            emit_2(out, "zext.h", 0, o[0], 1, o[1], abi)?;
            return Ok(true);
        }
        Form::CSextH => {
            emit_2(out, "sext.h", 0, o[0], 1, o[1], abi)?;
            return Ok(true);
        }
        Form::CZextW => {
            emit_2(out, "zext.w", 0, o[0], 1, o[1], abi)?;
            return Ok(true);
        }
        Form::CNot => {
            emit_2(out, "not", 0, o[0], 1, o[1], abi)?;
            return Ok(true);
        }
        Form::CMul => {
            emit_3(out, "mul", o[0], o[1], o[2], abi)?;
            return Ok(true);
        }

        // --- FP sign-inject aliases ---
        Form::FsgnjS | Form::FsgnjD | Form::FsgnjH | Form::FsgnjQ if o[1] == o[2] => {
            let name = match form {
                Form::FsgnjS => "fmv.s",
                Form::FsgnjD => "fmv.d",
                Form::FsgnjH => "fmv.h",
                _ => "fmv.q",
            };
            emit_2(out, name, 0, o[0], 1, o[1], abi)?;
            return Ok(true);
        }
        Form::FsgnjnS | Form::FsgnjnD | Form::FsgnjnH | Form::FsgnjnQ if o[1] == o[2] => {
            let name = match form {
                Form::FsgnjnS => "fneg.s",
                Form::FsgnjnD => "fneg.d",
                Form::FsgnjnH => "fneg.h",
                _ => "fneg.q",
            };
            emit_2(out, name, 0, o[0], 1, o[1], abi)?;
            return Ok(true);
        }
        Form::FsgnjxS | Form::FsgnjxD | Form::FsgnjxH | Form::FsgnjxQ if o[1] == o[2] => {
            let name = match form {
                Form::FsgnjxS => "fabs.s",
                Form::FsgnjxD => "fabs.d",
                Form::FsgnjxH => "fabs.h",
                _ => "fabs.q",
            };
            emit_2(out, name, 0, o[0], 1, o[1], abi)?;
            return Ok(true);
        }

        // --- CSR aliases ---
        Form::Csrrs if o[2] == Operand::Reg(0) => {
            if let Operand::Index(csr) = o[1] {
                let special = match csr {
                    0x001 => Some("frflags"),
                    0x002 => Some("frrm"),
                    0x003 => Some("frcsr"),
                    0xc00 => Some("rdcycle"),
                    0xc01 => Some("rdtime"),
                    0xc02 => Some("rdinstret"),
                    0xc80 if i.profile.mode == 32 => Some("rdcycleh"),
                    0xc81 if i.profile.mode == 32 => Some("rdtimeh"),
                    0xc82 if i.profile.mode == 32 => Some("rdinstreth"),
                    _ => None,
                };
                if let Some(name) = special {
                    emit_1(out, name, 0, o[0], abi)?;
                    return Ok(true);
                }
            }
            out.tag(Role::Mnemonic, "csrr")?;
            out.separator(true)?;
            out.operand(0);
            render_op(o[0], 0, out, abi)?;
            out.separator(false)?;
            out.operand(1);
            render_csr(o[1], i.profile.mode, out, abi)?;
            out.clear_operand();
            return Ok(true);
        }
        Form::Csrrw if o[0] == Operand::Reg(0) => {
            out.tag(Role::Mnemonic, "csrw")?;
            out.separator(true)?;
            out.operand(1);
            render_csr(o[1], i.profile.mode, out, abi)?;
            out.separator(false)?;
            out.operand(2);
            render_op(o[2], 2, out, abi)?;
            out.clear_operand();
            return Ok(true);
        }
        Form::Csrrs if o[0] == Operand::Reg(0) => {
            out.tag(Role::Mnemonic, "csrs")?;
            out.separator(true)?;
            out.operand(1);
            render_csr(o[1], i.profile.mode, out, abi)?;
            out.separator(false)?;
            out.operand(2);
            render_op(o[2], 2, out, abi)?;
            out.clear_operand();
            return Ok(true);
        }
        Form::Csrrc if o[0] == Operand::Reg(0) => {
            out.tag(Role::Mnemonic, "csrc")?;
            out.separator(true)?;
            out.operand(1);
            render_csr(o[1], i.profile.mode, out, abi)?;
            out.separator(false)?;
            out.operand(2);
            render_op(o[2], 2, out, abi)?;
            out.clear_operand();
            return Ok(true);
        }
        Form::Csrrwi | Form::Csrrsi | Form::Csrrci if o[0] == Operand::Reg(0) => {
            let name = match form {
                Form::Csrrwi => "csrwi",
                Form::Csrrsi => "csrsi",
                _ => "csrci",
            };
            out.tag(Role::Mnemonic, name)?;
            out.separator(true)?;
            out.operand(1);
            render_csr(o[1], i.profile.mode, out, abi)?;
            out.separator(false)?;
            out.operand(2);
            render_op(o[2], 2, out, abi)?;
            out.clear_operand();
            return Ok(true);
        }
        _ => {}
    }
    Ok(false)
}
