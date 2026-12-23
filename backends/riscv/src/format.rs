//! RISC-V assembly formatter consistent with LLVM 21 `llvm-mc`.
//!
//! By default emits ABI register names (`zero`, `ra`, `sp`, `a0`, `fa0`, ...)
//! and standard pseudo/alias forms (`nop`, `mv`, `li`, `j`, `jr`, `ret`,
//! `beqz`, `bnez`, `neg`, `not`, `seqz`, `snez`, `fmv.*`, `fabs.*`, `fneg.*`,
//! `csrr`, `csrw`, etc.). Setting [`crate::opt::NO_ALIASES`] or
//! [`varcha_core::printing::Options::no_aliases`] emits canonical mnemonics
//! (including `c.*` forms) and architectural `xN`/`fN` register names.

use crate::codec::{c_b_imm, c_j_imm, creg, imm_b, imm_i, imm_j, imm_s, sext, target_addr};
use crate::forms::Form;
use crate::regs::{FPR_ABI, FPR_RAW, GPR_ABI, GPR_RAW, csr_name, reg_name};
use crate::{
    MOD_AQ, MOD_FENCE_FM_MASK, MOD_FENCE_FM_SHIFT, MOD_RL, MOD_RM_MASK, MOD_RM_PRESENT,
    MOD_RM_SHIFT, REG_RA, REG_SP, REG_X0, opt,
};
use core::fmt::{self, Write};
use varcha_core::printing::{Printer, ReferenceKind, Role};
use varcha_core::{Instruction, Memory, Operand, Syntax};

const DEC_PAIRS: &[u8; 200] = b"\
0001020304050607080910111213141516171819\
2021222324252627282930313233343536373839\
4041424344454647484950515253545556575859\
6061626364656667686970717273747576777879\
8081828384858687888990919293949596979899";

pub(crate) struct StackBuf([u8; 64], usize);

impl StackBuf {
    #[inline]
    pub(crate) const fn new() -> Self {
        Self([0u8; 64], 0)
    }

    #[inline]
    pub(crate) fn clear(&mut self) {
        self.1 = 0;
    }

    #[inline]
    pub(crate) fn as_str(&self) -> &str {
        core::str::from_utf8(&self.0[..self.1]).unwrap_or("")
    }

    #[inline]
    fn push_byte(&mut self, b: u8) -> Option<()> {
        if self.1 < self.0.len() {
            self.0[self.1] = b;
            self.1 += 1;
            Some(())
        } else {
            None
        }
    }

    #[inline]
    fn push_str(&mut self, s: &str) -> Option<()> {
        let b = s.as_bytes();
        let end = self.1.checked_add(b.len())?;
        if end > self.0.len() {
            return None;
        }
        self.0[self.1..end].copy_from_slice(b);
        self.1 = end;
        Some(())
    }

    #[inline]
    fn push_u64(&mut self, mut v: u64) -> Option<()> {
        if v < 10 {
            return self.push_byte(b'0' + v as u8);
        }
        if v < 100 {
            let end = self.1.checked_add(2)?;
            if end > self.0.len() {
                return None;
            }
            let r = (v as usize) * 2;
            self.0[self.1] = DEC_PAIRS[r];
            self.0[self.1 + 1] = DEC_PAIRS[r + 1];
            self.1 = end;
            return Some(());
        }
        let mut tmp = [0u8; 20];
        let mut i = tmp.len();
        while v >= 100 {
            let r = (v % 100) as usize * 2;
            v /= 100;
            i -= 2;
            tmp[i] = DEC_PAIRS[r];
            tmp[i + 1] = DEC_PAIRS[r + 1];
        }
        if v >= 10 {
            let r = (v as usize) * 2;
            i -= 2;
            tmp[i] = DEC_PAIRS[r];
            tmp[i + 1] = DEC_PAIRS[r + 1];
        } else {
            i -= 1;
            tmp[i] = b'0' + v as u8;
        }
        let src = &tmp[i..];
        let end = self.1.checked_add(src.len())?;
        if end > self.0.len() {
            return None;
        }
        self.0[self.1..end].copy_from_slice(src);
        self.1 = end;
        Some(())
    }

    #[inline]
    fn push_i64(&mut self, v: i64) -> Option<()> {
        if v < 0 {
            self.push_byte(b'-')?;
        }
        self.push_u64(v.unsigned_abs())
    }

    #[inline]
    fn push_hex(&mut self, mut v: u64) -> Option<()> {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut tmp = [0u8; 18];
        let mut i = tmp.len();
        loop {
            i -= 1;
            tmp[i] = HEX[(v & 0xf) as usize];
            v >>= 4;
            if v == 0 {
                break;
            }
        }
        i -= 2;
        tmp[i] = b'0';
        tmp[i + 1] = b'x';
        let src = &tmp[i..];
        let end = self.1.checked_add(src.len())?;
        if end > self.0.len() {
            return None;
        }
        self.0[self.1..end].copy_from_slice(src);
        self.1 = end;
        Some(())
    }

    #[inline]
    fn push_mem(&mut self, disp: i64, base: &str) -> Option<()> {
        if disp != 0 {
            self.push_i64(disp)?;
        }
        self.push_byte(b'(')?;
        self.push_str(base)?;
        self.push_byte(b')')
    }

    #[inline]
    fn push_1(&mut self, mn: &str, a: &str) -> Option<()> {
        self.push_str(mn)?;
        self.push_byte(b' ')?;
        self.push_str(a)
    }

    #[inline]
    fn push_1_hex(&mut self, mn: &str, a: u64) -> Option<()> {
        self.push_str(mn)?;
        self.push_byte(b' ')?;
        self.push_hex(a)
    }

    #[inline]
    fn push_2(&mut self, mn: &str, a: &str, b: &str) -> Option<()> {
        self.push_str(mn)?;
        self.push_byte(b' ')?;
        self.push_str(a)?;
        self.push_str(", ")?;
        self.push_str(b)
    }

    #[inline]
    fn push_2_i64(&mut self, mn: &str, a: &str, b: i64) -> Option<()> {
        self.push_str(mn)?;
        self.push_byte(b' ')?;
        self.push_str(a)?;
        self.push_str(", ")?;
        self.push_i64(b)
    }

    #[inline]
    fn push_2_u64(&mut self, mn: &str, a: &str, b: u64) -> Option<()> {
        self.push_str(mn)?;
        self.push_byte(b' ')?;
        self.push_str(a)?;
        self.push_str(", ")?;
        self.push_u64(b)
    }

    #[inline]
    fn push_2_hex(&mut self, mn: &str, a: &str, b: u64) -> Option<()> {
        self.push_str(mn)?;
        self.push_byte(b' ')?;
        self.push_str(a)?;
        self.push_str(", ")?;
        self.push_hex(b)
    }

    #[inline]
    fn push_2_mem(&mut self, mn: &str, a: &str, disp: i64, base: &str) -> Option<()> {
        self.push_str(mn)?;
        self.push_byte(b' ')?;
        self.push_str(a)?;
        self.push_str(", ")?;
        self.push_mem(disp, base)
    }

    #[inline]
    fn push_3(&mut self, mn: &str, a: &str, b: &str, c: &str) -> Option<()> {
        self.push_str(mn)?;
        self.push_byte(b' ')?;
        self.push_str(a)?;
        self.push_str(", ")?;
        self.push_str(b)?;
        self.push_str(", ")?;
        self.push_str(c)
    }

    #[inline]
    fn push_3_i64(&mut self, mn: &str, a: &str, b: &str, c: i64) -> Option<()> {
        self.push_str(mn)?;
        self.push_byte(b' ')?;
        self.push_str(a)?;
        self.push_str(", ")?;
        self.push_str(b)?;
        self.push_str(", ")?;
        self.push_i64(c)
    }

    #[inline]
    fn push_3_u64(&mut self, mn: &str, a: &str, b: &str, c: u64) -> Option<()> {
        self.push_str(mn)?;
        self.push_byte(b' ')?;
        self.push_str(a)?;
        self.push_str(", ")?;
        self.push_str(b)?;
        self.push_str(", ")?;
        self.push_u64(c)
    }

    #[inline]
    fn push_4(&mut self, mn: &str, a: &str, b: &str, c: &str, d: &str) -> Option<()> {
        self.push_str(mn)?;
        self.push_byte(b' ')?;
        self.push_str(a)?;
        self.push_str(", ")?;
        self.push_str(b)?;
        self.push_str(", ")?;
        self.push_str(c)?;
        self.push_str(", ")?;
        self.push_str(d)
    }

    #[inline]
    fn push_iorw(&mut self, mask: u32) -> Option<()> {
        if mask == 0 {
            return self.push_byte(b'0');
        }
        if mask & 8 != 0 {
            self.push_byte(b'i')?;
        }
        if mask & 4 != 0 {
            self.push_byte(b'o')?;
        }
        if mask & 2 != 0 {
            self.push_byte(b'r')?;
        }
        if mask & 1 != 0 {
            self.push_byte(b'w')?;
        }
        Some(())
    }

    #[inline]
    fn push_csr(&mut self, csr: u32, rv64: bool, abi: bool) -> Option<()> {
        let rv32_only = matches!(csr, 0x310 | 0x31a | 0xb80 | 0xb82 | 0xc80 | 0xc81 | 0xc82);
        if abi
            && !(rv64 && rv32_only)
            && let Some(name) = csr_name(csr)
        {
            self.push_str(name)
        } else {
            self.push_hex(u64::from(csr))
        }
    }

    #[inline]
    fn push_rm(&mut self, form: Form, rm: usize) -> Option<()> {
        let emit = if fcvt_defaults_rne(form) {
            matches!(rm, 1..=4 | 7)
        } else {
            rm < 5
        };
        if emit {
            self.push_str(", ")?;
            self.push_str(RM_NAMES[rm])?;
        }
        Some(())
    }

    #[inline]
    fn push_3_hex(&mut self, mn: &str, a: &str, b: &str, c: u64) -> Option<()> {
        self.push_str(mn)?;
        self.push_byte(b' ')?;
        self.push_str(a)?;
        self.push_str(", ")?;
        self.push_str(b)?;
        self.push_str(", ")?;
        self.push_hex(c)
    }
}

impl Write for StackBuf {
    #[inline]
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.push_str(s).ok_or(fmt::Error)
    }
}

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
    let mut buf = StackBuf::new();
    render(i, &mut Printer::plain(&mut buf, syntax))?;
    out.write_str(buf.as_str())
}

/// Format common 16-bit and 32-bit RISC-V instructions directly from their raw
/// word into `buf` without rebuilding an [`Instruction`] or operand array.
/// Returns `None` for forms handled by the full [`render`] path (CSR, AMO, FP
/// compute/rounding, fence, system, crypto, etc.).
pub(crate) fn format_word(
    mode: u32,
    options: u32,
    ip: u64,
    w: u32,
    code: u32,
    buf: &mut StackBuf,
) -> Option<()> {
    let form = Form::from_code(code)?;
    let rv64 = mode == 64;
    let no_alias = options & (opt::NO_ALIASES as u32) != 0;
    let gpr: &[&str; 32] = if no_alias { &GPR_RAW } else { &GPR_ABI };
    let fpr: &[&str; 32] = if no_alias { &FPR_RAW } else { &FPR_ABI };

    if form.is_compressed() {
        let rd_p = creg((w >> 2) & 7) as usize;
        let rs1_p = creg((w >> 7) & 7) as usize;
        let rd_full = ((w >> 7) & 31) as usize;
        let rs2_full = ((w >> 2) & 31) as usize;
        let mn = form.mnemonic();
        let alias_mn = &mn[2..];

        return match form {
            Form::CNop => buf.push_str(if no_alias { "c.nop" } else { "nop" }),
            Form::CEbreak => buf.push_str(if no_alias { "c.ebreak" } else { "ebreak" }),
            Form::CAddi => {
                let imm = sext((((w >> 12) & 1) << 5) | ((w >> 2) & 0x1f), 6);
                if no_alias {
                    buf.push_2_i64(mn, gpr[rd_full], imm)
                } else {
                    buf.push_3_i64(alias_mn, gpr[rd_full], gpr[rd_full], imm)
                }
            }
            Form::CAddiw => {
                let imm = sext((((w >> 12) & 1) << 5) | ((w >> 2) & 0x1f), 6);
                if no_alias {
                    buf.push_2_i64(mn, gpr[rd_full], imm)
                } else if imm == 0 {
                    buf.push_2("sext.w", gpr[rd_full], gpr[rd_full])
                } else {
                    buf.push_3_i64(alias_mn, gpr[rd_full], gpr[rd_full], imm)
                }
            }
            Form::CAddi16sp => {
                let raw = (((w >> 12) & 1) << 9)
                    | (((w >> 3) & 3) << 7)
                    | (((w >> 5) & 1) << 6)
                    | (((w >> 2) & 1) << 5)
                    | (((w >> 6) & 1) << 4);
                let imm = sext(raw, 10);
                let sp = gpr[REG_SP as usize];
                if no_alias {
                    buf.push_2_i64(mn, sp, imm)
                } else {
                    buf.push_3_i64("addi", sp, sp, imm)
                }
            }
            Form::CAddi4spn => {
                let nzuimm = ((((w >> 7) & 0xf) << 6)
                    | (((w >> 11) & 3) << 4)
                    | (((w >> 5) & 1) << 3)
                    | (((w >> 6) & 1) << 2)) as u64;
                let sp = gpr[REG_SP as usize];
                if no_alias {
                    buf.push_3_u64(mn, gpr[rd_p], sp, nzuimm)
                } else {
                    buf.push_3_u64("addi", gpr[rd_p], sp, nzuimm)
                }
            }
            Form::CLi => {
                let imm = sext((((w >> 12) & 1) << 5) | ((w >> 2) & 0x1f), 6);
                buf.push_2_i64(if no_alias { mn } else { alias_mn }, gpr[rd_full], imm)
            }
            Form::CLui => {
                let raw6 = (((w >> 12) & 1) << 5) | ((w >> 2) & 0x1f);
                let imm20 = (sext(raw6, 6) as u64) & 0xfffff;
                buf.push_2_hex(if no_alias { mn } else { alias_mn }, gpr[rd_full], imm20)
            }
            Form::CSlli => {
                let shamt = ((((w >> 12) & 1) << 5) | ((w >> 2) & 0x1f)) as u64;
                if no_alias {
                    if shamt == 0 {
                        buf.push_1("c.slli64", gpr[rd_full])
                    } else {
                        buf.push_2_u64(mn, gpr[rd_full], shamt)
                    }
                } else {
                    buf.push_3_u64(alias_mn, gpr[rd_full], gpr[rd_full], shamt)
                }
            }
            Form::CSrli | Form::CSrai => {
                let shamt = ((((w >> 12) & 1) << 5) | ((w >> 2) & 0x1f)) as u64;
                if no_alias {
                    if shamt == 0 {
                        let hint = if form == Form::CSrli {
                            "c.srli64"
                        } else {
                            "c.srai64"
                        };
                        buf.push_1(hint, gpr[rs1_p])
                    } else {
                        buf.push_2_u64(mn, gpr[rs1_p], shamt)
                    }
                } else {
                    buf.push_3_u64(alias_mn, gpr[rs1_p], gpr[rs1_p], shamt)
                }
            }
            Form::CAndi => {
                let imm = sext((((w >> 12) & 1) << 5) | ((w >> 2) & 0x1f), 6);
                if no_alias {
                    buf.push_2_i64(mn, gpr[rs1_p], imm)
                } else {
                    buf.push_3_i64(alias_mn, gpr[rs1_p], gpr[rs1_p], imm)
                }
            }
            Form::CSub
            | Form::CXor
            | Form::COr
            | Form::CAnd
            | Form::CSubw
            | Form::CAddw
            | Form::CMul => {
                let rs2_p = rd_p;
                if no_alias {
                    buf.push_2(mn, gpr[rs1_p], gpr[rs2_p])
                } else {
                    buf.push_3(alias_mn, gpr[rs1_p], gpr[rs1_p], gpr[rs2_p])
                }
            }
            Form::CAdd => {
                if no_alias {
                    buf.push_2(mn, gpr[rd_full], gpr[rs2_full])
                } else {
                    buf.push_3(alias_mn, gpr[rd_full], gpr[rd_full], gpr[rs2_full])
                }
            }
            Form::CMv => buf.push_2(
                if no_alias { mn } else { alias_mn },
                gpr[rd_full],
                gpr[rs2_full],
            ),
            Form::CJr => {
                if !no_alias && rd_full == REG_RA as usize {
                    buf.push_str("ret")
                } else {
                    buf.push_1(if no_alias { mn } else { alias_mn }, gpr[rd_full])
                }
            }
            Form::CJalr => buf.push_1(if no_alias { mn } else { alias_mn }, gpr[rd_full]),
            Form::CJ | Form::CJal => {
                let tgt = target_addr(rv64, ip, c_j_imm(w));
                buf.push_1_hex(if no_alias { mn } else { alias_mn }, tgt)
            }
            Form::CBeqz | Form::CBnez => {
                let tgt = target_addr(rv64, ip, c_b_imm(w));
                buf.push_2_hex(if no_alias { mn } else { alias_mn }, gpr[rs1_p], tgt)
            }
            Form::CLw | Form::CSw => {
                let uimm =
                    ((((w >> 5) & 1) << 6) | (((w >> 10) & 7) << 3) | (((w >> 6) & 1) << 2)) as i64;
                buf.push_2_mem(
                    if no_alias { mn } else { alias_mn },
                    gpr[rd_p],
                    uimm,
                    gpr[rs1_p],
                )
            }
            Form::CFlw | Form::CFsw => {
                let uimm =
                    ((((w >> 5) & 1) << 6) | (((w >> 10) & 7) << 3) | (((w >> 6) & 1) << 2)) as i64;
                buf.push_2_mem(
                    if no_alias { mn } else { alias_mn },
                    fpr[rd_p],
                    uimm,
                    gpr[rs1_p],
                )
            }
            Form::CLd | Form::CSd => {
                let uimm = ((((w >> 5) & 3) << 6) | (((w >> 10) & 7) << 3)) as i64;
                buf.push_2_mem(
                    if no_alias { mn } else { alias_mn },
                    gpr[rd_p],
                    uimm,
                    gpr[rs1_p],
                )
            }
            Form::CFld | Form::CFsd => {
                let uimm = ((((w >> 5) & 3) << 6) | (((w >> 10) & 7) << 3)) as i64;
                buf.push_2_mem(
                    if no_alias { mn } else { alias_mn },
                    fpr[rd_p],
                    uimm,
                    gpr[rs1_p],
                )
            }
            Form::CLwsp => {
                let uimm =
                    ((((w >> 2) & 3) << 6) | (((w >> 12) & 1) << 5) | (((w >> 4) & 7) << 2)) as i64;
                buf.push_2_mem(
                    if no_alias { mn } else { "lw" },
                    gpr[rd_full],
                    uimm,
                    gpr[REG_SP as usize],
                )
            }
            Form::CFlwsp => {
                let uimm =
                    ((((w >> 2) & 3) << 6) | (((w >> 12) & 1) << 5) | (((w >> 4) & 7) << 2)) as i64;
                buf.push_2_mem(
                    if no_alias { mn } else { "flw" },
                    fpr[rd_full],
                    uimm,
                    gpr[REG_SP as usize],
                )
            }
            Form::CLdsp => {
                let uimm =
                    ((((w >> 2) & 7) << 6) | (((w >> 12) & 1) << 5) | (((w >> 5) & 3) << 3)) as i64;
                buf.push_2_mem(
                    if no_alias { mn } else { "ld" },
                    gpr[rd_full],
                    uimm,
                    gpr[REG_SP as usize],
                )
            }
            Form::CFldsp => {
                let uimm =
                    ((((w >> 2) & 7) << 6) | (((w >> 12) & 1) << 5) | (((w >> 5) & 3) << 3)) as i64;
                buf.push_2_mem(
                    if no_alias { mn } else { "fld" },
                    fpr[rd_full],
                    uimm,
                    gpr[REG_SP as usize],
                )
            }
            Form::CSwsp => {
                let uimm = ((((w >> 7) & 3) << 6) | (((w >> 9) & 0xf) << 2)) as i64;
                buf.push_2_mem(
                    if no_alias { mn } else { "sw" },
                    gpr[rs2_full],
                    uimm,
                    gpr[REG_SP as usize],
                )
            }
            Form::CFswsp => {
                let uimm = ((((w >> 7) & 3) << 6) | (((w >> 9) & 0xf) << 2)) as i64;
                buf.push_2_mem(
                    if no_alias { mn } else { "fsw" },
                    fpr[rs2_full],
                    uimm,
                    gpr[REG_SP as usize],
                )
            }
            Form::CSdsp => {
                let uimm = ((((w >> 7) & 7) << 6) | (((w >> 10) & 7) << 3)) as i64;
                buf.push_2_mem(
                    if no_alias { mn } else { "sd" },
                    gpr[rs2_full],
                    uimm,
                    gpr[REG_SP as usize],
                )
            }
            Form::CFsdsp => {
                let uimm = ((((w >> 7) & 7) << 6) | (((w >> 10) & 7) << 3)) as i64;
                buf.push_2_mem(
                    if no_alias { mn } else { "fsd" },
                    fpr[rs2_full],
                    uimm,
                    gpr[REG_SP as usize],
                )
            }
            Form::CLbu | Form::CSb => {
                let uimm = (((w >> 6) & 1) | (((w >> 5) & 1) << 1)) as i64;
                buf.push_2_mem(
                    if no_alias { mn } else { alias_mn },
                    gpr[rd_p],
                    uimm,
                    gpr[rs1_p],
                )
            }
            Form::CLhu | Form::CLh | Form::CSh => {
                let uimm = (((w >> 5) & 1) << 1) as i64;
                buf.push_2_mem(
                    if no_alias { mn } else { alias_mn },
                    gpr[rd_p],
                    uimm,
                    gpr[rs1_p],
                )
            }
            Form::CZextB
            | Form::CSextB
            | Form::CZextH
            | Form::CSextH
            | Form::CZextW
            | Form::CNot => {
                if no_alias {
                    buf.push_1(mn, gpr[rs1_p])
                } else {
                    buf.push_2(alias_mn, gpr[rs1_p], gpr[rs1_p])
                }
            }
            _ => None,
        };
    }

    let rd = ((w >> 7) & 31) as usize;
    let rs1 = ((w >> 15) & 31) as usize;
    let rs2 = ((w >> 20) & 31) as usize;
    let mn = form.mnemonic();

    match form {
        Form::Lui | Form::Auipc => buf.push_2_hex(mn, gpr[rd], (w >> 12) as u64),
        Form::Jal => {
            let tgt = target_addr(rv64, ip, imm_j(w));
            if !no_alias && rd == 0 {
                buf.push_1_hex("j", tgt)
            } else if !no_alias && rd == REG_RA as usize {
                buf.push_1_hex("jal", tgt)
            } else {
                buf.push_2_hex("jal", gpr[rd], tgt)
            }
        }
        Form::Jalr => {
            let imm = imm_i(w);
            if !no_alias && imm == 0 {
                if rd == 0 && rs1 == REG_RA as usize {
                    buf.push_str("ret")
                } else if rd == 0 {
                    buf.push_1("jr", gpr[rs1])
                } else if rd == REG_RA as usize {
                    buf.push_1("jalr", gpr[rs1])
                } else {
                    buf.push_3_i64("jalr", gpr[rd], gpr[rs1], 0)
                }
            } else {
                buf.push_3_i64("jalr", gpr[rd], gpr[rs1], imm)
            }
        }
        Form::Beq | Form::Bne | Form::Blt | Form::Bge | Form::Bltu | Form::Bgeu => {
            let tgt = target_addr(rv64, ip, imm_b(w));
            if !no_alias {
                match (form, rs1, rs2) {
                    (Form::Beq, _, 0) => return buf.push_2_hex("beqz", gpr[rs1], tgt),
                    (Form::Bne, _, 0) => return buf.push_2_hex("bnez", gpr[rs1], tgt),
                    (Form::Bge, _, 0) => return buf.push_2_hex("bgez", gpr[rs1], tgt),
                    (Form::Bge, 0, _) => return buf.push_2_hex("blez", gpr[rs2], tgt),
                    (Form::Blt, _, 0) => return buf.push_2_hex("bltz", gpr[rs1], tgt),
                    (Form::Blt, 0, _) => return buf.push_2_hex("bgtz", gpr[rs2], tgt),
                    _ => {}
                }
            }
            buf.push_3_hex(mn, gpr[rs1], gpr[rs2], tgt)
        }
        Form::Lb | Form::Lh | Form::Lw | Form::Ld | Form::Lbu | Form::Lhu | Form::Lwu => {
            buf.push_2_mem(mn, gpr[rd], imm_i(w), gpr[rs1])
        }
        Form::Sb | Form::Sh | Form::Sw | Form::Sd => {
            buf.push_2_mem(mn, gpr[rs2], imm_s(w), gpr[rs1])
        }
        Form::Flh | Form::Flw | Form::Fld | Form::Flq => {
            buf.push_2_mem(mn, fpr[rd], imm_i(w), gpr[rs1])
        }
        Form::Fsh | Form::Fsw | Form::Fsd | Form::Fsq => {
            buf.push_2_mem(mn, fpr[rs2], imm_s(w), gpr[rs1])
        }
        Form::Addi => {
            let imm = imm_i(w);
            if !no_alias {
                if rd == 0 && rs1 == 0 && imm == 0 {
                    return buf.push_str("nop");
                }
                if rs1 == 0 {
                    return buf.push_2_i64("li", gpr[rd], imm);
                }
                if imm == 0 {
                    return buf.push_2("mv", gpr[rd], gpr[rs1]);
                }
            }
            buf.push_3_i64("addi", gpr[rd], gpr[rs1], imm)
        }
        Form::Addiw => {
            let imm = imm_i(w);
            if !no_alias && imm == 0 {
                buf.push_2("sext.w", gpr[rd], gpr[rs1])
            } else {
                buf.push_3_i64("addiw", gpr[rd], gpr[rs1], imm)
            }
        }
        Form::Sltiu => {
            let imm = imm_i(w);
            if !no_alias && imm == 1 {
                buf.push_2("seqz", gpr[rd], gpr[rs1])
            } else {
                buf.push_3_i64("sltiu", gpr[rd], gpr[rs1], imm)
            }
        }
        Form::Xori => {
            let imm = imm_i(w);
            if !no_alias && imm == -1 {
                buf.push_2("not", gpr[rd], gpr[rs1])
            } else {
                buf.push_3_i64("xori", gpr[rd], gpr[rs1], imm)
            }
        }
        Form::Slti | Form::Ori | Form::Andi => buf.push_3_i64(mn, gpr[rd], gpr[rs1], imm_i(w)),
        Form::Slli
        | Form::Srli
        | Form::Srai
        | Form::Rori
        | Form::Bclri
        | Form::Bexti
        | Form::Binvi
        | Form::Bseti
        | Form::SlliUw => buf.push_3_u64(mn, gpr[rd], gpr[rs1], ((w >> 20) & 0x3f) as u64),
        Form::Slliw | Form::Srliw | Form::Sraiw | Form::Roriw => {
            buf.push_3_u64(mn, gpr[rd], gpr[rs1], rs2 as u64)
        }
        Form::Sub => {
            if !no_alias && rs1 == 0 {
                buf.push_2("neg", gpr[rd], gpr[rs2])
            } else {
                buf.push_3("sub", gpr[rd], gpr[rs1], gpr[rs2])
            }
        }
        Form::Subw => {
            if !no_alias && rs1 == 0 {
                buf.push_2("negw", gpr[rd], gpr[rs2])
            } else {
                buf.push_3("subw", gpr[rd], gpr[rs1], gpr[rs2])
            }
        }
        Form::Sltu => {
            if !no_alias && rs1 == 0 {
                buf.push_2("snez", gpr[rd], gpr[rs2])
            } else {
                buf.push_3("sltu", gpr[rd], gpr[rs1], gpr[rs2])
            }
        }
        Form::Slt => {
            if !no_alias && rs2 == 0 {
                buf.push_2("sltz", gpr[rd], gpr[rs1])
            } else if !no_alias && rs1 == 0 {
                buf.push_2("sgtz", gpr[rd], gpr[rs2])
            } else {
                buf.push_3("slt", gpr[rd], gpr[rs1], gpr[rs2])
            }
        }
        Form::Add
        | Form::Sll
        | Form::Xor
        | Form::Srl
        | Form::Sra
        | Form::Or
        | Form::And
        | Form::Addw
        | Form::Sllw
        | Form::Srlw
        | Form::Sraw
        | Form::Mul
        | Form::Mulh
        | Form::Mulhsu
        | Form::Mulhu
        | Form::Div
        | Form::Divu
        | Form::Rem
        | Form::Remu
        | Form::Mulw
        | Form::Divw
        | Form::Divuw
        | Form::Remw
        | Form::Remuw
        | Form::AddUw
        | Form::Sh1add
        | Form::Sh1addUw
        | Form::Sh2add
        | Form::Sh2addUw
        | Form::Sh3add
        | Form::Sh3addUw
        | Form::Andn
        | Form::Orn
        | Form::Xnor
        | Form::Max
        | Form::Maxu
        | Form::Min
        | Form::Minu
        | Form::Rol
        | Form::Rolw
        | Form::Ror
        | Form::Rorw
        | Form::Bclr
        | Form::Bext
        | Form::Binv
        | Form::Bset => buf.push_3(mn, gpr[rd], gpr[rs1], gpr[rs2]),
        Form::Clz
        | Form::Clzw
        | Form::Ctz
        | Form::Ctzw
        | Form::Cpop
        | Form::Cpopw
        | Form::SextB
        | Form::SextH
        | Form::ZextH32
        | Form::ZextH64
        | Form::OrcB
        | Form::Rev8_32
        | Form::Rev8_64 => buf.push_2(mn, gpr[rd], gpr[rs1]),
        Form::Fence => {
            let pred = (w >> 24) & 0xf;
            let succ = (w >> 20) & 0xf;
            let fm = (w >> 28) & 0xf;
            if !no_alias && pred == 0xf && succ == 0xf && fm == 0 {
                return buf.push_str("fence");
            }
            buf.push_str("fence ")?;
            buf.push_iorw(pred)?;
            buf.push_str(", ")?;
            buf.push_iorw(succ)
        }
        Form::FenceTso
        | Form::FenceI
        | Form::Ecall
        | Form::Ebreak
        | Form::Uret
        | Form::Sret
        | Form::Mret
        | Form::Dret
        | Form::Wfi
        | Form::WrsNto
        | Form::WrsSto
        | Form::SfenceWInval
        | Form::SfenceInvalIr => buf.push_str(mn),
        Form::SfenceVma | Form::SinvalVma => {
            if !no_alias && rs1 == 0 && rs2 == 0 {
                buf.push_str(mn)
            } else if !no_alias && rs2 == 0 {
                buf.push_1(mn, gpr[rs1])
            } else {
                buf.push_2(mn, gpr[rs1], gpr[rs2])
            }
        }
        Form::Csrrw | Form::Csrrs | Form::Csrrc => {
            let csr = w >> 20;
            let abi = !no_alias;
            if abi && form == Form::Csrrs && rs1 == 0 {
                let special = match csr {
                    0x001 => Some("frflags"),
                    0x002 => Some("frrm"),
                    0x003 => Some("frcsr"),
                    0xc00 => Some("rdcycle"),
                    0xc01 => Some("rdtime"),
                    0xc02 => Some("rdinstret"),
                    0xc80 if !rv64 => Some("rdcycleh"),
                    0xc81 if !rv64 => Some("rdtimeh"),
                    0xc82 if !rv64 => Some("rdinstreth"),
                    _ => None,
                };
                if let Some(name) = special {
                    return buf.push_1(name, gpr[rd]);
                }
                buf.push_str("csrr ")?;
                buf.push_str(gpr[rd])?;
                buf.push_str(", ")?;
                return buf.push_csr(csr, rv64, true);
            }
            if abi && rd == 0 {
                let alias = match form {
                    Form::Csrrw => "csrw ",
                    Form::Csrrs => "csrs ",
                    _ => "csrc ",
                };
                buf.push_str(alias)?;
                buf.push_csr(csr, rv64, true)?;
                buf.push_str(", ")?;
                return buf.push_str(gpr[rs1]);
            }
            buf.push_str(mn)?;
            buf.push_byte(b' ')?;
            buf.push_str(gpr[rd])?;
            buf.push_str(", ")?;
            buf.push_csr(csr, rv64, abi)?;
            buf.push_str(", ")?;
            buf.push_str(gpr[rs1])
        }
        Form::Csrrwi | Form::Csrrsi | Form::Csrrci => {
            let csr = w >> 20;
            let abi = !no_alias;
            if abi && rd == 0 {
                let alias = match form {
                    Form::Csrrwi => "csrwi ",
                    Form::Csrrsi => "csrsi ",
                    _ => "csrci ",
                };
                buf.push_str(alias)?;
                buf.push_csr(csr, rv64, true)?;
                buf.push_str(", ")?;
                return buf.push_u64(rs1 as u64);
            }
            buf.push_str(mn)?;
            buf.push_byte(b' ')?;
            buf.push_str(gpr[rd])?;
            buf.push_str(", ")?;
            buf.push_csr(csr, rv64, abi)?;
            buf.push_str(", ")?;
            buf.push_u64(rs1 as u64)
        }
        Form::LrW
        | Form::LrD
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
        | Form::ScD
        | Form::AmoswapD
        | Form::AmoaddD
        | Form::AmoxorD
        | Form::AmoandD
        | Form::AmoorD
        | Form::AmominD
        | Form::AmomaxD
        | Form::AmominuD
        | Form::AmomaxuD => {
            let aq = (w >> 26) & 1 != 0;
            let rl = (w >> 25) & 1 != 0;
            let suf = match (aq, rl) {
                (true, true) => ".aqrl",
                (true, false) => ".aq",
                (false, true) => ".rl",
                (false, false) => "",
            };
            buf.push_str(mn)?;
            buf.push_str(suf)?;
            buf.push_byte(b' ')?;
            buf.push_str(gpr[rd])?;
            buf.push_str(", ")?;
            if !matches!(form, Form::LrW | Form::LrD) {
                buf.push_str(gpr[rs2])?;
                buf.push_str(", ")?;
            }
            buf.push_mem(0, gpr[rs1])
        }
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
        | Form::FnmaddQ => {
            let rs3 = (w >> 27) as usize;
            let rm = ((w >> 12) & 7) as usize;
            buf.push_4(mn, fpr[rd], fpr[rs1], fpr[rs2], fpr[rs3])?;
            buf.push_rm(form, rm)
        }
        Form::FaddS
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
        | Form::FdivQ => {
            let rm = ((w >> 12) & 7) as usize;
            buf.push_3(mn, fpr[rd], fpr[rs1], fpr[rs2])?;
            buf.push_rm(form, rm)
        }
        Form::FsqrtS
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
        | Form::FroundnxQ => {
            let rm = ((w >> 12) & 7) as usize;
            buf.push_2(mn, fpr[rd], fpr[rs1])?;
            buf.push_rm(form, rm)
        }
        Form::FsgnjS | Form::FsgnjD | Form::FsgnjH | Form::FsgnjQ => {
            if !no_alias && rs1 == rs2 {
                let alias = match form {
                    Form::FsgnjS => "fmv.s",
                    Form::FsgnjD => "fmv.d",
                    Form::FsgnjH => "fmv.h",
                    _ => "fmv.q",
                };
                buf.push_2(alias, fpr[rd], fpr[rs1])
            } else {
                buf.push_3(mn, fpr[rd], fpr[rs1], fpr[rs2])
            }
        }
        Form::FsgnjnS | Form::FsgnjnD | Form::FsgnjnH | Form::FsgnjnQ => {
            if !no_alias && rs1 == rs2 {
                let alias = match form {
                    Form::FsgnjnS => "fneg.s",
                    Form::FsgnjnD => "fneg.d",
                    Form::FsgnjnH => "fneg.h",
                    _ => "fneg.q",
                };
                buf.push_2(alias, fpr[rd], fpr[rs1])
            } else {
                buf.push_3(mn, fpr[rd], fpr[rs1], fpr[rs2])
            }
        }
        Form::FsgnjxS | Form::FsgnjxD | Form::FsgnjxH | Form::FsgnjxQ => {
            if !no_alias && rs1 == rs2 {
                let alias = match form {
                    Form::FsgnjxS => "fabs.s",
                    Form::FsgnjxD => "fabs.d",
                    Form::FsgnjxH => "fabs.h",
                    _ => "fabs.q",
                };
                buf.push_2(alias, fpr[rd], fpr[rs1])
            } else {
                buf.push_3(mn, fpr[rd], fpr[rs1], fpr[rs2])
            }
        }
        Form::FminS
        | Form::FminD
        | Form::FminH
        | Form::FminQ
        | Form::FmaxS
        | Form::FmaxD
        | Form::FmaxH
        | Form::FmaxQ
        | Form::FminmS
        | Form::FminmD
        | Form::FminmH
        | Form::FminmQ
        | Form::FmaxmS
        | Form::FmaxmD
        | Form::FmaxmH
        | Form::FmaxmQ => buf.push_3(mn, fpr[rd], fpr[rs1], fpr[rs2]),
        Form::FleS
        | Form::FleD
        | Form::FleH
        | Form::FleQ
        | Form::FltS
        | Form::FltD
        | Form::FltH
        | Form::FltQ
        | Form::FeqS
        | Form::FeqD
        | Form::FeqH
        | Form::FeqQ
        | Form::FleqS
        | Form::FleqD
        | Form::FleqH
        | Form::FleqQ
        | Form::FltqS
        | Form::FltqD
        | Form::FltqH
        | Form::FltqQ => buf.push_3(mn, gpr[rd], fpr[rs1], fpr[rs2]),
        Form::FclassS
        | Form::FclassD
        | Form::FclassH
        | Form::FclassQ
        | Form::FmvXW
        | Form::FmvXD
        | Form::FmvXH
        | Form::FmvhXD
        | Form::FmvhXQ => buf.push_2(mn, gpr[rd], fpr[rs1]),
        Form::FmvWX | Form::FmvDX | Form::FmvHX => buf.push_2(mn, fpr[rd], gpr[rs1]),
        Form::FliS | Form::FliD | Form::FliH | Form::FliQ => {
            buf.push_2(mn, fpr[rd], FLI_NAMES[rs1])
        }
        Form::FmvpDX | Form::FmvpQX => buf.push_3(mn, fpr[rd], gpr[rs1], gpr[rs2]),
        Form::FcvtmodWD => {
            buf.push_2(mn, gpr[rd], fpr[rs1])?;
            buf.push_rm(form, 1)
        }
        Form::FcvtWS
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
        | Form::FcvtLuQ => {
            let rm = ((w >> 12) & 7) as usize;
            buf.push_2(mn, gpr[rd], fpr[rs1])?;
            buf.push_rm(form, rm)
        }
        Form::FcvtSW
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
        | Form::FcvtQLu => {
            let rm = ((w >> 12) & 7) as usize;
            buf.push_2(mn, fpr[rd], gpr[rs1])?;
            buf.push_rm(form, rm)
        }
        _ => None,
    }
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
