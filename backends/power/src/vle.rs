//! Big-endian Power VLE in 32-bit mode. Short branches and the long
//! conditional and unconditional forms store absolute destinations. The
//! encoded displacement is relative to the address of the current form.
use super::*;

#[cfg(feature = "encode")]
mod assembly;
mod wide;
#[cfg(feature = "encode")]
pub(super) use assembly::encode;
#[cfg(feature = "asm")]
pub use assembly::{branch, from_code};

/// Short conditional branch form ID (`se_bc`).
pub const SE_BC: u32 = 0xe000;
/// Short unconditional branch form ID (`se_b`).
pub const SE_B: u32 = 0xe800;
/// Short unconditional branch-and-link form ID (`se_bl`).
pub const SE_BL: u32 = 0xe900;
/// Long unconditional branch form ID (`e_b`).
pub const E_B: u32 = 0x7800_0000;
/// Long unconditional branch-and-link form ID (`e_bl`).
pub const E_BL: u32 = E_B | 1;
/// Long conditional branch form ID (`e_bc`).
pub const E_BC: u32 = 0x7a00_0000;
/// Long conditional branch-and-link form ID (`e_bcl`).
pub const E_BCL: u32 = E_BC | 1;

/// Select the exact branch size. Only a long conditional branch may link.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Width {
    /// 16-bit `se_b*` encoding.
    Short,
    /// 32-bit `e_b*` encoding.
    Long,
}

/// Condition-register bit numbers count from the most significant bit.
/// Short forms can select bits 0 through 3, long forms 0 through 15.
/// Counter tests decrement CTR before checking the result.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Condition {
    /// Unconditional branch.
    Always,
    /// Branch when the specified CR bit is clear.
    Clear(u8),
    /// Branch when the specified CR bit is set.
    Set(u8),
    /// Decrement `CTR` and branch when nonzero.
    CounterNonzero,
    /// Decrement `CTR` and branch when zero.
    CounterZero,
}

/// e200z7 volatile context transfers, Core Reference Manual Rev. 2 §3.14.
/// The GPR group contains r0 and r3 through r12. The SPR group contains
/// CR, LR, CTR and XER. The other four groups transfer a pair of saved
/// interrupt state registers in ascending register order.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ContextGroup {
    /// Volatile GPR set (`r0`, `r3..r12`).
    Gpr,
    /// Volatile SPR set (`CR`, `LR`, `CTR`, `XER`).
    Spr,
    /// Save/Restore Register pair (`SRR0`, `SRR1`).
    Srr,
    /// Critical Save/Restore Register pair (`CSRR0`, `CSRR1`).
    Csrr,
    /// Debug Save/Restore Register pair (`DSRR0`, `DSRR1`).
    Dsrr,
    /// Machine Check Save/Restore Register pair (`MCSRR0`, `MCSRR1`).
    Mcsrr,
}

/// Implicit register group and transfer direction for e200z7 volatile context transfers.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ContextTransfer {
    /// Architectural register group transferred.
    pub group: ContextGroup,
    /// `true` for load-multiple, `false` for store-multiple.
    pub load: bool,
}

impl ContextTransfer {
    fn select(code: u32) -> Option<Self> {
        if code & !0x03e0_0100 != 0x1800_1000 {
            return None;
        }
        let group = match code >> 21 & 31 {
            0 => ContextGroup::Gpr,
            1 => ContextGroup::Spr,
            4 => ContextGroup::Srr,
            5 => ContextGroup::Csrr,
            6 => ContextGroup::Dsrr,
            7 => ContextGroup::Mcsrr,
            _ => return None,
        };
        Some(Self {
            group,
            load: code & 0x100 == 0,
        })
    }
}

/// Identify the implicit register group and direction for a multiple
/// volatile load or store. The memory operand gives the full width in bits.
pub fn context_transfer(i: &Instruction<'_>) -> Option<ContextTransfer> {
    if i.profile != PPC32.with_options(VLE) {
        return None;
    }
    ContextTransfer::select(i.code)
}

fn conditional(i: &mut Instruction<'_>, w: u32, short: bool) {
    let (code, name, bo, bi, d) = if short {
        (
            SE_BC,
            "se_bc",
            w >> 10 & 1,
            w >> 8 & 3,
            sign(w.into(), 8) * 2,
        )
    } else {
        (
            E_BC | (w & 1),
            if w & 1 == 0 { "e_bc" } else { "e_bcl" },
            w >> 20 & 3,
            w >> 16 & 15,
            sign((w & !1).into(), 16),
        )
    };
    let dst = destination(i, d, false);
    set(i, code, name, &[Imm(bo.into()), Imm(bi.into()), dst], 0, 0);
    if bo < 2 {
        i.effects.read = 1 << (31 - bi);
    } else {
        i.modifiers |= READ_CTR | WRITE_CTR;
    }
    link(i, code == E_BCL, Flow::Conditional);
}

fn compare(i: &mut Instruction<'_>, field: u32) {
    i.modifiers |= READ_XER;
    i.effects.written = CR0 >> (4 * field);
}

#[cfg(feature = "asm")]
pub(crate) fn select_code(name: &str) -> Option<u32> {
    Some(match name {
        // 64 short (16-bit) VLE forms.
        "se_illegal" => 0,
        "se_isync" => 1,
        "se_sc" => 2,
        "se_blr" => 4,
        "se_blrl" => 5,
        "se_bctr" => 6,
        "se_bctrl" => 7,
        "se_rfi" => 8,
        "se_rfci" => 9,
        "se_rfdi" => 10,
        "se_rfmci" => 11,
        "se_rfgi" => 12,
        "se_not" => 0x20,
        "se_neg" => 0x30,
        "se_mflr" => 0x80,
        "se_mtlr" => 0x90,
        "se_mfctr" => 0xa0,
        "se_mtctr" => 0xb0,
        "se_extzb" => 0xc0,
        "se_extsb" => 0xd0,
        "se_extzh" => 0xe0,
        "se_extsh" => 0xf0,
        "se_mr" => 0x100,
        "se_mtar" => 0x200,
        "se_mfar" => 0x300,
        "se_add" => 0x400,
        "se_mullw" => 0x500,
        "se_sub" => 0x600,
        "se_subf" => 0x700,
        "se_cmp" => 0xc00,
        "se_cmpl" => 0xd00,
        "se_cmph" => 0xe00,
        "se_cmphl" => 0xf00,
        "se_addi" => 0x2000,
        "se_cmpli" => 0x2200,
        "se_subi" => 0x2400,
        "se_subi." => 0x2600,
        "se_cmpi" => 0x2a00,
        "se_bmaski" => 0x2c00,
        "se_andi" => 0x2e00,
        "se_srw" => 0x4000,
        "se_sraw" => 0x4100,
        "se_slw" => 0x4200,
        "se_or" => 0x4400,
        "se_andc" => 0x4500,
        "se_and" => 0x4600,
        "se_and." => 0x4700,
        "se_li" => 0x4800,
        "se_bclri" => 0x6000,
        "se_bgeni" => 0x6200,
        "se_bseti" => 0x6400,
        "se_btsti" => 0x6600,
        "se_srwi" => 0x6800,
        "se_srawi" => 0x6a00,
        "se_slwi" => 0x6c00,
        "se_lbz" => 0x8000,
        "se_stb" => 0x9000,
        "se_lhz" => 0xa000,
        "se_sth" => 0xb000,
        "se_lwz" => 0xc000,
        "se_stw" => 0xd000,
        "se_bc" => SE_BC,
        "se_b" => SE_B,
        "se_bl" => SE_BL,
        // 83 long (32-bit) VLE forms.
        "e_lbzu" => 0x1800_0000,
        "e_lhzu" => 0x1800_0100,
        "e_lwzu" => 0x1800_0200,
        "e_lhau" => 0x1800_0300,
        "e_stbu" => 0x1800_0400,
        "e_sthu" => 0x1800_0500,
        "e_stwu" => 0x1800_0600,
        "e_lmw" => 0x1800_0800,
        "e_stmw" => 0x1800_0900,
        "e_lmvgprw" => 0x1800_1000,
        "e_stmvgprw" => 0x1800_1100,
        "e_lmvsprw" => 0x1820_1000,
        "e_stmvsprw" => 0x1820_1100,
        "e_lmvsrrw" => 0x1880_1000,
        "e_stmvsrrw" => 0x1880_1100,
        "e_lmvcsrrw" => 0x18a0_1000,
        "e_stmvcsrrw" => 0x18a0_1100,
        "e_lmvdsrrw" => 0x18c0_1000,
        "e_stmvdsrrw" => 0x18c0_1100,
        "e_lmvmcsrrw" => 0x18e0_1000,
        "e_stmvmcsrrw" => 0x18e0_1100,
        "e_addi" => 0x1800_8000,
        "e_addi." => 0x1800_8800,
        "e_addic" => 0x1800_9000,
        "e_addic." => 0x1800_9800,
        "e_mulli" => 0x1800_a000,
        "e_cmpi" => 0x1800_a800,
        "e_cmpli" => 0x1880_a800,
        "e_subfic" => 0x1800_b000,
        "e_subfic." => 0x1800_b800,
        "e_andi" => 0x1800_c000,
        "e_andi." => 0x1800_c800,
        "e_ori" => 0x1800_d000,
        "e_ori." => 0x1800_d800,
        "e_xori" => 0x1800_e000,
        "e_xori." => 0x1800_e800,
        "e_add16i" => 0x1c00_0000,
        "e_lbz" => 12 << 26,
        "e_stb" => 13 << 26,
        "e_lha" => 14 << 26,
        "e_lwz" => 20 << 26,
        "e_stw" => 21 << 26,
        "e_lhz" => 22 << 26,
        "e_sth" => 23 << 26,
        "e_li" => 0x7000_0000,
        "e_add2i." => 0x7000_8800,
        "e_add2is" => 0x7000_9000,
        "e_cmp16i" => 0x7000_9800,
        "e_mull2i" => 0x7000_a000,
        "e_cmpl16i" => 0x7000_a800,
        "e_cmph16i" => 0x7000_b000,
        "e_cmphl16i" => 0x7000_b800,
        "e_or2i" => 0x7000_c000,
        "e_and2i." => 0x7000_c800,
        "e_or2is" => 0x7000_d000,
        "e_lis" => 0x7000_e000,
        "e_and2is." => 0x7000_e800,
        "e_rlwimi" => 0x7400_0000,
        "e_rlwinm" => 0x7400_0001,
        "e_b" => E_B,
        "e_bl" => E_BL,
        "e_bc" => E_BC,
        "e_bcl" => E_BCL,
        "e_cmph" => 0x7c00_001c,
        "e_cmphl" => 0x7c00_005c,
        "e_mcrf" => 0x7c00_0020,
        "e_sc" => 0x7c00_0048,
        "e_slwi" => 0x7c00_0070,
        "e_slwi." => 0x7c00_0071,
        "e_rlw" => 0x7c00_0230,
        "e_rlw." => 0x7c00_0231,
        "e_rlwi" => 0x7c00_0270,
        "e_rlwi." => 0x7c00_0271,
        "e_srwi" => 0x7c00_0470,
        "e_srwi." => 0x7c00_0471,
        "e_crnor" => 0x7c00_0042,
        "e_crandc" => 0x7c00_0102,
        "e_crxor" => 0x7c00_0182,
        "e_crnand" => 0x7c00_01c2,
        "e_crand" => 0x7c00_0202,
        "e_creqv" => 0x7c00_0242,
        "e_crorc" => 0x7c00_0342,
        "e_cror" => 0x7c00_0382,
        _ => return None,
    })
}

pub(super) fn decode(i: &mut Instruction<'_>, w: u32) -> Result<()> {
    match w {
        0..=2 => {
            set(
                i,
                w,
                ["se_illegal", "se_isync", "se_sc"][w as usize],
                &[],
                0,
                0,
            );
            if w != 1 {
                i.flow = Flow::Trap;
            }
        }
        4..=7 => {
            let ctr = w & 2 != 0;
            set(
                i,
                w,
                ["se_blr", "se_blrl", "se_bctr", "se_bctrl"][(w & 3) as usize],
                &[],
                0,
                0,
            );
            i.modifiers |= if ctr { READ_CTR } else { READ_LR };
            link(
                i,
                w & 1 != 0,
                if ctr { Flow::Indirect } else { Flow::Return },
            );
        }
        8..=12 => {
            let name = ["se_rfi", "se_rfci", "se_rfdi", "se_rfmci", "se_rfgi"][(w - 8) as usize];
            set(i, w, name, &[], 0, 0);
            i.flow = Flow::Return;
        }
        0x20..=0x3f | 0xc0..=0xff => {
            let name = match w >> 4 {
                2 => "se_not",
                3 => "se_neg",
                12 => "se_extzb",
                13 => "se_extsb",
                14 => "se_extzh",
                _ => "se_extsh",
            };
            set(i, w & 0xf0, name, &[vg(w)], 1, 1);
        }
        0x80..=0xbf => {
            let idx = (w >> 4 & 3) as usize;
            i.modifiers |= [READ_LR, WRITE_LR, READ_CTR, WRITE_CTR][idx];
            set(
                i,
                w & 0xf0,
                ["se_mflr", "se_mtlr", "se_mfctr", "se_mtctr"][idx],
                &[vg(w)],
                (idx & 1) as u8,
                (idx & 1 == 0) as u8,
            );
        }
        0x100..=0x7ff | 0xc00..=0xfff | 0x4000..=0x42ff | 0x4400..=0x47ff => {
            let code = w & 0xff00;
            let name = match code {
                0x100 => "se_mr",
                0x200 => "se_mtar",
                0x300 => "se_mfar",
                0x400 => "se_add",
                0x500 => "se_mullw",
                0x600 => "se_sub",
                0x700 => "se_subf",
                0xc00 => "se_cmp",
                0xd00 => "se_cmpl",
                0xe00 => "se_cmph",
                0xf00 => "se_cmphl",
                0x4000 => "se_srw",
                0x4100 => "se_sraw",
                0x4200 => "se_slw",
                0x4400 => "se_or",
                0x4500 => "se_andc",
                0x4600 => "se_and",
                _ => "se_and.",
            };
            let x = if code == 0x200 {
                g(8 + (w & 15))
            } else {
                vg(w)
            };
            let y = if code == 0x300 {
                g(8 + (w >> 4 & 15))
            } else {
                vg(w >> 4)
            };
            let cmp = (0xc00..=0xf00).contains(&code);
            if cmp {
                compare(i, 0);
            }
            if code == 0x4700 {
                record(i);
            }
            if code == 0x4100 {
                i.modifiers |= WRITE_XER;
            }
            set(
                i,
                code,
                name,
                &[x, y],
                if code <= 0x300 { 2 } else { 3 },
                u8::from(!cmp),
            );
        }
        0x2000..=0x27ff | 0x2a00..=0x2fff | 0x6000..=0x6dff => {
            let code = w & 0xfe00;
            let name = match code {
                0x2000 => "se_addi",
                0x2200 => "se_cmpli",
                0x2400 => "se_subi",
                0x2600 => "se_subi.",
                0x2a00 => "se_cmpi",
                0x2c00 => "se_bmaski",
                0x2e00 => "se_andi",
                0x6000 => "se_bclri",
                0x6200 => "se_bgeni",
                0x6400 => "se_bseti",
                0x6600 => "se_btsti",
                0x6800 => "se_srwi",
                0x6a00 => "se_srawi",
                _ => "se_slwi",
            };
            let test = matches!(code, 0x2200 | 0x2a00 | 0x6600);
            if test {
                compare(i, 0);
            }
            if code == 0x6600 {
                // SE_BTSTI reports zero or positive and always clears LT.
                i.effects.cleared = 0x8000_0000;
            }
            if code == 0x2600 {
                record(i);
            }
            if code == 0x6a00 {
                i.modifiers |= WRITE_XER;
            }
            let value = u64::from(w >> 4 & 31) + u64::from(code < 0x2800);
            let reads = u8::from(!matches!(code, 0x2c00 | 0x6200));
            set(i, code, name, &[vg(w), Imm(value)], reads, u8::from(!test));
        }
        0x4800..=0x4fff => set(
            i,
            0x4800,
            "se_li",
            &[vg(w), Imm((w >> 4 & 127).into())],
            0,
            1,
        ),
        0x8000..=0xdfff => {
            let k = (w >> 12) - 8;
            let Reg(base) = vg(w) else {
                return Err(Error::Operand);
            };
            let mem = Memory {
                base,
                width: 8 << (k >> 1),
                displacement: i64::from((w >> 8 & 15) << (k >> 1)),
                ..Memory::default()
            };
            transfer(
                i,
                ["se_lbz", "se_stb", "se_lhz", "se_sth", "se_lwz", "se_stw"][k as usize],
                w & 0xf000,
                vg(w >> 4),
                mem,
                k & 1 == 0,
            );
        }
        0xe000..=0xe7ff => conditional(i, w, true),
        0xe800..=0xe9ff => {
            let dst = destination(i, sign(w.into(), 8) * 2, false);
            set(
                i,
                w & 0xff00,
                if w & 256 == 0 { "se_b" } else { "se_bl" },
                &[dst],
                0,
                0,
            );
            link(i, w & 256 != 0, Flow::Branch)
        }
        _ if w >> 25 == 60 => {
            let dst = destination(i, sign((w & !1).into(), 25), false);
            set(
                i,
                w & 0xfe00_0001,
                if w & 1 == 0 { "e_b" } else { "e_bl" },
                &[dst],
                0,
                0,
            );
            link(i, w & 1 != 0, Flow::Branch)
        }
        _ if w & 0xffc0_0000 == E_BC => conditional(i, w, false),
        _ => return wide::decode(i, w),
    }
    Ok(())
}
