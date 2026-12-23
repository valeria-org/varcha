//! Explicit 16-bit and 32-bit RISC-V instruction decoder and encoder.
//!
//! Uses direct bitfield extraction and reconstruction with zero generated
//! tables or external dependencies.

use crate::forms::Form;
use crate::{
    MOD_AQ, MOD_COMPRESSED, MOD_FENCE_FM_SHIFT, MOD_RL, MOD_RM_PRESENT, MOD_RM_SHIFT, REG_F0,
    REG_SP, opt,
};
#[cfg(feature = "encode")]
use crate::{MOD_FENCE_FM_MASK, MOD_RM_MASK};
use varcha_core::{Error, Flow, Instruction, Memory, Operand, Profile, Result};

/// Decoded intermediate representation of one 16-bit or 32-bit instruction word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Decoded {
    pub(crate) form: Form,
    pub(crate) word: u32,
    pub(crate) len: usize,
    pub(crate) operands: [Operand<'static>; 5],
    pub(crate) modifiers: u64,
    pub(crate) flow: Flow,
    pub(crate) available: bool,
}

#[inline]
pub(crate) const fn sext(val: u32, bits: u32) -> i64 {
    let shift = 32 - bits;
    (((val << shift) as i32) >> shift) as i64
}

#[inline]
const fn gpr(r: u32) -> Operand<'static> {
    Operand::Reg((r & 31) as u16)
}

#[inline]
const fn fpr(r: u32) -> Operand<'static> {
    Operand::Reg(REG_F0 + (r & 31) as u16)
}

#[inline]
pub(crate) const fn creg(r: u32) -> u32 {
    8 + (r & 7)
}

#[inline]
pub(crate) const fn imm_i(w: u32) -> i64 {
    ((w as i32) >> 20) as i64
}

#[inline]
pub(crate) const fn imm_s(w: u32) -> i64 {
    let raw = ((w >> 25) << 5) | ((w >> 7) & 0x1f);
    sext(raw, 12)
}

#[inline]
pub(crate) const fn imm_b(w: u32) -> i64 {
    let raw = (((w >> 31) & 1) << 12)
        | (((w >> 7) & 1) << 11)
        | (((w >> 25) & 0x3f) << 5)
        | (((w >> 8) & 0x0f) << 1);
    sext(raw, 13)
}

#[inline]
pub(crate) const fn imm_j(w: u32) -> i64 {
    let raw = (((w >> 31) & 1) << 20)
        | (((w >> 12) & 0xff) << 12)
        | (((w >> 20) & 1) << 11)
        | (((w >> 21) & 0x3ff) << 1);
    sext(raw, 21)
}

#[inline]
pub(crate) const fn target_addr(profile: &Profile, ip: u64, off: i64) -> u64 {
    let addr = ip.wrapping_add_signed(off);
    if profile.mode == 32 {
        addr & 0xffff_ffff
    } else {
        addr
    }
}

#[inline]
const fn mem(base: u32, displacement: i64, width: u16) -> Operand<'static> {
    Operand::Mem(Memory {
        base: (base & 31) as u16,
        index: 0,
        scale: 0,
        displacement,
        width,
        target: None,
    })
}

#[inline]
const fn rm_mod(rm: u32) -> Result<u64> {
    match rm {
        0..=4 | 7 => Ok(MOD_RM_PRESENT | ((rm as u64) << MOD_RM_SHIFT)),
        _ => Err(Error::Invalid),
    }
}

#[inline]
const fn aqrl_mod(w: u32) -> u64 {
    let mut m = 0u64;
    if (w >> 26) & 1 != 0 {
        m |= MOD_AQ;
    }
    if (w >> 25) & 1 != 0 {
        m |= MOD_RL;
    }
    m
}

const ERR_FLAG: u32 = 0x8000_0000;
const ERR_INVALID: u32 = ERR_FLAG | 1;
const ERR_PROFILE: u32 = ERR_FLAG | 3;

#[inline(always)]
pub(crate) const fn unpack_flow(packed: u32) -> Flow {
    match (packed >> 16) & 0x7 {
        0 => Flow::Next,
        1 => Flow::Branch,
        2 => Flow::Conditional,
        3 => Flow::Call,
        4 => Flow::Return,
        5 => Flow::Indirect,
        6 => Flow::Trap,
        _ => Flow::Stop,
    }
}

#[cold]
pub(crate) const fn unpack_err(packed: u32) -> Error {
    match packed & 0xf {
        1 => Error::Invalid,
        2 => Error::Unsupported,
        3 => Error::Profile,
        _ => Error::Invalid,
    }
}

trait Sink {
    type Ret;

    fn invalid() -> Self::Ret;

    fn finish(
        profile: &Profile,
        form: Form,
        word: u32,
        len: usize,
        ops: impl FnOnce() -> [Operand<'static>; 5],
        modifiers: u64,
    ) -> Self::Ret;
}

struct HeadOnly;

impl Sink for HeadOnly {
    type Ret = u32;

    #[inline(always)]
    fn invalid() -> Self::Ret {
        ERR_INVALID
    }

    #[inline(always)]
    fn finish(
        profile: &Profile,
        form: Form,
        word: u32,
        _len: usize,
        _ops: impl FnOnce() -> [Operand<'static>; 5],
        _modifiers: u64,
    ) -> Self::Ret {
        let available = form.available_on_ref(profile);
        if profile.options & opt::STRICT != 0 && !available {
            return ERR_PROFILE;
        }
        (form as u32) | ((form.flow(word) as u32) << 16) | ((available as u32) << 24)
    }
}

struct WithOperands;

impl Sink for WithOperands {
    type Ret = Result<Decoded>;

    #[inline(always)]
    fn invalid() -> Self::Ret {
        Err(Error::Invalid)
    }

    #[inline(always)]
    fn finish(
        profile: &Profile,
        form: Form,
        word: u32,
        len: usize,
        ops: impl FnOnce() -> [Operand<'static>; 5],
        modifiers: u64,
    ) -> Self::Ret {
        let available = form.available_on_ref(profile);
        if profile.options & opt::STRICT != 0 && !available {
            return Err(Error::Profile);
        }
        Ok(Decoded {
            form,
            word,
            len,
            operands: ops(),
            modifiers: if len == 2 {
                modifiers | MOD_COMPRESSED
            } else {
                modifiers
            },
            flow: form.flow(word),
            available,
        })
    }
}

const fn ops0() -> [Operand<'static>; 5] {
    [Operand::None; 5]
}

const fn ops1(a: Operand<'static>) -> [Operand<'static>; 5] {
    [
        a,
        Operand::None,
        Operand::None,
        Operand::None,
        Operand::None,
    ]
}

const fn ops2(a: Operand<'static>, b: Operand<'static>) -> [Operand<'static>; 5] {
    [a, b, Operand::None, Operand::None, Operand::None]
}

const fn ops3(
    a: Operand<'static>,
    b: Operand<'static>,
    c: Operand<'static>,
) -> [Operand<'static>; 5] {
    [a, b, c, Operand::None, Operand::None]
}

const fn ops4(
    a: Operand<'static>,
    b: Operand<'static>,
    c: Operand<'static>,
    d: Operand<'static>,
) -> [Operand<'static>; 5] {
    [a, b, c, d, Operand::None]
}

/// Decode a single 16-bit or 32-bit RISC-V instruction word at `ip`.
#[inline]
pub(crate) fn decode_word(profile: &Profile, ip: u64, word: u32, len: usize) -> Result<Decoded> {
    if len == 2 {
        decode_compressed::<WithOperands>(profile, ip, word as u16)
    } else {
        decode_32::<WithOperands>(profile, ip, word)
    }
}

/// Validate a 16-bit or 32-bit RISC-V word into a packed `u32` (zero SRET):
/// bit 31 = error (`ERR_INVALID`/`ERR_UNSUPPORTED`/`ERR_PROFILE`), else
/// `(form as u32) | ((flow as u32) << 16) | ((available as u32) << 24)`.
#[inline(always)]
pub(crate) fn recognize_word_packed(profile: &Profile, word: u32, len: usize) -> u32 {
    if len == 2 {
        decode_compressed::<HeadOnly>(profile, 0, word as u16)
    } else {
        decode_32::<HeadOnly>(profile, 0, word)
    }
}

/// Validate a 16-bit or 32-bit RISC-V word and return `(form, flow, available)`
/// without materializing operands, modifiers, or branch targets.
#[inline(always)]
pub(crate) fn recognize_word(
    profile: &Profile,
    word: u32,
    len: usize,
) -> Result<(Form, Flow, bool)> {
    let packed = recognize_word_packed(profile, word, len);
    if packed & ERR_FLAG != 0 {
        return Err(unpack_err(packed));
    }
    let form = Form::from_code(packed & 0xffff).ok_or(Error::Invalid)?;
    Ok((form, unpack_flow(packed), packed & (1 << 24) != 0))
}

fn decode_compressed<S: Sink>(profile: &Profile, ip: u64, h: u16) -> S::Ret {
    if h == 0 || h == 0xffff {
        return S::invalid();
    }
    let w = u32::from(h);
    let q = h & 3;
    let f3 = (h >> 13) & 7;
    let rv64 = profile.mode == 64;
    let rd_p = creg((w >> 2) & 7);
    let rs1_p = creg((w >> 7) & 7);
    let rd_full = (w >> 7) & 31;
    let rs2_full = (w >> 2) & 31;

    match (q, f3) {
        // --- Quadrant 0 ---
        (0, 0) => {
            // c.addi4spn rd', sp, nzuimm
            let nzuimm = (((w >> 7) & 0xf) << 6)
                | (((w >> 11) & 3) << 4)
                | (((w >> 5) & 1) << 3)
                | (((w >> 6) & 1) << 2);
            if nzuimm == 0 {
                return S::invalid();
            }
            S::finish(
                profile,
                Form::CAddi4spn,
                w,
                2,
                || ops3(gpr(rd_p), Operand::Reg(REG_SP), Operand::Imm(nzuimm as u64)),
                0,
            )
        }
        (0, 1) => {
            // c.fld rd', uimm(rs1')
            S::finish(
                profile,
                Form::CFld,
                w,
                2,
                || {
                    let uimm = (((w >> 5) & 3) << 6) | (((w >> 10) & 7) << 3);
                    ops2(fpr(rd_p), mem(rs1_p, uimm as i64, 64))
                },
                0,
            )
        }
        (0, 2) => {
            // c.lw rd', uimm(rs1')
            S::finish(
                profile,
                Form::CLw,
                w,
                2,
                || {
                    let uimm =
                        (((w >> 5) & 1) << 6) | (((w >> 10) & 7) << 3) | (((w >> 6) & 1) << 2);
                    ops2(gpr(rd_p), mem(rs1_p, uimm as i64, 32))
                },
                0,
            )
        }
        (0, 3) => {
            if rv64 {
                // c.ld rd', uimm(rs1')
                S::finish(
                    profile,
                    Form::CLd,
                    w,
                    2,
                    || {
                        let uimm = (((w >> 5) & 3) << 6) | (((w >> 10) & 7) << 3);
                        ops2(gpr(rd_p), mem(rs1_p, uimm as i64, 64))
                    },
                    0,
                )
            } else {
                // c.flw rd', uimm(rs1')
                S::finish(
                    profile,
                    Form::CFlw,
                    w,
                    2,
                    || {
                        let uimm =
                            (((w >> 5) & 1) << 6) | (((w >> 10) & 7) << 3) | (((w >> 6) & 1) << 2);
                        ops2(fpr(rd_p), mem(rs1_p, uimm as i64, 32))
                    },
                    0,
                )
            }
        }
        (0, 4) => {
            // Zcb loads/stores
            let sub = (h >> 10) & 7;
            match sub {
                0 => S::finish(
                    profile,
                    Form::CLbu,
                    w,
                    2,
                    || {
                        let uimm_b = (((w >> 6) & 1) | (((w >> 5) & 1) << 1)) as i64;
                        ops2(gpr(rd_p), mem(rs1_p, uimm_b, 8))
                    },
                    0,
                ),
                1 => {
                    let form = if (h >> 6) & 1 == 0 {
                        Form::CLhu
                    } else {
                        Form::CLh
                    };
                    S::finish(
                        profile,
                        form,
                        w,
                        2,
                        || {
                            let uimm_h = (((w >> 5) & 1) << 1) as i64;
                            ops2(gpr(rd_p), mem(rs1_p, uimm_h, 16))
                        },
                        0,
                    )
                }
                2 => S::finish(
                    profile,
                    Form::CSb,
                    w,
                    2,
                    || {
                        let uimm_b = (((w >> 6) & 1) | (((w >> 5) & 1) << 1)) as i64;
                        ops2(gpr(rd_p), mem(rs1_p, uimm_b, 8))
                    },
                    0,
                ),
                3 if (h >> 6) & 1 == 0 => S::finish(
                    profile,
                    Form::CSh,
                    w,
                    2,
                    || {
                        let uimm_h = (((w >> 5) & 1) << 1) as i64;
                        ops2(gpr(rd_p), mem(rs1_p, uimm_h, 16))
                    },
                    0,
                ),
                _ => S::invalid(),
            }
        }
        (0, 5) => {
            // c.fsd rs2', uimm(rs1')
            S::finish(
                profile,
                Form::CFsd,
                w,
                2,
                || {
                    let uimm = (((w >> 5) & 3) << 6) | (((w >> 10) & 7) << 3);
                    ops2(fpr(rd_p), mem(rs1_p, uimm as i64, 64))
                },
                0,
            )
        }
        (0, 6) => {
            // c.sw rs2', uimm(rs1')
            S::finish(
                profile,
                Form::CSw,
                w,
                2,
                || {
                    let uimm =
                        (((w >> 5) & 1) << 6) | (((w >> 10) & 7) << 3) | (((w >> 6) & 1) << 2);
                    ops2(gpr(rd_p), mem(rs1_p, uimm as i64, 32))
                },
                0,
            )
        }
        (0, 7) => {
            if rv64 {
                // c.sd rs2', uimm(rs1')
                S::finish(
                    profile,
                    Form::CSd,
                    w,
                    2,
                    || {
                        let uimm = (((w >> 5) & 3) << 6) | (((w >> 10) & 7) << 3);
                        ops2(gpr(rd_p), mem(rs1_p, uimm as i64, 64))
                    },
                    0,
                )
            } else {
                // c.fsw rs2', uimm(rs1')
                S::finish(
                    profile,
                    Form::CFsw,
                    w,
                    2,
                    || {
                        let uimm =
                            (((w >> 5) & 1) << 6) | (((w >> 10) & 7) << 3) | (((w >> 6) & 1) << 2);
                        ops2(fpr(rd_p), mem(rs1_p, uimm as i64, 32))
                    },
                    0,
                )
            }
        }

        // --- Quadrant 1 ---
        (1, 0) => {
            let raw6 = (((w >> 12) & 1) << 5) | ((w >> 2) & 0x1f);
            if rd_full == 0 && raw6 == 0 {
                S::finish(profile, Form::CNop, w, 2, ops0, 0)
            } else {
                S::finish(
                    profile,
                    Form::CAddi,
                    w,
                    2,
                    || ops3(gpr(rd_full), gpr(rd_full), Operand::Signed(sext(raw6, 6))),
                    0,
                )
            }
        }
        (1, 1) => {
            if rv64 {
                if rd_full == 0 {
                    return S::invalid();
                }
                S::finish(
                    profile,
                    Form::CAddiw,
                    w,
                    2,
                    || {
                        let imm = sext((((w >> 12) & 1) << 5) | ((w >> 2) & 0x1f), 6);
                        ops3(gpr(rd_full), gpr(rd_full), Operand::Signed(imm))
                    },
                    0,
                )
            } else {
                S::finish(
                    profile,
                    Form::CJal,
                    w,
                    2,
                    || ops1(Operand::Target(target_addr(profile, ip, c_j_imm(w)))),
                    0,
                )
            }
        }
        (1, 2) => S::finish(
            profile,
            Form::CLi,
            w,
            2,
            || {
                let imm = sext((((w >> 12) & 1) << 5) | ((w >> 2) & 0x1f), 6);
                ops2(gpr(rd_full), Operand::Signed(imm))
            },
            0,
        ),
        (1, 3) => {
            if rd_full == 2 {
                // c.addi16sp sp, nzimm
                let raw = (((w >> 12) & 1) << 9)
                    | (((w >> 3) & 3) << 7)
                    | (((w >> 5) & 1) << 6)
                    | (((w >> 2) & 1) << 5)
                    | (((w >> 6) & 1) << 4);
                if raw == 0 {
                    return S::invalid();
                }
                S::finish(
                    profile,
                    Form::CAddi16sp,
                    w,
                    2,
                    || {
                        ops3(
                            Operand::Reg(REG_SP),
                            Operand::Reg(REG_SP),
                            Operand::Signed(sext(raw, 10)),
                        )
                    },
                    0,
                )
            } else {
                let raw6 = (((w >> 12) & 1) << 5) | ((w >> 2) & 0x1f);
                if raw6 == 0 {
                    return S::invalid();
                }
                S::finish(
                    profile,
                    Form::CLui,
                    w,
                    2,
                    || {
                        let imm20 = (sext(raw6, 6) as u64) & 0xfffff;
                        ops2(gpr(rd_full), Operand::Imm(imm20))
                    },
                    0,
                )
            }
        }
        (1, 4) => {
            let op = (h >> 10) & 3;
            match op {
                0 | 1 => {
                    let shamt = (((w >> 12) & 1) << 5) | ((w >> 2) & 0x1f);
                    if !rv64 && shamt >= 32 {
                        return S::invalid();
                    }
                    let form = if op == 0 { Form::CSrli } else { Form::CSrai };
                    S::finish(
                        profile,
                        form,
                        w,
                        2,
                        || ops3(gpr(rs1_p), gpr(rs1_p), Operand::Imm(shamt as u64)),
                        0,
                    )
                }
                2 => S::finish(
                    profile,
                    Form::CAndi,
                    w,
                    2,
                    || {
                        let imm = sext((((w >> 12) & 1) << 5) | ((w >> 2) & 0x1f), 6);
                        ops3(gpr(rs1_p), gpr(rs1_p), Operand::Signed(imm))
                    },
                    0,
                ),
                _ => {
                    let b12 = (h >> 12) & 1;
                    let b65 = (h >> 5) & 3;
                    let rs2_p = creg((w >> 2) & 7);
                    match (b12, b65) {
                        (0, 0) => S::finish(
                            profile,
                            Form::CSub,
                            w,
                            2,
                            || ops3(gpr(rs1_p), gpr(rs1_p), gpr(rs2_p)),
                            0,
                        ),
                        (0, 1) => S::finish(
                            profile,
                            Form::CXor,
                            w,
                            2,
                            || ops3(gpr(rs1_p), gpr(rs1_p), gpr(rs2_p)),
                            0,
                        ),
                        (0, 2) => S::finish(
                            profile,
                            Form::COr,
                            w,
                            2,
                            || ops3(gpr(rs1_p), gpr(rs1_p), gpr(rs2_p)),
                            0,
                        ),
                        (0, 3) => S::finish(
                            profile,
                            Form::CAnd,
                            w,
                            2,
                            || ops3(gpr(rs1_p), gpr(rs1_p), gpr(rs2_p)),
                            0,
                        ),
                        (1, 0) => {
                            if !rv64 {
                                return S::invalid();
                            }
                            S::finish(
                                profile,
                                Form::CSubw,
                                w,
                                2,
                                || ops3(gpr(rs1_p), gpr(rs1_p), gpr(rs2_p)),
                                0,
                            )
                        }
                        (1, 1) => {
                            if !rv64 {
                                return S::invalid();
                            }
                            S::finish(
                                profile,
                                Form::CAddw,
                                w,
                                2,
                                || ops3(gpr(rs1_p), gpr(rs1_p), gpr(rs2_p)),
                                0,
                            )
                        }
                        (1, 2) => S::finish(
                            profile,
                            Form::CMul,
                            w,
                            2,
                            || ops3(gpr(rs1_p), gpr(rs1_p), gpr(rs2_p)),
                            0,
                        ),
                        (1, 3) => {
                            let form = match (h >> 2) & 7 {
                                0 => Form::CZextB,
                                1 => Form::CSextB,
                                2 => Form::CZextH,
                                3 => Form::CSextH,
                                4 if rv64 => Form::CZextW,
                                5 => Form::CNot,
                                _ => return S::invalid(),
                            };
                            S::finish(profile, form, w, 2, || ops2(gpr(rs1_p), gpr(rs1_p)), 0)
                        }
                        _ => S::invalid(),
                    }
                }
            }
        }
        (1, 5) => S::finish(
            profile,
            Form::CJ,
            w,
            2,
            || ops1(Operand::Target(target_addr(profile, ip, c_j_imm(w)))),
            0,
        ),
        (1, 6 | 7) => {
            let form = if f3 == 6 { Form::CBeqz } else { Form::CBnez };
            S::finish(
                profile,
                form,
                w,
                2,
                || {
                    ops2(
                        gpr(rs1_p),
                        Operand::Target(target_addr(profile, ip, c_b_imm(w))),
                    )
                },
                0,
            )
        }

        // --- Quadrant 2 ---
        (2, 0) => {
            let shamt = (((w >> 12) & 1) << 5) | ((w >> 2) & 0x1f);
            if !rv64 && shamt >= 32 {
                return S::invalid();
            }
            S::finish(
                profile,
                Form::CSlli,
                w,
                2,
                || ops3(gpr(rd_full), gpr(rd_full), Operand::Imm(shamt as u64)),
                0,
            )
        }
        (2, 1) => {
            // c.fldsp rd, uimm(sp)
            S::finish(
                profile,
                Form::CFldsp,
                w,
                2,
                || {
                    let uimm =
                        (((w >> 2) & 7) << 6) | (((w >> 12) & 1) << 5) | (((w >> 5) & 3) << 3);
                    ops2(fpr(rd_full), mem(REG_SP as u32, uimm as i64, 64))
                },
                0,
            )
        }
        (2, 2) => {
            // c.lwsp rd, uimm(sp)
            if rd_full == 0 {
                return S::invalid();
            }
            S::finish(
                profile,
                Form::CLwsp,
                w,
                2,
                || {
                    let uimm =
                        (((w >> 2) & 3) << 6) | (((w >> 12) & 1) << 5) | (((w >> 4) & 7) << 2);
                    ops2(gpr(rd_full), mem(REG_SP as u32, uimm as i64, 32))
                },
                0,
            )
        }
        (2, 3) => {
            if rv64 {
                if rd_full == 0 {
                    return S::invalid();
                }
                S::finish(
                    profile,
                    Form::CLdsp,
                    w,
                    2,
                    || {
                        let uimm =
                            (((w >> 2) & 7) << 6) | (((w >> 12) & 1) << 5) | (((w >> 5) & 3) << 3);
                        ops2(gpr(rd_full), mem(REG_SP as u32, uimm as i64, 64))
                    },
                    0,
                )
            } else {
                S::finish(
                    profile,
                    Form::CFlwsp,
                    w,
                    2,
                    || {
                        let uimm =
                            (((w >> 2) & 3) << 6) | (((w >> 12) & 1) << 5) | (((w >> 4) & 7) << 2);
                        ops2(fpr(rd_full), mem(REG_SP as u32, uimm as i64, 32))
                    },
                    0,
                )
            }
        }
        (2, 4) => {
            let b12 = (h >> 12) & 1;
            match (b12, rd_full, rs2_full) {
                (0, 0, 0) => S::invalid(),
                (0, rs1, 0) => S::finish(profile, Form::CJr, w, 2, || ops1(gpr(rs1)), 0),
                (0, rd, rs2) => S::finish(profile, Form::CMv, w, 2, || ops2(gpr(rd), gpr(rs2)), 0),
                (1, 0, 0) => S::finish(profile, Form::CEbreak, w, 2, ops0, 0),
                (1, rs1, 0) => S::finish(profile, Form::CJalr, w, 2, || ops1(gpr(rs1)), 0),
                (1, rd, rs2) => S::finish(
                    profile,
                    Form::CAdd,
                    w,
                    2,
                    || ops3(gpr(rd), gpr(rd), gpr(rs2)),
                    0,
                ),
                _ => S::invalid(),
            }
        }
        (2, 5) => {
            // c.fsdsp rs2, uimm(sp)
            S::finish(
                profile,
                Form::CFsdsp,
                w,
                2,
                || {
                    let uimm = (((w >> 7) & 7) << 6) | (((w >> 10) & 7) << 3);
                    ops2(fpr(rs2_full), mem(REG_SP as u32, uimm as i64, 64))
                },
                0,
            )
        }
        (2, 6) => {
            // c.swsp rs2, uimm(sp)
            S::finish(
                profile,
                Form::CSwsp,
                w,
                2,
                || {
                    let uimm = (((w >> 7) & 3) << 6) | (((w >> 9) & 0xf) << 2);
                    ops2(gpr(rs2_full), mem(REG_SP as u32, uimm as i64, 32))
                },
                0,
            )
        }
        (2, 7) => {
            if rv64 {
                S::finish(
                    profile,
                    Form::CSdsp,
                    w,
                    2,
                    || {
                        let uimm = (((w >> 7) & 7) << 6) | (((w >> 10) & 7) << 3);
                        ops2(gpr(rs2_full), mem(REG_SP as u32, uimm as i64, 64))
                    },
                    0,
                )
            } else {
                S::finish(
                    profile,
                    Form::CFswsp,
                    w,
                    2,
                    || {
                        let uimm = (((w >> 7) & 3) << 6) | (((w >> 9) & 0xf) << 2);
                        ops2(fpr(rs2_full), mem(REG_SP as u32, uimm as i64, 32))
                    },
                    0,
                )
            }
        }
        _ => S::invalid(),
    }
}

#[inline]
pub(crate) const fn c_j_imm(w: u32) -> i64 {
    let raw = (((w >> 12) & 1) << 11)
        | (((w >> 8) & 1) << 10)
        | (((w >> 9) & 3) << 8)
        | (((w >> 6) & 1) << 7)
        | (((w >> 7) & 1) << 6)
        | (((w >> 2) & 1) << 5)
        | (((w >> 11) & 1) << 4)
        | (((w >> 3) & 7) << 1);
    sext(raw, 12)
}

#[inline]
pub(crate) const fn c_b_imm(w: u32) -> i64 {
    let raw = (((w >> 12) & 1) << 8)
        | (((w >> 5) & 3) << 6)
        | (((w >> 2) & 1) << 5)
        | (((w >> 10) & 3) << 3)
        | (((w >> 3) & 3) << 1);
    sext(raw, 9)
}

fn decode_32<S: Sink>(profile: &Profile, ip: u64, w: u32) -> S::Ret {
    let opcode = w & 0x7f;
    let rd = (w >> 7) & 0x1f;
    let f3 = (w >> 12) & 7;
    let rs1 = (w >> 15) & 0x1f;
    let rs2 = (w >> 20) & 0x1f;
    let f7 = w >> 25;
    let f6 = w >> 26;
    let rv64 = profile.mode == 64;

    match opcode {
        // LUI
        0x37 => S::finish(
            profile,
            Form::Lui,
            w,
            4,
            || ops2(gpr(rd), Operand::Imm((w >> 12) as u64)),
            0,
        ),
        // AUIPC
        0x17 => S::finish(
            profile,
            Form::Auipc,
            w,
            4,
            || ops2(gpr(rd), Operand::Imm((w >> 12) as u64)),
            0,
        ),
        // JAL
        0x6f => S::finish(
            profile,
            Form::Jal,
            w,
            4,
            || ops2(gpr(rd), Operand::Target(target_addr(profile, ip, imm_j(w)))),
            0,
        ),
        // JALR
        0x67 if f3 == 0 => S::finish(
            profile,
            Form::Jalr,
            w,
            4,
            || ops3(gpr(rd), gpr(rs1), Operand::Signed(imm_i(w))),
            0,
        ),
        // BRANCH
        0x63 => {
            let form = match f3 {
                0 => Form::Beq,
                1 => Form::Bne,
                4 => Form::Blt,
                5 => Form::Bge,
                6 => Form::Bltu,
                7 => Form::Bgeu,
                _ => return S::invalid(),
            };
            S::finish(
                profile,
                form,
                w,
                4,
                || {
                    ops3(
                        gpr(rs1),
                        gpr(rs2),
                        Operand::Target(target_addr(profile, ip, imm_b(w))),
                    )
                },
                0,
            )
        }
        // LOAD
        0x03 => {
            let (form, bits) = match f3 {
                0 => (Form::Lb, 8),
                1 => (Form::Lh, 16),
                2 => (Form::Lw, 32),
                3 if rv64 => (Form::Ld, 64),
                4 => (Form::Lbu, 8),
                5 => (Form::Lhu, 16),
                6 if rv64 => (Form::Lwu, 32),
                _ => return S::invalid(),
            };
            S::finish(
                profile,
                form,
                w,
                4,
                || ops2(gpr(rd), mem(rs1, imm_i(w), bits)),
                0,
            )
        }
        // STORE
        0x23 => {
            let (form, bits) = match f3 {
                0 => (Form::Sb, 8),
                1 => (Form::Sh, 16),
                2 => (Form::Sw, 32),
                3 if rv64 => (Form::Sd, 64),
                _ => return S::invalid(),
            };
            S::finish(
                profile,
                form,
                w,
                4,
                || ops2(gpr(rs2), mem(rs1, imm_s(w), bits)),
                0,
            )
        }
        // LOAD-FP
        0x07 => {
            let (form, bits) = match f3 {
                1 => (Form::Flh, 16),
                2 => (Form::Flw, 32),
                3 => (Form::Fld, 64),
                4 => (Form::Flq, 128),
                _ => return S::invalid(),
            };
            S::finish(
                profile,
                form,
                w,
                4,
                || ops2(fpr(rd), mem(rs1, imm_i(w), bits)),
                0,
            )
        }
        // STORE-FP
        0x27 => {
            let (form, bits) = match f3 {
                1 => (Form::Fsh, 16),
                2 => (Form::Fsw, 32),
                3 => (Form::Fsd, 64),
                4 => (Form::Fsq, 128),
                _ => return S::invalid(),
            };
            S::finish(
                profile,
                form,
                w,
                4,
                || ops2(fpr(rs2), mem(rs1, imm_s(w), bits)),
                0,
            )
        }
        // OP-IMM
        0x13 => decode_op_imm::<S>(profile, w, rd, f3, rs1, rs2, f7, f6, rv64),
        // OP-IMM-32
        0x1b if rv64 => decode_op_imm32::<S>(profile, w, rd, f3, rs1, rs2, f7, f6),
        // OP
        0x33 => decode_op::<S>(profile, w, rd, f3, rs1, rs2, f7, rv64),
        // OP-32
        0x3b if rv64 => decode_op32::<S>(profile, w, rd, f3, rs1, rs2, f7),
        // MISC-MEM
        0x0f => match f3 {
            0 => {
                if w == 0x8330_000f {
                    S::finish(profile, Form::FenceTso, w, 4, ops0, 0)
                } else {
                    let fm = (w >> 28) & 0xf;
                    let m = (fm as u64) << MOD_FENCE_FM_SHIFT;
                    S::finish(
                        profile,
                        Form::Fence,
                        w,
                        4,
                        || {
                            let pred = (w >> 24) & 0xf;
                            let succ = (w >> 20) & 0xf;
                            ops2(Operand::Imm(pred as u64), Operand::Imm(succ as u64))
                        },
                        m,
                    )
                }
            }
            1 if w == 0x0000_100f => S::finish(profile, Form::FenceI, w, 4, ops0, 0),
            _ => S::invalid(),
        },
        // SYSTEM
        0x73 => match f3 {
            0 => match w {
                0x0000_0073 => S::finish(profile, Form::Ecall, w, 4, ops0, 0),
                0x0010_0073 => S::finish(profile, Form::Ebreak, w, 4, ops0, 0),
                0x0020_0073 => S::finish(profile, Form::Uret, w, 4, ops0, 0),
                0x1020_0073 => S::finish(profile, Form::Sret, w, 4, ops0, 0),
                0x3020_0073 => S::finish(profile, Form::Mret, w, 4, ops0, 0),
                0x7b20_0073 => S::finish(profile, Form::Dret, w, 4, ops0, 0),
                0x1050_0073 => S::finish(profile, Form::Wfi, w, 4, ops0, 0),
                0x00d0_0073 => S::finish(profile, Form::WrsNto, w, 4, ops0, 0),
                0x01d0_0073 => S::finish(profile, Form::WrsSto, w, 4, ops0, 0),
                0x0c00_0073 => S::finish(profile, Form::SfenceWInval, w, 4, ops0, 0),
                0x0c10_0073 => S::finish(profile, Form::SfenceInvalIr, w, 4, ops0, 0),
                _ if (w & 0xfe00_7fff) == 0x1200_0073 => S::finish(
                    profile,
                    Form::SfenceVma,
                    w,
                    4,
                    || ops2(gpr(rs1), gpr(rs2)),
                    0,
                ),
                _ if (w & 0xfe00_7fff) == 0x1600_0073 => S::finish(
                    profile,
                    Form::SinvalVma,
                    w,
                    4,
                    || ops2(gpr(rs1), gpr(rs2)),
                    0,
                ),
                _ => S::invalid(),
            },
            1..=3 => {
                let form = match f3 {
                    1 => Form::Csrrw,
                    2 => Form::Csrrs,
                    _ => Form::Csrrc,
                };
                S::finish(
                    profile,
                    form,
                    w,
                    4,
                    || ops3(gpr(rd), Operand::Index(w >> 20), gpr(rs1)),
                    0,
                )
            }
            5..=7 => {
                let form = match f3 {
                    5 => Form::Csrrwi,
                    6 => Form::Csrrsi,
                    _ => Form::Csrrci,
                };
                S::finish(
                    profile,
                    form,
                    w,
                    4,
                    || ops3(gpr(rd), Operand::Index(w >> 20), Operand::Imm(rs1 as u64)),
                    0,
                )
            }
            _ => S::invalid(),
        },
        // AMO
        0x2f => {
            let bits = match f3 {
                2 => 32,
                3 if rv64 => 64,
                _ => return S::invalid(),
            };
            let f5 = w >> 27;
            let form = match (f5, f3) {
                (0x02, 2) if rs2 == 0 => Form::LrW,
                (0x03, 2) => Form::ScW,
                (0x01, 2) => Form::AmoswapW,
                (0x00, 2) => Form::AmoaddW,
                (0x04, 2) => Form::AmoxorW,
                (0x0c, 2) => Form::AmoandW,
                (0x08, 2) => Form::AmoorW,
                (0x10, 2) => Form::AmominW,
                (0x14, 2) => Form::AmomaxW,
                (0x18, 2) => Form::AmominuW,
                (0x1c, 2) => Form::AmomaxuW,
                (0x02, 3) if rs2 == 0 => Form::LrD,
                (0x03, 3) => Form::ScD,
                (0x01, 3) => Form::AmoswapD,
                (0x00, 3) => Form::AmoaddD,
                (0x04, 3) => Form::AmoxorD,
                (0x0c, 3) => Form::AmoandD,
                (0x08, 3) => Form::AmoorD,
                (0x10, 3) => Form::AmominD,
                (0x14, 3) => Form::AmomaxD,
                (0x18, 3) => Form::AmominuD,
                (0x1c, 3) => Form::AmomaxuD,
                _ => return S::invalid(),
            };
            let m = aqrl_mod(w);
            if matches!(form, Form::LrW | Form::LrD) {
                S::finish(profile, form, w, 4, || ops2(gpr(rd), mem(rs1, 0, bits)), m)
            } else {
                S::finish(
                    profile,
                    form,
                    w,
                    4,
                    || ops3(gpr(rd), gpr(rs2), mem(rs1, 0, bits)),
                    m,
                )
            }
        }
        // MADD / MSUB / NMSUB / NMADD
        0x43 | 0x47 | 0x4b | 0x4f => {
            let fmt = (w >> 25) & 3;
            let rs3 = w >> 27;
            let form = match (opcode, fmt) {
                (0x43, 0) => Form::FmaddS,
                (0x43, 1) => Form::FmaddD,
                (0x43, 2) => Form::FmaddH,
                (0x43, 3) => Form::FmaddQ,
                (0x47, 0) => Form::FmsubS,
                (0x47, 1) => Form::FmsubD,
                (0x47, 2) => Form::FmsubH,
                (0x47, 3) => Form::FmsubQ,
                (0x4b, 0) => Form::FnmsubS,
                (0x4b, 1) => Form::FnmsubD,
                (0x4b, 2) => Form::FnmsubH,
                (0x4b, 3) => Form::FnmsubQ,
                (0x4f, 0) => Form::FnmaddS,
                (0x4f, 1) => Form::FnmaddD,
                (0x4f, 2) => Form::FnmaddH,
                (0x4f, 3) => Form::FnmaddQ,
                _ => return S::invalid(),
            };
            let Ok(rm) = rm_mod(f3) else {
                return S::invalid();
            };
            S::finish(
                profile,
                form,
                w,
                4,
                || ops4(fpr(rd), fpr(rs1), fpr(rs2), fpr(rs3)),
                rm,
            )
        }
        // OP-FP
        0x53 => decode_op_fp::<S>(profile, w, rd, f3, rs1, rs2, f7, rv64),
        _ => S::invalid(),
    }
}

#[allow(clippy::too_many_arguments)]
fn decode_op_imm<S: Sink>(
    profile: &Profile,
    w: u32,
    rd: u32,
    f3: u32,
    rs1: u32,
    rs2: u32,
    f7: u32,
    f6: u32,
    rv64: bool,
) -> S::Ret {
    match f3 {
        0 => S::finish(
            profile,
            Form::Addi,
            w,
            4,
            || ops3(gpr(rd), gpr(rs1), Operand::Signed(imm_i(w))),
            0,
        ),
        2 => S::finish(
            profile,
            Form::Slti,
            w,
            4,
            || ops3(gpr(rd), gpr(rs1), Operand::Signed(imm_i(w))),
            0,
        ),
        3 => S::finish(
            profile,
            Form::Sltiu,
            w,
            4,
            || ops3(gpr(rd), gpr(rs1), Operand::Signed(imm_i(w))),
            0,
        ),
        4 => S::finish(
            profile,
            Form::Xori,
            w,
            4,
            || ops3(gpr(rd), gpr(rs1), Operand::Signed(imm_i(w))),
            0,
        ),
        6 => S::finish(
            profile,
            Form::Ori,
            w,
            4,
            || ops3(gpr(rd), gpr(rs1), Operand::Signed(imm_i(w))),
            0,
        ),
        7 => S::finish(
            profile,
            Form::Andi,
            w,
            4,
            || ops3(gpr(rd), gpr(rs1), Operand::Signed(imm_i(w))),
            0,
        ),
        1 => {
            let shamt = (w >> 20) & 0x3f;
            match f6 {
                0x00 if rv64 || shamt < 32 => S::finish(
                    profile,
                    Form::Slli,
                    w,
                    4,
                    || ops3(gpr(rd), gpr(rs1), Operand::Imm(shamt as u64)),
                    0,
                ),
                0x0a if rv64 || shamt < 32 => S::finish(
                    profile,
                    Form::Bseti,
                    w,
                    4,
                    || ops3(gpr(rd), gpr(rs1), Operand::Imm(shamt as u64)),
                    0,
                ),
                0x12 if rv64 || shamt < 32 => S::finish(
                    profile,
                    Form::Bclri,
                    w,
                    4,
                    || ops3(gpr(rd), gpr(rs1), Operand::Imm(shamt as u64)),
                    0,
                ),
                0x1a if rv64 || shamt < 32 => S::finish(
                    profile,
                    Form::Binvi,
                    w,
                    4,
                    || ops3(gpr(rd), gpr(rs1), Operand::Imm(shamt as u64)),
                    0,
                ),
                _ => match (f7, rs2) {
                    (0x30, 0) => S::finish(profile, Form::Clz, w, 4, || ops2(gpr(rd), gpr(rs1)), 0),
                    (0x30, 1) => S::finish(profile, Form::Ctz, w, 4, || ops2(gpr(rd), gpr(rs1)), 0),
                    (0x30, 2) => {
                        S::finish(profile, Form::Cpop, w, 4, || ops2(gpr(rd), gpr(rs1)), 0)
                    }
                    (0x30, 4) => {
                        S::finish(profile, Form::SextB, w, 4, || ops2(gpr(rd), gpr(rs1)), 0)
                    }
                    (0x30, 5) => {
                        S::finish(profile, Form::SextH, w, 4, || ops2(gpr(rd), gpr(rs1)), 0)
                    }
                    (0x04, 0x0f) if !rv64 => {
                        S::finish(profile, Form::Zip, w, 4, || ops2(gpr(rd), gpr(rs1)), 0)
                    }
                    (0x08, 0) => S::finish(
                        profile,
                        Form::Sha256sum0,
                        w,
                        4,
                        || ops2(gpr(rd), gpr(rs1)),
                        0,
                    ),
                    (0x08, 1) => S::finish(
                        profile,
                        Form::Sha256sum1,
                        w,
                        4,
                        || ops2(gpr(rd), gpr(rs1)),
                        0,
                    ),
                    (0x08, 2) => S::finish(
                        profile,
                        Form::Sha256sig0,
                        w,
                        4,
                        || ops2(gpr(rd), gpr(rs1)),
                        0,
                    ),
                    (0x08, 3) => S::finish(
                        profile,
                        Form::Sha256sig1,
                        w,
                        4,
                        || ops2(gpr(rd), gpr(rs1)),
                        0,
                    ),
                    (0x08, 4) if rv64 => S::finish(
                        profile,
                        Form::Sha512sum0,
                        w,
                        4,
                        || ops2(gpr(rd), gpr(rs1)),
                        0,
                    ),
                    (0x08, 5) if rv64 => S::finish(
                        profile,
                        Form::Sha512sum1,
                        w,
                        4,
                        || ops2(gpr(rd), gpr(rs1)),
                        0,
                    ),
                    (0x08, 6) if rv64 => S::finish(
                        profile,
                        Form::Sha512sig0,
                        w,
                        4,
                        || ops2(gpr(rd), gpr(rs1)),
                        0,
                    ),
                    (0x08, 7) if rv64 => S::finish(
                        profile,
                        Form::Sha512sig1,
                        w,
                        4,
                        || ops2(gpr(rd), gpr(rs1)),
                        0,
                    ),
                    (0x08, 8) => {
                        S::finish(profile, Form::Sm3p0, w, 4, || ops2(gpr(rd), gpr(rs1)), 0)
                    }
                    (0x08, 9) => {
                        S::finish(profile, Form::Sm3p1, w, 4, || ops2(gpr(rd), gpr(rs1)), 0)
                    }
                    (0x18, 0) if rv64 => {
                        S::finish(profile, Form::Aes64im, w, 4, || ops2(gpr(rd), gpr(rs1)), 0)
                    }
                    (0x18, 0x10..=0x1a) if rv64 => S::finish(
                        profile,
                        Form::Aes64ks1i,
                        w,
                        4,
                        || ops3(gpr(rd), gpr(rs1), Operand::Imm((rs2 & 0x0f) as u64)),
                        0,
                    ),
                    _ => S::invalid(),
                },
            }
        }
        5 => {
            let shamt = (w >> 20) & 0x3f;
            match f6 {
                0x00 if rv64 || shamt < 32 => S::finish(
                    profile,
                    Form::Srli,
                    w,
                    4,
                    || ops3(gpr(rd), gpr(rs1), Operand::Imm(shamt as u64)),
                    0,
                ),
                0x10 if rv64 || shamt < 32 => S::finish(
                    profile,
                    Form::Srai,
                    w,
                    4,
                    || ops3(gpr(rd), gpr(rs1), Operand::Imm(shamt as u64)),
                    0,
                ),
                0x12 if rv64 || shamt < 32 => S::finish(
                    profile,
                    Form::Bexti,
                    w,
                    4,
                    || ops3(gpr(rd), gpr(rs1), Operand::Imm(shamt as u64)),
                    0,
                ),
                0x18 if rv64 || shamt < 32 => S::finish(
                    profile,
                    Form::Rori,
                    w,
                    4,
                    || ops3(gpr(rd), gpr(rs1), Operand::Imm(shamt as u64)),
                    0,
                ),
                _ => match (f7, rs2) {
                    (0x14, 0x07) => {
                        S::finish(profile, Form::OrcB, w, 4, || ops2(gpr(rd), gpr(rs1)), 0)
                    }
                    (0x34, 0x07) => {
                        S::finish(profile, Form::Brev8, w, 4, || ops2(gpr(rd), gpr(rs1)), 0)
                    }
                    (0x34, 0x18) if !rv64 => {
                        S::finish(profile, Form::Rev8_32, w, 4, || ops2(gpr(rd), gpr(rs1)), 0)
                    }
                    (0x35, 0x18) if rv64 => {
                        S::finish(profile, Form::Rev8_64, w, 4, || ops2(gpr(rd), gpr(rs1)), 0)
                    }
                    (0x04, 0x0f) if !rv64 => {
                        S::finish(profile, Form::Unzip, w, 4, || ops2(gpr(rd), gpr(rs1)), 0)
                    }
                    _ => S::invalid(),
                },
            }
        }
        _ => S::invalid(),
    }
}

#[allow(clippy::too_many_arguments)]
fn decode_op_imm32<S: Sink>(
    profile: &Profile,
    w: u32,
    rd: u32,
    f3: u32,
    rs1: u32,
    rs2: u32,
    f7: u32,
    f6: u32,
) -> S::Ret {
    match f3 {
        0 => S::finish(
            profile,
            Form::Addiw,
            w,
            4,
            || ops3(gpr(rd), gpr(rs1), Operand::Signed(imm_i(w))),
            0,
        ),
        1 => {
            if f7 == 0x00 {
                S::finish(
                    profile,
                    Form::Slliw,
                    w,
                    4,
                    || ops3(gpr(rd), gpr(rs1), Operand::Imm(rs2 as u64)),
                    0,
                )
            } else if f6 == 0x02 {
                S::finish(
                    profile,
                    Form::SlliUw,
                    w,
                    4,
                    || {
                        let shamt = (w >> 20) & 0x3f;
                        ops3(gpr(rd), gpr(rs1), Operand::Imm(shamt as u64))
                    },
                    0,
                )
            } else {
                match (f7, rs2) {
                    (0x30, 0) => {
                        S::finish(profile, Form::Clzw, w, 4, || ops2(gpr(rd), gpr(rs1)), 0)
                    }
                    (0x30, 1) => {
                        S::finish(profile, Form::Ctzw, w, 4, || ops2(gpr(rd), gpr(rs1)), 0)
                    }
                    (0x30, 2) => {
                        S::finish(profile, Form::Cpopw, w, 4, || ops2(gpr(rd), gpr(rs1)), 0)
                    }
                    _ => S::invalid(),
                }
            }
        }
        5 => match f7 {
            0x00 => S::finish(
                profile,
                Form::Srliw,
                w,
                4,
                || ops3(gpr(rd), gpr(rs1), Operand::Imm(rs2 as u64)),
                0,
            ),
            0x20 => S::finish(
                profile,
                Form::Sraiw,
                w,
                4,
                || ops3(gpr(rd), gpr(rs1), Operand::Imm(rs2 as u64)),
                0,
            ),
            0x30 => S::finish(
                profile,
                Form::Roriw,
                w,
                4,
                || ops3(gpr(rd), gpr(rs1), Operand::Imm(rs2 as u64)),
                0,
            ),
            _ => S::invalid(),
        },
        _ => S::invalid(),
    }
}

#[allow(clippy::too_many_arguments)]
fn decode_op<S: Sink>(
    profile: &Profile,
    w: u32,
    rd: u32,
    f3: u32,
    rs1: u32,
    rs2: u32,
    f7: u32,
    rv64: bool,
) -> S::Ret {
    // Check 4-operand byte-select crypto forms first (bits [29:25], f3 == 0).
    if f3 == 0 {
        let crypto_form = match (f7 & 0x1f, rv64) {
            (0x11, false) => Some(Form::Aes32esi),
            (0x13, false) => Some(Form::Aes32esmi),
            (0x15, false) => Some(Form::Aes32dsi),
            (0x17, false) => Some(Form::Aes32dsmi),
            (0x18, _) => Some(Form::Sm4ed),
            (0x1a, _) => Some(Form::Sm4ks),
            _ => None,
        };
        if let Some(form) = crypto_form {
            return S::finish(
                profile,
                form,
                w,
                4,
                || {
                    let bs = (w >> 30) & 3;
                    ops4(gpr(rd), gpr(rs1), gpr(rs2), Operand::Imm(bs as u64))
                },
                0,
            );
        }
    }

    let form = match (f7, f3) {
        (0x00, 0) => Form::Add,
        (0x20, 0) => Form::Sub,
        (0x00, 1) => Form::Sll,
        (0x00, 2) => Form::Slt,
        (0x00, 3) => Form::Sltu,
        (0x00, 4) => Form::Xor,
        (0x00, 5) => Form::Srl,
        (0x20, 5) => Form::Sra,
        (0x00, 6) => Form::Or,
        (0x00, 7) => Form::And,
        // Zbb / Zbkb logical-with-negate
        (0x20, 4) => Form::Xnor,
        (0x20, 6) => Form::Orn,
        (0x20, 7) => Form::Andn,
        // M
        (0x01, 0) => Form::Mul,
        (0x01, 1) => Form::Mulh,
        (0x01, 2) => Form::Mulhsu,
        (0x01, 3) => Form::Mulhu,
        (0x01, 4) => Form::Div,
        (0x01, 5) => Form::Divu,
        (0x01, 6) => Form::Rem,
        (0x01, 7) => Form::Remu,
        // Zbkb pack / Zbb zext.h (RV32)
        (0x04, 4) => {
            if !rv64 && rs2 == 0 {
                return S::finish(profile, Form::ZextH32, w, 4, || ops2(gpr(rd), gpr(rs1)), 0);
            }
            Form::Pack
        }
        (0x04, 7) => Form::Packh,
        // Zbc / Zbkc / Zbb min-max
        (0x05, 1) => Form::Clmul,
        (0x05, 2) => Form::Clmulr,
        (0x05, 3) => Form::Clmulh,
        (0x05, 4) => Form::Min,
        (0x05, 5) => Form::Minu,
        (0x05, 6) => Form::Max,
        (0x05, 7) => Form::Maxu,
        // Zicond
        (0x07, 5) => Form::CzeroEqz,
        (0x07, 7) => Form::CzeroNez,
        // Zba
        (0x10, 2) => Form::Sh1add,
        (0x10, 4) => Form::Sh2add,
        (0x10, 6) => Form::Sh3add,
        // Zbs / Zbkx
        (0x14, 1) => Form::Bset,
        (0x14, 2) => Form::Xperm4,
        (0x14, 4) => Form::Xperm8,
        (0x24, 1) => Form::Bclr,
        (0x24, 5) => Form::Bext,
        (0x34, 1) => Form::Binv,
        // Zbb / Zbkb rotates
        (0x30, 1) => Form::Rol,
        (0x30, 5) => Form::Ror,
        // Zknd / Zkne (RV64)
        (0x19, 0) if rv64 => Form::Aes64es,
        (0x1b, 0) if rv64 => Form::Aes64esm,
        (0x1d, 0) if rv64 => Form::Aes64ds,
        (0x1f, 0) if rv64 => Form::Aes64dsm,
        (0x3f, 0) if rv64 => Form::Aes64ks2,
        // Zknh (RV32 SHA-512)
        (0x28, 0) if !rv64 => Form::Sha512sum0r,
        (0x29, 0) if !rv64 => Form::Sha512sum1r,
        (0x2a, 0) if !rv64 => Form::Sha512sig0l,
        (0x2b, 0) if !rv64 => Form::Sha512sig1l,
        (0x2e, 0) if !rv64 => Form::Sha512sig0h,
        (0x2f, 0) if !rv64 => Form::Sha512sig1h,
        _ => return S::invalid(),
    };
    S::finish(profile, form, w, 4, || ops3(gpr(rd), gpr(rs1), gpr(rs2)), 0)
}

#[allow(clippy::too_many_arguments)]
fn decode_op32<S: Sink>(
    profile: &Profile,
    w: u32,
    rd: u32,
    f3: u32,
    rs1: u32,
    rs2: u32,
    f7: u32,
) -> S::Ret {
    let form = match (f7, f3) {
        (0x00, 0) => Form::Addw,
        (0x20, 0) => Form::Subw,
        (0x00, 1) => Form::Sllw,
        (0x00, 5) => Form::Srlw,
        (0x20, 5) => Form::Sraw,
        (0x01, 0) => Form::Mulw,
        (0x01, 4) => Form::Divw,
        (0x01, 5) => Form::Divuw,
        (0x01, 6) => Form::Remw,
        (0x01, 7) => Form::Remuw,
        (0x04, 0) => Form::AddUw,
        (0x04, 4) => {
            if rs2 == 0 {
                return S::finish(profile, Form::ZextH64, w, 4, || ops2(gpr(rd), gpr(rs1)), 0);
            }
            Form::Packw
        }
        (0x10, 2) => Form::Sh1addUw,
        (0x10, 4) => Form::Sh2addUw,
        (0x10, 6) => Form::Sh3addUw,
        (0x30, 1) => Form::Rolw,
        (0x30, 5) => Form::Rorw,
        _ => return S::invalid(),
    };
    S::finish(profile, form, w, 4, || ops3(gpr(rd), gpr(rs1), gpr(rs2)), 0)
}

#[allow(clippy::too_many_arguments)]
fn decode_op_fp<S: Sink>(
    profile: &Profile,
    w: u32,
    rd: u32,
    f3: u32,
    rs1: u32,
    rs2: u32,
    f7: u32,
    rv64: bool,
) -> S::Ret {
    let fmt = f7 & 3;
    let f5 = f7 >> 2;
    match f5 {
        0x00..=0x03 => {
            let form = match (f5, fmt) {
                (0x00, 0) => Form::FaddS,
                (0x00, 1) => Form::FaddD,
                (0x00, 2) => Form::FaddH,
                (0x00, 3) => Form::FaddQ,
                (0x01, 0) => Form::FsubS,
                (0x01, 1) => Form::FsubD,
                (0x01, 2) => Form::FsubH,
                (0x01, 3) => Form::FsubQ,
                (0x02, 0) => Form::FmulS,
                (0x02, 1) => Form::FmulD,
                (0x02, 2) => Form::FmulH,
                (0x02, 3) => Form::FmulQ,
                (0x03, 0) => Form::FdivS,
                (0x03, 1) => Form::FdivD,
                (0x03, 2) => Form::FdivH,
                (0x03, 3) => Form::FdivQ,
                _ => return S::invalid(),
            };
            let Ok(rm) = rm_mod(f3) else {
                return S::invalid();
            };
            S::finish(
                profile,
                form,
                w,
                4,
                || ops3(fpr(rd), fpr(rs1), fpr(rs2)),
                rm,
            )
        }
        0x0b if rs2 == 0 => {
            let form = match fmt {
                0 => Form::FsqrtS,
                1 => Form::FsqrtD,
                2 => Form::FsqrtH,
                _ => Form::FsqrtQ,
            };
            let Ok(rm) = rm_mod(f3) else {
                return S::invalid();
            };
            S::finish(profile, form, w, 4, || ops2(fpr(rd), fpr(rs1)), rm)
        }
        0x04 => {
            let form = match (f3, fmt) {
                (0, 0) => Form::FsgnjS,
                (1, 0) => Form::FsgnjnS,
                (2, 0) => Form::FsgnjxS,
                (0, 1) => Form::FsgnjD,
                (1, 1) => Form::FsgnjnD,
                (2, 1) => Form::FsgnjxD,
                (0, 2) => Form::FsgnjH,
                (1, 2) => Form::FsgnjnH,
                (2, 2) => Form::FsgnjxH,
                (0, 3) => Form::FsgnjQ,
                (1, 3) => Form::FsgnjnQ,
                (2, 3) => Form::FsgnjxQ,
                _ => return S::invalid(),
            };
            S::finish(profile, form, w, 4, || ops3(fpr(rd), fpr(rs1), fpr(rs2)), 0)
        }
        0x05 => {
            let form = match (f3, fmt) {
                (0, 0) => Form::FminS,
                (1, 0) => Form::FmaxS,
                (2, 0) => Form::FminmS,
                (3, 0) => Form::FmaxmS,
                (0, 1) => Form::FminD,
                (1, 1) => Form::FmaxD,
                (2, 1) => Form::FminmD,
                (3, 1) => Form::FmaxmD,
                (0, 2) => Form::FminH,
                (1, 2) => Form::FmaxH,
                (2, 2) => Form::FminmH,
                (3, 2) => Form::FmaxmH,
                (0, 3) => Form::FminQ,
                (1, 3) => Form::FmaxQ,
                (2, 3) => Form::FminmQ,
                (3, 3) => Form::FmaxmQ,
                _ => return S::invalid(),
            };
            S::finish(profile, form, w, 4, || ops3(fpr(rd), fpr(rs1), fpr(rs2)), 0)
        }
        0x08 => {
            let form = match (fmt, rs2) {
                (0, 1) => Form::FcvtSD,
                (0, 2) => Form::FcvtSH,
                (0, 3) => Form::FcvtSQ,
                (1, 0) => Form::FcvtDS,
                (1, 2) => Form::FcvtDH,
                (1, 3) => Form::FcvtDQ,
                (2, 0) => Form::FcvtHS,
                (2, 1) => Form::FcvtHD,
                (2, 3) => Form::FcvtHQ,
                (3, 0) => Form::FcvtQS,
                (3, 1) => Form::FcvtQD,
                (3, 2) => Form::FcvtQH,
                // Zfa fround / froundnx
                (0, 4) => Form::FroundS,
                (1, 4) => Form::FroundD,
                (2, 4) => Form::FroundH,
                (3, 4) => Form::FroundQ,
                (0, 5) => Form::FroundnxS,
                (1, 5) => Form::FroundnxD,
                (2, 5) => Form::FroundnxH,
                (3, 5) => Form::FroundnxQ,
                _ => return S::invalid(),
            };
            let Ok(rm) = rm_mod(f3) else {
                return S::invalid();
            };
            S::finish(profile, form, w, 4, || ops2(fpr(rd), fpr(rs1)), rm)
        }
        0x14 => {
            let form = match (f3, fmt) {
                (0, 0) => Form::FleS,
                (1, 0) => Form::FltS,
                (2, 0) => Form::FeqS,
                (4, 0) => Form::FleqS,
                (5, 0) => Form::FltqS,
                (0, 1) => Form::FleD,
                (1, 1) => Form::FltD,
                (2, 1) => Form::FeqD,
                (4, 1) => Form::FleqD,
                (5, 1) => Form::FltqD,
                (0, 2) => Form::FleH,
                (1, 2) => Form::FltH,
                (2, 2) => Form::FeqH,
                (4, 2) => Form::FleqH,
                (5, 2) => Form::FltqH,
                (0, 3) => Form::FleQ,
                (1, 3) => Form::FltQ,
                (2, 3) => Form::FeqQ,
                (4, 3) => Form::FleqQ,
                (5, 3) => Form::FltqQ,
                _ => return S::invalid(),
            };
            S::finish(profile, form, w, 4, || ops3(gpr(rd), fpr(rs1), fpr(rs2)), 0)
        }
        0x16 => {
            if f3 != 0 {
                return S::invalid();
            }
            match (fmt, rv64) {
                (1, false) => S::finish(
                    profile,
                    Form::FmvpDX,
                    w,
                    4,
                    || ops3(fpr(rd), gpr(rs1), gpr(rs2)),
                    0,
                ),
                (3, true) => S::finish(
                    profile,
                    Form::FmvpQX,
                    w,
                    4,
                    || ops3(fpr(rd), gpr(rs1), gpr(rs2)),
                    0,
                ),
                _ => S::invalid(),
            }
        }
        0x18 => {
            if fmt == 1 && rs2 == 8 && f3 == 1 {
                let Ok(rm) = rm_mod(1) else {
                    return S::invalid();
                };
                return S::finish(
                    profile,
                    Form::FcvtmodWD,
                    w,
                    4,
                    || ops2(gpr(rd), fpr(rs1)),
                    rm,
                );
            }
            let form = match (fmt, rs2) {
                (0, 0) => Form::FcvtWS,
                (0, 1) => Form::FcvtWuS,
                (0, 2) if rv64 => Form::FcvtLS,
                (0, 3) if rv64 => Form::FcvtLuS,
                (1, 0) => Form::FcvtWD,
                (1, 1) => Form::FcvtWuD,
                (1, 2) if rv64 => Form::FcvtLD,
                (1, 3) if rv64 => Form::FcvtLuD,
                (2, 0) => Form::FcvtWH,
                (2, 1) => Form::FcvtWuH,
                (2, 2) if rv64 => Form::FcvtLH,
                (2, 3) if rv64 => Form::FcvtLuH,
                (3, 0) => Form::FcvtWQ,
                (3, 1) => Form::FcvtWuQ,
                (3, 2) if rv64 => Form::FcvtLQ,
                (3, 3) if rv64 => Form::FcvtLuQ,
                _ => return S::invalid(),
            };
            let Ok(rm) = rm_mod(f3) else {
                return S::invalid();
            };
            S::finish(profile, form, w, 4, || ops2(gpr(rd), fpr(rs1)), rm)
        }
        0x1a => {
            let form = match (fmt, rs2) {
                (0, 0) => Form::FcvtSW,
                (0, 1) => Form::FcvtSWu,
                (0, 2) if rv64 => Form::FcvtSL,
                (0, 3) if rv64 => Form::FcvtSLu,
                (1, 0) => Form::FcvtDW,
                (1, 1) => Form::FcvtDWu,
                (1, 2) if rv64 => Form::FcvtDL,
                (1, 3) if rv64 => Form::FcvtDLu,
                (2, 0) => Form::FcvtHW,
                (2, 1) => Form::FcvtHWu,
                (2, 2) if rv64 => Form::FcvtHL,
                (2, 3) if rv64 => Form::FcvtHLu,
                (3, 0) => Form::FcvtQW,
                (3, 1) => Form::FcvtQWu,
                (3, 2) if rv64 => Form::FcvtQL,
                (3, 3) if rv64 => Form::FcvtQLu,
                _ => return S::invalid(),
            };
            let Ok(rm) = rm_mod(f3) else {
                return S::invalid();
            };
            S::finish(profile, form, w, 4, || ops2(fpr(rd), gpr(rs1)), rm)
        }
        0x1c => match (f3, fmt, rs2) {
            (0, 0, 0) => S::finish(profile, Form::FmvXW, w, 4, || ops2(gpr(rd), fpr(rs1)), 0),
            (0, 1, 0) if rv64 => {
                S::finish(profile, Form::FmvXD, w, 4, || ops2(gpr(rd), fpr(rs1)), 0)
            }
            (0, 2, 0) => S::finish(profile, Form::FmvXH, w, 4, || ops2(gpr(rd), fpr(rs1)), 0),
            (0, 1, 1) if !rv64 => {
                S::finish(profile, Form::FmvhXD, w, 4, || ops2(gpr(rd), fpr(rs1)), 0)
            }
            (0, 3, 1) if rv64 => {
                S::finish(profile, Form::FmvhXQ, w, 4, || ops2(gpr(rd), fpr(rs1)), 0)
            }
            (1, 0, 0) => S::finish(profile, Form::FclassS, w, 4, || ops2(gpr(rd), fpr(rs1)), 0),
            (1, 1, 0) => S::finish(profile, Form::FclassD, w, 4, || ops2(gpr(rd), fpr(rs1)), 0),
            (1, 2, 0) => S::finish(profile, Form::FclassH, w, 4, || ops2(gpr(rd), fpr(rs1)), 0),
            (1, 3, 0) => S::finish(profile, Form::FclassQ, w, 4, || ops2(gpr(rd), fpr(rs1)), 0),
            _ => S::invalid(),
        },
        0x1e => match (f3, fmt, rs2) {
            (0, 0, 0) => S::finish(profile, Form::FmvWX, w, 4, || ops2(fpr(rd), gpr(rs1)), 0),
            (0, 1, 0) if rv64 => {
                S::finish(profile, Form::FmvDX, w, 4, || ops2(fpr(rd), gpr(rs1)), 0)
            }
            (0, 2, 0) => S::finish(profile, Form::FmvHX, w, 4, || ops2(fpr(rd), gpr(rs1)), 0),
            (0, 0, 1) => S::finish(
                profile,
                Form::FliS,
                w,
                4,
                || ops2(fpr(rd), Operand::Index(rs1)),
                0,
            ),
            (0, 1, 1) => S::finish(
                profile,
                Form::FliD,
                w,
                4,
                || ops2(fpr(rd), Operand::Index(rs1)),
                0,
            ),
            (0, 2, 1) => S::finish(
                profile,
                Form::FliH,
                w,
                4,
                || ops2(fpr(rd), Operand::Index(rs1)),
                0,
            ),
            (0, 3, 1) => S::finish(
                profile,
                Form::FliQ,
                w,
                4,
                || ops2(fpr(rd), Operand::Index(rs1)),
                0,
            ),
            _ => S::invalid(),
        },
        _ => S::invalid(),
    }
}

/// Populate a full [`Instruction`] record from a [`Decoded`] result.
pub(crate) fn populate<'a>(
    profile: Profile,
    ip: u64,
    bytes: &'a [u8],
    dec: Decoded,
) -> Instruction<'a> {
    let mut inst = Instruction::new(profile, ip, bytes, dec.form as u32, dec.form.mnemonic());
    inst.advance = dec.len as u64;
    inst.operands = dec.operands;
    inst.modifiers = dec.modifiers;
    inst.flow = dec.flow;
    inst.available = dec.available;
    #[cfg(feature = "info")]
    {
        let (reads, writes) = crate::info::operand_rw_masks(dec.form);
        inst.effects.reads = reads;
        inst.effects.writes = writes;
    }
    inst
}

// --- Encoder helpers ---

#[cfg(feature = "encode")]
fn req_gpr(op: Operand<'_>) -> Result<u32> {
    match op {
        Operand::Reg(r @ 0..=31) => Ok(r as u32),
        _ => Err(Error::Operand),
    }
}

#[cfg(feature = "encode")]
fn req_fpr(op: Operand<'_>) -> Result<u32> {
    match op {
        Operand::Reg(r @ 32..=63) => Ok((r - REG_F0) as u32),
        _ => Err(Error::Operand),
    }
}

#[cfg(feature = "encode")]
fn req_creg(op: Operand<'_>) -> Result<u32> {
    let r = req_gpr(op)?;
    if (8..=15).contains(&r) {
        Ok(r - 8)
    } else {
        Err(Error::Operand)
    }
}

#[cfg(feature = "encode")]
fn req_cfreg(op: Operand<'_>) -> Result<u32> {
    let r = req_fpr(op)?;
    if (8..=15).contains(&r) {
        Ok(r - 8)
    } else {
        Err(Error::Operand)
    }
}

#[cfg(feature = "encode")]
fn req_none(ops: &[Operand<'_>]) -> Result<()> {
    if ops.iter().all(|o| *o == Operand::None) {
        Ok(())
    } else {
        Err(Error::Operand)
    }
}

#[cfg(feature = "encode")]
fn req_signed(op: Operand<'_>, bits: u32) -> Result<u32> {
    let Operand::Signed(v) = op else {
        return Err(Error::Operand);
    };
    let min = -(1i64 << (bits - 1));
    let max = (1i64 << (bits - 1)) - 1;
    if v < min || v > max {
        return Err(Error::Range);
    }
    Ok((v as u32) & ((1u32 << bits) - 1))
}

#[cfg(feature = "encode")]
fn req_imm(op: Operand<'_>, max: u64) -> Result<u32> {
    let Operand::Imm(v) = op else {
        return Err(Error::Operand);
    };
    if v > max {
        return Err(Error::Range);
    }
    Ok(v as u32)
}

#[cfg(feature = "encode")]
fn req_csr(op: Operand<'_>) -> Result<u32> {
    match op {
        Operand::Index(v @ 0..=0xfff) => Ok(v),
        Operand::Index(_) => Err(Error::Range),
        _ => Err(Error::Operand),
    }
}

#[cfg(feature = "encode")]
fn req_mem(op: Operand<'_>, width: u16) -> Result<(u32, i64)> {
    let Operand::Mem(m) = op else {
        return Err(Error::Operand);
    };
    if m.index != 0 || m.scale != 0 || m.target.is_some() || m.base > 31 {
        return Err(Error::Operand);
    }
    if m.width != 0 && m.width != width {
        return Err(Error::Operand);
    }
    Ok((m.base as u32, m.displacement))
}

#[cfg(feature = "encode")]
fn req_rm(modifiers: u64) -> Result<u32> {
    let rm = if modifiers & MOD_RM_PRESENT != 0 {
        ((modifiers & MOD_RM_MASK) >> MOD_RM_SHIFT) as u32
    } else {
        7 // dynamic rounding mode default
    };
    if matches!(rm, 0..=4 | 7) {
        Ok(rm)
    } else {
        Err(Error::Operand)
    }
}

#[cfg(feature = "encode")]
fn req_aqrl(modifiers: u64) -> u32 {
    let mut bits = 0u32;
    if modifiers & MOD_AQ != 0 {
        bits |= 1 << 26;
    }
    if modifiers & MOD_RL != 0 {
        bits |= 1 << 25;
    }
    bits
}

#[cfg(feature = "encode")]
fn req_target_off(profile: Profile, ip: u64, op: Operand<'_>, bits: u32) -> Result<i64> {
    let Operand::Target(target) = op else {
        return Err(Error::Operand);
    };
    let off = if profile.mode == 32 {
        (target as i32).wrapping_sub(ip as i32) as i64
    } else {
        target.wrapping_sub(ip) as i64
    };
    if off & 1 != 0 {
        return Err(Error::Alignment);
    }
    let min = -(1i64 << (bits - 1));
    let max = (1i64 << (bits - 1)) - 2;
    if off < min || off > max {
        return Err(Error::Range);
    }
    Ok(off)
}

#[cfg(feature = "encode")]
const fn enc_r(opcode: u32, f7: u32, f3: u32, rd: u32, rs1: u32, rs2: u32) -> u32 {
    (f7 << 25) | (rs2 << 20) | (rs1 << 15) | (f3 << 12) | (rd << 7) | opcode
}

#[cfg(feature = "encode")]
const fn enc_i(opcode: u32, f3: u32, rd: u32, rs1: u32, imm12: u32) -> u32 {
    ((imm12 & 0xfff) << 20) | (rs1 << 15) | (f3 << 12) | (rd << 7) | opcode
}

#[cfg(feature = "encode")]
const fn enc_s(opcode: u32, f3: u32, rs1: u32, rs2: u32, imm12: u32) -> u32 {
    (((imm12 >> 5) & 0x7f) << 25)
        | (rs2 << 20)
        | (rs1 << 15)
        | (f3 << 12)
        | ((imm12 & 0x1f) << 7)
        | opcode
}

#[cfg(feature = "encode")]
const fn enc_b(f3: u32, rs1: u32, rs2: u32, off: i64) -> u32 {
    let u = off as u32;
    (((u >> 12) & 1) << 31)
        | (((u >> 5) & 0x3f) << 25)
        | (rs2 << 20)
        | (rs1 << 15)
        | (f3 << 12)
        | (((u >> 1) & 0xf) << 8)
        | (((u >> 11) & 1) << 7)
        | 0x63
}

#[cfg(feature = "encode")]
const fn enc_j(rd: u32, off: i64) -> u32 {
    let u = off as u32;
    (((u >> 20) & 1) << 31)
        | (((u >> 1) & 0x3ff) << 21)
        | (((u >> 11) & 1) << 20)
        | (((u >> 12) & 0xff) << 12)
        | (rd << 7)
        | 0x6f
}

#[cfg(feature = "encode")]
const fn enc_cj(f3: u32, off: i64) -> u32 {
    let u = off as u32;
    (f3 << 13)
        | (((u >> 11) & 1) << 12)
        | (((u >> 4) & 1) << 11)
        | (((u >> 8) & 3) << 9)
        | (((u >> 10) & 1) << 8)
        | (((u >> 6) & 1) << 7)
        | (((u >> 7) & 1) << 6)
        | (((u >> 1) & 7) << 3)
        | (((u >> 5) & 1) << 2)
        | 1
}

#[cfg(feature = "encode")]
const fn enc_cb(f3: u32, rs1_p: u32, off: i64) -> u32 {
    let u = off as u32;
    (f3 << 13)
        | (((u >> 8) & 1) << 12)
        | (((u >> 3) & 3) << 10)
        | (rs1_p << 7)
        | (((u >> 6) & 3) << 5)
        | (((u >> 1) & 3) << 3)
        | (((u >> 5) & 1) << 2)
        | 1
}

/// Encode `inst` placed at `ip` into `(word, byte_len)`.
#[cfg(feature = "encode")]
pub(crate) fn encode_word(inst: &Instruction<'_>, ip: u64) -> Result<(u32, usize)> {
    let p = inst.profile;
    crate::check_profile(p)?;
    let form = Form::from_code(inst.code).ok_or(Error::Invalid)?;
    if !form.mode_req().allows(p.mode) {
        return Err(Error::Profile);
    }
    if p.options & opt::STRICT != 0 && !form.available_on(p) {
        return Err(Error::Profile);
    }
    let m = inst.modifiers;
    let allowed_mods =
        MOD_AQ | MOD_RL | MOD_RM_PRESENT | MOD_RM_MASK | MOD_COMPRESSED | MOD_FENCE_FM_MASK;
    if m & !allowed_mods != 0 {
        return Err(Error::Operand);
    }
    let o = &inst.operands;
    let rv64 = p.mode == 64;
    let max_shamt = if rv64 { 63 } else { 31 };

    let w = match form {
        // U-type
        Form::Lui | Form::Auipc => {
            req_none(&o[2..])?;
            let rd = req_gpr(o[0])?;
            let imm20 = req_imm(o[1], 0xfffff)?;
            (imm20 << 12) | (rd << 7) | if form == Form::Lui { 0x37 } else { 0x17 }
        }
        // J-type
        Form::Jal => {
            req_none(&o[2..])?;
            let rd = req_gpr(o[0])?;
            let off = req_target_off(p, ip, o[1], 21)?;
            enc_j(rd, off)
        }
        // JALR
        Form::Jalr => {
            req_none(&o[3..])?;
            let rd = req_gpr(o[0])?;
            let rs1 = req_gpr(o[1])?;
            let imm = req_signed(o[2], 12)?;
            enc_i(0x67, 0, rd, rs1, imm)
        }
        // Branches
        Form::Beq | Form::Bne | Form::Blt | Form::Bge | Form::Bltu | Form::Bgeu => {
            req_none(&o[3..])?;
            let rs1 = req_gpr(o[0])?;
            let rs2 = req_gpr(o[1])?;
            let off = req_target_off(p, ip, o[2], 13)?;
            let f3 = match form {
                Form::Beq => 0,
                Form::Bne => 1,
                Form::Blt => 4,
                Form::Bge => 5,
                Form::Bltu => 6,
                _ => 7,
            };
            enc_b(f3, rs1, rs2, off)
        }
        // Loads
        Form::Lb | Form::Lh | Form::Lw | Form::Ld | Form::Lbu | Form::Lhu | Form::Lwu => {
            req_none(&o[2..])?;
            let (f3, bits) = match form {
                Form::Lb => (0, 8),
                Form::Lh => (1, 16),
                Form::Lw => (2, 32),
                Form::Ld => (3, 64),
                Form::Lbu => (4, 8),
                Form::Lhu => (5, 16),
                _ => (6, 32),
            };
            let rd = req_gpr(o[0])?;
            let (base, disp) = req_mem(o[1], bits)?;
            enc_i(0x03, f3, rd, base, req_signed(Operand::Signed(disp), 12)?)
        }
        // Stores
        Form::Sb | Form::Sh | Form::Sw | Form::Sd => {
            req_none(&o[2..])?;
            let (f3, bits) = match form {
                Form::Sb => (0, 8),
                Form::Sh => (1, 16),
                Form::Sw => (2, 32),
                _ => (3, 64),
            };
            let rs2 = req_gpr(o[0])?;
            let (base, disp) = req_mem(o[1], bits)?;
            enc_s(0x23, f3, base, rs2, req_signed(Operand::Signed(disp), 12)?)
        }
        // FP Loads/Stores
        Form::Flh | Form::Flw | Form::Fld | Form::Flq => {
            req_none(&o[2..])?;
            let (f3, bits) = match form {
                Form::Flh => (1, 16),
                Form::Flw => (2, 32),
                Form::Fld => (3, 64),
                _ => (4, 128),
            };
            let rd = req_fpr(o[0])?;
            let (base, disp) = req_mem(o[1], bits)?;
            enc_i(0x07, f3, rd, base, req_signed(Operand::Signed(disp), 12)?)
        }
        Form::Fsh | Form::Fsw | Form::Fsd | Form::Fsq => {
            req_none(&o[2..])?;
            let (f3, bits) = match form {
                Form::Fsh => (1, 16),
                Form::Fsw => (2, 32),
                Form::Fsd => (3, 64),
                _ => (4, 128),
            };
            let rs2 = req_fpr(o[0])?;
            let (base, disp) = req_mem(o[1], bits)?;
            enc_s(0x27, f3, base, rs2, req_signed(Operand::Signed(disp), 12)?)
        }
        // OP-IMM arithmetic
        Form::Addi | Form::Slti | Form::Sltiu | Form::Xori | Form::Ori | Form::Andi => {
            req_none(&o[3..])?;
            let f3 = match form {
                Form::Addi => 0,
                Form::Slti => 2,
                Form::Sltiu => 3,
                Form::Xori => 4,
                Form::Ori => 6,
                _ => 7,
            };
            enc_i(
                0x13,
                f3,
                req_gpr(o[0])?,
                req_gpr(o[1])?,
                req_signed(o[2], 12)?,
            )
        }
        Form::Addiw => {
            req_none(&o[3..])?;
            enc_i(
                0x1b,
                0,
                req_gpr(o[0])?,
                req_gpr(o[1])?,
                req_signed(o[2], 12)?,
            )
        }
        // OP-IMM shifts & Zbs immediate
        Form::Slli
        | Form::Srli
        | Form::Srai
        | Form::Bclri
        | Form::Bexti
        | Form::Binvi
        | Form::Bseti
        | Form::Rori => {
            req_none(&o[3..])?;
            let sh = req_imm(o[2], max_shamt)?;
            let (f6, f3) = match form {
                Form::Slli => (0x00, 1),
                Form::Srli => (0x00, 5),
                Form::Srai => (0x10, 5),
                Form::Bseti => (0x0a, 1),
                Form::Bclri => (0x12, 1),
                Form::Binvi => (0x1a, 1),
                Form::Bexti => (0x12, 5),
                _ => (0x18, 5),
            };
            (f6 << 26)
                | (sh << 20)
                | (req_gpr(o[1])? << 15)
                | (f3 << 12)
                | (req_gpr(o[0])? << 7)
                | 0x13
        }
        Form::Slliw | Form::Srliw | Form::Sraiw | Form::Roriw => {
            req_none(&o[3..])?;
            let sh = req_imm(o[2], 31)?;
            let (f7, f3) = match form {
                Form::Slliw => (0x00, 1),
                Form::Srliw => (0x00, 5),
                Form::Sraiw => (0x20, 5),
                _ => (0x30, 5),
            };
            enc_r(0x1b, f7, f3, req_gpr(o[0])?, req_gpr(o[1])?, sh)
        }
        Form::SlliUw => {
            req_none(&o[3..])?;
            let sh = req_imm(o[2], 63)?;
            (0x02 << 26)
                | (sh << 20)
                | (req_gpr(o[1])? << 15)
                | (1 << 12)
                | (req_gpr(o[0])? << 7)
                | 0x1b
        }
        // Unary OP-IMM / OP-IMM-32
        Form::Clz
        | Form::Ctz
        | Form::Cpop
        | Form::SextB
        | Form::SextH
        | Form::OrcB
        | Form::Brev8
        | Form::Rev8_32
        | Form::Rev8_64
        | Form::Zip
        | Form::Unzip
        | Form::Sha256sum0
        | Form::Sha256sum1
        | Form::Sha256sig0
        | Form::Sha256sig1
        | Form::Sha512sum0
        | Form::Sha512sum1
        | Form::Sha512sig0
        | Form::Sha512sig1
        | Form::Sm3p0
        | Form::Sm3p1
        | Form::Aes64im => {
            req_none(&o[2..])?;
            let (f7, f3, rs2) = match form {
                Form::Clz => (0x30, 1, 0),
                Form::Ctz => (0x30, 1, 1),
                Form::Cpop => (0x30, 1, 2),
                Form::SextB => (0x30, 1, 4),
                Form::SextH => (0x30, 1, 5),
                Form::OrcB => (0x14, 5, 0x07),
                Form::Brev8 => (0x34, 5, 0x07),
                Form::Rev8_32 => (0x34, 5, 0x18),
                Form::Rev8_64 => (0x35, 5, 0x18),
                Form::Zip => (0x04, 1, 0x0f),
                Form::Unzip => (0x04, 5, 0x0f),
                Form::Sha256sum0 => (0x08, 1, 0),
                Form::Sha256sum1 => (0x08, 1, 1),
                Form::Sha256sig0 => (0x08, 1, 2),
                Form::Sha256sig1 => (0x08, 1, 3),
                Form::Sha512sum0 => (0x08, 1, 4),
                Form::Sha512sum1 => (0x08, 1, 5),
                Form::Sha512sig0 => (0x08, 1, 6),
                Form::Sha512sig1 => (0x08, 1, 7),
                Form::Sm3p0 => (0x08, 1, 8),
                Form::Sm3p1 => (0x08, 1, 9),
                _ => (0x18, 1, 0),
            };
            enc_r(0x13, f7, f3, req_gpr(o[0])?, req_gpr(o[1])?, rs2)
        }
        Form::Clzw | Form::Ctzw | Form::Cpopw => {
            req_none(&o[2..])?;
            let rs2 = match form {
                Form::Clzw => 0,
                Form::Ctzw => 1,
                _ => 2,
            };
            enc_r(0x1b, 0x30, 1, req_gpr(o[0])?, req_gpr(o[1])?, rs2)
        }
        Form::Aes64ks1i => {
            req_none(&o[3..])?;
            let rnum = req_imm(o[2], 10)?;
            enc_r(0x13, 0x18, 1, req_gpr(o[0])?, req_gpr(o[1])?, 0x10 | rnum)
        }
        Form::ZextH32 => {
            req_none(&o[2..])?;
            enc_r(0x33, 0x04, 4, req_gpr(o[0])?, req_gpr(o[1])?, 0)
        }
        Form::ZextH64 => {
            req_none(&o[2..])?;
            enc_r(0x3b, 0x04, 4, req_gpr(o[0])?, req_gpr(o[1])?, 0)
        }
        // R-type OP
        Form::Add
        | Form::Sub
        | Form::Sll
        | Form::Slt
        | Form::Sltu
        | Form::Xor
        | Form::Srl
        | Form::Sra
        | Form::Or
        | Form::And
        | Form::Andn
        | Form::Orn
        | Form::Xnor
        | Form::Mul
        | Form::Mulh
        | Form::Mulhsu
        | Form::Mulhu
        | Form::Div
        | Form::Divu
        | Form::Rem
        | Form::Remu
        | Form::Pack
        | Form::Packh
        | Form::Clmul
        | Form::Clmulr
        | Form::Clmulh
        | Form::Min
        | Form::Minu
        | Form::Max
        | Form::Maxu
        | Form::CzeroEqz
        | Form::CzeroNez
        | Form::Sh1add
        | Form::Sh2add
        | Form::Sh3add
        | Form::Bset
        | Form::Bclr
        | Form::Bext
        | Form::Binv
        | Form::Xperm4
        | Form::Xperm8
        | Form::Rol
        | Form::Ror
        | Form::Aes64es
        | Form::Aes64esm
        | Form::Aes64ds
        | Form::Aes64dsm
        | Form::Aes64ks2
        | Form::Sha512sum0r
        | Form::Sha512sum1r
        | Form::Sha512sig0l
        | Form::Sha512sig1l
        | Form::Sha512sig0h
        | Form::Sha512sig1h => {
            req_none(&o[3..])?;
            let (f7, f3) = match form {
                Form::Add => (0x00, 0),
                Form::Sub => (0x20, 0),
                Form::Sll => (0x00, 1),
                Form::Slt => (0x00, 2),
                Form::Sltu => (0x00, 3),
                Form::Xor => (0x00, 4),
                Form::Srl => (0x00, 5),
                Form::Sra => (0x20, 5),
                Form::Or => (0x00, 6),
                Form::And => (0x00, 7),
                Form::Xnor => (0x20, 4),
                Form::Orn => (0x20, 6),
                Form::Andn => (0x20, 7),
                Form::Mul => (0x01, 0),
                Form::Mulh => (0x01, 1),
                Form::Mulhsu => (0x01, 2),
                Form::Mulhu => (0x01, 3),
                Form::Div => (0x01, 4),
                Form::Divu => (0x01, 5),
                Form::Rem => (0x01, 6),
                Form::Remu => (0x01, 7),
                Form::Pack => (0x04, 4),
                Form::Packh => (0x04, 7),
                Form::Clmul => (0x05, 1),
                Form::Clmulr => (0x05, 2),
                Form::Clmulh => (0x05, 3),
                Form::Min => (0x05, 4),
                Form::Minu => (0x05, 5),
                Form::Max => (0x05, 6),
                Form::Maxu => (0x05, 7),
                Form::CzeroEqz => (0x07, 5),
                Form::CzeroNez => (0x07, 7),
                Form::Sh1add => (0x10, 2),
                Form::Sh2add => (0x10, 4),
                Form::Sh3add => (0x10, 6),
                Form::Bset => (0x14, 1),
                Form::Xperm4 => (0x14, 2),
                Form::Xperm8 => (0x14, 4),
                Form::Bclr => (0x24, 1),
                Form::Bext => (0x24, 5),
                Form::Binv => (0x34, 1),
                Form::Rol => (0x30, 1),
                Form::Ror => (0x30, 5),
                Form::Aes64es => (0x19, 0),
                Form::Aes64esm => (0x1b, 0),
                Form::Aes64ds => (0x1d, 0),
                Form::Aes64dsm => (0x1f, 0),
                Form::Aes64ks2 => (0x3f, 0),
                Form::Sha512sum0r => (0x28, 0),
                Form::Sha512sum1r => (0x29, 0),
                Form::Sha512sig0l => (0x2a, 0),
                Form::Sha512sig1l => (0x2b, 0),
                Form::Sha512sig0h => (0x2e, 0),
                _ => (0x2f, 0),
            };
            enc_r(0x33, f7, f3, req_gpr(o[0])?, req_gpr(o[1])?, req_gpr(o[2])?)
        }
        // 4-operand byte-select crypto
        Form::Aes32esi
        | Form::Aes32esmi
        | Form::Aes32dsi
        | Form::Aes32dsmi
        | Form::Sm4ed
        | Form::Sm4ks => {
            req_none(&o[4..])?;
            let bs = req_imm(o[3], 3)?;
            let lo = match form {
                Form::Aes32esi => 0x11,
                Form::Aes32esmi => 0x13,
                Form::Aes32dsi => 0x15,
                Form::Aes32dsmi => 0x17,
                Form::Sm4ed => 0x18,
                _ => 0x1a,
            };
            enc_r(
                0x33,
                (bs << 5) | lo,
                0,
                req_gpr(o[0])?,
                req_gpr(o[1])?,
                req_gpr(o[2])?,
            )
        }
        // R-type OP-32
        Form::Addw
        | Form::Subw
        | Form::Sllw
        | Form::Srlw
        | Form::Sraw
        | Form::Mulw
        | Form::Divw
        | Form::Divuw
        | Form::Remw
        | Form::Remuw
        | Form::AddUw
        | Form::Packw
        | Form::Sh1addUw
        | Form::Sh2addUw
        | Form::Sh3addUw
        | Form::Rolw
        | Form::Rorw => {
            req_none(&o[3..])?;
            let (f7, f3) = match form {
                Form::Addw => (0x00, 0),
                Form::Subw => (0x20, 0),
                Form::Sllw => (0x00, 1),
                Form::Srlw => (0x00, 5),
                Form::Sraw => (0x20, 5),
                Form::Mulw => (0x01, 0),
                Form::Divw => (0x01, 4),
                Form::Divuw => (0x01, 5),
                Form::Remw => (0x01, 6),
                Form::Remuw => (0x01, 7),
                Form::AddUw => (0x04, 0),
                Form::Packw => (0x04, 4),
                Form::Sh1addUw => (0x10, 2),
                Form::Sh2addUw => (0x10, 4),
                Form::Sh3addUw => (0x10, 6),
                Form::Rolw => (0x30, 1),
                _ => (0x30, 5),
            };
            enc_r(0x3b, f7, f3, req_gpr(o[0])?, req_gpr(o[1])?, req_gpr(o[2])?)
        }
        // Fences & system
        Form::Fence => {
            req_none(&o[2..])?;
            let fm = ((m & MOD_FENCE_FM_MASK) >> MOD_FENCE_FM_SHIFT) as u32;
            let pred = req_imm(o[0], 0xf)?;
            let succ = req_imm(o[1], 0xf)?;
            (fm << 28) | (pred << 24) | (succ << 20) | 0x0f
        }
        Form::FenceTso => {
            req_none(o)?;
            0x8330_000f
        }
        Form::FenceI => {
            req_none(o)?;
            0x0000_100f
        }
        Form::Ecall => {
            req_none(o)?;
            0x0000_0073
        }
        Form::Ebreak => {
            req_none(o)?;
            0x0010_0073
        }
        Form::Uret => {
            req_none(o)?;
            0x0020_0073
        }
        Form::Sret => {
            req_none(o)?;
            0x1020_0073
        }
        Form::Mret => {
            req_none(o)?;
            0x3020_0073
        }
        Form::Dret => {
            req_none(o)?;
            0x7b20_0073
        }
        Form::Wfi => {
            req_none(o)?;
            0x1050_0073
        }
        Form::WrsNto => {
            req_none(o)?;
            0x00d0_0073
        }
        Form::WrsSto => {
            req_none(o)?;
            0x01d0_0073
        }
        Form::SfenceWInval => {
            req_none(o)?;
            0x0c00_0073
        }
        Form::SfenceInvalIr => {
            req_none(o)?;
            0x0c10_0073
        }
        Form::SfenceVma => {
            req_none(&o[2..])?;
            enc_r(0x73, 0x09, 0, 0, req_gpr(o[0])?, req_gpr(o[1])?)
        }
        Form::SinvalVma => {
            req_none(&o[2..])?;
            enc_r(0x73, 0x0b, 0, 0, req_gpr(o[0])?, req_gpr(o[1])?)
        }
        // CSR
        Form::Csrrw | Form::Csrrs | Form::Csrrc => {
            req_none(&o[3..])?;
            let f3 = match form {
                Form::Csrrw => 1,
                Form::Csrrs => 2,
                _ => 3,
            };
            enc_i(0x73, f3, req_gpr(o[0])?, req_gpr(o[2])?, req_csr(o[1])?)
        }
        Form::Csrrwi | Form::Csrrsi | Form::Csrrci => {
            req_none(&o[3..])?;
            let f3 = match form {
                Form::Csrrwi => 5,
                Form::Csrrsi => 6,
                _ => 7,
            };
            enc_i(0x73, f3, req_gpr(o[0])?, req_imm(o[2], 31)?, req_csr(o[1])?)
        }
        // Atomics
        Form::LrW | Form::LrD => {
            req_none(&o[2..])?;
            let (f3, bits) = if form == Form::LrW { (2, 32) } else { (3, 64) };
            let rd = req_gpr(o[0])?;
            let (base, disp) = req_mem(o[1], bits)?;
            if disp != 0 {
                return Err(Error::Operand);
            }
            (0x02 << 27) | req_aqrl(m) | (base << 15) | (f3 << 12) | (rd << 7) | 0x2f
        }
        Form::ScW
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
            req_none(&o[3..])?;
            let (f5, f3, bits) = match form {
                Form::ScW => (0x03, 2, 32),
                Form::AmoswapW => (0x01, 2, 32),
                Form::AmoaddW => (0x00, 2, 32),
                Form::AmoxorW => (0x04, 2, 32),
                Form::AmoandW => (0x0c, 2, 32),
                Form::AmoorW => (0x08, 2, 32),
                Form::AmominW => (0x10, 2, 32),
                Form::AmomaxW => (0x14, 2, 32),
                Form::AmominuW => (0x18, 2, 32),
                Form::AmomaxuW => (0x1c, 2, 32),
                Form::ScD => (0x03, 3, 64),
                Form::AmoswapD => (0x01, 3, 64),
                Form::AmoaddD => (0x00, 3, 64),
                Form::AmoxorD => (0x04, 3, 64),
                Form::AmoandD => (0x0c, 3, 64),
                Form::AmoorD => (0x08, 3, 64),
                Form::AmominD => (0x10, 3, 64),
                Form::AmomaxD => (0x14, 3, 64),
                Form::AmominuD => (0x18, 3, 64),
                _ => (0x1c, 3, 64),
            };
            let rd = req_gpr(o[0])?;
            let rs2 = req_gpr(o[1])?;
            let (base, disp) = req_mem(o[2], bits)?;
            if disp != 0 {
                return Err(Error::Operand);
            }
            (f5 << 27) | req_aqrl(m) | (rs2 << 20) | (base << 15) | (f3 << 12) | (rd << 7) | 0x2f
        }
        // Fused multiply-add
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
            req_none(&o[4..])?;
            let (opcode, fmt) = match form {
                Form::FmaddS => (0x43, 0),
                Form::FmaddD => (0x43, 1),
                Form::FmaddH => (0x43, 2),
                Form::FmaddQ => (0x43, 3),
                Form::FmsubS => (0x47, 0),
                Form::FmsubD => (0x47, 1),
                Form::FmsubH => (0x47, 2),
                Form::FmsubQ => (0x47, 3),
                Form::FnmsubS => (0x4b, 0),
                Form::FnmsubD => (0x4b, 1),
                Form::FnmsubH => (0x4b, 2),
                Form::FnmsubQ => (0x4b, 3),
                Form::FnmaddS => (0x4f, 0),
                Form::FnmaddD => (0x4f, 1),
                Form::FnmaddH => (0x4f, 2),
                _ => (0x4f, 3),
            };
            let rm = req_rm(m)?;
            (req_fpr(o[3])? << 27)
                | (fmt << 25)
                | (req_fpr(o[2])? << 20)
                | (req_fpr(o[1])? << 15)
                | (rm << 12)
                | (req_fpr(o[0])? << 7)
                | opcode
        }
        // FP binary with rounding mode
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
            req_none(&o[3..])?;
            let (f5, fmt) = match form {
                Form::FaddS => (0x00, 0),
                Form::FaddD => (0x00, 1),
                Form::FaddH => (0x00, 2),
                Form::FaddQ => (0x00, 3),
                Form::FsubS => (0x01, 0),
                Form::FsubD => (0x01, 1),
                Form::FsubH => (0x01, 2),
                Form::FsubQ => (0x01, 3),
                Form::FmulS => (0x02, 0),
                Form::FmulD => (0x02, 1),
                Form::FmulH => (0x02, 2),
                Form::FmulQ => (0x02, 3),
                Form::FdivS => (0x03, 0),
                Form::FdivD => (0x03, 1),
                Form::FdivH => (0x03, 2),
                _ => (0x03, 3),
            };
            enc_r(
                0x53,
                (f5 << 2) | fmt,
                req_rm(m)?,
                req_fpr(o[0])?,
                req_fpr(o[1])?,
                req_fpr(o[2])?,
            )
        }
        // FP unary with rounding mode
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
            req_none(&o[2..])?;
            let (f5, fmt, rs2) = match form {
                Form::FsqrtS => (0x0b, 0, 0),
                Form::FsqrtD => (0x0b, 1, 0),
                Form::FsqrtH => (0x0b, 2, 0),
                Form::FsqrtQ => (0x0b, 3, 0),
                Form::FcvtSD => (0x08, 0, 1),
                Form::FcvtSH => (0x08, 0, 2),
                Form::FcvtSQ => (0x08, 0, 3),
                Form::FcvtDS => (0x08, 1, 0),
                Form::FcvtDH => (0x08, 1, 2),
                Form::FcvtDQ => (0x08, 1, 3),
                Form::FcvtHS => (0x08, 2, 0),
                Form::FcvtHD => (0x08, 2, 1),
                Form::FcvtHQ => (0x08, 2, 3),
                Form::FcvtQS => (0x08, 3, 0),
                Form::FcvtQD => (0x08, 3, 1),
                Form::FcvtQH => (0x08, 3, 2),
                Form::FroundS => (0x08, 0, 4),
                Form::FroundD => (0x08, 1, 4),
                Form::FroundH => (0x08, 2, 4),
                Form::FroundQ => (0x08, 3, 4),
                Form::FroundnxS => (0x08, 0, 5),
                Form::FroundnxD => (0x08, 1, 5),
                Form::FroundnxH => (0x08, 2, 5),
                _ => (0x08, 3, 5),
            };
            enc_r(
                0x53,
                (f5 << 2) | fmt,
                req_rm(m)?,
                req_fpr(o[0])?,
                req_fpr(o[1])?,
                rs2,
            )
        }
        // FP sign-inject and min/max
        Form::FsgnjS
        | Form::FsgnjnS
        | Form::FsgnjxS
        | Form::FsgnjD
        | Form::FsgnjnD
        | Form::FsgnjxD
        | Form::FsgnjH
        | Form::FsgnjnH
        | Form::FsgnjxH
        | Form::FsgnjQ
        | Form::FsgnjnQ
        | Form::FsgnjxQ
        | Form::FminS
        | Form::FmaxS
        | Form::FminmS
        | Form::FmaxmS
        | Form::FminD
        | Form::FmaxD
        | Form::FminmD
        | Form::FmaxmD
        | Form::FminH
        | Form::FmaxH
        | Form::FminmH
        | Form::FmaxmH
        | Form::FminQ
        | Form::FmaxQ
        | Form::FminmQ
        | Form::FmaxmQ => {
            req_none(&o[3..])?;
            let (f5, fmt, f3) = match form {
                Form::FsgnjS => (0x04, 0, 0),
                Form::FsgnjnS => (0x04, 0, 1),
                Form::FsgnjxS => (0x04, 0, 2),
                Form::FsgnjD => (0x04, 1, 0),
                Form::FsgnjnD => (0x04, 1, 1),
                Form::FsgnjxD => (0x04, 1, 2),
                Form::FsgnjH => (0x04, 2, 0),
                Form::FsgnjnH => (0x04, 2, 1),
                Form::FsgnjxH => (0x04, 2, 2),
                Form::FsgnjQ => (0x04, 3, 0),
                Form::FsgnjnQ => (0x04, 3, 1),
                Form::FsgnjxQ => (0x04, 3, 2),
                Form::FminS => (0x05, 0, 0),
                Form::FmaxS => (0x05, 0, 1),
                Form::FminmS => (0x05, 0, 2),
                Form::FmaxmS => (0x05, 0, 3),
                Form::FminD => (0x05, 1, 0),
                Form::FmaxD => (0x05, 1, 1),
                Form::FminmD => (0x05, 1, 2),
                Form::FmaxmD => (0x05, 1, 3),
                Form::FminH => (0x05, 2, 0),
                Form::FmaxH => (0x05, 2, 1),
                Form::FminmH => (0x05, 2, 2),
                Form::FmaxmH => (0x05, 2, 3),
                Form::FminQ => (0x05, 3, 0),
                Form::FmaxQ => (0x05, 3, 1),
                Form::FminmQ => (0x05, 3, 2),
                _ => (0x05, 3, 3),
            };
            enc_r(
                0x53,
                (f5 << 2) | fmt,
                f3,
                req_fpr(o[0])?,
                req_fpr(o[1])?,
                req_fpr(o[2])?,
            )
        }
        // FP compares
        Form::FleS
        | Form::FltS
        | Form::FeqS
        | Form::FleqS
        | Form::FltqS
        | Form::FleD
        | Form::FltD
        | Form::FeqD
        | Form::FleqD
        | Form::FltqD
        | Form::FleH
        | Form::FltH
        | Form::FeqH
        | Form::FleqH
        | Form::FltqH
        | Form::FleQ
        | Form::FltQ
        | Form::FeqQ
        | Form::FleqQ
        | Form::FltqQ => {
            req_none(&o[3..])?;
            let (fmt, f3) = match form {
                Form::FleS => (0, 0),
                Form::FltS => (0, 1),
                Form::FeqS => (0, 2),
                Form::FleqS => (0, 4),
                Form::FltqS => (0, 5),
                Form::FleD => (1, 0),
                Form::FltD => (1, 1),
                Form::FeqD => (1, 2),
                Form::FleqD => (1, 4),
                Form::FltqD => (1, 5),
                Form::FleH => (2, 0),
                Form::FltH => (2, 1),
                Form::FeqH => (2, 2),
                Form::FleqH => (2, 4),
                Form::FltqH => (2, 5),
                Form::FleQ => (3, 0),
                Form::FltQ => (3, 1),
                Form::FeqQ => (3, 2),
                Form::FleqQ => (3, 4),
                _ => (3, 5),
            };
            enc_r(
                0x53,
                (0x14 << 2) | fmt,
                f3,
                req_gpr(o[0])?,
                req_fpr(o[1])?,
                req_fpr(o[2])?,
            )
        }
        // FP -> INT converts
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
            req_none(&o[2..])?;
            let (fmt, rs2) = match form {
                Form::FcvtWS => (0, 0),
                Form::FcvtWuS => (0, 1),
                Form::FcvtLS => (0, 2),
                Form::FcvtLuS => (0, 3),
                Form::FcvtWD => (1, 0),
                Form::FcvtWuD => (1, 1),
                Form::FcvtLD => (1, 2),
                Form::FcvtLuD => (1, 3),
                Form::FcvtWH => (2, 0),
                Form::FcvtWuH => (2, 1),
                Form::FcvtLH => (2, 2),
                Form::FcvtLuH => (2, 3),
                Form::FcvtWQ => (3, 0),
                Form::FcvtWuQ => (3, 1),
                Form::FcvtLQ => (3, 2),
                _ => (3, 3),
            };
            enc_r(
                0x53,
                (0x18 << 2) | fmt,
                req_rm(m)?,
                req_gpr(o[0])?,
                req_fpr(o[1])?,
                rs2,
            )
        }
        Form::FcvtmodWD => {
            req_none(&o[2..])?;
            let rm = req_rm(m)?;
            if rm != 1 {
                return Err(Error::Operand);
            }
            enc_r(0x53, (0x18 << 2) | 1, 1, req_gpr(o[0])?, req_fpr(o[1])?, 8)
        }
        // INT -> FP converts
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
            req_none(&o[2..])?;
            let (fmt, rs2) = match form {
                Form::FcvtSW => (0, 0),
                Form::FcvtSWu => (0, 1),
                Form::FcvtSL => (0, 2),
                Form::FcvtSLu => (0, 3),
                Form::FcvtDW => (1, 0),
                Form::FcvtDWu => (1, 1),
                Form::FcvtDL => (1, 2),
                Form::FcvtDLu => (1, 3),
                Form::FcvtHW => (2, 0),
                Form::FcvtHWu => (2, 1),
                Form::FcvtHL => (2, 2),
                Form::FcvtHLu => (2, 3),
                Form::FcvtQW => (3, 0),
                Form::FcvtQWu => (3, 1),
                Form::FcvtQL => (3, 2),
                _ => (3, 3),
            };
            enc_r(
                0x53,
                (0x1a << 2) | fmt,
                req_rm(m)?,
                req_fpr(o[0])?,
                req_gpr(o[1])?,
                rs2,
            )
        }
        // FP -> GPR moves & fclass
        Form::FmvXW
        | Form::FmvXD
        | Form::FmvXH
        | Form::FmvhXD
        | Form::FmvhXQ
        | Form::FclassS
        | Form::FclassD
        | Form::FclassH
        | Form::FclassQ => {
            req_none(&o[2..])?;
            let (fmt, rs2, f3) = match form {
                Form::FmvXW => (0, 0, 0),
                Form::FmvXD => (1, 0, 0),
                Form::FmvXH => (2, 0, 0),
                Form::FmvhXD => (1, 1, 0),
                Form::FmvhXQ => (3, 1, 0),
                Form::FclassS => (0, 0, 1),
                Form::FclassD => (1, 0, 1),
                Form::FclassH => (2, 0, 1),
                _ => (3, 0, 1),
            };
            enc_r(
                0x53,
                (0x1c << 2) | fmt,
                f3,
                req_gpr(o[0])?,
                req_fpr(o[1])?,
                rs2,
            )
        }
        // GPR -> FP moves
        Form::FmvWX | Form::FmvDX | Form::FmvHX => {
            req_none(&o[2..])?;
            let fmt = match form {
                Form::FmvWX => 0,
                Form::FmvDX => 1,
                _ => 2,
            };
            enc_r(
                0x53,
                (0x1e << 2) | fmt,
                0,
                req_fpr(o[0])?,
                req_gpr(o[1])?,
                0,
            )
        }
        Form::FmvpDX | Form::FmvpQX => {
            req_none(&o[3..])?;
            let fmt = if form == Form::FmvpDX { 1 } else { 3 };
            enc_r(
                0x53,
                (0x16 << 2) | fmt,
                0,
                req_fpr(o[0])?,
                req_gpr(o[1])?,
                req_gpr(o[2])?,
            )
        }
        Form::FliS | Form::FliD | Form::FliH | Form::FliQ => {
            req_none(&o[2..])?;
            let fmt = match form {
                Form::FliS => 0,
                Form::FliD => 1,
                Form::FliH => 2,
                _ => 3,
            };
            let Operand::Index(idx @ 0..=31) = o[1] else {
                return Err(Error::Operand);
            };
            enc_r(0x53, (0x1e << 2) | fmt, 0, req_fpr(o[0])?, idx, 1)
        }

        // --- Compressed (16-bit) ---
        Form::CAddi4spn => {
            req_none(&o[3..])?;
            let rd_p = req_creg(o[0])?;
            if req_gpr(o[1])? != REG_SP as u32 {
                return Err(Error::Operand);
            }
            let u = req_imm(o[2], 1020)?;
            if u == 0 || u & 3 != 0 {
                return Err(Error::Range);
            }
            (((u >> 4) & 3) << 11)
                | (((u >> 6) & 0xf) << 7)
                | (((u >> 2) & 1) << 6)
                | (((u >> 3) & 1) << 5)
                | (rd_p << 2)
        }
        Form::CLw | Form::CSw | Form::CFlw | Form::CFsw => {
            req_none(&o[2..])?;
            let is_fp = matches!(form, Form::CFlw | Form::CFsw);
            let f3 = match form {
                Form::CLw => 2,
                Form::CFlw => 3,
                Form::CSw => 6,
                _ => 7,
            };
            let r_p = if is_fp {
                req_cfreg(o[0])?
            } else {
                req_creg(o[0])?
            };
            let (base, disp) = req_mem(o[1], 32)?;
            if !(8..=15).contains(&base) || !(0..=124).contains(&disp) || disp & 3 != 0 {
                return Err(Error::Range);
            }
            let u = disp as u32;
            (f3 << 13)
                | (((u >> 3) & 7) << 10)
                | ((base - 8) << 7)
                | (((u >> 2) & 1) << 6)
                | (((u >> 6) & 1) << 5)
                | (r_p << 2)
        }
        Form::CLd | Form::CSd | Form::CFld | Form::CFsd => {
            req_none(&o[2..])?;
            let is_fp = matches!(form, Form::CFld | Form::CFsd);
            let f3 = match form {
                Form::CFld => 1,
                Form::CLd => 3,
                Form::CFsd => 5,
                _ => 7,
            };
            let r_p = if is_fp {
                req_cfreg(o[0])?
            } else {
                req_creg(o[0])?
            };
            let (base, disp) = req_mem(o[1], 64)?;
            if !(8..=15).contains(&base) || !(0..=248).contains(&disp) || disp & 7 != 0 {
                return Err(Error::Range);
            }
            let u = disp as u32;
            (f3 << 13)
                | (((u >> 3) & 7) << 10)
                | ((base - 8) << 7)
                | (((u >> 6) & 3) << 5)
                | (r_p << 2)
        }
        Form::CLbu | Form::CSb => {
            req_none(&o[2..])?;
            let r_p = req_creg(o[0])?;
            let (base, disp) = req_mem(o[1], 8)?;
            if !(8..=15).contains(&base) || !(0..=3).contains(&disp) {
                return Err(Error::Range);
            }
            let u = disp as u32;
            let sub = if form == Form::CLbu {
                0b100_000
            } else {
                0b100_010
            };
            (sub << 10) | ((base - 8) << 7) | ((u & 1) << 6) | (((u >> 1) & 1) << 5) | (r_p << 2)
        }
        Form::CLhu | Form::CLh | Form::CSh => {
            req_none(&o[2..])?;
            let r_p = req_creg(o[0])?;
            let (base, disp) = req_mem(o[1], 16)?;
            if !(8..=15).contains(&base) || !matches!(disp, 0 | 2) {
                return Err(Error::Range);
            }
            let u = disp as u32;
            let (sub, b6) = match form {
                Form::CLhu => (0b100_001, 0),
                Form::CLh => (0b100_001, 1),
                _ => (0b100_011, 0),
            };
            (sub << 10) | ((base - 8) << 7) | (b6 << 6) | (((u >> 1) & 1) << 5) | (r_p << 2)
        }
        Form::CNop => {
            req_none(o)?;
            0x0001
        }
        Form::CAddi => {
            req_none(&o[3..])?;
            let rd = req_gpr(o[0])?;
            if req_gpr(o[1])? != rd {
                return Err(Error::Operand);
            }
            let imm = req_signed(o[2], 6)?;
            if rd == 0 && imm == 0 {
                return Err(Error::Operand);
            }
            (((imm >> 5) & 1) << 12) | (rd << 7) | ((imm & 0x1f) << 2) | 1
        }
        Form::CAddiw => {
            req_none(&o[3..])?;
            let rd = req_gpr(o[0])?;
            if rd == 0 || req_gpr(o[1])? != rd {
                return Err(Error::Operand);
            }
            let imm = req_signed(o[2], 6)?;
            (1 << 13) | (((imm >> 5) & 1) << 12) | (rd << 7) | ((imm & 0x1f) << 2) | 1
        }
        Form::CLi => {
            req_none(&o[2..])?;
            let rd = req_gpr(o[0])?;
            let imm = req_signed(o[1], 6)?;
            (2 << 13) | (((imm >> 5) & 1) << 12) | (rd << 7) | ((imm & 0x1f) << 2) | 1
        }
        Form::CAddi16sp => {
            req_none(&o[3..])?;
            if req_gpr(o[0])? != REG_SP as u32 || req_gpr(o[1])? != REG_SP as u32 {
                return Err(Error::Operand);
            }
            let Operand::Signed(imm) = o[2] else {
                return Err(Error::Operand);
            };
            if imm == 0 || imm & 0xf != 0 || !(-512..=496).contains(&imm) {
                return Err(Error::Range);
            }
            let u = imm as u32;
            (3 << 13)
                | (((u >> 9) & 1) << 12)
                | (2 << 7)
                | (((u >> 4) & 1) << 6)
                | (((u >> 6) & 1) << 5)
                | (((u >> 7) & 3) << 3)
                | (((u >> 5) & 1) << 2)
                | 1
        }
        Form::CLui => {
            req_none(&o[2..])?;
            let rd = req_gpr(o[0])?;
            if rd == 2 {
                return Err(Error::Operand);
            }
            let imm20 = req_imm(o[1], 0xfffff)?;
            let s = sext(imm20, 20);
            if s == 0 || !(-32..=31).contains(&s) {
                return Err(Error::Range);
            }
            let u = s as u32;
            (3 << 13) | (((u >> 5) & 1) << 12) | (rd << 7) | ((u & 0x1f) << 2) | 1
        }
        Form::CSrli | Form::CSrai => {
            req_none(&o[3..])?;
            let rs1_p = req_creg(o[0])?;
            if req_creg(o[1])? != rs1_p {
                return Err(Error::Operand);
            }
            let sh = req_imm(o[2], max_shamt)?;
            let op = if form == Form::CSrli { 0 } else { 1 };
            (4 << 13) | (((sh >> 5) & 1) << 12) | (op << 10) | (rs1_p << 7) | ((sh & 0x1f) << 2) | 1
        }
        Form::CAndi => {
            req_none(&o[3..])?;
            let rs1_p = req_creg(o[0])?;
            if req_creg(o[1])? != rs1_p {
                return Err(Error::Operand);
            }
            let imm = req_signed(o[2], 6)?;
            (4 << 13)
                | (((imm >> 5) & 1) << 12)
                | (2 << 10)
                | (rs1_p << 7)
                | ((imm & 0x1f) << 2)
                | 1
        }
        Form::CSub
        | Form::CXor
        | Form::COr
        | Form::CAnd
        | Form::CSubw
        | Form::CAddw
        | Form::CMul => {
            req_none(&o[3..])?;
            let rs1_p = req_creg(o[0])?;
            if req_creg(o[1])? != rs1_p {
                return Err(Error::Operand);
            }
            let rs2_p = req_creg(o[2])?;
            let (b12, b65) = match form {
                Form::CSub => (0, 0),
                Form::CXor => (0, 1),
                Form::COr => (0, 2),
                Form::CAnd => (0, 3),
                Form::CSubw => (1, 0),
                Form::CAddw => (1, 1),
                _ => (1, 2),
            };
            (4 << 13) | (b12 << 12) | (3 << 10) | (rs1_p << 7) | (b65 << 5) | (rs2_p << 2) | 1
        }
        Form::CZextB | Form::CSextB | Form::CZextH | Form::CSextH | Form::CZextW | Form::CNot => {
            req_none(&o[2..])?;
            let rs1_p = req_creg(o[0])?;
            if req_creg(o[1])? != rs1_p {
                return Err(Error::Operand);
            }
            let sub = match form {
                Form::CZextB => 0,
                Form::CSextB => 1,
                Form::CZextH => 2,
                Form::CSextH => 3,
                Form::CZextW => 4,
                _ => 5,
            };
            (4 << 13) | (1 << 12) | (3 << 10) | (rs1_p << 7) | (3 << 5) | (sub << 2) | 1
        }
        Form::CJ => {
            req_none(&o[1..])?;
            enc_cj(5, req_target_off(p, ip, o[0], 12)?)
        }
        Form::CJal => {
            req_none(&o[1..])?;
            enc_cj(1, req_target_off(p, ip, o[0], 12)?)
        }
        Form::CBeqz | Form::CBnez => {
            req_none(&o[2..])?;
            let rs1_p = req_creg(o[0])?;
            let off = req_target_off(p, ip, o[1], 9)?;
            enc_cb(if form == Form::CBeqz { 6 } else { 7 }, rs1_p, off)
        }
        Form::CSlli => {
            req_none(&o[3..])?;
            let rd = req_gpr(o[0])?;
            if req_gpr(o[1])? != rd {
                return Err(Error::Operand);
            }
            let sh = req_imm(o[2], max_shamt)?;
            (((sh >> 5) & 1) << 12) | (rd << 7) | ((sh & 0x1f) << 2) | 2
        }
        Form::CLwsp | Form::CFlwsp => {
            req_none(&o[2..])?;
            let rd = if form == Form::CFlwsp {
                req_fpr(o[0])?
            } else {
                let r = req_gpr(o[0])?;
                if r == 0 {
                    return Err(Error::Operand);
                }
                r
            };
            let (base, disp) = req_mem(o[1], 32)?;
            if base != REG_SP as u32 || !(0..=252).contains(&disp) || disp & 3 != 0 {
                return Err(Error::Range);
            }
            let u = disp as u32;
            let f3 = if form == Form::CLwsp { 2 } else { 3 };
            (f3 << 13)
                | (((u >> 5) & 1) << 12)
                | (rd << 7)
                | (((u >> 2) & 7) << 4)
                | (((u >> 6) & 3) << 2)
                | 2
        }
        Form::CLdsp | Form::CFldsp => {
            req_none(&o[2..])?;
            let rd = if form == Form::CFldsp {
                req_fpr(o[0])?
            } else {
                let r = req_gpr(o[0])?;
                if r == 0 {
                    return Err(Error::Operand);
                }
                r
            };
            let (base, disp) = req_mem(o[1], 64)?;
            if base != REG_SP as u32 || !(0..=504).contains(&disp) || disp & 7 != 0 {
                return Err(Error::Range);
            }
            let u = disp as u32;
            let f3 = if form == Form::CFldsp { 1 } else { 3 };
            (f3 << 13)
                | (((u >> 5) & 1) << 12)
                | (rd << 7)
                | (((u >> 3) & 3) << 5)
                | (((u >> 6) & 7) << 2)
                | 2
        }
        Form::CJr => {
            req_none(&o[1..])?;
            let rs1 = req_gpr(o[0])?;
            if rs1 == 0 {
                return Err(Error::Operand);
            }
            (4 << 13) | (rs1 << 7) | 2
        }
        Form::CMv => {
            req_none(&o[2..])?;
            let rd = req_gpr(o[0])?;
            let rs2 = req_gpr(o[1])?;
            if rs2 == 0 {
                return Err(Error::Operand);
            }
            (4 << 13) | (rd << 7) | (rs2 << 2) | 2
        }
        Form::CEbreak => {
            req_none(o)?;
            0x9002
        }
        Form::CJalr => {
            req_none(&o[1..])?;
            let rs1 = req_gpr(o[0])?;
            if rs1 == 0 {
                return Err(Error::Operand);
            }
            (4 << 13) | (1 << 12) | (rs1 << 7) | 2
        }
        Form::CAdd => {
            req_none(&o[3..])?;
            let rd = req_gpr(o[0])?;
            if req_gpr(o[1])? != rd {
                return Err(Error::Operand);
            }
            let rs2 = req_gpr(o[2])?;
            if rs2 == 0 {
                return Err(Error::Operand);
            }
            (4 << 13) | (1 << 12) | (rd << 7) | (rs2 << 2) | 2
        }
        Form::CSwsp | Form::CFswsp => {
            req_none(&o[2..])?;
            let rs2 = if form == Form::CFswsp {
                req_fpr(o[0])?
            } else {
                req_gpr(o[0])?
            };
            let (base, disp) = req_mem(o[1], 32)?;
            if base != REG_SP as u32 || !(0..=252).contains(&disp) || disp & 3 != 0 {
                return Err(Error::Range);
            }
            let u = disp as u32;
            let f3 = if form == Form::CSwsp { 6 } else { 7 };
            (f3 << 13) | (((u >> 2) & 0xf) << 9) | (((u >> 6) & 3) << 7) | (rs2 << 2) | 2
        }
        Form::CSdsp | Form::CFsdsp => {
            req_none(&o[2..])?;
            let rs2 = if form == Form::CFsdsp {
                req_fpr(o[0])?
            } else {
                req_gpr(o[0])?
            };
            let (base, disp) = req_mem(o[1], 64)?;
            if base != REG_SP as u32 || !(0..=504).contains(&disp) || disp & 7 != 0 {
                return Err(Error::Range);
            }
            let u = disp as u32;
            let f3 = if form == Form::CFsdsp { 5 } else { 7 };
            (f3 << 13) | (((u >> 3) & 7) << 10) | (((u >> 6) & 7) << 7) | (rs2 << 2) | 2
        }
    };

    Ok((w, form.len()))
}
