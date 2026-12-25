//! Explicit 16-bit and 32-bit RISC-V instruction decoder and encoder.
//!
//! Uses direct bitfield extraction and reconstruction with zero generated
//! tables or external dependencies.

use crate::forms::{FLOW_TAG_JAL, FLOW_TAG_JALR, Form, entry_of, satisfied_ext_mask};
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
pub(crate) const fn target_addr(rv64: bool, ip: u64, off: i64) -> u64 {
    let addr = ip.wrapping_add_signed(off);
    if rv64 { addr } else { addr & 0xffff_ffff }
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

const SAT_STRICT: u64 = 1 << 62;
const SAT_RV64: u64 = 1 << 63;

#[inline(always)]
pub(crate) const fn pack_head_ctx(rv64: bool, sat_mask: u64, strict: bool) -> u64 {
    sat_mask | if rv64 { SAT_RV64 } else { 0 } | if strict { SAT_STRICT } else { 0 }
}

trait Sink: Copy {
    type Ret;

    fn rv64(self) -> bool;

    fn invalid() -> Self::Ret;

    fn finish(
        self,
        form: Form,
        word: u32,
        len: usize,
        ops: impl FnOnce() -> [Operand<'static>; 5],
        modifiers: u64,
    ) -> Self::Ret;
}

#[inline(always)]
fn dynamic_flow(ftag: u32, word: u32) -> u32 {
    if ftag == FLOW_TAG_JAL as u32 {
        if ((word >> 7) & 0x1f) == 0 {
            Flow::Branch as u32
        } else {
            Flow::Call as u32
        }
    } else if ftag == FLOW_TAG_JALR as u32 {
        let rd = (word >> 7) & 0x1f;
        let rs1 = (word >> 15) & 0x1f;
        let imm = word >> 20;
        if rd == 0 && rs1 == 1 && imm == 0 {
            Flow::Return as u32
        } else if rd != 0 {
            Flow::Call as u32
        } else {
            Flow::Indirect as u32
        }
    } else if ((word >> 7) & 0x1f) == 1 {
        Flow::Return as u32
    } else {
        Flow::Indirect as u32
    }
}

#[derive(Clone, Copy)]
struct WithOperands<'p>(&'p Profile);

impl Sink for WithOperands<'_> {
    type Ret = Result<Decoded>;

    #[inline(always)]
    fn rv64(self) -> bool {
        self.0.mode == 64
    }

    #[inline(always)]
    fn invalid() -> Self::Ret {
        Err(Error::Invalid)
    }

    #[inline(always)]
    fn finish(
        self,
        form: Form,
        word: u32,
        len: usize,
        ops: impl FnOnce() -> [Operand<'static>; 5],
        modifiers: u64,
    ) -> Self::Ret {
        let available = form.available_on_ref(self.0);
        if self.0.options & opt::STRICT != 0 && !available {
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
    let ctx = WithOperands(profile);
    if len == 2 {
        decode_compressed(ctx, ip, word as u16)
    } else {
        decode_32(ctx, ip, word)
    }
}

// Fast O(1) recognizer entries:
//   0            => invalid
//   bit 31 == 0  => direct hit: form | (flow_tag << 16) | (ext_req << 24)
//   bit 31 == 1  => sub-dispatch tag (SUB32_* / SUB16_*)
const SUB32_OP_IMM_1: u32 = 0x8000_0001;
const SUB32_OP_IMM_5: u32 = 0x8000_0002;
const SUB32_OP_IMM32_1: u32 = 0x8000_0003;
const SUB32_OP_IMM32_5: u32 = 0x8000_0004;
const SUB32_OP: u32 = 0x8000_0005;
const SUB32_OP32: u32 = 0x8000_0006;
const SUB32_MISC_MEM_0: u32 = 0x8000_0007;
const SUB32_MISC_MEM_1: u32 = 0x8000_0008;
const SUB32_SYSTEM_0: u32 = 0x8000_0009;
const SUB32_AMO: u32 = 0x8000_000a;
const SUB32_FMA: u32 = 0x8000_000b;
const SUB32_OP_FP: u32 = 0x8000_000c;

const SUB16_C0_0: u32 = 0x8000_0001;
const SUB16_C0_4: u32 = 0x8000_0002;
const SUB16_C1_0: u32 = 0x8000_0003;
const SUB16_C1_1_RV64: u32 = 0x8000_0004;
const SUB16_C1_3: u32 = 0x8000_0005;
const SUB16_C1_4: u32 = 0x8000_0006;
const SUB16_C2_0: u32 = 0x8000_0007;
const SUB16_C2_2: u32 = 0x8000_0008;
const SUB16_C2_3_RV64: u32 = 0x8000_0009;
const SUB16_C2_4: u32 = 0x8000_000a;

const fn make_op32_fast(rv64: bool) -> [u32; 256] {
    let mut t = [0u32; 256];
    let mut op5 = 0usize;
    while op5 < 32 {
        let opcode = (op5 << 2) | 3;
        let mut f3 = 0usize;
        while f3 < 8 {
            let idx = (op5 << 3) | f3;
            t[idx] = match opcode {
                0x37 => entry_of(Form::Lui),
                0x17 => entry_of(Form::Auipc),
                0x6f => entry_of(Form::Jal),
                0x67 => {
                    if f3 == 0 {
                        entry_of(Form::Jalr)
                    } else {
                        0
                    }
                }
                0x63 => match f3 {
                    0 => entry_of(Form::Beq),
                    1 => entry_of(Form::Bne),
                    4 => entry_of(Form::Blt),
                    5 => entry_of(Form::Bge),
                    6 => entry_of(Form::Bltu),
                    7 => entry_of(Form::Bgeu),
                    _ => 0,
                },
                0x03 => match f3 {
                    0 => entry_of(Form::Lb),
                    1 => entry_of(Form::Lh),
                    2 => entry_of(Form::Lw),
                    3 if rv64 => entry_of(Form::Ld),
                    4 => entry_of(Form::Lbu),
                    5 => entry_of(Form::Lhu),
                    6 if rv64 => entry_of(Form::Lwu),
                    _ => 0,
                },
                0x23 => match f3 {
                    0 => entry_of(Form::Sb),
                    1 => entry_of(Form::Sh),
                    2 => entry_of(Form::Sw),
                    3 if rv64 => entry_of(Form::Sd),
                    _ => 0,
                },
                0x07 => match f3 {
                    1 => entry_of(Form::Flh),
                    2 => entry_of(Form::Flw),
                    3 => entry_of(Form::Fld),
                    4 => entry_of(Form::Flq),
                    _ => 0,
                },
                0x27 => match f3 {
                    1 => entry_of(Form::Fsh),
                    2 => entry_of(Form::Fsw),
                    3 => entry_of(Form::Fsd),
                    4 => entry_of(Form::Fsq),
                    _ => 0,
                },
                0x13 => match f3 {
                    0 => entry_of(Form::Addi),
                    1 => SUB32_OP_IMM_1,
                    2 => entry_of(Form::Slti),
                    3 => entry_of(Form::Sltiu),
                    4 => entry_of(Form::Xori),
                    5 => SUB32_OP_IMM_5,
                    6 => entry_of(Form::Ori),
                    _ => entry_of(Form::Andi),
                },
                0x1b if rv64 => match f3 {
                    0 => entry_of(Form::Addiw),
                    1 => SUB32_OP_IMM32_1,
                    5 => SUB32_OP_IMM32_5,
                    _ => 0,
                },
                0x33 => SUB32_OP,
                0x3b if rv64 => SUB32_OP32,
                0x0f => match f3 {
                    0 => SUB32_MISC_MEM_0,
                    1 => SUB32_MISC_MEM_1,
                    _ => 0,
                },
                0x73 => match f3 {
                    0 => SUB32_SYSTEM_0,
                    1 => entry_of(Form::Csrrw),
                    2 => entry_of(Form::Csrrs),
                    3 => entry_of(Form::Csrrc),
                    5 => entry_of(Form::Csrrwi),
                    6 => entry_of(Form::Csrrsi),
                    7 => entry_of(Form::Csrrci),
                    _ => 0,
                },
                0x2f => match f3 {
                    2 => SUB32_AMO,
                    3 if rv64 => SUB32_AMO,
                    _ => 0,
                },
                0x43 | 0x47 | 0x4b | 0x4f => match f3 {
                    0..=4 | 7 => SUB32_FMA,
                    _ => 0,
                },
                0x53 => SUB32_OP_FP,
                _ => 0,
            };
            f3 += 1;
        }
        op5 += 1;
    }
    t
}

const OP32_FAST_RV64: [u32; 256] = make_op32_fast(true);
const OP32_FAST_RV32: [u32; 256] = make_op32_fast(false);

const fn make_c16_fast(rv64: bool) -> [u32; 24] {
    let mut t = [0u32; 24];
    // Quadrant 0
    t[0] = SUB16_C0_0;
    t[1] = entry_of(Form::CFld);
    t[2] = entry_of(Form::CLw);
    t[3] = entry_of(if rv64 { Form::CLd } else { Form::CFlw });
    t[4] = SUB16_C0_4;
    t[5] = entry_of(Form::CFsd);
    t[6] = entry_of(Form::CSw);
    t[7] = entry_of(if rv64 { Form::CSd } else { Form::CFsw });
    // Quadrant 1
    t[8] = SUB16_C1_0;
    t[9] = if rv64 {
        SUB16_C1_1_RV64
    } else {
        entry_of(Form::CJal)
    };
    t[10] = entry_of(Form::CLi);
    t[11] = SUB16_C1_3;
    t[12] = SUB16_C1_4;
    t[13] = entry_of(Form::CJ);
    t[14] = entry_of(Form::CBeqz);
    t[15] = entry_of(Form::CBnez);
    // Quadrant 2
    t[16] = SUB16_C2_0;
    t[17] = entry_of(Form::CFldsp);
    t[18] = SUB16_C2_2;
    t[19] = if rv64 {
        SUB16_C2_3_RV64
    } else {
        entry_of(Form::CFlwsp)
    };
    t[20] = SUB16_C2_4;
    t[21] = entry_of(Form::CFsdsp);
    t[22] = entry_of(Form::CSwsp);
    t[23] = entry_of(if rv64 { Form::CSdsp } else { Form::CFswsp });
    t
}

const C16_FAST_RV64: [u32; 24] = make_c16_fast(true);
const C16_FAST_RV32: [u32; 24] = make_c16_fast(false);

const fn op_basic_idx(f3: usize, tag: usize) -> usize {
    (f3 << 2) | tag
}

// Indexed by `(f3 << 2) | ((f7 >> 4) & 2) | (f7 & 1)` when `(f7 & !0x21) == 0`.
const OP_BASIC: [u32; 32] = {
    let mut t = [0u32; 32];
    t[op_basic_idx(0, 0)] = entry_of(Form::Add);
    t[op_basic_idx(0, 1)] = entry_of(Form::Mul);
    t[op_basic_idx(0, 2)] = entry_of(Form::Sub);
    t[op_basic_idx(1, 0)] = entry_of(Form::Sll);
    t[op_basic_idx(1, 1)] = entry_of(Form::Mulh);
    t[op_basic_idx(2, 0)] = entry_of(Form::Slt);
    t[op_basic_idx(2, 1)] = entry_of(Form::Mulhsu);
    t[op_basic_idx(3, 0)] = entry_of(Form::Sltu);
    t[op_basic_idx(3, 1)] = entry_of(Form::Mulhu);
    t[op_basic_idx(4, 0)] = entry_of(Form::Xor);
    t[op_basic_idx(4, 1)] = entry_of(Form::Div);
    t[op_basic_idx(4, 2)] = entry_of(Form::Xnor);
    t[op_basic_idx(5, 0)] = entry_of(Form::Srl);
    t[op_basic_idx(5, 1)] = entry_of(Form::Divu);
    t[op_basic_idx(5, 2)] = entry_of(Form::Sra);
    t[op_basic_idx(6, 0)] = entry_of(Form::Or);
    t[op_basic_idx(6, 1)] = entry_of(Form::Rem);
    t[op_basic_idx(6, 2)] = entry_of(Form::Orn);
    t[op_basic_idx(7, 0)] = entry_of(Form::And);
    t[op_basic_idx(7, 1)] = entry_of(Form::Remu);
    t[op_basic_idx(7, 2)] = entry_of(Form::Andn);
    t
};

const OP32_BASIC: [u32; 32] = {
    let mut t = [0u32; 32];
    t[op_basic_idx(0, 0)] = entry_of(Form::Addw);
    t[op_basic_idx(0, 1)] = entry_of(Form::Mulw);
    t[op_basic_idx(0, 2)] = entry_of(Form::Subw);
    t[op_basic_idx(1, 0)] = entry_of(Form::Sllw);
    t[op_basic_idx(4, 1)] = entry_of(Form::Divw);
    t[op_basic_idx(5, 0)] = entry_of(Form::Srlw);
    t[op_basic_idx(5, 1)] = entry_of(Form::Divuw);
    t[op_basic_idx(5, 2)] = entry_of(Form::Sraw);
    t[op_basic_idx(6, 1)] = entry_of(Form::Remw);
    t[op_basic_idx(7, 1)] = entry_of(Form::Remuw);
    t
};

const AMO_W: [u32; 32] = {
    // Verify `.d` variants sit at exact offset +11 from `.w` with identical ExtReq/Flow.
    assert!(entry_of(Form::LrD) == entry_of(Form::LrW) + 11);
    assert!(entry_of(Form::ScD) == entry_of(Form::ScW) + 11);
    assert!(entry_of(Form::AmoswapD) == entry_of(Form::AmoswapW) + 11);
    assert!(entry_of(Form::AmoaddD) == entry_of(Form::AmoaddW) + 11);
    assert!(entry_of(Form::AmoxorD) == entry_of(Form::AmoxorW) + 11);
    assert!(entry_of(Form::AmoandD) == entry_of(Form::AmoandW) + 11);
    assert!(entry_of(Form::AmoorD) == entry_of(Form::AmoorW) + 11);
    assert!(entry_of(Form::AmominD) == entry_of(Form::AmominW) + 11);
    assert!(entry_of(Form::AmomaxD) == entry_of(Form::AmomaxW) + 11);
    assert!(entry_of(Form::AmominuD) == entry_of(Form::AmominuW) + 11);
    assert!(entry_of(Form::AmomaxuD) == entry_of(Form::AmomaxuW) + 11);
    let mut t = [0u32; 32];
    t[0x00] = entry_of(Form::AmoaddW);
    t[0x01] = entry_of(Form::AmoswapW);
    t[0x02] = entry_of(Form::LrW);
    t[0x03] = entry_of(Form::ScW);
    t[0x04] = entry_of(Form::AmoxorW);
    t[0x08] = entry_of(Form::AmoorW);
    t[0x0c] = entry_of(Form::AmoandW);
    t[0x10] = entry_of(Form::AmominW);
    t[0x14] = entry_of(Form::AmomaxW);
    t[0x18] = entry_of(Form::AmominuW);
    t[0x1c] = entry_of(Form::AmomaxuW);
    t
};

const FMA_TABLE: [u32; 16] = [
    entry_of(Form::FmaddS),
    entry_of(Form::FmaddD),
    entry_of(Form::FmaddH),
    entry_of(Form::FmaddQ),
    entry_of(Form::FmsubS),
    entry_of(Form::FmsubD),
    entry_of(Form::FmsubH),
    entry_of(Form::FmsubQ),
    entry_of(Form::FnmsubS),
    entry_of(Form::FnmsubD),
    entry_of(Form::FnmsubH),
    entry_of(Form::FnmsubQ),
    entry_of(Form::FnmaddS),
    entry_of(Form::FnmaddD),
    entry_of(Form::FnmaddH),
    entry_of(Form::FnmaddQ),
];

const FP_ARITH: [u32; 16] = [
    entry_of(Form::FaddS),
    entry_of(Form::FaddD),
    entry_of(Form::FaddH),
    entry_of(Form::FaddQ),
    entry_of(Form::FsubS),
    entry_of(Form::FsubD),
    entry_of(Form::FsubH),
    entry_of(Form::FsubQ),
    entry_of(Form::FmulS),
    entry_of(Form::FmulD),
    entry_of(Form::FmulH),
    entry_of(Form::FmulQ),
    entry_of(Form::FdivS),
    entry_of(Form::FdivD),
    entry_of(Form::FdivH),
    entry_of(Form::FdivQ),
];

const FP_SQRT: [u32; 4] = [
    entry_of(Form::FsqrtS),
    entry_of(Form::FsqrtD),
    entry_of(Form::FsqrtH),
    entry_of(Form::FsqrtQ),
];

const FP_SGNJ: [u32; 16] = [
    entry_of(Form::FsgnjS),
    entry_of(Form::FsgnjD),
    entry_of(Form::FsgnjH),
    entry_of(Form::FsgnjQ),
    entry_of(Form::FsgnjnS),
    entry_of(Form::FsgnjnD),
    entry_of(Form::FsgnjnH),
    entry_of(Form::FsgnjnQ),
    entry_of(Form::FsgnjxS),
    entry_of(Form::FsgnjxD),
    entry_of(Form::FsgnjxH),
    entry_of(Form::FsgnjxQ),
    0,
    0,
    0,
    0,
];

const FP_MINMAX: [u32; 16] = [
    entry_of(Form::FminS),
    entry_of(Form::FminD),
    entry_of(Form::FminH),
    entry_of(Form::FminQ),
    entry_of(Form::FmaxS),
    entry_of(Form::FmaxD),
    entry_of(Form::FmaxH),
    entry_of(Form::FmaxQ),
    entry_of(Form::FminmS),
    entry_of(Form::FminmD),
    entry_of(Form::FminmH),
    entry_of(Form::FminmQ),
    entry_of(Form::FmaxmS),
    entry_of(Form::FmaxmD),
    entry_of(Form::FmaxmH),
    entry_of(Form::FmaxmQ),
];

const FP_CMP: [u32; 24] = [
    entry_of(Form::FleS),
    entry_of(Form::FleD),
    entry_of(Form::FleH),
    entry_of(Form::FleQ),
    entry_of(Form::FltS),
    entry_of(Form::FltD),
    entry_of(Form::FltH),
    entry_of(Form::FltQ),
    entry_of(Form::FeqS),
    entry_of(Form::FeqD),
    entry_of(Form::FeqH),
    entry_of(Form::FeqQ),
    0,
    0,
    0,
    0,
    entry_of(Form::FleqS),
    entry_of(Form::FleqD),
    entry_of(Form::FleqH),
    entry_of(Form::FleqQ),
    entry_of(Form::FltqS),
    entry_of(Form::FltqD),
    entry_of(Form::FltqH),
    entry_of(Form::FltqQ),
];

#[inline(always)]
fn rm_ok(f3: u32) -> bool {
    ((0x9fu32 >> f3) & 1) != 0
}

fn recognize_op_fp_entry(rv64: bool, w: u32) -> u32 {
    let f3 = (w >> 12) & 7;
    let rs2 = (w >> 20) & 31;
    let f7 = w >> 25;
    let fmt = f7 & 3;
    let f5 = f7 >> 2;
    match f5 {
        0x00..=0x03 => {
            if rm_ok(f3) {
                FP_ARITH[((f5 << 2) | fmt) as usize]
            } else {
                0
            }
        }
        0x0b if rs2 == 0 => {
            if rm_ok(f3) {
                FP_SQRT[fmt as usize]
            } else {
                0
            }
        }
        0x04 if f3 <= 3 => FP_SGNJ[((f3 << 2) | fmt) as usize],
        0x05 if f3 <= 3 => FP_MINMAX[((f3 << 2) | fmt) as usize],
        0x08 => {
            if !rm_ok(f3) {
                return 0;
            }
            match (fmt, rs2) {
                (0, 1) => entry_of(Form::FcvtSD),
                (0, 2) => entry_of(Form::FcvtSH),
                (0, 3) => entry_of(Form::FcvtSQ),
                (1, 0) => entry_of(Form::FcvtDS),
                (1, 2) => entry_of(Form::FcvtDH),
                (1, 3) => entry_of(Form::FcvtDQ),
                (2, 0) => entry_of(Form::FcvtHS),
                (2, 1) => entry_of(Form::FcvtHD),
                (2, 3) => entry_of(Form::FcvtHQ),
                (3, 0) => entry_of(Form::FcvtQS),
                (3, 1) => entry_of(Form::FcvtQD),
                (3, 2) => entry_of(Form::FcvtQH),
                (0, 4) => entry_of(Form::FroundS),
                (1, 4) => entry_of(Form::FroundD),
                (2, 4) => entry_of(Form::FroundH),
                (3, 4) => entry_of(Form::FroundQ),
                (0, 5) => entry_of(Form::FroundnxS),
                (1, 5) => entry_of(Form::FroundnxD),
                (2, 5) => entry_of(Form::FroundnxH),
                (3, 5) => entry_of(Form::FroundnxQ),
                _ => 0,
            }
        }
        0x14 if f3 <= 5 => FP_CMP[((f3 << 2) | fmt) as usize],
        0x16 if f3 == 0 => match (fmt, rv64) {
            (1, false) => entry_of(Form::FmvpDX),
            (3, true) => entry_of(Form::FmvpQX),
            _ => 0,
        },
        0x18 => {
            if fmt == 1 && rs2 == 8 && f3 == 1 {
                return entry_of(Form::FcvtmodWD);
            }
            if !rm_ok(f3) {
                return 0;
            }
            match (fmt, rs2) {
                (0, 0) => entry_of(Form::FcvtWS),
                (0, 1) => entry_of(Form::FcvtWuS),
                (0, 2) if rv64 => entry_of(Form::FcvtLS),
                (0, 3) if rv64 => entry_of(Form::FcvtLuS),
                (1, 0) => entry_of(Form::FcvtWD),
                (1, 1) => entry_of(Form::FcvtWuD),
                (1, 2) if rv64 => entry_of(Form::FcvtLD),
                (1, 3) if rv64 => entry_of(Form::FcvtLuD),
                (2, 0) => entry_of(Form::FcvtWH),
                (2, 1) => entry_of(Form::FcvtWuH),
                (2, 2) if rv64 => entry_of(Form::FcvtLH),
                (2, 3) if rv64 => entry_of(Form::FcvtLuH),
                (3, 0) => entry_of(Form::FcvtWQ),
                (3, 1) => entry_of(Form::FcvtWuQ),
                (3, 2) if rv64 => entry_of(Form::FcvtLQ),
                (3, 3) if rv64 => entry_of(Form::FcvtLuQ),
                _ => 0,
            }
        }
        0x1a => {
            if !rm_ok(f3) {
                return 0;
            }
            match (fmt, rs2) {
                (0, 0) => entry_of(Form::FcvtSW),
                (0, 1) => entry_of(Form::FcvtSWu),
                (0, 2) if rv64 => entry_of(Form::FcvtSL),
                (0, 3) if rv64 => entry_of(Form::FcvtSLu),
                (1, 0) => entry_of(Form::FcvtDW),
                (1, 1) => entry_of(Form::FcvtDWu),
                (1, 2) if rv64 => entry_of(Form::FcvtDL),
                (1, 3) if rv64 => entry_of(Form::FcvtDLu),
                (2, 0) => entry_of(Form::FcvtHW),
                (2, 1) => entry_of(Form::FcvtHWu),
                (2, 2) if rv64 => entry_of(Form::FcvtHL),
                (2, 3) if rv64 => entry_of(Form::FcvtHLu),
                (3, 0) => entry_of(Form::FcvtQW),
                (3, 1) => entry_of(Form::FcvtQWu),
                (3, 2) if rv64 => entry_of(Form::FcvtQL),
                (3, 3) if rv64 => entry_of(Form::FcvtQLu),
                _ => 0,
            }
        }
        0x1c => match (f3, fmt, rs2) {
            (0, 0, 0) => entry_of(Form::FmvXW),
            (0, 1, 0) if rv64 => entry_of(Form::FmvXD),
            (0, 2, 0) => entry_of(Form::FmvXH),
            (0, 1, 1) if !rv64 => entry_of(Form::FmvhXD),
            (0, 3, 1) if rv64 => entry_of(Form::FmvhXQ),
            (1, 0, 0) => entry_of(Form::FclassS),
            (1, 1, 0) => entry_of(Form::FclassD),
            (1, 2, 0) => entry_of(Form::FclassH),
            (1, 3, 0) => entry_of(Form::FclassQ),
            _ => 0,
        },
        0x1e => match (f3, fmt, rs2) {
            (0, 0, 0) => entry_of(Form::FmvWX),
            (0, 1, 0) if rv64 => entry_of(Form::FmvDX),
            (0, 2, 0) => entry_of(Form::FmvHX),
            (0, 0, 1) => entry_of(Form::FliS),
            (0, 1, 1) => entry_of(Form::FliD),
            (0, 2, 1) => entry_of(Form::FliH),
            (0, 3, 1) => entry_of(Form::FliQ),
            _ => 0,
        },
        _ => 0,
    }
}

fn recognize_32_sub(rv64: bool, tag: u32, w: u32) -> u32 {
    let f3 = (w >> 12) & 7;
    let rs2 = (w >> 20) & 31;
    let f7 = w >> 25;
    let f6 = w >> 26;
    match tag {
        SUB32_OP_IMM_1 => {
            let shamt = (w >> 20) & 0x3f;
            if rv64 || shamt < 32 {
                match f6 {
                    0x00 => return entry_of(Form::Slli),
                    0x0a => return entry_of(Form::Bseti),
                    0x12 => return entry_of(Form::Bclri),
                    0x1a => return entry_of(Form::Binvi),
                    _ => {}
                }
            }
            match (f7, rs2) {
                (0x30, 0) => entry_of(Form::Clz),
                (0x30, 1) => entry_of(Form::Ctz),
                (0x30, 2) => entry_of(Form::Cpop),
                (0x30, 4) => entry_of(Form::SextB),
                (0x30, 5) => entry_of(Form::SextH),
                (0x04, 0x0f) if !rv64 => entry_of(Form::Zip),
                (0x08, 0) => entry_of(Form::Sha256sum0),
                (0x08, 1) => entry_of(Form::Sha256sum1),
                (0x08, 2) => entry_of(Form::Sha256sig0),
                (0x08, 3) => entry_of(Form::Sha256sig1),
                (0x08, 4) if rv64 => entry_of(Form::Sha512sum0),
                (0x08, 5) if rv64 => entry_of(Form::Sha512sum1),
                (0x08, 6) if rv64 => entry_of(Form::Sha512sig0),
                (0x08, 7) if rv64 => entry_of(Form::Sha512sig1),
                (0x08, 8) => entry_of(Form::Sm3p0),
                (0x08, 9) => entry_of(Form::Sm3p1),
                (0x18, 0) if rv64 => entry_of(Form::Aes64im),
                (0x18, 0x10..=0x1a) if rv64 => entry_of(Form::Aes64ks1i),
                _ => 0,
            }
        }
        SUB32_OP_IMM_5 => {
            let shamt = (w >> 20) & 0x3f;
            if rv64 || shamt < 32 {
                match f6 {
                    0x00 => return entry_of(Form::Srli),
                    0x10 => return entry_of(Form::Srai),
                    0x12 => return entry_of(Form::Bexti),
                    0x18 => return entry_of(Form::Rori),
                    _ => {}
                }
            }
            match (f7, rs2) {
                (0x14, 0x07) => entry_of(Form::OrcB),
                (0x34, 0x07) => entry_of(Form::Brev8),
                (0x34, 0x18) if !rv64 => entry_of(Form::Rev8_32),
                (0x35, 0x18) if rv64 => entry_of(Form::Rev8_64),
                (0x04, 0x0f) if !rv64 => entry_of(Form::Unzip),
                _ => 0,
            }
        }
        SUB32_OP_IMM32_1 => {
            if f7 == 0x00 {
                entry_of(Form::Slliw)
            } else if f6 == 0x02 {
                entry_of(Form::SlliUw)
            } else {
                match (f7, rs2) {
                    (0x30, 0) => entry_of(Form::Clzw),
                    (0x30, 1) => entry_of(Form::Ctzw),
                    (0x30, 2) => entry_of(Form::Cpopw),
                    _ => 0,
                }
            }
        }
        SUB32_OP_IMM32_5 => match f7 {
            0x00 => entry_of(Form::Srliw),
            0x20 => entry_of(Form::Sraiw),
            0x30 => entry_of(Form::Roriw),
            _ => 0,
        },
        SUB32_OP => {
            if (f7 & !0x21) == 0 {
                return OP_BASIC[((f3 << 2) | ((f7 >> 4) & 2) | (f7 & 1)) as usize];
            }
            if f3 == 0 {
                match (f7 & 0x1f, rv64) {
                    (0x11, false) => return entry_of(Form::Aes32esi),
                    (0x13, false) => return entry_of(Form::Aes32esmi),
                    (0x15, false) => return entry_of(Form::Aes32dsi),
                    (0x17, false) => return entry_of(Form::Aes32dsmi),
                    (0x18, _) => return entry_of(Form::Sm4ed),
                    (0x1a, _) => return entry_of(Form::Sm4ks),
                    _ => {}
                }
            }
            match (f7, f3) {
                (0x04, 4) if !rv64 && rs2 == 0 => entry_of(Form::ZextH32),
                (0x04, 4) => entry_of(Form::Pack),
                (0x04, 7) => entry_of(Form::Packh),
                (0x05, 1) => entry_of(Form::Clmul),
                (0x05, 2) => entry_of(Form::Clmulr),
                (0x05, 3) => entry_of(Form::Clmulh),
                (0x05, 4) => entry_of(Form::Min),
                (0x05, 5) => entry_of(Form::Minu),
                (0x05, 6) => entry_of(Form::Max),
                (0x05, 7) => entry_of(Form::Maxu),
                (0x07, 5) => entry_of(Form::CzeroEqz),
                (0x07, 7) => entry_of(Form::CzeroNez),
                (0x10, 2) => entry_of(Form::Sh1add),
                (0x10, 4) => entry_of(Form::Sh2add),
                (0x10, 6) => entry_of(Form::Sh3add),
                (0x14, 1) => entry_of(Form::Bset),
                (0x14, 2) => entry_of(Form::Xperm4),
                (0x14, 4) => entry_of(Form::Xperm8),
                (0x24, 1) => entry_of(Form::Bclr),
                (0x24, 5) => entry_of(Form::Bext),
                (0x34, 1) => entry_of(Form::Binv),
                (0x30, 1) => entry_of(Form::Rol),
                (0x30, 5) => entry_of(Form::Ror),
                (0x19, 0) if rv64 => entry_of(Form::Aes64es),
                (0x1b, 0) if rv64 => entry_of(Form::Aes64esm),
                (0x1d, 0) if rv64 => entry_of(Form::Aes64ds),
                (0x1f, 0) if rv64 => entry_of(Form::Aes64dsm),
                (0x3f, 0) if rv64 => entry_of(Form::Aes64ks2),
                (0x28, 0) if !rv64 => entry_of(Form::Sha512sum0r),
                (0x29, 0) if !rv64 => entry_of(Form::Sha512sum1r),
                (0x2a, 0) if !rv64 => entry_of(Form::Sha512sig0l),
                (0x2b, 0) if !rv64 => entry_of(Form::Sha512sig1l),
                (0x2e, 0) if !rv64 => entry_of(Form::Sha512sig0h),
                (0x2f, 0) if !rv64 => entry_of(Form::Sha512sig1h),
                _ => 0,
            }
        }
        SUB32_OP32 => {
            if (f7 & !0x21) == 0 {
                return OP32_BASIC[((f3 << 2) | ((f7 >> 4) & 2) | (f7 & 1)) as usize];
            }
            match (f7, f3) {
                (0x04, 0) => entry_of(Form::AddUw),
                (0x04, 4) if rs2 == 0 => entry_of(Form::ZextH64),
                (0x04, 4) => entry_of(Form::Packw),
                (0x10, 2) => entry_of(Form::Sh1addUw),
                (0x10, 4) => entry_of(Form::Sh2addUw),
                (0x10, 6) => entry_of(Form::Sh3addUw),
                (0x30, 1) => entry_of(Form::Rolw),
                (0x30, 5) => entry_of(Form::Rorw),
                _ => 0,
            }
        }
        SUB32_MISC_MEM_0 => {
            if w == 0x8330_000f {
                entry_of(Form::FenceTso)
            } else {
                entry_of(Form::Fence)
            }
        }
        SUB32_MISC_MEM_1 => {
            if w == 0x0000_100f {
                entry_of(Form::FenceI)
            } else {
                0
            }
        }
        SUB32_SYSTEM_0 => match w {
            0x0000_0073 => entry_of(Form::Ecall),
            0x0010_0073 => entry_of(Form::Ebreak),
            0x0020_0073 => entry_of(Form::Uret),
            0x1020_0073 => entry_of(Form::Sret),
            0x3020_0073 => entry_of(Form::Mret),
            0x7b20_0073 => entry_of(Form::Dret),
            0x1050_0073 => entry_of(Form::Wfi),
            0x00d0_0073 => entry_of(Form::WrsNto),
            0x01d0_0073 => entry_of(Form::WrsSto),
            0x0c00_0073 => entry_of(Form::SfenceWInval),
            0x0c10_0073 => entry_of(Form::SfenceInvalIr),
            _ if (w & 0xfe00_7fff) == 0x1200_0073 => entry_of(Form::SfenceVma),
            _ if (w & 0xfe00_7fff) == 0x1600_0073 => entry_of(Form::SinvalVma),
            _ => 0,
        },
        SUB32_AMO => {
            let f5 = w >> 27;
            let entry = AMO_W[f5 as usize];
            if entry == 0 || (f5 == 0x02 && rs2 != 0) {
                0
            } else {
                entry + if f3 == 3 { 11 } else { 0 }
            }
        }
        SUB32_FMA => FMA_TABLE[((((w >> 2) & 3) << 2) | (f7 & 3)) as usize],
        _ => recognize_op_fp_entry(rv64, w),
    }
}

fn recognize_compressed_sub(rv64: bool, tag: u32, h: u16) -> u32 {
    let rd_full = (h >> 7) & 31;
    let rs2_full = (h >> 2) & 31;
    match tag {
        SUB16_C0_0 => {
            if (h & 0x1fe0) == 0 {
                0
            } else {
                entry_of(Form::CAddi4spn)
            }
        }
        SUB16_C0_4 => match (h >> 10) & 7 {
            0 => entry_of(Form::CLbu),
            1 => entry_of(if (h >> 6) & 1 == 0 {
                Form::CLhu
            } else {
                Form::CLh
            }),
            2 => entry_of(Form::CSb),
            3 if (h >> 6) & 1 == 0 => entry_of(Form::CSh),
            _ => 0,
        },
        SUB16_C1_0 => {
            if (h & 0x1ffc) == 0 {
                entry_of(Form::CNop)
            } else {
                entry_of(Form::CAddi)
            }
        }
        SUB16_C1_1_RV64 => {
            if rd_full == 0 {
                0
            } else {
                entry_of(Form::CAddiw)
            }
        }
        SUB16_C1_3 => {
            if (h & 0x107c) == 0 {
                0
            } else if rd_full == 2 {
                entry_of(Form::CAddi16sp)
            } else {
                entry_of(Form::CLui)
            }
        }
        SUB16_C1_4 => {
            let op = (h >> 10) & 3;
            match op {
                0 | 1 => {
                    if !rv64 && ((h >> 12) & 1) != 0 {
                        0
                    } else {
                        entry_of(if op == 0 { Form::CSrli } else { Form::CSrai })
                    }
                }
                2 => entry_of(Form::CAndi),
                _ => match ((h >> 12) & 1, (h >> 5) & 3) {
                    (0, 0) => entry_of(Form::CSub),
                    (0, 1) => entry_of(Form::CXor),
                    (0, 2) => entry_of(Form::COr),
                    (0, 3) => entry_of(Form::CAnd),
                    (1, 0) if rv64 => entry_of(Form::CSubw),
                    (1, 1) if rv64 => entry_of(Form::CAddw),
                    (1, 2) => entry_of(Form::CMul),
                    (1, 3) => match (h >> 2) & 7 {
                        0 => entry_of(Form::CZextB),
                        1 => entry_of(Form::CSextB),
                        2 => entry_of(Form::CZextH),
                        3 => entry_of(Form::CSextH),
                        4 if rv64 => entry_of(Form::CZextW),
                        5 => entry_of(Form::CNot),
                        _ => 0,
                    },
                    _ => 0,
                },
            }
        }
        SUB16_C2_0 => {
            if !rv64 && ((h >> 12) & 1) != 0 {
                0
            } else {
                entry_of(Form::CSlli)
            }
        }
        SUB16_C2_2 => {
            if rd_full == 0 {
                0
            } else {
                entry_of(Form::CLwsp)
            }
        }
        SUB16_C2_3_RV64 => {
            if rd_full == 0 {
                0
            } else {
                entry_of(Form::CLdsp)
            }
        }
        _ => match ((h >> 12) & 1, rd_full, rs2_full) {
            (0, 0, 0) => 0,
            (0, _, 0) => entry_of(Form::CJr),
            (0, _, _) => entry_of(Form::CMv),
            (1, 0, 0) => entry_of(Form::CEbreak),
            (1, _, 0) => entry_of(Form::CJalr),
            _ => entry_of(Form::CAdd),
        },
    }
}

/// Resolve a 32-bit RISC-V word into `0` (invalid) or `entry_of(form)`.
#[inline(always)]
pub(crate) fn recognize_32_entry(rv64: bool, w: u32) -> u32 {
    let key = (((w >> 2) & 0x1f) << 3) | ((w >> 12) & 7);
    let table = if rv64 {
        &OP32_FAST_RV64
    } else {
        &OP32_FAST_RV32
    };
    let entry = table[key as usize];
    if (entry as i32) >= 0 {
        entry
    } else {
        recognize_32_sub(rv64, entry, w)
    }
}

/// Resolve a 16-bit compressed RISC-V word into `0` (invalid) or `entry_of(form)`.
#[inline(always)]
pub(crate) fn recognize_compressed_entry(rv64: bool, h: u16) -> u32 {
    if h == 0 || h == 0xffff || (h & 3) == 3 {
        return 0;
    }
    let key = (((h & 3) as usize) << 3) | (((h >> 13) & 7) as usize);
    let table = if rv64 { &C16_FAST_RV64 } else { &C16_FAST_RV32 };
    let entry = table[key];
    if (entry as i32) >= 0 {
        entry
    } else {
        recognize_compressed_sub(rv64, entry, h)
    }
}

/// Check availability + strict mode for `entry` and return `FLAG_AVAILABLE` bit (`0` or `1 << 31`).
#[inline(always)]
pub(crate) fn finish_entry_avail(head_ctx: u64, entry: u32) -> Result<u32> {
    if entry == 0 {
        return Err(Error::Invalid);
    }
    let avail = ((head_ctx >> (entry >> 24)) & 1) as u32;
    if (((head_ctx >> 62) as u32) & 1 & (avail ^ 1)) != 0 {
        return Err(Error::Profile);
    }
    Ok(avail << 31)
}

/// Extract the [`Flow`] for a non-zero recognizer `entry` and instruction `word`.
#[inline(always)]
pub(crate) fn entry_flow(entry: u32, word: u32) -> Flow {
    let ftag = (entry >> 16) & 0xff;
    let raw = if ftag < 8 {
        ftag
    } else {
        dynamic_flow(ftag, word)
    };
    unpack_flow(raw << 16)
}

/// Validate a packed entry against `head_ctx` and materialize `(form | flow << 16 | avail << 24)`.
#[inline(always)]
pub(crate) fn finish_entry_packed(head_ctx: u64, entry: u32, word: u32) -> u32 {
    if entry == 0 {
        return ERR_INVALID;
    }
    let avail = ((head_ctx >> (entry >> 24)) & 1) as u32;
    if (((head_ctx >> 62) as u32) & 1 & (avail ^ 1)) != 0 {
        return ERR_PROFILE;
    }
    let ftag = (entry >> 16) & 0xff;
    let flow = if ftag < 8 {
        ftag
    } else {
        dynamic_flow(ftag, word)
    };
    (entry & 0xffff) | (flow << 16) | (avail << 24)
}

/// Validate a 16-bit compressed RISC-V word using a precomputed `head_ctx`.
#[inline(always)]
pub(crate) fn recognize_compressed_ctx(head_ctx: u64, h: u16) -> u32 {
    finish_entry_packed(
        head_ctx,
        recognize_compressed_entry((head_ctx & SAT_RV64) != 0, h),
        u32::from(h),
    )
}

/// Validate a 32-bit RISC-V word using a precomputed `head_ctx`.
#[inline(always)]
pub(crate) fn recognize_32_ctx(head_ctx: u64, w: u32) -> u32 {
    finish_entry_packed(
        head_ctx,
        recognize_32_entry((head_ctx & SAT_RV64) != 0, w),
        w,
    )
}

/// Validate a 16-bit or 32-bit RISC-V word using a precomputed `head_ctx`.
#[inline(always)]
pub(crate) fn recognize_word_packed_ctx(head_ctx: u64, word: u32, len: usize) -> u32 {
    if len == 2 {
        recognize_compressed_ctx(head_ctx, word as u16)
    } else {
        recognize_32_ctx(head_ctx, word)
    }
}

/// Validate a 16-bit or 32-bit RISC-V word into a packed `u32` (zero SRET):
/// bit 31 = error (`ERR_INVALID`/`ERR_UNSUPPORTED`/`ERR_PROFILE`), else
/// `(form as u32) | ((flow as u32) << 16) | ((available as u32) << 24)`.
#[inline(always)]
pub(crate) fn recognize_word_packed(profile: &Profile, word: u32, len: usize) -> u32 {
    let head_ctx = pack_head_ctx(
        profile.mode == 64,
        satisfied_ext_mask(profile),
        profile.options & opt::STRICT != 0,
    );
    recognize_word_packed_ctx(head_ctx, word, len)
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

fn decode_compressed<S: Sink>(ctx: S, ip: u64, h: u16) -> S::Ret {
    if h == 0 || h == 0xffff {
        return S::invalid();
    }
    let w = u32::from(h);
    let q = h & 3;
    let f3 = (h >> 13) & 7;
    let rv64 = ctx.rv64();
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
            ctx.finish(
                Form::CAddi4spn,
                w,
                2,
                || ops3(gpr(rd_p), Operand::Reg(REG_SP), Operand::Imm(nzuimm as u64)),
                0,
            )
        }
        (0, 1) => {
            // c.fld rd', uimm(rs1')
            ctx.finish(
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
            ctx.finish(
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
                ctx.finish(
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
                ctx.finish(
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
                0 => ctx.finish(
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
                    ctx.finish(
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
                2 => ctx.finish(
                    Form::CSb,
                    w,
                    2,
                    || {
                        let uimm_b = (((w >> 6) & 1) | (((w >> 5) & 1) << 1)) as i64;
                        ops2(gpr(rd_p), mem(rs1_p, uimm_b, 8))
                    },
                    0,
                ),
                3 if (h >> 6) & 1 == 0 => ctx.finish(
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
            ctx.finish(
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
            ctx.finish(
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
                ctx.finish(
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
                ctx.finish(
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
                ctx.finish(Form::CNop, w, 2, ops0, 0)
            } else {
                ctx.finish(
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
                ctx.finish(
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
                ctx.finish(
                    Form::CJal,
                    w,
                    2,
                    || ops1(Operand::Target(target_addr(rv64, ip, c_j_imm(w)))),
                    0,
                )
            }
        }
        (1, 2) => ctx.finish(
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
                ctx.finish(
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
                ctx.finish(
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
                    ctx.finish(
                        form,
                        w,
                        2,
                        || ops3(gpr(rs1_p), gpr(rs1_p), Operand::Imm(shamt as u64)),
                        0,
                    )
                }
                2 => ctx.finish(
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
                        (0, 0) => ctx.finish(
                            Form::CSub,
                            w,
                            2,
                            || ops3(gpr(rs1_p), gpr(rs1_p), gpr(rs2_p)),
                            0,
                        ),
                        (0, 1) => ctx.finish(
                            Form::CXor,
                            w,
                            2,
                            || ops3(gpr(rs1_p), gpr(rs1_p), gpr(rs2_p)),
                            0,
                        ),
                        (0, 2) => ctx.finish(
                            Form::COr,
                            w,
                            2,
                            || ops3(gpr(rs1_p), gpr(rs1_p), gpr(rs2_p)),
                            0,
                        ),
                        (0, 3) => ctx.finish(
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
                            ctx.finish(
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
                            ctx.finish(
                                Form::CAddw,
                                w,
                                2,
                                || ops3(gpr(rs1_p), gpr(rs1_p), gpr(rs2_p)),
                                0,
                            )
                        }
                        (1, 2) => ctx.finish(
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
                            ctx.finish(form, w, 2, || ops2(gpr(rs1_p), gpr(rs1_p)), 0)
                        }
                        _ => S::invalid(),
                    }
                }
            }
        }
        (1, 5) => ctx.finish(
            Form::CJ,
            w,
            2,
            || ops1(Operand::Target(target_addr(rv64, ip, c_j_imm(w)))),
            0,
        ),
        (1, 6 | 7) => {
            let form = if f3 == 6 { Form::CBeqz } else { Form::CBnez };
            ctx.finish(
                form,
                w,
                2,
                || {
                    ops2(
                        gpr(rs1_p),
                        Operand::Target(target_addr(rv64, ip, c_b_imm(w))),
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
            ctx.finish(
                Form::CSlli,
                w,
                2,
                || ops3(gpr(rd_full), gpr(rd_full), Operand::Imm(shamt as u64)),
                0,
            )
        }
        (2, 1) => {
            // c.fldsp rd, uimm(sp)
            ctx.finish(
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
            ctx.finish(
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
                ctx.finish(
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
                ctx.finish(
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
                (0, rs1, 0) => ctx.finish(Form::CJr, w, 2, || ops1(gpr(rs1)), 0),
                (0, rd, rs2) => ctx.finish(Form::CMv, w, 2, || ops2(gpr(rd), gpr(rs2)), 0),
                (1, 0, 0) => ctx.finish(Form::CEbreak, w, 2, ops0, 0),
                (1, rs1, 0) => ctx.finish(Form::CJalr, w, 2, || ops1(gpr(rs1)), 0),
                (1, rd, rs2) => {
                    ctx.finish(Form::CAdd, w, 2, || ops3(gpr(rd), gpr(rd), gpr(rs2)), 0)
                }
                _ => S::invalid(),
            }
        }
        (2, 5) => {
            // c.fsdsp rs2, uimm(sp)
            ctx.finish(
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
            ctx.finish(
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
                ctx.finish(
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
                ctx.finish(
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

fn decode_32<S: Sink>(ctx: S, ip: u64, w: u32) -> S::Ret {
    let opcode = w & 0x7f;
    let rd = (w >> 7) & 0x1f;
    let f3 = (w >> 12) & 7;
    let rs1 = (w >> 15) & 0x1f;
    let rs2 = (w >> 20) & 0x1f;
    let f7 = w >> 25;
    let f6 = w >> 26;
    let rv64 = ctx.rv64();

    match opcode {
        // LUI
        0x37 => ctx.finish(
            Form::Lui,
            w,
            4,
            || ops2(gpr(rd), Operand::Imm((w >> 12) as u64)),
            0,
        ),
        // AUIPC
        0x17 => ctx.finish(
            Form::Auipc,
            w,
            4,
            || ops2(gpr(rd), Operand::Imm((w >> 12) as u64)),
            0,
        ),
        // JAL
        0x6f => ctx.finish(
            Form::Jal,
            w,
            4,
            || ops2(gpr(rd), Operand::Target(target_addr(rv64, ip, imm_j(w)))),
            0,
        ),
        // JALR
        0x67 if f3 == 0 => ctx.finish(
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
            ctx.finish(
                form,
                w,
                4,
                || {
                    ops3(
                        gpr(rs1),
                        gpr(rs2),
                        Operand::Target(target_addr(rv64, ip, imm_b(w))),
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
            ctx.finish(form, w, 4, || ops2(gpr(rd), mem(rs1, imm_i(w), bits)), 0)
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
            ctx.finish(form, w, 4, || ops2(gpr(rs2), mem(rs1, imm_s(w), bits)), 0)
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
            ctx.finish(form, w, 4, || ops2(fpr(rd), mem(rs1, imm_i(w), bits)), 0)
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
            ctx.finish(form, w, 4, || ops2(fpr(rs2), mem(rs1, imm_s(w), bits)), 0)
        }
        // OP-IMM
        0x13 => decode_op_imm(ctx, w, rd, f3, rs1, rs2, f7, f6, rv64),
        // OP-IMM-32
        0x1b if rv64 => decode_op_imm32(ctx, w, rd, f3, rs1, rs2, f7, f6),
        // OP
        0x33 => decode_op(ctx, w, rd, f3, rs1, rs2, f7, rv64),
        // OP-32
        0x3b if rv64 => decode_op32(ctx, w, rd, f3, rs1, rs2, f7),
        // MISC-MEM
        0x0f => match f3 {
            0 => {
                if w == 0x8330_000f {
                    ctx.finish(Form::FenceTso, w, 4, ops0, 0)
                } else {
                    let fm = (w >> 28) & 0xf;
                    let m = (fm as u64) << MOD_FENCE_FM_SHIFT;
                    ctx.finish(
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
            1 if w == 0x0000_100f => ctx.finish(Form::FenceI, w, 4, ops0, 0),
            _ => S::invalid(),
        },
        // SYSTEM
        0x73 => match f3 {
            0 => match w {
                0x0000_0073 => ctx.finish(Form::Ecall, w, 4, ops0, 0),
                0x0010_0073 => ctx.finish(Form::Ebreak, w, 4, ops0, 0),
                0x0020_0073 => ctx.finish(Form::Uret, w, 4, ops0, 0),
                0x1020_0073 => ctx.finish(Form::Sret, w, 4, ops0, 0),
                0x3020_0073 => ctx.finish(Form::Mret, w, 4, ops0, 0),
                0x7b20_0073 => ctx.finish(Form::Dret, w, 4, ops0, 0),
                0x1050_0073 => ctx.finish(Form::Wfi, w, 4, ops0, 0),
                0x00d0_0073 => ctx.finish(Form::WrsNto, w, 4, ops0, 0),
                0x01d0_0073 => ctx.finish(Form::WrsSto, w, 4, ops0, 0),
                0x0c00_0073 => ctx.finish(Form::SfenceWInval, w, 4, ops0, 0),
                0x0c10_0073 => ctx.finish(Form::SfenceInvalIr, w, 4, ops0, 0),
                _ if (w & 0xfe00_7fff) == 0x1200_0073 => {
                    ctx.finish(Form::SfenceVma, w, 4, || ops2(gpr(rs1), gpr(rs2)), 0)
                }
                _ if (w & 0xfe00_7fff) == 0x1600_0073 => {
                    ctx.finish(Form::SinvalVma, w, 4, || ops2(gpr(rs1), gpr(rs2)), 0)
                }
                _ => S::invalid(),
            },
            1..=3 => {
                let form = match f3 {
                    1 => Form::Csrrw,
                    2 => Form::Csrrs,
                    _ => Form::Csrrc,
                };
                ctx.finish(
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
                ctx.finish(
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
                ctx.finish(form, w, 4, || ops2(gpr(rd), mem(rs1, 0, bits)), m)
            } else {
                ctx.finish(form, w, 4, || ops3(gpr(rd), gpr(rs2), mem(rs1, 0, bits)), m)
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
            ctx.finish(
                form,
                w,
                4,
                || ops4(fpr(rd), fpr(rs1), fpr(rs2), fpr(rs3)),
                rm,
            )
        }
        // OP-FP
        0x53 => decode_op_fp(ctx, w, rd, f3, rs1, rs2, f7, rv64),
        _ => S::invalid(),
    }
}

#[allow(clippy::too_many_arguments)]
fn decode_op_imm<S: Sink>(
    ctx: S,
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
        0 => ctx.finish(
            Form::Addi,
            w,
            4,
            || ops3(gpr(rd), gpr(rs1), Operand::Signed(imm_i(w))),
            0,
        ),
        2 => ctx.finish(
            Form::Slti,
            w,
            4,
            || ops3(gpr(rd), gpr(rs1), Operand::Signed(imm_i(w))),
            0,
        ),
        3 => ctx.finish(
            Form::Sltiu,
            w,
            4,
            || ops3(gpr(rd), gpr(rs1), Operand::Signed(imm_i(w))),
            0,
        ),
        4 => ctx.finish(
            Form::Xori,
            w,
            4,
            || ops3(gpr(rd), gpr(rs1), Operand::Signed(imm_i(w))),
            0,
        ),
        6 => ctx.finish(
            Form::Ori,
            w,
            4,
            || ops3(gpr(rd), gpr(rs1), Operand::Signed(imm_i(w))),
            0,
        ),
        7 => ctx.finish(
            Form::Andi,
            w,
            4,
            || ops3(gpr(rd), gpr(rs1), Operand::Signed(imm_i(w))),
            0,
        ),
        1 => {
            let shamt = (w >> 20) & 0x3f;
            match f6 {
                0x00 if rv64 || shamt < 32 => ctx.finish(
                    Form::Slli,
                    w,
                    4,
                    || ops3(gpr(rd), gpr(rs1), Operand::Imm(shamt as u64)),
                    0,
                ),
                0x0a if rv64 || shamt < 32 => ctx.finish(
                    Form::Bseti,
                    w,
                    4,
                    || ops3(gpr(rd), gpr(rs1), Operand::Imm(shamt as u64)),
                    0,
                ),
                0x12 if rv64 || shamt < 32 => ctx.finish(
                    Form::Bclri,
                    w,
                    4,
                    || ops3(gpr(rd), gpr(rs1), Operand::Imm(shamt as u64)),
                    0,
                ),
                0x1a if rv64 || shamt < 32 => ctx.finish(
                    Form::Binvi,
                    w,
                    4,
                    || ops3(gpr(rd), gpr(rs1), Operand::Imm(shamt as u64)),
                    0,
                ),
                _ => match (f7, rs2) {
                    (0x30, 0) => ctx.finish(Form::Clz, w, 4, || ops2(gpr(rd), gpr(rs1)), 0),
                    (0x30, 1) => ctx.finish(Form::Ctz, w, 4, || ops2(gpr(rd), gpr(rs1)), 0),
                    (0x30, 2) => ctx.finish(Form::Cpop, w, 4, || ops2(gpr(rd), gpr(rs1)), 0),
                    (0x30, 4) => ctx.finish(Form::SextB, w, 4, || ops2(gpr(rd), gpr(rs1)), 0),
                    (0x30, 5) => ctx.finish(Form::SextH, w, 4, || ops2(gpr(rd), gpr(rs1)), 0),
                    (0x04, 0x0f) if !rv64 => {
                        ctx.finish(Form::Zip, w, 4, || ops2(gpr(rd), gpr(rs1)), 0)
                    }
                    (0x08, 0) => ctx.finish(Form::Sha256sum0, w, 4, || ops2(gpr(rd), gpr(rs1)), 0),
                    (0x08, 1) => ctx.finish(Form::Sha256sum1, w, 4, || ops2(gpr(rd), gpr(rs1)), 0),
                    (0x08, 2) => ctx.finish(Form::Sha256sig0, w, 4, || ops2(gpr(rd), gpr(rs1)), 0),
                    (0x08, 3) => ctx.finish(Form::Sha256sig1, w, 4, || ops2(gpr(rd), gpr(rs1)), 0),
                    (0x08, 4) if rv64 => {
                        ctx.finish(Form::Sha512sum0, w, 4, || ops2(gpr(rd), gpr(rs1)), 0)
                    }
                    (0x08, 5) if rv64 => {
                        ctx.finish(Form::Sha512sum1, w, 4, || ops2(gpr(rd), gpr(rs1)), 0)
                    }
                    (0x08, 6) if rv64 => {
                        ctx.finish(Form::Sha512sig0, w, 4, || ops2(gpr(rd), gpr(rs1)), 0)
                    }
                    (0x08, 7) if rv64 => {
                        ctx.finish(Form::Sha512sig1, w, 4, || ops2(gpr(rd), gpr(rs1)), 0)
                    }
                    (0x08, 8) => ctx.finish(Form::Sm3p0, w, 4, || ops2(gpr(rd), gpr(rs1)), 0),
                    (0x08, 9) => ctx.finish(Form::Sm3p1, w, 4, || ops2(gpr(rd), gpr(rs1)), 0),
                    (0x18, 0) if rv64 => {
                        ctx.finish(Form::Aes64im, w, 4, || ops2(gpr(rd), gpr(rs1)), 0)
                    }
                    (0x18, 0x10..=0x1a) if rv64 => ctx.finish(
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
                0x00 if rv64 || shamt < 32 => ctx.finish(
                    Form::Srli,
                    w,
                    4,
                    || ops3(gpr(rd), gpr(rs1), Operand::Imm(shamt as u64)),
                    0,
                ),
                0x10 if rv64 || shamt < 32 => ctx.finish(
                    Form::Srai,
                    w,
                    4,
                    || ops3(gpr(rd), gpr(rs1), Operand::Imm(shamt as u64)),
                    0,
                ),
                0x12 if rv64 || shamt < 32 => ctx.finish(
                    Form::Bexti,
                    w,
                    4,
                    || ops3(gpr(rd), gpr(rs1), Operand::Imm(shamt as u64)),
                    0,
                ),
                0x18 if rv64 || shamt < 32 => ctx.finish(
                    Form::Rori,
                    w,
                    4,
                    || ops3(gpr(rd), gpr(rs1), Operand::Imm(shamt as u64)),
                    0,
                ),
                _ => match (f7, rs2) {
                    (0x14, 0x07) => ctx.finish(Form::OrcB, w, 4, || ops2(gpr(rd), gpr(rs1)), 0),
                    (0x34, 0x07) => ctx.finish(Form::Brev8, w, 4, || ops2(gpr(rd), gpr(rs1)), 0),
                    (0x34, 0x18) if !rv64 => {
                        ctx.finish(Form::Rev8_32, w, 4, || ops2(gpr(rd), gpr(rs1)), 0)
                    }
                    (0x35, 0x18) if rv64 => {
                        ctx.finish(Form::Rev8_64, w, 4, || ops2(gpr(rd), gpr(rs1)), 0)
                    }
                    (0x04, 0x0f) if !rv64 => {
                        ctx.finish(Form::Unzip, w, 4, || ops2(gpr(rd), gpr(rs1)), 0)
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
    ctx: S,
    w: u32,
    rd: u32,
    f3: u32,
    rs1: u32,
    rs2: u32,
    f7: u32,
    f6: u32,
) -> S::Ret {
    match f3 {
        0 => ctx.finish(
            Form::Addiw,
            w,
            4,
            || ops3(gpr(rd), gpr(rs1), Operand::Signed(imm_i(w))),
            0,
        ),
        1 => {
            if f7 == 0x00 {
                ctx.finish(
                    Form::Slliw,
                    w,
                    4,
                    || ops3(gpr(rd), gpr(rs1), Operand::Imm(rs2 as u64)),
                    0,
                )
            } else if f6 == 0x02 {
                ctx.finish(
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
                    (0x30, 0) => ctx.finish(Form::Clzw, w, 4, || ops2(gpr(rd), gpr(rs1)), 0),
                    (0x30, 1) => ctx.finish(Form::Ctzw, w, 4, || ops2(gpr(rd), gpr(rs1)), 0),
                    (0x30, 2) => ctx.finish(Form::Cpopw, w, 4, || ops2(gpr(rd), gpr(rs1)), 0),
                    _ => S::invalid(),
                }
            }
        }
        5 => match f7 {
            0x00 => ctx.finish(
                Form::Srliw,
                w,
                4,
                || ops3(gpr(rd), gpr(rs1), Operand::Imm(rs2 as u64)),
                0,
            ),
            0x20 => ctx.finish(
                Form::Sraiw,
                w,
                4,
                || ops3(gpr(rd), gpr(rs1), Operand::Imm(rs2 as u64)),
                0,
            ),
            0x30 => ctx.finish(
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
    ctx: S,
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
            return ctx.finish(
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
                return ctx.finish(Form::ZextH32, w, 4, || ops2(gpr(rd), gpr(rs1)), 0);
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
    ctx.finish(form, w, 4, || ops3(gpr(rd), gpr(rs1), gpr(rs2)), 0)
}

#[allow(clippy::too_many_arguments)]
fn decode_op32<S: Sink>(ctx: S, w: u32, rd: u32, f3: u32, rs1: u32, rs2: u32, f7: u32) -> S::Ret {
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
                return ctx.finish(Form::ZextH64, w, 4, || ops2(gpr(rd), gpr(rs1)), 0);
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
    ctx.finish(form, w, 4, || ops3(gpr(rd), gpr(rs1), gpr(rs2)), 0)
}

#[allow(clippy::too_many_arguments)]
fn decode_op_fp<S: Sink>(
    ctx: S,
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
            ctx.finish(form, w, 4, || ops3(fpr(rd), fpr(rs1), fpr(rs2)), rm)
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
            ctx.finish(form, w, 4, || ops2(fpr(rd), fpr(rs1)), rm)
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
            ctx.finish(form, w, 4, || ops3(fpr(rd), fpr(rs1), fpr(rs2)), 0)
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
            ctx.finish(form, w, 4, || ops3(fpr(rd), fpr(rs1), fpr(rs2)), 0)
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
            ctx.finish(form, w, 4, || ops2(fpr(rd), fpr(rs1)), rm)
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
            ctx.finish(form, w, 4, || ops3(gpr(rd), fpr(rs1), fpr(rs2)), 0)
        }
        0x16 => {
            if f3 != 0 {
                return S::invalid();
            }
            match (fmt, rv64) {
                (1, false) => {
                    ctx.finish(Form::FmvpDX, w, 4, || ops3(fpr(rd), gpr(rs1), gpr(rs2)), 0)
                }
                (3, true) => {
                    ctx.finish(Form::FmvpQX, w, 4, || ops3(fpr(rd), gpr(rs1), gpr(rs2)), 0)
                }
                _ => S::invalid(),
            }
        }
        0x18 => {
            if fmt == 1 && rs2 == 8 && f3 == 1 {
                let Ok(rm) = rm_mod(1) else {
                    return S::invalid();
                };
                return ctx.finish(Form::FcvtmodWD, w, 4, || ops2(gpr(rd), fpr(rs1)), rm);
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
            ctx.finish(form, w, 4, || ops2(gpr(rd), fpr(rs1)), rm)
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
            ctx.finish(form, w, 4, || ops2(fpr(rd), gpr(rs1)), rm)
        }
        0x1c => match (f3, fmt, rs2) {
            (0, 0, 0) => ctx.finish(Form::FmvXW, w, 4, || ops2(gpr(rd), fpr(rs1)), 0),
            (0, 1, 0) if rv64 => ctx.finish(Form::FmvXD, w, 4, || ops2(gpr(rd), fpr(rs1)), 0),
            (0, 2, 0) => ctx.finish(Form::FmvXH, w, 4, || ops2(gpr(rd), fpr(rs1)), 0),
            (0, 1, 1) if !rv64 => ctx.finish(Form::FmvhXD, w, 4, || ops2(gpr(rd), fpr(rs1)), 0),
            (0, 3, 1) if rv64 => ctx.finish(Form::FmvhXQ, w, 4, || ops2(gpr(rd), fpr(rs1)), 0),
            (1, 0, 0) => ctx.finish(Form::FclassS, w, 4, || ops2(gpr(rd), fpr(rs1)), 0),
            (1, 1, 0) => ctx.finish(Form::FclassD, w, 4, || ops2(gpr(rd), fpr(rs1)), 0),
            (1, 2, 0) => ctx.finish(Form::FclassH, w, 4, || ops2(gpr(rd), fpr(rs1)), 0),
            (1, 3, 0) => ctx.finish(Form::FclassQ, w, 4, || ops2(gpr(rd), fpr(rs1)), 0),
            _ => S::invalid(),
        },
        0x1e => match (f3, fmt, rs2) {
            (0, 0, 0) => ctx.finish(Form::FmvWX, w, 4, || ops2(fpr(rd), gpr(rs1)), 0),
            (0, 1, 0) if rv64 => ctx.finish(Form::FmvDX, w, 4, || ops2(fpr(rd), gpr(rs1)), 0),
            (0, 2, 0) => ctx.finish(Form::FmvHX, w, 4, || ops2(fpr(rd), gpr(rs1)), 0),
            (0, 0, 1) => ctx.finish(Form::FliS, w, 4, || ops2(fpr(rd), Operand::Index(rs1)), 0),
            (0, 1, 1) => ctx.finish(Form::FliD, w, 4, || ops2(fpr(rd), Operand::Index(rs1)), 0),
            (0, 2, 1) => ctx.finish(Form::FliH, w, 4, || ops2(fpr(rd), Operand::Index(rs1)), 0),
            (0, 3, 1) => ctx.finish(Form::FliQ, w, 4, || ops2(fpr(rd), Operand::Index(rs1)), 0),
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

#[cfg(test)]
mod fast_rec_tests {
    use super::*;
    use varcha_core::Target;

    fn assert_word_matches(profile: &Profile, w: u32, len: usize) {
        let ref_res =
            decode_word(profile, 0x1000, w, len).map(|d| (d.form as u32, d.flow, d.available));
        let packed = recognize_word_packed(profile, w, len);
        match ref_res {
            Ok((code, flow, avail)) => {
                assert_eq!(
                    packed & ERR_FLAG,
                    0,
                    "expected ok for w={w:#010x} len={len} p={profile:?}"
                );
                assert_eq!(
                    packed & 0xffff,
                    code,
                    "code mismatch for w={w:#010x} len={len}"
                );
                assert_eq!(
                    unpack_flow(packed),
                    flow,
                    "flow mismatch for w={w:#010x} len={len}"
                );
                assert_eq!(
                    (packed & (1 << 24)) != 0,
                    avail,
                    "avail mismatch for w={w:#010x} len={len}"
                );
            }
            Err(err) => {
                assert_ne!(
                    packed & ERR_FLAG,
                    0,
                    "expected err {err:?} for w={w:#010x} len={len} p={profile:?}"
                );
                assert_eq!(
                    unpack_err(packed),
                    err,
                    "err mismatch for w={w:#010x} len={len}"
                );
            }
        }
    }

    #[test]
    fn fast_recognizer_matches_decode_word_exhaustive() {
        let profiles = [
            Profile::new(Target::Riscv, 32).with_extensions(crate::ext::MASK),
            Profile::new(Target::Riscv, 32)
                .with_extensions(crate::ext::GC)
                .with_options(opt::STRICT),
            Profile::new(Target::Riscv, 64).with_extensions(crate::ext::MASK),
            Profile::new(Target::Riscv, 64)
                .with_extensions(crate::ext::GC)
                .with_options(opt::STRICT),
        ];
        for p in &profiles {
            for op5 in 0..32u32 {
                let op = (op5 << 2) | 3;
                for f3 in 0..8u32 {
                    assert_word_matches(p, op | (f3 << 12), 4);
                    assert_word_matches(p, op | (f3 << 12) | (1 << 7) | (1 << 15), 4);
                }
            }
            for &op in &[0x33u32, 0x3b] {
                for f7 in 0..128u32 {
                    for f3 in 0..8u32 {
                        assert_word_matches(p, op | (f3 << 12) | (f7 << 25), 4);
                        assert_word_matches(p, op | (f3 << 12) | (1 << 20) | (f7 << 25), 4);
                    }
                }
            }
            for f5 in 0..32u32 {
                for f3 in 0..8u32 {
                    assert_word_matches(p, 0x2f | (f3 << 12) | (f5 << 27), 4);
                    assert_word_matches(p, 0x2f | (f3 << 12) | (1 << 20) | (f5 << 27), 4);
                }
            }
            for &op in &[0x13u32, 0x1b] {
                for &f3 in &[1u32, 5] {
                    for f7 in 0..128u32 {
                        for rs2 in 0..32u32 {
                            assert_word_matches(p, op | (f3 << 12) | (rs2 << 20) | (f7 << 25), 4);
                        }
                    }
                }
            }
            for &op in &[0x43u32, 0x47, 0x4b, 0x4f] {
                for fmt in 0..4u32 {
                    for f3 in 0..8u32 {
                        assert_word_matches(p, op | (f3 << 12) | (fmt << 25), 4);
                    }
                }
            }
            for f5 in 0..32u32 {
                for fmt in 0..4u32 {
                    for f3 in 0..8u32 {
                        for rs2 in 0..10u32 {
                            let w = 0x53 | (f3 << 12) | (rs2 << 20) | (((f5 << 2) | fmt) << 25);
                            assert_word_matches(p, w, 4);
                        }
                    }
                }
            }
            for &w in &[
                0x0000_000fu32,
                0x0ff0_000f,
                0x8330_000f,
                0x0000_100f,
                0x0010_100f,
                0x0000_0073,
                0x0010_0073,
                0x0020_0073,
                0x1020_0073,
                0x3020_0073,
                0x7b20_0073,
                0x1050_0073,
                0x00d0_0073,
                0x01d0_0073,
                0x0c00_0073,
                0x0c10_0073,
                0x1200_0073,
                0x1210_0073,
                0x1600_0073,
                0x1620_0073,
                0x1620_1073,
            ] {
                assert_word_matches(p, w, 4);
            }
            for h in 0..=u16::MAX {
                assert_word_matches(p, u32::from(h), 2);
            }
        }
    }
}
