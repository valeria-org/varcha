//! Unified branchless table-driven zero-`Instruction` recognizer for standard
//! 32-bit MIPS encodings.
//!
//! All lookup tables are computed in `const` blocks from explicit ISA rules:
//! - [`PRIMARY_DISPATCH`]: 64 entries mapping `op = w >> 26` to fixed-shift masks + base
//! - [`COP01_DISPATCH`]: 64 entries mapping `(op & 1, w >> 21 & 31)` for COP0 and COP1
//! - [`FLAT_ZF`]: 4 × 1024 `u64` entries (`zero_mask: u32`, `flags: u32`, incl. `ops`/palette `mod_idx`/`dyn_kind`)
//! - [`FLAT_CM`]: 4 × 1024 `u32` entries (`code_mask: u32`, loaded in parallel with `FLAT_ZF`)
//!
//! The 4 table slices correspond to the default `(r6, wide, fr1)` combinations:
//! - 0: `MIPS32` (`r6=0, wide=0, fr1=0`) — odd-pair FPR checks baked into `zero_mask`
//! - 1: `MIPS32R6` (`r6=1, wide=0, fr1=1`)
//! - 2: `MIPS64` (`r6=0, wide=1, fr1=1`)
//! - 3: `MIPS64R6` (`r6=1, wide=1, fr1=1`)
//!
//! Non-default `fr1` profiles set `CFG_ALT_FR` and dispatch through the
//! zero-`Instruction` `recognize_std_ext` path.

use crate::{
    BIG_ENDIAN, COMPACT, CONDITIONAL_WRITE, COP2, DELAYED, EVA, EXCHANGE, FORBIDDEN_NEXT, FRE,
    HAZARD_BARRIER, LIKELY, LINK, LLB, MICROMIPS, MIPS16, MipsHead, NO_FPU, PAIR_UNPREDICTABLE,
    PAIRED_SINGLE, PARTIAL, R6, READ_HI, READ_LO, RESERVATION, TLBINV, UFR, UNPREDICTABLE,
    WRITE_HI, WRITE_LO, XNP, XPA, fp,
};
use varcha_core::{Error, Flow, Profile, Result, State};

pub(crate) const CFG_R6: u8 = 1 << 0;
pub(crate) const CFG_WIDE: u8 = 1 << 1;
pub(crate) const CFG_BE: u8 = 1 << 2;
pub(crate) const CFG_SUBISA: u8 = 1 << 3;
pub(crate) const CFG_FR1: u8 = 1 << 4;
pub(crate) const CFG_NO_FPU: u8 = 1 << 5;
pub(crate) const CFG_ALT_FR: u8 = 1 << 6;

#[inline(always)]
pub(crate) fn fast_cfg_of(p: &Profile) -> u8 {
    let r6 = p.options & R6 != 0;
    let wide = p.mode == 64;
    let fr1 = fp::fr1(*p);
    let default_fr1 = r6 || wide;
    (if r6 { CFG_R6 } else { 0 })
        | (if wide { CFG_WIDE } else { 0 })
        | (if p.options & BIG_ENDIAN != 0 {
            CFG_BE
        } else {
            0
        })
        | (if p.options & (MICROMIPS | MIPS16) != 0 {
            CFG_SUBISA
        } else {
            0
        })
        | (if fr1 { CFG_FR1 } else { 0 })
        | (if p.options & NO_FPU != 0 {
            CFG_NO_FPU
        } else {
            0
        })
        | (if fr1 != default_fr1 { CFG_ALT_FR } else { 0 })
}

#[inline(always)]
pub(crate) const fn ip_bad_mask_of(p: &Profile) -> u64 {
    (if p.options & (MIPS16 | MICROMIPS) != 0 {
        1
    } else {
        3
    }) | (if p.mode == 32 {
        0xffff_ffff_0000_0000
    } else {
        0
    })
}

#[inline(always)]
pub(crate) const fn slot_a_base_of(p: &Profile) -> u64 {
    ((p.mode as u64) << 8) | p.options
}

// `FLAT_ZF` upper-32-bit `flags: u32` layout (no 64-bit movabs immediates):
// - bits 0..3:  Flow (0..=7)
// - bit  3:     F_DELAYED  (>> 3 == RF_DELAYED)
// - bit  4:     F_LIKELY   (>> 3 == RF_LIKELY)
// - bit  5:     F_COMPACT  (>> 3 == RF_COMPACT)
// - bit  6:     F_CP0_RESTR (>> 3 == RF_CP0_RESTR)
// - bit  7:     F_LIKELY_W17 (bc1*/bc2*: LIKELY iff w & 0x20000 != 0)
// - bits 8..15:  unavail mask bits
// - bits 15..18: op_count (0..=4)
// - bits 18..23: mod_idx (0..19 into MOD_PALETTE)
// - bits 23..25: dyn_kind (0=none, 1=LIKELY_W17, 2=RS31_UNPRED, 3=CLZ_PRE_R6)
// - bit  30:     F_HEAD_SLOW (rare dynamic head: delegate decode_inst to slow)
// - bit  31:     F_SLOW (sign bit of both `e: i64` and `flags: i32`)
const F_DELAYED: u32 = 1 << 3;
const F_LIKELY: u32 = 1 << 4;
const F_COMPACT: u32 = 1 << 5;
const F_CP0_RESTR: u32 = 1 << 6;
const F_LIKELY_W17: u32 = 1 << 7;
const F_NO_FPU: u32 = 1 << 8;
const F_REQ_WIDE: u32 = 1 << 9;
const F_PS_OPT: u32 = 1 << 10;
const F_COP2_OPT: u32 = 1 << 11;
const F_EVA_OPT: u32 = 1 << 12;
const F_XPA_OPT: u32 = 1 << 13;
const F_TLBINV_OPT: u32 = 1 << 14;
const F_HEAD_SLOW: u32 = 1 << 30;
const F_SLOW: u32 = 1 << 31;

const DYN_LIKELY_W17: u32 = 1 << 23;
const DYN_RS31_UNPRED: u32 = 2 << 23;
const DYN_CLZ_PRE_R6: u32 = 3 << 23;

const MOD_PALETTE: [u32; 32] = [
    0,
    DELAYED as u32,
    (DELAYED | LINK) as u32,
    (DELAYED | LIKELY) as u32,
    (DELAYED | LIKELY | LINK) as u32,
    (DELAYED | LINK | EXCHANGE) as u32,
    COMPACT as u32,
    (COMPACT | LINK) as u32,
    (COMPACT | FORBIDDEN_NEXT) as u32,
    PARTIAL as u32,
    CONDITIONAL_WRITE as u32,
    RESERVATION as u32,
    (RESERVATION | CONDITIONAL_WRITE) as u32,
    READ_HI as u32,
    WRITE_HI as u32,
    READ_LO as u32,
    WRITE_LO as u32,
    (WRITE_HI | WRITE_LO) as u32,
    (READ_HI | READ_LO | WRITE_HI | WRITE_LO) as u32,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
];

const fn mod_palette_idx(mods: u64) -> u32 {
    assert!((mods >> 32) == 0);
    let m = mods as u32;
    let mut i = 0usize;
    while i < 19 {
        if MOD_PALETTE[i] == m {
            return i as u32;
        }
        i += 1;
    }
    panic!("unlisted modifier combination in MOD_PALETTE")
}

// Flat-table odd-register masks (folded straight into `zero_mask` when `!fr1`).
const ODD_FD: u32 = 1 << 6;
const ODD_FS: u32 = 1 << 11;
const ODD_FT: u32 = 1 << 16;
const ODD_FR: u32 = 1 << 21;

const fn pack_zf(zero: u32, flow: Flow, flags: u32) -> u64 {
    (zero as u64) | (((flow as u8 as u32) | flags) as u64) << 32
}

#[inline(never)]
fn apply_dyn_head(kind: u32, w: u32, mut mods: u64, mut ops: u32) -> (u64, u32) {
    match kind {
        1 => {
            if (w >> 17) & 1 != 0 {
                mods |= LIKELY;
            }
        }
        2 => {
            if ((w >> 21) & 31) == 31 {
                mods |= UNPREDICTABLE;
            }
        }
        _ => {
            if (((w >> 11) ^ (w >> 16)) & 31) != 0 {
                ops = 3;
                mods |= UNPREDICTABLE;
            }
        }
    }
    (mods, ops)
}

#[inline(always)]
pub(crate) fn unpack_zf_head(flags: u32, w: u32) -> (u64, u32) {
    let ops = (flags >> 15) & 7;
    let mods = u64::from(MOD_PALETTE[((flags >> 18) & 31) as usize]);
    if (flags & (3 << 23)) == 0 {
        return (mods, ops);
    }
    apply_dyn_head((flags >> 23) & 3, w, mods, ops)
}

#[allow(clippy::too_many_arguments)]
const fn set_slot_dyn(
    zf: &mut [u64; FLAT_LEN],
    cm: &mut [u32; FLAT_LEN],
    idx: usize,
    zero: u32,
    code_mask: u32,
    flow: Flow,
    flags: u32,
    ops: u8,
    mods: u64,
    dyn_flags: u32,
) {
    let head_bits = ((ops as u32) << 15) | (mod_palette_idx(mods) << 18) | dyn_flags;
    zf[idx] = pack_zf(zero, flow, flags | head_bits);
    cm[idx] = code_mask;
}

#[allow(clippy::too_many_arguments)]
const fn set_slot(
    zf: &mut [u64; FLAT_LEN],
    cm: &mut [u32; FLAT_LEN],
    idx: usize,
    zero: u32,
    code_mask: u32,
    flow: Flow,
    flags: u32,
    ops: u8,
    mods: u64,
    dynamic: bool,
) {
    set_slot_dyn(
        zf,
        cm,
        idx,
        zero,
        code_mask,
        flow,
        flags,
        ops,
        mods,
        if dynamic { F_HEAD_SLOW } else { 0 },
    );
}

#[allow(clippy::too_many_arguments)]
const fn set_fp_slot(
    zf: &mut [u64; FLAT_LEN],
    cm: &mut [u32; FLAT_LEN],
    fr1: bool,
    idx: usize,
    zero: u32,
    odd: u32,
    code_mask: u32,
    flags: u32,
    ops: u8,
    mods: u64,
) {
    let eff_zero = if !fr1 && (flags & F_REQ_WIDE == 0) {
        zero | odd
    } else {
        zero
    };
    set_slot(
        zf,
        cm,
        idx,
        eff_zero,
        code_mask,
        Flow::Next,
        flags,
        ops,
        mods,
        false,
    );
}

// Flat-table section bases (every masked section aligned to its mask + 1, so `|` == `+`).
const B_PRIM: usize = 0; // 0..64 (align 64)
const B_SPEC: usize = 64; // 64..128 (op=0, w & 63, align 64)
const B_REGIMM: usize = 128; // 128..160 (op=1, rt, align 32)
const B_COP0: usize = 160; // 160..192 (op=16, rs, align 32)
const B_COP2: usize = 192; // 192..224 (op=18, rs, align 32)
const B_DAUI: usize = 224; // op=29, rs!=0 (daui on R6 wide; jalx on pre-R6)
const B_BEQZC: usize = 225; // op=54, rs!=0 (beqzc on R6; ldc2 on pre-R6)
const B_BNEZC: usize = 226; // op=62, rs!=0 (bnezc on R6; sdc2 on pre-R6)
const B_COP1X: usize = 256; // 256..320 (op=19, w & 63, align 64)
const B_SPEC2: usize = 320; // 320..384 (op=28, w & 63, align 64)
const B_SPEC3: usize = 384; // 384..448 (op=31, w & 63, align 64)
const B_COP1_MISC: usize = 448; // 448..464 (op=17, rs=0..16, align 16)
const B_COP1_S: usize = 512; // 512..576 (op=17, rs=16, align 64)
const B_COP1_D: usize = 576; // 576..640 (op=17, rs=17, align 64)
const B_COP1_W: usize = 640; // 640..704 (op=17, rs=20, align 64)
const B_COP1_L: usize = 704; // 704..768 (op=17, rs=21, align 64)
const B_COP1_PS: usize = 768; // 768..832 (op=17, rs=22, align 64)
const B_COP0_CO: usize = 832; // 832..896 (op=16, rs=16, w & 63, align 64)
const B_SLOW: usize = 896; // sentinel F_SLOW
const FLAT_LEN: usize = 1024;

const _: () = {
    assert!(B_SPEC & 63 == 0);
    assert!(B_REGIMM & 31 == 0);
    assert!(B_COP0 & 31 == 0);
    assert!(B_COP2 & 31 == 0);
    assert!(B_COP1X & 63 == 0);
    assert!(B_SPEC2 & 63 == 0);
    assert!(B_SPEC3 & 63 == 0);
    assert!(B_COP1_S & 63 == 0);
    assert!(B_COP1_D & 63 == 0);
    assert!(B_COP1_W & 63 == 0);
    assert!(B_COP1_L & 63 == 0);
    assert!(B_COP1_PS & 63 == 0);
    assert!(B_COP0_CO & 63 == 0);
    assert!(B_SLOW < FLAT_LEN);
};

// Single-shift `(op, rs)` dispatch (`w >> 21`, 2048 entries = 4 KB shared across
// all profiles!).
//   bits 0..10:  base offset into `FLAT_*` (aligned to mask + 1)
//   bits 10..16: sub-field mask (`0` = direct, `63` = `w & 63`, `31` = `rt` for op=1)
const fn td_mk(base: usize, mask: u16) -> u16 {
    (base as u16) | (mask << 10)
}

const TOP_DISPATCH: [u16; 2048] = {
    let mut t = [td_mk(B_SLOW, 0); 2048];
    let mut op = 0usize;
    while op < 64 {
        let mut rs = 0usize;
        while rs < 32 {
            let k = (op << 5) | rs;
            t[k] = match op {
                0 => td_mk(B_SPEC, 63),
                1 => td_mk(B_REGIMM, 31),
                16 => {
                    if rs == 16 {
                        td_mk(B_COP0_CO, 63)
                    } else {
                        td_mk(B_COP0 + rs, 0)
                    }
                }
                17 => match rs {
                    0..=15 => td_mk(B_COP1_MISC + rs, 0),
                    16 => td_mk(B_COP1_S, 63),
                    17 => td_mk(B_COP1_D, 63),
                    20 => td_mk(B_COP1_W, 63),
                    21 => td_mk(B_COP1_L, 63),
                    22 => td_mk(B_COP1_PS, 63),
                    _ => td_mk(B_SLOW, 0),
                },
                18 => td_mk(B_COP2 + rs, 0),
                19 => td_mk(B_COP1X, 63),
                28 => td_mk(B_SPEC2, 63),
                29 => {
                    if rs == 0 {
                        td_mk(B_PRIM + 29, 0)
                    } else {
                        td_mk(B_DAUI, 0)
                    }
                }
                31 => td_mk(B_SPEC3, 63),
                54 => {
                    if rs == 0 {
                        td_mk(B_PRIM + 54, 0)
                    } else {
                        td_mk(B_BEQZC, 0)
                    }
                }
                62 => {
                    if rs == 0 {
                        td_mk(B_PRIM + 62, 0)
                    } else {
                        td_mk(B_BNEZC, 0)
                    }
                }
                _ => td_mk(B_PRIM + op, 0),
            };
            rs += 1;
        }
        op += 1;
    }
    t
};

const _: () = {
    // Confirm `B_REGIMM` + `31` fits and `B_SLOW` fits in 10 bits (< 1024).
    assert!(B_SLOW < 1024);
    assert!(B_REGIMM + 31 < 1024);
};

const fn is_r6_cmp_pred(func: usize) -> bool {
    func <= 15 || (func >= 17 && func <= 19) || (func >= 25 && func <= 27)
}

const fn fill_cop1_fmt(
    zf: &mut [u64; FLAT_LEN],
    cm: &mut [u32; FLAT_LEN],
    base: usize,
    r6: bool,
    fr1: bool,
    fmt: u32,
) {
    let dbl = (fmt & 1) != 0;
    let mut func = 0usize;
    while func < 64 {
        let f = func as u32;
        if fmt == 16 && f == 38 {
            if !r6 {
                set_fp_slot(
                    zf,
                    cm,
                    fr1,
                    base + func,
                    0,
                    0,
                    0xffe0_003f,
                    F_NO_FPU | F_REQ_WIDE | F_PS_OPT,
                    3,
                    0,
                );
            }
            func += 1;
            continue;
        }
        let long = fmt == 21 || f == 37 || (fmt < 20 && f >= 8 && f <= 11);
        let req_wide = long || (r6 && (dbl || f == 33));
        let base_flags = F_NO_FPU | if req_wide { F_REQ_WIDE } else { 0 };
        if r6 && fmt >= 20 && f < 32 {
            if is_r6_cmp_pred(func) {
                let odd = if dbl { ODD_FD | ODD_FS | ODD_FT } else { 0 };
                set_fp_slot(
                    zf,
                    cm,
                    fr1,
                    base + func,
                    0,
                    odd,
                    0xffe0_003f,
                    base_flags,
                    3,
                    0,
                );
            }
            func += 1;
            continue;
        }
        if f == 32 || f == 33 || f == 36 || f == 37 {
            let target = f - 16;
            if target != fmt && !(target >= 20 && fmt >= 20) {
                let odd =
                    (if dbl { ODD_FS } else { 0 }) | (if target & 1 != 0 { ODD_FD } else { 0 });
                set_fp_slot(
                    zf,
                    cm,
                    fr1,
                    base + func,
                    0x001f_0000,
                    odd,
                    0xffe0_003f,
                    base_flags,
                    2,
                    0,
                );
            }
            func += 1;
            continue;
        }
        if fmt >= 20 {
            func += 1;
            continue;
        }
        if f >= 48 && !r6 {
            let odd = if dbl { ODD_FS | ODD_FT } else { 0 };
            set_fp_slot(
                zf,
                cm,
                fr1,
                base + func,
                0x0000_00c0,
                odd,
                0xffe0_003f,
                base_flags,
                3,
                0,
            );
            func += 1;
            continue;
        }
        if f >= 8 && f <= 15 {
            let odd = (if dbl { ODD_FS } else { 0 }) | (if f < 12 { ODD_FD } else { 0 });
            set_fp_slot(
                zf,
                cm,
                fr1,
                base + func,
                0x001f_0000,
                odd,
                0xffe0_003f,
                base_flags,
                2,
                0,
            );
            func += 1;
            continue;
        }
        let all_odd = if dbl { ODD_FD | ODD_FS | ODD_FT } else { 0 };
        let ds_odd = if dbl { ODD_FD | ODD_FS } else { 0 };
        match f {
            0..=3 => {
                set_fp_slot(
                    zf,
                    cm,
                    fr1,
                    base + func,
                    0,
                    all_odd,
                    0xffe0_003f,
                    base_flags,
                    3,
                    0,
                );
            }
            4..=7 | 21 | 22 => {
                set_fp_slot(
                    zf,
                    cm,
                    fr1,
                    base + func,
                    0x001f_0000,
                    ds_odd,
                    0xffe0_003f,
                    base_flags,
                    2,
                    0,
                );
            }
            26 | 27 if r6 => {
                set_fp_slot(
                    zf,
                    cm,
                    fr1,
                    base + func,
                    0x001f_0000,
                    ds_odd,
                    0xffe0_003f,
                    base_flags,
                    2,
                    0,
                );
            }
            17 if !r6 => {
                set_fp_slot(
                    zf,
                    cm,
                    fr1,
                    base + func,
                    0x0002_0000,
                    ds_odd,
                    0xffe1_003f,
                    base_flags,
                    3,
                    CONDITIONAL_WRITE,
                );
            }
            18 | 19 if !r6 => {
                set_fp_slot(
                    zf,
                    cm,
                    fr1,
                    base + func,
                    0,
                    ds_odd,
                    0xffe0_003f,
                    base_flags,
                    3,
                    CONDITIONAL_WRITE,
                );
            }
            16 | 20 | 23..=25 | 28..=31 if r6 => {
                set_fp_slot(
                    zf,
                    cm,
                    fr1,
                    base + func,
                    0,
                    all_odd,
                    0xffe0_003f,
                    base_flags,
                    3,
                    0,
                );
            }
            _ => {}
        }
        func += 1;
    }
}

const fn build_tables(r6: bool, wide: bool) -> ([u64; FLAT_LEN], [u32; FLAT_LEN]) {
    let fr1 = r6 || wide;
    let mut zf = [pack_zf(0, Flow::Next, F_SLOW); FLAT_LEN];
    let mut cm = [0xfc00_0000u32; FLAT_LEN];
    let pm = 0xfc00_0000u32;

    // Primary ops (`B_PRIM + op`).
    set_slot(
        &mut zf,
        &mut cm,
        B_PRIM + 2,
        0,
        pm,
        Flow::Branch,
        F_DELAYED,
        1,
        DELAYED,
        false,
    );
    set_slot(
        &mut zf,
        &mut cm,
        B_PRIM + 3,
        0,
        pm,
        Flow::Call,
        F_DELAYED,
        1,
        DELAYED | LINK,
        false,
    );
    set_slot(
        &mut zf,
        &mut cm,
        B_PRIM + 4,
        0,
        pm,
        Flow::Conditional,
        F_DELAYED,
        3,
        DELAYED,
        false,
    );
    set_slot(
        &mut zf,
        &mut cm,
        B_PRIM + 5,
        0,
        pm,
        Flow::Conditional,
        F_DELAYED,
        3,
        DELAYED,
        false,
    );
    if !r6 {
        set_slot(
            &mut zf,
            &mut cm,
            B_PRIM + 6,
            0x001f_0000,
            pm,
            Flow::Conditional,
            F_DELAYED,
            2,
            DELAYED,
            false,
        );
        set_slot(
            &mut zf,
            &mut cm,
            B_PRIM + 7,
            0x001f_0000,
            pm,
            Flow::Conditional,
            F_DELAYED,
            2,
            DELAYED,
            false,
        );
        set_slot(
            &mut zf,
            &mut cm,
            B_PRIM + 8,
            0,
            pm,
            Flow::Next,
            0,
            3,
            0,
            false,
        );
        set_slot(
            &mut zf,
            &mut cm,
            B_PRIM + 15,
            0x03e0_0000,
            pm,
            Flow::Next,
            0,
            2,
            0,
            false,
        );
        set_slot(
            &mut zf,
            &mut cm,
            B_PRIM + 20,
            0,
            pm,
            Flow::Conditional,
            F_DELAYED | F_LIKELY,
            3,
            DELAYED | LIKELY,
            false,
        );
        set_slot(
            &mut zf,
            &mut cm,
            B_PRIM + 21,
            0,
            pm,
            Flow::Conditional,
            F_DELAYED | F_LIKELY,
            3,
            DELAYED | LIKELY,
            false,
        );
        set_slot(
            &mut zf,
            &mut cm,
            B_PRIM + 22,
            0x001f_0000,
            pm,
            Flow::Conditional,
            F_DELAYED | F_LIKELY,
            2,
            DELAYED | LIKELY,
            false,
        );
        set_slot(
            &mut zf,
            &mut cm,
            B_PRIM + 23,
            0x001f_0000,
            pm,
            Flow::Conditional,
            F_DELAYED | F_LIKELY,
            2,
            DELAYED | LIKELY,
            false,
        );
        if wide {
            set_slot(
                &mut zf,
                &mut cm,
                B_PRIM + 24,
                0,
                pm,
                Flow::Next,
                0,
                3,
                0,
                false,
            );
            set_slot(
                &mut zf,
                &mut cm,
                B_PRIM + 26,
                0,
                pm,
                Flow::Next,
                0,
                2,
                PARTIAL,
                false,
            );
            set_slot(
                &mut zf,
                &mut cm,
                B_PRIM + 27,
                0,
                pm,
                Flow::Next,
                0,
                2,
                PARTIAL,
                false,
            );
            set_slot(
                &mut zf,
                &mut cm,
                B_PRIM + 44,
                0,
                pm,
                Flow::Next,
                0,
                2,
                PARTIAL,
                false,
            );
            set_slot(
                &mut zf,
                &mut cm,
                B_PRIM + 45,
                0,
                pm,
                Flow::Next,
                0,
                2,
                PARTIAL,
                false,
            );
            set_slot(
                &mut zf,
                &mut cm,
                B_PRIM + 52,
                0,
                pm,
                Flow::Next,
                0,
                2,
                RESERVATION,
                false,
            );
            set_slot(
                &mut zf,
                &mut cm,
                B_PRIM + 60,
                0,
                pm,
                Flow::Next,
                0,
                2,
                RESERVATION | CONDITIONAL_WRITE,
                false,
            );
        }
        set_slot(
            &mut zf,
            &mut cm,
            B_PRIM + 29,
            0,
            pm,
            Flow::Call,
            F_DELAYED,
            1,
            DELAYED | LINK | EXCHANGE,
            false,
        );
        set_slot(
            &mut zf,
            &mut cm,
            B_DAUI,
            0,
            pm,
            Flow::Call,
            F_DELAYED,
            1,
            DELAYED | LINK | EXCHANGE,
            false,
        );
        set_slot(
            &mut zf,
            &mut cm,
            B_PRIM + 34,
            0,
            pm,
            Flow::Next,
            0,
            2,
            PARTIAL,
            false,
        );
        set_slot(
            &mut zf,
            &mut cm,
            B_PRIM + 38,
            0,
            pm,
            Flow::Next,
            0,
            2,
            PARTIAL,
            false,
        );
        set_slot(
            &mut zf,
            &mut cm,
            B_PRIM + 42,
            0,
            pm,
            Flow::Next,
            0,
            2,
            PARTIAL,
            false,
        );
        set_slot(
            &mut zf,
            &mut cm,
            B_PRIM + 46,
            0,
            pm,
            Flow::Next,
            0,
            2,
            PARTIAL,
            false,
        );
        set_slot(
            &mut zf,
            &mut cm,
            B_PRIM + 47,
            0,
            pm,
            Flow::Next,
            0,
            2,
            0,
            false,
        );
        set_slot(
            &mut zf,
            &mut cm,
            B_PRIM + 48,
            0,
            pm,
            Flow::Next,
            0,
            2,
            RESERVATION,
            false,
        );
        set_slot(
            &mut zf,
            &mut cm,
            B_PRIM + 50,
            0,
            pm,
            Flow::Next,
            F_COP2_OPT,
            2,
            0,
            false,
        );
        set_slot(
            &mut zf,
            &mut cm,
            B_PRIM + 51,
            0,
            pm,
            Flow::Next,
            0,
            2,
            0,
            false,
        );
        set_slot(
            &mut zf,
            &mut cm,
            B_PRIM + 54,
            0,
            pm,
            Flow::Next,
            F_COP2_OPT,
            2,
            0,
            false,
        );
        set_slot(
            &mut zf,
            &mut cm,
            B_BEQZC,
            0,
            pm,
            Flow::Next,
            F_COP2_OPT,
            2,
            0,
            false,
        );
        set_slot(
            &mut zf,
            &mut cm,
            B_PRIM + 56,
            0,
            pm,
            Flow::Next,
            0,
            2,
            RESERVATION | CONDITIONAL_WRITE,
            false,
        );
        set_slot(
            &mut zf,
            &mut cm,
            B_PRIM + 58,
            0,
            pm,
            Flow::Next,
            F_COP2_OPT,
            2,
            0,
            false,
        );
        set_slot(
            &mut zf,
            &mut cm,
            B_PRIM + 62,
            0,
            pm,
            Flow::Next,
            F_COP2_OPT,
            2,
            0,
            false,
        );
        set_slot(
            &mut zf,
            &mut cm,
            B_BNEZC,
            0,
            pm,
            Flow::Next,
            F_COP2_OPT,
            2,
            0,
            false,
        );
    } else {
        if wide {
            set_slot(&mut zf, &mut cm, B_DAUI, 0, pm, Flow::Next, 0, 3, 0, false);
        }
        set_slot(
            &mut zf,
            &mut cm,
            B_PRIM + 50,
            0,
            pm,
            Flow::Branch,
            F_COMPACT,
            1,
            COMPACT,
            false,
        );
        set_slot(
            &mut zf,
            &mut cm,
            B_BEQZC,
            0,
            pm,
            Flow::Conditional,
            F_COMPACT,
            2,
            COMPACT | FORBIDDEN_NEXT,
            false,
        );
        set_slot(
            &mut zf,
            &mut cm,
            B_PRIM + 58,
            0,
            pm,
            Flow::Call,
            F_COMPACT,
            1,
            COMPACT | LINK,
            false,
        );
        set_slot(
            &mut zf,
            &mut cm,
            B_BNEZC,
            0,
            pm,
            Flow::Conditional,
            F_COMPACT,
            2,
            COMPACT | FORBIDDEN_NEXT,
            false,
        );
    }
    let mut alu = 9;
    while alu <= 14 {
        set_slot(
            &mut zf,
            &mut cm,
            B_PRIM + alu,
            0,
            pm,
            Flow::Next,
            0,
            3,
            0,
            false,
        );
        alu += 1;
    }
    if wide {
        set_slot(
            &mut zf,
            &mut cm,
            B_PRIM + 25,
            0,
            pm,
            Flow::Next,
            0,
            3,
            0,
            false,
        );
        set_slot(
            &mut zf,
            &mut cm,
            B_PRIM + 39,
            0,
            pm,
            Flow::Next,
            0,
            2,
            0,
            false,
        );
        set_slot(
            &mut zf,
            &mut cm,
            B_PRIM + 55,
            0,
            pm,
            Flow::Next,
            0,
            2,
            0,
            false,
        );
        set_slot(
            &mut zf,
            &mut cm,
            B_PRIM + 63,
            0,
            pm,
            Flow::Next,
            0,
            2,
            0,
            false,
        );
    }
    let ls = [32, 33, 35, 36, 37, 40, 41, 43];
    let mut k = 0;
    while k < ls.len() {
        set_slot(
            &mut zf,
            &mut cm,
            B_PRIM + ls[k],
            0,
            pm,
            Flow::Next,
            0,
            2,
            0,
            false,
        );
        k += 1;
    }
    set_slot(
        &mut zf,
        &mut cm,
        B_PRIM + 49,
        0,
        pm,
        Flow::Next,
        F_NO_FPU,
        2,
        0,
        false,
    );
    set_slot(
        &mut zf,
        &mut cm,
        B_PRIM + 57,
        0,
        pm,
        Flow::Next,
        F_NO_FPU,
        2,
        0,
        false,
    );
    let dbl_fp_flags = F_NO_FPU | if r6 { F_REQ_WIDE } else { 0 };
    set_fp_slot(
        &mut zf,
        &mut cm,
        fr1,
        B_PRIM + 53,
        0,
        ODD_FT,
        pm,
        dbl_fp_flags,
        2,
        0,
    );
    set_fp_slot(
        &mut zf,
        &mut cm,
        fr1,
        B_PRIM + 61,
        0,
        ODD_FT,
        pm,
        dbl_fp_flags,
        2,
        0,
    );

    // SPECIAL (`B_SPEC + (w & 63)`).
    set_slot(
        &mut zf,
        &mut cm,
        B_SPEC,
        0x03e0_0000,
        0x03e0_003f,
        Flow::Next,
        0,
        3,
        0,
        false,
    );
    set_slot(
        &mut zf,
        &mut cm,
        B_SPEC + 2,
        0x03c0_0000,
        0x03e0_003f,
        Flow::Next,
        0,
        3,
        0,
        false,
    );
    set_slot(
        &mut zf,
        &mut cm,
        B_SPEC + 3,
        0x03e0_0000,
        0x03e0_003f,
        Flow::Next,
        0,
        3,
        0,
        false,
    );
    set_slot(
        &mut zf,
        &mut cm,
        B_SPEC + 4,
        0x0000_07c0,
        0x0000_07ff,
        Flow::Next,
        0,
        3,
        0,
        false,
    );
    set_slot(
        &mut zf,
        &mut cm,
        B_SPEC + 6,
        0x0000_0780,
        0x0000_07ff,
        Flow::Next,
        0,
        3,
        0,
        false,
    );
    set_slot(
        &mut zf,
        &mut cm,
        B_SPEC + 7,
        0x0000_07c0,
        0x0000_07ff,
        Flow::Next,
        0,
        3,
        0,
        false,
    );
    if !r6 {
        set_slot(
            &mut zf,
            &mut cm,
            B_SPEC + 1,
            0x0002_07c0,
            0x0001_0001,
            Flow::Next,
            F_NO_FPU,
            3,
            CONDITIONAL_WRITE,
            false,
        );
        set_slot(
            &mut zf,
            &mut cm,
            B_SPEC + 10,
            0x0000_07c0,
            0x3f,
            Flow::Next,
            0,
            3,
            CONDITIONAL_WRITE,
            false,
        );
        set_slot(
            &mut zf,
            &mut cm,
            B_SPEC + 11,
            0x0000_07c0,
            0x3f,
            Flow::Next,
            0,
            3,
            CONDITIONAL_WRITE,
            false,
        );
        set_slot(
            &mut zf,
            &mut cm,
            B_SPEC + 16,
            0x03ff_07c0,
            0x3f,
            Flow::Next,
            0,
            1,
            READ_HI,
            false,
        );
        set_slot(
            &mut zf,
            &mut cm,
            B_SPEC + 17,
            0x001f_ffc0,
            0x3f,
            Flow::Next,
            0,
            1,
            WRITE_HI,
            false,
        );
        set_slot(
            &mut zf,
            &mut cm,
            B_SPEC + 18,
            0x03ff_07c0,
            0x3f,
            Flow::Next,
            0,
            1,
            READ_LO,
            false,
        );
        set_slot(
            &mut zf,
            &mut cm,
            B_SPEC + 19,
            0x001f_ffc0,
            0x3f,
            Flow::Next,
            0,
            1,
            WRITE_LO,
            false,
        );
        let mut f = 24;
        while f < if wide { 32 } else { 28 } {
            set_slot(
                &mut zf,
                &mut cm,
                B_SPEC + f,
                0x0000_ffc0,
                0x3f,
                Flow::Next,
                0,
                2,
                WRITE_HI | WRITE_LO,
                false,
            );
            f += 1;
        }
    } else {
        set_slot(
            &mut zf,
            &mut cm,
            B_SPEC + 14,
            0,
            0x3f,
            Flow::Trap,
            0,
            1,
            0,
            false,
        );
        set_slot(
            &mut zf,
            &mut cm,
            B_SPEC + 53,
            0x0000_07c0,
            0x7ff,
            Flow::Next,
            0,
            3,
            0,
            false,
        );
        set_slot(
            &mut zf,
            &mut cm,
            B_SPEC + 55,
            0x0000_07c0,
            0x7ff,
            Flow::Next,
            0,
            3,
            0,
            false,
        );
        set_slot(
            &mut zf,
            &mut cm,
            B_SPEC + 5,
            0x0000_0700,
            0x73f,
            Flow::Next,
            0,
            4,
            0,
            false,
        );
        if wide {
            set_slot(
                &mut zf,
                &mut cm,
                B_SPEC + 21,
                0x0000_0700,
                0x73f,
                Flow::Next,
                0,
                4,
                0,
                false,
            );
        }
    }
    if wide {
        set_slot(
            &mut zf,
            &mut cm,
            B_SPEC + 20,
            0x0000_07c0,
            0x7ff,
            Flow::Next,
            0,
            3,
            0,
            false,
        );
        set_slot(
            &mut zf,
            &mut cm,
            B_SPEC + 22,
            0x0000_0780,
            0x7ff,
            Flow::Next,
            0,
            3,
            0,
            false,
        );
        set_slot(
            &mut zf,
            &mut cm,
            B_SPEC + 23,
            0x0000_07c0,
            0x7ff,
            Flow::Next,
            0,
            3,
            0,
            false,
        );
        let mut f = 44;
        while f <= 47 {
            set_slot(
                &mut zf,
                &mut cm,
                B_SPEC + f,
                0x0000_07c0,
                0x3f,
                Flow::Next,
                0,
                3,
                0,
                false,
            );
            f += 1;
        }
        set_slot(
            &mut zf,
            &mut cm,
            B_SPEC + 56,
            0x03e0_0000,
            0x03e0_003f,
            Flow::Next,
            0,
            3,
            0,
            false,
        );
        set_slot(
            &mut zf,
            &mut cm,
            B_SPEC + 58,
            0x03c0_0000,
            0x03e0_003f,
            Flow::Next,
            0,
            3,
            0,
            false,
        );
        set_slot(
            &mut zf,
            &mut cm,
            B_SPEC + 59,
            0x03e0_0000,
            0x03e0_003f,
            Flow::Next,
            0,
            3,
            0,
            false,
        );
        set_slot(
            &mut zf,
            &mut cm,
            B_SPEC + 60,
            0x03e0_0000,
            0x03e0_003f,
            Flow::Next,
            0,
            3,
            0,
            false,
        );
        set_slot(
            &mut zf,
            &mut cm,
            B_SPEC + 62,
            0x03c0_0000,
            0x03e0_003f,
            Flow::Next,
            0,
            3,
            0,
            false,
        );
        set_slot(
            &mut zf,
            &mut cm,
            B_SPEC + 63,
            0x03e0_0000,
            0x03e0_003f,
            Flow::Next,
            0,
            3,
            0,
            false,
        );
    }
    set_slot(
        &mut zf,
        &mut cm,
        B_SPEC + 12,
        0,
        0x3f,
        Flow::Trap,
        0,
        1,
        0,
        false,
    );
    set_slot(
        &mut zf,
        &mut cm,
        B_SPEC + 13,
        0,
        0x3f,
        Flow::Trap,
        0,
        1,
        0,
        false,
    );
    set_slot(
        &mut zf,
        &mut cm,
        B_SPEC + 15,
        0xffff_f800,
        0x3f,
        Flow::Next,
        0,
        1,
        0,
        false,
    );
    let mut f = 32;
    while f < 40 {
        set_slot(
            &mut zf,
            &mut cm,
            B_SPEC + f,
            0x0000_07c0,
            0x3f,
            Flow::Next,
            0,
            3,
            0,
            false,
        );
        f += 1;
    }
    set_slot(
        &mut zf,
        &mut cm,
        B_SPEC + 42,
        0x0000_07c0,
        0x3f,
        Flow::Next,
        0,
        3,
        0,
        false,
    );
    set_slot(
        &mut zf,
        &mut cm,
        B_SPEC + 43,
        0x0000_07c0,
        0x3f,
        Flow::Next,
        0,
        3,
        0,
        false,
    );
    let tr = [48, 49, 50, 51, 52, 54];
    let mut ti = 0;
    while ti < tr.len() {
        set_slot(
            &mut zf,
            &mut cm,
            B_SPEC + tr[ti],
            0,
            0x3f,
            Flow::Conditional,
            0,
            3,
            0,
            false,
        );
        ti += 1;
    }

    // REGIMM (`B_REGIMM + rt`).
    let rm = 0xfc1f_0000u32;
    set_slot(
        &mut zf,
        &mut cm,
        B_REGIMM,
        0,
        rm,
        Flow::Conditional,
        F_DELAYED,
        2,
        DELAYED,
        false,
    );
    set_slot(
        &mut zf,
        &mut cm,
        B_REGIMM + 1,
        0,
        rm,
        Flow::Conditional,
        F_DELAYED,
        2,
        DELAYED,
        false,
    );
    if !r6 {
        set_slot(
            &mut zf,
            &mut cm,
            B_REGIMM + 2,
            0,
            rm,
            Flow::Conditional,
            F_DELAYED | F_LIKELY,
            2,
            DELAYED | LIKELY,
            false,
        );
        set_slot(
            &mut zf,
            &mut cm,
            B_REGIMM + 3,
            0,
            rm,
            Flow::Conditional,
            F_DELAYED | F_LIKELY,
            2,
            DELAYED | LIKELY,
            false,
        );
        let rt_tr = [8, 9, 10, 11, 12, 14];
        let mut rti = 0;
        while rti < rt_tr.len() {
            set_slot(
                &mut zf,
                &mut cm,
                B_REGIMM + rt_tr[rti],
                0,
                rm,
                Flow::Conditional,
                0,
                2,
                0,
                false,
            );
            rti += 1;
        }
        // bltzal..bgezall set UNPREDICTABLE when rs == 31.
        set_slot_dyn(
            &mut zf,
            &mut cm,
            B_REGIMM + 16,
            0,
            rm,
            Flow::Call,
            F_DELAYED,
            2,
            DELAYED | LINK,
            DYN_RS31_UNPRED,
        );
        set_slot_dyn(
            &mut zf,
            &mut cm,
            B_REGIMM + 17,
            0,
            rm,
            Flow::Call,
            F_DELAYED,
            2,
            DELAYED | LINK,
            DYN_RS31_UNPRED,
        );
        set_slot_dyn(
            &mut zf,
            &mut cm,
            B_REGIMM + 18,
            0,
            rm,
            Flow::Call,
            F_DELAYED | F_LIKELY,
            2,
            DELAYED | LIKELY | LINK,
            DYN_RS31_UNPRED,
        );
        set_slot_dyn(
            &mut zf,
            &mut cm,
            B_REGIMM + 19,
            0,
            rm,
            Flow::Call,
            F_DELAYED | F_LIKELY,
            2,
            DELAYED | LIKELY | LINK,
            DYN_RS31_UNPRED,
        );
    } else {
        set_slot(
            &mut zf,
            &mut cm,
            B_REGIMM + 16,
            0x03e0_0000,
            rm,
            Flow::Next,
            F_DELAYED,
            0,
            DELAYED | LINK,
            true,
        );
        set_slot(
            &mut zf,
            &mut cm,
            B_REGIMM + 17,
            0x03e0_0000,
            rm,
            Flow::Call,
            F_DELAYED,
            1,
            DELAYED | LINK,
            false,
        );
        set_slot(
            &mut zf,
            &mut cm,
            B_REGIMM + 23,
            0x03e0_0000,
            rm,
            Flow::Trap,
            0,
            1,
            0,
            false,
        );
        if wide {
            set_slot(
                &mut zf,
                &mut cm,
                B_REGIMM + 6,
                0,
                rm,
                Flow::Next,
                0,
                3,
                0,
                false,
            );
            set_slot(
                &mut zf,
                &mut cm,
                B_REGIMM + 30,
                0,
                rm,
                Flow::Next,
                0,
                3,
                0,
                false,
            );
        }
    }
    set_slot(
        &mut zf,
        &mut cm,
        B_REGIMM + 31,
        0,
        rm,
        Flow::Next,
        0,
        1,
        0,
        false,
    );

    // COP0 (`B_COP0 + rs`).
    let c0m = 0xffe0_0000u32;
    set_slot(
        &mut zf,
        &mut cm,
        B_COP0,
        0x7f8,
        c0m,
        Flow::Next,
        0,
        3,
        0,
        false,
    );
    set_slot(
        &mut zf,
        &mut cm,
        B_COP0 + 2,
        0x7f8,
        c0m,
        Flow::Next,
        F_XPA_OPT,
        3,
        0,
        false,
    );
    set_slot(
        &mut zf,
        &mut cm,
        B_COP0 + 4,
        0x7f8,
        c0m,
        Flow::Next,
        0,
        3,
        0,
        false,
    );
    set_slot(
        &mut zf,
        &mut cm,
        B_COP0 + 6,
        0x7f8,
        c0m,
        Flow::Next,
        F_XPA_OPT,
        3,
        0,
        false,
    );
    if wide {
        set_slot(
            &mut zf,
            &mut cm,
            B_COP0 + 1,
            0x7f8,
            c0m,
            Flow::Next,
            0,
            3,
            0,
            false,
        );
        set_slot(
            &mut zf,
            &mut cm,
            B_COP0 + 5,
            0x7f8,
            c0m,
            Flow::Next,
            0,
            3,
            0,
            false,
        );
    }
    set_slot(
        &mut zf,
        &mut cm,
        B_COP0 + 10,
        0x7ff,
        0xffe0_07ff,
        Flow::Next,
        0,
        2,
        0,
        false,
    );
    set_slot(
        &mut zf,
        &mut cm,
        B_COP0 + 14,
        0x7ff,
        0xffe0_07ff,
        Flow::Next,
        0,
        2,
        0,
        false,
    );

    // COP0 CO (`B_COP0_CO + (w & 63)` when `op == 16 && rs == 16`).
    let tlb_opt = if r6 { 0 } else { F_TLBINV_OPT };
    set_slot(
        &mut zf,
        &mut cm,
        B_COP0_CO + 1,
        0x01ff_ffc0,
        0xffff_ffff,
        Flow::Next,
        0,
        0,
        0,
        false,
    );
    set_slot(
        &mut zf,
        &mut cm,
        B_COP0_CO + 2,
        0x01ff_ffc0,
        0xffff_ffff,
        Flow::Next,
        0,
        0,
        0,
        false,
    );
    set_slot(
        &mut zf,
        &mut cm,
        B_COP0_CO + 3,
        0x01ff_ffc0,
        0xffff_ffff,
        Flow::Next,
        tlb_opt,
        0,
        0,
        false,
    );
    set_slot(
        &mut zf,
        &mut cm,
        B_COP0_CO + 4,
        0x01ff_ffc0,
        0xffff_ffff,
        Flow::Next,
        tlb_opt,
        0,
        0,
        false,
    );
    set_slot(
        &mut zf,
        &mut cm,
        B_COP0_CO + 6,
        0x01ff_ffc0,
        0xffff_ffff,
        Flow::Next,
        0,
        0,
        0,
        false,
    );
    set_slot(
        &mut zf,
        &mut cm,
        B_COP0_CO + 8,
        0x01ff_ffc0,
        0xffff_ffff,
        Flow::Next,
        0,
        0,
        0,
        false,
    );
    set_slot(
        &mut zf,
        &mut cm,
        B_COP0_CO + 24,
        0x01ff_ffc0,
        0xffff_ffff,
        Flow::Return,
        F_CP0_RESTR,
        0,
        0,
        false,
    );
    set_slot(
        &mut zf,
        &mut cm,
        B_COP0_CO + 31,
        0x01ff_ffc0,
        0xffff_ffff,
        Flow::Return,
        F_CP0_RESTR,
        0,
        0,
        false,
    );
    set_slot(
        &mut zf,
        &mut cm,
        B_COP0_CO + 32,
        0,
        0xfe00_003f,
        Flow::Next,
        F_CP0_RESTR,
        1,
        0,
        false,
    );

    // COP2 (`B_COP2 + rs`).
    let mut g = 0usize;
    while g < 8 {
        if (g != 1 && g != 5) || wide {
            set_slot(
                &mut zf,
                &mut cm,
                B_COP2 + g,
                0,
                c0m,
                Flow::Next,
                F_COP2_OPT,
                3,
                0,
                false,
            );
        }
        g += 1;
    }
    if !r6 {
        set_slot_dyn(
            &mut zf,
            &mut cm,
            B_COP2 + 8,
            0,
            0xffe3_0000,
            Flow::Conditional,
            F_DELAYED | F_LIKELY_W17 | F_COP2_OPT,
            2,
            DELAYED,
            DYN_LIKELY_W17,
        );
    } else {
        set_slot(
            &mut zf,
            &mut cm,
            B_COP2 + 9,
            0,
            c0m,
            Flow::Conditional,
            F_DELAYED | F_COP2_OPT,
            2,
            DELAYED,
            false,
        );
        set_slot(
            &mut zf,
            &mut cm,
            B_COP2 + 13,
            0,
            c0m,
            Flow::Conditional,
            F_DELAYED | F_COP2_OPT,
            2,
            DELAYED,
            false,
        );
        set_slot(
            &mut zf,
            &mut cm,
            B_COP2 + 10,
            0,
            c0m,
            Flow::Next,
            F_COP2_OPT,
            2,
            0,
            false,
        );
        set_slot(
            &mut zf,
            &mut cm,
            B_COP2 + 11,
            0,
            c0m,
            Flow::Next,
            F_COP2_OPT,
            2,
            0,
            false,
        );
        set_slot(
            &mut zf,
            &mut cm,
            B_COP2 + 14,
            0,
            c0m,
            Flow::Next,
            F_COP2_OPT,
            2,
            0,
            false,
        );
        set_slot(
            &mut zf,
            &mut cm,
            B_COP2 + 15,
            0,
            c0m,
            Flow::Next,
            F_COP2_OPT,
            2,
            0,
            false,
        );
    }
    let mut c2 = 16;
    while c2 < 32 {
        set_slot(
            &mut zf,
            &mut cm,
            B_COP2 + c2,
            0,
            0xfe00_0000,
            Flow::Next,
            F_COP2_OPT,
            1,
            0,
            false,
        );
        c2 += 1;
    }

    // COP1X (`B_COP1X + (w & 63)`, pre-R6 only).
    if !r6 {
        let xcm = 0xfc00_003fu32;
        set_fp_slot(
            &mut zf,
            &mut cm,
            fr1,
            B_COP1X,
            0x0000_f800,
            0,
            xcm,
            F_NO_FPU,
            2,
            0,
        );
        set_fp_slot(
            &mut zf,
            &mut cm,
            fr1,
            B_COP1X + 1,
            0x0000_f800,
            ODD_FD,
            xcm,
            F_NO_FPU,
            2,
            0,
        );
        set_fp_slot(
            &mut zf,
            &mut cm,
            fr1,
            B_COP1X + 5,
            0x0000_f800,
            0,
            xcm,
            F_NO_FPU | F_REQ_WIDE,
            2,
            0,
        );
        set_fp_slot(
            &mut zf,
            &mut cm,
            fr1,
            B_COP1X + 8,
            0x0000_07c0,
            0,
            xcm,
            F_NO_FPU,
            2,
            0,
        );
        set_fp_slot(
            &mut zf,
            &mut cm,
            fr1,
            B_COP1X + 9,
            0x0000_07c0,
            ODD_FS,
            xcm,
            F_NO_FPU,
            2,
            0,
        );
        set_fp_slot(
            &mut zf,
            &mut cm,
            fr1,
            B_COP1X + 13,
            0x0000_07c0,
            0,
            xcm,
            F_NO_FPU | F_REQ_WIDE,
            2,
            0,
        );
        set_fp_slot(
            &mut zf,
            &mut cm,
            fr1,
            B_COP1X + 15,
            0x0000_07c0,
            0,
            xcm,
            F_NO_FPU,
            2,
            0,
        );
        let ps_x = F_NO_FPU | F_REQ_WIDE | F_PS_OPT;
        set_fp_slot(&mut zf, &mut cm, fr1, B_COP1X + 30, 0, 0, xcm, ps_x, 4, 0);
        let mut q = 0usize;
        while q < 4 {
            let bf = 32 + q * 8;
            set_fp_slot(
                &mut zf,
                &mut cm,
                fr1,
                B_COP1X + bf,
                0,
                0,
                xcm,
                F_NO_FPU,
                4,
                0,
            );
            set_fp_slot(
                &mut zf,
                &mut cm,
                fr1,
                B_COP1X + bf + 1,
                0,
                ODD_FD | ODD_FS | ODD_FT | ODD_FR,
                xcm,
                F_NO_FPU,
                4,
                0,
            );
            set_fp_slot(
                &mut zf,
                &mut cm,
                fr1,
                B_COP1X + bf + 6,
                0,
                0,
                xcm,
                ps_x,
                4,
                0,
            );
            q += 1;
        }
    }

    // SPECIAL2 (`B_SPEC2 + (w & 63)`, pre-R6 only).
    if !r6 {
        let s2m = 0xfc00_07ffu32;
        set_slot(
            &mut zf,
            &mut cm,
            B_SPEC2,
            0x0000_ffc0,
            s2m,
            Flow::Next,
            0,
            2,
            READ_HI | READ_LO | WRITE_HI | WRITE_LO,
            false,
        );
        set_slot(
            &mut zf,
            &mut cm,
            B_SPEC2 + 1,
            0x0000_ffc0,
            s2m,
            Flow::Next,
            0,
            2,
            READ_HI | READ_LO | WRITE_HI | WRITE_LO,
            false,
        );
        set_slot(
            &mut zf,
            &mut cm,
            B_SPEC2 + 2,
            0x0000_07c0,
            s2m,
            Flow::Next,
            0,
            3,
            WRITE_HI | WRITE_LO,
            false,
        );
        set_slot(
            &mut zf,
            &mut cm,
            B_SPEC2 + 4,
            0x0000_ffc0,
            s2m,
            Flow::Next,
            0,
            2,
            READ_HI | READ_LO | WRITE_HI | WRITE_LO,
            false,
        );
        set_slot(
            &mut zf,
            &mut cm,
            B_SPEC2 + 5,
            0x0000_ffc0,
            s2m,
            Flow::Next,
            0,
            2,
            READ_HI | READ_LO | WRITE_HI | WRITE_LO,
            false,
        );
        set_slot_dyn(
            &mut zf,
            &mut cm,
            B_SPEC2 + 0x20,
            0x0000_07c0,
            s2m,
            Flow::Next,
            0,
            2,
            0,
            DYN_CLZ_PRE_R6,
        );
        set_slot_dyn(
            &mut zf,
            &mut cm,
            B_SPEC2 + 0x21,
            0x0000_07c0,
            s2m,
            Flow::Next,
            0,
            2,
            0,
            DYN_CLZ_PRE_R6,
        );
        if wide {
            set_slot_dyn(
                &mut zf,
                &mut cm,
                B_SPEC2 + 0x24,
                0x0000_07c0,
                s2m,
                Flow::Next,
                0,
                2,
                0,
                DYN_CLZ_PRE_R6,
            );
            set_slot_dyn(
                &mut zf,
                &mut cm,
                B_SPEC2 + 0x25,
                0x0000_07c0,
                s2m,
                Flow::Next,
                0,
                2,
                0,
                DYN_CLZ_PRE_R6,
            );
        }
        set_slot(
            &mut zf,
            &mut cm,
            B_SPEC2 + 63,
            0,
            0xfc00_003f,
            Flow::Trap,
            0,
            1,
            0,
            false,
        );
    }

    // SPECIAL3 (`B_SPEC3 + (w & 63)`).
    let s3m = 0xfc00_007fu32;
    let eva_m = [0x1b, 0x23, 0x28, 0x29, 0x2c, 0x2d, 0x2f, 0x1c, 0x1d, 0x1f];
    let mut i = 0;
    while i < eva_m.len() {
        set_slot(
            &mut zf,
            &mut cm,
            B_SPEC3 + eva_m[i],
            0x40,
            s3m,
            Flow::Next,
            F_EVA_OPT,
            2,
            0,
            false,
        );
        i += 1;
    }
    set_slot(
        &mut zf,
        &mut cm,
        B_SPEC3 + 0x1e,
        0x40,
        s3m,
        Flow::Next,
        F_EVA_OPT,
        2,
        RESERVATION | CONDITIONAL_WRITE,
        false,
    );
    set_slot(
        &mut zf,
        &mut cm,
        B_SPEC3 + 0x2e,
        0x40,
        s3m,
        Flow::Next,
        F_EVA_OPT,
        2,
        RESERVATION,
        false,
    );
    if !r6 {
        set_slot(
            &mut zf,
            &mut cm,
            B_SPEC3 + 0x19,
            0x40,
            s3m,
            Flow::Next,
            F_EVA_OPT,
            2,
            PARTIAL,
            false,
        );
        set_slot(
            &mut zf,
            &mut cm,
            B_SPEC3 + 0x1a,
            0x40,
            s3m,
            Flow::Next,
            F_EVA_OPT,
            2,
            PARTIAL,
            false,
        );
        set_slot(
            &mut zf,
            &mut cm,
            B_SPEC3 + 0x21,
            0x40,
            s3m,
            Flow::Next,
            F_EVA_OPT,
            2,
            PARTIAL,
            false,
        );
        set_slot(
            &mut zf,
            &mut cm,
            B_SPEC3 + 0x22,
            0x40,
            s3m,
            Flow::Next,
            F_EVA_OPT,
            2,
            PARTIAL,
            false,
        );
    } else {
        set_slot(
            &mut zf,
            &mut cm,
            B_SPEC3 + 0x25,
            0x40,
            s3m,
            Flow::Next,
            0,
            2,
            0,
            false,
        );
        set_slot(
            &mut zf,
            &mut cm,
            B_SPEC3 + 0x35,
            0x40,
            s3m,
            Flow::Next,
            0,
            2,
            0,
            false,
        );
        set_slot(
            &mut zf,
            &mut cm,
            B_SPEC3 + 0x26,
            0x40,
            s3m,
            Flow::Next,
            0,
            2,
            RESERVATION | CONDITIONAL_WRITE,
            false,
        );
        set_slot(
            &mut zf,
            &mut cm,
            B_SPEC3 + 0x36,
            0x40,
            s3m,
            Flow::Next,
            0,
            2,
            RESERVATION,
            false,
        );
        if wide {
            set_slot(
                &mut zf,
                &mut cm,
                B_SPEC3 + 0x27,
                0x40,
                s3m,
                Flow::Next,
                0,
                2,
                RESERVATION | CONDITIONAL_WRITE,
                false,
            );
            set_slot(
                &mut zf,
                &mut cm,
                B_SPEC3 + 0x37,
                0x40,
                s3m,
                Flow::Next,
                0,
                2,
                RESERVATION,
                false,
            );
        }
    }
    set_slot(
        &mut zf,
        &mut cm,
        B_SPEC3 + 0x3b,
        0x03e0_0600 | if !r6 { 0x1c0 } else { 0 },
        0xfc00_003f,
        Flow::Next,
        0,
        3,
        0,
        false,
    );

    // COP1 transfers & branches (`B_COP1_MISC + rs`).
    set_fp_slot(
        &mut zf,
        &mut cm,
        fr1,
        B_COP1_MISC,
        0x7ff,
        0,
        c0m,
        F_NO_FPU,
        2,
        0,
    );
    set_fp_slot(
        &mut zf,
        &mut cm,
        fr1,
        B_COP1_MISC + 4,
        0x7ff,
        0,
        c0m,
        F_NO_FPU,
        2,
        0,
    );
    let c1_wide = F_NO_FPU | if r6 { F_REQ_WIDE } else { 0 };
    set_fp_slot(
        &mut zf,
        &mut cm,
        fr1,
        B_COP1_MISC + 3,
        0x7ff,
        ODD_FS,
        c0m,
        c1_wide,
        2,
        0,
    );
    set_fp_slot(
        &mut zf,
        &mut cm,
        fr1,
        B_COP1_MISC + 7,
        0x7ff,
        ODD_FS,
        c0m,
        c1_wide,
        2,
        0,
    );
    if wide {
        set_fp_slot(
            &mut zf,
            &mut cm,
            fr1,
            B_COP1_MISC + 1,
            0x7ff,
            ODD_FS,
            c0m,
            c1_wide,
            2,
            0,
        );
        set_fp_slot(
            &mut zf,
            &mut cm,
            fr1,
            B_COP1_MISC + 5,
            0x7ff,
            ODD_FS,
            c0m,
            c1_wide,
            2,
            0,
        );
    }
    if !r6 {
        set_slot_dyn(
            &mut zf,
            &mut cm,
            B_COP1_MISC + 8,
            0,
            0xffe3_0000,
            Flow::Conditional,
            F_DELAYED | F_LIKELY_W17 | F_NO_FPU,
            2,
            DELAYED,
            DYN_LIKELY_W17,
        );
    } else {
        set_slot(
            &mut zf,
            &mut cm,
            B_COP1_MISC + 9,
            0,
            c0m,
            Flow::Conditional,
            F_DELAYED | F_NO_FPU,
            2,
            DELAYED,
            false,
        );
        set_slot(
            &mut zf,
            &mut cm,
            B_COP1_MISC + 13,
            0,
            c0m,
            Flow::Conditional,
            F_DELAYED | F_NO_FPU,
            2,
            DELAYED,
            false,
        );
    }

    // COP1 formats `.s`, `.d`, `.w`, `.l`.
    fill_cop1_fmt(&mut zf, &mut cm, B_COP1_S, r6, fr1, 16);
    fill_cop1_fmt(&mut zf, &mut cm, B_COP1_D, r6, fr1, 17);
    fill_cop1_fmt(&mut zf, &mut cm, B_COP1_W, r6, fr1, 20);
    fill_cop1_fmt(&mut zf, &mut cm, B_COP1_L, r6, fr1, 21);

    // COP1 paired-single (`B_COP1_PS + (w & 63)`, pre-R6 only).
    if !r6 {
        let ps_f = F_NO_FPU | F_REQ_WIDE | F_PS_OPT;
        let fm = 0xffe0_003fu32;
        set_fp_slot(&mut zf, &mut cm, fr1, B_COP1_PS, 0, 0, fm, ps_f, 3, 0);
        set_fp_slot(&mut zf, &mut cm, fr1, B_COP1_PS + 1, 0, 0, fm, ps_f, 3, 0);
        set_fp_slot(&mut zf, &mut cm, fr1, B_COP1_PS + 2, 0, 0, fm, ps_f, 3, 0);
        set_fp_slot(
            &mut zf,
            &mut cm,
            fr1,
            B_COP1_PS + 5,
            0x001f_0000,
            0,
            fm,
            ps_f,
            2,
            0,
        );
        set_fp_slot(
            &mut zf,
            &mut cm,
            fr1,
            B_COP1_PS + 6,
            0x001f_0000,
            0,
            fm,
            ps_f,
            2,
            0,
        );
        set_fp_slot(
            &mut zf,
            &mut cm,
            fr1,
            B_COP1_PS + 7,
            0x001f_0000,
            0,
            fm,
            ps_f,
            2,
            0,
        );
        set_fp_slot(
            &mut zf,
            &mut cm,
            fr1,
            B_COP1_PS + 17,
            0x0006_0000,
            0,
            0xffe1_003f,
            ps_f,
            3,
            CONDITIONAL_WRITE,
        );
        set_fp_slot(
            &mut zf,
            &mut cm,
            fr1,
            B_COP1_PS + 18,
            0,
            0,
            fm,
            ps_f,
            3,
            CONDITIONAL_WRITE,
        );
        set_fp_slot(
            &mut zf,
            &mut cm,
            fr1,
            B_COP1_PS + 19,
            0,
            0,
            fm,
            ps_f,
            3,
            CONDITIONAL_WRITE,
        );
        set_fp_slot(
            &mut zf,
            &mut cm,
            fr1,
            B_COP1_PS + 32,
            0x001f_0000,
            0,
            fm,
            ps_f,
            2,
            0,
        );
        set_fp_slot(
            &mut zf,
            &mut cm,
            fr1,
            B_COP1_PS + 40,
            0x001f_0000,
            0,
            fm,
            ps_f,
            2,
            0,
        );
        let mut p = 44;
        while p < 48 {
            set_fp_slot(&mut zf, &mut cm, fr1, B_COP1_PS + p, 0, 0, fm, ps_f, 3, 0);
            p += 1;
        }
        let mut c = 48;
        while c < 64 {
            set_fp_slot(
                &mut zf,
                &mut cm,
                fr1,
                B_COP1_PS + c,
                0x0000_01c0,
                0,
                fm,
                ps_f,
                3,
                0,
            );
            c += 1;
        }
    }

    (zf, cm)
}

static TABLES: [([u64; FLAT_LEN], [u32; FLAT_LEN]); 4] = [
    build_tables(false, false),
    build_tables(true, false),
    build_tables(false, true),
    build_tables(true, true),
];

// Fast result flags shared by `read`, `scan`, and `decode_inst_state`.
pub(crate) const RF_DELAYED: u8 = 1 << 0;
pub(crate) const RF_LIKELY: u8 = 1 << 1;
pub(crate) const RF_COMPACT: u8 = 1 << 2;
pub(crate) const RF_CP0_RESTR: u8 = 1 << 3;

#[cold]
#[inline(never)]
pub(crate) fn cold_ip_err(p: &Profile, ip: u64) -> Error {
    if ip
        & if p.options & (MIPS16 | MICROMIPS) != 0 {
            1
        } else {
            3
        }
        != 0
    {
        Error::Alignment
    } else {
        Error::Range
    }
}

#[cold]
#[inline(never)]
pub(crate) fn cold_short(bytes: &[u8], final_input: bool) -> Error {
    if final_input {
        Error::Truncated
    } else {
        Error::NeedMore(4 - bytes.len())
    }
}

#[inline(always)]
pub(crate) fn restricted_follower_fast(w: u32, rf_flags: u8) -> bool {
    (rf_flags & (RF_DELAYED | RF_COMPACT | RF_CP0_RESTR) != 0) || w == 0x0000_0140
}

const _: () = {
    let all = F_NO_FPU | F_REQ_WIDE | F_PS_OPT | F_COP2_OPT | F_EVA_OPT | F_XPA_OPT | F_TLBINV_OPT;
    assert!(all <= u16::MAX as u32);
};

#[inline(always)]
pub(crate) fn unavail_mask_u16(profile: &Profile, fast_cfg: u8) -> u16 {
    let o = profile.options;
    ((if fast_cfg & CFG_NO_FPU != 0 {
        F_NO_FPU
    } else {
        0
    }) | (if fast_cfg & CFG_FR1 == 0 {
        F_REQ_WIDE
    } else {
        0
    }) | (if o & PAIRED_SINGLE == 0 { F_PS_OPT } else { 0 })
        | (if o & COP2 == 0 { F_COP2_OPT } else { 0 })
        | (if o & EVA == 0 { F_EVA_OPT } else { 0 })
        | (if o & XPA == 0 { F_XPA_OPT } else { 0 })
        | (if fast_cfg & CFG_R6 == 0 && o & TLBINV == 0 {
            F_TLBINV_OPT
        } else {
            0
        })) as u16
}

#[inline(always)]
fn flat_index(w: u32) -> usize {
    let top = (w >> 21) as usize;
    let td = u32::from(TOP_DISPATCH[top]);
    let sub = if (top >> 5) == 1 { w >> 16 } else { w };
    ((td & 0x03ff) | (sub & (td >> 10))) as usize
}

#[inline(always)]
pub(crate) fn flat_lookup(fast_cfg: u8, w: u32) -> (u64, u32) {
    let idx = flat_index(w);
    let (zf, cm) = &TABLES[(fast_cfg & 3) as usize];
    (zf[idx], cm[idx])
}

// Compact packed u64 result from `recognize_std_ext_compact`:
// - bit 63 == 1: error (bit 0: 0 => Unsupported, 1 => Invalid)
// - bit 63 == 0: Ok((code: u32, flow: bits 32..35, avail: bit 35, rf: bits 36..40))
const ERR_BIT: u64 = 1 << 63;

#[cfg(test)]
#[inline(always)]
pub(crate) fn recognize_std_fast_u64(
    profile: &Profile,
    fast_cfg: u8,
    unavail_mask: u16,
    w: u32,
) -> u64 {
    let (e, mask) = flat_lookup(fast_cfg, w);
    let flags = (e >> 32) as u32;
    if (flags as i32) >= 0 && (w & (e as u32)) == 0 && (fast_cfg & CFG_ALT_FR == 0) {
        let code = w & mask;
        let flow = flags & 7;
        let avail = u32::from((flags & u32::from(unavail_mask)) == 0);
        let rf = ((flags >> 3) & 15) | (((flags >> 7) & (w >> 17) & 1) << 1);
        return u64::from(code)
            | (u64::from(flow) << 32)
            | (u64::from(avail) << 35)
            | (u64::from(rf) << 36);
    }
    recognize_std_ext_compact(profile, fast_cfg, w)
}

#[inline(always)]
pub(crate) fn unpack_err(packed: u64) -> Error {
    if packed & 1 != 0 {
        Error::Invalid
    } else {
        Error::Unsupported
    }
}

#[inline(never)]
pub(crate) fn recognize_std_ext_compact(profile: &Profile, fast_cfg: u8, w: u32) -> u64 {
    match recognize_std_ext(profile, fast_cfg, w) {
        Ok(head) => {
            let rf = (if head.modifiers & DELAYED != 0 {
                RF_DELAYED
            } else {
                0
            }) | (if head.modifiers & LIKELY != 0 {
                RF_LIKELY
            } else {
                0
            }) | (if head.modifiers & COMPACT != 0 {
                RF_COMPACT
            } else {
                0
            }) | (if matches!(
                head.code,
                0x4200_0018 | 0x4200_0058 | 0x4200_001f | 0x4200_0020
            ) {
                RF_CP0_RESTR
            } else {
                0
            });
            (head.code as u64)
                | ((head.flow as u8 as u64) << 32)
                | ((head.available as u64) << 35)
                | ((rf as u64) << 36)
        }
        Err(Error::Invalid) => ERR_BIT | 1,
        Err(_) => ERR_BIT,
    }
}

#[cold]
#[inline(never)]
pub(crate) fn recognize_std_ext_inst_packed(profile: &Profile, fast_cfg: u8, w: u32) -> (u64, u64) {
    match recognize_std_ext(profile, fast_cfg, w) {
        Ok(head) => {
            let rf = (if head.modifiers & DELAYED != 0 {
                RF_DELAYED
            } else {
                0
            }) | (if head.modifiers & LIKELY != 0 {
                RF_LIKELY
            } else {
                0
            }) | (if head.modifiers & COMPACT != 0 {
                RF_COMPACT
            } else {
                0
            }) | (if matches!(
                head.code,
                0x4200_0018 | 0x4200_0058 | 0x4200_001f | 0x4200_0020
            ) {
                RF_CP0_RESTR
            } else {
                0
            });
            let inst_flags = u32::from(head.flow as u8)
                | (u32::from(head.available) << 3)
                | (1 << 4)
                | (u32::from(head.op_count) << 5);
            (
                u64::from(head.code) | (u64::from(inst_flags) << 32) | (u64::from(rf) << 40),
                head.modifiers,
            )
        }
        Err(Error::Invalid) => (ERR_BIT | 1, 0),
        Err(_) => (ERR_BIT, 0),
    }
}

#[cfg(test)]
#[inline(always)]
const fn flow_from_u8(bits: u8) -> Flow {
    match bits {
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

/// Fast unified head recognition for `decode_inst_state`, reusing `FLAT_ZF`
/// and `FLAT_CM` with zero calls to `recognize_std_ext` for ~91% of forms.
#[cfg(test)]
#[inline(always)]
pub(crate) fn recognize_std_head(
    profile: &Profile,
    fast_cfg: u8,
    unavail_mask: u16,
    w: u32,
) -> Result<MipsHead> {
    let idx = flat_index(w);
    let (zf, cm) = &TABLES[(fast_cfg & 3) as usize];
    let e = zf[idx];
    let mask = cm[idx];
    let flags = (e >> 32) as u32;
    if (flags & 0xc000_0000) == 0 && (w & (e as u32)) == 0 && (fast_cfg & CFG_ALT_FR == 0) {
        let wire = if fast_cfg & CFG_BE != 0 {
            w.to_be_bytes()
        } else {
            w.to_le_bytes()
        };
        let (mods, ops) = unpack_zf_head(flags, w);
        return Ok(MipsHead {
            len: 4,
            wire,
            code: w & mask,
            modifiers: mods,
            flow: flow_from_u8((flags & 7) as u8),
            available: (flags & u32::from(unavail_mask)) == 0,
            op_count: ops as u8,
        });
    }
    recognize_std_ext(profile, fast_cfg, w)
}

#[inline(always)]
fn mk_head(
    fast_cfg: u8,
    w: u32,
    code: u32,
    mods: u64,
    flow: Flow,
    available: bool,
    op_count: u8,
) -> MipsHead {
    let wire = if fast_cfg & CFG_BE != 0 {
        w.to_be_bytes()
    } else {
        w.to_le_bytes()
    };
    MipsHead {
        len: 4,
        wire,
        code,
        modifiers: mods,
        flow,
        available,
        op_count,
    }
}

/// Complete zero-`Instruction` recognizer covering every standard MIPS32,
/// MIPS64, MIPS32r6, and MIPS64r6 opcode (used for dynamic/rare slow-path entries
/// and non-default `fr1` profiles).
#[inline(never)]
pub(crate) fn recognize_std_ext(profile: &Profile, fast_cfg: u8, w: u32) -> Result<MipsHead> {
    let r6 = fast_cfg & CFG_R6 != 0;
    let wide = fast_cfg & CFG_WIDE != 0;
    let fr1 = fast_cfg & CFG_FR1 != 0;
    let no_fpu = fast_cfg & CFG_NO_FPU != 0;
    let op = w >> 26;
    let code = op << 26;
    let rs = (w >> 21) & 31;
    let rt = (w >> 16) & 31;
    let rd = (w >> 11) & 31;
    let sa = (w >> 6) & 31;

    let (out_code, mods, flow, avail, ops) = match op {
        0 => recognize_special(r6, wide, no_fpu, w, rs, rt, rd, sa)?,
        1 => recognize_regimm(r6, wide, w, rs, rt)?,
        2 | 3 => (
            code,
            DELAYED | if op == 3 { LINK } else { 0 },
            if op == 2 { Flow::Branch } else { Flow::Call },
            true,
            1,
        ),
        4 | 5 => (code, DELAYED, Flow::Conditional, true, 3),
        20 | 21 if !r6 => (code, DELAYED | LIKELY, Flow::Conditional, true, 3),
        6 | 7 | 22 | 23 if r6 && rt == 0 => {
            if op >= 20 {
                return Err(Error::Unsupported);
            }
            (code, DELAYED, Flow::Conditional, true, 2)
        }
        6 | 7 | 22 | 23 if !r6 => {
            if rt != 0 {
                return Err(Error::Unsupported);
            }
            (
                code,
                DELAYED | if op >= 20 { LIKELY } else { 0 },
                Flow::Conditional,
                true,
                2,
            )
        }
        6 | 7 | 8 | 22 | 23 | 24 | 50 | 54 | 58 | 62 if r6 => {
            let mut m = 0u64;
            let mut f = Flow::Next;
            let (c, n) = compact_branch_head(op, code, rs, rt, w, &mut m, &mut f)?;
            (c, m, f, true, n)
        }
        8..=14 | 24 | 25 if (op < 24 || wide) && (!r6 || !matches!(op, 8 | 24)) => {
            (code, 0, Flow::Next, true, 3)
        }
        15 => {
            if rs == 0 {
                (code, 0, Flow::Next, true, 2)
            } else if r6 {
                (0x3c00_0001, 0, Flow::Next, true, 3)
            } else {
                return Err(Error::Unsupported);
            }
        }
        29 => {
            if !r6 {
                (code, DELAYED | LINK | EXCHANGE, Flow::Call, true, 1)
            } else if wide {
                if rs == 0 {
                    return Err(Error::Invalid);
                }
                (0x7400_0000, 0, Flow::Next, true, 3)
            } else {
                return Err(Error::Unsupported);
            }
        }
        16 => recognize_cop0(profile, r6, wide, w, rs)?,
        17 => recognize_cop1(profile, r6, wide, fr1, no_fpu, w, rs, rt, rd)?,
        18 => recognize_cop2(profile, r6, wide, w, rs)?,
        19 => recognize_cop1x(profile, r6, fr1, no_fpu, w, rd, sa)?,
        26 | 27 | 44 | 45 if !r6 && wide => (code, PARTIAL, Flow::Next, true, 2),
        28 => recognize_special2(r6, wide, w, rt, rd)?,
        31 => recognize_special3(profile, r6, wide, w, rs, rt, rd, sa)?,
        32 | 33 | 35 | 36 | 37 | 40 | 41 | 43 => (code, 0, Flow::Next, true, 2),
        34 | 38 | 42 | 46 if !r6 => (code, PARTIAL, Flow::Next, true, 2),
        39 | 55 | 63 if wide => (code, 0, Flow::Next, true, 2),
        47 | 51 if !r6 => (code, 0, Flow::Next, true, 2),
        48 | 56 if !r6 => (
            code,
            RESERVATION | if op == 56 { CONDITIONAL_WRITE } else { 0 },
            Flow::Next,
            true,
            2,
        ),
        52 | 60 if !r6 && wide => (
            code,
            RESERVATION | if op == 60 { CONDITIONAL_WRITE } else { 0 },
            Flow::Next,
            true,
            2,
        ),
        49 | 57 => (code, 0, Flow::Next, !no_fpu, 2),
        50 | 54 | 58 | 62 if !r6 => (code, 0, Flow::Next, profile.options & COP2 != 0, 2),
        53 | 61 => {
            let mut a = !no_fpu;
            if r6 {
                if !fr1 {
                    a = false;
                }
            } else if !fr1 && (rt & 1 != 0) {
                return Err(Error::Invalid);
            }
            (code, 0, Flow::Next, a, 2)
        }
        59 if r6 => match rt {
            0..=7 => (0xec00_0000, 0, Flow::Next, true, 2),
            8..=15 => (0xec08_0000, 0, Flow::Next, true, 2),
            16..=23 if wide => (0xec10_0000, 0, Flow::Next, true, 2),
            24..=27 if wide => (0xec18_0000, 0, Flow::Next, true, 2),
            30 => (0xec1e_0000, 0, Flow::Next, true, 2),
            31 => (0xec1f_0000, 0, Flow::Next, true, 2),
            16..=27 => return Err(Error::Unsupported),
            _ => return Err(Error::Invalid),
        },
        _ => return Err(Error::Unsupported),
    };
    Ok(mk_head(fast_cfg, w, out_code, mods, flow, avail, ops))
}

#[inline]
#[allow(clippy::too_many_arguments)]
fn recognize_special(
    r6: bool,
    wide: bool,
    no_fpu: bool,
    w: u32,
    rs: u32,
    rt: u32,
    rd: u32,
    sa: u32,
) -> Result<(u32, u64, Flow, bool, u8)> {
    let f = w & 63;
    match f {
        0 | 2 | 3 | 56 | 58 | 59 | 60 | 62 | 63
            if rs == 0 || (rs == 1 && matches!(f, 2 | 58 | 62)) =>
        {
            if f >= 56 && !wide {
                return Err(Error::Unsupported);
            }
            Ok((w & 0x03e0_003f, 0, Flow::Next, true, 3))
        }
        1 if !r6 && (w & 0x0002_07ff) == 1 => {
            Ok((w & 0x10001, CONDITIONAL_WRITE, Flow::Next, !no_fpu, 3))
        }
        4 | 6 | 7 | 20 | 22 | 23 if sa == 0 || (sa == 1 && matches!(f, 6 | 22)) => {
            if f >= 20 && !wide {
                return Err(Error::Unsupported);
            }
            Ok((w & 0x7ff, 0, Flow::Next, true, 3))
        }
        8 if !r6 && rt == 0 && rd == 0 && matches!(sa, 0 | 16) => {
            let mods = DELAYED | if sa == 16 { HAZARD_BARRIER } else { 0 };
            let flow = if rs == 31 {
                Flow::Return
            } else {
                Flow::Indirect
            };
            Ok((w & 0x7ff, mods, flow, true, 1))
        }
        9 if rt == 0 && matches!(sa, 0 | 16) => {
            let mut mods = DELAYED;
            if sa == 16 {
                mods |= HAZARD_BARRIER;
            }
            if rd == rs {
                mods |= UNPREDICTABLE;
            }
            let flow = if rd != 0 {
                mods |= LINK;
                Flow::Call
            } else if rs == 31 {
                Flow::Return
            } else {
                Flow::Indirect
            };
            Ok((w & 0x7ff, mods, flow, true, 2))
        }
        10 | 11 if !r6 && sa == 0 => Ok((f, CONDITIONAL_WRITE, Flow::Next, true, 3)),
        12 | 13 => Ok((f, 0, Flow::Trap, true, 1)),
        14 if r6 => Ok((14, 0, Flow::Trap, true, 1)),
        15 if w >> 11 == 0 => Ok((15, 0, Flow::Next, true, 1)),
        16..=19 if !r6 && sa == 0 && rt == 0 && (if f & 1 == 0 { rs } else { rd }) == 0 => Ok((
            f,
            [READ_HI, WRITE_HI, READ_LO, WRITE_LO][(f - 16) as usize],
            Flow::Next,
            true,
            1,
        )),
        24..=31 if (f < 28 || wide) && !r6 && rd == 0 && sa == 0 => {
            Ok((f, WRITE_HI | WRITE_LO, Flow::Next, true, 2))
        }
        24..=31 if (f < 28 || wide) && r6 && matches!(sa, 2 | 3) => {
            Ok((w & 0x7ff, 0, Flow::Next, true, 3))
        }
        32..=39 | 42..=47 if sa == 0 && (f < 44 || wide) => Ok((f, 0, Flow::Next, true, 3)),
        48..=52 | 54 => Ok((f, 0, Flow::Conditional, true, 3)),
        _ => {
            let special = w & 0x7ff;
            if r6 && (0x50..=0x53).contains(&special) && rt == 0 && (special & 2 == 0 || wide) {
                Ok((special, 0, Flow::Next, true, 2))
            } else if r6 && matches!(special, 0x35 | 0x37) {
                Ok((special, 0, Flow::Next, true, 3))
            } else if r6 && (special & 0x73f == 5 || (wide && special & 0x73f == 0x15)) {
                Ok((special & 0x73f, 0, Flow::Next, true, 4))
            } else {
                Err(Error::Unsupported)
            }
        }
    }
}

#[inline]
fn recognize_regimm(
    r6: bool,
    wide: bool,
    w: u32,
    rs: u32,
    rt: u32,
) -> Result<(u32, u64, Flow, bool, u8)> {
    let code = w & 0xfc1f_0000;
    match rt {
        16 | 17 if r6 => {
            if rs != 0 {
                return Err(Error::Invalid);
            }
            let mods = DELAYED | LINK;
            if rt == 16 {
                Ok((code, mods, Flow::Next, true, u8::from(w & 0xffff != 0)))
            } else {
                Ok((code, mods, Flow::Call, true, 1))
            }
        }
        0..=3 | 16..=19 => {
            if r6 && rt > 1 {
                return Err(Error::Unsupported);
            }
            let mut mods = DELAYED | if rt & 2 != 0 { LIKELY } else { 0 };
            let flow = if rt >= 16 {
                if rs == 31 {
                    mods |= UNPREDICTABLE;
                }
                mods |= LINK;
                Flow::Call
            } else {
                Flow::Conditional
            };
            Ok((code, mods, flow, true, 2))
        }
        8..=12 | 14 if !r6 => Ok((code, 0, Flow::Conditional, true, 2)),
        6 | 30 if r6 && wide => Ok((code, 0, Flow::Next, true, 3)),
        23 if r6 && rs == 0 => Ok((code, 0, Flow::Trap, true, 1)),
        31 => Ok((0x041f_0000, 0, Flow::Next, true, 1)),
        _ => Err(Error::Unsupported),
    }
}

#[inline]
fn compact_branch_head(
    op: u32,
    code: u32,
    rs: u32,
    rt: u32,
    w: u32,
    mods: &mut u64,
    flow: &mut Flow,
) -> Result<(u32, u8)> {
    *mods |= COMPACT;
    match op {
        50 | 58 => {
            *flow = if op == 50 {
                Flow::Branch
            } else {
                *mods |= LINK;
                Flow::Call
            };
            return Ok((code, 1));
        }
        54 | 62 if rs == 0 => {
            *flow = if op == 62 {
                *mods |= LINK;
                Flow::Call
            } else if rt == 31 && w & 0xffff == 0 {
                Flow::Return
            } else {
                Flow::Indirect
            };
            return Ok((code | 1, 2));
        }
        _ => {}
    }
    *mods |= FORBIDDEN_NEXT;
    *flow = Flow::Conditional;
    match op {
        54 | 62 => Ok((code, 2)),
        8 | 24 if rs >= rt => Ok((code | 3, 3)),
        _ if rs == 0 || rs == rt => {
            if !matches!(op, 22 | 23) {
                if rt == 31 {
                    return Err(Error::Invalid);
                }
                *mods |= LINK;
                *flow = Flow::Call;
            }
            Ok((code | if rs == 0 { 1 } else { 2 }, 2))
        }
        _ => Ok((code | 4, 3)),
    }
}

#[inline]
fn recognize_cop0(
    profile: &Profile,
    r6: bool,
    wide: bool,
    w: u32,
    group: u32,
) -> Result<(u32, u64, Flow, bool, u8)> {
    if matches!(group, 0 | 2 | 4 | 6) || (wide && matches!(group, 1 | 5)) {
        if w & 0x7f8 != 0 {
            return Err(Error::Unsupported);
        }
        let avail = !matches!(group, 2 | 6) || (profile.options & XPA != 0);
        Ok((w & 0xffe0_0000, 0, Flow::Next, avail, 3))
    } else if w & 0xffe0_07ff == 0x4140_0000 || w & 0xffe0_07ff == 0x41c0_0000 {
        Ok((w & 0xffe0_07ff, 0, Flow::Next, true, 2))
    } else if group == 11 {
        match w & 0xffff {
            0x6000 | 0x6020 => Ok((w & 0xffe0_ffff, 0, Flow::Next, true, 1)),
            0x0004 | 0x0024 if r6 => Ok((w & 0xffe0_ffff, 0, Flow::Next, true, 1)),
            _ => Err(Error::Unsupported),
        }
    } else if w & 0xfe00_003f == 0x4200_0020 {
        Ok((0x4200_0020, 0, Flow::Next, true, 1))
    } else {
        let (flow, avail) = match w {
            0x4200_0001 | 0x4200_0002 | 0x4200_0006 | 0x4200_0008 => (Flow::Next, true),
            0x4200_0003 | 0x4200_0004 => (Flow::Next, r6 || profile.options & TLBINV != 0),
            0x4200_0018 | 0x4200_001f => (Flow::Return, true),
            0x4200_0058 => (Flow::Return, r6 || profile.options & LLB != 0),
            _ => return Err(Error::Unsupported),
        };
        Ok((w, 0, flow, avail, 0))
    }
}

#[inline]
#[allow(clippy::too_many_arguments)]
fn recognize_cop1(
    profile: &Profile,
    r6: bool,
    wide: bool,
    fr1: bool,
    no_fpu: bool,
    w: u32,
    kind: u32,
    rt: u32,
    rd: u32,
) -> Result<(u32, u64, Flow, bool, u8)> {
    let mut avail = !no_fpu;
    match kind {
        0..=7 => {
            if w & 0x7ff != 0 {
                return Err(Error::Invalid);
            }
            let from = kind < 4;
            match kind & 3 {
                1 => {
                    if !wide {
                        return Err(Error::Unsupported);
                    }
                    if !fr1 {
                        if r6 {
                            avail = false;
                        } else if rd & 1 != 0 {
                            return Err(Error::Invalid);
                        }
                    }
                }
                2 => match rd {
                    0 => {
                        if !from {
                            return Err(Error::Unsupported);
                        }
                    }
                    1 => {
                        if r6 || (!from && rt != 0) {
                            return Err(Error::Unsupported);
                        }
                        avail &= profile.options & UFR != 0;
                    }
                    4 => {
                        if r6 || from || rt != 0 {
                            return Err(Error::Unsupported);
                        }
                        avail &= profile.options & UFR != 0;
                    }
                    5 => {
                        if !r6 || (!from && rt != 0) {
                            return Err(Error::Unsupported);
                        }
                        avail &= profile.options & FRE != 0;
                    }
                    6 => {
                        if !r6 || from || rt != 0 {
                            return Err(Error::Unsupported);
                        }
                        avail &= profile.options & FRE != 0;
                    }
                    25 => {
                        if r6 {
                            return Err(Error::Unsupported);
                        }
                    }
                    26 | 28 | 31 => {}
                    _ => return Err(Error::Unsupported),
                },
                0 => {}
                _ => {
                    if !fr1 {
                        if r6 {
                            avail = false;
                        } else if rd & 1 != 0 {
                            return Err(Error::Invalid);
                        }
                    }
                }
            }
            Ok((w & 0xffe0_0000, 0, Flow::Next, avail, 2))
        }
        8 | 9 | 13 => {
            if r6 {
                if kind == 8 {
                    return Err(Error::Unsupported);
                }
                Ok((w & 0xffe0_0000, DELAYED, Flow::Conditional, avail, 2))
            } else {
                if kind != 8 {
                    return Err(Error::Unsupported);
                }
                let mods = DELAYED | if w & 0x20000 != 0 { LIKELY } else { 0 };
                Ok((w & 0xffe3_0000, mods, Flow::Conditional, avail, 2))
            }
        }
        22 => recognize_paired_op(profile, r6, fr1, avail, w, rt),
        16 if w & 63 == 38 => {
            if r6 {
                return Err(Error::Unsupported);
            }
            avail &= (profile.options & PAIRED_SINGLE != 0) && fr1;
            Ok((0x4600_0026, 0, Flow::Next, avail, 3))
        }
        16 | 17 | 20 | 21 => {
            let f = w & 63;
            let dbl = (kind & 1) != 0;
            let long = kind == 21 || f == 37 || (kind < 20 && (8..=11).contains(&f));
            let req_wide = long || (r6 && (dbl || f == 33));
            let eff_fr1 = fr1 || req_wide;
            avail &= !req_wide || fr1;
            if dbl && !eff_fr1 && (rd & 1 != 0) {
                return Err(Error::Invalid);
            }
            if r6 && kind >= 20 && f < 32 {
                if !is_r6_cmp_pred(f as usize) {
                    return Err(Error::Unsupported);
                }
                return Ok((w & 0xffe0_003f, 0, Flow::Next, avail, 3));
            }
            if matches!(f, 32 | 33 | 36 | 37) {
                if rt != 0 {
                    return Err(Error::Invalid);
                }
                let target = f - 16;
                if target == kind || (target >= 20 && kind >= 20) {
                    return Err(Error::Unsupported);
                }
                if (target & 1 != 0) && !eff_fr1 && (w & 0x40 != 0) {
                    return Err(Error::Invalid);
                }
                return Ok((w & 0xffe0_003f, 0, Flow::Next, avail, 2));
            }
            if kind >= 20 {
                return Err(Error::Unsupported);
            }
            if f >= 48 && !r6 {
                if w & 0xc0 != 0 || (dbl && !eff_fr1 && (rt & 1 != 0)) {
                    return Err(Error::Invalid);
                }
                return Ok((w & 0xffe0_003f, 0, Flow::Next, avail, 3));
            }
            if (8..=15).contains(&f) {
                if rt != 0 || (f < 12 && !eff_fr1 && (w & 0x40 != 0)) {
                    return Err(Error::Invalid);
                }
                return Ok((w & 0xffe0_003f, 0, Flow::Next, avail, 2));
            }
            if dbl && !eff_fr1 && (w & 0x40 != 0) {
                return Err(Error::Invalid);
            }
            match f {
                0..=3 => {
                    if dbl && !eff_fr1 && (rt & 1 != 0) {
                        return Err(Error::Invalid);
                    }
                    Ok((w & 0xffe0_003f, 0, Flow::Next, avail, 3))
                }
                4..=7 | 21 | 22 => {
                    if rt != 0 {
                        return Err(Error::Invalid);
                    }
                    Ok((w & 0xffe0_003f, 0, Flow::Next, avail, 2))
                }
                26 | 27 if r6 => {
                    if rt != 0 {
                        return Err(Error::Invalid);
                    }
                    Ok((w & 0xffe0_003f, 0, Flow::Next, avail, 2))
                }
                17 if !r6 && rt & 2 == 0 => {
                    Ok((w & 0xffe1_003f, CONDITIONAL_WRITE, Flow::Next, avail, 3))
                }
                18 | 19 if !r6 => Ok((w & 0xffe0_003f, CONDITIONAL_WRITE, Flow::Next, avail, 3)),
                16 | 20 | 23..=25 | 28..=31 if r6 => Ok((w & 0xffe0_003f, 0, Flow::Next, avail, 3)),
                _ => Err(Error::Unsupported),
            }
        }
        _ => Err(Error::Unsupported),
    }
}

#[inline]
fn recognize_paired_op(
    profile: &Profile,
    r6: bool,
    fr1: bool,
    mut avail: bool,
    w: u32,
    rt: u32,
) -> Result<(u32, u64, Flow, bool, u8)> {
    if r6 {
        return Err(Error::Unsupported);
    }
    avail &= (profile.options & PAIRED_SINGLE != 0) && fr1;
    let code = w & 0xffe0_003f;
    match w & 63 {
        0..=2 | 44..=47 => Ok((code, 0, Flow::Next, avail, 3)),
        5..=7 | 32 | 40 => {
            if rt != 0 {
                return Err(Error::Invalid);
            }
            Ok((code, 0, Flow::Next, avail, 2))
        }
        17 => {
            if rt & 2 != 0 {
                return Err(Error::Unsupported);
            }
            if (rt >> 2) & 1 != 0 {
                return Err(Error::Invalid);
            }
            Ok((
                code | (w & 0x10000),
                CONDITIONAL_WRITE,
                Flow::Next,
                avail,
                3,
            ))
        }
        18 | 19 => Ok((code, CONDITIONAL_WRITE, Flow::Next, avail, 3)),
        48..=63 if w & 0xc0 == 0 => {
            if (w >> 8) & 1 != 0 {
                return Err(Error::Invalid);
            }
            Ok((code, 0, Flow::Next, avail, 3))
        }
        _ => Err(Error::Unsupported),
    }
}

#[inline]
fn recognize_cop2(
    profile: &Profile,
    r6: bool,
    wide: bool,
    w: u32,
    group: u32,
) -> Result<(u32, u64, Flow, bool, u8)> {
    let avail = profile.options & COP2 != 0;
    let code = w & 0xffe0_0000;
    match group {
        0..=7 => {
            if matches!(group, 1 | 5) && !wide {
                return Err(Error::Unsupported);
            }
            Ok((code, 0, Flow::Next, avail, 3))
        }
        8 | 9 | 13 if (group == 8) != r6 => {
            if r6 {
                Ok((code, DELAYED, Flow::Conditional, avail, 2))
            } else {
                let mods = DELAYED | if (w >> 16 & 3) >= 2 { LIKELY } else { 0 };
                Ok((w & 0xffe3_0000, mods, Flow::Conditional, avail, 2))
            }
        }
        10 | 11 | 14 | 15 if r6 => Ok((code, 0, Flow::Next, avail, 2)),
        16..=31 => Ok((0x4a00_0000, 0, Flow::Next, avail, 1)),
        _ => Err(Error::Unsupported),
    }
}

#[inline]
fn recognize_cop1x(
    profile: &Profile,
    r6: bool,
    fr1: bool,
    no_fpu: bool,
    w: u32,
    rd: u32,
    sa: u32,
) -> Result<(u32, u64, Flow, bool, u8)> {
    if r6 {
        return Err(Error::Unsupported);
    }
    let mut avail = !no_fpu;
    let f = w & 63;
    match f {
        15 => {
            if w & 0x7c0 != 0 {
                return Err(Error::Invalid);
            }
            Ok((0x4c00_000f, 0, Flow::Next, avail, 2))
        }
        30 | 38 | 46 | 54 | 62 => {
            avail &= (profile.options & PAIRED_SINGLE != 0) && fr1;
            Ok((w & 0xfc00_003f, 0, Flow::Next, avail, 4))
        }
        0..=31 => {
            if !matches!(f, 0 | 1 | 5 | 8 | 9 | 13) {
                return Err(Error::Unsupported);
            }
            let load = f & 8 == 0;
            let (ft, unused) = if load { (sa, rd) } else { (rd, sa) };
            if unused != 0 {
                return Err(Error::Invalid);
            }
            if matches!(f, 5 | 13) {
                if !fr1 {
                    avail = false;
                }
            } else if (f & 1 != 0) && !fr1 && (ft & 1 != 0) {
                return Err(Error::Invalid);
            }
            Ok((w & 0xfc00_003f, 0, Flow::Next, avail, 2))
        }
        _ => {
            if f & 6 != 0 {
                return Err(Error::Unsupported);
            }
            if (f & 1 != 0) && !fr1 && ((w >> 6 | w >> 11 | w >> 16 | w >> 21) & 1 != 0) {
                return Err(Error::Invalid);
            }
            Ok((w & 0xfc00_003f, 0, Flow::Next, avail, 4))
        }
    }
}

#[inline]
fn recognize_special2(
    r6: bool,
    wide: bool,
    w: u32,
    rt: u32,
    rd: u32,
) -> Result<(u32, u64, Flow, bool, u8)> {
    if r6 {
        return Err(Error::Unsupported);
    }
    let special = w & 0x7ff;
    if special == 2 {
        Ok((0x7000_0002, WRITE_HI | WRITE_LO, Flow::Next, true, 3))
    } else if w & 63 == 63 {
        Ok((0x7000_003f, 0, Flow::Trap, true, 1))
    } else if matches!(special, 0x20 | 0x21 | 0x24 | 0x25) && (special & 4 == 0 || wide) {
        if rd == rt {
            Ok((0x7000_0000 | special, 0, Flow::Next, true, 2))
        } else {
            Ok((0x7000_0000 | special, UNPREDICTABLE, Flow::Next, true, 3))
        }
    } else if matches!(w & 0xffff, 0 | 1 | 4 | 5) {
        Ok((
            0x7000_0000 | special,
            READ_HI | READ_LO | WRITE_HI | WRITE_LO,
            Flow::Next,
            true,
            2,
        ))
    } else {
        Err(Error::Unsupported)
    }
}

#[inline]
#[allow(clippy::too_many_arguments)]
fn recognize_special3(
    profile: &Profile,
    r6: bool,
    wide: bool,
    w: u32,
    rs: u32,
    rt: u32,
    rd: u32,
    sa: u32,
) -> Result<(u32, u64, Flow, bool, u8)> {
    let f = w & 63;
    if f < 8 {
        let double = !matches!(f, 0 | 4);
        if double && !wide {
            return Err(Error::Unsupported);
        }
        let pos = sa + if matches!(f, 2 | 6) { 32 } else { 0 };
        let high = rd + if matches!(f, 1 | 5 | 6) { 32 } else { 0 };
        let size = if f >= 4 {
            high.checked_sub(pos).ok_or(Error::Invalid)? + 1
        } else {
            high + 1
        };
        if pos + size > if double { 64 } else { 32 } {
            return Err(Error::Invalid);
        }
        return Ok((0x7c00_0000 | f, 0, Flow::Next, true, 4));
    }
    if f == 0x3b && rs == 0 && w & 0x600 == 0 && (r6 || w & 0x1c0 == 0) {
        return Ok((0x7c00_003b, 0, Flow::Next, true, 3));
    }
    if matches!(f, 0x20 | 0x24) {
        let double = w & 4 != 0;
        if double && !wide {
            return Err(Error::Unsupported);
        }
        let mask = if double { 7 } else { 3 };
        if r6 && sa & !mask == 8 {
            return Ok((
                0x7c00_0000 | ((w & 0x7ff) & !(mask << 6)),
                0,
                Flow::Next,
                true,
                4,
            ));
        }
        if rs != 0 {
            return Err(Error::Unsupported);
        }
        let ok = matches!((double, sa), (_, 2) | (true, 5) | (false, 16 | 24)) || (r6 && sa == 0);
        if ok {
            return Ok((0x7c00_0000 | (w & 0x7ff), 0, Flow::Next, true, 2));
        }
        return Err(Error::Unsupported);
    }
    let eva = profile.options & EVA != 0;
    let xnp = profile.options & XNP != 0;
    let sel = w & 127;
    if matches!(f, 0x1e | 0x2e | 0x26 | 0x27 | 0x36 | 0x37) {
        let (is_double, is_store, is_eva, is_pair) = match sel {
            0x2e => (false, false, true, false),
            0x1e => (false, true, true, false),
            0x36 if r6 => (false, false, false, false),
            0x26 if r6 => (false, true, false, false),
            0x37 if r6 => (true, false, false, false),
            0x27 if r6 => (true, true, false, false),
            _ if r6 => match w & 0x7ff {
                0x76 => (false, false, false, true),
                0x66 => (false, true, false, true),
                0x77 => (true, false, false, true),
                0x67 => (true, true, false, true),
                0x6e => (false, false, true, true),
                0x5e => (false, true, true, true),
                _ => return Err(Error::Unsupported),
            },
            _ => return Err(Error::Unsupported),
        };
        if is_double && !wide {
            return Err(Error::Unsupported);
        }
        let mut mods = RESERVATION | if is_store { CONDITIONAL_WRITE } else { 0 };
        if is_pair && !is_store && rt == rd && rt != 0 {
            mods |= PAIR_UNPREDICTABLE;
        }
        let avail = !((is_pair && xnp) || (is_eva && !eva));
        return Ok((
            0x7c00_0000 | sel,
            mods,
            Flow::Next,
            avail,
            if is_pair { 3 } else { 2 },
        ));
    }
    match sel {
        0x25 | 0x35 if r6 => Ok((0x7c00_0000 | sel, 0, Flow::Next, true, 2)),
        0x19 | 0x1a | 0x21 | 0x22 if !r6 => Ok((0x7c00_0000 | sel, PARTIAL, Flow::Next, eva, 2)),
        0x1b | 0x23 | 0x28 | 0x29 | 0x2c | 0x2d | 0x2f | 0x1c | 0x1d | 0x1f => {
            Ok((0x7c00_0000 | sel, 0, Flow::Next, eva, 2))
        }
        _ => Err(Error::Unsupported),
    }
}

/// Validate incoming delay-slot state for standard 32-bit MIPS encodings.
#[inline(never)]
fn slot_check_nonzero(fast_cfg: u8, slot_a_base: u64, ip: u64, state: State) -> (bool, u32) {
    let likely = state.a & 16;
    let prev_ip = if fast_cfg & CFG_WIDE != 0 {
        ip.wrapping_sub(4)
    } else {
        ip.wrapping_sub(4) as u32 as u64
    };
    let bad = ((state.a ^ (slot_a_base | likely))
        | (state.b ^ prev_ip)
        | u64::from((likely != 0) & (fast_cfg & CFG_R6 != 0)))
        != 0;
    let slot_bits = (1u32 << 19) | ((likely as u32) << 16);
    (bad, slot_bits)
}

#[inline(always)]
pub(crate) fn slot_check(fast_cfg: u8, slot_a_base: u64, ip: u64, state: State) -> (bool, u32) {
    if (state.a | state.b) == 0 {
        return (false, 0);
    }
    slot_check_nonzero(fast_cfg, slot_a_base, ip, state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{FP64, MIPS32, MIPS64, address_ref, decode_checked, slot_desc_from_mods};

    #[test]
    fn fast_recognizer_matches_decode_on_all_standard_forms() {
        let std_pre = FP64 | PAIRED_SINGLE | UFR | EVA | COP2 | LLB | XPA | TLBINV;
        let std_r6 = R6 | FRE | EVA | COP2;
        let domains = [
            ("mips32", MIPS32.with_options(std_pre)),
            ("mips64", MIPS64.with_options(std_pre)),
            ("mips32r6", MIPS32.with_options(std_r6)),
            ("mips64r6", MIPS64.with_options(std_r6)),
        ];
        let text = include_str!("../FORMS.psv");
        let mut checked = 0usize;
        let mut fast_hits_32 = 0usize;
        for line in text.lines().skip(1) {
            let mut parts = line.split('|');
            let Some(domain) = parts.next() else { continue };
            let _ = parts.next();
            let _ = parts.next();
            let Some(hex) = parts.next() else { continue };
            let Some((_, p)) = domains.iter().find(|(d, _)| *d == domain) else {
                continue;
            };
            let bytes = [
                u8::from_str_radix(&hex[0..2], 16).unwrap(),
                u8::from_str_radix(&hex[2..4], 16).unwrap(),
                u8::from_str_radix(&hex[4..6], 16).unwrap(),
                u8::from_str_radix(&hex[6..8], 16).unwrap(),
            ];
            let w = u32::from_le_bytes(bytes);
            let cfg = fast_cfg_of(p);
            if domain == "mips32" {
                let idx = flat_index(w);
                let (zf, _) = &TABLES[0];
                let e = zf[idx];
                if ((e >> 32) as i32) >= 0 && (w & (e as u32)) == 0 {
                    fast_hits_32 += 1;
                }
            }
            let (want, _) = decode_checked(*p, &bytes, 0x1000, State::default(), true).unwrap();
            let packed = recognize_std_fast_u64(p, cfg, unavail_mask_u16(p, cfg), w);
            assert!((packed as i64) >= 0, "{domain} {hex} {}", want.mnemonic);
            let code = packed as u32;
            let flow = ((packed >> 32) & 7) as u8;
            let avail = ((packed >> 35) & 1) != 0;
            let rf = ((packed >> 36) & 15) as u8;
            assert_eq!(code, want.code, "{domain} {hex} {}", want.mnemonic);
            assert_eq!(flow, want.flow as u8, "{domain} {hex} {}", want.mnemonic);
            assert_eq!(avail, want.available, "{domain} {hex} {}", want.mnemonic);
            assert_eq!(rf & RF_DELAYED != 0, want.modifiers & DELAYED != 0);
            assert_eq!(rf & RF_LIKELY != 0, want.modifiers & LIKELY != 0);
            assert_eq!(rf & RF_COMPACT != 0, want.modifiers & COMPACT != 0);
            let head = recognize_std_head(p, cfg, unavail_mask_u16(p, cfg), w).unwrap();
            assert_eq!(head.code, want.code);
            assert_eq!(head.modifiers, want.modifiers);
            assert_eq!(head.flow, want.flow);
            assert_eq!(head.available, want.available);
            assert_eq!(head.op_count as usize, want.operands().len());
            assert_eq!(slot_desc_from_mods(head.modifiers), 0);
            assert_eq!(address_ref(p, 0x1000), 0x1000);
            checked += 1;
        }
        assert_eq!(checked, 309 + 356 + 282 + 336);
        assert!(
            fast_hits_32 >= 295,
            "expected >=295/309 flat hits on mips32, got {fast_hits_32}/309"
        );
        // Check inline dynamic flags: rs=31 vs rs!=31 on bltzal..bgezall, bit 17 on bc1*/bc2*, rd==rt vs rd!=rt on clz/clo/dclz/dclo
        let dyn_words = [
            0x0410_0001u32, // bltzal $zero
            0x07f0_0001,    // bltzal $ra
            0x0411_0001,    // bgezal $zero
            0x07f1_0001,    // bgezal $ra
            0x0412_0001,    // bltzall $zero
            0x07f2_0001,    // bltzall $ra
            0x0413_0001,    // bgezall $zero
            0x07f3_0001,    // bgezall $ra
            0x4500_0001,    // bc1f
            0x4501_0001,    // bc1t
            0x4502_0001,    // bc1fl
            0x4503_0001,    // bc1tl
            0x4900_0001,    // bc2f
            0x4901_0001,    // bc2t
            0x4902_0001,    // bc2fl
            0x4903_0001,    // bc2tl
            0x7020_0820,    // clz rd==rt
            0x7020_1020,    // clz rd!=rt
            0x7020_0821,    // clo rd==rt
            0x7020_1021,    // clo rd!=rt
            0x7020_0824,    // dclz rd==rt
            0x7020_1024,    // dclz rd!=rt
            0x7020_0825,    // dclo rd==rt
            0x7020_1025,    // dclo rd!=rt
        ];
        for (dom_idx, p) in [
            (0usize, MIPS32.with_options(std_pre)),
            (2, MIPS64.with_options(std_pre)),
        ] {
            let cfg = fast_cfg_of(&p);
            let umask = unavail_mask_u16(&p, cfg);
            for &w in &dyn_words {
                if dom_idx == 0 && matches!(w & 0x7ff, 0x24 | 0x25) {
                    continue;
                }
                let bytes = w.to_le_bytes();
                let (want, want_next) =
                    decode_checked(p, &bytes, 0x1000, State::default(), true).unwrap();
                let head = recognize_std_head(&p, cfg, umask, w).unwrap();
                assert_eq!(head.code, want.code, "w={w:#010x}");
                assert_eq!(head.modifiers, want.modifiers, "w={w:#010x}");
                assert_eq!(head.flow, want.flow, "w={w:#010x}");
                assert_eq!(head.available, want.available, "w={w:#010x}");
                assert_eq!(head.op_count as usize, want.operands().len(), "w={w:#010x}");
                let (inst, got_next) = crate::CompactDecoder::new(p)
                    .unwrap()
                    .decode_inst_state(&bytes, 0x1000, State::default(), true)
                    .unwrap();
                assert_eq!(got_next, want_next, "next state w={w:#010x}");
                assert_eq!(inst.code(), want.code, "inst.code w={w:#010x}");
                assert_eq!(inst.modifiers(), want.modifiers, "inst.mods w={w:#010x}");
                assert_eq!(
                    inst.operand_count(),
                    want.operands().len(),
                    "inst.ops w={w:#010x}"
                );
            }
        }
    }
}
