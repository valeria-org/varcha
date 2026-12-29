//! `const`-derived compact flat lookup table for 4-byte classic Power instructions.
//!
//! Direct primary opcodes resolve inside [`TOP_DESC`] (`256` B) or small
//! inline checks (`cmpli`, `cmpi`, `bc`, `blr`). Sub-tables for `op=4`,
//! `op=18`, `op=30`, `op=31`, `op=57`, `op=58`, `op=59`, `op=60` (indexed by
//! `(w0 >> 2) & 511`), `op=61`, `op=62`, and `op=63` fit in
//! `4,680 × 4 = 18,720` B (`< 40%` of a `48` KB L1d cache) using a 16-entry
//! `ZERO_MASKS` palette with zero external data or code generators.
//! Entries with dynamic constraints, reserved-bit violations, or missing
//! profile features fall back to [`crate::recognize_classic_4b_mode_opts`] so
//! error reporting stays identical bit-for-bit.

use crate::{
    POWER10, ok_head, recognize_classic_4b_mode_opts, vec_has_p8, vec_has_p9, vec_has_vmx,
    vec_has_vsx,
};
use varcha_core::Flow;

const F_SLOW_U32: u32 = 1 << 31;

const REQ_64: u8 = 1 << 0;
const REQ_VMX: u8 = 1 << 1;
const REQ_VSX: u8 = 1 << 2;
const REQ_P8: u8 = 1 << 3;
const REQ_P9: u8 = 1 << 4;
const REQ_P10: u8 = 1 << 5;
const REQ_VMX128: u8 = 1 << 6;

const BASE_OP31: usize = 0; // 1024 (xo = (w0 >> 1) & 1023)
const BASE_OP59: usize = 1024; // 32 (xo5 = (w0 >> 1) & 31)
const BASE_OP63: usize = 1056; // 1024 (xo = (w0 >> 1) & 1023)
const BASE_OP4: usize = 2080; // 2048 (k = w0 & 2047)
const BASE_OP60: usize = 4128; // 512 (k >> 2 = (w0 >> 2) & 511)
const BASE_OP18: usize = 4640; // 4 (w0 & 3)
const BASE_OP30: usize = 4644; // 16 ((w0 >> 1) & 15)
const BASE_OP57: usize = 4660; // 4 (w0 & 3)
const BASE_OP58: usize = 4664; // 4 (w0 & 3)
const BASE_OP61: usize = 4668; // 8 (w0 & 7)
const BASE_OP62: usize = 4676; // 4 (w0 & 3)
const TABLE_LEN: usize = 4680;

const SLOW_IDX: u32 = TABLE_LEN as u32;
const TD_DIRECT: u32 = 1 << 31;

// Primary opcode descriptor:
// - If bit 31 (`TD_DIRECT`) is set: direct primary op; bits 0..3 = ops, bit 3 = rc_mask.
// - Else: bits 0..13 = table base offset (or SLOW_IDX), bits 13..16 = shift, bits 16..27 = mask.
const fn td(base: usize, shift: u32, mask: u32) -> u32 {
    (base as u32) | (shift << 13) | (mask << 16)
}

const fn td_direct(ops: u32, rc_mask: u32) -> u32 {
    TD_DIRECT | (ops & 7) | ((rc_mask & 1) << 3)
}

const TOP_DESC: [u32; 64] = {
    let mut t = [td(SLOW_IDX as usize, 0, 0); 64];
    let prim_3 = [7usize, 8, 12, 13, 14, 15, 24, 25, 26, 27, 28, 29];
    let mut i = 0;
    while i < prim_3.len() {
        t[prim_3[i]] = td_direct(3, 0);
        i += 1;
    }
    let prim_5 = [20usize, 21, 23];
    let mut i = 0;
    while i < prim_5.len() {
        t[prim_5[i]] = td_direct(5, 1);
        i += 1;
    }
    let prim_mem = [32usize, 34, 36, 38, 40, 42, 44, 48, 50, 52, 54];
    let mut i = 0;
    while i < prim_mem.len() {
        t[prim_mem[i]] = td_direct(2, 0);
        i += 1;
    }
    t[4] = td(BASE_OP4, 0, 2047);
    t[18] = td(BASE_OP18, 0, 3);
    t[30] = td(BASE_OP30, 1, 15);
    t[31] = td(BASE_OP31, 1, 1023);
    t[57] = td(BASE_OP57, 0, 3);
    t[58] = td(BASE_OP58, 0, 3);
    t[59] = td(BASE_OP59, 1, 31);
    t[60] = td(BASE_OP60, 2, 511);
    t[61] = td(BASE_OP61, 0, 7);
    t[62] = td(BASE_OP62, 0, 3);
    t[63] = td(BASE_OP63, 1, 1023);
    t
};

const ZERO_MASKS: [u32; 16] = [
    0,
    1,
    1 << 10,
    0x0000_07c0,
    0x0000_f800,
    0x0000_f801,
    0x0010_0000,
    0x0018_0000,
    0x001c_0000,
    0x001c_0004,
    0x001f_0000,
    0x001f_07c0,
    0x0060_0001,
    0x03e0_0001,
    0x0020_0000,
    0,
];

const fn zero_idx(mask: u32) -> u32 {
    let mut i = 0usize;
    while i < 15 {
        if ZERO_MASKS[i] == mask {
            return i as u32;
        }
        i += 1;
    }
    panic!("unlisted zero_mask in ZERO_MASKS palette")
}

// Compact `u32` entry layout:
// - bits 0..11:  code_low (11 bits)
// - bit  11:     rc_mask (1 bit: 0 or 1)
// - bits 12..16: zero_idx (4 bits into ZERO_MASKS)
// - bits 16..19: ops (3 bits)
// - bits 19..26: req (7 bits: REQ_64..REQ_VMX128)
// - bits 26..29: flow (3 bits: Flow as u32)
// - bit  31:     F_SLOW_U32
const fn pack_entry_flow(
    zero_mask: u32,
    code_low: u32,
    rc_mask: u32,
    flow: Flow,
    ops: u32,
    req: u8,
) -> u32 {
    debug_assert!(rc_mask <= 1);
    (code_low & 0x7ff)
        | ((rc_mask & 1) << 11)
        | (zero_idx(zero_mask) << 12)
        | ((ops & 7) << 16)
        | ((req as u32) << 19)
        | ((flow as u32 & 7) << 26)
}

const fn pack_entry(zero_mask: u32, code_low: u32, rc_mask: u32, ops: u32, req: u8) -> u32 {
    pack_entry_flow(zero_mask, code_low, rc_mask, Flow::Next, ops, req)
}

const fn set_list(
    t: &mut [u32; TABLE_LEN],
    base: usize,
    xos: &[usize],
    zero: u32,
    rc: u32,
    ops: u32,
    req: u8,
) {
    let mut i = 0;
    while i < xos.len() {
        let xo = xos[i];
        t[base + xo] = pack_entry(zero, (xo as u32) << 1, rc, ops, req);
        i += 1;
    }
}

const fn build_table() -> [u32; TABLE_LEN] {
    let mut t = [F_SLOW_U32; TABLE_LEN];

    // op = 31 (`BASE_OP31 + xo`).
    let mut xo = 0usize;
    while xo < 1024 {
        if (xo & 31) == 15 {
            t[BASE_OP31 + xo] = pack_entry(1, 30, 0, 4, 0);
        }
        xo += 1;
    }
    set_list(
        &mut t,
        BASE_OP31,
        &[28, 60, 444, 412, 316, 124, 476, 284, 24, 536, 792],
        0,
        1,
        3,
        0,
    );
    set_list(&mut t, BASE_OP31, &[27, 539, 794], 0, 1, 3, REQ_64);
    set_list(&mut t, BASE_OP31, &[11, 75], 0, 1, 3, 0);
    set_list(&mut t, BASE_OP31, &[9, 73], 0, 1, 3, REQ_64);
    set_list(
        &mut t,
        BASE_OP31,
        &[
            8, 10, 40, 136, 138, 266, 235, 395, 427, 459, 491, 520, 522, 552, 648, 650, 778, 747,
            907, 939, 971, 1003,
        ],
        0,
        1,
        3,
        0,
    );
    set_list(
        &mut t,
        BASE_OP31,
        &[233, 393, 425, 457, 489, 745, 905, 937, 969, 1001],
        0,
        1,
        3,
        REQ_64,
    );
    set_list(
        &mut t,
        BASE_OP31,
        &[104, 200, 202, 232, 234, 616, 712, 714, 744, 746],
        0x0000_f800,
        1,
        2,
        0,
    );
    set_list(&mut t, BASE_OP31, &[267, 779], 1, 0, 3, REQ_P9);
    set_list(&mut t, BASE_OP31, &[265, 777], 1, 0, 3, REQ_64 | REQ_P9);
    set_list(&mut t, BASE_OP31, &[26, 922, 954], 0x0000_f800, 1, 2, 0);
    set_list(&mut t, BASE_OP31, &[58, 986], 0x0000_f800, 1, 2, REQ_64);
    set_list(&mut t, BASE_OP31, &[538], 0x0000_f800, 1, 2, REQ_P9);
    set_list(
        &mut t,
        BASE_OP31,
        &[570],
        0x0000_f800,
        1,
        2,
        REQ_64 | REQ_P9,
    );
    t[BASE_OP31 + 824] = pack_entry(0, 824 << 1, 1, 3, 0);
    t[BASE_OP31 + 826] = pack_entry(0, 826 << 1, 1, 3, REQ_64);
    t[BASE_OP31 + 827] = pack_entry(0, 826 << 1, 1, 3, REQ_64);
    t[BASE_OP31 + 890] = pack_entry(0, 890 << 1, 1, 3, REQ_64 | REQ_P9);
    t[BASE_OP31 + 891] = pack_entry(0, 890 << 1, 1, 3, REQ_64 | REQ_P9);
    set_list(&mut t, BASE_OP31, &[122, 378, 154], 0x0000_f801, 0, 2, 0);
    set_list(&mut t, BASE_OP31, &[506, 186], 0x0000_f801, 0, 2, REQ_64);
    t[BASE_OP31 + 508] = pack_entry(1, 508 << 1, 0, 3, 0);
    t[BASE_OP31 + 252] = pack_entry(1, 252 << 1, 0, 3, REQ_64);
    set_list(&mut t, BASE_OP31, &[54, 982, 1014], 0x03e0_0001, 0, 1, 0);
    set_list(&mut t, BASE_OP31, &[246, 278], 1, 0, 2, 0);
    set_list(
        &mut t,
        BASE_OP31,
        &[87, 279, 343, 23, 215, 407, 151, 790, 918, 534, 662],
        1,
        0,
        2,
        0,
    );
    set_list(
        &mut t,
        BASE_OP31,
        &[21, 149, 341, 532, 660],
        1,
        0,
        2,
        REQ_64,
    );
    set_list(&mut t, BASE_OP31, &[52, 116, 20], 0, 0, 3, 0);
    t[BASE_OP31 + 84] = pack_entry(0, 84 << 1, 0, 3, REQ_64);
    set_list(
        &mut t,
        BASE_OP31,
        &[535, 599, 663, 727, 855, 887, 983],
        1,
        0,
        2,
        0,
    );
    set_list(
        &mut t,
        BASE_OP31,
        &[7, 39, 71, 103, 135, 167, 199, 231, 359, 487],
        1,
        0,
        2,
        REQ_VMX,
    );
    set_list(
        &mut t,
        BASE_OP31,
        &[519, 551, 647, 679, 775, 807, 903, 935],
        1,
        0,
        2,
        REQ_VMX128,
    );
    set_list(
        &mut t,
        BASE_OP31,
        &[332, 588, 716, 780, 844, 908, 972],
        0,
        0,
        2,
        REQ_VSX,
    );
    set_list(&mut t, BASE_OP31, &[12, 76, 140, 524, 652], 0, 0, 2, REQ_P8);
    set_list(
        &mut t,
        BASE_OP31,
        &[51, 115, 179, 211, 243],
        0x0000_f800,
        0,
        2,
        REQ_P8,
    );
    set_list(
        &mut t,
        BASE_OP31,
        &[268, 396, 364, 812, 876, 940, 1004],
        0,
        0,
        2,
        REQ_P9,
    );
    set_list(&mut t, BASE_OP31, &[307, 403], 0x0000_f800, 0, 2, REQ_P9);
    t[BASE_OP31 + 435] = pack_entry(0, 435 << 1, 0, 3, REQ_P9);

    // op = 59 (`BASE_OP59 + xo5`).
    let mut xo5 = 0usize;
    while xo5 < 32 {
        t[BASE_OP59 + xo5] = match xo5 {
            18 | 20 | 21 => pack_entry(0x0000_07c0, (xo5 as u32) << 1, 1, 3, 0),
            25 => pack_entry(0x0000_f800, (xo5 as u32) << 1, 1, 3, 0),
            22 | 24 | 26 => pack_entry(0x001f_07c0, (xo5 as u32) << 1, 1, 2, 0),
            28..=31 => pack_entry(0, (xo5 as u32) << 1, 1, 4, 0),
            _ => F_SLOW_U32,
        };
        xo5 += 1;
    }

    // op = 63 (`BASE_OP63 + xo`).
    let mut xo = 0usize;
    while xo < 1024 {
        let xo5 = xo & 31;
        t[BASE_OP63 + xo] = if matches!(xo5, 2..=5) {
            F_SLOW_U32
        } else {
            match xo5 {
                18 | 20 | 21 => pack_entry(0x0000_07c0, (xo5 as u32) << 1, 1, 3, 0),
                25 => pack_entry(0x0000_f800, (xo5 as u32) << 1, 1, 3, 0),
                22 | 24 | 26 => pack_entry(0x001f_07c0, (xo5 as u32) << 1, 1, 2, 0),
                28..=31 | 23 => pack_entry(0, (xo5 as u32) << 1, 1, 4, 0),
                _ => match xo {
                    0 | 32 => pack_entry(0x0060_0001, (xo as u32) << 1, 0, 3, 0),
                    8 => pack_entry(0, (xo as u32) << 1, 1, 3, 0),
                    12 | 14 | 15 | 40 | 72 | 136 | 142 | 143 | 264 | 392 | 424 | 456 | 488
                    | 814 | 815 | 846 | 942 | 943 | 974 => {
                        pack_entry(0x001f_0000, (xo as u32) << 1, 1, 2, 0)
                    }
                    _ => F_SLOW_U32,
                },
            }
        };
        xo += 1;
    }

    // op = 4 (`BASE_OP4 + k`).
    let mut k = 0usize;
    while k < 2048 {
        let k6 = k & 63;
        t[BASE_OP4 + k] = match k6 {
            48 | 49 | 51 => pack_entry(0, k6 as u32, 0, 4, REQ_64 | REQ_P9),
            0x20..=0x22 | 0x24..=0x2b | 0x2e | 0x2f => pack_entry(0, k6 as u32, 0, 4, REQ_VMX),
            0x2c => pack_entry(1 << 10, 0x2c, 0, 4, REQ_VMX),
            0x2d | 0x3c..=0x3f => pack_entry(0, k6 as u32, 0, 4, REQ_P8),
            0x23 | 0x3b => pack_entry(0, k6 as u32, 0, 4, REQ_P9),
            6 | 7 => match k & 1023 {
                0x006 | 0x046 | 0x086 | 0x0c6 | 0x1c6 | 0x206 | 0x246 | 0x286 | 0x2c6 | 0x306
                | 0x346 | 0x386 | 0x3c6 => pack_entry(0, k as u32, 0, 3, REQ_VMX),
                0x0c7 | 0x2c7 | 0x3c7 => pack_entry(0, k as u32, 0, 3, REQ_P8),
                0x007 | 0x047 | 0x087 | 0x107 | 0x147 | 0x187 => {
                    pack_entry(0, k as u32, 0, 3, REQ_P9)
                }
                0x1c7 | 0x287 | 0x387 => pack_entry(0, k as u32, 0, 3, REQ_P10),
                _ => F_SLOW_U32,
            },
            _ => match k {
                0x000 | 0x040 | 0x080 | 0x180 | 0x200 | 0x240 | 0x280 | 0x300 | 0x340 | 0x380
                | 0x400 | 0x440 | 0x480 | 0x580 | 0x600 | 0x640 | 0x680 | 0x700 | 0x740 | 0x780
                | 0x404 | 0x444 | 0x484 | 0x4c4 | 0x504 | 0x00a | 0x04a | 0x40a | 0x44a | 0x00c
                | 0x04c | 0x08c | 0x10c | 0x14c | 0x18c | 0x40c | 0x44c | 0x004 | 0x044 | 0x084
                | 0x104 | 0x144 | 0x184 | 0x1c4 | 0x204 | 0x244 | 0x284 | 0x2c4 | 0x304 | 0x344
                | 0x384 => pack_entry(0, k as u32, 0, 3, REQ_VMX),
                0x0c0 | 0x100 | 0x4c0 | 0x500 | 0x544 | 0x584 | 0x684 | 0x5c4 | 0x6c4 | 0x0c4
                | 0x3c4 | 0x089 => pack_entry(0, k as u32, 0, 3, REQ_P8),
                0x30c | 0x34c | 0x38c => pack_entry(0x0000_f800, k as u32, 0, 2, REQ_VMX),
                0x20c => pack_entry(0x0010_0000, k as u32, 0, 3, REQ_VMX),
                0x24c => pack_entry(0x0018_0000, k as u32, 0, 3, REQ_VMX),
                0x28c => pack_entry(0x001c_0000, k as u32, 0, 3, REQ_VMX),
                _ => F_SLOW_U32,
            },
        };
        k += 1;
    }

    // op = 60 (`BASE_OP60 + (k >> 2)`). Bits 0..2 never select forms in op=60;
    // bit 2 is checked via `zero_mask = 0x001c_0004` on `0x290`.
    let mut k4 = 0usize;
    while k4 < 512 {
        let k = k4 << 2;
        let c = k & 0x4f8;
        t[BASE_OP60 + k4] = if (k & 0x30) == 0x30 {
            pack_entry(0, 0x30, 0, 4, REQ_VSX)
        } else if c == 0x10 || c == 0x50 {
            pack_entry(0, c as u32, 0, 4, REQ_VSX)
        } else if (k & 0x38) == 8 {
            let code = k & !7;
            let req = if (code & 0x300) == 0 { REQ_P8 } else { REQ_VSX };
            pack_entry(0, code as u32, 0, 3, req)
        } else if (k & 0x20) == 0 && !matches!(k & !7, 0x290 | 0x2d0) {
            let code = k & !7;
            match code {
                0x100 | 0x140 | 0x180 | 0x1c0 | 0x200 | 0x240 | 0x280 | 0x2c0 | 0x300 | 0x340
                | 0x380 | 0x3c0 | 0x500 | 0x540 | 0x580 | 0x600 | 0x640 | 0x680 | 0x700 | 0x740
                | 0x780 | 0x090 | 0x190 | 0x410 | 0x450 | 0x490 | 0x4d0 | 0x510 => {
                    pack_entry(0, code as u32, 0, 3, REQ_VSX)
                }
                0x000 | 0x040 | 0x080 | 0x0c0 | 0x550 | 0x590 | 0x5d0 => {
                    pack_entry(0, code as u32, 0, 3, REQ_P8)
                }
                _ => F_SLOW_U32,
            }
        } else if (k & !3) == 0x290 {
            pack_entry(0x001c_0004, 0x290, 0, 3, REQ_VSX)
        } else {
            F_SLOW_U32
        };
        k4 += 1;
    }

    // op = 18 (`BASE_OP18 + (w0 & 3)`).
    let mut sub = 0usize;
    while sub < 4 {
        let flow = if sub & 1 != 0 {
            Flow::Call
        } else {
            Flow::Branch
        };
        t[BASE_OP18 + sub] = pack_entry_flow(0, sub as u32, 0, flow, 1, 0);
        sub += 1;
    }

    // op = 30 (`BASE_OP30 + ((w0 >> 1) & 15)`).
    let mut sub = 0usize;
    while sub < 16 {
        let key = if (sub & 8) == 0 {
            (sub << 1) & 28
        } else {
            sub << 1
        };
        t[BASE_OP30 + sub] = if key <= 18 {
            pack_entry(0, key as u32, 1, 4, REQ_64)
        } else {
            F_SLOW_U32
        };
        sub += 1;
    }

    // op = 57 (`BASE_OP57 + (w0 & 3)`).
    t[BASE_OP57] = pack_entry(0x0020_0000, 0, 0, 2, 0);
    t[BASE_OP57 + 1] = F_SLOW_U32;
    t[BASE_OP57 + 2] = pack_entry(0, 2, 0, 2, REQ_P9);
    t[BASE_OP57 + 3] = pack_entry(0, 3, 0, 2, REQ_P9);

    // op = 58 (`BASE_OP58 + (w0 & 3)`).
    t[BASE_OP58] = pack_entry(0, 0, 0, 2, REQ_64);
    t[BASE_OP58 + 1] = F_SLOW_U32;
    t[BASE_OP58 + 2] = pack_entry(0, 2, 0, 2, REQ_64);
    t[BASE_OP58 + 3] = F_SLOW_U32;

    // op = 61 (`BASE_OP61 + (w0 & 7)`).
    let mut sub = 0usize;
    while sub < 8 {
        t[BASE_OP61 + sub] = if (sub & 2) != 0 {
            pack_entry(0, (sub & 3) as u32, 0, 2, REQ_P9)
        } else if (sub & 3) == 1 {
            pack_entry(0, sub as u32, 0, 2, REQ_P9)
        } else if (sub & 3) == 0 {
            pack_entry(0x0020_0000, 0, 0, 2, 0)
        } else {
            F_SLOW_U32
        };
        sub += 1;
    }

    // op = 62 (`BASE_OP62 + (w0 & 3)`).
    t[BASE_OP62] = pack_entry(0, 0, 0, 2, REQ_64);
    t[BASE_OP62 + 1] = F_SLOW_U32;
    t[BASE_OP62 + 2] = F_SLOW_U32;
    t[BASE_OP62 + 3] = F_SLOW_U32;

    t
}

static CLASSIC_FAST: [u32; TABLE_LEN] = build_table();

#[inline(always)]
pub(crate) const fn classic_unavail_mask(mode: u32, options: u64) -> u8 {
    (if mode != 64 { REQ_64 } else { 0 })
        | (if !vec_has_vmx(options) { REQ_VMX } else { 0 })
        | (if !vec_has_vsx(options) { REQ_VSX } else { 0 })
        | (if !vec_has_p8(options) { REQ_P8 } else { 0 })
        | (if !vec_has_p9(options) { REQ_P9 } else { 0 })
        | (if options & POWER10 == 0 { REQ_P10 } else { 0 })
        | (if options & crate::VMX128 == 0 {
            REQ_VMX128
        } else {
            0
        })
}

#[inline(never)]
fn recognize_classic_4b_slow(mode: u32, options: u64, w0: u32) -> u64 {
    recognize_classic_4b_mode_opts(mode, options, w0)
}

#[inline(always)]
const fn ok_head_bits(code: u32, flow_bits: u32, available: bool, op_count: u8) -> u64 {
    (code as u64)
        | ((flow_bits as u64) << 32)
        | ((available as u64) << 40)
        | ((op_count as u64) << 48)
}

#[inline(always)]
pub(crate) fn recognize_classic_4b_fast(mode: u32, options: u64, unavail_mask: u8, w0: u32) -> u64 {
    let op = (w0 >> 26) as usize;
    let desc = TOP_DESC[op];
    if (desc as i32) < 0 {
        let ops = (desc & 7) as u8;
        let rc_mask = (desc >> 3) & 1;
        return ok_head(w0 & (0xfc00_0000 | rc_mask), Flow::Next, true, ops);
    }
    let base = desc & 0x1fff;
    if base < SLOW_IDX {
        let shift = (desc >> 13) & 7;
        let mask = desc >> 16;
        let idx = (base + ((w0 >> shift) & mask)) as usize;
        let entry = CLASSIC_FAST[idx];
        if (entry as i32) >= 0 {
            let zidx = (entry >> 12) & 15;
            let req = ((entry >> 19) & 0x7f) as u8;
            if (zidx == 0 || (w0 & ZERO_MASKS[zidx as usize]) == 0) && (req & unavail_mask) == 0 {
                let code_low = entry & 0x7ff;
                let rc_mask = (entry >> 11) & 1;
                let code = (w0 & 0xfc00_0000) | code_low | (w0 & rc_mask);
                let flow_bits = (entry >> 26) & 7;
                let op_count = ((entry >> 16) & 7) as u8;
                return ok_head_bits(code, flow_bits, true, op_count);
            }
        }
    } else if op == 10 || op == 11 {
        if (w0 & 0x0040_0000) == 0 && ((w0 & 0x0020_0000) == 0 || (unavail_mask & REQ_64) == 0) {
            return ok_head(w0 & 0xfc20_0000, Flow::Next, true, 3);
        }
    } else if op == 16 {
        let code = w0 & 0xfc00_0003;
        return ok_head(code, crate::classic::branch_flow(code, w0), true, 3);
    } else if w0 == 0x4e80_0020 {
        return ok_head(0x4c00_0020, Flow::Return, true, 3);
    }
    recognize_classic_4b_slow(mode, options, w0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{POWER8, POWER9, VMX, VMX128, VSX};

    #[test]
    fn classic_fast_matches_reference_exhaustively() {
        let modes = [32u32, 64];
        let opt_sets = [
            0u64,
            VMX,
            VMX128,
            VMX | VMX128,
            VSX,
            POWER8,
            POWER9,
            POWER10,
        ];
        for &mode in &modes {
            for &opts in &opt_sets {
                let umask = classic_unavail_mask(mode, opts);
                for op in 0..64u32 {
                    for extra in 0..32u32 {
                        let w = (op << 26) | extra;
                        assert_eq!(
                            recognize_classic_4b_fast(mode, opts, umask, w),
                            recognize_classic_4b_mode_opts(mode, opts, w),
                            "prim low mode={mode} opts={opts:#x} w={w:#010x}"
                        );
                    }
                    for t in 0..8u32 {
                        for &low in &[0u32, 1, 2, 3, 4, 7] {
                            let w = (op << 26) | (t << 21) | low;
                            assert_eq!(
                                recognize_classic_4b_fast(mode, opts, umask, w),
                                recognize_classic_4b_mode_opts(mode, opts, w),
                                "prim t mode={mode} opts={opts:#x} w={w:#010x}"
                            );
                        }
                    }
                    for &extra in &[0x0280_0020u32, 0x001f_0000, 0x03ff_ffff] {
                        let w = (op << 26) | extra;
                        assert_eq!(
                            recognize_classic_4b_fast(mode, opts, umask, w),
                            recognize_classic_4b_mode_opts(mode, opts, w),
                            "prim mode={mode} opts={opts:#x} w={w:#010x}"
                        );
                    }
                }
                for xo in 0..1024u32 {
                    for rc in 0..=1u32 {
                        let clean = (31u32 << 26) | (xo << 1) | rc;
                        let dirty = clean | 0x03e0_f800;
                        for w in [clean, dirty] {
                            assert_eq!(
                                recognize_classic_4b_fast(mode, opts, umask, w),
                                recognize_classic_4b_mode_opts(mode, opts, w),
                                "op31 mode={mode} opts={opts:#x} w={w:#010x}"
                            );
                        }
                        for &fp_op in &[59u32, 63] {
                            let fw = (fp_op << 26) | (xo << 1) | rc;
                            let fdirty = fw | 0x007f_07c0;
                            for w in [fw, fdirty] {
                                assert_eq!(
                                    recognize_classic_4b_fast(mode, opts, umask, w),
                                    recognize_classic_4b_mode_opts(mode, opts, w),
                                    "fp op={fp_op} mode={mode} opts={opts:#x} w={w:#010x}"
                                );
                            }
                        }
                    }
                }
                for k in 0..2048u32 {
                    for &vop in &[4u32, 5, 6, 60] {
                        let vw = (vop << 26) | k;
                        let vdirty = vw | 0x001f_0000;
                        let vdirty2 = vw | 0x001f_f803;
                        for w in [vw, vdirty, vdirty2] {
                            assert_eq!(
                                recognize_classic_4b_fast(mode, opts, umask, w),
                                recognize_classic_4b_mode_opts(mode, opts, w),
                                "vec op={vop} mode={mode} opts={opts:#x} w={w:#010x}"
                            );
                        }
                    }
                }
            }
        }
        // Check every 4-byte non-VLE Power FORMS.psv witness.
        let p = crate::PPC64.with_options(POWER10);
        let umask = classic_unavail_mask(p.mode, p.options);
        let px = crate::XENON;
        let xmask = classic_unavail_mask(px.mode, px.options);
        for line in include_str!("../FORMS.psv").lines().skip(1) {
            let mut parts = line.split('|');
            let (Some(domain), Some(_), Some(_), Some(hex)) =
                (parts.next(), parts.next(), parts.next(), parts.next())
            else {
                continue;
            };
            if domain == "vle" || hex.len() != 8 {
                continue;
            }
            let w = u32::from_str_radix(hex, 16).unwrap();
            let (tp, tm) = if domain == "vmx128" {
                (px, xmask)
            } else {
                (p, umask)
            };
            assert_eq!(
                recognize_classic_4b_fast(tp.mode, tp.options, tm, w),
                recognize_classic_4b_mode_opts(tp.mode, tp.options, w),
                "FORMS.psv domain={domain} hex={hex}"
            );
        }
    }
}
