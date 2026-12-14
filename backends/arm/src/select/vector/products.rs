//! Arithmetic using different register widths, optional multiply extensions
//! and by-element forms. Q can refer to a narrow source or destination.
use super::*;

pub(super) fn widen(name: &str, d: Shape, n: Shape, m: Shape) -> Option<u32> {
    let (row, u) = match name.strip_suffix('2').unwrap_or(name) {
        "saddl" => (0, 0),
        "uaddl" => (0, 1),
        "saddw" => (1, 0),
        "uaddw" => (1, 1),
        "ssubl" => (2, 0),
        "usubl" => (2, 1),
        "ssubw" => (3, 0),
        "usubw" => (3, 1),
        "addhn" => (4, 0),
        "raddhn" => (4, 1),
        "sabal" => (5, 0),
        "uabal" => (5, 1),
        "subhn" => (6, 0),
        "rsubhn" => (6, 1),
        "sabdl" => (7, 0),
        "uabdl" => (7, 1),
        "smlal" => (8, 0),
        "umlal" => (8, 1),
        "sqdmlal" => (9, 0),
        "smlsl" => (10, 0),
        "umlsl" => (10, 1),
        "sqdmlsl" => (11, 0),
        "smull" => (12, 0),
        "umull" => (12, 1),
        "sqdmull" => (13, 0),
        "pmull" => (14, 0),
        _ => return None,
    };
    let shape = match row {
        1 | 3 => m,
        4 | 6 => d,
        _ => n,
    };
    if shape.size >= 3 {
        return None;
    }
    Some(0x0e20_0000 | shape.class() | (u << 29) | (shape.size << 22) | (row << 12))
}

pub(super) fn extra(name: &str, d: Shape) -> Option<u32> {
    let base = match name {
        "sdot" => 0x0e80_9400,
        "udot" => 0x2e80_9400,
        "usdot" => 0x0e80_9c00,
        "smmla" => 0x0e80_a400,
        "ummla" => 0x2e80_a400,
        "usmmla" => 0x0e80_ac00,
        "bfdot" => 0x2e40_fc00,
        "bfmmla" => 0x2e40_ec00,
        "bfmlalt" => return Some(0x6ec0_fc00),
        "bfmlalb" => return Some(0x2ec0_fc00),
        "fmlal" => 0x0e20_ec00,
        "fmlal2" => 0x2e20_cc00,
        "fmlsl" => 0x0ea0_ec00,
        "fmlsl2" => 0x2ea0_cc00,
        "sqrdmlah" | "sqrdmlsh" => {
            return Some(
                0x2e00_8400 | d.class() | (d.size << 22) | (u32::from(name == "sqrdmlsh") << 11),
            );
        }
        _ => return None,
    };
    Some(base | d.q)
}

pub(super) fn element(name: &str, d: Shape, n: Shape, count: usize) -> Option<u32> {
    let class = d.class();
    let size = d.size << 22;
    let shape = class | size;
    let narrow = n.class() | (n.size << 22);
    let float = class | if d.size == 1 { 0 } else { size };
    let op = match name {
        "fcmla" if count == 5 => 0x2f00_1000 | shape,
        "fcmla" => 0x2e00_c400 | shape,
        "fcadd" => 0x2e00_e400 | shape,
        "fmla" => 0x0f00_1000 | float,
        "fmls" => 0x0f00_5000 | float,
        "fmul" => 0x0f00_9000 | float,
        "fmulx" => 0x2f00_9000 | float,
        "mla" => 0x2f00_0000 | shape,
        "mls" => 0x2f00_4000 | shape,
        "mul" => 0x0f00_8000 | shape,
        "sqdmulh" => 0x0f00_c000 | shape,
        "sqrdmulh" => 0x0f00_d000 | shape,
        "sqrdmlah" => 0x2f00_d000 | shape,
        "sqrdmlsh" => 0x2f00_f000 | shape,
        "smlal" | "smlal2" => 0x0f00_2000 | narrow,
        "umlal" | "umlal2" => 0x2f00_2000 | narrow,
        "smlsl" | "smlsl2" => 0x0f00_6000 | narrow,
        "umlsl" | "umlsl2" => 0x2f00_6000 | narrow,
        "smull" | "smull2" => 0x0f00_a000 | narrow,
        "umull" | "umull2" => 0x2f00_a000 | narrow,
        "sqdmlal" | "sqdmlal2" => 0x0f00_3000 | narrow,
        "sqdmlsl" | "sqdmlsl2" => 0x0f00_7000 | narrow,
        "sqdmull" | "sqdmull2" => 0x0f00_b000 | narrow,
        "sdot" => 0x0f80_e000 | d.q,
        "udot" => 0x2f80_e000 | d.q,
        "usdot" => 0x0f80_f000 | d.q,
        "sudot" => 0x0f00_f000 | d.q,
        "bfdot" => 0x0f40_f000 | d.q,
        "bfmlalt" => 0x4fc0_f000,
        "bfmlalb" => 0x0fc0_f000,
        "fmlal" => 0x0f80_0000 | d.q,
        "fmlsl" => 0x0f80_4000 | d.q,
        "fmlal2" => 0x2f80_8000 | d.q,
        "fmlsl2" => 0x2f80_c000 | d.q,
        _ => return None,
    };
    Some(op)
}
