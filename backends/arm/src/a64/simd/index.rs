//! By-element operations. H:L:M is split between bits 11, 21 and 20.
//! Halfword by-element arithmetic uses M as the low lane bit, limiting
//! the indexed register to v0..v15. Dot products index a group of lanes.
use super::*;
use View::*;

pub(super) fn decode(i: &mut Row<impl Slots>, w: u32) -> Result<()> {
    let size = w >> 22 & 3;
    let scalar = w & 1 << 28 != 0;
    let high = w & 1 << 30 != 0;
    let u = w >> 29 & 1;
    let op = w >> 12 & 15;
    let mut group = size;
    let mut dst = if scalar {
        View::scalar(size)
    } else {
        View::vector(size, high)
    };
    let mut src = dst;
    let mut acc = true;
    let mut angle = Operand::None;
    let mut code = w & 0xffc0_f400;
    let long = |a, b| if !scalar && high { b } else { a };
    let (name, feature) = match (u, op, size) {
        (0, 1 | 5 | 9, 0 | 2 | 3) | (1, 9, 0 | 2 | 3) => {
            if size == 0 {
                group = 1;
                dst = if scalar { H } else { View::vector(1, high) };
                src = dst;
            } else if size == 3 && !high {
                return Err(Error::Invalid);
            }
            acc = op != 9;
            let name = match op {
                1 => "fmla",
                5 => "fmls",
                _ if u == 0 => "fmul",
                _ => "fmulx",
            };
            (name, if size == 0 { FP16 } else { 0 })
        }
        (0, 8, 1 | 2) if !scalar => {
            acc = false;
            ("mul", 0)
        }
        (1, 0 | 4, 1 | 2) if !scalar => (if op == 0 { "mla" } else { "mls" }, 0),
        (0, 12 | 13, 1 | 2) => {
            acc = false;
            (if op == 12 { "sqdmulh" } else { "sqrdmulh" }, 0)
        }
        (1, 13 | 15, 1 | 2) => (if op == 13 { "sqrdmlah" } else { "sqrdmlsh" }, RDM),
        (_, 2 | 6 | 10, 1 | 2) if !scalar => {
            dst = View::vector(size + 1, true);
            acc = op != 10;
            (
                match (u, op) {
                    (0, 2) => long("smlal", "smlal2"),
                    (0, 6) => long("smlsl", "smlsl2"),
                    (0, _) => long("smull", "smull2"),
                    (_, 2) => long("umlal", "umlal2"),
                    (_, 6) => long("umlsl", "umlsl2"),
                    _ => long("umull", "umull2"),
                },
                0,
            )
        }
        (0, 3 | 7 | 11, 1 | 2) => {
            dst = if scalar {
                View::scalar(size + 1)
            } else {
                View::vector(size + 1, true)
            };
            acc = op != 11;
            (
                match op {
                    3 => long("sqdmlal", "sqdmlal2"),
                    7 => long("sqdmlsl", "sqdmlsl2"),
                    _ => long("sqdmull", "sqdmull2"),
                },
                0,
            )
        }
        (_, 14, 2) | (0, 15, 0..=2) if !scalar => {
            group = 2;
            dst = View::vector(2, high);
            src = View::vector(u32::from(size == 1), high);
            match (op, size) {
                (14, _) => (if u == 0 { "sdot" } else { "udot" }, DOTPROD),
                (_, 1) => ("bfdot", BF16),
                _ => (if size == 0 { "sudot" } else { "usdot" }, I8MM),
            }
        }
        (0, 15, 3) if !scalar => {
            group = 1;
            dst = V4S;
            src = V8H;
            (if high { "bfmlalt" } else { "bfmlalb" }, BF16)
        }
        (0, 0 | 4, 2) | (1, 8 | 12, 2) if !scalar => {
            group = 1;
            src = if high { V4H } else { V2H };
            (
                match op {
                    0 => "fmlal",
                    4 => "fmlsl",
                    8 => "fmlal2",
                    _ => "fmlsl2",
                },
                FHM,
            )
        }
        (1, 1 | 3 | 5 | 7, 1 | 2) if !scalar => {
            if !high && (size == 2 || w & 1 << 11 != 0) {
                return Err(Error::Invalid);
            }
            group = size + 1;
            code &= !0x6000;
            angle = Imm(u64::from(op >> 1) * 90);
            ("fcmla", FCMA | if size == 1 { FP16 } else { 0 })
        }
        _ => return Err(Error::Unsupported),
    };
    i.available &= i.options & feature == feature;
    let h = w >> 11 & 1;
    let l = w >> 21 & 1;
    let (m, lane) = match group {
        1 => (w >> 16 & 15, h << 2 | l << 1 | w >> 20 & 1),
        2 => (w >> 16 & 31, h << 1 | l),
        3 if l == 0 => (w >> 16 & 31, h),
        _ => return Err(Error::Invalid),
    };
    let element = match name {
        "sdot" | "udot" | "usdot" | "sudot" => V16B,
        "bfdot" => V8H,
        "fcmla" => View::vector(size, true),
        _ => View::vector(group, true),
    };
    set(
        i,
        code,
        name,
        &[
            dst.op(w),
            src.op(w >> 5),
            element.op(m),
            Imm(lane.into()),
            angle,
        ],
        6 | u8::from(acc),
        1,
    );
    Ok(())
}

#[cfg(feature = "encode")]
pub(super) fn encode(i: &Instruction<'_>) -> Result<u32> {
    let [a, b, c, d, e] = i.operands;
    let code = i.code;
    let op = code >> 12 & 15;
    let size = code >> 22 & 3;
    let u = code >> 29 & 1;
    let lane = imm(d)?;
    let mut word = code | r(a)? | r(b)? << 5 | r(c)? << 16;
    let group = match (u, op, size) {
        (1, 1, 1 | 2) => {
            let rot = imm(e)?;
            if rot > 270 || rot % 90 != 0 || code & 1 << 30 == 0 && lane >= 2 {
                return Err(Error::Range);
            }
            word |= (rot / 90) << 13;
            size + 1
        }
        (_, 14, _) | (0, 15, 0..=2) => 2,
        (0, 15, 3) | (0, 0 | 4, 2) | (1, 8 | 12, 2) | (_, _, 0) => 1,
        _ => size,
    };
    let bits = match group {
        1 if lane < 8 && r(c)? < 16 => (lane >> 2) << 11 | (lane & 3) << 20,
        2 if lane < 4 => (lane >> 1) << 11 | (lane & 1) << 21,
        3 if lane < 2 => lane << 11,
        _ => return Err(Error::Range),
    };
    Ok(word | bits)
}
