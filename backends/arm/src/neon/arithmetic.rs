//! Three-register same-length, widening and by-element data processing.
use super::*;

pub(super) fn same(w: u32) -> Option<Form> {
    let u = w >> 24 & 1 != 0;
    let size = (w >> 20 & 3) as usize;
    let view = View::vector(w & 64 != 0);
    let opcode = (w >> 7 & 30) | (w >> 4 & 1);
    let form = |name, suffix| Form::three(w, name, suffix, [view; 3]);
    let ty = signed(u, size);
    let narrow = size < 3;
    let mut f = match opcode {
        0 if narrow => form("vhadd", ty),
        1 => form("vqadd", ty),
        2 if narrow => form("vrhadd", ty),
        3 => {
            let sel = usize::from(u) * 4 + size;
            let name = [
                "vand", "vbic", "vorr", "vorn", "veor", "vbsl", "vbit", "vbif",
            ][sel];
            form(name, "").accumulate(sel >= 5)
        }
        4 if narrow => form("vhsub", ty),
        5 => form("vqsub", ty),
        6 if narrow => form("vcgt", ty),
        7 if narrow => form("vcge", ty),
        8..=11 => {
            let mut f = form(
                ["vshl", "vqshl", "vrshl", "vqrshl"][opcode as usize - 8],
                ty,
            );
            f.shape = Reverse;
            f
        }
        12 if narrow => form("vmax", ty),
        13 if narrow => form("vmin", ty),
        14 if narrow => form("vabd", ty),
        15 if narrow => form("vaba", ty).accumulate(true),
        16 => form(if u { "vsub" } else { "vadd" }, INT[size]),
        17 if narrow => {
            if u {
                form("vceq", INT[size])
            } else {
                form("vtst", BITS[size])
            }
        }
        18 if narrow => form(if u { "vmls" } else { "vmla" }, INT[size]).accumulate(true),
        19 if u && size == 0 => form("vmul", "p8"),
        19 if !u && narrow => form("vmul", INT[size]),
        20 | 21 if view == D && narrow => form(if opcode == 20 { "vpmax" } else { "vpmin" }, ty),
        22 if matches!(size, 1 | 2) => form(if u { "vqrdmulh" } else { "vqdmulh" }, SIGNED[size]),
        23 if !u && view == D && narrow => form("vpadd", INT[size]),
        23 | 25 if u && matches!(size, 1 | 2) => {
            return Some(
                form(
                    if opcode == 23 { "vqrdmlah" } else { "vqrdmlsh" },
                    SIGNED[size],
                )
                .saturated(true)
                .accumulate(true)
                .needs(RDM),
            );
        }
        25..=31 => {
            let sel = usize::from(u) * 2 + size / 2;
            let half = size % 2 == 1;
            let (name, acc) = match (opcode, sel) {
                (25, 0) => ("vfma", true),
                (25, 1) => ("vfms", true),
                (26, 0) => ("vadd", false),
                (26, 1) => ("vsub", false),
                (26, 2) if view == D => ("vpadd", false),
                (26, 3) => ("vabd", false),
                (27, 0) => ("vmla", true),
                (27, 1) => ("vmls", true),
                (27, 2) => ("vmul", false),
                (28, 0) => ("vceq", false),
                (28, 2) => ("vcge", false),
                (28, 3) => ("vcgt", false),
                (29, 2) => ("vacge", false),
                (29, 3) => ("vacgt", false),
                (30, 0) => ("vmax", false),
                (30, 1) => ("vmin", false),
                (30, 2) if view == D => ("vpmax", false),
                (30, 3) if view == D => ("vpmin", false),
                (31, 0) => ("vrecps", false),
                (31, 1) => ("vrsqrts", false),
                (31, 2) => ("vmaxnm", false),
                (31, 3) => ("vminnm", false),
                _ => return None,
            };
            let f = form(name, float(half)).floating(half).accumulate(acc);
            if opcode == 31 && u {
                f.unconditional()
            } else {
                f
            }
        }
        _ => return None,
    };
    f.saturate = matches!(opcode, 1 | 5 | 9 | 11 | 22);
    Some(f)
}

pub(super) fn mixed(w: u32) -> Option<Form> {
    let u = w >> 24 & 1 != 0;
    let size = (w >> 20 & 3) as usize;
    let op = (w >> 8 & 15) as usize;
    // The narrowest size is reserved by scalar and doubling products.
    if w & 64 != 0 {
        if size == 0 || u && matches!(op, 3 | 7 | 11) {
            return None;
        }
        let view = View::vector(u);
        let views = if matches!(op, 2 | 3 | 6 | 7 | 10 | 11) {
            [Q, D, D]
        } else {
            [view, view, D]
        };
        let name = [
            "vmla", "vmla", "vmlal", "vqdmlal", "vmls", "vmls", "vmlsl", "vqdmlsl", "vmul", "vmul",
            "vmull", "vqdmull", "vqdmulh", "vqrdmulh", "vqrdmlah", "vqrdmlsh",
        ][op];
        let ty = match op {
            0 | 4 | 8 => INT[size],
            1 | 5 | 9 => float(size == 1),
            2 | 6 | 10 => signed(u, size),
            _ => SIGNED[size],
        };
        let mut f = Form::three(w, name, ty, views)
            .accumulate(!(8..14).contains(&op))
            .saturated(matches!(op, 3 | 7 | 11..=15));
        f.shape = By(if size == 1 { Lane::Half } else { Lane::Word });
        if matches!(op, 1 | 5 | 9) {
            f = f.floating(size == 1)
        }
        if op >= 14 {
            f = f.needs(RDM)
        }
        return Some(f);
    }
    let ty = signed(u, size);
    let long = |name| Form::three(w, name, ty, [Q, D, D]);
    let f = match op {
        0 => long("vaddl"),
        1 => Form::three(w, "vaddw", ty, [Q, Q, D]),
        2 => long("vsubl"),
        3 => Form::three(w, "vsubw", ty, [Q, Q, D]),
        4 | 6 => {
            let name = match (op, u) {
                (4, false) => "vaddhn",
                (4, true) => "vraddhn",
                (6, false) => "vsubhn",
                _ => "vrsubhn",
            };
            Form::three(w, name, INT[size + 1], [D, Q, Q])
        }
        5 => long("vabal").accumulate(true),
        7 => long("vabdl"),
        8 => long("vmlal").accumulate(true),
        10 => long("vmlsl").accumulate(true),
        12 => long("vmull"),
        9 | 11 | 13 if !u && size != 0 => {
            let name = match op {
                9 => "vqdmlal",
                11 => "vqdmlsl",
                _ => "vqdmull",
            };
            long(name).saturated(true).accumulate(op != 13)
        }
        // PMULL's 64-bit polynomial form belongs to the crypto module.
        14 if !u && size == 0 => Form::three(w, "vmull", "p8", [Q, D, D]),
        _ => return None,
    };
    Some(f)
}
