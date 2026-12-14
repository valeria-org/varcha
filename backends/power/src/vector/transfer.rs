//! VMX and VSX indexed, DS, DQ and GPR transfer forms.
use super::*;

pub(super) fn lookup(w: u32) -> Option<Recipe> {
    let p = w >> 26;
    let base = p << 26;
    let k = w & 2047;
    let store = if k & 256 != 0 { STORE } else { 0 };
    match p {
        6 if k & 14 == 0 => {
            return Some(form(
                base | k & 1,
                P10,
                if k & 1 == 0 { "lxvp" } else { "stxvp" },
                &[Pair, D(256, 4)],
                if k & 1 != 0 { STORE } else { 0 },
            ));
        }
        57 | 61 if k & 2 != 0 => {
            let scalar = k & 1 != 0;
            let name = match (p, scalar) {
                (57, true) => "lxssp",
                (57, false) => "lxsd",
                (_, true) => "stxssp",
                (_, false) => "stxsd",
            };
            let fields = if scalar {
                &[T, D(32, 2)]
            } else {
                &[T, D(64, 2)]
            };
            return Some(form(
                base | k & 3,
                P9,
                name,
                fields,
                if p == 61 { STORE } else { 0 },
            ));
        }
        61 if k & 3 == 1 => {
            return Some(form(
                base | k & 7,
                P9,
                if k & 4 != 0 { "stxv" } else { "lxv" },
                &[DqT, D(128, 4)],
                if k & 4 != 0 { STORE } else { 0 },
            ));
        }
        31 => {}
        _ => return None,
    }
    if k & 0x3f == 0x0c || k & 0x3f == 0x0e {
        let (name, fields, flags): (_, &'static [Field], _) = match k {
            0x00c => ("lvsl", &[T, Ga, Gb], ADDR),
            0x04c => ("lvsr", &[T, Ga, Gb], ADDR),
            0x00e => ("lvebx", &[T, Indexed(8)], 0),
            0x04e => ("lvehx", &[T, Indexed(16)], 0),
            0x08e => ("lvewx", &[T, Indexed(32)], 0),
            0x0ce => ("lvx", &[T, Indexed(128)], 0),
            0x10e => ("stvebx", &[T, Indexed(8)], STORE),
            0x14e => ("stvehx", &[T, Indexed(16)], STORE),
            0x18e => ("stvewx", &[T, Indexed(32)], STORE),
            0x1ce => ("stvx", &[T, Indexed(128)], STORE),
            0x2ce => ("lvxl", &[T, Indexed(128)], 0),
            0x3ce => ("stvxl", &[T, Indexed(128)], STORE),
            _ => return None,
        };
        return Some(form(base | k, Vmx, name, fields, flags));
    }
    let code = k & !1;
    let (name, level, fields, flags): (_, _, &'static [Field], _) = match code {
        0x298 => ("lxvdsx", Vsx, &[Xt, Indexed(64)], 0),
        0x498 => ("lxsdx", Vsx, &[Xt, Indexed(64)], 0),
        0x598 => ("stxsdx", Vsx, &[Xt, Indexed(64)], STORE),
        0x618 => ("lxvw4x", Vsx, &[Xt, Indexed(128)], 0),
        0x698 => ("lxvd2x", Vsx, &[Xt, Indexed(128)], 0),
        0x718 => ("stxvw4x", Vsx, &[Xt, Indexed(128)], STORE),
        0x798 => ("stxvd2x", Vsx, &[Xt, Indexed(128)], STORE),
        0x018 => ("lxsiwzx", P8, &[Xt, Indexed(32)], 0),
        0x098 => ("lxsiwax", P8, &[Xt, Indexed(32)], 0),
        0x118 => ("stxsiwx", P8, &[Xt, Indexed(32)], STORE),
        0x418 => ("lxsspx", P8, &[Xt, Indexed(32)], 0),
        0x518 => ("stxsspx", P8, &[Xt, Indexed(32)], STORE),
        0x066 => ("mfvsrd", P8, &[Ga, Xt], 0),
        0x0e6 => ("mfvsrwz", P8, &[Ga, Xt], 0),
        0x166 => ("mtvsrd", P8, &[Xt, Ga], 0),
        0x1a6 => ("mtvsrwa", P8, &[Xt, Ga], 0),
        0x1e6 => ("mtvsrwz", P8, &[Xt, Ga], 0),
        0x266 => ("mfvsrld", P9, &[Ga, Xt], 0),
        0x326 => ("mtvsrws", P9, &[Xt, Ga], 0),
        0x366 => ("mtvsrdd", P9, &[Xt, Ga, Gb], ADDR),
        0x218 => ("lxvx", P9, &[Xt, Indexed(128)], 0),
        0x318 => ("stxvx", P9, &[Xt, Indexed(128)], STORE),
        0x21a => ("lxvl", P9, &[Xt, Base, Gb], 0),
        0x25a => ("lxvll", P9, &[Xt, Base, Gb], 0),
        0x31a => ("stxvl", P9, &[Xt, Base, Gb], STORE),
        0x35a => ("stxvll", P9, &[Xt, Base, Gb], STORE),
        0x2d8 => ("lxvwsx", P9, &[Xt, Indexed(32)], 0),
        0x61a => ("lxsibzx", P9, &[Xt, Indexed(8)], 0),
        0x65a => ("lxsihzx", P9, &[Xt, Indexed(16)], 0),
        0x71a => ("stxsibx", P9, &[Xt, Indexed(8)], STORE),
        0x75a => ("stxsihx", P9, &[Xt, Indexed(16)], STORE),
        0x658 => ("lxvh8x", P9, &[Xt, Indexed(128)], 0),
        0x6d8 => ("lxvb16x", P9, &[Xt, Indexed(128)], 0),
        0x758 => ("stxvh8x", P9, &[Xt, Indexed(128)], STORE),
        0x7d8 => ("stxvb16x", P9, &[Xt, Indexed(128)], STORE),
        0x01a | 0x11a => (
            if store == 0 { "lxvrbx" } else { "stxvrbx" },
            P10,
            &[Xt, Indexed(8)],
            store,
        ),
        0x05a | 0x15a => (
            if store == 0 { "lxvrhx" } else { "stxvrhx" },
            P10,
            &[Xt, Indexed(16)],
            store,
        ),
        0x09a | 0x19a => (
            if store == 0 { "lxvrwx" } else { "stxvrwx" },
            P10,
            &[Xt, Indexed(32)],
            store,
        ),
        0x0da | 0x1da => (
            if store == 0 { "lxvrdx" } else { "stxvrdx" },
            P10,
            &[Xt, Indexed(64)],
            store,
        ),
        0x29a | 0x39a => (
            if store == 0 { "lxvpx" } else { "stxvpx" },
            P10,
            &[Pair, Indexed(256)],
            store,
        ),
        _ => return None,
    };
    Some(form(base | code, level, name, fields, flags))
}
