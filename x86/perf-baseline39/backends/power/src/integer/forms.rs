//! Primary and extended opcodes use the numeric XO fields from Power ISA.
use super::*;
const X: u32 = 31 << 26;
const BF: Field = U(23, 3);
const BFA: Field = U(18, 3);
const FXM: Field = U(12, 8);
const L: Field = U(21, 1);
const BI: Field = U(16, 5);
const EH: Field = U(0, 1);

fn storage(load: bool, update: bool, reservation: bool) -> Kind {
    Storage {
        load,
        update,
        reservation,
    }
}

fn indexed(x: u32) -> Option<Form> {
    let (name, bits, load, update) = match x {
        87 => ("lbzx", 8, true, false),
        119 => ("lbzux", 8, true, true),
        279 => ("lhzx", 16, true, false),
        311 => ("lhzux", 16, true, true),
        343 => ("lhax", 16, true, false),
        375 => ("lhaux", 16, true, true),
        23 => ("lwzx", 32, true, false),
        55 => ("lwzux", 32, true, true),
        341 => ("lwax", 32, true, false),
        373 => ("lwaux", 32, true, true),
        21 => ("ldx", 64, true, false),
        53 => ("ldux", 64, true, true),
        215 => ("stbx", 8, false, false),
        247 => ("stbux", 8, false, true),
        407 => ("sthx", 16, false, false),
        439 => ("sthux", 16, false, true),
        151 => ("stwx", 32, false, false),
        183 => ("stwux", 32, false, true),
        149 => ("stdx", 64, false, false),
        181 => ("stdux", 64, false, true),
        790 => ("lhbrx", 16, true, false),
        918 => ("sthbrx", 16, false, false),
        534 => ("lwbrx", 32, true, false),
        662 => ("stwbrx", 32, false, false),
        532 => ("ldbrx", 64, true, false),
        660 => ("stdbrx", 64, false, false),
        853 => ("lbzcix", 8, true, false),
        821 => ("lhzcix", 16, true, false),
        789 => ("lwzcix", 32, true, false),
        885 => ("ldcix", 64, true, false),
        981 => ("stbcix", 8, false, false),
        949 => ("sthcix", 16, false, false),
        917 => ("stwcix", 32, false, false),
        1013 => ("stdcix", 64, false, false),
        52 => ("lbarx", 8, true, false),
        116 => ("lharx", 16, true, false),
        20 => ("lwarx", 32, true, false),
        84 => ("ldarx", 64, true, false),
        276 => ("lqarx", 128, true, false),
        694 => ("stbcx.", 8, false, false),
        726 => ("sthcx.", 16, false, false),
        150 => ("stwcx.", 32, false, false),
        214 => ("stdcx.", 64, false, false),
        182 => ("stqcx.", 128, false, false),
        _ => return None,
    };
    let reserved = matches!(x, 20 | 52 | 84 | 116 | 276 | 150 | 182 | 214 | 694 | 726);
    let operands: &[Field] = match (bits, reserved && load) {
        (8, true) => &[T, Indexed(8), EH],
        (16, true) => &[T, Indexed(16), EH],
        (32, true) => &[T, Indexed(32), EH],
        (64, true) => &[T, Indexed(64), EH],
        (128, true) => &[T, Indexed(128), EH],
        (8, false) => &[T, Indexed(8)],
        (16, false) => &[T, Indexed(16)],
        (32, false) => &[T, Indexed(32)],
        (64, false) => &[T, Indexed(64)],
        _ => &[T, Indexed(128)],
    };
    let code = X | x << 1 | u32::from(reserved && !load);
    let mut f = spec(code, name, operands, storage(load, update, reserved));
    if bits >= 64 || matches!(x, 341 | 373) {
        f = f.wide()
    }
    if bits == 128 {
        f = f.since(P8)
    }
    Some(f)
}

fn rotate(w: u32) -> Option<Form> {
    let key = if w & 16 == 0 { w & 28 } else { w & 30 };
    let names = match key {
        0 => ["rldicl", "rldicl."],
        4 => ["rldicr", "rldicr."],
        8 => ["rldic", "rldic."],
        12 => ["rldimi", "rldimi."],
        16 => ["rldcl", "rldcl."],
        18 => ["rldcr", "rldcr."],
        _ => return None,
    };
    let fields: &[Field] = if key < 16 {
        &[A, T, Shift, Mask]
    } else {
        &[A, T, B, Mask]
    };
    Some(
        spec(
            30 << 26 | key | w & 1,
            names[(w & 1) as usize],
            fields,
            Rotate,
        )
        .wide(),
    )
}

fn cr(x: u32) -> Option<Form> {
    let code = 19 << 26 | x << 1;
    let name = match x {
        0 => return Some(spec(code, "mcrf", &[BF, BFA], MoveField)),
        33 => "crnor",
        129 => "crandc",
        193 => "crxor",
        225 => "crnand",
        257 => "crand",
        289 => "creqv",
        417 => "crorc",
        449 => "cror",
        _ => return None,
    };
    Some(spec(code, name, &[U(21, 5), U(16, 5), U(11, 5)], Logic))
}

fn extended(w: u32, x: u32) -> Option<Form> {
    let code = X | x << 1;
    let one = w & (1 << 20) != 0;
    Some(match x {
        582 | 614 | 710 | 742 => {
            use AtomicOp::*;
            let (op, name) = match x {
                582 => (Lwat, "lwat"),
                614 => (Ldat, "ldat"),
                710 => (Stwat, "stwat"),
                _ => (Stdat, "stdat"),
            };
            spec(op.code(), name, &[T, Base, U(11, 5)], Atomic(op)).since(P9)
        }
        0 => spec(code, "cmp", &[BF, L, A, B], Compare),
        32 => spec(code, "cmpl", &[BF, L, A, B], Compare),
        192 => spec(code, "cmprb", &[BF, L, A, B], ByteCompare).since(P9),
        224 => spec(code, "cmpeqb", &[BF, A, B], ByteCompare).since(P9),
        128 => spec(code, "setb", &[T, BFA], SetField).since(P9),
        384 | 416 | 448 | 480 => spec(
            code,
            ["setbc", "setbcr", "setnbc", "setnbcr"][((x - 384) >> 5) as usize],
            &[T, BI],
            SetBit,
        )
        .since(POWER10),
        576 => spec(code, "mcrxrx", &[BF], FromXer).since(P9),
        _ if x & 31 == 15 => spec(X | 30, "isel", &[T, A, B, U(6, 5)], Select),
        19 if one => spec(code | 1 << 20, "mfocrf", &[T, FXM], FromCr),
        19 => spec(code, "mfcr", &[T], FromCr),
        144 if one => spec(code | 1 << 20, "mtocrf", &[FXM, T], ToCr),
        144 => spec(code, "mtcrf", &[FXM, T], ToCr),
        371 => spec(code, "mftb", &[T, Tbr], FromTime),
        533 => spec(code, "lswx", &[T, Indexed(0)], String(true)),
        597 => spec(code, "lswi", &[T, Base, U(11, 5)], String(true)),
        661 => spec(code, "stswx", &[T, Indexed(0)], String(false)),
        725 => spec(code, "stswi", &[T, Base, U(11, 5)], String(false)),
        598 => spec(code, "sync", &[U(21, 3), U(16, 2)], Sync),
        854 => spec(code, "eieio", &[], Barrier),
        122 => spec(code, "popcntb", &[A, T], Compute),
        378 => spec(code, "popcntw", &[A, T], Compute),
        506 => spec(code, "popcntd", &[A, T], Compute).wide(),
        508 => spec(code, "cmpb", &[A, T, B], Compute),
        59 => spec(code, "cntlzdm", &[A, T, B], Compute).since(POWER10),
        571 => spec(code, "cnttzdm", &[A, T, B], Compute).since(POWER10),
        155 => spec(code, "brw", &[A, T], Compute).since(POWER10),
        187 => spec(code, "brd", &[A, T], Compute).since(POWER10),
        219 => spec(code, "brh", &[A, T], Compute).since(POWER10),
        _ => return compute(w, x).or_else(|| indexed(x)),
    })
}

fn compute(w: u32, x: u32) -> Option<Form> {
    let mut code = X | x << 1 | w & 1;
    let names = match x {
        26 => ["cntlzw", "cntlzw."],
        58 => ["cntlzd", "cntlzd."],
        538 => ["cnttzw", "cnttzw."],
        570 => ["cnttzd", "cnttzd."],
        794 => ["srad", "srad."],
        824 => ["srawi", "srawi."],
        826 | 827 => ["sradi", "sradi."],
        890 | 891 => ["extswsli", "extswsli."],
        922 => ["extsh", "extsh."],
        954 => ["extsb", "extsb."],
        986 => ["extsw", "extsw."],
        _ => return None,
    };
    let fields: &[Field] = match x {
        794 => &[A, T, B],
        824 => &[A, T, U(11, 5)],
        826 | 827 | 890 | 891 => {
            code &= !2;
            &[A, T, Shift]
        }
        _ => &[A, T],
    };
    let mut f = spec(code, names[(w & 1) as usize], fields, Compute);
    if matches!(x, 58 | 570 | 794 | 826 | 827 | 890 | 891 | 986) {
        f = f.wide()
    }
    if matches!(x, 538 | 570 | 890 | 891) {
        f = f.since(P9)
    }
    Some(f)
}

pub(super) fn lookup(w: u32) -> Option<Form> {
    let x = w >> 1 & 1023;
    Some(match w >> 26 {
        4 | 7 | 8 | 12..=15 | 24..=29 => return alu::primary(w),
        19 if w & 62 == 4 => return alu::primary(w),
        19 => return cr(x),
        30 => return rotate(w),
        31 => return extended(w, x).or_else(|| alu::register(w, x)),
        46 => spec(46 << 26, "lmw", &[T, Displaced(0, 0)], Multiple(true)),
        47 => spec(47 << 26, "stmw", &[T, Displaced(0, 0)], Multiple(false)),
        56 => spec(
            56 << 26,
            "lq",
            &[T, Displaced(128, 4)],
            storage(true, false, false),
        )
        .wide(),
        62 if w & 3 == 2 => spec(
            62 << 26 | 2,
            "stq",
            &[T, Displaced(128, 2)],
            storage(false, false, false),
        )
        .wide(),
        _ => return None,
    })
}
