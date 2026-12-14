use super::*;

const MERGE: Arg = Pg(Policy::Merge, 10, 3);
const FILTER: Arg = Pg(Policy::Filter, 10, 3);

pub(super) fn lookup(w: u32, s: u8, k: u8, m: u8) -> Option<Form> {
    let zd = VecReg(s, 0);
    let zn = VecReg(s, 5);
    let zm = VecReg(s, 16);
    let bin = |name| form(name, [zd, zn, zm, End], 6);
    // The highest set bit of tszh:tszl:imm3 determines the element
    // size. The lower bits select the shift amount within that size.
    let shift_size = |low: u8| match s << 5 | low {
        8..=15 => Some(0),
        16..=31 => Some(1),
        32..=63 => Some(2),
        64..=127 => Some(3),
        _ => None,
    };
    match w & 0xff20_0000 {
        0x0400_0000 if (32..40).contains(&k) && m < 16 => {
            if !matches!(m, 0 | 1 | 3 | 4 | 6 | 7 | 12 | 13 | 15) {
                return None;
            }
            let name = (&[
                "asr", "lsr", "", "lsl", "asrd", "", "sqshl", "uqshl", "", "", "", "", "srshr",
                "urshr", "", "sqshlu",
            ])[usize::from(m)];
            let size = shift_size((w >> 5 & 31) as u8)?;
            let d = VecReg(size, 0);
            let f = shared(
                name,
                [d, MERGE, d, Shift(size, 5, matches!(m, 3 | 6 | 7 | 15))],
                6,
            );
            Some(if m >= 6 { f.sve2() } else { f })
        }
        0x0400_0000 if s == 3 && k < 8 && matches!(m, 4 | 5) => Some(
            form(
                if m == 4 { "addpt" } else { "subpt" },
                [zd, MERGE, zd, zn],
                14,
            )
            .requires(CPA),
        ),
        0x0400_0000 if (8..16).contains(&k) && matches!(m,5|12..=15|28..=30) => {
            let name = match m {
                5 => "addqv",
                12..=15 => (&["smaxqv", "umaxqv", "sminqv", "uminqv"])[usize::from(m - 12)],
                _ => (&["orqv", "eorqv", "andqv"])[usize::from(m - 28)],
            };
            Some(
                form(name, [Vector128(s), FILTER, zn, End], 6)
                    .sve2()
                    .requires_ext(ext::SVE2P1)
                    .streaming(SME2, ext::SME2P1),
            )
        }
        0x0400_0000 => predicated(s, k >> 3, m),
        0x0420_0000 => Some(match k {
            2 | 3 if s == 3 => bin(if k == 2 { "addpt" } else { "subpt" }).requires(CPA),
            30 | 31 => bin(if k == 30 { "addqp" } else { "addsubp" })
                .sve2()
                .requires_ext(ext::SVE2P3)
                .streaming(SME2, ext::SME2P3),
            0 | 1 | 4..=7 => {
                bin((&["add", "sub", "", "", "sqadd", "uqadd", "sqsub", "uqsub"])[usize::from(k)])
                    .streaming(SME, 0)
            }
            12 => shared(
                (&["and", "orr", "eor", "bic"])[usize::from(s)],
                [VecReg(3, 0), VecReg(3, 5), VecReg(3, 16), End],
                6,
            ),
            13 => {
                let size = shift_size(m)?;
                let d = VecReg(size, 0);
                shared("xar", [d, d, VecReg(size, 5), Shift(size, 16, false)], 6).sve2()
            }
            14 | 15 if k == 15 || s < 2 => {
                let name = if k == 14 {
                    (&["eor3", "bcax"])[usize::from(s)]
                } else {
                    (&["bsl", "bsl1n", "bsl2n", "nbsl"])[usize::from(s)]
                };
                shared(
                    name,
                    [VecReg(3, 0), VecReg(3, 0), VecReg(3, 16), VecReg(3, 5)],
                    14,
                )
                .sve2()
            }
            16..=19 => {
                let val = |flag, pos| {
                    if k & flag == 0 {
                        SImm(pos, 5)
                    } else {
                        Gpr(s == 3, false, pos)
                    }
                };
                shared("index", [zd, val(1, 5), val(2, 16), End], (k & 3) << 1)
            }
            20 | 21 if s < 2 => shared(
                if s == 0 { "addvl" } else { "addpl" },
                [Gpr(true, true, 0), Gpr(true, true, 16), SImm(5, 6), End],
                2,
            ),
            20 | 21 if s == 2 && m == 31 => {
                shared("rdvl", [Gpr(true, false, 0), SImm(5, 6), End, End], 0)
            }
            24..=29 if k != 25 || s == 0 => {
                bin((&["mul", "pmul", "smulh", "umulh", "sqdmulh", "sqrdmulh"])
                    [usize::from(k - 24)])
                .sve2()
                .streaming(SME, 0)
            }
            32 | 33 | 35 if s < 3 => shared(
                (&["asr", "lsr", "", "lsl"])[usize::from(k - 32)],
                [zd, zn, VecReg(3, 16), End],
                6,
            ),
            36 | 37 | 39 => {
                let size = shift_size(m)?;
                shared(
                    (&["asr", "lsr", "", "lsl"])[usize::from(k - 36)],
                    [
                        VecReg(size, 0),
                        VecReg(size, 5),
                        Shift(size, 16, k == 39),
                        End,
                    ],
                    2,
                )
            }
            48..=63 => return counts(s, k, m >= 16),
            _ => return None,
        }),
        0x0520_0000 => permute(w, s, k, m),
        0x4400_0000 => Some(match k {
            0 | 1 if s >= 2 => form(
                if k == 0 { "sdot" } else { "udot" },
                [zd, VecReg(s - 2, 5), VecReg(s - 2, 16), End],
                7,
            ),
            4..=7 if s >= 2 => form(
                "cdot",
                [zd, VecReg(s - 2, 5), VecReg(s - 2, 16), Rotation],
                7,
            )
            .sve2(),
            8..=15 => form(
                if k < 12 { "cmla" } else { "sqrdcmlah" },
                [zd, zn, zm, Rotation],
                7,
            )
            .sve2(),
            2 | 3 | 16..=27 if s > 0 => {
                let name = if k < 4 {
                    (&["sqdmlalbt", "sqdmlslbt"])[usize::from(k - 2)]
                } else {
                    (&[
                        "smlalb", "smlalt", "umlalb", "umlalt", "smlslb", "smlslt", "umlslb",
                        "umlslt", "sqdmlalb", "sqdmlalt", "sqdmlslb", "sqdmlslt",
                    ])[usize::from(k - 16)]
                };
                form(name, [zd, VecReg(s - 1, 5), VecReg(s - 1, 16), End], 7).sve2()
            }
            28 | 29 => form(
                if k == 28 { "sqrdmlah" } else { "sqrdmlsh" },
                [zd, zn, zm, End],
                7,
            )
            .sve2(),
            32..=47 => return predicated2(s, k < 40, m),
            52 if s == 3 => form("mlapt", [zd, zn, zm, End], 7).requires(CPA),
            54 if s == 3 => form("madpt", [zd, zm, zn, End], 7).requires(CPA),
            _ => return None,
        }),
        0x4500_0000 => Some(
            match k {
                40..=43 if s < 2 => {
                    let size = shift_size(m)?;
                    let name = (&["sshllb", "sshllt", "ushllb", "ushllt"])[usize::from(k - 40)];
                    form(
                        name,
                        [
                            VecReg(size + 1, 0),
                            VecReg(size, 5),
                            Shift(size, 16, true),
                            End,
                        ],
                        2,
                    )
                }
                52 | 53 => {
                    let size = 2 + (s & 1);
                    let name =
                        (&["adclb", "adclt", "sbclb", "sbclt"])[usize::from((s & 2) | (k & 1))];
                    form(
                        name,
                        [VecReg(size, 0), VecReg(size, 5), VecReg(size, 16), End],
                        7,
                    )
                }
                56..=61 => {
                    let size = shift_size(m)?;
                    let name =
                        (&["ssra", "usra", "srsra", "ursra", "sri", "sli"])[usize::from(k - 56)];
                    form(
                        name,
                        [
                            VecReg(size, 0),
                            VecReg(size, 5),
                            Shift(size, 16, k == 61),
                            End,
                        ],
                        3,
                    )
                }
                _ => widen(s, k)?,
            }
            .sve2(),
        ),
        0x4520_0000 => Some(
            match k {
                0..=15 if s < 2 => {
                    let size = shift_size(m)?;
                    let name = (&[
                        "sqshrunb",
                        "sqshrunt",
                        "sqrshrunb",
                        "sqrshrunt",
                        "shrnb",
                        "shrnt",
                        "rshrnb",
                        "rshrnt",
                        "sqshrnb",
                        "sqshrnt",
                        "sqrshrnb",
                        "sqrshrnt",
                        "uqshrnb",
                        "uqshrnt",
                        "uqrshrnb",
                        "uqrshrnt",
                    ])[usize::from(k)];
                    form(
                        name,
                        [
                            VecReg(size, 0),
                            VecReg(size + 1, 5),
                            Shift(size, 16, false),
                            End,
                        ],
                        2 | k & 1,
                    )
                }
                16..=21 => {
                    let size = match (s, m) {
                        (0, 8) => 0,
                        (0, 16) => 1,
                        (1, 0) => 2,
                        _ => return None,
                    };
                    let name = &["sqxtnb", "sqxtnt", "uqxtnb", "uqxtnt", "sqxtunb", "sqxtunt"]
                        [usize::from(k - 16)];
                    form(
                        name,
                        [VecReg(size, 0), VecReg(size + 1, 5), End, End],
                        2 | k & 1,
                    )
                }
                24..=31 if s > 0 => {
                    let name = (&[
                        "addhnb", "addhnt", "raddhnb", "raddhnt", "subhnb", "subhnt", "rsubhnb",
                        "rsubhnt",
                    ])[usize::from(k - 24)];
                    form(name, [VecReg(s - 1, 0), zn, zm, End], 6 | k & 1)
                }
                32..=39 if s < 2 => form(
                    if w & 16 == 0 { "match" } else { "nmatch" },
                    [PredReg(s, 0), Pg(Policy::Zero, 10, 3), zn, zm],
                    14,
                )
                .flags(true),
                40 if s == 0 => bin("histseg"),
                48..=55 if s >= 2 => form("histcnt", [zd, Pg(Policy::Zero, 10, 3), zn, zm], 14),
                _ => return None,
            }
            .sve2(),
        ),
        _ => None,
    }
}

pub(super) fn predicated(s: u8, op: u8, m: u8) -> Option<Form> {
    let zd = VecReg(s, 0);
    let zn = VecReg(s, 5);
    let zm = VecReg(s, 16);
    let n = usize::from(m);
    let f = match op {
        0 => {
            let name = match m {
                0 | 1 | 3 => (&["add", "sub", "", "subr"])[n],
                8..=13 => (&["smax", "umax", "smin", "umin", "sabd", "uabd"])[n - 8],
                16 | 18 | 19 => (&["mul", "", "smulh", "umulh"])[n - 16],
                20..=23 if s >= 2 => (&["sdiv", "udiv", "sdivr", "udivr"])[n - 20],
                24..=27 => (&["orr", "eor", "and", "bic"])[n - 24],
                _ => return None,
            };
            form(name, [zd, MERGE, zd, zn], 14)
        }
        1 => {
            let name = match m {
                0 if s != 3 => "saddv",
                1 => "uaddv",
                8..=11 => (&["smaxv", "umaxv", "sminv", "uminv"])[n - 8],
                24..=26 => (&["orv", "eorv", "andv"])[n - 24],
                _ => return None,
            };
            form(
                name,
                [Scalar(if m < 2 { 3 } else { s }, 0), FILTER, zn, End],
                6,
            )
        }
        2 | 3 => form(if op == 2 { "mla" } else { "mls" }, [zd, MERGE, zn, zm], 15),
        4 if matches!(m, 16 | 17 | 19 | 20 | 21 | 23) || (s < 3 && matches!(m, 24 | 25 | 27)) => {
            let name = (&[
                "asr", "lsr", "", "lsl", "asrr", "lsrr", "", "lslr", "asr", "lsr", "", "lsl",
            ])[n - 16];
            form(
                name,
                [zd, MERGE, zd, VecReg(if m > 23 { 3 } else { s }, 5)],
                14,
            )
        }
        5 if (16..=30).contains(&m) => {
            if (m < 22 && s <= (m - 16) / 2) || (matches!(m, 28 | 29) && s == 0) {
                return None;
            }
            let name = (&[
                "sxtb", "uxtb", "sxth", "uxth", "sxtw", "uxtw", "abs", "neg", "cls", "clz", "cnt",
                "cnot", "fabs", "fneg", "not",
            ])[n - 16];
            form(name, [zd, MERGE, zn, End], 7)
        }
        6 | 7 => form(if op == 6 { "mad" } else { "msb" }, [zd, MERGE, zm, zn], 15),
        _ => return None,
    };
    Some(f.streaming(SME, 0))
}

fn predicated2(s: u8, shifts: bool, m: u8) -> Option<Form> {
    let zd = VecReg(s, 0);
    let zn = VecReg(s, 5);
    let name = if shifts {
        if matches!(m, 0 | 1 | 4 | 5) {
            return None;
        }
        (&[
            "", "", "srshl", "urshl", "", "", "srshlr", "urshlr", "sqshl", "uqshl", "sqrshl",
            "uqrshl", "sqshlr", "uqshlr", "sqrshlr", "uqrshlr", "shadd", "uhadd", "shsub", "uhsub",
            "srhadd", "urhadd", "shsubr", "uhsubr", "sqadd", "uqadd", "sqsub", "uqsub", "suqadd",
            "usqadd", "sqsubr", "uqsubr",
        ])[usize::from(m)]
    } else {
        match m {
            4 | 5 if s > 0 => {
                return Some(
                    shared(
                        if m == 4 { "sadalp" } else { "uadalp" },
                        [zd, MERGE, VecReg(s - 1, 5), End],
                        7,
                    )
                    .sve2(),
                );
            }
            8 | 9 => {
                return Some(
                    form(
                        if m == 8 { "sqabs" } else { "sqneg" },
                        [zd, MERGE, zn, End],
                        7,
                    )
                    .sve2()
                    .streaming(SME, 0),
                );
            }
            16 => {
                return Some(
                    form("subp", [zd, MERGE, zd, zn], 14)
                        .sve2()
                        .requires_ext(ext::SVE2P3)
                        .streaming(SME2, ext::SME2P3),
                );
            }
            17 => "addp",
            20..=23 => (&["smaxp", "umaxp", "sminp", "uminp"])[usize::from(m - 20)],
            _ => return None,
        }
    };
    Some(shared(name, [zd, MERGE, zd, zn], 14).sve2())
}

fn widen(s: u8, k: u8) -> Option<Form> {
    let name = match k {
        0..=7 => {
            (&[
                "saddlb", "saddlt", "uaddlb", "uaddlt", "ssublb", "ssublt", "usublb", "usublt",
            ])[usize::from(k)]
        }
        12..=15 => (&["sabdlb", "sabdlt", "uabdlb", "uabdlt"])[usize::from(k - 12)],
        16..=23 => {
            (&[
                "saddwb", "saddwt", "uaddwb", "uaddwt", "ssubwb", "ssubwt", "usubwb", "usubwt",
            ])[usize::from(k - 16)]
        }
        24..=31 if !matches!(k, 26 | 27) || s & 1 != 0 => {
            (&[
                "sqdmullb", "sqdmullt", "pmullb", "pmullt", "smullb", "smullt", "umullb", "umullt",
            ])[usize::from(k - 24)]
        }
        32 => "saddlbt",
        34 => "ssublbt",
        35 => "ssubltb",
        36 => "eorbt",
        37 => "eortb",
        48..=51 => (&["sabalb", "sabalt", "uabalb", "uabalt"])[usize::from(k - 48)],
        62 => "saba",
        63 => "uaba",
        _ => return None,
    };
    let rhs = if matches!(k, 36 | 37 | 62 | 63) {
        s
    } else {
        s.checked_sub(1)?
    };
    let lhs = if (16..=23).contains(&k) { s } else { rhs };
    Some(form(
        name,
        [VecReg(s, 0), VecReg(lhs, 5), VecReg(rhs, 16), End],
        // EORBT and EORTB replace alternate lanes and retain the other half of Zd.
        if matches!(k, 36 | 37) || k >= 48 {
            7
        } else {
            6
        },
    ))
}

fn counts(s: u8, k: u8, high: bool) -> Option<Form> {
    let x = Gpr(true, false, 0);
    let w = Gpr(false, false, 0);
    let v = VecReg(s, 0);
    let sat = (&[
        ["sqincb", "sqinch", "sqincw", "sqincd"],
        ["uqincb", "uqinch", "uqincw", "uqincd"],
        ["sqdecb", "sqdech", "sqdecw", "sqdecd"],
        ["uqdecb", "uqdech", "uqdecw", "uqdecd"],
    ])[usize::from(k & 3)][usize::from(s)];
    let name = (&[
        ["incb", "inch", "incw", "incd"],
        ["decb", "dech", "decw", "decd"],
    ])[usize::from(k & 1)][usize::from(s)];
    let f = match k {
        48..=51 if !high && s > 0 => form(sat, [v, Pattern, Multiplier, End], 1),
        48 | 49 if high && s > 0 => form(name, [v, Pattern, Multiplier, End], 1),
        56 if !high => form(
            (&["cntb", "cnth", "cntw", "cntd"])[usize::from(s)],
            [x, Pattern, Multiplier, End],
            0,
        ),
        56 | 57 if high => form(name, [x, Pattern, Multiplier, End], 1),
        60..=63 if high => form(sat, [x, Pattern, Multiplier, End], 1),
        60 | 62 => form(sat, [x, w, Pattern, Multiplier], 2),
        61 | 63 => form(sat, [w, Pattern, Multiplier, End], 1),
        _ => return None,
    };
    Some(f.streaming(SME, 0))
}

fn permute(w: u32, s: u8, k: u8, m: u8) -> Option<Form> {
    let zd = VecReg(s, 0);
    let zn = VecReg(s, 5);
    let zm = VecReg(s, 16);
    let pd = PredReg(s, 0);
    let pn = PredReg(s, 5);
    let gd = Gpr(s == 3, false, 0);
    let fd = Scalar(s, 0);
    let last = (&["lasta", "lastb"])[usize::from(m & 1)];
    let clast = (&["clasta", "clastb"])[usize::from(m & 1)];
    let perm = &["zip1", "zip2", "uzp1", "uzp2", "trn1", "trn2"];
    let f = match k {
        14 => match m {
            0 => form("dup", [zd, Gpr(s == 3, true, 5), End, End], 2),
            4 => form("insr", [zd, Gpr(s == 3, false, 5), End, End], 3),
            16..=19 if s > 0 => form(
                (&["sunpklo", "sunpkhi", "uunpklo", "uunpkhi"])[usize::from(m - 16)],
                [zd, VecReg(s - 1, 5), End, End],
                2,
            ),
            20 => form("insr", [zd, Scalar(s, 5), End, End], 3),
            24 => form("rev", [zd, zn, End, End], 2),
            _ => return None,
        },
        16 if w & 0x210 == 0 && m == 20 => form("rev", [pd, pn, End, End], 2),
        16 if w & 0x210 == 0 && matches!(m, 16 | 17) && s == 0 => form(
            if m == 16 { "punpklo" } else { "punpkhi" },
            [PredReg(1, 0), PredReg(0, 5), End, End],
            2,
        ),
        16..=21 if w & 0x10_0210 == 0 => {
            form(perm[usize::from(k - 16)], [pd, pn, PredReg(s, 16), End], 6)
        }
        24..=29 => form(perm[usize::from(k - 24)], [zd, zn, zm, End], 6),
        32..=39 => match m {
            0 => form("cpy", [zd, MERGE, Scalar(s, 5), End], 7),
            1 if s >= 2 => {
                return Some(
                    form("compact", [zd, FILTER, zn, End], 6).streaming(SME2, ext::SME2P2),
                );
            }
            2 | 3 => form(last, [fd, FILTER, zn, End], 6),
            4..=7 if m == 7 || s > m - 4 => form(
                (&["revb", "revh", "revw", "rbit"])[usize::from(m - 4)],
                [zd, MERGE, zn, End],
                7,
            ),
            8 | 9 => form(clast, [zd, FILTER, zd, zn], 14),
            10 | 11 => form(clast, [fd, FILTER, fd, zn], 14),
            _ => return None,
        },
        40..=47 => match m {
            0 | 1 => form(last, [gd, FILTER, zn, End], 6),
            8 => form("cpy", [zd, MERGE, Gpr(s == 3, true, 5), End], 7),
            16 | 17 => form(clast, [gd, FILTER, gd, zn], 14),
            _ => return None,
        },
        48..=63 => form("sel", [zd, Pg(Policy::Select, 10, 4), zn, zm], 14),
        _ => return None,
    };
    Some(f.streaming(SME, 0))
}
