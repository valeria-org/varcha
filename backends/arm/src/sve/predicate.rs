use super::*;

pub(super) fn lookup(w: u32, s: u8, k: u8, m: u8) -> Option<Form> {
    let pd = PredReg(s, 0);
    let pn = PredReg(s, 5);
    let pd_b = PredReg(0, 0);
    let pn_b = PredReg(0, 5);
    let pg = Pg(Policy::Zero, 10, 3);
    let p4 = Pg(Policy::Zero, 10, 4);
    let filter = Pg(Policy::Filter, 10, 4);
    let zn = VecReg(s, 5);
    let alt = (w >> 4 & 1) as usize;
    let op = usize::from(k >> 3);
    if w >> 24 == 0x24 {
        let (name, rhs) = if w & 0x0020_0000 != 0 {
            (
                (&["cmphs", "cmphi", "cmplo", "cmpls"])[2 * (op & 1) + alt],
                UImm(14, 7),
            )
        } else {
            let wide = !matches!(op, 0 | 4 | 5);
            if wide && s == 3 {
                return None;
            }
            let name = (&[
                "cmphs", "cmphi", "cmpeq", "cmpne", "cmpge", "cmpgt", "cmplt", "cmple", "cmpge",
                "cmpgt", "cmpeq", "cmpne", "cmphs", "cmphi", "cmplo", "cmpls",
            ])[2 * op + alt];
            (name, VecReg(if wide { 3 } else { s }, 16))
        };
        return Some(shared(name, [pd, pg, zn, rhs], 14).flags(true));
    }
    if w & 0x0020_0000 != 0 {
        if k < 8 || k == 12 {
            let name = if k == 12 {
                (&["whilewr", "whilerw"])[alt]
            } else {
                (&[
                    "whilege", "whilegt", "whilelt", "whilele", "whilehs", "whilehi", "whilelo",
                    "whilels",
                ])[usize::from(k & 3) * 2 + alt]
            };
            let x = k & 4 != 0;
            let f = shared(name, [pd, Gpr(x, false, 5), Gpr(x, false, 16), End], 6).flags(true);
            return Some(if k & 1 == 0 { f.sve2() } else { f });
        }
        if s >= 2 && k == 8 && w & 15 == 0 {
            let x = s == 3;
            return Some(
                form(
                    (&["ctermeq", "ctermne"])[alt],
                    [Gpr(x, false, 5), Gpr(x, false, 16), End, End],
                    3,
                )
                .writes(0)
                .streaming(SME, 0),
            );
        }
        if w & 0x200 == 0 {
            if (32..48).contains(&k) && m <= 2 {
                let name = (&["cntp", "firstp", "lastp"])[usize::from(m)];
                let f = form(name, [Gpr(true, false, 0), filter, pn, End], 6);
                return Some(if m == 0 {
                    f.streaming(SME, 0)
                } else {
                    f.sve2()
                        .requires_ext(ext::SVE2P2)
                        .streaming(SME2, ext::SME2P2)
                });
            }
            if (8..=13).contains(&m) && matches!(k, 32 | 34 | 35) {
                let name =
                    (&["sqincp", "uqincp", "sqdecp", "uqdecp", "incp", "decp"])[usize::from(m - 8)];
                let x = Gpr(true, false, 0);
                let d = Gpr(false, false, 0);
                let f = match k {
                    32 if s != 0 => form(name, [VecReg(s, 0), pn, End, End], 3),
                    34 if m < 12 && m & 1 == 0 => form(name, [x, pn, d, End], 6),
                    34 if m < 12 => form(name, [d, pn, End, End], 3),
                    34 if m >= 12 => form(name, [x, pn, End, End], 3),
                    35 if m < 12 => form(name, [x, pn, End, End], 3),
                    _ => return None,
                };
                return Some(f.streaming(SME, 0));
            }
        }
        if w == 0x252c_9000 {
            return Some(form("setffr", [End; 4], 0).writes(0).ffr(false, true));
        }
        if w & 0xffff_fe1f == 0x2528_9000 {
            return Some(
                form("wrffr", [pn_b, End, End, End], 1)
                    .writes(0)
                    .ffr(false, true),
            );
        }
        if k >= 48 {
            let zd = VecReg(s, 0);
            let name = match m {
                0..=7 if m != 2 && (s != 0 || k < 56) => {
                    (&["add", "sub", "", "subr", "sqadd", "uqadd", "sqsub", "uqsub"])
                        [usize::from(m)]
                }
                8..=11 if k < 56 => (&["smax", "umax", "smin", "umin"])[usize::from(m - 8)],
                16 if k < 56 => "mul",
                24 if s != 0 || k < 56 => {
                    return Some(shared("dup", [zd, SImm(5, 8), End, End], 0));
                }
                _ => return None,
            };
            let imm = if matches!(m, 8 | 10 | 16) {
                SImm(5, 8)
            } else {
                UImm(5, 8)
            };
            return Some(shared(name, [zd, zd, imm, End], 2));
        }
        return None;
    }
    if matches!(op, 0 | 1 | 4) {
        let name = match op {
            0 => ["cmpge", "cmpgt"],
            1 => ["cmplt", "cmple"],
            _ => ["cmpeq", "cmpne"],
        }[alt];
        return Some(shared(name, [pd, pg, zn, SImm(16, 5)], 6).flags(true));
    }
    if m < 16 && op & 2 != 0 {
        let pm = PredReg(0, 16);
        let flags = s & 1 != 0;
        let name = if op >= 6 {
            if s >= 2 || w & 0x200 != 0 {
                return None;
            }
            (&["brkpa", "brkpb", "brkpas", "brkpbs"])[2 * usize::from(s) + alt]
        } else if w & 0x200 == 0 {
            (&["and", "bic", "ands", "bics", "orr", "orn", "orrs", "orns"])
                [2 * usize::from(s) + alt]
        } else {
            if s == 1 && alt == 1 {
                return None;
            }
            (&["eor", "sel", "eors", "", "nor", "nand", "nors", "nands"])[2 * usize::from(s) + alt]
        };
        let governor = if name == "sel" {
            Pg(Policy::Select, 10, 4)
        } else {
            p4
        };
        return Some(shared(name, [pd_b, governor, pn_b, pm], 14).flags(flags));
    }
    if matches!(op, 2 | 3) && w & 0x200 == 0 {
        if m == 16 && (alt == 0 || s & 1 == 0) {
            let gov = if alt == 1 {
                Pg(Policy::Merge, 10, 4)
            } else {
                p4
            };
            let name = (&["brka", "brkas", "brkb", "brkbs"])[usize::from(s)];
            return Some(shared(name, [pd_b, gov, pn_b, End], 6 | alt as u8).flags(s & 1 != 0));
        }
        if m == 24 && s < 2 && alt == 0 {
            return Some(
                shared(
                    (&["brkn", "brkns"])[usize::from(s)],
                    [pd_b, p4, pn_b, pd_b],
                    14,
                )
                .flags(s != 0),
            );
        }
    }
    if w & 0xffff_c21f == 0x2550_c000 {
        return Some(
            shared("ptest", [filter, pn_b, End, End], 3)
                .writes(0)
                .flags(true),
        );
    }
    if w & 0xff3e_fc10 == 0x2518_e000 {
        let flags = m & 1 != 0;
        return Some(
            shared(
                if flags { "ptrues" } else { "ptrue" },
                [pd, Pattern, End, End],
                0,
            )
            .flags(flags),
        );
    }
    if w & 0xff3f_fe10 == 0x2519_c400 {
        return Some(shared("pnext", [pd, Pg(Policy::Filter, 5, 4), pd, End], 6).flags(true));
    }
    if w & 0xffff_fe10 == 0x2558_c000 {
        return Some(shared("pfirst", [pd_b, Pg(Policy::Filter, 5, 4), pd_b, End], 6).flags(true));
    }
    if w & 0xffff_fff0 == 0x2518_e400 {
        return Some(shared("pfalse", [pd_b, End, End, End], 0));
    }
    if w & 0xffff_fff0 == 0x2519_f000 {
        return Some(form("rdffr", [pd_b, End, End, End], 0).ffr(true, false));
    }
    if w & 0xffbf_fe10 == 0x2518_f000 {
        let flags = s != 0;
        return Some(
            form(
                if flags { "rdffrs" } else { "rdffr" },
                [pd_b, Pg(Policy::Zero, 5, 4), End, End],
                2,
            )
            .flags(flags)
            .ffr(true, false),
        );
    }
    None
}
