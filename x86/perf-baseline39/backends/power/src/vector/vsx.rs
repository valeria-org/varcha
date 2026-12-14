//! Primary opcode 60. The low one to four bits extend VSR fields.
//! Shorter selectors are dispatched first to keep all six register bits.
use super::*;

const BASE: u32 = 60 << 26;

pub(super) fn lookup(w: u32) -> Option<Recipe> {
    let k = w & 2047;
    let sub = w >> 16 & 31;
    if k & 0x30 == 0x30 {
        return Some(form(BASE | 0x30, Vsx, "xxsel", &[Xt, Xa, Xb, Xc], 0));
    }
    let code = k & 0x4f8;
    if matches!(code, 0x10 | 0x50) {
        return Some(form(
            BASE | code,
            Vsx,
            if code == 0x10 { "xxsldwi" } else { "xxpermdi" },
            &[Xt, Xa, Xb, U(8, 2)],
            0,
        ));
    }
    if k & 0x38 == 8 {
        return Some(fused(k & !7));
    }
    if k & 0x238 == 0x218 && k & 0xc0 != 0xc0 {
        let name = match k & 0x1c0 {
            0 => ["xvcmpeqsp", "xvcmpeqsp."],
            0x40 => ["xvcmpgtsp", "xvcmpgtsp."],
            0x80 => ["xvcmpgesp", "xvcmpgesp."],
            0x100 => ["xvcmpeqdp", "xvcmpeqdp."],
            0x140 => ["xvcmpgtdp", "xvcmpgtdp."],
            _ => ["xvcmpgedp", "xvcmpgedp."],
        };
        return Some(compare(w, BASE | k & 0x3f8, Vsx, name, X3, FLOAT));
    }
    if k & 0x20 == 0 && !matches!(k & !7, 0x290 | 0x2d0) {
        return ternary(k & !7);
    }
    if matches!(k & !0x47, 0x6a8 | 0x7a8) {
        return Some(form(
            BASE | k & !0x47,
            P9,
            if k & 256 == 0 {
                "xvtstdcsp"
            } else {
                "xvtstdcdp"
            },
            &[Xt, Xb, ClassMask],
            0,
        ));
    }
    if matches!(k & !7, 0x1e8 | 0x2e8 | 0x3e8) {
        return Some(form(
            BASE | k & !7,
            Vsx,
            ["xstdivdp", "xvtdivsp", "xvtdivdp"][(k >> 8) as usize - 1],
            &[Bf, Xa, Xb],
            0,
        ));
    }
    match k & !1 {
        0x2d0 if sub == 31 => {
            return Some(form(
                BASE | 31 << 16 | 0x2d0,
                P10,
                "lxvkq",
                &[Xt, U(11, 5)],
                0,
            ));
        }
        0x2d0 if sub < 8 => return Some(form(BASE | 0x2d0, P9, "xxspltib", &[Xt, U(11, 8)], 0)),
        0x72c => return Some(form(BASE | 0x72c, P9, "xsiexpdp", &[Xt, Ga, Gb], 0)),
        0x728 | 0x72a | 0x768 | 0x76a => {
            let name = ["xxgenpcvbm", "xxgenpcvhm", "xxgenpcvwm", "xxgenpcvdm"]
                [((k >> 5 & 2) | (k >> 1 & 1)) as usize];
            return Some(form(BASE | k & !1, P10, name, &[Xt, B, U(16, 5)], 0));
        }
        _ => {}
    }
    let code = k & !3;
    let (name, level, fields, flags): (_, _, &'static [Field], _) = match code {
        0x290 => ("xxspltw", Vsx, &[Xt, Xb, U(16, 2)], 0),
        0x294 => ("xxextractuw", P9, &[Xt, Xb, U(16, 4)], 0),
        0x2d4 => ("xxinsertw", P9, &[Xt, Xb, U(16, 4)], ACC),
        0x1a8 | 0x2a8 | 0x3a8 => (
            ["xstsqrtdp", "xvtsqrtsp", "xvtsqrtdp"][(k >> 8) as usize - 1],
            Vsx,
            &[Bf, Xb],
            0,
        ),
        0x4a8 | 0x5a8 => (
            if code == 0x4a8 {
                "xststdcsp"
            } else {
                "xststdcdp"
            },
            P9,
            &[Bf, Xb, U(16, 7)],
            FLOAT,
        ),
        0x56c | 0x76c => return secondary(code, sub),
        _ => return unary(code),
    };
    Some(form(BASE | code, level, name, fields, flags))
}

fn secondary(code: u32, sub: u32) -> Option<Recipe> {
    let (name, level, fields, flags): (_, _, &'static [Field], _) = match (code, sub) {
        (0x56c, 0) => ("xsxexpdp", P9, &[Gt, Xb], 0),
        (0x56c, 1) => ("xsxsigdp", P9, &[Gt, Xb], 0),
        (0x56c, 16) => ("xscvhpdp", P9, X2, FLOAT),
        (0x56c, 17) => ("xscvdphp", P9, X2, FLOAT),
        (0x76c, 0) => ("xvxexpdp", P9, X2, 0),
        (0x76c, 1) => ("xvxsigdp", P9, X2, 0),
        (0x76c, 2) => ("xvtlsbb", P10, &[Bf, Xb], 0),
        (0x76c, 7) => ("xxbrh", P9, X2, 0),
        (0x76c, 8) => ("xvxexpsp", P9, X2, 0),
        (0x76c, 9) => ("xvxsigsp", P9, X2, 0),
        (0x76c, 15) => ("xxbrw", P9, X2, 0),
        (0x76c, 16) => ("xvcvbf16spn", P10, X2, 0),
        (0x76c, 17) => ("xvcvspbf16", P10, X2, FLOAT),
        (0x76c, 23) => ("xxbrd", P9, X2, 0),
        (0x76c, 24) => ("xvcvhpsp", P9, X2, FLOAT),
        (0x76c, 25) => ("xvcvsphp", P9, X2, FLOAT),
        (0x76c, 31) => ("xxbrq", P9, X2, 0),
        _ => return None,
    };
    Some(form(BASE | sub << 16 | code, level, name, fields, flags))
}

// Five selector bits choose negation, vector vs scalar, precision,
// multiply-subtract vs multiply-add and multiplicand vs addend target.
fn fused(code: u32) -> Recipe {
    let names = [
        "xsmaddasp",
        "xsmaddmsp",
        "xsmsubasp",
        "xsmsubmsp",
        "xsmaddadp",
        "xsmaddmdp",
        "xsmsubadp",
        "xsmsubmdp",
        "xvmaddasp",
        "xvmaddmsp",
        "xvmsubasp",
        "xvmsubmsp",
        "xvmaddadp",
        "xvmaddmdp",
        "xvmsubadp",
        "xvmsubmdp",
        "xsnmaddasp",
        "xsnmaddmsp",
        "xsnmsubasp",
        "xsnmsubmsp",
        "xsnmaddadp",
        "xsnmaddmdp",
        "xsnmsubadp",
        "xsnmsubmdp",
        "xvnmaddasp",
        "xvnmaddmsp",
        "xvnmsubasp",
        "xvnmsubmsp",
        "xvnmaddadp",
        "xvnmaddmdp",
        "xvnmsubadp",
        "xvnmsubmdp",
    ];
    form(
        BASE | code,
        if code & 0x300 == 0 { P8 } else { Vsx },
        names[(code >> 6) as usize],
        X3,
        ACC | FLOAT,
    )
}

fn ternary(code: u32) -> Option<Recipe> {
    let (name, level, flags) = match code {
        0x000 => ("xsaddsp", P8, FLOAT),
        0x040 => ("xssubsp", P8, FLOAT),
        0x080 => ("xsmulsp", P8, FLOAT),
        0x0c0 => ("xsdivsp", P8, FLOAT),
        0x100 => ("xsadddp", Vsx, FLOAT),
        0x140 => ("xssubdp", Vsx, FLOAT),
        0x180 => ("xsmuldp", Vsx, FLOAT),
        0x1c0 => ("xsdivdp", Vsx, FLOAT),
        0x200 => ("xvaddsp", Vsx, FLOAT),
        0x240 => ("xvsubsp", Vsx, FLOAT),
        0x280 => ("xvmulsp", Vsx, FLOAT),
        0x2c0 => ("xvdivsp", Vsx, FLOAT),
        0x300 => ("xvadddp", Vsx, FLOAT),
        0x340 => ("xvsubdp", Vsx, FLOAT),
        0x380 => ("xvmuldp", Vsx, FLOAT),
        0x3c0 => ("xvdivdp", Vsx, FLOAT),
        0x400 => ("xsmaxcdp", P9, FLOAT),
        0x440 => ("xsmincdp", P9, FLOAT),
        0x480 => ("xsmaxjdp", P9, FLOAT),
        0x4c0 => ("xsminjdp", P9, FLOAT),
        0x500 => ("xsmaxdp", Vsx, FLOAT),
        0x540 => ("xsmindp", Vsx, FLOAT),
        0x580 => ("xscpsgndp", Vsx, 0),
        0x600 => ("xvmaxsp", Vsx, FLOAT),
        0x640 => ("xvminsp", Vsx, FLOAT),
        0x680 => ("xvcpsgnsp", Vsx, 0),
        0x6c0 => ("xviexpsp", P9, 0),
        0x700 => ("xvmaxdp", Vsx, FLOAT),
        0x740 => ("xvmindp", Vsx, FLOAT),
        0x780 => ("xvcpsgndp", Vsx, 0),
        0x7c0 => ("xviexpdp", P9, 0),
        0x090 => ("xxmrghw", Vsx, 0),
        0x190 => ("xxmrglw", Vsx, 0),
        0x0d0 => ("xxperm", P9, ACC),
        0x1d0 => ("xxpermr", P9, ACC),
        0x410 => ("xxland", Vsx, 0),
        0x450 => ("xxlandc", Vsx, 0),
        0x490 => ("xxlor", Vsx, 0),
        0x4d0 => ("xxlxor", Vsx, 0),
        0x510 => ("xxlnor", Vsx, 0),
        0x550 => ("xxlorc", P8, 0),
        0x590 => ("xxlnand", P8, 0),
        0x5d0 => ("xxleqv", P8, 0),
        0x018 => ("xscmpeqdp", P9, FLOAT),
        0x058 => ("xscmpgtdp", P9, FLOAT),
        0x098 => ("xscmpgedp", P9, FLOAT),
        0x118 | 0x158 | 0x1d8 => {
            let (name, level) = match code {
                0x118 => ("xscmpudp", Vsx),
                0x158 => ("xscmpodp", Vsx),
                _ => ("xscmpexpdp", P9),
            };
            return Some(form(BASE | code, level, name, &[Bf, Xa, Xb], FLOAT));
        }
        _ => return None,
    };
    Some(form(BASE | code, level, name, X3, flags))
}

fn unary(code: u32) -> Option<Recipe> {
    let name = match code {
        0x028 => "xsrsqrtesp",
        0x02c => "xssqrtsp",
        0x068 => "xsresp",
        0x120 => "xscvdpuxws",
        0x124 => "xsrdpi",
        0x128 => "xsrsqrtedp",
        0x12c => "xssqrtdp",
        0x160 => "xscvdpsxws",
        0x164 => "xsrdpiz",
        0x168 => "xsredp",
        0x1a4 => "xsrdpip",
        0x1ac => "xsrdpic",
        0x1e4 => "xsrdpim",
        0x220 => "xvcvspuxws",
        0x224 => "xvrspi",
        0x228 => "xvrsqrtesp",
        0x22c => "xvsqrtsp",
        0x260 => "xvcvspsxws",
        0x264 => "xvrspiz",
        0x268 => "xvresp",
        0x2a0 => "xvcvuxwsp",
        0x2a4 => "xvrspip",
        0x2ac => "xvrspic",
        0x2e0 => "xvcvsxwsp",
        0x2e4 => "xvrspim",
        0x320 => "xvcvdpuxws",
        0x324 => "xvrdpi",
        0x328 => "xvrsqrtedp",
        0x32c => "xvsqrtdp",
        0x360 => "xvcvdpsxws",
        0x364 => "xvrdpiz",
        0x368 => "xvredp",
        0x3a0 => "xvcvuxwdp",
        0x3a4 => "xvrdpip",
        0x3ac => "xvrdpic",
        0x3e0 => "xvcvsxwdp",
        0x3e4 => "xvrdpim",
        0x424 => "xscvdpsp",
        0x42c => "xscvdpspn",
        0x464 => "xsrsp",
        0x4a0 => "xscvuxdsp",
        0x4e0 => "xscvsxdsp",
        0x520 => "xscvdpuxds",
        0x524 => "xscvspdp",
        0x52c => "xscvspdpn",
        0x560 => "xscvdpsxds",
        0x564 => "xsabsdp",
        0x5a0 => "xscvuxddp",
        0x5a4 => "xsnabsdp",
        0x5e0 => "xscvsxddp",
        0x5e4 => "xsnegdp",
        0x620 => "xvcvspuxds",
        0x624 => "xvcvdpsp",
        0x660 => "xvcvspsxds",
        0x664 => "xvabssp",
        0x6a0 => "xvcvuxdsp",
        0x6a4 => "xvnabssp",
        0x6e0 => "xvcvsxdsp",
        0x6e4 => "xvnegsp",
        0x720 => "xvcvdpuxds",
        0x724 => "xvcvspdp",
        0x760 => "xvcvdpsxds",
        0x764 => "xvabsdp",
        0x7a0 => "xvcvuxddp",
        0x7a4 => "xvnabsdp",
        0x7e0 => "xvcvsxddp",
        0x7e4 => "xvnegdp",
        _ => return None,
    };
    let level = match code {
        0x028 | 0x02c | 0x068 | 0x42c | 0x464 | 0x4a0 | 0x4e0 | 0x52c => P8,
        _ => Vsx,
    };
    let flags = match code {
        0x3a0 | 0x3e0 | 0x42c | 0x52c | 0x564 | 0x5a4 | 0x5e4 | 0x664 | 0x6a4 | 0x6e4 | 0x764
        | 0x7a4 | 0x7e4 => 0,
        _ => FLOAT,
    };
    Some(form(BASE | code, level, name, X2, flags))
}
