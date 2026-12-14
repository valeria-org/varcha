//! Power ISA 3.1C Book I §§5.5–6 and 7.6. Scalar decimal quad uses
//! even/odd FPR pairs. Binary quad uses a single VR in the upper VSR bank.
use super::*;
use fp::effects::*;

const FT: Field = Fpr(21);
const FA: Field = Fpr(16);
const FB: Field = Fpr(11);
const PT: Field = Pair(21);
const PA: Field = Pair(16);
const PB: Field = Pair(11);
const VT: Field = Vr(21);
const VA: Field = Vr(16);
const VB: Field = Vr(11);
const BF: Field = Uns(23, 3);
const RMC: Field = Uns(9, 2);
const R: Field = Uns(16, 1);
const S: Field = Uns(20, 1);
const SP: Field = Uns(19, 2);
const SH: Field = Uns(10, 6);

fn decimal_xo(w: u32) -> u32 {
    let x = w >> 1 & 1023;
    if matches!(x & 511, 66 | 98 | 194 | 226) {
        x & 511
    } else if matches!(x & 255, 3 | 35 | 67 | 99 | 227) {
        x & 255
    } else {
        x
    }
}

pub(super) fn decimal(w: u32) -> Option<Form> {
    let quad = w >> 26 == 63;
    let x = decimal_xo(w);
    let common: &'static [Field] = if quad { &[PT, PA, PB] } else { &[FT, FA, FB] };
    let cmp: &'static [Field] = if quad { &[BF, PA, PB] } else { &[BF, FA, FB] };
    let pair: &'static [Field] = if quad { &[PT, PB] } else { &[FT, FB] };
    let shift: &'static [Field] = if quad { &[PT, PA, SH] } else { &[FT, FA, SH] };
    let test: &'static [Field] = if quad { &[BF, PA, SH] } else { &[BF, FA, SH] };
    let round: &'static [Field] = if quad {
        &[R, PT, PB, RMC]
    } else {
        &[R, FT, FB, RMC]
    };
    let mut code = w & 0xfc00_0000 | x << 1;
    let mut base = PPC32;
    // The pair of forms for one XO need not take the same mix of
    // scalar and pair operands. DCTFIXQ writes a single FPR, for example.
    let (names, fields): ([&str; 4], &'static [Field]) = match x {
        2 => (["dadd", "dadd.", "daddq", "daddq."], common),
        34 => (["dmul", "dmul.", "dmulq", "dmulq."], common),
        514 => (["dsub", "dsub.", "dsubq", "dsubq."], common),
        546 => (["ddiv", "ddiv.", "ddivq", "ddivq."], common),
        66 => (["dscli", "dscli.", "dscliq", "dscliq."], shift),
        98 => (["dscri", "dscri.", "dscriq", "dscriq."], shift),
        130 => (["dcmpo", "", "dcmpoq", ""], cmp),
        642 => (["dcmpu", "", "dcmpuq", ""], cmp),
        162 => (["dtstex", "", "dtstexq", ""], cmp),
        194 => (["dtstdc", "", "dtstdcq", ""], test),
        226 => (["dtstdg", "", "dtstdgq", ""], test),
        674 => (
            ["dtstsf", "", "dtstsfq", ""],
            if quad { &[BF, FA, PB] } else { cmp },
        ),
        675 => {
            // Book I p.213 and LLVM agree on six UIM bits despite the
            // narrower dotted field in Table E.1.
            base = P9;
            (
                ["dtstsfi", "", "dtstsfiq", ""],
                if quad {
                    &[BF, Uns(16, 6), PB]
                } else {
                    &[BF, Uns(16, 6), FB]
                },
            )
        }
        258 => (
            ["dctdp", "dctdp.", "dctqpq", "dctqpq."],
            if quad { &[PT, FB] } else { pair },
        ),
        290 => (
            ["dctfix", "dctfix.", "dctfixq", "dctfixq."],
            if quad { &[FT, PB] } else { pair },
        ),
        322 => (
            ["ddedpd", "ddedpd.", "ddedpdq", "ddedpdq."],
            if quad { &[SP, PT, PB] } else { &[SP, FT, FB] },
        ),
        354 => (
            ["dxex", "dxex.", "dxexq", "dxexq."],
            if quad { &[FT, PB] } else { pair },
        ),
        770 => (["drsp", "drsp.", "drdpq", "drdpq."], pair),
        802 => (
            ["dcffix", "dcffix.", "dcffixq", "dcffixq."],
            if quad { &[PT, FB] } else { pair },
        ),
        834 => (
            ["denbcd", "denbcd.", "denbcdq", "denbcdq."],
            if quad { &[S, PT, PB] } else { &[S, FT, FB] },
        ),
        866 => (
            ["diex", "diex.", "diexq", "diexq."],
            if quad { &[PT, FA, PB] } else { common },
        ),
        3 => (
            ["dqua", "dqua.", "dquaq", "dquaq."],
            if quad {
                &[PT, PA, PB, RMC]
            } else {
                &[FT, FA, FB, RMC]
            },
        ),
        35 => (
            ["drrnd", "drrnd.", "drrndq", "drrndq."],
            if quad {
                &[PT, FA, PB, RMC]
            } else {
                &[FT, FA, FB, RMC]
            },
        ),
        67 => (
            ["dquai", "dquai.", "dquaiq", "dquaiq."],
            if quad {
                &[Exp, PT, PB, RMC]
            } else {
                &[Exp, FT, FB, RMC]
            },
        ),
        99 => (["drintx", "drintx.", "drintxq", "drintxq."], round),
        227 => (["drintn", "drintn.", "drintnq", "drintnq."], round),
        994 if quad => {
            base = P10;
            code |= w & 0x001f_0000;
            match w >> 16 & 31 {
                0 => (["", "", "dcffixqq", ""], &[PT, VB]),
                1 => (["", "", "dctfixqq", ""], &[VT, PB]),
                _ => return None,
            }
        }
        _ => return None,
    };
    let k = if quad { 2 } else { 0 };
    if !names[k + 1].is_empty() {
        code |= w & 1;
    }
    Some(Form {
        code,
        name: names[k + (code & 1) as usize],
        fields,
        base,
        family: Family::Decimal,
    })
}

const ABC: &[Field] = &[VT, VA, VB];
const VCOMPARE: &[Field] = &[BF, VA, VB];
const UNARY: &[Field] = &[VT, VB];
const ROUND: &[Field] = &[R, VT, VB, RMC];

pub(super) fn quad(w: u32) -> Option<Form> {
    let x = if (w >> 1) & 31 == 5 {
        (w >> 1) & 255
    } else {
        (w >> 1) & 1023
    };
    let mut code = 63 << 26 | x << 1;
    let mut base = P9;
    let (name, alt, fields): (&str, &str, &'static [Field]) = match x {
        4 => ("xsaddqp", "xsaddqpo", ABC),
        36 => ("xsmulqp", "xsmulqpo", ABC),
        68 => {
            base = P10;
            ("xscmpeqqp", "", ABC)
        }
        100 => ("xscpsgnqp", "", ABC),
        132 => ("xscmpoqp", "", VCOMPARE),
        164 => ("xscmpexpqp", "", VCOMPARE),
        196 => {
            base = P10;
            ("xscmpgeqp", "", ABC)
        }
        228 => {
            base = P10;
            ("xscmpgtqp", "", ABC)
        }
        388 => ("xsmaddqp", "xsmaddqpo", ABC),
        420 => ("xsmsubqp", "xsmsubqpo", ABC),
        452 => ("xsnmaddqp", "xsnmaddqpo", ABC),
        484 => ("xsnmsubqp", "xsnmsubqpo", ABC),
        516 => ("xssubqp", "xssubqpo", ABC),
        548 => ("xsdivqp", "xsdivqpo", ABC),
        644 => ("xscmpuqp", "", VCOMPARE),
        676 => {
            base = P10;
            ("xsmaxcqp", "", ABC)
        }
        708 => ("xststdcqp", "", &[BF, VB, Uns(16, 7)]),
        740 => {
            base = P10;
            ("xsmincqp", "", ABC)
        }
        804 | 836 => {
            code |= w & 0x001f_0000;
            let (n, a) = match (x, w >> 16 & 31) {
                (804, 0) => ("xsabsqp", ""),
                (804, 2) => ("xsxexpqp", ""),
                (804, 8) => ("xsnabsqp", ""),
                (804, 16) => ("xsnegqp", ""),
                (804, 18) => ("xsxsigqp", ""),
                (804, 27) => ("xssqrtqp", "xssqrtqpo"),
                (836, 0) => {
                    base = P10;
                    ("xscvqpuqz", "")
                }
                (836, 1) => ("xscvqpuwz", ""),
                (836, 2) => ("xscvudqp", ""),
                (836, 3) => {
                    base = P10;
                    ("xscvuqqp", "")
                }
                (836, 8) => {
                    base = P10;
                    ("xscvqpsqz", "")
                }
                (836, 9) => ("xscvqpswz", ""),
                (836, 10) => ("xscvsdqp", ""),
                (836, 11) => {
                    base = P10;
                    ("xscvsqqp", "")
                }
                (836, 17) => ("xscvqpudz", ""),
                (836, 20) => ("xscvqpdp", "xscvqpdpo"),
                (836, 22) => ("xscvdpqp", ""),
                (836, 25) => ("xscvqpsdz", ""),
                _ => return None,
            };
            (n, a, UNARY)
        }
        868 => ("xsiexpqp", "", ABC),
        5 => ("xsrqpi", "xsrqpix", ROUND),
        37 => ("xsrqpxp", "", ROUND),
        _ => return None,
    };
    let name = if w & 1 != 0 && !alt.is_empty() {
        code |= 1;
        alt
    } else {
        name
    };
    Some(Form {
        code,
        name,
        fields,
        base,
        family: Family::BinaryQuad,
    })
}

pub(super) fn permitted(f: Form, w: u32) -> bool {
    !(f.family == Family::BinaryQuad
        && f.fields == ROUND
        && w >> 16 & 1 == 0
        && matches!(w >> 9 & 3, 1 | 2))
}

pub(super) fn apply(f: Form, i: &mut Instruction<'_>, w: u32) {
    let mut reads = 0;
    let mut writes = 0;
    for (n, field) in f.fields.iter().enumerate() {
        match *field {
            FT | PT | VT => writes |= 1 << n,
            Fpr(_) | Pair(_) | Vr(_) => reads |= 1 << n,
            BF => {
                let shift = (w >> 23 & 7) * 4;
                i.effects.written = CR0 >> shift;
                // Sign and class/group match occupy the LT and EQ slots.
                if matches!(f.fields.last(), Some(&SH) | Some(&Uns(16, 7))) {
                    i.effects.cleared = 0x5000_0000 >> shift;
                }
            }
            _ => {}
        }
    }
    if f.family == Family::BinaryQuad && matches!(f.code >> 1 & 1023, 388 | 420 | 452 | 484) {
        reads |= 1; // fused multiply-add/subtract reads the old destination
    }
    i.effects.reads = reads;
    i.effects.writes = writes;
    if f.family == Family::Decimal && f.code & 1 != 0 {
        i.modifiers |= RECORD;
        i.effects.written = CR1;
    }
    let mut m = Info::new(f.family);
    status(f, i, &mut m);
    if m.fpscr_read != 0 {
        i.modifiers |= READ_FPSCR;
    }
    if m.fpscr_written != 0 {
        i.modifiers |= WRITE_FPSCR;
    }
}

pub(super) fn details(f: Form, i: &Instruction<'_>, m: &mut Info) -> Option<()> {
    status(f, i, m);
    for (n, field) in f.fields.iter().enumerate() {
        let (base, offset, width) = match field {
            Fpr(_) => (FPR, 0, 1u64),
            Pair(_) => {
                m.pair_operands |= 1 << n;
                (FPR, 0, 3)
            }
            Vr(_) => (VR, 32, 1),
            _ => continue,
        };
        let Reg(k) = i.operands[n] else { return None };
        if !(base..base + 32).contains(&k) || width == 3 && k & 1 != 0 {
            return None;
        }
        let mask = width << (k - base + offset);
        if i.effects.reads & (1 << n) != 0 {
            m.vsr_read |= mask;
        }
        if i.effects.writes & (1 << n) != 0 {
            m.vsr_written |= mask;
        }
    }
    m.fpr_read = m.vsr_read as u32;
    m.fpr_written = m.vsr_written as u32;
    Some(())
}

fn status(f: Form, i: &Instruction<'_>, m: &mut Info) {
    let mut write = if f.family == Family::Decimal {
        decimal_status(f, i, m)
    } else {
        quad_status(f, i, m)
    };
    // FPSCR.FX and the exception bits are sticky. FEX and VX are
    // derived summary bits, so unaffected old inputs also matter.
    if write & EXCEPTIONS != 0 {
        m.fpscr_read |= FX | ENABLES | (write & EXCEPTIONS);
        write |= FX | FEX;
        if write & INVALID != 0 {
            m.fpscr_read |= INVALID;
            write |= VX;
        }
        m.fpscr_read |= (VX | OX | UX | ZX | XX) & !write;
    }
    if i.modifiers & RECORD != 0 {
        m.fpscr_read |= SUMMARY;
    }
    m.fpscr_written = write;
}

fn decimal_status(f: Form, i: &Instruction<'_>, m: &mut Info) -> u64 {
    let x = f.code >> 1 & 1023;
    let q = f.code >> 26 == 63;
    let result = FR_FI | FPRF;
    let ieee = result | XX | OX | UX | SNAN;
    let write = match x {
        2 | 514 => ieee | ISI,
        34 => ieee | IMZ,
        546 => ieee | ZX | IDI | ZDZ,
        130 => FPCC | SNAN | VC,
        642 => FPCC | SNAN,
        162 | 194 | 226 | 674 | 675 => FPCC,
        3 | 35 | 67 => result | XX | SNAN | CVI,
        99 => result | XX | SNAN,
        227 => result | SNAN,
        258 if q => result | SNAN,
        802 if !q => result | XX,
        258 | 802 => {
            m.fpscr_undefined = FR_FI;
            result
        }
        770 if q => ieee,
        770 => result | XX | OX | UX,
        994 if f.code & 0x10000 == 0 => result | XX,
        // The conversion actions in Fig. 5.37 explicitly set FR/FI,
        // including DCTFIX and DCTFIXQ where p.228 omits them in the list.
        290 | 994 => {
            m.fpscr_undefined = FPRF;
            result | XX | SNAN | CVI
        }
        834 => result | CVI,
        _ => 0,
    };
    let drn = match x {
        3 | 35 | 67 => i.operands[3] == Imm(3),
        99 | 227 => i.operands[0] == Imm(0) && i.operands[3] == Imm(3),
        _ => write & XX != 0,
    };
    if drn {
        m.fpscr_read |= DRN;
    }
    write
}

fn quad_status(f: Form, i: &Instruction<'_>, m: &mut Info) -> u64 {
    let x = f.code >> 1 & 1023;
    let a = f.code >> 16 & 31;
    let result = FR_FI | FPRF;
    let ieee = result | XX | OX | UX | SNAN;
    let write = match x {
        4 | 516 => ieee | ISI,
        36 => ieee | IMZ,
        548 => ieee | ZX | IDI | ZDZ,
        388 | 420 | 452 | 484 => ieee | ISI | IMZ,
        132 => FPCC | SNAN | VC,
        644 => FPCC | SNAN,
        164 | 708 => FPCC,
        68 | 676 | 740 => SNAN,
        196 | 228 => SNAN | VC,
        804 if a == 27 => result | XX | SNAN | SQRT,
        836 => match a {
            2 | 10 => result,
            3 | 11 => result | XX,
            20 => ieee,
            22 => result | SNAN,
            _ => {
                m.fpscr_undefined = FPRF;
                result | XX | SNAN | CVI
            }
        },
        5 => result | SNAN | if f.code & 1 != 0 { XX } else { 0 },
        37 => ieee,
        _ => 0,
    };
    // Bit 31 is EX on XSRQPI[X], not a rounding or recording flag.
    m.round_to_odd = x != 5 && f.code & 1 != 0;
    let rn = if matches!(x, 5 | 37) {
        i.operands[0] == Imm(0) && i.operands[3] == Imm(3)
    } else {
        !m.round_to_odd && write & XX != 0 && write & CVI == 0
    };
    if rn {
        m.fpscr_read |= RN;
    }
    write
}
