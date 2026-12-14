//! Primary opcode 4. VX-form uses the full eleven-bit selector, VXR-form
//! reserves the high bit for Rc, and VA-form has a six-bit selector.
use super::*;

const V2: &[Field] = &[T, B];
const V4: &[Field] = &[T, A, B, C];
const SCALE: &[Field] = &[T, B, U(16, 5)];
const BYTE_INDEX: &[Field] = &[T, B, U(16, 4)];

pub(super) fn lookup(w: u32) -> Option<Recipe> {
    let k = w & 2047;
    let base = 4 << 26;
    // VA-form and the scattered DX immediate have disjoint short selectors.
    let short: (_, _, &'static [Field], _) = match k & 63 {
        0x20 => ("vmhaddshs", Vmx, V4, SAT),
        0x21 => ("vmhraddshs", Vmx, V4, SAT),
        0x22 => ("vmladduhm", Vmx, V4, 0),
        0x23 => ("vmsumudm", P9, V4, 0),
        0x24 => ("vmsumubm", Vmx, V4, 0),
        0x25 => ("vmsummbm", Vmx, V4, 0),
        0x26 => ("vmsumuhm", Vmx, V4, 0),
        0x27 => ("vmsumuhs", Vmx, V4, SAT),
        0x28 => ("vmsumshm", Vmx, V4, 0),
        0x29 => ("vmsumshs", Vmx, V4, SAT),
        0x2a => ("vsel", Vmx, V4, 0),
        0x2b => ("vperm", Vmx, V4, 0),
        0x2c => ("vsldoi", Vmx, &[T, A, B, U(6, 4)] as &[Field], 0),
        0x2d => ("vpermxor", P8, V4, 0),
        0x2e => ("vmaddfp", Vmx, &[T, A, C, B], FLOAT),
        0x2f => ("vnmsubfp", Vmx, &[T, A, C, B], FLOAT),
        0x3b => ("vpermr", P9, V4, 0),
        0x3c => ("vaddeuqm", P8, V4, 0),
        0x3d => ("vaddecuq", P8, V4, 0),
        0x3e => ("vsubeuqm", P8, V4, 0),
        0x3f => ("vsubecuq", P8, V4, 0),
        0x14 | 0x15 => return Some(form(base | 0x14, P10, "mtvsrbmi", &[T, ByteMask], 0)),
        0x16 => {
            return Some(form(
                base | k & 0x23f,
                P10,
                if k & 512 == 0 { "vsldbi" } else { "vsrdbi" },
                &[T, A, B, U(6, 3)],
                0,
            ));
        }
        0x17 => ("vmsumcud", P10, V4, 0),
        0x18..=0x1f => (
            [
                "vextdubvlx",
                "vextdubvrx",
                "vextduhvlx",
                "vextduhvrx",
                "vextduwvlx",
                "vextduwvrx",
                "vextddvlx",
                "vextddvrx",
            ][(k & 7) as usize],
            P10,
            &[T, A, B, Gc],
            0,
        ),
        _ => return extended(w, k),
    };
    Some(form(base | k & 63, short.1, short.0, short.2, short.3))
}

fn extended(w: u32, k: u32) -> Option<Recipe> {
    let base = 4 << 26;
    let sub = w >> 16 & 31;
    if matches!(k & 63, 6 | 7) {
        let (name, level) = match k & 1023 {
            0x006 => (["vcmpequb", "vcmpequb."], Vmx),
            0x046 => (["vcmpequh", "vcmpequh."], Vmx),
            0x086 => (["vcmpequw", "vcmpequw."], Vmx),
            0x0c6 => (["vcmpeqfp", "vcmpeqfp."], Vmx),
            0x1c6 => (["vcmpgefp", "vcmpgefp."], Vmx),
            0x206 => (["vcmpgtub", "vcmpgtub."], Vmx),
            0x246 => (["vcmpgtuh", "vcmpgtuh."], Vmx),
            0x286 => (["vcmpgtuw", "vcmpgtuw."], Vmx),
            0x2c6 => (["vcmpgtfp", "vcmpgtfp."], Vmx),
            0x306 => (["vcmpgtsb", "vcmpgtsb."], Vmx),
            0x346 => (["vcmpgtsh", "vcmpgtsh."], Vmx),
            0x386 => (["vcmpgtsw", "vcmpgtsw."], Vmx),
            0x3c6 => (["vcmpbfp", "vcmpbfp."], Vmx),
            0x0c7 => (["vcmpequd", "vcmpequd."], P8),
            0x2c7 => (["vcmpgtud", "vcmpgtud."], P8),
            0x3c7 => (["vcmpgtsd", "vcmpgtsd."], P8),
            0x007 => (["vcmpneb", "vcmpneb."], P9),
            0x047 => (["vcmpneh", "vcmpneh."], P9),
            0x087 => (["vcmpnew", "vcmpnew."], P9),
            0x107 => (["vcmpnezb", "vcmpnezb."], P9),
            0x147 => (["vcmpnezh", "vcmpnezh."], P9),
            0x187 => (["vcmpnezw", "vcmpnezw."], P9),
            0x1c7 => (["vcmpequq", "vcmpequq."], P10),
            0x287 => (["vcmpgtuq", "vcmpgtuq."], P10),
            0x387 => (["vcmpgtsq", "vcmpgtsq."], P10),
            _ => return None,
        };
        let status = if k & 0xff == 0xc6 { FLOAT } else { 0 };
        return Some(compare(w, base | k & 1023, level, name, V3, status));
    }
    if k & 1023 == 0x00d && sub < 4 {
        let names = [
            ["vstribl", "vstribl."],
            ["vstribr", "vstribr."],
            ["vstrihl", "vstrihl."],
            ["vstrihr", "vstrihr."],
        ];
        return Some(compare(
            w,
            base | sub << 16 | 13,
            P10,
            names[sub as usize],
            V2,
            0,
        ));
    }
    if k == 0x602 {
        let (name, fields): (_, &'static [Field]) = match sub {
            0 => ("vclzlsbb", &[Gt, B] as &[Field]),
            1 => ("vctzlsbb", &[Gt, B]),
            6 => ("vnegw", V2),
            7 => ("vnegd", V2),
            8 => ("vprtybw", V2),
            9 => ("vprtybd", V2),
            10 => ("vprtybq", V2),
            16 => ("vextsb2w", V2),
            17 => ("vextsh2w", V2),
            24 => ("vextsb2d", V2),
            25 => ("vextsh2d", V2),
            26 => ("vextsw2d", V2),
            27 => ("vextsd2q", V2),
            28 => ("vctzb", V2),
            29 => ("vctzh", V2),
            30 => ("vctzw", V2),
            31 => ("vctzd", V2),
            _ => return None,
        };
        return Some(form(
            base | sub << 16 | k,
            if sub == 27 { P10 } else { P9 },
            name,
            fields,
            0,
        ));
    }
    if k == 0x642 {
        let index = (sub & 7) as usize;
        let (name, fields): (_, &'static [Field]) = match sub {
            0..=4 => (
                [
                    "vexpandbm",
                    "vexpandhm",
                    "vexpandwm",
                    "vexpanddm",
                    "vexpandqm",
                ][index],
                V2,
            ),
            8..=12 => (
                [
                    "vextractbm",
                    "vextracthm",
                    "vextractwm",
                    "vextractdm",
                    "vextractqm",
                ][index],
                &[Gt, B],
            ),
            16..=20 => (
                ["mtvsrbm", "mtvsrhm", "mtvsrwm", "mtvsrdm", "mtvsrqm"][index],
                &[T, Gb],
            ),
            24..=31 => {
                let name = ["vcntmbb", "vcntmbh", "vcntmbw", "vcntmbd"][index >> 1];
                return Some(form(
                    base | (sub & 30) << 16 | k,
                    P10,
                    name,
                    &[Gt, B, U(16, 1)],
                    0,
                ));
            }
            _ => return None,
        };
        return Some(form(base | sub << 16 | k, P10, name, fields, 0));
    }
    if k & 0x43f == 0x401 || k == 0x341 {
        return decimal(k, sub);
    }
    let (name, level, fields, flags): (_, _, &'static [Field], _) = match k {
        0x10a | 0x14a | 0x18a | 0x1ca => (
            ["vrefp", "vrsqrtefp", "vexptefp", "vlogefp"][(k >> 6 & 3) as usize],
            Vmx,
            V2,
            FLOAT,
        ),
        0x20a | 0x24a | 0x28a | 0x2ca => (
            ["vrfin", "vrfiz", "vrfip", "vrfim"][(k >> 6 & 3) as usize],
            Vmx,
            V2,
            FLOAT,
        ),
        0x30a => ("vcfux", Vmx, SCALE, FLOAT),
        0x34a => ("vcfsx", Vmx, SCALE, FLOAT),
        0x38a => ("vctuxs", Vmx, SCALE, FLOAT | SAT),
        0x3ca => ("vctsxs", Vmx, SCALE, FLOAT | SAT),
        0x20e => ("vupkhsb", Vmx, V2, 0),
        0x24e => ("vupkhsh", Vmx, V2, 0),
        0x28e => ("vupklsb", Vmx, V2, 0),
        0x2ce => ("vupklsh", Vmx, V2, 0),
        0x34e => ("vupkhpx", Vmx, V2, 0),
        0x3ce => ("vupklpx", Vmx, V2, 0),
        0x20c => ("vspltb", Vmx, BYTE_INDEX, 0),
        0x24c => ("vsplth", Vmx, &[T, B, U(16, 3)], 0),
        0x28c => ("vspltw", Vmx, &[T, B, U(16, 2)], 0),
        0x30c => ("vspltisb", Vmx, &[T, Sim], 0),
        0x34c => ("vspltish", Vmx, &[T, Sim], 0),
        0x38c => ("vspltisw", Vmx, &[T, Sim], 0),
        0x604 => ("mfvscr", Vmx, &[T], STATUS),
        0x644 => ("mtvscr", Vmx, &[B], STATUS | STORE),
        0x5c8 => ("vsbox", P8, &[T, A], 0),
        0x50c => ("vgbbd", P8, V2, 0),
        0x64e => ("vupkhsw", P8, V2, 0),
        0x6ce => ("vupklsw", P8, V2, 0),
        0x702 | 0x742 | 0x782 | 0x7c2 => (
            ["vclzb", "vclzh", "vclzw", "vclzd"][(k >> 6 & 3) as usize],
            P8,
            V2,
            0,
        ),
        0x703 | 0x743 | 0x783 | 0x7c3 => (
            ["vpopcntb", "vpopcnth", "vpopcntw", "vpopcntd"][(k >> 6 & 3) as usize],
            P8,
            V2,
            0,
        ),
        0x682 | 0x6c2 => (
            if k == 0x682 {
                "vshasigmaw"
            } else {
                "vshasigmad"
            },
            P8,
            &[T, A, U(15, 1), U(11, 4)],
            0,
        ),
        1 => ("vmul10cuq", P9, &[T, A], 0),
        0x201 => ("vmul10uq", P9, &[T, A], 0),
        0x60d | 0x64d | 0x68d => (
            ["vextublx", "vextuhlx", "vextuwlx"][(k >> 6 & 3) as usize],
            P9,
            &[Gt, Ga, B],
            0,
        ),
        0x70d | 0x74d | 0x78d => (
            ["vextubrx", "vextuhrx", "vextuwrx"][(k >> 6 & 3) as usize],
            P9,
            &[Gt, Ga, B],
            0,
        ),
        0x20d | 0x24d | 0x28d | 0x2cd => (
            ["vextractub", "vextractuh", "vextractuw", "vextractd"][(k >> 6 & 3) as usize],
            P9,
            BYTE_INDEX,
            0,
        ),
        0x30d | 0x34d | 0x38d | 0x3cd => (
            ["vinsertb", "vinserth", "vinsertw", "vinsertd"][(k >> 6 & 3) as usize],
            P9,
            BYTE_INDEX,
            ACC,
        ),
        0x0cf | 0x1cf => (
            if k == 0xcf { "vinsw" } else { "vinsd" },
            P10,
            &[T, Gb, U(16, 4)],
            ACC,
        ),
        0x4cc => ("vgnb", P10, &[Gt, B, U(16, 3)], 0),
        0x101 | 0x141 => (
            if k == 0x101 { "vcmpuq" } else { "vcmpsq" },
            P10,
            &[Bf, A, B],
            0,
        ),
        0x18d | 0x1cd => (
            if k == 0x18d { "vclrlb" } else { "vclrrb" },
            P10,
            &[T, A, Gb],
            0,
        ),
        0x00f | 0x04f | 0x08f | 0x10f | 0x14f | 0x18f => (
            [
                "vinsbvlx", "vinshvlx", "vinswvlx", "", "vinsbvrx", "vinshvrx", "vinswvrx",
            ][(k >> 6) as usize],
            P10,
            &[T, Ga, B],
            ACC,
        ),
        0x20f | 0x24f | 0x28f | 0x2cf | 0x30f | 0x34f | 0x38f | 0x3cf => (
            [
                "vinsblx", "vinshlx", "vinswlx", "vinsdlx", "vinsbrx", "vinshrx", "vinswrx",
                "vinsdrx",
            ][(k >> 6 & 7) as usize],
            P10,
            &[T, Ga, Gb],
            ACC,
        ),
        _ => return binary(k),
    };
    Some(form(base | k, level, name, fields, flags))
}

fn decimal(k: u32, sub: u32) -> Option<Recipe> {
    let base = 4 << 26;
    let code = k & !512;
    let (name, fields): (_, &'static [Field]) = match code {
        0x141 if k == 0x341 => return Some(form(base | k, P9, "bcdcpsgn.", V3, REC)),
        0x401 => ("bcdadd.", &[T, A, B, U(9, 1)] as &[Field]),
        0x441 => ("bcdsub.", &[T, A, B, U(9, 1)]),
        0x481 => ("bcdus.", V3),
        0x4c1 => ("bcds.", &[T, A, B, U(9, 1)]),
        0x501 => ("bcdtrunc.", &[T, A, B, U(9, 1)]),
        0x541 => ("bcdutrunc.", V3),
        0x5c1 => ("bcdsr.", &[T, A, B, U(9, 1)]),
        0x581 => {
            let name = match sub {
                0 => "bcdctsq.",
                2 => "bcdcfsq.",
                4 => "bcdctz.",
                5 => "bcdctn.",
                6 => "bcdcfz.",
                7 => "bcdcfn.",
                31 => "bcdsetsgn.",
                _ => return None,
            };
            let fields = if matches!(sub, 0 | 5) {
                V2
            } else {
                &[T, B, U(9, 1)]
            };
            return Some(form(base | sub << 16 | code, P9, name, fields, REC));
        }
        _ => return None,
    };
    Some(form(
        base | code,
        if code < 0x481 { P8 } else { P9 },
        name,
        fields,
        REC,
    ))
}

fn binary(k: u32) -> Option<Recipe> {
    let code = 0x1000_0000 | k;
    let (name, level) = match k {
        0x000 => ("vaddubm", Vmx),
        0x040 => ("vadduhm", Vmx),
        0x080 => ("vadduwm", Vmx),
        0x0c0 => ("vaddudm", P8),
        0x100 => ("vadduqm", P8),
        0x140 => ("vaddcuq", P8),
        0x180 => ("vaddcuw", Vmx),
        0x200 => ("vaddubs", Vmx),
        0x240 => ("vadduhs", Vmx),
        0x280 => ("vadduws", Vmx),
        0x300 => ("vaddsbs", Vmx),
        0x340 => ("vaddshs", Vmx),
        0x380 => ("vaddsws", Vmx),
        0x400 => ("vsububm", Vmx),
        0x440 => ("vsubuhm", Vmx),
        0x480 => ("vsubuwm", Vmx),
        0x4c0 => ("vsubudm", P8),
        0x500 => ("vsubuqm", P8),
        0x540 => ("vsubcuq", P8),
        0x580 => ("vsubcuw", Vmx),
        0x600 => ("vsububs", Vmx),
        0x640 => ("vsubuhs", Vmx),
        0x680 => ("vsubuws", Vmx),
        0x700 => ("vsubsbs", Vmx),
        0x740 => ("vsubshs", Vmx),
        0x780 => ("vsubsws", Vmx),
        0x002 => ("vmaxub", Vmx),
        0x042 => ("vmaxuh", Vmx),
        0x082 => ("vmaxuw", Vmx),
        0x0c2 => ("vmaxud", P8),
        0x102 => ("vmaxsb", Vmx),
        0x142 => ("vmaxsh", Vmx),
        0x182 => ("vmaxsw", Vmx),
        0x1c2 => ("vmaxsd", P8),
        0x202 => ("vminub", Vmx),
        0x242 => ("vminuh", Vmx),
        0x282 => ("vminuw", Vmx),
        0x2c2 => ("vminud", P8),
        0x302 => ("vminsb", Vmx),
        0x342 => ("vminsh", Vmx),
        0x382 => ("vminsw", Vmx),
        0x3c2 => ("vminsd", P8),
        0x402 => ("vavgub", Vmx),
        0x442 => ("vavguh", Vmx),
        0x482 => ("vavguw", Vmx),
        0x502 => ("vavgsb", Vmx),
        0x542 => ("vavgsh", Vmx),
        0x582 => ("vavgsw", Vmx),
        0x004 => ("vrlb", Vmx),
        0x044 => ("vrlh", Vmx),
        0x084 => ("vrlw", Vmx),
        0x0c4 => ("vrld", P8),
        0x104 => ("vslb", Vmx),
        0x144 => ("vslh", Vmx),
        0x184 => ("vslw", Vmx),
        0x1c4 => ("vsl", Vmx),
        0x204 => ("vsrb", Vmx),
        0x244 => ("vsrh", Vmx),
        0x284 => ("vsrw", Vmx),
        0x2c4 => ("vsr", Vmx),
        0x304 => ("vsrab", Vmx),
        0x344 => ("vsrah", Vmx),
        0x384 => ("vsraw", Vmx),
        0x3c4 => ("vsrad", P8),
        0x404 => ("vand", Vmx),
        0x444 => ("vandc", Vmx),
        0x484 => ("vor", Vmx),
        0x4c4 => ("vxor", Vmx),
        0x504 => ("vnor", Vmx),
        0x544 => ("vorc", P8),
        0x584 => ("vnand", P8),
        0x5c4 => ("vsld", P8),
        0x684 => ("veqv", P8),
        0x6c4 => ("vsrd", P8),
        0x704 => ("vsrv", P9),
        0x744 => ("vslv", P9),
        0x008 => ("vmuloub", Vmx),
        0x048 => ("vmulouh", Vmx),
        0x088 => ("vmulouw", P8),
        0x0c8 => ("vmuloud", P10),
        0x108 => ("vmulosb", Vmx),
        0x148 => ("vmulosh", Vmx),
        0x188 => ("vmulosw", P8),
        0x1c8 => ("vmulosd", P10),
        0x208 => ("vmuleub", Vmx),
        0x248 => ("vmuleuh", Vmx),
        0x288 => ("vmuleuw", P8),
        0x2c8 => ("vmuleud", P10),
        0x308 => ("vmulesb", Vmx),
        0x348 => ("vmulesh", Vmx),
        0x388 => ("vmulesw", P8),
        0x3c8 => ("vmulesd", P10),
        0x408 => ("vpmsumb", P8),
        0x448 => ("vpmsumh", P8),
        0x488 => ("vpmsumw", P8),
        0x4c8 => ("vpmsumd", P8),
        0x508 => ("vcipher", P8),
        0x509 => ("vcipherlast", P8),
        0x548 => ("vncipher", P8),
        0x549 => ("vncipherlast", P8),
        0x608 => ("vsum4ubs", Vmx),
        0x648 => ("vsum4shs", Vmx),
        0x688 => ("vsum2sws", Vmx),
        0x708 => ("vsum4sbs", Vmx),
        0x788 => ("vsumsws", Vmx),
        0x00a => ("vaddfp", Vmx),
        0x04a => ("vsubfp", Vmx),
        0x40a => ("vmaxfp", Vmx),
        0x44a => ("vminfp", Vmx),
        0x00c => ("vmrghb", Vmx),
        0x04c => ("vmrghh", Vmx),
        0x08c => ("vmrghw", Vmx),
        0x10c => ("vmrglb", Vmx),
        0x14c => ("vmrglh", Vmx),
        0x18c => ("vmrglw", Vmx),
        0x40c => ("vslo", Vmx),
        0x44c => ("vsro", Vmx),
        0x54c => ("vbpermq", P8),
        0x5cc => ("vbpermd", P9),
        0x68c => ("vmrgow", P8),
        0x78c => ("vmrgew", P8),
        0x00e => ("vpkuhum", Vmx),
        0x04e => ("vpkuwum", Vmx),
        0x08e => ("vpkuhus", Vmx),
        0x0ce => ("vpkuwus", Vmx),
        0x10e => ("vpkshus", Vmx),
        0x14e => ("vpkswus", Vmx),
        0x18e => ("vpkshss", Vmx),
        0x1ce => ("vpkswss", Vmx),
        0x30e => ("vpkpx", Vmx),
        0x44e => ("vpkudum", P8),
        0x4ce => ("vpkudus", P8),
        0x54e => ("vpksdus", P8),
        0x5ce => ("vpksdss", P8),
        0x041 => ("vmul10ecuq", P9),
        0x241 => ("vmul10euq", P9),
        0x085 => ("vrlwmi", P9),
        0x0c5 => ("vrldmi", P9),
        0x185 => ("vrlwnm", P9),
        0x1c5 => ("vrldnm", P9),
        0x403 => ("vabsdub", P9),
        0x443 => ("vabsduh", P9),
        0x483 => ("vabsduw", P9),
        0x005 => ("vrlq", P10),
        0x045 => ("vrlqmi", P10),
        0x105 => ("vslq", P10),
        0x145 => ("vrlqnm", P10),
        0x205 => ("vsrq", P10),
        0x305 => ("vsraq", P10),
        0x089 => ("vmuluwm", P8),
        0x1c9 => ("vmulld", P10),
        0x289 => ("vmulhuw", P10),
        0x2c9 => ("vmulhud", P10),
        0x389 => ("vmulhsw", P10),
        0x3c9 => ("vmulhsd", P10),
        0x00b => ("vdivuq", P10),
        0x08b => ("vdivuw", P10),
        0x0cb => ("vdivud", P10),
        0x10b => ("vdivsq", P10),
        0x18b => ("vdivsw", P10),
        0x1cb => ("vdivsd", P10),
        0x20b => ("vdiveuq", P10),
        0x28b => ("vdiveuw", P10),
        0x2cb => ("vdiveud", P10),
        0x30b => ("vdivesq", P10),
        0x38b => ("vdivesw", P10),
        0x3cb => ("vdivesd", P10),
        0x60b => ("vmoduq", P10),
        0x68b => ("vmoduw", P10),
        0x6cb => ("vmodud", P10),
        0x70b => ("vmodsq", P10),
        0x78b => ("vmodsw", P10),
        0x7cb => ("vmodsd", P10),
        0x54d => ("vcfuged", P10),
        0x58d => ("vpextd", P10),
        0x5cd => ("vpdepd", P10),
        0x784 => ("vclzdm", P10),
        0x7c4 => ("vctzdm", P10),
        _ => return None,
    };
    let flags = match k {
        0x200 | 0x240 | 0x280 | 0x300 | 0x340 | 0x380 | 0x600 | 0x640 | 0x680 | 0x700 | 0x740
        | 0x780 | 0x608 | 0x648 | 0x688 | 0x708 | 0x788 | 0x08e | 0x0ce | 0x10e | 0x14e | 0x18e
        | 0x1ce | 0x4ce | 0x54e | 0x5ce => SAT,
        0x085 | 0x0c5 | 0x045 => ACC,
        0x00a | 0x04a | 0x40a | 0x44a => FLOAT,
        _ => 0,
    };
    Some(form(code, level, name, V3, flags))
}
