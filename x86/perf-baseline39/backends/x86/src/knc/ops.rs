//! Intel Xeon Phi instruction selectors. The map and ModRM extension
//! select the operation. Operand transforms are checked separately.
use super::*;
use forms::Slot::*;

const Z: Slot = Reg(64);
const B: Slot = Rm(64);
const V: Slot = VSource;
const I: Slot = Unsigned(1);
const X: Slot = Empty;

const PREFETCH: [&str; 8] = [
    "vprefetchnta",
    "vprefetch0",
    "vprefetch1",
    "vprefetch2",
    "vprefetchenta",
    "vprefetche0",
    "vprefetche1",
    "vprefetche2",
];

pub(super) fn vex(byte: u8, g: u8, sub: u8) -> Option<Recipe> {
    let n = if g & 4 != 0 { 8 } else { 4 };
    let (name, size, slots, rm) = match (map(byte, g, sub), byte, g & 7) {
        (0, 0x74 | 0x75, 0) | (1, 0x84 | 0x85, 0) => {
            let width = if byte < 0x80 { 1 } else { 4 };
            (
                if byte & 1 == 0 { "jkzd" } else { "jknzd" },
                width,
                [VMask, Relative(width), X],
                Either,
            )
        }
        (1, 0x18, 0) => (PREFETCH[sub as usize], 1, [Rm(1), X, X], MemoryOnly),
        (1, 0x41..=0x49 | 0x90 | 0x98, 0) => {
            let name = match byte {
                0x41 => "kand",
                0x42 => "kandn",
                0x43 => "kandnr",
                0x44 => "knot",
                0x45 => "kor",
                0x46 => "kxnor",
                0x47 => "kxor",
                0x48 => "kmerge2l1h",
                0x49 => "kmerge2l1l",
                0x90 => "kmov",
                _ => "kortest",
            };
            (name, 2, [Mask, RmMask, X], RegisterOnly)
        }
        (1, 0x92, 0) => ("kmov", 4, [Mask, Rm(4), X], RegisterOnly),
        (1, 0x93, 0) => ("kmov", 4, [Reg(4), RmMask, X], RegisterOnly),
        (1, 0x95 | 0x97, 0) => (
            if byte == 0x95 { "kconcath" } else { "kconcatl" },
            8,
            [Reg(8), VMask, RmMask],
            RegisterOnly,
        ),
        (1, 0xae, 2 | 3 | 6 | 7) if sub == 6 => (
            if g & 1 == 0 { "delay" } else { "spflt" },
            n,
            [Rm(n), X, X],
            RegisterOnly,
        ),
        (1, 0xae, 2 | 3) if sub == 7 => (
            if g & 1 == 0 { "clevict1" } else { "clevict0" },
            1,
            [Rm(1), X, X],
            MemoryOnly,
        ),
        (1, 0xb8 | 0xbc | 0xbd, 2 | 6) | (1, 0xbc, 3 | 7) => {
            let name = match byte {
                0xb8 => "popcnt",
                0xbd => "lzcnt",
                _ if g & 1 != 0 => "tzcnti",
                _ => "tzcnt",
            };
            (name, n, [Reg(n), Rm(n), X], RegisterOnly)
        }
        (2, 0xf0, 2 | 3 | 6 | 7) | (2, 0xf1, 3 | 7) => ("undoc", n, [Reg(n), Rm(n), X], Either),
        (3, 0x3e, 1) => ("kextract", 8, [Mask, Rm(8), I], RegisterOnly),
        _ => return None,
    };
    Some(Recipe {
        name,
        slots,
        size,
        rm,
        tuple: Tuple::Full,
        conversions: 1,
        swizzles: 1,
        round: Reserved,
    })
}

pub(super) fn mvex(byte: u8, g: u8, sub: u8) -> Option<Recipe> {
    let wide = g & 4 != 0;
    let pair = |lo, hi| if wide { hi } else { lo };
    let fp = if wide { 7 } else { 0xff };
    let int = if wide { 7 } else { 0xf7 };
    let fp_store = if wide { 1 } else { 0xf9 };
    let int_store = if wide { 1 } else { 0xf1 };
    let binary = [Z, V, B];
    let unary = [Z, B, X];
    let cmp = [Mask, V, B];
    let immediate = [Z, B, I];
    let pack = |name, slots, conversions, round| Recipe {
        name,
        slots,
        conversions,
        round,
        size: 64,
        tuple: Tuple::Full,
        rm: Either,
        swizzles: 0xff,
    };
    let mem = |name, slots, tuple, conversions| Recipe {
        tuple,
        rm: MemoryOnly,
        swizzles: 0,
        ..pack(name, slots, conversions, Reserved)
    };
    let fixed = |name, slots, conversions, round| Recipe {
        swizzles: 1,
        ..pack(name, slots, conversions, round)
    };
    let floats = |name, round| pack(name, binary, fp, round);
    let ints = |name| pack(name, binary, int, Ignored);
    let load = [Z, B, X];
    let store = [B, Z, X];
    Some(match (map(byte, g, sub), byte, g) {
        (1, 0x18, 0) => mem(PREFETCH[sub as usize], [B, X, X], Tuple::Full, 1),
        (1, 0x28, 0 | 5) => pack(pair("vmovaps", "vmovapd"), unary, fp_store, Reserved),
        (1, 0x29, 0 | 5) => mem(pair("vmovaps", "vmovapd"), store, Tuple::Full, fp_store),
        (1, 0x29, 3 | 6) => mem(
            if sub == 4 {
                pair("vmovnraps", "vmovnrapd")
            } else {
                pair("vmovnrngoaps", "vmovnrngoapd")
            },
            store,
            Tuple::Full,
            fp_store,
        ),
        (1, 0x58, 0 | 5) => floats(pair("vaddps", "vaddpd"), Round),
        (1, 0x59, 0 | 5) => floats(pair("vmulps", "vmulpd"), Round),
        (1, 0x5a, 0) => Recipe {
            tuple: Tuple::Half,
            ..pack("vcvtps2pd", unary, 7, Sae)
        },
        (1, 0x5a, 5) => pack("vcvtpd2ps", unary, fp, Round),
        (1, 0x5c, 0 | 5) => floats(pair("vsubps", "vsubpd"), Round),
        (1, 0x66 | 0x76, 1) => pack(
            if byte == 0x66 { "vpcmpgtd" } else { "vpcmpeqd" },
            cmp,
            int,
            Reserved,
        ),
        (1, 0x6f, 1 | 5) => pack(pair("vmovdqa32", "vmovdqa64"), unary, int_store, Reserved),
        (1, 0x70, 1) => fixed("vpshufd", immediate, 1, Reserved),
        (1, 0x72, 1) => pack(
            match sub {
                2 => "vpsrld",
                4 => "vpsrad",
                6 => "vpslld",
                _ => return None,
            },
            [V, B, I],
            int,
            Reserved,
        ),
        (1, 0x7a | 0xe6, 2) => Recipe {
            tuple: Tuple::Half,
            ..pack(
                if byte == 0x7a {
                    "vcvtudq2pd"
                } else {
                    "vcvtdq2pd"
                },
                unary,
                7,
                Ignored,
            )
        },
        (1, 0x7f, 1 | 5) => mem(
            pair("vmovdqa32", "vmovdqa64"),
            store,
            Tuple::Full,
            int_store,
        ),
        (1, 0xae, 2 | 3) if sub == 7 => mem(
            if g == 2 { "clevict1" } else { "clevict0" },
            [B, X, X],
            Tuple::Full,
            1,
        ),
        (1, 0xc2, 0 | 5) => pack(pair("vcmpps", "vcmppd"), cmp, fp, Sae),
        (1, 0xdb, 1 | 5) => ints(pair("vpandd", "vpandq")),
        (1, 0xdf, 1 | 5) => ints(pair("vpandnd", "vpandnq")),
        (1, 0xeb, 1 | 5) => ints(pair("vpord", "vporq")),
        (1, 0xef, 1 | 5) => ints(pair("vpxord", "vpxorq")),
        (1, 0xfa, 1) => ints("vpsubd"),
        (1, 0xfe, 1) => ints("vpaddd"),

        (2, 0x18 | 0x1a | 0x58 | 0x5a, 1) | (2, 0x19 | 0x1b | 0x59 | 0x5b, 5) => {
            let name = match byte & !1 {
                0x18 => pair("vbroadcastss", "vbroadcastsd"),
                0x1a => pair("vbroadcastf32x4", "vbroadcastf64x4"),
                0x58 => pair("vpbroadcastd", "vpbroadcastq"),
                _ => pair("vbroadcasti32x4", "vbroadcasti64x4"),
            };
            mem(
                name,
                load,
                if byte & 2 == 0 {
                    Tuple::Element
                } else {
                    Tuple::Four
                },
                if byte & 0x40 == 0 {
                    fp_store
                } else {
                    int_store
                },
            )
        }
        (2, 0x27, 1) => pack("vptestmd", cmp, int, Reserved),
        (2, 0x36, 1) => fixed("vpermd", binary, 1, Reserved),
        (2, 0x39, 1) => ints("vpminsd"),
        (2, 0x3b, 1) => ints("vpminud"),
        (2, 0x3d, 1) => ints("vpmaxsd"),
        (2, 0x3f, 1) => ints("vpmaxud"),
        (2, 0x40, 1) => ints("vpmulld"),
        (2, 0x42, 1 | 5) => pack(pair("vgetexpps", "vgetexppd"), unary, fp, Sae),
        (2, 0x45, 1) => ints("vpsrlvd"),
        (2, 0x46, 1) => ints("vpsravd"),
        (2, 0x47, 1) => ints("vpsllvd"),
        (2, 0x50, 1 | 5) => floats(pair("vaddnps", "vaddnpd"), Round),
        (2, 0x51, 1) => floats("vgmaxabsps", Sae),
        (2, 0x52, 1 | 5) => floats(pair("vgminps", "vgminpd"), Sae),
        (2, 0x53, 1 | 5) => floats(pair("vgmaxps", "vgmaxpd"), Sae),
        (2, 0x55, 1 | 5) => pack(pair("vfixupnanps", "vfixupnanpd"), binary, int, Sae),
        (2, 0x5c..=0x5f | 0x6e | 0x6f, 1) => {
            let name = match byte {
                0x5c => "vpadcd",
                0x5d => "vpaddsetcd",
                0x5e => "vpsbbd",
                0x5f => "vpsubsetbd",
                0x6e => "vpsbbrd",
                _ => "vpsubrsetbd",
            };
            pack(name, [Z, VMask, B], int, Reserved)
        }
        (2, 0x64, 1 | 5) => ints(pair("vpblendmd", "vpblendmq")),
        (2, 0x65, 1 | 5) => floats(pair("vblendmps", "vblendmpd"), Ignored),
        (2, 0x6c, 1) => ints("vpsubrd"),
        (2, 0x6d, 1 | 5) => floats(pair("vsubrps", "vsubrpd"), Round),
        (2, 0x74, 1) => pack("vpcmpltd", cmp, int, Reserved),
        (2, 0x84, 1) => pack("vscaleps", binary, int, Round),
        (2, 0x86, 1) => ints("vpmulhud"),
        (2, 0x87, 1) => ints("vpmulhd"),
        (2, 0x90 | 0x92 | 0xa0 | 0xa2, 1 | 5) => {
            let name = match byte {
                0x90 => pair("vpgatherdd", "vpgatherdq"),
                0x92 => pair("vgatherdps", "vgatherdpd"),
                0xa0 => pair("vpscatterdd", "vpscatterdq"),
                _ => pair("vscatterdps", "vscatterdpd"),
            };
            mem(
                name,
                if byte < 0xa0 { load } else { store },
                Tuple::Element,
                if byte & 2 == 0 { int_store } else { fp_store },
            )
        }
        (
            2,
            0x98 | 0x9a | 0x9c | 0x9e | 0xa8 | 0xaa | 0xac | 0xae | 0xb8 | 0xba | 0xbc | 0xbe,
            1 | 5,
        ) => {
            let name = match byte {
                0x98 => pair("vfmadd132ps", "vfmadd132pd"),
                0x9a => pair("vfmsub132ps", "vfmsub132pd"),
                0x9c => pair("vfnmadd132ps", "vfnmadd132pd"),
                0x9e => pair("vfnmsub132ps", "vfnmsub132pd"),
                0xa8 => pair("vfmadd213ps", "vfmadd213pd"),
                0xaa => pair("vfmsub213ps", "vfmsub213pd"),
                0xac => pair("vfnmadd213ps", "vfnmadd213pd"),
                0xae => pair("vfnmsub213ps", "vfnmsub213pd"),
                0xb8 => pair("vfmadd231ps", "vfmadd231pd"),
                0xba => pair("vfmsub231ps", "vfmsub231pd"),
                0xbc => pair("vfnmadd231ps", "vfnmadd231pd"),
                _ => pair("vfnmsub231ps", "vfnmsub231pd"),
            };
            floats(name, Round)
        }
        (2, 0xa4, 1) => fixed("vfmadd233ps", binary, 5, Round),
        (2, 0xb4, 1) => fixed("vpmadd233d", binary, 5, Ignored),
        (2, 0xb5, 1) => ints("vpmadd231d"),
        (2, 0xc6, 1 | 5) => {
            let name = match sub {
                0 => pair("vgatherpf0hintdps", "vgatherpf0hintdpd"),
                4 => pair("vscatterpf0hintdps", "vscatterpf0hintdpd"),
                1 if !wide => "vgatherpf0dps",
                2 if !wide => "vgatherpf1dps",
                5 if !wide => "vscatterpf0dps",
                6 if !wide => "vscatterpf1dps",
                _ => return None,
            };
            mem(name, [B, X, X], Tuple::Element, fp_store)
        }
        (2, 0xc8..=0xcb, 1) => fixed(
            match byte {
                0xc8 => "vexp223ps",
                0xc9 => "vlog2ps",
                0xca => "vrcp23ps",
                _ => "vrsqrt23ps",
            },
            unary,
            1,
            Sae,
        ),
        (2, 0xcc, 1) => floats("vaddsetsps", Round),
        (2, 0xcd, 1) => ints("vpaddsetsd"),
        (2, 0xd0 | 0xd1 | 0xd4 | 0xd5, 0 | 1 | 4 | 5) => {
            let write = g & 1 != 0;
            let name = match (byte, write) {
                (0xd0, false) => pair("vloadunpackld", "vloadunpacklq"),
                (0xd0, true) => pair("vpackstoreld", "vpackstorelq"),
                (0xd1, false) => pair("vloadunpacklps", "vloadunpacklpd"),
                (0xd1, true) => pair("vpackstorelps", "vpackstorelpd"),
                (0xd4, false) => pair("vloadunpackhd", "vloadunpackhq"),
                (0xd4, true) => pair("vpackstorehd", "vpackstorehq"),
                (_, false) => pair("vloadunpackhps", "vloadunpackhpd"),
                (_, true) => pair("vpackstorehps", "vpackstorehpd"),
            };
            mem(
                name,
                if write { store } else { load },
                Tuple::Element,
                if byte & 1 == 0 { int_store } else { fp_store },
            )
        }
        (3, 0x03, 1) => fixed("valignd", binary, 1, Reserved),
        (3, 0x07, 1) => fixed("vpermf32x4", immediate, 1, Reserved),
        (3, 0x1e | 0x1f, 1) => pack(
            if byte == 0x1e { "vpcmpud" } else { "vpcmpd" },
            cmp,
            int,
            Reserved,
        ),
        (3, 0x26, 1 | 5) => pack(pair("vgetmantps", "vgetmantpd"), immediate, fp, Sae),
        (3, 0x52, 1 | 5) => pack(pair("vrndfxpntps", "vrndfxpntpd"), immediate, fp, Sae),
        (3, 0xca, 0) => pack("vcvtfxpntudq2ps", immediate, int, Sae),
        (3, 0xca, 1) => pack("vcvtfxpntps2udq", immediate, fp, Sae),
        (3, 0xca, 7) => pack("vcvtfxpntpd2udq", immediate, fp, Sae),
        (3, 0xcb, 0) => pack("vcvtfxpntdq2ps", immediate, int, Sae),
        (3, 0xcb, 1) => pack("vcvtfxpntps2dq", immediate, fp, Sae),
        (3, 0xe6, 7) => pack("vcvtfxpntpd2dq", immediate, fp, Sae),

        // Distinct experimental encodings. Preserve the observed shape
        // without assigning a documented instruction's semantics.
        (2, 0x48..=0x4b | 0x68..=0x6b | 0xd2 | 0xd6, 1) | (2, 0xd2 | 0xd3 | 0xd6 | 0xd7, 0) => {
            pack("undoc", unary, 0xff, Round)
        }
        (2, 0x54 | 0x56 | 0x57 | 0x67 | 0x70..=0x73 | 0xcf, 1) | (2, 0x94 | 0xce, 1 | 5) => {
            pack("undoc", binary, 0xff, Round)
        }
        (2, 0xb0 | 0xb2 | 0xc0, 1) => mem("undoc", load, Tuple::Element, 0xff),
        (3, 0xd0 | 0xd1, 1) => pack("undoc", immediate, 0xff, Round),
        _ => return None,
    })
}
