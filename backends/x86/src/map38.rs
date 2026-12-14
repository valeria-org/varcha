//! The 0F 38 map. Internal keys distinguish it from 0F even for identical
//! opcode, prefix and vector width. EVEX map 4 APX never enters these rules.
use super::*;
use forms::{Form, Slot};

pub(super) const SSE: u16 = 0x600;
pub(super) const VEX: u16 = 0x700;
pub(super) const fn contains(op: u16) -> bool {
    op >= SSE && op < 0x800
}

const fn fma(b: u8) -> bool {
    matches!(b,0x96..=0x9f|0xa6..=0xaf|0xb6..=0xbf)
}
pub(super) const fn scalar(b: u8, g: u8) -> bool {
    g & 3 == 1
        && (g >= 8 && matches!(b, 0x2d | 0x43 | 0x4d | 0x4f) || fma(b) && b & 15 >= 9 && b & 1 != 0)
}
/// WIG is canonicalized to 0 while the original byte is retained for replay.
pub(super) const fn group(b: u8, pp: u8, w: bool, evex: bool) -> u8 {
    let wig = pp == 1
        && if evex {
            matches!(b,0|4|0xb|0x1c|0x1d|0x20..=0x24|0x30..=0x34|0x38|0x3a|0x3c|0x3e)
        } else {
            matches!(b,0..=0xb|0x17|0x1c..=0x1e|0x20..=0x25|0x28..=0x2b|0x30..=0x35|0x37..=0x41|0xdb..=0xdf)
        };
    ((evex as u8) << 3) | (((w && !wig) as u8) << 2) | pp
}

pub(super) const fn sae(b: u8, g: u8) -> bool {
    g & 3 == 1 && matches!(b, 0x13 | 0x42 | 0x43)
}
pub(super) const fn round(b: u8, g: u8) -> bool {
    g & 3 == 1 && (fma(b) || matches!(b, 0x2c | 0x2d | 0x67))
}
pub(super) fn length(b: u8, g: u8, p2: u8, register: bool, mods: &mut u64) -> Result<u8> {
    let ll = (p2 >> 5) & 3;
    if p2 & 0x10 != 0 {
        if register {
            let code = if round(b, g) {
                ll + 1
            } else if sae(b, g) {
                5
            } else {
                // Distinguish an invalid decorator on a supported instruction
                // from an unimplemented opcode with its own interpretation of b.
                form(VEX | u16::from(b), g, if scalar(b, g) { 16 } else { 64 })?;
                return Err(Error::Invalid);
            };
            *mods |= u64::from(code) << 21;
            return Ok(if scalar(b, g) { 16 } else { 64 });
        }
        *mods |= BROADCAST;
    }
    if ll == 3 {
        return Err(Error::Invalid);
    }
    Ok(if scalar(b, g) { 16 } else { 16 << ll })
}

const FMA_NAMES: [[[&str; 2]; 10]; 3] = [
    [
        ["vfmaddsub132ps", "vfmaddsub132pd"],
        ["vfmsubadd132ps", "vfmsubadd132pd"],
        ["vfmadd132ps", "vfmadd132pd"],
        ["vfmadd132ss", "vfmadd132sd"],
        ["vfmsub132ps", "vfmsub132pd"],
        ["vfmsub132ss", "vfmsub132sd"],
        ["vfnmadd132ps", "vfnmadd132pd"],
        ["vfnmadd132ss", "vfnmadd132sd"],
        ["vfnmsub132ps", "vfnmsub132pd"],
        ["vfnmsub132ss", "vfnmsub132sd"],
    ],
    [
        ["vfmaddsub213ps", "vfmaddsub213pd"],
        ["vfmsubadd213ps", "vfmsubadd213pd"],
        ["vfmadd213ps", "vfmadd213pd"],
        ["vfmadd213ss", "vfmadd213sd"],
        ["vfmsub213ps", "vfmsub213pd"],
        ["vfmsub213ss", "vfmsub213sd"],
        ["vfnmadd213ps", "vfnmadd213pd"],
        ["vfnmadd213ss", "vfnmadd213sd"],
        ["vfnmsub213ps", "vfnmsub213pd"],
        ["vfnmsub213ss", "vfnmsub213sd"],
    ],
    [
        ["vfmaddsub231ps", "vfmaddsub231pd"],
        ["vfmsubadd231ps", "vfmsubadd231pd"],
        ["vfmadd231ps", "vfmadd231pd"],
        ["vfmadd231ss", "vfmadd231sd"],
        ["vfmsub231ps", "vfmsub231pd"],
        ["vfmsub231ss", "vfmsub231sd"],
        ["vfnmadd231ps", "vfnmadd231pd"],
        ["vfnmadd231ss", "vfnmadd231sd"],
        ["vfnmsub231ps", "vfnmsub231pd"],
        ["vfnmsub231ss", "vfnmsub231sd"],
    ],
];

const EXTEND: [&str; 12] = [
    "vpmovsxbw",
    "vpmovsxbd",
    "vpmovsxbq",
    "vpmovsxwd",
    "vpmovsxwq",
    "vpmovsxdq",
    "vpmovzxbw",
    "vpmovzxbd",
    "vpmovzxbq",
    "vpmovzxwd",
    "vpmovzxwq",
    "vpmovzxdq",
];
const NARROW: [[&str; 6]; 3] = [
    [
        "vpmovuswb",
        "vpmovusdb",
        "vpmovusqb",
        "vpmovusdw",
        "vpmovusqw",
        "vpmovusqd",
    ],
    [
        "vpmovswb", "vpmovsdb", "vpmovsqb", "vpmovsdw", "vpmovsqw", "vpmovsqd",
    ],
    [
        "vpmovwb", "vpmovdb", "vpmovqb", "vpmovdw", "vpmovqw", "vpmovqd",
    ],
];

const fn fraction(b: u8, size: u8) -> u8 {
    size / [2, 4, 8, 2, 4, 2][(b & 15) as usize]
}
/// Explicit broadcasts from vector or memory sources. EVEX.b
/// broadcasting on other operations follows separate decorator rules.
pub(super) const fn broadcast_opcode(b: u8) -> bool {
    matches!(b,0x18..=0x1b|0x58..=0x5b|0x78|0x79)
}

/// Both decoders establish the opcode class, mandatory 66 selector
/// and vector length before choosing the register and memory widths.
pub(super) const fn broadcast_form(op: u16, g: u8, size: u8) -> Result<Form> {
    use Slot::*;
    let b = op as u8;
    let ev = g >= 8;
    let w = g & 4 != 0;
    let wi = w as usize;
    debug_assert!(op >= VEX && broadcast_opcode(b) && g & 3 == 1);
    debug_assert!(matches!(size, 16 | 32) || ev && size == 64);
    let name = match (b, w, ev) {
        (0x18, false, _) => "vbroadcastss",
        (0x19, false, true) if size >= 32 => "vbroadcastf32x2",
        (0x19, _, _) if size >= 32 && w == ev => "vbroadcastsd",
        (0x1a, false, false) if size == 32 => "vbroadcastf128",
        (0x1a, _, true) if size >= 32 => ["vbroadcastf32x4", "vbroadcastf64x2"][wi],
        (0x1b, _, true) if size == 64 => ["vbroadcastf32x8", "vbroadcastf64x4"][wi],
        (0x58, false, _) => "vpbroadcastd",
        (0x59, false, true) => "vbroadcasti32x2",
        (0x59, _, _) if w == ev => "vpbroadcastq",
        (0x5a, false, false) if size == 32 => "vbroadcasti128",
        (0x5a, _, true) if size >= 32 => ["vbroadcasti32x4", "vbroadcasti64x2"][wi],
        (0x5b, _, true) if size == 64 => ["vbroadcasti32x8", "vbroadcasti64x4"][wi],
        (0x78, false, _) => "vpbroadcastb",
        (0x79, false, _) => "vpbroadcastw",
        _ => return Err(Error::Unsupported),
    };
    Ok(Form {
        op,
        g,
        size,
        name,
        slots: [Reg(size), Rm(16), Empty],
        subop: 0,
    })
}

pub(super) fn form(op: u16, g: u8, size: u8) -> Result<Form> {
    if matches!(op, 0x767 | 0x774)
        && shaped(op, g, size)
        && let Some(f) = avx10::convert::form(op, g, size)
    {
        return Ok(f);
    }
    rules(op, g, size)
}

/// Whether the group and vector length can name a form at all.
const fn shaped(op: u16, g: u8, size: u8) -> bool {
    let v = op >= VEX;
    let ev = g >= 8;
    let b = op as u8;
    !(!matches!(size, 16 | 32 | 64)
        || (!ev && size == 64)
        || ((!v || scalar(b, g)) && size != 16)
        || (!v && g != 1 && !(g == 0 && matches!(b, 0xc8..=0xcd)))
        || group(b, g & 3, g & 4 != 0, ev) != g)
}

const fn at_least_16(size: u8) -> u8 {
    if size < 16 { 16 } else { size }
}

/// `form` except the AVX10 conversions of opcodes 67 and 74, as a
/// constant expression for the compact descriptor tables.
pub(super) const fn rules(op: u16, g: u8, size: u8) -> Result<Form> {
    use Slot::*;
    let v = op >= VEX;
    let ev = g >= 8;
    let b = op as u8;
    let pp = g & 3;
    let w = g & 4 != 0;
    let wi = w as usize;
    if !shaped(op, g, size) {
        return Err(Error::Operand);
    }
    let unary = [Reg(size), Rm(size), Empty];
    let store = [Rm(size), Reg(size), Empty];
    let mut slots = if v {
        [Reg(size), VSource, Rm(size)]
    } else {
        unary
    };
    // Shared legacy operations use the same name without a leading 'v'.
    let name = match (b, pp) {
        (0xc8..=0xcd, 0) if !v => [
            "vsha1nexte",
            "vsha1msg1",
            "vsha1msg2",
            "vsha256rnds2",
            "vsha256msg1",
            "vsha256msg2",
        ][(b - 0xc8) as usize],
        (0xcf, 1) if !ev && !w => "vgf2p8mulb",
        (0xdb, 1) if !ev && size == 16 => {
            slots = unary;
            "vaesimc"
        }
        (0xdc..=0xdf, 1) if !ev => {
            ["vaesenc", "vaesenclast", "vaesdec", "vaesdeclast"][(b - 0xdc) as usize]
        }
        (0xcb..=0xcd, 3) if v && !ev && !w && size == 32 => {
            slots = match b {
                0xcb => [Reg(32), VSource, Rm(16)],
                0xcc => [Reg(32), Rm(16), Empty],
                _ => unary,
            };
            ["vsha512rnds2", "vsha512msg1", "vsha512msg2"][(b - 0xcb) as usize]
        }
        (0xda, _) if v && !w && (pp >= 2 || !ev && size == 16) => {
            ["vsm3msg1", "vsm3msg2", "vsm4key4", "vsm4rnds4"][pp as usize]
        }
        (0x50..=0x51, _) if v && !w => [
            ["vpdpbuud", "vpdpbusd", "vpdpbsud", "vpdpbssd"],
            ["vpdpbuuds", "vpdpbusds", "vpdpbsuds", "vpdpbssds"],
        ][(b & 1) as usize][pp as usize],
        (0x52..=0x53, 1) if v && !ev && !w => ["vpdpwssd", "vpdpwssds"][(b & 1) as usize],
        (0x52, 0) if ev && !w => "vdpphps",
        (0xd2..=0xd3, 0..=2) if v && !w => [
            ["vpdpwuud", "vpdpwusd", "vpdpwsud"],
            ["vpdpwuuds", "vpdpwusds", "vpdpwsuds"],
        ][(b & 1) as usize][pp as usize],
        (0xb4..=0xb5, 1) if v && !ev && w => ["vpmadd52luq", "vpmadd52huq"][(b & 1) as usize],
        (0x72, 2) if v && !ev && !w => {
            slots = [Reg(16), Rm(size), Empty];
            "vcvtneps2bf16"
        }
        (0xb0, _) if v && !ev && !w => {
            slots = unary;
            [
                "vcvtneoph2ps",
                "vcvtneeph2ps",
                "vcvtneebf162ps",
                "vcvtneobf162ps",
            ][pp as usize]
        }
        (0xb1, 1 | 2) if v && !ev && !w => {
            slots = unary;
            if pp == 1 {
                "vbcstnesh2ps"
            } else {
                "vbcstnebf162ps"
            }
        }
        (0x90..=0x93, 1) if v && !ev => {
            let data = if b & 1 != 0 && !w { 16 } else { size };
            slots = [Reg(data), Rm(data), VSource];
            [
                ["vpgatherdd", "vpgatherdq"],
                ["vpgatherqd", "vpgatherqq"],
                ["vgatherdps", "vgatherdpd"],
                ["vgatherqps", "vgatherqpd"],
            ][(b & 3) as usize][wi]
        }
        // The implicit blend control is XMM0, outside the explicit operand masks.
        (0x10, 1) if !v => "vpblendvb",
        (0x14, 1) if !v => "vblendvps",
        (0x15, 1) if !v => "vblendvpd",
        (0..=0xb, 1) if !ev || matches!(b, 0 | 4 | 0xb) => [
            "vpshufb",
            "vphaddw",
            "vphaddd",
            "vphaddsw",
            "vpmaddubsw",
            "vphsubw",
            "vphsubd",
            "vphsubsw",
            "vpsignb",
            "vpsignw",
            "vpsignd",
            "vpmulhrsw",
        ][b as usize],
        (0x1c..=0x1f, 1) if w == (b == 0x1f) && (ev || b != 0x1f) => {
            slots = unary;
            ["vpabsb", "vpabsw", "vpabsd", "vpabsq"][(b & 3) as usize]
        }
        (0x20..=0x25 | 0x30..=0x35, 1) if !w => {
            slots = [Reg(size), Rm(at_least_16(fraction(b, size))), Empty];
            EXTEND[(b & 15) as usize + 6 * (b >= 0x30) as usize]
        }
        (0x10..=0x15 | 0x20..=0x25 | 0x30..=0x35, 2) if ev && !w => {
            slots = [Rm(at_least_16(fraction(b, size))), Reg(size), Empty];
            NARROW[((b >> 4) - 1) as usize][(b & 15) as usize]
        }
        (0x28, 1) if w == ev => "vpmuldq",
        (0x29 | 0x37, 1) if w == ev => {
            if ev {
                slots[0] = Mask
            }
            if b == 0x29 { "vpcmpeqq" } else { "vpcmpgtq" }
        }
        (0x2a, 1) if !w => {
            slots = unary;
            "vmovntdqa"
        }
        (0x2b, 1) if !w => "vpackusdw",
        (0x38..=0x3f, 1) => [
            [
                "vpminsb", "vpminsd", "vpminuw", "vpminud", "vpmaxsb", "vpmaxsd", "vpmaxuw",
                "vpmaxud",
            ],
            ["", "vpminsq", "", "vpminuq", "", "vpmaxsq", "", "vpmaxuq"],
        ][wi][(b & 7) as usize],
        (0x40, 1) => ["vpmulld", "vpmullq"][wi],
        (0x41, 1) if !ev && size == 16 => {
            slots = unary;
            "vphminposuw"
        }
        (0x17, 1) if !ev => {
            slots = unary;
            "vptest"
        }
        (0xe | 0xf, 1) if v && !ev && !w => {
            slots = unary;
            if b == 0xe { "vtestps" } else { "vtestpd" }
        }
        (0xc | 0xd, 1) if v && w == (ev && b == 0xd) => {
            if b == 0xc {
                "vpermilps"
            } else {
                "vpermilpd"
            }
        }
        (0x13, 1) if v && !w => {
            slots = [Reg(size), Rm(at_least_16(size / 2)), Empty];
            "vcvtph2ps"
        }
        (0x16, 1) if v && size >= 32 && (ev || !w) => ["vpermps", "vpermpd"][wi],
        (0x36, 1) if v && size >= 32 && (ev || !w) => ["vpermd", "vpermq"][wi],
        (0x45, 1) if v => ["vpsrlvd", "vpsrlvq"][wi],
        (0x46, 1) if v && (ev || !w) => ["vpsravd", "vpsravq"][wi],
        (0x47, 1) if v => ["vpsllvd", "vpsllvq"][wi],
        (0x2c..=0x2f, 1) if v && !ev && !w => {
            if b >= 0x2e {
                slots = [Rm(size), VSource, Reg(size)];
            }
            if b & 1 == 0 {
                "vmaskmovps"
            } else {
                "vmaskmovpd"
            }
        }
        (0x8c | 0x8e, 1) if v && !ev => {
            if b == 0x8e {
                slots = [Rm(size), VSource, Reg(size)];
            }
            ["vpmaskmovd", "vpmaskmovq"][wi]
        }
        (_, 1) if v && broadcast_opcode(b) => return broadcast_form(op, g, size),
        (_, 1) if v && fma(b) => FMA_NAMES[((b >> 4) - 9) as usize][((b & 15) - 6) as usize][wi],
        _ if !ev => return Err(Error::Unsupported),
        (0x26 | 0x27, 1 | 2) => {
            slots[0] = Mask;
            [
                ["vptestmb", "vptestmw", "vptestmd", "vptestmq"],
                ["vptestnmb", "vptestnmw", "vptestnmd", "vptestnmq"],
            ][(pp - 1) as usize][2 * (b & 1) as usize + wi]
        }
        (0x28 | 0x38, 2) => {
            slots = [Reg(size), RmMask, Empty];
            ["vpmovm2b", "vpmovm2w", "vpmovm2d", "vpmovm2q"][2 * (b == 0x38) as usize + wi]
        }
        (0x29 | 0x39, 2) => {
            slots = [Mask, Rm(size), Empty];
            ["vpmovb2m", "vpmovw2m", "vpmovd2m", "vpmovq2m"][2 * (b == 0x39) as usize + wi]
        }
        (0x2a | 0x3a, 2) if w == (b == 0x2a) => {
            slots = [Reg(size), RmMask, Empty];
            ["vpbroadcastmw2d", "vpbroadcastmb2q"][wi]
        }
        (0x10..=0x12, 1) if w => ["vpsrlvw", "vpsravw", "vpsllvw"][(b & 3) as usize],
        (0x14, 1) => ["vprorvd", "vprorvq"][wi],
        (0x15, 1) => ["vprolvd", "vprolvq"][wi],
        (0x2c | 0x2d | 0x42 | 0x43 | 0x4c..=0x4f, 1) => {
            if b & 1 == 0 && b != 0x2c {
                slots = unary
            }
            let i = 2 * (b & 1) as usize + wi;
            match b & !1 {
                0x2c => ["vscalefps", "vscalefpd", "vscalefss", "vscalefsd"][i],
                0x42 => ["vgetexpps", "vgetexppd", "vgetexpss", "vgetexpsd"][i],
                0x4c => ["vrcp14ps", "vrcp14pd", "vrcp14ss", "vrcp14sd"][i],
                _ => ["vrsqrt14ps", "vrsqrt14pd", "vrsqrt14ss", "vrsqrt14sd"][i],
            }
        }
        (0x44, 1) => {
            slots = unary;
            ["vplzcntd", "vplzcntq"][wi]
        }
        (0xc4, 1) => {
            slots = unary;
            ["vpconflictd", "vpconflictq"][wi]
        }
        (0x52..=0x53, 1) if !w => {
            ["vpdpbusd", "vpdpbusds", "vpdpwssd", "vpdpwssds"][(b & 3) as usize]
        }
        (0x52, 2) if !w => "vdpbf16ps",
        (0x54 | 0x55, 1) => {
            slots = unary;
            ["vpopcntb", "vpopcntw", "vpopcntd", "vpopcntq"][2 * (b & 1) as usize + wi]
        }
        (0x62, 1) => {
            slots = unary;
            ["vpexpandb", "vpexpandw"][wi]
        }
        (0x63, 1) => {
            slots = store;
            ["vpcompressb", "vpcompressw"][wi]
        }
        (0x64, 1) => ["vpblendmd", "vpblendmq"][wi],
        (0x65, 1) => ["vblendmps", "vblendmpd"][wi],
        (0x66, 1) => ["vpblendmb", "vpblendmw"][wi],
        (0x70, 1) if w => "vpshldvw",
        (0x71, 1) => ["vpshldvd", "vpshldvq"][wi],
        (0x72, 1) if w => "vpshrdvw",
        (0x73, 1) => ["vpshrdvd", "vpshrdvq"][wi],
        (0x72, 2) if !w => {
            slots = [Reg(at_least_16(size / 2)), Rm(size), Empty];
            "vcvtneps2bf16"
        }
        (0x72, 3) if !w => "vcvtne2ps2bf16",
        (0x75, 1) => ["vpermi2b", "vpermi2w"][wi],
        (0x76, 1) => ["vpermi2d", "vpermi2q"][wi],
        (0x77, 1) => ["vpermi2ps", "vpermi2pd"][wi],
        (0x7d, 1) => ["vpermt2b", "vpermt2w"][wi],
        (0x7e, 1) => ["vpermt2d", "vpermt2q"][wi],
        (0x7f, 1) => ["vpermt2ps", "vpermt2pd"][wi],
        (0x7a..=0x7c, 1) if !w || b == 0x7c => {
            slots = [Reg(size), Rm(if w { 8 } else { 4 }), Empty];
            [
                "vpbroadcastb",
                "vpbroadcastw",
                "vpbroadcastd",
                "vpbroadcastq",
            ][(b - 0x7a) as usize + wi]
        }
        (0x83, 1) if w => "vpmultishiftqb",
        (0x88, 1) => {
            slots = unary;
            ["vexpandps", "vexpandpd"][wi]
        }
        (0x89, 1) => {
            slots = unary;
            ["vpexpandd", "vpexpandq"][wi]
        }
        (0x8a, 1) => {
            slots = store;
            ["vcompressps", "vcompresspd"][wi]
        }
        (0x8b, 1) => {
            slots = store;
            ["vpcompressd", "vpcompressq"][wi]
        }
        (0x8d, 1) => ["vpermb", "vpermw"][wi],
        (0x8f, 1) if !w => {
            slots[0] = Mask;
            "vpshufbitqmb"
        }
        (0xb4, 1) if w => "vpmadd52luq",
        (0xb5, 1) if w => "vpmadd52huq",
        _ => return Err(Error::Unsupported),
    };
    let name = if v { name } else { name.split_at(1).1 };
    Ok(Form {
        op,
        g,
        size,
        name,
        slots,
        subop: 0,
    })
}

/// VEX gathers carry the mask as a read-write vector in vvvv. With
/// qword indices and dword data L=1 selects YMM indices but XMM data.
pub(super) const fn source_size(f: Form) -> u8 {
    if ace::row_index(f.op) {
        4
    } else if matches!(f.op, 0x791 | 0x793) && f.g == 1 {
        16
    } else {
        f.size
    }
}

/// Register aliasing applies across XMM/YMM widths.
pub(super) fn overlap(op: u16, ops: &[Operand<'_>]) -> bool {
    if !matches!(op, 0x790..=0x793) {
        return false;
    }
    let [Operand::Reg(d), Operand::Mem(m), Operand::Reg(k)] = ops else {
        return false;
    };
    let (Ok(d), Ok(index), Ok(k)) = (
        Register::from_id(*d),
        Register::from_id(m.index),
        Register::from_id(*k),
    ) else {
        return false;
    };
    d.index() == index.index() || index.index() == k.index() || k.index() == d.index()
}

pub(super) const fn extension(f: Form) -> u64 {
    match (f.op, f.g) {
        (0x750..=0x753, 1) => AVX_VNNI,
        (0x750 | 0x751, _) => AVX_VNNI_INT8,
        (0x7d2 | 0x7d3, _) => AVX_VNNI_INT16,
        (0x772 | 0x7b0 | 0x7b1, _) => AVX_NE_CONVERT,
        (0x7b4 | 0x7b5, _) => AVX_IFMA,
        (0x7cb..=0x7cd, _) => SHA512,
        (0x7da, 2 | 3) => SM4,
        _ => 0,
    }
}

/// The AVX broadcasts gained register inputs with AVX2, while their
/// original memory-source encodings remain available under AVX.
pub(super) fn requires(f: Form, ops: &[Operand<'_>]) -> u64 {
    source_features(f, matches!(ops.get(1), Some(Operand::Reg(_))))
}

pub(super) const fn source_features(f: Form, register: bool) -> u64 {
    let b = f.op as u8;
    let pp = f.g & 3;
    let w = f.g & 4 != 0;
    if f.op < VEX {
        return match b {
            0xc8..=0xcd => SHA,
            0xcf => GFNI,
            0xdb..=0xdf => AES,
            0..=0xb | 0x1c..=0x1e => SSSE3,
            0x37 => SSE42,
            _ => SSE41,
        };
    }
    if !f.is_evex_vector() {
        return match b {
            0x90..=0x93 => AVX2,
            0xcf => AVX | GFNI,
            0xdb..=0xdf if f.size == 16 => AVX | AES,
            0xdc..=0xdf => VAES | AVX,
            0xda if pp <= 1 => AVX | SM3,
            _ if extension(f) != 0 => AVX,
            _ if fma(b) => FMA | AVX,
            0x13 => F16C | AVX,
            0x18 | 0x19 if register => AVX2,
            0xc..=0xf | 0x17..=0x1a | 0x2c..=0x2f => AVX,
            0x16 | 0x36 | 0x45..=0x47 | 0x58..=0x5a | 0x78 | 0x79 | 0x8c | 0x8e => AVX2,
            _ if f.size == 32 => AVX2,
            _ => AVX,
        };
    }
    if b == 0xda {
        // EVEX SM4 checks the AVX10 and SM4 bits in the other feature words.
        return 0;
    }
    let vl = if f.size != 64 && !scalar(b, f.g) {
        AVX512VL
    } else {
        0
    };
    let ext = match (b, pp) {
        (
            0
            | 4
            | 0xb
            | 0x10..=0x12
            | 0x1c
            | 0x1d
            | 0x20
            | 0x2b
            | 0x30
            | 0x38
            | 0x3a
            | 0x3c
            | 0x3e
            | 0x66
            | 0x78..=0x7b,
            1,
        )
        | (0x10 | 0x20 | 0x28 | 0x29 | 0x30, 2)
        | (0x26, _) => AVX512BW,
        (0x38 | 0x39, 2) => AVX512DQ,
        (0x40 | 0x1a | 0x5a, 1) if w => AVX512DQ,
        (0x19 | 0x1b | 0x59 | 0x5b, 1) if !w => AVX512DQ,
        (0x2a | 0x3a, 2) | (0x44 | 0xc4, 1) => AVX512CD,
        (0x50..=0x53, 1) => AVX512VNNI,
        (0x54 | 0x8f, 1) => AVX512BITALG,
        (0x55, 1) => AVX512VPOPCNTDQ,
        (0x75 | 0x7d | 0x8d, 1) if w => AVX512BW,
        (0x75 | 0x7d | 0x8d | 0x83, 1) => AVX512VBMI,
        (0x62 | 0x63 | 0x70..=0x73, 1) => AVX512VBMI2,
        (0xb4 | 0xb5, 1) => AVX512IFMA,
        (0x52, 2) | (0x72, 2 | 3) => AVX512BF16,
        _ => 0,
    };
    AVX512F | vl | ext
}

const fn broadcast(b: u8, pp: u8) -> bool {
    if matches!(b, 0x67 | 0x74) {
        return true;
    }
    if matches!(b, 0x50 | 0x51 | 0xd2 | 0xd3) || b == 0x52 && pp == 0 {
        return true;
    }
    match pp {
        1 => {
            fma(b) && !scalar(b, pp)
                || matches!(b,0xc|0xd|0x14..=0x16|0x1e|0x1f|0x27..=0x29|0x2b|0x2c|0x36|0x37|0x39|0x3b|0x3d|0x3f|0x40|0x42|0x44..=0x47|0x4c|0x4e|0x50..=0x53|0x55|0x64|0x65|0x71|0x73|0x76|0x77|0x7e|0x7f|0x83|0xb4|0xb5|0xc4)
        }
        2 => matches!(b, 0x27 | 0x52 | 0x72),
        3 => b == 0x72,
        _ => false,
    }
}
pub(super) const fn validate(f: Form, p: Profile, mods: u64) -> Result<()> {
    let b = f.op as u8;
    let pp = f.g & 3;
    let control = evex::rc(mods);
    if mods & (LOCK | NDD | NF | REX2) != 0
        || map2::vsib(f.op) && address_bits(p, mods) == 16
        || f.is_evex_vector() != (mods & EVEX != 0)
        || b == 0xda && mods & evex::DECORATORS != 0
        || mods & ZEROING != 0 && (mods & MASK == 0 || matches!(f.slots[0], Slot::Mask))
        || mods & MASK != 0 && matches!((b,pp),(0x2a,1)|(0x28..=0x2a|0x38..=0x3a,2))
        || mods & BROADCAST != 0 && !broadcast(b, pp)
        || b == 0x7c && f.g & 4 != 0 && p.mode != 64
        || control != 0
            && (mods & BROADCAST != 0
                || (!scalar(b, f.g) && f.size != 64)
                || !(sae(b, pp) && control == 5 || round(b, pp) && control <= 4))
    {
        return Err(Error::Invalid);
    }
    Ok(())
}
pub(super) fn check_memory(f: Form, ops: &[Operand<'_>], mods: u64) -> Result<()> {
    evex::check_memory(ops, mods)?;
    if matches!(f.op, 0x790..=0x793) {
        let [Operand::Reg(_), Operand::Mem(m), Operand::Reg(_)] = ops else {
            return Err(Error::Invalid);
        };
        if m.index == 0 || Register::from_id(m.index)?.index() >= 16 {
            return Err(Error::Invalid);
        }
    }
    check_modrm(f, ops.iter().any(|a| matches!(a, Operand::Mem(_))))
}

pub(super) const fn check_modrm(f: Form, mem: bool) -> Result<()> {
    let b = f.op as u8;
    let pp = f.g & 3;
    let only_mem = matches!(f.op, 0x7b0 | 0x7b1)
        || pp == 1
            && (matches!(b, 0x1a | 0x1b | 0x2a | 0x5a | 0x5b)
                || !f.is_evex_vector() && matches!(b, 0x2c..=0x2f | 0x8c | 0x8e));
    let only_reg = matches!(f.op, 0x7cb..=0x7cd)
        || matches!((b,pp),(0x7a..=0x7c,1)|(0x28..=0x2a|0x38..=0x3a,2));
    if mem && only_reg || !mem && only_mem {
        return Err(Error::Invalid);
    }
    Ok(())
}
pub(super) const fn memory_size(f: Form, n: u8, mods: u64) -> u8 {
    if f.op == 0x774 && mods & BROADCAST != 0 {
        return 2;
    }
    let b = f.op as u8;
    if scalar(b, f.g) || mods & BROADCAST != 0 {
        return if f.g & 4 != 0 { 8 } else { 4 };
    }
    match (b, f.g & 3) {
        (0x90..=0x93, _) => {
            if f.g & 4 != 0 {
                8
            } else {
                4
            }
        }
        (0xb1, _) => 2,
        (0x20..=0x25 | 0x30..=0x35, _) | (0x10..=0x15, 2) => fraction(b, f.size),
        (0x13, 1) => f.size / 2,
        (0x18 | 0x58, 1) => 4,
        (0x19 | 0x59, 1) => 8,
        (0x1a | 0x5a, 1) => 16,
        (0x1b | 0x5b, 1) => 32,
        (0x78, 1) => 1,
        (0x79, 1) => 2,
        _ => n,
    }
}
pub(super) const fn disp8_scale(f: Form, size: u8) -> u8 {
    let w = (f.g >> 2) & 1;
    match f.op as u8 {
        0x62 | 0x63 => 1 << w,
        0x88..=0x8b => 4 << w,
        _ => size,
    }
}

pub(super) fn effects(i: &Instruction<'_>) -> Effects {
    let b = i.code as u8;
    let pp = (i.code >> 10) & 3;
    let v = forms::key(i.code) >= VEX;
    let all = (1u8 << i.operands().len()) - 1;
    let mut effects = Effects {
        reads: all,
        writes: 1,
        ..Effects::default()
    };
    if (0x90..=0x93).contains(&b) {
        effects.writes = 5;
        return effects;
    }
    if matches!(b, 0xe | 0xf | 0x17) {
        effects.writes = 0;
        effects.written = CF | ZF;
        effects.cleared = OF | SF | AF | PF;
        return effects;
    }
    let accumulate = if !v {
        !matches!(b,0x1c..=0x1e|0x20..=0x25|0x2a|0x30..=0x35|0x41|0xdb)
    } else {
        fma(b)
            || matches!(b, 0xcb..=0xcd | 0xd2 | 0xd3)
            || b == 0xda && pp <= 1
            || matches!(b,0x50..=0x53|0x75..=0x77|0x7d..=0x7f|0xb4|0xb5)
            || pp == 1 && matches!(b, 0x70..=0x73)
    };
    let merge = i.modifiers & MASK != 0
        && i.modifiers & ZEROING == 0
        && !matches!(b, 0x64..=0x66)
        && matches!(i.operands[0],Operand::Reg(id) if Register::from_id(id).is_ok_and(|r|!r.is_opmask()));
    if !accumulate && !merge {
        effects.reads &= !1;
    }
    effects
}
