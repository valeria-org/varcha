//! Bidirectional recipes. Sizes here are encoded in bytes.
use super::*;
pub(super) mod plain;

pub(super) const NONE: u8 = 8;
pub(super) const XCHG_ACC: u16 = 0x290;
pub(super) const PAUSE: u16 = 0x390;
pub(super) const ARPL: u16 = 0x263;
pub(super) fn short_relative(op: u16) -> bool {
    matches!(op,0x70..=0x7f|0xeb|0xe0..=0xe3)
}
pub(super) const ENDBR64: u16 = 0x21e;
pub(super) const ENDBR32: u16 = 0x31e;
pub(super) const POP_COUNT: u16 = 0x2b8;
pub(super) const TRAILING: u16 = 0x2bc;
pub(super) const LEADING: u16 = 0x2bd;

#[inline]
pub(super) fn vex_features(op: u16, size: u8) -> u64 {
    if vector::avx2(op, size) { AVX2 } else { AVX }
}

pub(super) fn requires(f: Form, mods: u64, ops: &[Operand<'_>]) -> u64 {
    let mut features = if mods & APX_BITS != 0 { APX } else { 0 };
    if f.op < 0x100 {
        return features;
    }
    if ace::lookup(f.op, f.g).is_some() {
        return 0;
    }
    if avx10::version2(f.op, f.g)
        || avx10::matrix::extension(f.op, f.g) != 0
        || avx10::version3(f.op, f.g)
    {
        return 0;
    }
    if mmx::contains(f.op, f.g, f.size) {
        return MMX
            | if mmx::map38(f.op) { SSSE3 } else { 0 }
            | if mods & REX2 != 0 { APX } else { 0 };
    }
    if map1::contains(f.op) {
        return map1::requires(f);
    }
    if map2::contains(f.op, f.g) {
        return map2::requires(f);
    }
    if map56::contains(f.op) {
        return map56::requires(f);
    }
    if map3a::contains(f.op) {
        return map3a::requires(f);
    }
    if map38::contains(f.op) {
        return map38::requires(f, ops);
    }
    if f.is_evex_vector() {
        return evex::requires(f.op as u8, f.g, f.size);
    }
    let op = f.op;
    features |= match op {
        _ if apx::custom(op) => apx::requires(f),
        0x10d if f.subop == hints::FORCED => 0,
        0x10d if f.g == 2 && f.subop == 0 => PREFETCHWT1,
        0x10d => PREFETCHW,
        0x178 | 0x179 => VMX,
        0x101 if f.g == 5 => CET_SS,
        0x1c7 if f.size == 8 => CX8,
        0x1c7 => CX16,
        POP_COUNT => POPCNT,
        TRAILING => BMI1,
        LEADING => LZCNT,
        _ if vector::vex(op) => vex_features(op, f.size),
        _ => 0,
    };
    features
}
pub(super) fn invalid_mode(p: Profile, op: u16) -> bool {
    if matches!(op, 0x9e | 0x9f) && p.extensions_hi & NO_LAHF_SAHF64 != 0 {
        return p.mode == 64;
    }
    p.mode == 64
        && matches!(
            op,
            0x06 | 0x07
                | 0x0e
                | 0x16
                | 0x17
                | 0x1e
                | 0x1f
                | 0x27
                | 0x2f
                | 0x37
                | 0x3f
                | 0x60
                | 0x61
                | 0x82
                | 0x9a
                | 0xce
                | 0xd4
                | 0xea
        )
}

pub(super) const fn lockable(name: &str) -> bool {
    matches!(
        name.as_bytes(),
        b"add"
            | b"adc"
            | b"and"
            | b"or"
            | b"xor"
            | b"sub"
            | b"sbb"
            | b"neg"
            | b"not"
            | b"inc"
            | b"dec"
            | b"xchg"
            | b"xadd"
            | b"cmpxchg"
            | b"cmpxchg8b"
            | b"cmpxchg16b"
            | b"bts"
            | b"btr"
            | b"btc"
    )
}

pub(super) fn available(f: Form, i: &Instruction<'_>) -> bool {
    if !generation::allows(f, i) {
        return false;
    }
    let p = i.profile;
    // The primary map shares mode, operand and APX checks with the
    // other maps. No extended family owns a primary opcode key.
    if matches!(f.op, 0xdb | 0xdf) && x87::missing(p, f) {
        return false;
    }
    if f.op >= 0x100 {
        if let Some(kind) = ace::lookup(f.op, f.g)
            && !ace::enabled(kind, f, p)
        {
            return false;
        }
        if f.op == historical::KEY {
            return historical_op(i).is_some_and(|k| k.active(p));
        }
        if f.op == cyrix::OP {
            return cyrix::available(f, p);
        }
        if knc::contains(f.op) {
            return p.extensions_hi & KNC != 0 && !knc::invalid(i);
        }
        if let Some(k) = mpx::kind(f.op, f.g) {
            return p.extensions_hi & MPX != 0 && !mpx::invalid_operand(k, i);
        }
        if system::contains(f.op) && !system::available(f, i) {
            return false;
        }
        if let Some(kind) = msr::kind(f.op, f.g) {
            return p.extensions_hi & kind.extension() != 0
            && (i.modifiers & EVEX == 0 || p.options & APX != 0)
            // Knights Corner reinterprets VEX and 62h. A synthetic
            // combined profile can only use legacy F2/F3 0F38 F8.
            && (p.extensions_hi & KNC == 0 || f.op == msr::REG && i.modifiers & EVEX == 0);
        }
        if f.op == 0x100 && f.g == 6 && (p.mode != 64 || p.extensions_hi & LKGS == 0) {
            return false;
        }
        if state::contains(f.op, f.g) {
            return state::available(i);
        }
        if fixed01::contains(f.op, f.g) {
            return fixed01::available(f, p, i.modifiers);
        }
        if f.op == 0x4fc && p.extensions & RAO_INT == 0 {
            return false;
        }
        if avx10::version3(f.op, f.g)
            && p.extensions_hi & (AVX10 | AVX10_3) != (AVX10 | AVX10_3)
            && !(p.extensions_hi & AVX10_2_AUX != 0 && avx10_aux::contains(f.op, f.g))
        {
            return false;
        }
        if avx10::version2(f.op, f.g)
            && p.extensions_hi & (AVX10 | AVX10_2) != (AVX10 | AVX10_2)
            && !(p.extensions_hi & AVX10_1_AUX != 0 && avx10::auxiliary1(f.op, f.g))
        {
            return false;
        }
        let optional = avx10::matrix::extension(f.op, f.g);
        if optional != 0 && p.extensions_hi & (AVX10 | optional) != (AVX10 | optional) {
            return false;
        }
        if matches!((f.op, f.g), (0xe6f, _) | (0x7da, 10 | 11))
            && (p.extensions_hi & AVX10 == 0 || f.op == 0x7da && p.extensions & SM4 == 0)
        {
            return false;
        }
        if let Some(kind) = keylocker::operation(f.op, f.g, f.subop) {
            return p.extensions & kind.extensions() == kind.extensions();
        }
        if simd0f::applies(f) {
            return simd0f::available(f, p, i.modifiers);
        }
        if matches!(f.op, d3now::FEMMS | d3now::ESCAPE) {
            return d3now::available(i);
        }
        if padlock::opcode(f.op) {
            return padlock::available(f, i);
        }
        if (0x700..0x800).contains(&f.op) && f.g < 8 {
            let ext = map38::extension(f);
            if p.extensions & ext != ext || map38::overlap(f.op, i.operands()) {
                return false;
            }
        }
        if xop::contains(f.op) {
            return xop::available(p, f.op);
        }
        if amx::contains(f.op) {
            return amx::available(f, i);
        }
    }
    if f.op == 0x10d && f.g >= 8 && f.subop != hints::FORCED
        || apx::movbe_rep(f.op, i.modifiers)
        || apx::movbe_register(f.op, i)
        || invalid_mode(p, f.op)
        || rtm::missing(p, f.op, f.g, f.subop)
        || rtm::forbidden_prefix(f.op, i.modifiers)
        || segments::invalid_operand(p, f.op, i.operands())
        || (f.op == 0x1c7 || far::indirect(f.op, f.g)) && !matches!(i.operands[0], Operand::Mem(_))
    {
        return false;
    }
    // The full feature set implies every positive ISA requirement.
    // Operand and mode restrictions above remain independent of it.
    if p.options == ALL_FEATURES {
        return true;
    }
    let mut required = requires(f, i.modifiers, i.operands());
    if f.is_evex_vector() && p.options & APX == 0 {
        // APX 3.1.4.2 reserves the raw B4 and X4 fields on older
        // profiles even when a particular operand ignores them.
        let extended = i
            .opcode_offset
            .checked_sub(4)
            .and_then(|n| i.bytes.get(n..))
            .is_some_and(|b| matches!(b,[0x62,p0,p1,..] if p0&8!=0||p1&4==0));
        if extended || apx::egpr(i.operands()) {
            required |= APX;
        }
    }
    if p.options & NO_NCI_NDD_NF != 0 && apx::needs_nci(f, i.modifiers) {
        return false;
    }
    if p.options & NO_X87 != 0 && x87::is_opcode(f.op)
        || p.options & NO_SSE3 != 0 && f.name == "fisttp"
        || p.options & NO_CMOV != 0
            && (matches!(f.op, 0x140..=0x14f)
                || apx::move_cc(f.op, f.g)
                || matches!((f.op, f.g), (0xda | 0xdb, 8..=11) | (0xdb | 0xdf, 13 | 14)))
    {
        return false;
    }
    has_features(&p, required)
}

// Intel AVX10.1 covers these AVX-512 families, including VEX mask
// operations and the AVX-512 side of APX KMOV. GFNI, VAES, VPCLMULQDQ
// and APX remain separate. Earlier Phi extensions and VP2INTERSECT
// have no AVX10 alternative, even for the common VL and F requirements.
const CONVERGED: u64 = AVX512F
    | AVX512VL
    | AVX512DQ
    | AVX512BW
    | AVX512CD
    | AVX512VNNI
    | AVX512BITALG
    | AVX512VPOPCNTDQ
    | AVX512VBMI
    | AVX512VBMI2
    | AVX512IFMA
    | AVX512BF16
    | AVX512FP16;
const SEPARATE: u64 = AVX512ER | AVX512PF | AVX5124VNNIW | AVX5124FMAPS | AVX512VP2INTERSECT;

#[inline]
pub(super) fn has_features(p: &Profile, required: u64) -> bool {
    let effective = p.options | if p.options & AVX2 != 0 { AVX } else { 0 };
    let missing = required & !effective;
    missing == 0
        || p.extensions_hi & AVX10 != 0 && required & SEPARATE == 0 && missing & !CONVERGED == 0
}
pub(super) const fn size_tag(size: u8) -> u8 {
    match size {
        16 => 3,
        32 => 5,
        64 => 6,
        28 => 7,
        94 => 9,
        108 => 11,
        _ => size,
    }
}
pub(super) const fn from_size_tag(tag: u8) -> u8 {
    match tag {
        3 => 16,
        5 => 32,
        6 => 64,
        7 => 28,
        9 => 94,
        11 => 108,
        _ => tag,
    }
}
pub(super) const fn form_key(op: u16, g: u8) -> u32 {
    ((op & 0x3ff) as u32) | (((op & 0xc00) as u32) << 20) | ((g as u32) << 10)
}
pub(super) const fn size_bits(tag: u8) -> u32 {
    (tag as u32) << 14
}

#[inline(always)]
pub(super) const fn form_id(op: u16, g: u8, size: u8, subop: u8, mods: u64) -> u32 {
    form_key(op, g)
        | size_bits(size_tag(size))
        | ((mods & APX_BITS) as u32) << 18
        | ((mods & PPX != 0) as u32) << 22
        | (((mods & SCC) >> 28) as u32) << 23
        | (subop as u32) << 27
}

/// The extended opcode key keeps existing map-0F form IDs unchanged.
pub(super) fn key(code: u32) -> u16 {
    ((code & 0x3ff) | ((code >> 20) & 0xc00)) as u16
}
pub(super) const ALU: [&str; 8] = ["add", "or", "adc", "sbb", "and", "sub", "xor", "cmp"];
const SHIFT: [&str; 8] = ["rol", "ror", "rcl", "rcr", "shl", "shr", "sal", "sar"];
pub(super) const JCC: [&str; 16] = [
    "jo", "jno", "jb", "jae", "je", "jne", "jbe", "ja", "js", "jns", "jp", "jnp", "jl", "jge",
    "jle", "jg",
];
pub(super) const CMOV: [&str; 16] = [
    "cmovo", "cmovno", "cmovb", "cmovae", "cmove", "cmovne", "cmovbe", "cmova", "cmovs", "cmovns",
    "cmovp", "cmovnp", "cmovl", "cmovge", "cmovle", "cmovg",
];
pub(super) const SET: [&str; 16] = [
    "seto", "setno", "setb", "setae", "sete", "setne", "setbe", "seta", "sets", "setns", "setp",
    "setnp", "setl", "setge", "setle", "setg",
];

pub(super) const fn grouped(op: u16) -> bool {
    matches!(
        op,
        0x80..=0x83 | 0x8f | 0xc0 | 0xc1 | 0xc6 | 0xc7 | 0xd0
            ..=0xd3 | 0xf6 | 0xf7 | 0xfe | 0xff | 0x1ba | 0x1c7
    )
}
pub(super) const fn embedded(op: u16) -> bool {
    matches!(op,0x40..=0x5f|0xb0..=0xbf|0x1c8..=0x1cf|XCHG_ACC)
}
pub(super) fn stack_pair(op: u16, g: u8, mods: u64) -> bool {
    mods & EVEX != 0 && matches!((op, g), (0xff, 6) | (0x8f, 0))
}
pub(super) const fn canonical(op: u16, ext_b: u8) -> u16 {
    match op {
        0x90 if ext_b == 0 => 0x90,
        0x90..=0x97 => XCHG_ACC,
        _ if embedded(op) => op & !7,
        _ => op,
    }
}
#[cfg(feature = "encode")]
pub(super) fn opcode(op: u16) -> u8 {
    if op == XCHG_ACC || op == PAUSE {
        0x90
    } else {
        op as u8
    }
}
/// Select effective width. Byte forms and implicit-width instructions never acquire W.
pub(super) fn profile_size(p: Profile, op: u16, g: u8, os: bool, w: bool) -> u8 {
    if op == 0xc7 && g == 7 {
        return if !w && ((p.mode == 16) ^ os) { 2 } else { 4 };
    }
    if op == 0x101 && g == 2 {
        return 1;
    }
    // AMD64 APM Vol. 3, CALL (Far) and JMP (Far). W still takes priority
    // over 66, but the memory offset occupies at most four bytes.
    if p.mode == 64 && w && far::indirect(op, g) && p.options & AMD_BRANCHES != 0 {
        return 4;
    }
    if p.mode == 64
        && w
        && matches!(op, 0x1b2 | 0x1b4 | 0x1b5)
        && p.extensions_hi & AMD_SEGMENT_LOAD != 0
    {
        return 4;
    }
    branch_size(&p, op, g, os, w).unwrap_or_else(|| size(p.mode, op, g, os, w))
}

#[inline(always)]
pub(super) const fn branch_size(p: &Profile, op: u16, g: u8, os: bool, w: bool) -> Option<u8> {
    if p.mode == 64
        && (matches!(op, 0xe8 | 0xe9 | 0xc2 | 0xc3 | 0x180..=0x18f)
            || op == 0xff && matches!(g, 2 | 4))
    {
        Some(if os && !w && p.options & AMD_BRANCHES != 0 {
            2
        } else if matches!(op, 0xe8 | 0xe9 | 0x180..=0x18f) {
            4
        } else {
            8
        })
    } else {
        None
    }
}

pub(super) fn size(mode: u32, op: u16, g: u8, os: bool, w: bool) -> u8 {
    if mpx::kind(op, g).is_some() {
        return mpx::size(mode);
    }
    if let Some(size) = system::size(op, g, mode, w) {
        return size;
    }
    if let Some(size) = hints::fixed_size(op, g, w) {
        return size;
    }
    if x87::is_opcode(op) {
        return x87::size(mode, op, g, os && !w);
    }
    integer_size(mode, op, g, os, w)
}

#[inline(always)]
pub(super) const fn integer_size(mode: u32, op: u16, g: u8, os: bool, w: bool) -> u8 {
    let normal = if mode == 64 && w {
        8
    } else if (mode == 16) ^ os {
        2
    } else {
        4
    };
    match op {
        0x00..=0x3d if op & 1 == 0 && op & 7 < 6 => 1,
        0x1a0 | 0x1a1 | 0x1a8 | 0x1a9 if mode == 64 => {
            if os && !w {
                2
            } else {
                8
            }
        }
        0x6c | 0x6e | 0xa4 | 0xa6 | 0xaa | 0xac | 0xae => 1,
        0x6d | 0x6f | 0xe5 | 0xe7 | 0xed | 0xef | 0x60 | 0x61 | 0x9a | 0xea => {
            if normal > 4 {
                4
            } else {
                normal
            }
        }
        0x27 | 0x2f | 0xce | 0xd7 | 0xe4 | 0xe6 | 0xec | 0xee | 0xf1 => 1,
        0x37 | 0x3f => 2,
        0x70..=0x7f
        | 0x80
        | 0x82
        | 0x84
        | 0x86
        | 0x88
        | 0x8a
        | 0xa0
        | 0xa2
        | 0xa8
        | 0xb0
        | 0xc0
        | 0xc6
        | 0xcd
        | 0xd0
        | 0xd2
        | 0xd4
        | 0xd5
        | 0xd6
        | 0xe0..=0xe3
        | 0xeb
        | 0xf6
        | 0xfe
        | 0x190..=0x19f
        | 0x1b0
        | 0x1c0 => 1,
        0x1c7 if g == 1 => {
            if mode == 64 && w {
                16
            } else {
                8
            }
        }
        0x50 | 0x58 | 0x68 | 0x6a | 0x8f | 0x9c | 0x9d | 0xc8 | 0xc9 | 0xff
            if mode == 64 && (op != 0xff || g == 6) =>
        {
            if os && !w {
                2
            } else {
                8
            }
        }
        // Keep the original implicit-width ID for bare 90. An operand
        // override or REX.W selects a distinct NOP width. The XCHG and
        // PAUSE interpretations were split out at opcode selection.
        0x90 if os || (mode == 64 && w) => normal,
        0x90
        | PAUSE
        | ENDBR32
        | ENDBR64
        | 0x9e
        | 0x9f
        | 0xcc
        | 0xf4
        | 0xf5
        | 0xf8..=0xfd
        | 0x105
        | 0x10b
        | 0x131
        | 0x1a2 => 1,
        _ => normal,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Slot {
    /// ModRM.rm, ModRM.reg, opcode + register, or fixed register
    Rm(u8),
    Reg(u8),
    Bnd,
    System,
    Mask,
    RmMask,
    Mmx,
    RmMmx,
    Tile,
    RmTile,
    VTile,
    Stack,
    VSource,
    VMask,
    Absolute,
    AbsoluteTarget,
    FarPointer,
    Embedded,
    Fixed(Register),
    StringMem(u8),
    Segment,
    Xlat,
    One,
    Unsigned(u8),
    Signed(u8),
    Relative(u8),
    Empty,
}
#[derive(Clone, Copy)]
pub(super) struct Form {
    pub op: u16,
    pub g: u8,
    /// x87 ModRM.rm, or ModRM.reg in grouped EVEX shift/prefetch forms.
    pub subop: u8,
    pub size: u8,
    pub name: &'static str,
    pub slots: [Slot; 3],
}
impl Form {
    pub const fn is_evex_vector(self) -> bool {
        if self.op < 0x300 {
            return false;
        }
        if map56::contains(self.op) {
            return true;
        }
        if map38::contains(self.op) || map3a::contains(self.op) {
            self.g >= 8 && vector::vex(self.op)
        } else {
            self.g >= 6 && vector::vex(self.op) && !simd0f::applies(self)
        }
    }
    /// Register and memory widths can differ for one ModRM operand.
    pub fn memory_size(self, register_size: u8, mods: u64) -> u8 {
        if knc::contains(self.op) {
            return knc::memory_size(self, mods);
        }
        if descriptor::contains(self.op, self.g, self.subop) {
            return descriptor::memory_size(self);
        }
        if matches!(self.op, 0x982 | 0x983) {
            return if self.op == 0x982 { 4 } else { 8 };
        }
        if self.op < 0x200 {
            if self.op == 0x1c7 {
                self.size
            } else if far::indirect(self.op, self.g) || matches!(self.op, 0x1b2 | 0x1b4 | 0x1b5) {
                self.size + 2
            } else if matches!(self.op, 0x8c | 0x8e | 0x102 | 0x103) {
                2
            } else {
                register_size
            }
        } else if simd0f::applies(self) {
            simd0f::memory_size(self, register_size)
        } else if mmx::contains(self.op, self.g, self.size) {
            mmx::memory_size(self, register_size)
        } else if map1::contains(self.op) {
            map1::memory_size(self, mods)
        } else if map2::contains(self.op, self.g) {
            map2::memory_size(self, mods)
        } else if avx10_aux::contains(self.op, self.g) {
            avx10_aux::memory_size(self, mods)
        } else if map56::contains(self.op) {
            map56::memory_size(self, mods)
        } else if map3a::contains(self.op) {
            map3a::memory_size(self, register_size, mods)
        } else if map38::contains(self.op) {
            keylocker::memory_size(self)
                .unwrap_or_else(|| map38::memory_size(self, register_size, mods))
        } else if self.is_evex_vector() {
            evex::tuple(self, register_size, mods)
        } else if self.op == ARPL {
            2
        } else if vector::is_vector(self.op) && vector::widens(self.op as u8, self.g) {
            self.size / 2
        } else if vector::is_vector(self.op) && vector::scalar(self.op, self.g) {
            if self.g & 1 == 0 { 4 } else { 8 }
        } else {
            register_size
        }
    }
    // The FXSAVE area exceeds the byte-sized displacement tuple field.
    pub fn memory_bits(self, size: u8) -> u16 {
        if state::contains(self.op, self.g) {
            state::memory_bits(self)
        } else {
            u16::from(size) * 8
        }
    }
    /// Expand/compress instructions address a full-width operand, but their
    /// compressed displacement counts elements rather than vectors.
    pub fn disp8_scale(self, memory_size: u8) -> u8 {
        if knc::contains(self.op) && self.g & 8 == 0 {
            return memory_size.max(1);
        }
        if !self.is_evex_vector() {
            1
        } else if map2::contains(self.op, self.g) {
            memory_size
        } else if map38::contains(self.op) {
            map38::disp8_scale(self, memory_size)
        } else {
            memory_size
        }
    }
    #[inline(always)]
    pub fn id(self, mods: u64) -> u32 {
        form_id(self.op, self.g, self.size, self.subop, mods)
    }
    #[inline(always)]
    pub fn modrm(self) -> bool {
        matches!(self.op, 0xd8..=0xdf)
            || self.op == ace::INIT
            || matches!(self.slots[1], Slot::RmTile)
            || cyrix::esc(self)
            || amx::contains(self.op)
            || simd0f::fence(self)
            || padlock::opcode(self.op)
            || historical::commit(self)
            || rtm::fixed_modrm(self.op, self.g, self.subop).is_some()
            || fixed01::contains(self.op, self.g)
            || map3a::contains(self.op)
            || self
                .slots
                .iter()
                .any(|s| matches!(s, Slot::Rm(_) | Slot::RmMask | Slot::RmMmx))
    }
    pub fn validate(self, p: Profile, mods: u64) -> Result<()> {
        let mods = early::validation_mods(p, self, mods);
        if self.op >= 0x100 {
            if self.op == historical::KEY {
                return historical::validate(self, p, mods);
            }
            if self.op == cyrix::OP {
                return if mods & !(ADDR_OVERRIDE | SEGMENT_MASK) == 0 {
                    Ok(())
                } else {
                    Err(Error::Invalid)
                };
            }
            if knc::contains(self.op) {
                return knc::validate(self, p, mods);
            }
            if mpx::kind(self.op, self.g).is_some() {
                return mpx::validate(self, p, mods);
            }
            if descriptor::contains(self.op, self.g, self.subop) {
                return descriptor::validate(self, p, mods);
            }
            if system::contains(self.op) {
                return system::validate(self, p, mods);
            }
            if msr::contains(self.op) {
                return if p.mode == 64 && mods & !(EVEX | ADDR_OVERRIDE | SEGMENT_MASK) == 0 {
                    Ok(())
                } else {
                    Err(Error::Invalid)
                };
            }
            if amx::contains(self.op) {
                return amx::validate(self, p, mods);
            }
            if ace::lookup(self.op, self.g).is_some() {
                return ace::validate(self, p, mods);
            }
            if state::contains(self.op, self.g) {
                return state::validate(self, p, mods);
            }
            if fixed01::contains(self.op, self.g) {
                return fixed01::validate(self, p, mods);
            }
            if keylocker::operation(self.op, self.g, self.subop).is_some() {
                return if mods & !(ADDR_OVERRIDE | SEGMENT_MASK) == 0 {
                    Ok(())
                } else {
                    Err(Error::Invalid)
                };
            }
            if simd0f::applies(self) {
                return simd0f::validate(self, p, mods);
            }
            if padlock::opcode(self.op) {
                return padlock::validate(self, p, mods);
            }
            if matches!(self.op, d3now::FEMMS | d3now::ESCAPE) {
                return if mods & !(ADDR_OVERRIDE | SEGMENT_MASK | HINT_F2 | HINT_F3) != 0
                    || mods & (HINT_F2 | HINT_F3) == (HINT_F2 | HINT_F3)
                {
                    Err(Error::Invalid)
                } else {
                    Ok(())
                };
            }
            if xop::contains(self.op) {
                if mods & !(ADDR_OVERRIDE | SEGMENT_MASK) != 0 || self.size == 8 && p.mode != 64 {
                    return Err(Error::Invalid);
                }
                return Ok(());
            }
        }
        if self.op == 0xf1 && p.extensions_2 & EARLY_LOCK != 0
            || self.op == PAUSE && p.extensions_hi & NO_PAUSE != 0
            || matches!(self.op, ENDBR32 | ENDBR64) && p.extensions_hi & FORCE_RESERVED_NOP != 0
            || matches!(self.op, 0xc6 | 0xc7) && self.g == 7 && p.extensions_2 & EARLY_MOV_IMM != 0
        {
            return Err(Error::Profile);
        }
        if mods & hints::PREFIXES != 0 || hints::opcode(self.op) {
            hints::validate(self, p, mods)?;
        }
        if mods & ZU != 0 && (mods & EVEX == 0 || !apx::upper(self.op, self.g)) {
            return Err(Error::Invalid);
        }
        if apx::custom(self.op)
            && self.op != apx::JMPABS
            && mods & EVEX == 0
            && (!apx::unpromoted(self, p.mode) || mods & REX2 != 0)
        {
            return Err(Error::Invalid);
        }
        // The reader keeps F3 90 with REX2 outside PAUSE, so never emit it.
        if mods & REX2 != 0 && (p.mode != 64 || apx::reserved_rex2(self.op) || self.op == PAUSE) {
            return Err(Error::Invalid);
        }
        let compare = conditional::applies(self.op, self.g, mods);
        if !compare && mods & (SCC | DFV) != 0 {
            return Err(Error::Operand);
        }
        let pair = stack_pair(self.op, self.g, mods);
        if mods & PPX != 0
            && !(pair
                || (matches!(self.op, 0x50 | 0x58) && self.size == 8 && mods & APX_BITS == REX2))
        {
            return Err(Error::Operand);
        }
        if mods & evex::DECORATORS != 0 && !self.is_evex_vector() {
            return Err(Error::Operand);
        }
        if mods & REL_IP_OVERRIDE != 0
            && (p.mode == 64 && p.options & AMD_BRANCHES == 0 || !short_relative(self.op))
        {
            return Err(Error::Operand);
        }
        if x87::is_opcode(self.op) {
            if mods & (LOCK | NDD | NF | EVEX) != 0
                || p.mode != 64 && mods & REX2 != 0
                || p.options & STRICT_ENCODING != 0 && x87::missing(p, self)
            {
                return Err(Error::Invalid);
            }
            return Ok(());
        }
        if mmx::contains(self.op, self.g, self.size) {
            return mmx::validate(self, p, mods);
        }
        if self.op >= 0x200 && vector::is_vector(self.op) {
            if map1::contains(self.op) {
                return map1::validate(self, p, mods);
            }
            if map2::contains(self.op, self.g) {
                return map2::validate(self, p, mods);
            }
            if avx10_aux::contains(self.op, self.g) {
                return avx10_aux::validate(self, mods);
            }
            if map56::contains(self.op) {
                return map56::validate(self, p, mods);
            }
            if map3a::contains(self.op) {
                return map3a::validate(self, p, mods);
            }
            if map38::contains(self.op) {
                return map38::validate(self, p, mods);
            }
            if self.is_evex_vector() {
                return evex::validate(self, mods);
            }
            if mods & REX2 != 0
                && !vector::vex(self.op)
                && !map38::contains(self.op)
                && !map3a::contains(self.op)
                && mods & (LOCK | EVEX | NF | NDD) == 0
            {
                return Ok(());
            }
            if mods & (LOCK | APX_BITS) != 0 {
                return Err(Error::Invalid);
            }
            return Ok(());
        }
        if invalid_mode(p, self.op) && (p.options & STRICT_ENCODING != 0 || mods & APX_BITS != 0) {
            return Err(Error::Invalid);
        }
        if self.op == 0x0f && (p.extensions_2 & POP_CS == 0 || self.size != 2 || self.g != NONE) {
            return Err(Error::Invalid);
        }
        if self.op == 0xd6 && (mods & APX_BITS != 0 || (self.subop == 1) != (p.mode == 64)) {
            return Err(Error::Invalid);
        }
        let wide = match self.op {
            0x1c7 => self.size == 16,
            0x541..=0x54b | 0x590 | 0x591 | 0x598 | 0x599 => false, // mask-only or KMOV memory
            _ => self.size == 8,
        };
        if (p.mode != 64 && (mods & APX_BITS != 0 || wide || self.op == 0x63))
            || (p.mode == 64 && matches!(self.op, 0x40 | 0x48 | 0x62 | 0xc4 | 0xc5 | 0xd5 | ARPL))
        {
            return Err(Error::Invalid);
        }
        if mods & LOCK != 0 && !lockable(self.name) {
            return Err(Error::Invalid);
        }
        if mods & EVEX != 0 {
            if mods & (LOCK | REX2) != 0 {
                return Err(Error::Invalid);
            }
            if pair || compare {
                if (pair && self.size != 8) || mods & (NDD | NF) != 0 {
                    return Err(Error::Invalid);
                }
                return Ok(());
            }
            return apx::allowed(self, mods);
        } else if mods & (NF | NDD) != 0 {
            return Err(Error::Invalid);
        }
        Ok(())
    }
    pub fn check_memory(self, profile: Profile, ops: &[Operand<'_>], mods: u64) -> Result<()> {
        let mods = early::validation_mods(profile, self, mods);
        if self.op >= 0x100 {
            if self.op == cyrix::OP {
                return cyrix::check_memory(self, ops);
            }
            if knc::contains(self.op) {
                return knc::check_memory(self, ops);
            }
            if let Some(k) = mpx::kind(self.op, self.g) {
                return mpx::check_memory(k, ops, mods);
            }
            if descriptor::contains(self.op, self.g, self.subop)
                && descriptor::memory_only(self.op, self.g)
                && !matches!(ops, [Operand::Mem(_)])
            {
                return Err(Error::Operand);
            }
            if system::reg_move(self.op) && !matches!(ops, [Operand::Reg(_), Operand::Reg(_)]) {
                return Err(Error::Invalid);
            }
            if amx::contains(self.op) {
                return amx::check_memory(self, ops);
            }
            if ace::lookup(self.op, self.g).is_some() {
                if self.op != ace::BSR && ops.iter().any(|o| matches!(o, Operand::Mem(_))) {
                    return Err(Error::Operand);
                }
                if ace::invalid_pair(self, ops) {
                    return Err(Error::Invalid);
                }
                return Ok(());
            }
            if state::contains(self.op, self.g) {
                return state::check_memory(self, ops, mods);
            }
            if simd0f::applies(self) {
                return simd0f::check_memory(self, ops, mods);
            }
            if self.op == 0x912 && !matches!(ops, [Operand::Reg(_)]) {
                return Err(Error::Operand);
            }
            if xop::contains(self.op)
                && mods & ADDR_OVERRIDE != 0
                && !ops.iter().any(|a| matches!(a, Operand::Mem(_)))
            {
                return Err(Error::Operand);
            }
        }
        // Only the primary and legacy 0F keys can have an x87 operand
        // or a paired stack operation. Extended keys carry map-specific constraints.
        if self.op < 0x200 {
            if x87::is_opcode(self.op) && self.g < 8 && !matches!(ops, [Operand::Mem(_)]) {
                return Err(Error::Operand);
            }
            if stack_pair(self.op, self.g, mods) {
                let [Operand::Reg(v), Operand::Reg(b)] = ops else {
                    return Err(Error::Operand);
                };
                if *v == Register::RSP.id()
                    || *b == Register::RSP.id()
                    || (self.op == 0x8f && v == b)
                {
                    return Err(Error::Invalid);
                }
            }
        } else {
            if mmx::contains(self.op, self.g, self.size) {
                return mmx::check_memory(self, ops);
            }
            if mods & REX2 != 0
                && vector::is_vector(self.op)
                && ops.iter().any(|a| matches!(a,Operand::Reg(id) if *id>=165))
            {
                return Err(Error::Operand);
            }
            if apx::memory_required(self) && !ops.iter().any(|a| matches!(a, Operand::Mem(_))) {
                return Err(Error::Invalid);
            }
            if (self.op == 0x592 || msr::contains(self.op))
                && ops.iter().any(|a| matches!(a, Operand::Mem(_)))
            {
                return Err(Error::Invalid);
            }
            if map1::contains(self.op) {
                return map1::check_memory(self, ops, mods);
            }
            if map2::contains(self.op, self.g) {
                return map2::check_memory(self, ops, mods);
            }
            if avx10_aux::contains(self.op, self.g) {
                return avx10_aux::check_memory(self, ops, mods);
            }
            if map56::contains(self.op) {
                return map56::check_memory(self, ops, mods);
            }
            if map3a::contains(self.op) {
                return map3a::check_memory(self, ops, mods);
            }
            if map38::contains(self.op) {
                if keylocker::operation(self.op, self.g, self.subop).is_some() {
                    let memory = ops.iter().any(|o| matches!(o, Operand::Mem(_)));
                    return if memory == keylocker::memory_size(self).is_some() {
                        Ok(())
                    } else {
                        Err(Error::Invalid)
                    };
                }
                return map38::check_memory(self, ops, mods);
            }
            if matches!(self.op, 0x310 | 0x311)
                && matches!(self.g, 2..=7 | 10 | 15)
                && (matches!(self.g, 4..=7) != ops.iter().any(|a| matches!(a, Operand::Mem(_))))
            {
                return Err(Error::Operand);
            }
            if self.is_evex_vector() {
                return evex::check_memory(ops, mods);
            }
        }
        if (mods & LOCK != 0 && !matches!(ops.first(), Some(Operand::Mem(_))))
            || (matches!(self.op, 0x62 | 0x8d | 0xc4 | 0xc5)
                && !matches!(ops.get(1), Some(Operand::Mem(_))))
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }
    #[inline(always)]
    pub fn new_instruction(self, p: Profile, mods: u64) -> Instruction<'static> {
        let mut i = Instruction::new(p, 0, &[], self.id(mods), self.name);
        i.modifiers = mods;
        i.flow = self.flow();
        i
    }
    #[inline(always)]
    pub fn flow(self) -> Flow {
        match self.op {
            historical::KEY => historical::flow(self),
            cyrix::OP => cyrix::flow(self),
            _ if knc::branch(self) => Flow::Conditional,
            0x101 if self.g >= 8 => fixed01::flow(self),
            _ => basic_flow(self.op, self.g, self.subop),
        }
    }
}

pub(super) const fn basic_flow(op: u16, g: u8, subop: u8) -> Flow {
    match op {
        // XABORT falls through outside RTM. Its other destination is
        // implicit, saved at the outermost XBEGIN.
        0xc6 | 0xc7 if g == 7 => Flow::Conditional,
        0x70..=0x7f | 0x180..=0x18f | 0xe0..=0xe3 => Flow::Conditional,
        0xe9..=0xeb | apx::JMPABS => Flow::Branch,
        0x9a | 0xe8 => Flow::Call,
        0xc2 | 0xc3 | 0xca | 0xcb | 0xcf => Flow::Return,
        0xff if matches!(g, 2 | 3) => Flow::Call,
        0xff if matches!(g, 4 | 5) => Flow::Indirect,
        0x105 | 0x134 => Flow::Call,
        0x107 | 0x135 | 0x1aa => Flow::Return,
        0xcc | 0xcd | 0xce | 0xf1 | 0x10b | 0x1b9 | 0x1ff => Flow::Trap,
        0xd6 if subop == 1 => Flow::Trap,
        0xf4 => Flow::Stop,
        _ => Flow::Next,
    }
}
pub(super) fn double_shift(op: u16, s: u8) -> (&'static str, [Slot; 3]) {
    use Slot::*;
    let count = if op & 1 == 0 {
        Unsigned(1)
    } else {
        Fixed(Register::CL)
    };
    (
        if op & 8 == 0 { "shld" } else { "shrd" },
        [Rm(s), Reg(s), count],
    )
}

pub(super) fn form(op: u16, g: u8, s: u8, addr: u8, mods: u64, subop: u8) -> Result<Form> {
    use Slot::*;
    if op >= 0x100 {
        if let Some(kind) = ace::lookup(op, g) {
            return ace::form(kind, op, g, s, subop);
        }
        if op == historical::KEY {
            return historical::form(g, s, subop);
        }
        if op == cyrix::OP {
            return cyrix::form(g, s, subop);
        }
        if descriptor::contains(op, g, subop) {
            return descriptor::form(op, g, s);
        }
        if system::contains(op) {
            return system::form(op, g, s, subop);
        }
        if state::contains(op, g) {
            return state::form(op, g, s, subop);
        }
        if fixed01::contains(op, g) {
            return fixed01::form(g, subop, s, addr);
        }
        if matches!(op, d3now::FEMMS | d3now::ESCAPE) {
            return d3now::form(op, g, s, subop);
        }
        if padlock::opcode(op) {
            return padlock::form(op, g, s, addr, subop);
        }
        if xop::contains(op) {
            return xop::form(op, g, s, subop);
        }
        if amx::contains(op) {
            return amx::form(op, g, s, subop);
        }
        if knc::contains(op) {
            return knc::form(op, g, s, subop);
        }
    }
    if strings::opcode(op) {
        return strings::form(op, g, s, subop);
    }
    if let Some(byte) = rtm::fixed_modrm(op, g, subop) {
        let (name, first) = match (op, byte, s) {
            (0xc6, _, 1) => ("xabort", Unsigned(1)),
            (0xc7, _, 2 | 4) => ("xbegin", Relative(s)),
            (0x101, 0xd5, 1) => ("xend", Empty),
            (0x101, 0xd6, 1) => ("xtest", Empty),
            _ => return Err(Error::Operand),
        };
        return Ok(Form {
            op,
            g,
            size: s,
            subop,
            name,
            slots: [first, Empty, Empty],
        });
    }
    if hints::opcode(op) {
        if let Some(k) = mpx::kind(op, g) {
            return mpx::form(op, g, s, subop, k);
        }
        return hints::form(op, g, s, subop);
    }
    if msr::contains(op) {
        return msr::form(op, g, s, subop);
    }
    if apx::custom(op) {
        return apx::form(op, g, s, addr, mods);
    }
    if g == 2 && keylocker::opcode(op) {
        return keylocker::form(op, g, s, subop);
    }
    if x87::is_opcode(op) {
        return x87::form(op, g, s, subop);
    }
    if op >= 0x200 {
        if simd0f::contains(op, g, s) {
            return simd0f::form(op, g, s, subop);
        }
        if mmx::contains(op, g, s) {
            return mmx::form(op, g);
        }
        if map1::contains(op) {
            return map1::form(op, g, s, subop);
        }
        if map2::contains(op, g) {
            return map2::form(op, g, s, subop);
        }
        if vector::is_vector(op) {
            return vector::form(op, g, s);
        }
    }
    if op == 0x1c7 {
        if g != 1 {
            return Err(Error::Unsupported);
        }
        let name = match s {
            8 => "cmpxchg8b",
            16 => "cmpxchg16b",
            _ => return Err(Error::Operand),
        };
        // A register is illegal. Structural decoding names the raw GPR
        // field at the register-pair component width, never an XMM.
        return Ok(Form {
            op,
            g,
            size: s,
            subop: 0,
            name,
            slots: [Rm(s / 2), Empty, Empty],
        });
    }
    if !matches!(s, 1 | 2 | 4 | 8) || (grouped(op) && g >= 8) || (!grouped(op) && g != NONE) {
        return Err(Error::Operand);
    }
    let rm = Rm(s);
    let reg = Reg(s);
    let x = Empty;
    let acc = Fixed(Register::field(0, s, false));
    let ppx = mods & PPX != 0;
    let (name, slots) = match op {
        _ if stack_pair(op, g, mods) => {
            let name = match (op == 0xff, ppx) {
                (true, false) => "push2",
                (true, true) => "push2p",
                (false, false) => "pop2",
                (false, true) => "pop2p",
            };
            (name, [VSource, rm, x])
        }
        0x06 | 0x07 | 0x0e | 0x0f | 0x16 | 0x17 | 0x1e | 0x1f | 0x1a0 | 0x1a1 | 0x1a8 | 0x1a9 => (
            if op & 1 == 0 { "push" } else { "pop" },
            [
                Fixed(segments::stack_register(op).ok_or(Error::Operand)?),
                x,
                x,
            ],
        ),
        0x8c => ("mov", [rm, Segment, x]),
        0x8e => ("mov", [Segment, rm, x]),
        0x27 => ("daa", [x; 3]),
        0x2f => ("das", [x; 3]),
        0x37 => ("aaa", [x; 3]),
        0x3f => ("aas", [x; 3]),
        0x40 => ("inc", [Embedded, x, x]),
        0x48 => ("dec", [Embedded, x, x]),
        0x60 => (if s == 2 { "pusha" } else { "pushad" }, [x; 3]),
        0x61 => (if s == 2 { "popa" } else { "popad" }, [x; 3]),
        0x62 if matches!(s, 2 | 4) => ("bound", [reg, Rm(s * 2), x]),
        ARPL => ("arpl", [rm, reg, x]),
        0x8f if g == 0 => ("pop", [rm, x, x]),
        ENDBR32 => ("endbr32", [x; 3]),
        ENDBR64 => ("endbr64", [x; 3]),
        0x98 => (
            match s {
                2 => "cbw",
                4 => "cwde",
                _ => "cdqe",
            },
            [x; 3],
        ),
        0x99 => (
            match s {
                2 => "cwd",
                4 => "cdq",
                _ => "cqo",
            },
            [x; 3],
        ),
        PAUSE => ("pause", [x; 3]),
        XCHG_ACC => ("xchg", [Embedded, acc, x]),
        0x9c => ("pushf", [x; 3]),
        0x9d => ("popf", [x; 3]),
        0x9e => ("sahf", [x; 3]),
        0x9f => ("lahf", [x; 3]),
        0xa0 | 0xa1 => ("mov", [acc, Absolute, x]),
        0xa2 | 0xa3 => ("mov", [Absolute, acc, x]),
        0xc4 | 0xc5 => (if op == 0xc4 { "les" } else { "lds" }, [reg, Rm(s + 2), x]),
        0xc8 => ("enter", [Unsigned(2), Unsigned(1), x]),
        0x9a if matches!(s, 2 | 4) => ("call", [FarPointer, x, x]),
        0xea if matches!(s, 2 | 4) => ("jmp", [FarPointer, x, x]),
        0xca => ("retf", [Unsigned(2), x, x]),
        0xcb => ("retf", [x; 3]),
        0xcd => ("int", [Unsigned(1), x, x]),
        0xce => ("into", [x; 3]),
        0xcf => (
            match s {
                2 => "iret",
                4 => "iretd",
                8 => "iretq",
                _ => return Err(Error::Operand),
            },
            [x; 3],
        ),
        0xd4 => ("aam", [Unsigned(1), x, x]),
        0xd5 => ("aad", [Unsigned(1), x, x]),
        0xd7 => ("xlatb", [Xlat, x, x]),
        0xe4 | 0xe5 => ("in", [acc, Unsigned(1), x]),
        0xe6 | 0xe7 => ("out", [Unsigned(1), acc, x]),
        0xec | 0xed => ("in", [acc, Fixed(Register::DX), x]),
        0xee | 0xef => ("out", [Fixed(Register::DX), acc, x]),
        0xf1 => ("int1", [x; 3]),
        0xe0..=0xe3 => (
            [
                "loopne",
                "loope",
                "loop",
                match addr {
                    16 => "jcxz",
                    32 => "jecxz",
                    _ => "jrcxz",
                },
            ][(op & 3) as usize],
            [Relative(1), x, x],
        ),
        0xf4 => ("hlt", [x; 3]),
        0xf5 => ("cmc", [x; 3]),
        0xf8..=0xfd => (
            ["clc", "stc", "cli", "sti", "cld", "std"][(op - 0xf8) as usize],
            [x; 3],
        ),
        0xff if g == 3 => ("call", [rm, x, x]),
        0xff if g == 5 => ("jmp", [rm, x, x]),
        0xd6 if s == 1 && subop <= 1 => (if subop == 1 { "udb" } else { "salc" }, [x; 3]),
        0x131 => ("rdtsc", [x; 3]),
        0x1a2 => ("cpuid", [x; 3]),
        0x1a4 | 0x1a5 | 0x1ac | 0x1ad if s >= 2 => double_shift(op, s),
        POP_COUNT => ("popcnt", [reg, rm, x]),
        TRAILING => ("tzcnt", [reg, rm, x]),
        LEADING => ("lzcnt", [reg, rm, x]),
        0x1b0 | 0x1b1 => ("cmpxchg", [rm, reg, x]),
        0x1c0 | 0x1c1 => ("xadd", [rm, reg, x]),
        _ => {
            let (name, layout) = plain::recipe(op, g, mods).ok_or(Error::Unsupported)?;
            (name, layout.slots(s))
        }
    };
    let name = if conditional::applies(op, g, mods) {
        conditional::name(op, mods)
    } else {
        name
    };
    Ok(Form {
        op,
        g,
        subop: if op == 0xd6 {
            subop
        } else {
            u8::from(mods & ZU != 0)
        },
        size: s,
        name,
        slots,
    })
}

#[cfg(feature = "encode")]
pub(super) fn checked_form(i: &Instruction<'_>) -> Result<Form> {
    check(i.profile)?;
    if !i.available {
        return Err(Error::Profile);
    }
    let f = form(
        key(i.code),
        ((i.code >> 10) & 15) as u8,
        from_size_tag(((i.code >> 14) & 15) as u8),
        address_bits(i.profile, i.modifiers),
        i.modifiers,
        ((i.code >> 27) & 7) as u8,
    )?;
    if f.id(i.modifiers) != i.code
        || (!i.mnemonic.is_empty() && f.name != i.mnemonic)
        || i.modifiers
            & !(APX_BITS
                | ZU
                | PPX
                | SCC
                | DFV
                | LOCK
                | ADDR_OVERRIDE
                | REL_IP_OVERRIDE
                | hints::PREFIXES
                | if knc::contains(f.op) { knc::MODS } else { 0 }
                | SEGMENT_MASK
                | evex::DECORATORS)
            != 0
    {
        return Err(Error::Operand);
    }
    f.validate(i.profile, i.modifiers)?;
    if !available(f, i)
        || i.profile.extensions_hi & HISTORICAL != 0
            && historical::shadowed(f, i.profile, i.modifiers)
    {
        return Err(Error::Profile);
    }
    f.check_memory(i.profile, i.operands(), i.modifiers)?;
    if hints::opcode(f.op) && mpx::kind(f.op, f.g).is_none() {
        hints::validate_edit(f, i)?;
    }
    Ok(f)
}
