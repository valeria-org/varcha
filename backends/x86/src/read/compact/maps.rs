//! Vector heads for complete long-mode windows outside the map 0F recipes
//! of `vex`: VEX and EVEX maps 0F38 and 0F3A, and the supplemental map 0F
//! forms of `simd0f` with legacy SSE or VEX prefixes. A form qualifies when
//! its operands are ModRM registers or memory, vvvv and an optional imm8.
//! Constant descriptors computed from the map rules give each form's ID,
//! operand pattern, register classes, memory and broadcast widths,
//! compressed displacement, decorator rules, ModRM restrictions and
//! feature requirement, so the record is packed without selecting a form.
//! Every accepted input is one that the general reader decodes with the
//! same code, length, modifiers, operands and availability. Anything else
//! returns `None` and keeps the other readers, which own error precedence
//! and structural relaxations.
use super::*;
use forms::Form;

// Operand patterns in operand order. An imm8 follows the ModRM operands.
// Zero marks an unassigned descriptor.
const REG_RM: u32 = 1;
const RM_REG: u32 = 2;
const REG_SRC_RM: u32 = 3;
const RM_SRC_REG: u32 = 4;
const REG_RM_IMM: u32 = 5;
const REG_SRC_RM_IMM: u32 = 6;
const RM_REG_IMM: u32 = 7;
const RM_IMM: u32 = 8;
const SRC_RM_IMM: u32 = 9;

// Register classes of ModRM.reg or vvvv, and of ModRM.rm.
const XMM: u32 = 0;
const YMM: u32 = 1;
const ZMM: u32 = 2;
const GPR32: u32 = 3;
const GPR64: u32 = 4;

// Descriptor fields in the low word. The form ID fills the high word.
const PATTERN: u32 = 15;
const REG_CLASS: u32 = 4;
const RM_CLASS: u32 = 7;
const MEMORY: u32 = 10;
const TUPLE: u32 = 13;
const BCST: u32 = 16;
const REQ: u32 = 18;
const REG_AVX2: u32 = 1 << 24;
// Embedded control for a register with EVEX.b: none, SAE or rounding.
const CTRL: u32 = 25;
const SAE: u32 = 1;
const ROUND: u32 = 2;
const ONLY_MEM: u32 = 1 << 27;
const ONLY_REG: u32 = 1 << 28;
const MASK_OK: u32 = 1 << 29;
const BCST_OK: u32 = 1 << 30;
// A legacy form that `NO_SSE3` disables.
const SSE3: u32 = 1 << 31;

// How the supplemental map selects a form within one prefix group: not at
// all, by ModRM.reg, or by a register r/m.
const BY_NONE: u8 = 0;
const BY_REG: u8 = 1;
const BY_MOD: u8 = 2;

const LONG: Profile = Profile::new(Target::X86, 64);
const BASES: [u16; 2] = [map38::VEX, map3a::VEX];

/// The group the general reader assigns to the raw prefix fields.
const fn group(map: usize, byte: u8, pp: u8, w: bool, evex: bool) -> u8 {
    if map == 0 {
        map38::group(byte, pp, w, evex)
    } else {
        map3a::group(map3a::VEX | byte as u16, pp, w, evex, 64)
    }
}

const fn scalar(map: usize, byte: u8, g: u8) -> bool {
    if map == 0 {
        map38::scalar(byte, g)
    } else {
        map3a::scalar(byte, g)
    }
}

/// Raw prefix fields the general reader sends to another family before
/// it applies the map group: APX promotions, AMX, ACE and the indexed or
/// specially grouped forms of `map2`.
const fn routed(op: u16, pp: u8, w: bool, evex: bool) -> bool {
    apx::promoted_key(op).is_some()
        || !evex && amx::map2(op)
        || evex
            && (ace::lookup(op, pp | (w as u8) << 2 | 8).is_some()
                || matches!(op, 0x749..=0x74b | 0x76e | 0x76f)
                || map2::contains(op, 8 | pp)
                || map2::vsib(op))
}

/// Forms another family selects, and forms whose availability depends on
/// profile words other than the feature options.
const fn excluded(op: u16, g: u8, f: Form) -> bool {
    ace::lookup(op, g).is_some()
        || g == 2 && keylocker::opcode(op)
        || map2::contains(op, g)
        || avx10_aux::contains(op, g)
        || avx10::version2(op, g)
        || avx10::version3(op, g)
        || avx10::matrix::extension(op, g) != 0
        || matches!((op, g), (0x7da, 10 | 11))
        || matches!(op, 0x767 | 0x774)
        || g < 8 && map38::contains(op) && map38::extension(f) != 0
        || map3a::contains(op) && map3a::packed_register(op)
}

const fn rules(map: usize, op: u16, g: u8, size: u8) -> Result<Form> {
    if map == 0 {
        map38::rules(op, g, size)
    } else {
        // The VEX size rule rejects the mask shifts, RORX and HRESET.
        match map3a::size(op, g, size) {
            Ok(s) if s == size => map3a::form(op, g, size),
            _ => Err(Error::Operand),
        }
    }
}

const fn validate(map: usize, f: Form, mods: u64) -> bool {
    if map == 0 {
        map38::validate(f, LONG, mods).is_ok()
    } else {
        map3a::validate(f, LONG, mods).is_ok()
    }
}

const fn memory_size(map: usize, f: Form, n: u8, mods: u64) -> u8 {
    if map == 0 {
        map38::memory_size(f, n, mods)
    } else {
        map3a::memory_size(f, n, mods)
    }
}

/// `Form::disp8_scale` for these maps.
const fn disp8(map: usize, f: Form, size: u8) -> u8 {
    if !f.is_evex_vector() {
        1
    } else if map == 0 {
        map38::disp8_scale(f, size)
    } else {
        size
    }
}

const fn class(n: u8) -> Option<u32> {
    match n {
        16 => Some(XMM),
        32 => Some(YMM),
        64 => Some(ZMM),
        4 => Some(GPR32),
        8 => Some(GPR64),
        _ => None,
    }
}

const fn log2(n: u8) -> u32 {
    assert!(n.is_power_of_two() && n <= 64);
    n.trailing_zeros()
}

/// Distinct feature requirements, indexed by a descriptor field.
struct Requirements {
    masks: [u64; 64],
    len: usize,
}

impl Requirements {
    const fn index(&mut self, mask: u64) -> u32 {
        let mut i = 0;
        while i < self.len {
            if self.masks[i] == mask {
                return i as u32;
            }
            i += 1;
        }
        assert!(self.len < 64);
        self.masks[self.len] = mask;
        self.len += 1;
        (self.len - 1) as u32
    }
}

/// The descriptor of one form, or zero.
const fn describe(map: usize, byte: u8, g: u8, size: u8, reqs: &mut Requirements) -> u64 {
    use forms::Slot::*;
    let op = BASES[map] | byte as u16;
    let evex = g >= 8;
    let f = match rules(map, op, g, size) {
        Ok(f) => f,
        Err(_) => return 0,
    };
    if excluded(op, g, f) {
        return 0;
    }
    assert!(f.op == op && f.g == g && f.size == size && f.subop == 0);
    let imm = map == 1;
    let (pattern, reg, rm, source) = match f.slots {
        [Reg(a), Rm(c), Empty] => (if imm { REG_RM_IMM } else { REG_RM }, a, c, false),
        [Rm(c), Reg(a), Empty] => (if imm { RM_REG_IMM } else { RM_REG }, a, c, false),
        [Reg(a), VSource, Rm(c)] => (if imm { REG_SRC_RM_IMM } else { REG_SRC_RM }, a, c, true),
        [Rm(c), VSource, Reg(a)] if !imm => (RM_SRC_REG, a, c, true),
        _ => return 0,
    };
    // vvvv takes the class of ModRM.reg.
    if source && map38::source_size(f) != reg {
        return 0;
    }
    let (Some(reg_class), Some(rm_class)) = (class(reg), class(rm)) else {
        return 0;
    };
    // A GPR in ModRM.reg would take EVEX.R' as an APX register bit.
    if evex && reg_class >= GPR32 {
        return 0;
    }
    // A GPR r/m takes its fifth bit from B4, a vector's from X.
    assert!(!evex || (rm_class >= GPR32) == apx::vector_gpr_rm(op, g & 3));
    let base = if evex { EVEX } else { 0 };
    if !validate(map, f, base) {
        return 0;
    }
    let memory = memory_size(map, f, rm, base);
    let mut fields = pattern
        | reg_class << REG_CLASS
        | rm_class << RM_CLASS
        | log2(memory) << MEMORY
        | log2(disp8(map, f, memory)) << TUPLE;
    if evex && validate(map, f, base | 1 << 16) {
        assert!(validate(map, f, base | 1 << 16 | ZEROING));
        fields |= MASK_OK;
    }
    if evex && validate(map, f, base | BROADCAST) {
        let element = memory_size(map, f, rm, base | BROADCAST);
        assert!(disp8(map, f, element) == element);
        fields |= BCST_OK | log2(element) << BCST;
    }
    // The control code `length` assigns, if `validate` accepts it.
    let ctrl = if !evex {
        0
    } else if map == 0 && map38::round(byte, g) {
        ROUND
    } else if map == 0 && map38::sae(byte, g) || map == 1 && map3a::sae(byte, g) {
        SAE
    } else {
        0
    };
    let code: u64 = if ctrl == SAE { 5 } else { 1 };
    if ctrl != 0 && validate(map, f, base | code << 21) {
        fields |= ctrl << CTRL;
    }
    if map == 0 {
        if map38::check_modrm(f, true).is_err() {
            fields |= ONLY_REG;
        }
        if map38::check_modrm(f, false).is_err() {
            fields |= ONLY_MEM;
        }
    }
    let (memory_req, register_req) = if map == 0 {
        (
            map38::source_features(f, false),
            map38::source_features(f, true),
        )
    } else {
        (map3a::requires(f), map3a::requires(f))
    };
    if register_req != memory_req {
        assert!(register_req == AVX2);
        fields |= REG_AVX2;
    }
    fields |= reqs.index(memory_req) << REQ;
    (forms::form_id(op, g, size, 0, base) as u64) << 32 | fields as u64
}

/// Descriptors for vector sizes 16, 32 and 64 of one group. A scalar
/// form takes size 16 at every length.
const fn row(map: usize, byte: u8, g: u8, reqs: &mut Requirements) -> [u64; 3] {
    if scalar(map, byte, g) {
        let d = describe(map, byte, g, 16, reqs);
        return [d; 3];
    }
    [
        describe(map, byte, g, 16, reqs),
        describe(map, byte, g, 32, reqs),
        describe(map, byte, g, 64, reqs),
    ]
}

/// How the supplemental map selects among the forms of one opcode and
/// prefix group, as `simd0f::fields` derives the opcode extension.
const fn selector(byte: u8, pp: u8) -> u8 {
    match byte {
        0x71..=0x73 => BY_REG,
        0x12 | 0x16 if pp == 0 => BY_MOD,
        _ => BY_NONE,
    }
}

/// The descriptor of a supplemental map 0F form with legacy SSE or VEX
/// prefix fields and opcode extension `sub`, or zero.
const fn describe_supplemental(
    vex: bool,
    byte: u8,
    pp: u8,
    w: bool,
    l: bool,
    sub: u8,
    reqs: &mut Requirements,
) -> u64 {
    use forms::Slot::*;
    let op = if vex { 0x300 } else { 0x200 } | byte as u16;
    // Two immediates, VMREAD and VMWRITE, fences and implicit memory.
    if !simd0f::opcode(byte) || matches!(byte, 0x78 | 0x79 | 0xae | 0xf7) {
        return 0;
    }
    // A legacy MMX interpretation takes precedence in the prefix reader.
    let rep = [0, 0, 0xf3, 0xf2][pp as usize];
    if !vex && mmx::group(byte, pp == 1, w, rep).is_some() {
        return 0;
    }
    let mr = match selector(byte, pp) {
        BY_REG => 0xc0 | sub << 3,
        BY_MOD if sub != 0 => 0xc0,
        _ => 0,
    };
    let (g, size, subop) = match simd0f::fields(op, pp, w, if l { 32 } else { 16 }, mr, 64) {
        Ok(fields) => fields,
        Err(_) => return 0,
    };
    let f = match simd0f::form(op, g, size, subop) {
        Ok(f) => f,
        Err(_) => return 0,
    };
    assert!(f.op == op && f.g == g && f.size == size && subop == sub);
    if simd0f::validate(f, LONG, 0).is_err() {
        return 0;
    }
    let (pattern, reg, rm) = match f.slots {
        [Reg(a), Rm(c), Empty] => (REG_RM, a, c),
        [Rm(c), Reg(a), Empty] => (RM_REG, a, c),
        [Reg(a), VSource, Rm(c)] if map1::tail(op) => (REG_SRC_RM_IMM, a, c),
        [Reg(a), VSource, Rm(c)] => (REG_SRC_RM, a, c),
        [Reg(a), Rm(c), Unsigned(1)] => (REG_RM_IMM, a, c),
        [Rm(c), Unsigned(1), Empty] => (RM_IMM, c, c),
        [VSource, Rm(c), Unsigned(1)] => (SRC_RM_IMM, f.size, c),
        _ => return 0,
    };
    if has_source(pattern) && map38::source_size(f) != reg {
        return 0;
    }
    let (Some(reg_class), Some(rm_class)) = (class(reg), class(rm)) else {
        return 0;
    };
    let memory = simd0f::memory_size(f, rm);
    let mut fields =
        pattern | reg_class << REG_CLASS | rm_class << RM_CLASS | log2(memory) << MEMORY;
    if !simd0f::valid_modrm(f, false) {
        fields |= ONLY_REG;
    }
    if !simd0f::valid_modrm(f, true) {
        fields |= ONLY_MEM;
    }
    let required = if vex {
        if simd0f::available(f, LONG.with_options(AVX), 0) {
            AVX
        } else {
            assert!(simd0f::available(f, LONG.with_options(AVX2), 0));
            AVX2
        }
    } else {
        // SSE4A forms depend on the extension word.
        if !simd0f::available(f, LONG, 0) {
            return 0;
        }
        if !simd0f::available(f, LONG.with_options(NO_SSE3), 0) {
            fields |= SSE3;
        }
        0
    };
    fields |= reqs.index(required) << REQ;
    (forms::form_id(op, g, size, subop, 0) as u64) << 32 | fields as u64
}

/// Index position of the raw prefix fields: EVEX, map, opcode, pp and W.
#[inline(always)]
const fn key(evex: bool, map: usize, byte: u8, pp: u8, w: bool) -> usize {
    (evex as usize) << 12 | map << 11 | (byte as usize) << 3 | (pp as usize) << 1 | w as usize
}

/// Index position of supplemental prefix fields: VEX, opcode, pp, W and L.
#[inline(always)]
const fn supplemental_key(vex: bool, byte: u8, pp: u8, w: bool, l: bool) -> usize {
    (vex as usize) << 12
        | (byte as usize) << 4
        | (pp as usize) << 2
        | (w as usize) << 1
        | l as usize
}

struct Tables<const N: usize, const M: usize> {
    index: [u16; 8192],
    rows: [[u64; 3]; N],
    // Start of the descriptors of each supplemental key, shifted left by
    // two, with its selector in the low bits.
    supplemental_index: [u16; 8192],
    supplemental: [u64; M],
    reqs: [u64; 64],
    len: usize,
    supplemental_len: usize,
}

const fn build<const N: usize, const M: usize>() -> Tables<N, M> {
    let mut t = Tables {
        index: [0; 8192],
        rows: [[0; 3]; N],
        supplemental_index: [0; 8192],
        supplemental: [0; M],
        reqs: [0; 64],
        len: 1,
        supplemental_len: 1,
    };
    let mut reqs = Requirements {
        masks: [0; 64],
        len: 0,
    };
    let mut k = 0;
    while k < 8192 {
        let (vex, byte) = (k >> 12 != 0, (k >> 4) as u8);
        let (pp, w, l) = (((k >> 2) & 3) as u8, k & 2 != 0, k & 1 != 0);
        let rule = selector(byte, pp);
        let n = match rule {
            BY_REG => 8,
            BY_MOD => 2,
            _ => 1,
        };
        let mut descriptors = [0u64; 8];
        let mut any = 0;
        let mut s = 0;
        // Legacy SSE has no vector length bit.
        while s < n && (vex || !l) {
            descriptors[s] = describe_supplemental(vex, byte, pp, w, l, s as u8, &mut reqs);
            any |= descriptors[s];
            s += 1;
        }
        if any != 0 {
            let start = t.supplemental_len;
            let mut s = 0;
            while s < n {
                if start + s < M {
                    t.supplemental[start + s] = descriptors[s];
                }
                s += 1;
            }
            assert!(start < 1 << 14);
            t.supplemental_index[k] = (start << 2) as u16 | rule as u16;
            t.supplemental_len += n;
        }
        k += 1;
    }
    // Row of each map, opcode and group: zero before it is built, and
    // u16::MAX for a group without descriptors.
    let mut rows = [0u16; 2 * 256 * 16];
    let mut k = 0;
    while k < 8192 {
        let (evex, map, byte) = (k >> 12 != 0, (k >> 11) & 1, (k >> 3) as u8);
        let (pp, w) = (((k >> 1) & 3) as u8, k & 1 != 0);
        let op = BASES[map] | byte as u16;
        if !routed(op, pp, w, evex) {
            let g = group(map, byte, pp, w, evex);
            let at = (map << 8 | byte as usize) << 4 | g as usize;
            if rows[at] == 0 {
                let r = row(map, byte, g, &mut reqs);
                if r[0] | r[1] | r[2] == 0 {
                    rows[at] = u16::MAX;
                } else {
                    if t.len < N {
                        t.rows[t.len] = r;
                    }
                    rows[at] = t.len as u16;
                    t.len += 1;
                }
            }
            if rows[at] != u16::MAX {
                t.index[k] = rows[at];
            }
        }
        k += 1;
    }
    t.reqs = reqs.masks;
    t
}

const SIZES: Tables<1, 1> = build::<1, 1>();
const ROWS_LEN: usize = SIZES.len;
const SUPPLEMENTAL_LEN: usize = SIZES.supplemental_len;
// Constant rather than static: see `index::CACHE`.
const TABLES: &Tables<ROWS_LEN, SUPPLEMENTAL_LEN> = &build::<ROWS_LEN, SUPPLEMENTAL_LEN>();
const INDEX: &[u16; 8192] = &TABLES.index;
const ROWS: &[[u64; 3]; ROWS_LEN] = &TABLES.rows;
const SUPPLEMENTAL_INDEX: &[u16; 8192] = &TABLES.supplemental_index;
const SUPPLEMENTAL: &[u64; SUPPLEMENTAL_LEN] = &TABLES.supplemental;
const REQS: &[u64; 64] = &TABLES.reqs;

/// Whether a descriptor's pattern ends in an imm8.
const fn immediate(fields: u32) -> bool {
    fields & PATTERN >= REG_RM_IMM
}

// Every map 0F3A form here has an imm8 and no map 0F38 form has one, so a
// head's length need not wait on its descriptor, which takes two
// dependent loads.
const _: () = {
    let mut k = 0;
    while k < 8192 {
        let row = ROWS[INDEX[k] as usize];
        let mut i = 0;
        while i < 3 {
            assert!(row[i] == 0 || immediate(row[i] as u32) == ((k >> 11) & 1 != 0));
            i += 1;
        }
        k += 1;
    }
};

/// Whether the supplemental forms of each opcode byte have an imm8, which
/// every descriptor of a byte shares, for the same reason.
const SUPPLEMENTAL_IMMEDIATES: &[u8; 256] = &{
    let mut table = [0; 256];
    let mut seen = [false; 256];
    let mut k = 0;
    while k < 8192 {
        let e = SUPPLEMENTAL_INDEX[k];
        let n = match (e & 3) as u8 {
            BY_REG => 8,
            BY_MOD => 2,
            _ => 1,
        };
        let byte = (k >> 4) & 255;
        let mut s = 0;
        while e != 0 && s < n {
            let d = SUPPLEMENTAL[(e >> 2) as usize + s];
            if d == 0 {
                // Unassigned.
            } else if seen[byte] {
                assert!(table[byte] == immediate(d as u32) as u8);
            } else {
                seen[byte] = true;
                table[byte] = immediate(d as u32) as u8;
            }
            s += 1;
        }
        k += 1;
    }
    table
};

/// A recognized form with its prefix fields.
#[derive(Clone, Copy)]
pub(super) struct Head {
    code: u32,
    fields: u32,
    modifiers: u64,
    len: u8,
    offset: u8,
    available: bool,
    r: u8,
    x: u8,
    b: u8,
    dst: u8,
}

/// Recognize a form in a complete long-mode window. The caller has
/// excluded other modes and Knights Corner.
#[inline(always)]
pub(super) fn recognize(p: &Profile, w: &[u8; 16]) -> Option<Head> {
    debug_assert!(p.mode == 64 && p.extensions_hi & KNC == 0);
    let a = w[1];
    match w[0] {
        0xc4 if a & 31 == 1 => supplemental_vex(p, w, 3, w[2], (!a >> 3) & 8, (!a >> 2) & 8),
        0xc4 => vex(p, w),
        0xc5 => supplemental_vex(p, w, 2, a, 0, 0),
        0x62 => evex(p, w),
        0x0f | 0x40..=0x4f | 0x66 | 0xf2 | 0xf3 => legacy(p, w),
        _ => None,
    }
}

/// The supplemental descriptor of a key and its ModRM byte.
#[inline(always)]
fn supplemental(key: usize, mr: u8) -> u64 {
    let e = SUPPLEMENTAL_INDEX[key];
    let sub = match (e & 3) as u8 {
        BY_REG => (mr >> 3) & 7,
        BY_MOD => u8::from(mr >= 0xc0),
        _ => 0,
    };
    SUPPLEMENTAL[usize::from(e >> 2) + usize::from(sub)]
}

/// Legacy SSE with at most one mandatory selector and a REX prefix.
#[inline(always)]
fn legacy(p: &Profile, w: &[u8; 16]) -> Option<Head> {
    if p.extensions_hi & HISTORICAL != 0 {
        return None;
    }
    let (pp, n) = match w[0] {
        0x66 => (1, 1),
        0xf3 => (2, 1),
        0xf2 => (3, 1),
        _ => (0, 0),
    };
    let rex = w[n];
    let ext = rex & 0xf0 == 0x40;
    let at = n + usize::from(ext);
    if w[at] != 0x0f {
        return None;
    }
    let rex = if ext { rex } else { 0 };
    let offset = at + 1;
    let mr = w[(offset + 1) & 15];
    let k = supplemental_key(false, w[offset & 15], pp, rex & 8 != 0, false);
    let d = supplemental(k, mr);
    let fields = d as u32;
    let register = mr >= 0xc0;
    if d == 0 || !modrm_allowed(fields, register) {
        return None;
    }
    Some(Head {
        code: (d >> 32) as u32,
        fields,
        modifiers: 0,
        len: (offset + 1 + tail(w, offset, mr, supplemental_imm(w, offset), fields)) as u8,
        offset: offset as u8,
        available: available(p, fields, register),
        r: (rex & 4) << 1,
        x: (rex & 2) << 2,
        b: (rex & 1) << 3,
        dst: 0,
    })
}

/// A supplemental map 0F form with a two- or three-byte VEX prefix. The
/// opcode is at `offset` and `payload` holds R, vvvv, L and pp.
#[inline(always)]
fn supplemental_vex(
    p: &Profile,
    w: &[u8; 16],
    offset: usize,
    payload: u8,
    x: u8,
    b: u8,
) -> Option<Head> {
    let mr = w[(offset + 1) & 15];
    // Only the three-byte form has W. R is in the byte after C4 or C5.
    let wide = offset == 3 && payload & 0x80 != 0;
    let k = supplemental_key(true, w[offset & 15], payload & 3, wide, payload & 4 != 0);
    let d = supplemental(k, mr);
    let fields = d as u32;
    let dst = (!payload >> 3) & 15;
    let register = mr >= 0xc0;
    if d == 0 || dst != 0 && !has_source(fields) || !modrm_allowed(fields, register) {
        return None;
    }
    Some(Head {
        code: (d >> 32) as u32,
        fields,
        modifiers: 0,
        len: (offset + 1 + tail(w, offset, mr, supplemental_imm(w, offset), fields)) as u8,
        offset: offset as u8,
        available: available(p, fields, register),
        r: (!w[1] >> 4) & 8,
        x,
        b,
        dst,
    })
}

/// The imm8 bit of the supplemental opcode byte at `offset`.
#[inline(always)]
fn supplemental_imm(w: &[u8; 16], offset: usize) -> u8 {
    SUPPLEMENTAL_IMMEDIATES[usize::from(w[offset & 15])]
}

/// Length after the opcode at `at`: ModRM, SIB, displacement and `imm`,
/// the imm8 that `fields` gives.
#[inline(always)]
fn tail(w: &[u8; 16], at: usize, mr: u8, imm: u8, fields: u32) -> usize {
    debug_assert_eq!(imm, immediate(fields) as u8);
    usize::from(index::ADDRESS[usize::from(mr)])
        + 4 * usize::from(mr & 0xc7 == 4 && w[(at + 2) & 15] & 7 == 5)
        + usize::from(imm)
}

#[inline(always)]
const fn has_source(fields: u32) -> bool {
    matches!(
        fields & PATTERN,
        REG_SRC_RM | RM_SRC_REG | REG_SRC_RM_IMM | SRC_RM_IMM
    )
}

/// The ModRM restrictions of `map38::check_modrm`.
#[inline(always)]
const fn modrm_allowed(fields: u32, register: bool) -> bool {
    fields & if register { ONLY_MEM } else { ONLY_REG } == 0
}

#[inline(always)]
fn available(p: &Profile, fields: u32, register: bool) -> bool {
    let required = if register && fields & REG_AVX2 != 0 {
        AVX2
    } else {
        REQS[((fields >> REQ) & 63) as usize]
    };
    (p.options == ALL_FEATURES || forms::has_features(p, required))
        && (fields & SSE3 == 0 || p.options & NO_SSE3 == 0)
}

#[inline(always)]
fn vex(p: &Profile, w: &[u8; 16]) -> Option<Head> {
    let a = w[1];
    let map = (a & 31).wrapping_sub(2);
    if map > 1 {
        return None;
    }
    let payload = w[2];
    let k = key(
        false,
        usize::from(map),
        w[3],
        payload & 3,
        payload & 0x80 != 0,
    );
    let d = ROWS[usize::from(INDEX[k])][usize::from((payload >> 2) & 1)];
    let fields = d as u32;
    let dst = (!payload >> 3) & 15;
    let mr = w[4];
    let register = mr >= 0xc0;
    if d == 0 || dst != 0 && !has_source(fields) || !modrm_allowed(fields, register) {
        return None;
    }
    Some(Head {
        code: (d >> 32) as u32,
        fields,
        modifiers: 0,
        len: (4 + tail(w, 3, mr, map, fields)) as u8,
        offset: 3,
        available: available(p, fields, register),
        r: (!a >> 4) & 8,
        x: (!a >> 3) & 8,
        b: (!a >> 2) & 8,
        dst,
    })
}

#[inline(always)]
fn evex(p: &Profile, w: &[u8; 16]) -> Option<Head> {
    let (a, payload, p2) = (w[1], w[2], w[3]);
    // No B4, X4 or alternate map.
    let map = (a & 15).wrapping_sub(2);
    if map > 1 || payload & 4 == 0 {
        return None;
    }
    let k = key(
        true,
        usize::from(map),
        w[4],
        payload & 3,
        payload & 0x80 != 0,
    );
    let row = &ROWS[usize::from(INDEX[k])];
    let mr = w[5];
    let register = mr >= 0xc0;
    let ll = (p2 >> 5) & 3;
    let mask = p2 & 7;
    let mut modifiers = EVEX | u64::from(mask) << 16 | if p2 & 0x80 != 0 { ZEROING } else { 0 };
    let d = if p2 & 0x10 != 0 && register {
        // Rounding or SAE fixes the vector length. Scalar rows repeat
        // their single form.
        let d = row[2];
        let code = match ((d as u32) >> CTRL) & 3 {
            SAE => 5,
            ROUND => ll + 1,
            _ => return None,
        };
        modifiers |= u64::from(code) << 21;
        d
    } else {
        if ll == 3 {
            return None;
        }
        let d = row[usize::from(ll)];
        if p2 & 0x10 != 0 {
            if d as u32 & BCST_OK == 0 {
                return None;
            }
            modifiers |= BROADCAST;
        }
        d
    };
    let fields = d as u32;
    let dst = (!payload >> 3) & 15 | ((!p2 & 8) << 1);
    let zeroing = p2 & 0x80 != 0;
    if d == 0
        || mask != 0 && fields & MASK_OK == 0
        || zeroing
            && (mask == 0
                || !register && matches!(fields & PATTERN, RM_REG | RM_SRC_REG | RM_REG_IMM))
        || dst != 0 && !has_source(fields)
        || !modrm_allowed(fields, register)
    {
        return None;
    }
    let x = (!a >> 3) & 8;
    // A vector register r/m takes its fifth bit from X.
    let vector_rm = (fields >> RM_CLASS) & 7 < GPR32;
    Some(Head {
        code: (d >> 32) as u32,
        fields,
        modifiers,
        len: (5 + tail(w, 4, mr, map, fields)) as u8,
        offset: 4,
        available: available(p, fields, register),
        r: (!a >> 4) & 8 | (!a & 16),
        x,
        b: (!a >> 2) & 8 | if register && vector_rm { x << 1 } else { 0 },
        dst,
    })
}

/// Register ID of an index in a class, as `Register::field`, from
/// `REGISTERS`.
#[inline(always)]
fn register(index: u8, class: u32) -> u64 {
    debug_assert!(index < 32);
    u64::from(REGISTERS[(class & 7) as usize][usize::from(index & 31)])
}

/// Register IDs by class and index: the base of the class, and for XMM
/// and YMM a second step of 16 above index 15.
const REGISTERS: &[[u16; 32]; 8] = &{
    const BASE: [u16; 8] = [133, 149, 197, 65, 97, 0, 0, 0];
    let mut table = [[0; 32]; 8];
    let mut class = 0;
    while class < 8 {
        let mut index = 0;
        while index < 32 {
            let high = if (class as u32) < ZMM { index & 16 } else { 0 };
            table[class][index] = BASE[class] + (index + high) as u16;
            index += 1;
        }
        class += 1;
    }
    table
};

impl Head {
    #[inline(always)]
    pub(super) const fn len(&self) -> usize {
        self.len as usize
    }

    #[inline]
    pub(super) fn summary(&self, ip: u64, position: usize) -> Summary {
        Summary {
            position,
            ip,
            len: self.len as usize,
            advance: u64::from(self.len),
            code: self.code,
            flow: Flow::Next,
            available: self.available,
        }
    }

    /// Pack the record. `w` holds the instruction from its first byte.
    #[inline(always)]
    pub(super) fn fill(self, w: &[u8; 16], ip: u64) -> Inst {
        use crate::inst::words::{IMM, MEM, PCREL, REG};
        let f = self.fields;
        let offset = usize::from(self.offset);
        let len = self.len();
        let next_ip = ip.wrapping_add(len as u64);
        let mr = w[(offset + 1) & 15];
        let reg_class = (f >> REG_CLASS) & 7;
        let reg = register(((mr >> 3) & 7) + self.r, reg_class);
        let src = register(self.dst, reg_class);
        let (rm, mem, kind, disp, pcrel, end) = if mr >= 0xc0 {
            let rm = register((mr & 7) + self.b, (f >> RM_CLASS) & 7);
            (rm, 0, REG, 0, false, offset + 2)
        } else {
            let q = Fields64 {
                x: self.x,
                b: self.b,
            };
            let (size, tuple) = if self.modifiers & BROADCAST != 0 {
                let element = 1u8 << ((f >> BCST) & 3);
                (element, element)
            } else {
                (1u8 << ((f >> MEMORY) & 7), 1u8 << ((f >> TUPLE) & 7))
            };
            let a = q.table_address(w, offset + 2, mr, u16::from(size) * 8, tuple, next_ip);
            (0, a.mem, MEM, a.disp, a.pcrel, a.end)
        };
        // Registers fill slots in operand order. Memory takes none. Each
        // case places its registers with constant shifts.
        let register = kind == REG;
        let imm = u64::from(w[end & 15]);
        let rm_reg = if register { rm | reg << 9 } else { reg };
        let (regs, kinds, imm) = match f & PATTERN {
            REG_RM => (reg | rm << 9, REG | kind << 3, 0),
            RM_REG => (rm_reg, kind | REG << 3, 0),
            REG_SRC_RM => (reg | src << 9 | rm << 18, REG | REG << 3 | kind << 6, 0),
            RM_SRC_REG => (
                if register {
                    rm | src << 9 | reg << 18
                } else {
                    src | reg << 9
                },
                kind | REG << 3 | REG << 6,
                0,
            ),
            REG_RM_IMM => (reg | rm << 9, REG | kind << 3 | IMM << 6, imm),
            REG_SRC_RM_IMM => (
                reg | src << 9 | rm << 18,
                REG | REG << 3 | kind << 6 | IMM << 9,
                imm,
            ),
            RM_REG_IMM => (rm_reg, kind | REG << 3 | IMM << 6, imm),
            RM_IMM => (rm, kind | IMM << 3, imm),
            _ => (src | rm << 9, REG | kind << 3 | IMM << 6, imm),
        };
        let meta = kinds | if pcrel { PCREL } else { 0 };
        Packer::words(regs | mem, meta, disp, imm).finish(
            ip,
            self.code,
            self.modifiers,
            len,
            offset,
            Flow::Next,
            self.available,
            64,
        )
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::{vec, vec::Vec};

    #[test]
    fn tables_hold_every_row() {
        const { assert!(ROWS_LEN > 100 && SUPPLEMENTAL_LEN > 100) };
        assert_eq!(ROWS[0], [0; 3]);
        assert!(INDEX.iter().all(|i| usize::from(*i) < ROWS_LEN));
    }

    // Every head equals the general reader's record and summary. Inputs
    // cover each map, opcode, selector, W, vector length and EVEX.b, with
    // register, SIB, RIP-relative and displacement addressing, rotating
    // through register extensions, vvvv, masks and zeroing.
    #[test]
    fn heads_match_the_general_reader() {
        let bare = Profile::new(Target::X86, 64);
        let profiles = [
            DEFAULT,
            DEFAULT.with_options(ALL_FEATURES | STRICT_ENCODING),
            bare,
            bare.with_options(AVX | FMA | F16C),
            bare.with_options(AVX2),
            bare.with_options(AVX512F | AVX512VL | AVX512BW | AVX512DQ),
            bare.with_extensions_hi(AVX10),
            bare.with_options(NO_SSE3 | STRICT_ENCODING),
            DEFAULT.with_extensions_hi(HISTORICAL),
        ];
        // R, X, B and R' (inverted), vvvv and V' (inverted), mask and z.
        let ext = [0xf0u8, 0x00, 0x60, 0x90, 0xe0];
        let vvvv = [0x78u8, 0x40, 0x00];
        let decorators = [(0u8, 0x08u8), (1, 0x08), (0x81, 0x08), (0x80, 0x08), (0, 0)];
        let modrm = [0xc0u8, 0xd7, 0x04, 0x05, 0x44, 0x8c, 0x3c];
        // Every ModRM.reg for the supplemental shift groups.
        let selectors = [0xc0u8, 0xcf, 0xd2, 0xdb, 0xe4, 0xed, 0xf6, 0xff];
        let mut inputs: Vec<Vec<u8>> = Vec::new();
        let mut n = 0usize;
        for op in 0..=u8::MAX {
            for mr in modrm.iter().chain(&selectors).copied() {
                for prefix in [&[][..], &[0x66], &[0xf2], &[0xf3]] {
                    for rex in [&[][..], &[0x48], &[0x45], &[0x4a]] {
                        let mut bytes = [prefix, rex].concat();
                        bytes.extend([0x0f, op, mr]);
                        inputs.push(bytes);
                    }
                }
                for pp in 0..4u8 {
                    for l in [0u8, 4] {
                        n += 1;
                        let r = [0x80u8, 0][n % 2];
                        let v = vvvv[n % vvvv.len()];
                        inputs.push(vec![0xc5, r | v | l | pp, op, mr]);
                        for w in [0u8, 0x80] {
                            n += 1;
                            let e = ext[n % ext.len()];
                            let v = vvvv[n % vvvv.len()];
                            inputs.push(vec![0xc4, e | 1, w | v | l | pp, op, mr]);
                        }
                    }
                }
            }
        }
        for map in [2u8, 3] {
            for op in 0..=u8::MAX {
                for pp in 0..4u8 {
                    for w in [0u8, 0x80] {
                        for l in [0u8, 4] {
                            for mr in modrm {
                                n += 1;
                                let e = ext[n % ext.len()];
                                let v = vvvv[n % vvvv.len()];
                                inputs.push(vec![0xc4, e | map, w | v | l | pp, op, mr]);
                            }
                        }
                        for ll in [0u8, 0x20, 0x40, 0x60] {
                            for b in [0u8, 0x10] {
                                for mr in modrm {
                                    n += 1;
                                    let e = ext[n % ext.len()];
                                    let v = vvvv[n % vvvv.len()];
                                    let (k, vp) = decorators[n % decorators.len()];
                                    let p2 = (k & 0x87) | ll | b | vp;
                                    inputs.push(vec![0x62, e | map, w | v | 4 | pp, p2, op, mr]);
                                }
                            }
                        }
                    }
                }
            }
        }
        let mut accepted = [0usize; 3];
        for p in profiles {
            for prefix in &inputs {
                let mut bytes = [0u8; 20];
                bytes[..prefix.len()].copy_from_slice(prefix);
                let at = prefix.len();
                bytes[at..at + 7].copy_from_slice(&[0x25, 0xfa, 1, 2, 3, 4, 5]);
                let window = bytes.first_chunk().unwrap();
                let ip = u64::MAX - 7;
                let Some(h) = recognize(&p, window) else {
                    continue;
                };
                let mut slot = None;
                let (i, _) = decode_inner(p, &bytes, ip, true, &mut slot)
                    .unwrap_or_else(|e| panic!("{p:?} {bytes:02x?} {e:?}"));
                assert_eq!(h.len(), i.bytes.len(), "{bytes:02x?}");
                let want = Inst::from_instruction(i).unwrap();
                assert_eq!(
                    h.fill(window, ip),
                    want,
                    "{p:?} {bytes:02x?} {}",
                    i.mnemonic
                );
                assert_eq!(h.summary(ip, 9), Summary::from_instruction(i, 9));
                let lane = match bytes[0] {
                    0x62 => 2,
                    0xc4 if bytes[1] & 31 != 1 => 1,
                    _ => 0,
                };
                accepted[lane] += 1;
            }
        }
        assert!(accepted.iter().all(|n| *n > 1000), "{accepted:?}");
    }
}
