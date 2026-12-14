//! Map 0F vector heads for complete long-mode windows: legacy SSE with one
//! mandatory selector, VEX and EVEX. A constant descriptor computed from
//! the shared recipes gives each form's operand pattern, register widths,
//! memory width and compressed displacement, so the record is packed
//! without constructing a form. Every accepted input is one that
//! `packed::read` accepts with the same code, length, modifiers and
//! availability. Anything else returns `None` and keeps the other readers,
//! which own error precedence.
use super::*;

// Operand patterns. Zero leaves the input to the other readers.
const EMPTY: u16 = 1;
const REG_RM: u16 = 2;
const RM_REG: u16 = 3;
const REG_SRC_RM: u16 = 4;
const RM_SRC_REG: u16 = 5;
const REG_RM_IMM: u16 = 6;

// Descriptor fields: the pattern, register classes (0 for XMM, 1 for YMM,
// 2 for ZMM) of ModRM.reg, ModRM.rm and vvvv, log2 of the memory width in
// bytes, and the selector bits of `packed::SHAPES`.
const PATTERN: u16 = 7;
const REG: u32 = 3;
const RM: u32 = 5;
const SRC: u32 = 7;
const MEMORY: u32 = 9;
const COMPRESSED: u16 = 1 << 12;
const SOURCE: u16 = 1 << 13;
const STORE: u16 = 1 << 14;
const IMMEDIATE: u16 = 1 << 15;

/// Table position of an opcode byte, form group and vector size. Size
/// slot 3 holds the 16-byte legacy SSE form of the same group.
#[inline(always)]
const fn index(byte: u8, g: u8, slot: usize) -> usize {
    ((byte as usize) << 6) | ((g as usize & 15) << 2) | (slot & 3)
}

/// The size bits of a form ID by size slot: 16, 32 and 64 bytes, and
/// slot 3 for 16 bytes again.
const SLOT_SIZE_BITS: [u32; 4] = [
    forms::size_bits(forms::size_tag(16)),
    forms::size_bits(forms::size_tag(32)),
    forms::size_bits(forms::size_tag(64)),
    forms::size_bits(forms::size_tag(16)),
];

/// `forms::form_id` of a vector form with a size of size slot `slot`:
/// the size bits come from `SLOT_SIZE_BITS` instead of the size tag rule.
#[inline(always)]
fn vector_id(op: u16, g: u8, slot: usize, modifiers: u64) -> u32 {
    forms::form_id(op, g, 0, 0, modifiers) | SLOT_SIZE_BITS[slot & 3]
}

const fn class(size: u8) -> u16 {
    match size {
        16 => 0,
        32 => 1,
        _ => 2,
    }
}

/// The selector bits of `packed::SHAPES` for one group: the size-16 VEX
/// recipe is assigned and does not start with a mask, with its source,
/// store and immediate slots. Legacy selectors share the VEX assignment.
const fn shape(byte: u8, g: u8) -> Option<u16> {
    if !vector::opcode(byte) || matches!(byte, 0x2e | 0x2f) {
        return None;
    }
    let f = match vector::recipe_0f(0x300 | byte as u16, g, 16, true) {
        Ok(f) if !matches!(f.slots[0], Slot::Mask) => f,
        _ => return None,
    };
    let mut bits = 0;
    if matches!(f.slots[1], Slot::VSource) {
        bits |= SOURCE;
    }
    if matches!(f.slots[0], Slot::Rm(_)) {
        bits |= STORE;
    }
    if matches!(f.slots[2], Slot::Unsigned(_)) {
        bits |= IMMEDIATE;
    }
    Some(bits)
}

/// `Form::memory_size` without a broadcast, for the map 0F recipes here.
/// EVEX forms take the tuple rule.
const fn memory_size(f: forms::Form, register_size: u8, evex: bool) -> u8 {
    let b = f.op as u8;
    if evex {
        let pp = f.g & 3;
        if f.g == 6 {
            4
        } else if vector::scalar_0f(b, pp) {
            if f.g & 4 != 0 { 8 } else { 4 }
        } else if vector::widens(b, pp) && f.g & 4 == 0 {
            f.size / 2
        } else {
            register_size
        }
    } else if vector::widens(b, f.g) {
        f.size / 2
    } else if vector::scalar_0f(b, f.g) {
        if f.g & 1 == 0 { 4 } else { 8 }
    } else {
        register_size
    }
}

const fn describe(byte: u8, g: u8, size: u8, v: bool) -> u16 {
    let Some(bits) = shape(byte, g) else {
        return 0;
    };
    let op = if v { 0x300 } else { 0x200 } | byte as u16;
    let f = match vector::recipe_0f(op, g, size, v) {
        Ok(f) => f,
        Err(_) => return 0,
    };
    use Slot::*;
    let (pattern, reg, rm) = match f.slots {
        [Empty, Empty, Empty] => (EMPTY, 16, 16),
        [Reg(a), Rm(b), Empty] => (REG_RM, a, b),
        [Rm(b), Reg(a), Empty] => (RM_REG, a, b),
        [Reg(a), VSource, Rm(b)] => (REG_SRC_RM, a, b),
        [Rm(b), VSource, Reg(a)] => (RM_SRC_REG, a, b),
        [Reg(a), Rm(b), Unsigned(1)] => (REG_RM_IMM, a, b),
        _ => return 0,
    };
    let evex = v && g >= 6;
    let memory = memory_size(f, rm, evex);
    assert!(f.subop == 0 && matches!(memory, 4 | 8 | 16 | 32 | 64));
    pattern
        | class(reg) << REG
        | class(rm) << RM
        | class(f.size) << SRC
        | (memory.trailing_zeros() as u16) << MEMORY
        | if evex { COMPRESSED } else { 0 }
        | bits
}

// Constant rather than static: see `index::CACHE`.
const DESCRIPTORS: &[u16; 1 << 14] = &{
    let mut table = [0; 1 << 14];
    let mut byte = 0;
    while byte < 256 {
        let mut g = 0;
        while g < 16 {
            let (b, g8) = (byte as u8, g as u8);
            if shape(b, g8).is_some() {
                table[index(b, g8, 0)] = describe(b, g8, 16, true);
                table[index(b, g8, 1)] = describe(b, g8, 32, true);
                table[index(b, g8, 2)] = describe(b, g8, 64, true);
                if matches!(g, 1..=3) {
                    table[index(b, g8, 3)] = describe(b, g8, 16, false);
                }
            }
            g += 1;
        }
        byte += 1;
    }
    table
};

/// Whether the map 0F vector forms of each opcode byte have an imm8. The
/// bit is the same in every descriptor of a byte, so a head's length need
/// not wait on its descriptor, which depends on more of the prefix.
const IMMEDIATES: &[u8; 256] = &{
    let mut table = [0; 256];
    let mut seen = [false; 256];
    let mut i = 0;
    while i < 1 << 14 {
        let d = DESCRIPTORS[i];
        if d != 0 {
            let byte = i >> 6;
            let imm = (d & IMMEDIATE != 0) as u8;
            if seen[byte] {
                assert!(table[byte] == imm);
            } else {
                seen[byte] = true;
                table[byte] = imm;
            }
        }
        i += 1;
    }
    table
};

// EVEX map 0F length and group rules by opcode byte, pp and W, as
// `evex::length` and `evex::group`: the decorator exception class in bits
// 0 and 1, scalar width in bit 2, a COMX form requiring LL=0 in bit 3 and
// the low group bits in bits 4 to 6.
const EVEX_RULES: &[u8; 2048] = &{
    let mut table = [0; 2048];
    let mut i = 0;
    while i < 2048 {
        let (b, pp, w) = ((i >> 3) as u8, ((i >> 1) & 3) as u8, i & 1 != 0);
        let class = match evex::exceptions(b, pp, w) {
            evex::Exceptions::None => 0,
            evex::Exceptions::IgnoreAt512 => 1,
            evex::Exceptions::Sae => 2,
            evex::Exceptions::Round => 3,
        };
        table[i] = class
            | (vector::scalar_0f(b, pp) as u8) << 2
            | ((matches!(b, 0x2e | 0x2f) && pp >= 2) as u8) << 3
            | (evex::group(b, pp, w) & 7) << 4;
        i += 1;
    }
    table
};

/// `evex::length` from a rule of `EVEX_RULES`. `None` for its errors.
#[inline(always)]
fn evex_length(rule: u8, p2: u8, register: bool, modifiers: &mut u64) -> Option<u8> {
    let ll = (p2 >> 5) & 3;
    let scalar = rule & 4 != 0;
    if rule & 8 != 0 && ll != 0 {
        return None;
    }
    if p2 & 0x10 != 0 {
        if register {
            let code = match rule & 3 {
                0 => return None,
                // XED fixes the vector length of this alternate encoding.
                1 => return Some(64),
                2 => 5,
                _ => ll + 1,
            };
            *modifiers |= u64::from(code) << 21;
            return Some(if scalar { 16 } else { 64 });
        }
        *modifiers |= BROADCAST;
    }
    if ll == 3 {
        return None;
    }
    Some(if scalar { 16 } else { 16 << ll })
}

/// A recognized vector form with its prefix fields.
#[derive(Clone, Copy)]
pub(super) struct Head {
    code: u32,
    modifiers: u64,
    descriptor: u16,
    len: u8,
    offset: u8,
    prefixes: u8,
    available: bool,
    ext: bool,
    r: u8,
    x: u8,
    b: u8,
    dst: u8,
}

/// Recognize a map 0F vector form in a complete long-mode window. The
/// caller has excluded other modes and Knights Corner.
#[inline(always)]
pub(super) fn recognize(p: &Profile, w: &[u8; 16]) -> Option<Head> {
    debug_assert!(p.mode == 64 && p.extensions_hi & KNC == 0);
    let a = w[1];
    match w[0] {
        0xc5 => vex(p, w, 2, (!a >> 4) & 8, 0, 0, a),
        0xc4 if a & 31 == 1 => vex(p, w, 3, (!a >> 4) & 8, (!a >> 3) & 8, (!a >> 2) & 8, w[2]),
        0x62 if a & 15 == 1 && w[2] & 4 != 0 => evex(p, w),
        0x66 | 0xf2 | 0xf3 => sse(p, w),
        _ => None,
    }
}

/// Length after the opcode `byte` at `at`: ModRM, SIB, displacement and
/// an optional imm8, as `descriptor` gives it.
#[inline(always)]
fn tail(w: &[u8; 16], at: usize, mr: u8, byte: u8, descriptor: u16) -> usize {
    debug_assert_eq!(
        IMMEDIATES[usize::from(byte)],
        (descriptor & IMMEDIATE != 0) as u8
    );
    usize::from(index::ADDRESS[usize::from(mr)])
        + 4 * usize::from(mr & 0xc7 == 4 && w[(at + 2) & 15] & 7 == 5)
        + usize::from(IMMEDIATES[usize::from(byte)])
}

#[inline(always)]
fn sse(p: &Profile, w: &[u8; 16]) -> Option<Head> {
    if p.extensions_hi & HISTORICAL != 0 {
        return None;
    }
    let rex = w[1];
    let ext = rex & 0xf0 == 0x40;
    let n = 1 + usize::from(ext);
    if w[n] != 0x0f {
        return None;
    }
    let rex = if ext { rex } else { 0 };
    let pp = match w[0] {
        0x66 => 1,
        0xf3 => 2,
        _ => 3,
    };
    let at = n + 1;
    let byte = w[at];
    let descriptor = DESCRIPTORS[index(byte, pp, 3)];
    if descriptor == 0 {
        return None;
    }
    let mr = w[(at + 1) & 15];
    // Packed and scalar SSE need no feature beyond the long-mode baseline.
    Some(Head {
        code: forms::form_id(0x200 | u16::from(byte), pp, 16, 0, 0),
        modifiers: 0,
        descriptor,
        len: (at + 1 + tail(w, at, mr, byte, descriptor)) as u8,
        offset: at as u8,
        prefixes: n as u8,
        available: true,
        ext,
        r: (rex & 4) << 1,
        x: (rex & 2) << 2,
        b: (rex & 1) << 3,
        dst: 0,
    })
}

#[allow(clippy::too_many_arguments)]
#[inline(always)]
fn vex(p: &Profile, w: &[u8; 16], at: usize, r: u8, x: u8, b: u8, payload: u8) -> Option<Head> {
    let dst = (!payload >> 3) & 15;
    let pp = payload & 3;
    let byte = w[at];
    // VZEROUPPER and VZEROALL have no ModRM.
    let no_modrm = byte == 0x77;
    let mr = if no_modrm { 0 } else { w[(at + 1) & 15] };
    // Scalar memory moves reserve vvvv in groups 4 and 5. Other scalar
    // forms ignore L.
    let (g, size) = if matches!(byte, 0x10 | 0x11) && pp >= 2 && mr < 0xc0 {
        (4 | (pp & 1), 16)
    } else if vector::scalar_0f(byte, pp) || payload & 4 == 0 {
        (pp, 16)
    } else {
        (pp, 32)
    };
    let descriptor = DESCRIPTORS[index(byte, g, usize::from(size == 32))];
    if descriptor == 0 || dst != 0 && descriptor & SOURCE == 0 {
        return None;
    }
    let op = 0x300 | u16::from(byte);
    let available =
        p.options == ALL_FEATURES || forms::has_features(p, forms::vex_features(op, size));
    let len = at
        + 1
        + if no_modrm {
            0
        } else {
            tail(w, at, mr, byte, descriptor)
        };
    let code = vector_id(op, g, usize::from(size == 32), 0);
    debug_assert_eq!(code, forms::form_id(op, g, size, 0, 0));
    Some(Head {
        code,
        modifiers: 0,
        descriptor,
        len: len as u8,
        offset: at as u8,
        prefixes: at as u8,
        available,
        ext: false,
        r,
        x,
        b,
        dst,
    })
}

#[inline(always)]
fn evex(p: &Profile, w: &[u8; 16]) -> Option<Head> {
    let (a, payload, p2) = (w[1], w[2], w[3]);
    let mut modifiers = EVEX | u64::from(p2 & 7) << 16 | if p2 & 0x80 != 0 { ZEROING } else { 0 };
    let r = (!a >> 4) & 8 | (!a & 16);
    let x = (!a >> 3) & 8;
    let byte = w[4];
    let mr = w[5];
    let register = mr >= 0xc0;
    // A register r/m takes its fifth bit from X.
    let b = (!a >> 2) & 8 | if register { x << 1 } else { 0 };
    let dst = (!payload >> 3) & 15 | ((!p2 & 8) << 1);
    let wide = payload & 0x80 != 0;
    let pp = payload & 3;
    let rule = EVEX_RULES[usize::from(byte) << 3 | usize::from(pp) << 1 | usize::from(wide)];
    let size = evex_length(rule, p2, register, &mut modifiers)?;
    let g = if matches!(byte, 0x10 | 0x11) && pp >= 2 && !register {
        if wide != (pp == 3) {
            return None;
        }
        pp | 4
    } else {
        8 | (rule >> 4) & 7
    };
    let descriptor = DESCRIPTORS[index(byte, g, usize::from(size >> 5))];
    if descriptor == 0
        || dst != 0 && descriptor & SOURCE == 0
        || !register && modifiers & ZEROING != 0 && descriptor & STORE != 0
    {
        return None;
    }
    let op = 0x300 | u16::from(byte);
    if modifiers != EVEX && evex::validate_fields(op, g, size, modifiers).is_err() {
        return None;
    }
    let available =
        p.options == ALL_FEATURES || forms::has_features(p, evex::requires(byte, g, size));
    let code = vector_id(op, g, usize::from(size >> 5), modifiers);
    debug_assert_eq!(code, forms::form_id(op, g, size, 0, modifiers));
    Some(Head {
        code,
        modifiers,
        descriptor,
        len: (5 + tail(w, 4, mr, byte, descriptor)) as u8,
        offset: 4,
        prefixes: 4,
        available,
        ext: true,
        r,
        x,
        b,
        dst,
    })
}

/// Register ID of a vector register of class 0 (XMM), 1 (YMM) or 2 (ZMM),
/// as `Register::field`, from `VREGS`.
#[inline(always)]
fn vreg(index: u8, class: u16) -> u64 {
    debug_assert!(index < 32);
    u64::from(VREGS[usize::from(class & 3)][usize::from(index & 31)])
}

/// Vector register IDs by class and index: the base of the class, and
/// for XMM and YMM a second step of 16 above index 15.
const VREGS: &[[u16; 32]; 4] = &{
    const BASE: [u16; 4] = [133, 149, 197, 197];
    let mut table = [[0; 32]; 4];
    let mut class = 0;
    while class < 4 {
        let mut index = 0;
        while index < 32 {
            let high = if class < 2 { index & 16 } else { 0 };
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

    /// The compact view `packed::read` returns for the same input.
    #[inline]
    pub(super) fn bind<'a>(
        self,
        profile: &'a Profile,
        bytes: &'a [u8],
        ip: u64,
    ) -> CompactInstruction<'a> {
        CompactInstruction {
            profile,
            bytes: &bytes[..self.len()],
            ip,
            modifiers: self.modifiers,
            code: self.code,
            plan: Plan::Packed(packed::Cached::from_fields(
                self.dst,
                self.r,
                self.x,
                self.b,
                self.ext,
                self.offset,
                self.prefixes,
            )),
            available: self.available,
        }
    }

    /// Pack the record. `w` holds the instruction from its first byte.
    #[inline(always)]
    pub(super) fn fill(self, w: &[u8; 16], ip: u64) -> Inst {
        use crate::inst::words::{IMM, MEM, PCREL, REG as KIND_REG};
        let d = self.descriptor;
        let offset = usize::from(self.offset);
        let len = self.len();
        if d & PATTERN == EMPTY {
            return Packer::new().finish(
                ip,
                self.code,
                self.modifiers,
                len,
                offset,
                Flow::Next,
                self.available,
                64,
            );
        }
        let next_ip = ip.wrapping_add(len as u64);
        let mr = w[(offset + 1) & 15];
        let reg = vreg(((mr >> 3) & 7) + self.r, (d >> REG) & 3);
        let src = vreg(self.dst, (d >> SRC) & 3);
        // The r/m operand: a register in the next free slot, or the
        // memory words.
        let (rm, mem, kind, disp, pcrel, end) = if mr >= 0xc0 {
            let rm = vreg((mr & 7) + self.b, (d >> RM) & 3);
            (rm, 0, KIND_REG, 0, false, offset + 2)
        } else {
            let q = Fields64 {
                x: self.x,
                b: self.b,
            };
            let mut size = 1u8 << ((d >> MEMORY) & 7);
            if self.modifiers & BROADCAST != 0 {
                // A broadcast reads one element: eight bytes with W in
                // the group, which is bit 12 of the code.
                size = 4 << ((self.code >> 12) & 1);
            }
            let tuple = if d & COMPRESSED != 0 { size } else { 1 };
            let a = q.table_address(w, offset + 2, mr, u16::from(size) * 8, tuple, next_ip);
            (0, a.mem, MEM, a.disp, a.pcrel, a.end)
        };
        // Registers fill slots in operand order. Memory takes none. Each
        // case places its registers with constant shifts.
        let register = kind == KIND_REG;
        let (regs, kinds, imm) = match d & PATTERN {
            REG_RM => (reg | rm << 9, KIND_REG | kind << 3, 0),
            RM_REG => (
                if register { rm | reg << 9 } else { reg },
                kind | KIND_REG << 3,
                0,
            ),
            REG_SRC_RM => (
                reg | src << 9 | rm << 18,
                KIND_REG | KIND_REG << 3 | kind << 6,
                0,
            ),
            RM_SRC_REG => (
                if register {
                    rm | src << 9 | reg << 18
                } else {
                    src | reg << 9
                },
                kind | KIND_REG << 3 | KIND_REG << 6,
                0,
            ),
            _ => (
                reg | rm << 9,
                KIND_REG | kind << 3 | IMM << 6,
                u64::from(w[end & 15]),
            ),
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
    fn descriptors_match_the_form_rules() {
        let mut count = 0;
        for byte in 0..=u8::MAX {
            for g in 0..16 {
                for slot in 0..4 {
                    let d = DESCRIPTORS[index(byte, g, slot)];
                    let (size, v) = [(16, true), (32, true), (64, true), (16, false)][slot];
                    let op = if v { 0x300 } else { 0x200 } | u16::from(byte);
                    let Ok(f) = vector::recipe_0f(op, g, size, v) else {
                        assert_eq!(d, 0);
                        continue;
                    };
                    if d == 0 {
                        continue;
                    }
                    count += 1;
                    let sizes = |c: u16| [16, 32, 64][usize::from(c)];
                    let mods = if v && g >= 6 { EVEX } else { 0 };
                    let mut regs = Vec::new();
                    for s in f.slots {
                        match s {
                            Slot::Reg(n) => {
                                assert_eq!(n, sizes((d >> REG) & 3), "{op:03x} {g} {size}");
                                regs.push(n);
                            }
                            Slot::VSource => {
                                assert_eq!(map38::source_size(f), sizes((d >> SRC) & 3));
                            }
                            Slot::Rm(n) => {
                                assert_eq!(n, sizes((d >> RM) & 3), "{op:03x} {g} {size}");
                                let memory = f.memory_size(n, mods);
                                assert_eq!(memory, 1 << ((d >> MEMORY) & 7), "{op:03x} {g} {size}");
                                assert_eq!(f.memory_bits(memory), u16::from(memory) * 8);
                                let scale = if d & COMPRESSED != 0 { memory } else { 1 };
                                assert_eq!(f.disp8_scale(memory), scale, "{op:03x} {g} {size}");
                                // Broadcasts reach the fill only after validation.
                                if mods != 0
                                    && evex::validate_fields(op, g, size, mods | BROADCAST).is_ok()
                                {
                                    let broadcast = f.memory_size(n, mods | BROADCAST);
                                    let code = f.id(mods);
                                    assert_eq!(broadcast, 4 << ((code >> 12) & 1));
                                    assert_eq!(f.disp8_scale(broadcast), broadcast);
                                }
                            }
                            Slot::Unsigned(n) => assert_eq!(n, 1),
                            Slot::Empty => {}
                            _ => panic!("{op:03x} {g} {size}"),
                        }
                    }
                    assert_eq!(f.subop, 0);
                    assert_eq!(f.flow(), Flow::Next);
                }
            }
        }
        assert_eq!(count, 778);
    }

    #[test]
    fn evex_rules_match_length_and_group() {
        for b in 0..=u8::MAX {
            for pp in 0..4 {
                for w in [false, true] {
                    let rule =
                        EVEX_RULES[usize::from(b) << 3 | usize::from(pp) << 1 | usize::from(w)];
                    assert_eq!(8 | (rule >> 4) & 7, evex::group(b, pp, w));
                    for p2 in 0..=u8::MAX {
                        for register in [false, true] {
                            let (mut a, mut c) = (EVEX, EVEX);
                            let want = evex::length(b, pp, w, p2, register, &mut a).ok();
                            assert_eq!(evex_length(rule, p2, register, &mut c), want);
                            if want.is_some() {
                                assert_eq!(a, c, "{b:02x} {pp} {w} {p2:02x} {register}");
                            }
                        }
                    }
                }
            }
        }
    }

    // Every head equals the packed recognizer's view and record. Inputs
    // cover each family, opcode, selector, width and decorator field
    // with register, SIB, RIP-relative and displacement addressing.
    #[test]
    fn heads_match_the_packed_reader() {
        let bare = Profile::new(Target::X86, 64);
        let profiles = [
            DEFAULT,
            DEFAULT.with_options(ALL_FEATURES | STRICT_ENCODING),
            bare,
            bare.with_options(AVX),
            bare.with_options(AVX2 | AVX512F),
            bare.with_options(AVX512F | AVX512VL | AVX512BW),
            bare.with_extensions_hi(AVX10),
            DEFAULT.with_extensions_hi(HISTORICAL),
        ];
        let mut prefixes: Vec<Vec<u8>> = Vec::new();
        for selector in [0x66, 0xf2, 0xf3] {
            prefixes.push(vec![selector, 0x0f]);
            prefixes.push(vec![selector, 0x4d, 0x0f]);
            prefixes.push(vec![selector, 0x66, 0x0f]);
        }
        for pp in 0..4 {
            for payload in [0xf8, 0x7c, 0x84, 0x00] {
                prefixes.push(vec![0xc5, payload | pp]);
                prefixes.push(vec![0xc4, 0xe1, payload | pp]);
                prefixes.push(vec![0xc4, 0x01, payload | pp]);
                prefixes.push(vec![0xc4, 0x41, (payload | pp) ^ 0x80]);
            }
            for w in [0, 0x80] {
                for p0 in [0xf1, 0x01, 0x61, 0xb1] {
                    for p2 in [
                        0x08, 0x28, 0x48, 0x68, 0x18, 0x38, 0x58, 0x78, 0xc9, 0x0a, 0x00,
                    ] {
                        prefixes.push(vec![0x62, p0, 0x7c | w | pp, p2]);
                    }
                }
                prefixes.push(vec![0x62, 0xf1, 0x44 | w | pp, 0x48]);
                prefixes.push(vec![0x62, 0xf9, 0x7c | w | pp, 0x48]);
                prefixes.push(vec![0x62, 0xf1, 0x78 | w | pp, 0x48]);
            }
        }
        let mut accepted = [0usize; 3];
        let mut missed = 0;
        for p in profiles {
            for prefix in &prefixes {
                for op in 0..=u8::MAX {
                    for mr in [0x00, 0x04, 0x05, 0x0c, 0x44, 0x84, 0xc0, 0xd7, 0xff] {
                        let mut bytes = [0u8; 20];
                        bytes[..prefix.len()].copy_from_slice(prefix);
                        let n = prefix.len();
                        bytes[n..n + 8].copy_from_slice(&[op, mr, 0x25, 0xfa, 1, 2, 3, 4]);
                        let w = bytes.first_chunk().unwrap();
                        let ip = u64::MAX - 7;
                        let old = packed::read(&p, &bytes, ip);
                        let Some(h) = recognize(&p, w) else {
                            missed += usize::from(old.is_some());
                            continue;
                        };
                        let view = old.unwrap_or_else(|| panic!("{p:?} {bytes:02x?}"));
                        assert_eq!(h.bind(&p, &bytes, ip), view, "{bytes:02x?}");
                        let Plan::Packed(cache) = view.plan else {
                            panic!("packed view")
                        };
                        assert_eq!(
                            h.fill(w, ip),
                            packed::view_inst(&view, cache),
                            "{bytes:02x?}"
                        );
                        assert_eq!(h.summary(ip, 9), view.summary(9));
                        accepted[usize::from(match bytes[0] {
                            0x62 => 2u8,
                            0xc4 | 0xc5 => 1,
                            _ => 0,
                        })] += 1;
                    }
                }
            }
        }
        assert!(
            accepted.iter().all(|n| *n > 1000),
            "{accepted:?} missed {missed}"
        );
    }
}
