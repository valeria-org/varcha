//! Map 0F and broadcast vector reads. Share the prefix parser,
//! mandatory selector, form, validation and feature checks with expansion.
//! A miss is deliberately silent. The full reader owns error precedence.
use super::*;

// Keep the common prefix decoder's register extensions and vvvv/V'.
// The key already preserves the selector and effective vector size.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Cached {
    // Low to high bits, source (5) and opcode offset (3).
    source_offset: u8,
    // B (2), unused (1), R (2), X (1), extension present (1),
    // separate legacy 0F byte between prefixes and opcode (1).
    extensions: u8,
}

impl Cached {
    fn new(p: &Prefix, offset: u8, prefix_len: u8) -> Self {
        Self::from_fields(p.dst, p.r, p.x, p.b, p.ext, offset, prefix_len)
    }
    /// As `new`, from the register extension fields themselves.
    #[inline(always)]
    pub(super) fn from_fields(
        dst: u8,
        r: u8,
        x: u8,
        b: u8,
        ext: bool,
        offset: u8,
        prefix_len: u8,
    ) -> Self {
        debug_assert!(offset <= 4 && dst < 32);
        debug_assert!(r & !24 == 0 && b & !24 == 0 && x & !8 == 0);
        debug_assert!(offset - prefix_len <= 1);
        Self {
            source_offset: dst | (offset << 5),
            extensions: r
                | (b >> 3)
                | (x << 2)
                | (u8::from(ext) << 6)
                | ((offset - prefix_len) << 7),
        }
    }
    pub(super) const fn offset(self) -> u8 {
        self.source_offset >> 5
    }
    pub(super) const fn prefixes(self) -> u8 {
        self.offset() - (self.extensions >> 7)
    }
    fn prefix(self) -> Prefix {
        Prefix {
            dst: self.source_offset & 31,
            r: self.extensions & 24,
            b: (self.extensions & 3) << 3,
            x: (self.extensions >> 2) & 8,
            ext: self.extensions & 64 != 0,
            ..Prefix::default()
        }
    }
}

#[inline]
pub(super) fn read<'a>(
    profile: &'a Profile,
    bytes: &'a [u8],
    ip: u64,
) -> Option<CompactInstruction<'a>> {
    recognize(profile, bytes, ip, None)
}

// Project only operand-independent decisions. A bit is one mandatory
// selector group. Register widths and mnemonics remain in the full
// recipe. Legacy selectors share the same assignment as VEX except
// VZERO, and never carry a source field or EVEX decorators.
#[derive(Clone, Copy)]
struct Shape {
    assigned: u16,
    source: u16,
    store: u16,
    immediate: u16,
}

static SHAPES: [Shape; 256] = {
    let mut shapes = [Shape {
        assigned: 0,
        source: 0,
        store: 0,
        immediate: 0,
    }; 256];
    let mut b = 0;
    while b < 256 {
        let byte = b as u8;
        if vector::opcode(byte) && !matches!(byte, 0x2e | 0x2f) {
            let mut g = 0;
            while g < 16 {
                if let Ok(f) = vector::recipe_0f(0x300 | byte as u16, g, 16, true)
                    && !matches!(f.slots[0], Slot::Mask)
                {
                    let bit = 1 << g;
                    let shape = &mut shapes[b];
                    shape.assigned |= bit;
                    if matches!(f.slots[1], Slot::VSource) {
                        shape.source |= bit;
                    }
                    if matches!(f.slots[0], Slot::Rm(_)) {
                        shape.store |= bit;
                    }
                    if let Slot::Unsigned(n) = f.slots[2] {
                        assert!(n == 1);
                        shape.immediate |= bit;
                    }
                    assert!(f.subop == 0);
                }
                g += 1;
            }
        }
        b += 1;
    }
    shapes
};

// The selector has already excluded every other map and instruction
// family. Groups 6/7 are EVEX scalar memory moves, 8..15 the other EVEX
// groups. Legacy forms here have no optional feature requirements.
#[inline(never)]
fn requires_0f(op: u16, group: u8, size: u8) -> u64 {
    if op < 0x300 {
        0
    } else if group >= 6 {
        evex::requires(op as u8, group, size)
    } else {
        forms::vex_features(op, size)
    }
}

// Broadcasts use a separate map and feature test. Keep their temporary
// form out of the 0F recognizer's stack frame.
#[inline(never)]
fn broadcast(
    profile: &Profile,
    p: &mut Prefix,
    op: u16,
    p2: Option<u8>,
    register: bool,
    broadcast_form: Option<&mut Option<forms::Form>>,
) -> Option<(bool, u32)> {
    let byte = op as u8;
    if p.dst != 0 || p.pp != 1 || !map38::broadcast_opcode(byte) {
        return None;
    }
    p.pp = map38::group(byte, p.pp, p.w, p2.is_some());
    if let Some(p2) = p2 {
        p.vector_size = map38::length(byte, p.pp, p2, register, &mut p.mods).ok()?;
    }
    let form = map38::broadcast_form(op, p.pp, p.vector_size).ok()?;
    map38::validate(form, *profile, p.mods).ok()?;
    map38::check_modrm(form, !register).ok()?;

    debug_assert_eq!(form.flow(), Flow::Next);
    debug_assert!(form.validate(*profile, p.mods).is_ok());
    // VEX broadcasts can require AVX2 for register sources even when
    // AVX suffices for memory. Reuse the expanded reader's decision.
    let available = profile.options == ALL_FEATURES
        || forms::has_features(profile, map38::source_features(form, register));
    if let Some(selected) = broadcast_form {
        *selected = Some(form);
    }
    Some((available, form.id(p.mods)))
}

// The supplemental map 0F recipes mix GPRs and vectors, choose a group
// from ModRM.reg or .mod, and may narrow memory independently of r/m.
// Reuse those decisions without constructing the expanded instruction.
#[inline(never)]
fn supplemental(
    profile: &Profile,
    p: &Prefix,
    op: u16,
    mr: u8,
    selected: Option<&mut Option<forms::Form>>,
) -> Option<(bool, u32, usize)> {
    // No EVEX, implicit string addressing, fences/system selectors or
    // extra literals outside the three ordinary slots.
    if p.mods != 0
        || !simd0f::opcode(op as u8)
        || matches!(op as u8, 0x78 | 0x79 | 0xae | 0xf7)
        || map1::tail(op)
    {
        return None;
    }
    let (g, size, subop) = simd0f::fields(op, p.pp, p.w, p.vector_size, mr, 64).ok()?;
    let f = simd0f::form(op, g, size, subop).ok()?;
    if p.dst != 0 && !f.slots.contains(&Slot::VSource) || !simd0f::valid_modrm(f, mr >= 0xc0) {
        return None;
    }
    debug_assert!(f.validate(*profile, p.mods).is_ok());
    debug_assert_eq!(f.flow(), Flow::Next);
    let tail = usize::from(f.slots.contains(&Slot::Unsigned(1)));
    if let Some(selected) = selected {
        *selected = Some(f);
    }
    Some((simd0f::available(f, *profile, p.mods), f.id(p.mods), tail))
}

// Select the prefix family before constructing a Prefix. The common
// recognizer then needs only the checks applicable to that family.
#[inline(always)]
fn recognize<'a>(
    profile: &'a Profile,
    bytes: &'a [u8],
    ip: u64,
    selected: Option<&mut Option<forms::Form>>,
) -> Option<CompactInstruction<'a>> {
    if profile.mode != 64 || profile.extensions_hi & KNC != 0 {
        return None;
    }
    match *bytes.first()? {
        0xc4 | 0xc5 => recognize_map::<VEX>(profile, bytes, ip, selected),
        0x62 => recognize_map::<EXTENDED>(profile, bytes, ip, selected),
        _ => recognize_map::<LEGACY>(profile, bytes, ip, selected),
    }
}

const LEGACY: u8 = 0;
const VEX: u8 = 1;
const EXTENDED: u8 = 2;

// Map 0F needs only a validated key and register extensions. Keep
// temporary forms for other families off this frame and reuse a form
// if one has already been selected for a direct read.
#[inline(never)]
fn recognize_map<'a, const FAMILY: u8>(
    profile: &'a Profile,
    bytes: &'a [u8],
    ip: u64,
    selected: Option<&mut Option<forms::Form>>,
) -> Option<CompactInstruction<'a>> {
    // At most one legacy selector with optional REX, or one VEX/EVEX.
    // No extended GPR address bits, APX or alternate EVEX maps.
    let mut p = Prefix::default();
    let (at, base, prefix_len, p2) = match (FAMILY, *bytes.first()?) {
        (LEGACY, selector @ (0x66 | 0xf2 | 0xf3)) => {
            if profile.extensions_hi & HISTORICAL != 0 {
                return None;
            }
            let rex = *bytes.get(1)?;
            let n = 1 + usize::from(rex & 0xf0 == 0x40);
            if *bytes.get(n)? != 0x0f {
                return None;
            }
            if n == 2 {
                p.apply_rex(rex);
            }
            p.os = selector == 0x66;
            p.sse_selector(if p.os { 0 } else { selector });
            (n + 1, 0x200, n as u8, None)
        }
        (LEGACY, lead @ (0x0f | 0x40..=0x4f)) => {
            if profile.extensions_hi & HISTORICAL != 0 {
                return None;
            }
            let n = usize::from(lead != 0x0f);
            if *bytes.get(n)? != 0x0f || !simd0f::opcode(*bytes.get(n + 1)?) {
                return None;
            }
            if n == 1 {
                p.apply_rex(lead);
            }
            p.sse_selector(0);
            (n + 1, 0x200, n as u8, None)
        }
        (VEX, 0xc5) => {
            let payload = *bytes.get(1)?;
            p.apply_vex(payload, payload, false, 64);
            (2, 0x300, 2, None)
        }
        (VEX, 0xc4) if matches!(*bytes.get(1)? & 31, 1 | 2) => {
            p.apply_vex(bytes[1], *bytes.get(2)?, true, 64);
            (
                3,
                if bytes[1] & 31 == 2 {
                    map38::VEX
                } else {
                    0x300
                },
                3,
                None,
            )
        }
        (EXTENDED, 0x62) if matches!(*bytes.get(1)? & 15, 1 | 2) && *bytes.get(2)? & 4 != 0 => {
            let p2 = *bytes.get(3)?;
            p.apply_evex(bytes[1], bytes[2], p2, 64);
            p.evex_selectors(bytes[2], p2);
            (
                4,
                if bytes[1] & 15 == 2 {
                    map38::VEX
                } else {
                    0x300
                },
                4,
                Some(p2),
            )
        }
        _ => return None,
    };
    let byte = *bytes.get(at)?;
    let op = base | u16::from(byte);
    let no_modrm = op == 0x377 && p2.is_none();
    let mr = if no_modrm { 0 } else { *bytes.get(at + 1)? };
    let register = mr >= 0xc0;
    // The accepted register forms address vectors, never GPRs. The
    // prefix guards above exclude EVEX.X4 and EVEX.B4 address extensions.
    if p2.is_some() && register {
        p.b |= p.x << 1;
    }
    let (available, code, tail) = if base == map38::VEX {
        let (available, code) = broadcast(profile, &mut p, op, p2, register, selected)?;
        (available, code, 0)
    } else if SHAPES[usize::from(byte)].assigned == 0 {
        supplemental(profile, &p, op, mr, selected)?
    } else {
        if byte == 0x77 && !no_modrm {
            return None;
        }
        if let Some(p2) = p2 {
            p.evex_0f(op, p2, register).ok()?;
        } else if base == 0x300 {
            p.vex_0f(op, || Ok(mr)).ok()?;
        }
        // Legacy SSE already selected 16 bytes, and EVEX length already
        // handled scalar instructions. Only VEX can still need L ignored.
        let size = if FAMILY == VEX && vector::scalar_0f(byte, p.pp & 3) {
            16
        } else {
            p.vector_size
        };
        let shape = SHAPES[usize::from(byte)];
        let bit = 1 << p.pp;
        if shape.assigned & bit == 0
            || p.dst != 0 && shape.source & bit == 0
            || !register && p.mods & ZEROING != 0 && shape.store & bit != 0
        {
            return None;
        }
        // The register and memory checks above leave only the decorator
        // fields to validate. No EVEX decorator is mandatory in this map.
        if p.mods != 0 && p.mods != EVEX {
            evex::validate_fields(op, p.pp, size, p.mods).ok()?;
        }
        let code = forms::form_id(op, p.pp, size, 0, p.mods);
        let available = profile.options == ALL_FEATURES
            || forms::has_features(profile, requires_0f(op, p.pp, size));
        (available, code, usize::from(shape.immediate & bit != 0))
    };
    let mut len = at
        + 1
        + if no_modrm {
            0
        } else {
            usize::from(index::ADDRESS[usize::from(mr)])
        };
    if mr & 0xc7 == 4 && *bytes.get(at + 2)? & 7 == 5 {
        len += 4;
    }
    len += tail;
    let source = bytes.get(..len)?;
    Some(CompactInstruction {
        profile,
        bytes: source,
        ip,
        modifiers: p.mods,
        code,
        plan: Plan::Packed(Cached::new(&p, at as u8, prefix_len)),
        available,
    })
}

// Only recognized forms reach the common operand projection.
// On a miss the general reader retains its error and finality policy.
#[inline(never)]
pub(in super::super) fn direct<'a>(
    profile: &Profile,
    bytes: &'a [u8],
    ip: u64,
    slot: &mut Option<Instruction<'a>>,
) -> Option<Fields> {
    let mut selected = None;
    let view = recognize(profile, bytes, ip, Some(&mut selected))?;
    let Plan::Packed(cache) = view.plan else {
        return None;
    };
    let f = match selected {
        Some(f) => f,
        None => selected_form(&view).ok()?,
    };
    debug_assert_eq!(f.id(view.modifiers), view.code);
    debug_assert_eq!(f.flow(), Flow::Next);
    debug_assert!(f.validate(*profile, view.modifiers).is_ok());
    let i = slot.insert(view.start_named(&bytes[..view.len()], f.name));
    parts(&view, cache, f, &mut i.operands).ok()
}

/// One-pass packed record for a recognized vector form. A miss leaves the
/// decision to the general reader, as in `read`.
#[inline(never)]
pub(super) fn inst(profile: &Profile, bytes: &[u8], ip: u64) -> Option<Inst> {
    let mut selected = None;
    let view = recognize(profile, bytes, ip, Some(&mut selected))?;
    let Plan::Packed(cache) = view.plan else {
        return None;
    };
    let f = match selected {
        Some(f) => f,
        None => validated_form(&view).ok()?,
    };
    debug_assert!({
        let key = |f: forms::Form| (f.op, f.g, f.subop, f.size, f.name, f.slots);
        validated_form(&view).ok().map(key) == selected_form(&view).ok().map(key)
    });
    debug_assert_eq!(
        crate::inst::form_name(*profile, view.code, view.modifiers),
        Some(f.name)
    );
    let mut buffer = [0; 16];
    let w = match bytes.first_chunk() {
        Some(w) => w,
        None => Window::short(&mut buffer, bytes, true).bytes(),
    };
    Some(fill(&view, cache, f, w))
}

/// The packed record of a view from `read`.
#[inline(never)]
pub(super) fn view_inst(view: &CompactInstruction<'_>, cache: Cached) -> Inst {
    let mut buffer = [0; 16];
    let w = Window::short(&mut buffer, view.bytes, true).bytes();
    fill(
        view,
        cache,
        validated_form(view).expect("validated vector form"),
        w,
    )
}

// As `parts`, packing each operand as it is read. `w` holds the
// instruction from its first byte.
#[inline(always)]
fn fill(view: &CompactInstruction<'_>, cache: Cached, f: forms::Form, w: &[u8; 16]) -> Inst {
    let p = cache.prefix();
    let offset = usize::from(cache.offset());
    let len = view.len();
    let next_ip = view.ip.wrapping_add(len as u64);
    let mut out = Packer::new();
    // VZEROUPPER and VZEROALL have no ModRM or operands.
    if f.slots[0] != Slot::Empty {
        let mr = w[(offset + 1) & 15];
        let mut pos = offset + 2;
        let q = Fields64 {
            ext: p.ext,
            r: p.r,
            x: p.x,
            b: p.b,
        };
        for slot in f.slots {
            match slot {
                Slot::Empty => break,
                Slot::Reg(n) => out.reg(Register::field(((mr >> 3) & 7) + p.r, n, p.ext).0),
                Slot::VSource => {
                    out.reg(Register::field(p.dst, map38::source_size(f), true).0);
                }
                Slot::Rm(n) if mr >= 0xc0 => {
                    out.reg(Register::field((mr & 7) + p.b, n, p.ext).0);
                }
                Slot::Rm(n) => {
                    let size = f.memory_size(n, view.modifiers);
                    let width = f.memory_bits(size);
                    let tuple = f.disp8_scale(size);
                    let a = q.address::<true>(w, pos, mr, width, tuple, next_ip);
                    out.mem_words(a.mem, a.disp, a.pcrel);
                    pos = a.end;
                }
                Slot::Unsigned(n) => {
                    out.imm(little(w, pos, n, false), false);
                    pos += usize::from(n);
                }
                _ => unreachable!("non-packed slot"),
            }
        }
        debug_assert_eq!(pos, len);
    }
    out.finish(
        view.ip,
        view.code,
        view.modifiers,
        len,
        offset,
        Flow::Next,
        view.available,
        64,
    )
}

// This form was already validated by read(). Its key retains the mandatory
// selector group, including scalar moves, and the effective vector size.
pub(super) fn form(view: &CompactInstruction<'_>) -> forms::Form {
    selected_form(view).expect("validated vector form")
}

/// `selected_form` for a view from `read`. Its map 0F recognizer has
/// already applied the scalar width rule of `vector::form_0f`, so the
/// shared recipe gives the same form directly.
#[inline]
fn validated_form(view: &CompactInstruction<'_>) -> Result<forms::Form> {
    let code = view.code;
    let group = ((code >> 10) & 15) as u8;
    let size = forms::from_size_tag(((code >> 14) & 15) as u8);
    let key = forms::key(code);
    if key >= map38::VEX {
        map38::broadcast_form(key, group, size)
    } else if simd0f::contains(key, group, size) {
        simd0f::form(key, group, size, ((code >> 27) & 7) as u8)
    } else {
        vector::recipe_0f(key, group, size, key >= 0x300)
    }
}

fn selected_form(view: &CompactInstruction<'_>) -> Result<forms::Form> {
    let code = view.code;
    let group = ((code >> 10) & 15) as u8;
    let size = forms::from_size_tag(((code >> 14) & 15) as u8);
    let key = forms::key(code);
    if key >= map38::VEX {
        map38::broadcast_form(key, group, size)
    } else if simd0f::contains(key, group, size) {
        simd0f::form(key, group, size, ((code >> 27) & 7) as u8)
    } else {
        vector::form_0f(key, group, size, key >= 0x300)
    }
}

#[inline(never)]
pub(super) fn unanalyzed<'a>(view: &CompactInstruction<'a>, cache: Cached) -> Instruction<'a> {
    let f = form(view);
    let mut i = view.start_named(view.bytes, f.name);
    parts(view, cache, f, &mut i.operands).expect("validated vector operands");
    i
}

pub(super) fn expand<'a>(
    view: &CompactInstruction<'a>,
    cache: Cached,
) -> (Instruction<'a>, Fields) {
    let f = form(view);
    let mut out = (view.start_named(view.bytes, f.name), Fields::default());
    out.1 = parts(view, cache, f, &mut out.0.operands).expect("validated vector operands");
    out.0.effects = effects::analyze(&out.0, None);
    out
}

// Prefix decoding supplies the register extensions and the source register.
// Reuse the ordinary address parser and tuple rules. Validated map 0F forms
// and broadcast forms have no address-size override or VSIB.
pub(super) fn parts(
    view: &CompactInstruction<'_>,
    cache: Cached,
    f: forms::Form,
    out: &mut [Operand<'_>; 5],
) -> Result<Fields> {
    let p = cache.prefix();
    let offset = cache.offset();
    let mut c = Cursor {
        bytes: view.bytes,
        pos: usize::from(offset) + 1,
        last: true,
        fields: initial_fields(cache.prefixes(), offset),
    };
    if f.slots[0] == Slot::Empty {
        // VZEROUPPER and VZEROALL have no ModRM or operands.
        return Ok(c.fields);
    }
    c.fields.modrm = Some(offset + 1);
    let mr = c.byte()?;
    for (dst, slot) in out.iter_mut().zip(f.slots) {
        *dst = match slot {
            Slot::Empty => break,
            Slot::Reg(n) => Register::field(((mr >> 3) & 7) + p.r, n, p.ext).operand(),
            Slot::VSource => Register::field(p.dst, map38::source_size(f), true).operand(),
            Slot::Rm(n) if mr >= 0xc0 => Register::field((mr & 7) + p.b, n, p.ext).operand(),
            Slot::Rm(n) => {
                let size = f.memory_size(n, view.modifiers);
                let mut operand = memory_operand(
                    &mut c,
                    &p,
                    mr,
                    64,
                    f.memory_bits(size),
                    f.disp8_scale(size),
                    64,
                )?;
                if let Operand::Mem(m) = &mut operand
                    && m.target.is_some()
                {
                    let end = view.ip.wrapping_add(view.len() as u64);
                    m.target = Some(end.wrapping_add_signed(m.displacement));
                }
                operand
            }
            Slot::Unsigned(n) => Operand::Imm(c.number(n, false)?),
            _ => unreachable!("non-packed slot"),
        };
    }
    debug_assert_eq!(c.pos, view.len());
    Ok(c.fields)
}

#[cfg(test)]
mod tests {
    use super::*;

    mod moves;

    #[test]
    fn evex_vaddps_preserves_all_three_register_numbers() {
        let profile = DEFAULT;
        for dst in 0u8..32 {
            for lhs in 0u8..32 {
                for rhs in 0u8..32 {
                    // EVEX.R/R' select the destination, B/X the register r/m,
                    // and vvvv/V' the other source. All five bits are active.
                    let p0 = 1 | ((!dst & 8) << 4) | (!dst & 16) | ((!rhs & 24) << 2);
                    let p1 = 4 | ((!lhs & 15) << 3);
                    let p2 = 0x40 | ((!lhs & 16) >> 1);
                    let mr = 0xc0 | ((dst & 7) << 3) | (rhs & 7);
                    let bytes = [0x62, p0, p1, p2, 0x58, mr];
                    let view = read(&profile, &bytes, 0).unwrap();
                    let regs = [dst, lhs, rhs].map(|n| Register::zmm(n).unwrap().operand());
                    assert_eq!(view.mnemonic(), "vaddps");
                    assert_eq!(&view.operands()[..3], &regs);
                    assert_eq!(
                        view.expand_fields(),
                        ordinary(profile, &bytes, 0, true).unwrap()
                    );
                }
            }
        }
    }

    #[test]
    fn compressed_sib_and_rip_with_a_trailing_immediate() {
        let profile = DEFAULT;
        let bytes = [0x62, 0x01, 0x7c, 0x40, 0x58, 0x44, 0xef, 0x80];
        let view = read(&profile, &bytes, 0).unwrap();
        let Operand::Mem(m) = view.operands()[2] else {
            panic!("expected memory operand")
        };
        assert_eq!(m.base, Register::gpr(15, 64).unwrap().id());
        assert_eq!(m.index, Register::gpr(13, 64).unwrap().id());
        assert_eq!((m.scale, m.width, m.displacement), (8, 512, -8192));
        let f = view.fields();
        assert_eq!(
            (f.prefixes.len, f.opcode.offset, f.modrm, f.sib),
            (4, 4, Some(5), Some(6))
        );
        assert_eq!(f.displacement, Some(Span { offset: 7, len: 1 }));

        let bytes = [0xf2, 0x0f, 0x70, 0x05, 0xfa, 0xff, 0xff, 0xff, 0x1b];
        let ip = u64::MAX - 2;
        let view = read(&profile, &bytes, ip).unwrap();
        let Operand::Mem(m) = view.operands()[1] else {
            panic!("expected IP-relative operand")
        };
        assert_eq!(m.target, Some(0));
        assert_eq!(view.operands()[2], Operand::Imm(0x1b));
        let f = view.fields();
        assert_eq!((f.prefixes.len, f.opcode.offset, f.modrm), (1, 2, Some(3)));
        assert_eq!(f.displacement, Some(Span { offset: 4, len: 4 }));
        assert_eq!(f.immediate, Some(Span { offset: 8, len: 1 }));
        assert_eq!(
            view.expand_fields(),
            ordinary(profile, &bytes, ip, true).unwrap()
        );
    }

    // The direct and compact readers share a recognizer. Use the independent
    // general reader as the oracle even on successful packed forms.
    fn ordinary<'a>(
        p: Profile,
        bytes: &'a [u8],
        ip: u64,
        last: bool,
    ) -> Result<(Instruction<'a>, Fields)> {
        let mut slot = None;
        let (i, fields) = decode_inner(p, bytes, ip, last, &mut slot)?;
        i.effects = effects::analyze(i, None);
        Ok((*i, fields))
    }

    #[test]
    fn map_0f_shape_matches_all_legal_widths() {
        for byte in (0..=u8::MAX).filter(|b| vector::opcode(*b) && !matches!(*b, 0x2e | 0x2f)) {
            let shape = SHAPES[usize::from(byte)];
            for v in [false, true] {
                let op = if v { 0x300 } else { 0x200 } | u16::from(byte);
                for g in if v { 0..16 } else { 1..4 } {
                    let bit = 1 << g;
                    if byte == 0x77 && (!v || g >= 8) {
                        continue;
                    }
                    for size in [16, 32, 64] {
                        if size != 16
                            && (!v || (4..8).contains(&g) || vector::scalar_0f(byte, g & 3))
                            || size == 64 && g < 8
                        {
                            continue;
                        }
                        let form = vector::form_0f(op, g, size, v)
                            .ok()
                            .filter(|f| !matches!(f.slots[0], Slot::Mask));
                        assert_eq!(
                            shape.assigned & bit != 0,
                            form.is_some(),
                            "{op:03x} {g} {size}"
                        );
                        if let Some(f) = form {
                            let mods = if g >= 6 { EVEX } else { 0 };
                            if mods == EVEX {
                                assert_eq!(
                                    evex::validate_fields(op, g, size, mods),
                                    Ok(()),
                                    "plain EVEX validation for {op:03x} {g} {size}"
                                );
                            }
                            assert_eq!(
                                requires_0f(op, g, size),
                                forms::requires(f, mods, &[]),
                                "required features for {op:03x} {g} {size}"
                            );
                            assert_eq!(f.subop, 0);
                            assert_eq!(f.flow(), Flow::Next);
                            if v {
                                assert_eq!(
                                    shape.source & bit != 0,
                                    matches!(f.slots[1], Slot::VSource)
                                );
                            }
                            assert_eq!(shape.store & bit != 0, matches!(f.slots[0], Slot::Rm(_)));
                            assert_eq!(
                                shape.immediate & bit != 0,
                                matches!(f.slots[2], Slot::Unsigned(1))
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn map_0f_selectors_match_the_general_reader() {
        // Check the whole shared opcode set. Include ignored and reserved
        // width fields, scalar memory move groups, zeroing, masks, embedded
        // rounding, broadcast and a following byte outside shorter forms.
        let mut counts = [0usize; 3];
        let ip = u64::MAX - 4;
        let mut check = |lane: usize, prefix: &[u8], op: u8, mr: u8| {
            let mut bytes = [0u8; 15];
            bytes[..prefix.len()].copy_from_slice(prefix);
            bytes[prefix.len()..prefix.len() + 8]
                .copy_from_slice(&[op, mr, 0x25, 0xfa, 1, 2, 3, 4]);
            let p = DEFAULT;
            let Some(view) = read(&p, &bytes, ip) else {
                return;
            };
            counts[lane] += 1;
            let expected = ordinary(p, &bytes, ip, true).unwrap();
            assert_eq!(view.expand_fields(), expected, "{bytes:02x?}");
            assert_eq!(view.fields(), expected.1);
        };
        for op in (0..=u8::MAX).filter(|b| vector::opcode(*b)) {
            for mr in [0x00, 0x04, 0x45, 0x85, 0xc0, 0xff] {
                for selector in [0x66, 0xf2, 0xf3] {
                    check(0, &[selector, 0x0f], op, mr);
                    check(0, &[selector, 0x4f, 0x0f], op, mr);
                }
                for pp in 0..4 {
                    check(1, &[0xc5, 0xf8 | pp], op, mr);
                    check(1, &[0xc5, 0x74 | pp], op, mr);
                    for w in [0, 0x80] {
                        check(1, &[0xc4, 0x01, 0x7c | w | pp], op, mr);
                        for p2 in [0x08, 0x28, 0x48, 0x68, 0x18, 0x38, 0x58, 0x78, 0xc9, 0xc8] {
                            check(2, &[0x62, 0x01, 0x7c | w | pp, p2], op, mr);
                        }
                    }
                }
            }
        }
        assert!(counts.into_iter().all(|n| n > 0));
    }

    #[test]
    fn supplemental_modrm_matches_the_general_reader() {
        let ip = u64::MAX - 4;
        let bare = Profile::new(Target::X86, 64);
        let mut counts = [0usize; 3];
        let mut check = |lane: usize, prefix: &[u8], op: u8, mr: u8| {
            let mut bytes = [0u8; 15];
            bytes[..prefix.len()].copy_from_slice(prefix);
            bytes[prefix.len()..prefix.len() + 8]
                .copy_from_slice(&[op, mr, 0x25, 0xfa, 1, 2, 3, 4]);
            let p = match mr & 3 {
                0 => DEFAULT,
                1 => bare.with_options(NO_SSE3 | STRICT_ENCODING),
                2 => bare.with_options(AVX),
                _ => bare.with_options(AVX2),
            };
            let Some(view) = read(&p, &bytes, ip) else {
                return;
            };
            counts[lane] += 1;
            let expected = ordinary(p, &bytes, ip, true).unwrap();
            assert_eq!(view.expand_fields(), expected, "{bytes:02x?}");
            assert_eq!(view.fields(), expected.1);
            assert_eq!(view.operands(), expected.0.operands);
            assert_eq!(view.is_available(), expected.0.available);
            assert_eq!(view.mnemonic(), expected.0.mnemonic);
            assert_eq!(view.len(), expected.0.bytes.len());
        };
        for op in (0..=u8::MAX).filter(|b| simd0f::opcode(*b)) {
            for mr in 0..=u8::MAX {
                check(0, &[0x0f], op, mr);
                check(0, &[0x4f, 0x0f], op, mr);
                for selector in [0x66, 0xf2, 0xf3] {
                    check(0, &[selector, 0x0f], op, mr);
                    check(0, &[selector, 0x4f, 0x0f], op, mr);
                }
                for pp in 0..4 {
                    check(1, &[0xc5, 0xf8 | pp], op, mr);
                    check(1, &[0xc5, 0x74 | pp], op, mr);
                    for payload in [0x78, 0x7c, 0xf8, 0xfc, 0x00, 0x04, 0x80, 0x84] {
                        check(2, &[0xc4, 0x01, payload | pp], op, mr);
                    }
                }
            }
        }
        assert_eq!(counts, [20_512, 10_272, 37_376]);
    }

    #[test]
    fn zero_and_broadcast_profiles_agree_with_the_general_reader() {
        // Start from zero, since DEFAULT already enables AVX10.
        let bare = Profile::new(Target::X86, 64);
        let profiles = [
            bare,
            bare.with_options(AVX),
            bare.with_options(AVX2),
            bare.with_options(AVX512F),
            bare.with_options(AVX512F | AVX512VL),
            bare.with_options(AVX512F | AVX512VL | AVX512DQ | AVX512BW),
            bare.with_extensions_hi(AVX10),
        ];
        let avx = [false, true, true, false, false, false, false];
        let avx2 = [false, false, true, false, false, false, false];
        let foundation = [false, false, false, true, true, true, true];
        let vl = [false, false, false, false, true, true, true];
        let extra = [false, false, false, false, false, true, true];
        let ip = u64::MAX - 5;
        for (bytes, mnemonic, enabled) in [
            (&[0xc5, 0xf8, 0x77][..], "vzeroupper", avx),
            (&[0xc4, 0x01, 0x7c, 0x77], "vzeroall", avx),
            (&[0xc4, 0xe2, 0x7d, 0x18, 0x00], "vbroadcastss", avx),
            (&[0xc4, 0xe2, 0x7d, 0x18, 0xc0], "vbroadcastss", avx2),
            (&[0xc4, 0xe2, 0x7d, 0x19, 0x00], "vbroadcastsd", avx),
            (&[0xc4, 0xe2, 0x7d, 0x19, 0xc0], "vbroadcastsd", avx2),
            (&[0xc4, 0xe2, 0x7d, 0x58, 0x00], "vpbroadcastd", avx2),
            (
                &[0x62, 0x02, 0x7d, 0x48, 0x18, 0xc1],
                "vbroadcastss",
                foundation,
            ),
            (&[0x62, 0xf2, 0x7d, 0x08, 0x18, 0xc0], "vbroadcastss", vl),
            (
                &[0x62, 0xf2, 0x7d, 0x48, 0x19, 0xc0],
                "vbroadcastf32x2",
                extra,
            ),
            (&[0x62, 0xf2, 0x7d, 0x48, 0x78, 0x00], "vpbroadcastb", extra),
            (
                &[0x62, 0xf2, 0xfd, 0xc9, 0x5a, 0x44, 0x25, 0xfe],
                "vbroadcasti64x2",
                extra,
            ),
        ] {
            for (p, available) in profiles.into_iter().zip(enabled) {
                for p in [p, p.with_options(p.options | STRICT_ENCODING)] {
                    let v = read(&p, bytes, ip).unwrap();
                    assert_eq!(v.mnemonic(), mnemonic);
                    assert_eq!(v.is_available(), available, "{bytes:02x?} {p:?}");
                    assert_eq!(v.len(), bytes.len());
                    let expected = ordinary(p, bytes, ip, true).unwrap();
                    assert_eq!(v.expand_fields(), expected);
                    assert_eq!(v.fields(), expected.1);
                    assert_eq!(v.operands(), expected.0.operands);
                    if mnemonic.starts_with("vzero") {
                        assert_eq!(v.fields().modrm, None);
                        assert_eq!(v.operands(), [Operand::None; 5]);
                    }
                }
            }
        }
        let p = DEFAULT;
        let v = read(&p, &[0x62, 0xf2, 0xfd, 0xc9, 0x5a, 0x44, 0x25, 0xfe], ip).unwrap();
        let Operand::Mem(m) = v.operands()[1] else {
            panic!("broadcast source")
        };
        assert_eq!((m.width, m.displacement), (128, -32));
    }

    #[test]
    fn direct_projection_preserves_state_and_error_priority() {
        let state = State {
            a: u64::MAX,
            b: 0x1234,
        };
        let ip = u64::MAX - 3;
        for profile in [
            DEFAULT,
            DEFAULT.with_options(0),
            DEFAULT.with_options(ALL_FEATURES | STRICT_ENCODING),
            DEFAULT.with_extensions_hi(KNC),
        ] {
            for source in [
                &[0x0f, 0xc6, 0x05, 0xfa, 0xff, 0xff, 0xff, 0x1b][..],
                &[0x66, 0x4f, 0x0f, 0x6e, 0x84, 0x25, 4, 3, 2, 1],
                &[0x66, 0x0f, 0x50, 0x05, 4, 3, 2, 1], // register only
                &[0xc5, 0xe9, 0x6e, 0xc0],             // reserved vvvv
                &[0xc4, 0x01, 0x7d, 0x72, 0xd0, 0x1f],
                &[0xc5, 0xf8, 0x77, 0x04, 0x25][..], // no ModRM, following bytes
                &[0xc5, 0xf0, 0x77],                 // reserved vvvv
                &[0xc4, 0xe2, 0x75, 0x18, 0xc0],     // reserved broadcast vvvv
                &[0xc4, 0xe2, 0x7d, 0x1a, 0xc0],     // memory-only tuple
                &[0x62, 0xf2, 0x7d, 0xc8, 0x18, 0x00], // zeroing without mask
                &[0x62, 0xf2, 0x7d, 0x58, 0x18, 0x08], // reserved EVEX.b
                &[0x62, 0xfa, 0x7d, 0x48, 0x18, 0x08], // APX base
                &[0x62, 0xf2, 0xfd, 0xc9, 0x5a, 0x44, 0x25, 0xfe],
                &[0xf2, 0x0f, 0x70, 0x05, 0xfa, 0xff, 0xff, 0xff, 0x1b][..],
                &[0xc5, 0xec, 0x58, 0xd8],
                &[0xc4, 0x01, 0x7d, 0x6f, 0x84, 0x25, 4, 3, 2, 1],
                &[0x62, 0x01, 0x7c, 0x40, 0x58, 0x44, 0xef, 0x80],
                &[0x62, 0xf1, 0x7c, 0x58, 0x58, 0xc8],
                &[0x62, 0xf1, 0x7c, 0xc9, 0x11, 0x08], // zeroing a memory destination
                &[0xc5, 0xf2, 0x10, 0x01],             // reserved vvvv on a scalar memory move
                &[0x62, 0xf9, 0x7c, 0x48, 0x58, 0x08], // APX base
            ] {
                for n in 1..=source.len() {
                    let bytes = &source[..n];
                    for last in [true, false] {
                        let expected = ordinary(profile, bytes, ip, last);
                        assert_eq!(decode_fields(profile, bytes, ip, last), expected);
                        assert_eq!(
                            decode(profile, bytes, ip, state, last),
                            expected.map(|(i, _)| (i, state))
                        );
                    }
                }
            }
        }
    }
}
