//! Derive an `OpInfo` from representative encodings. Prefix, map and
//! opcode come from the emitted bytes. Whether W, L, 66 or the pp field
//! select the form is decided by decoding a variant with that one field
//! changed. Operand kinds come from the form's slots and the
//! representative's register classes.
use super::*;
use forms::{Form, Slot};

const LEGACY: [u8; 11] = [
    0x26, 0x2e, 0x36, 0x3e, 0x64, 0x65, 0x66, 0x67, 0xf0, 0xf2, 0xf3,
];

#[derive(Clone, Copy)]
enum Header {
    None,
    Rex(u8),
    /// Offset of the first payload byte.
    Rex2(usize),
    Vex2(usize),
    Vex3(usize),
    Xop(usize),
    Evex(usize),
    Mvex(usize),
}

#[derive(Clone, Copy)]
struct Layout {
    bytes: [u8; 15],
    len: usize,
    /// Number of legacy prefix bytes.
    legacy: usize,
    header: Header,
    /// Offset of the opcode byte that follows the header and escapes.
    opcode: usize,
    map: OpcodeMap,
}

impl Layout {
    fn has(&self, prefix: u8) -> bool {
        self.bytes[..self.legacy].contains(&prefix)
    }
}

// The decoder's field map places the opcode byte and ModRM. The bytes
// between the prefixes and the opcode are escapes of the legacy maps.
fn parse(p: Profile, bytes: &[u8], fields: Fields) -> Option<Layout> {
    let mut b = [0; 15];
    b[..bytes.len()].copy_from_slice(bytes);
    let mut pos = usize::from(fields.prefixes.offset);
    let end = pos + usize::from(fields.prefixes.len);
    while pos < end && LEGACY.contains(&bytes[pos]) {
        pos += 1;
    }
    let legacy = pos;
    let opcode = usize::from(fields.opcode.offset);
    let knc = p.extensions_1 & KNC != 0;
    let next = |k: usize| bytes.get(k).copied().unwrap_or(0);
    let (header, map) = match (pos < end).then(|| bytes[pos]) {
        None => (Header::None, escapes(&bytes[end..opcode])?),
        Some(rex @ 0x40..=0x4f) => (Header::Rex(rex), escapes(&bytes[end..opcode])?),
        Some(0xd5) => (
            Header::Rex2(pos + 1),
            if next(pos + 1) & 0x80 != 0 {
                OpcodeMap::Map0F
            } else {
                OpcodeMap::Primary
            },
        ),
        Some(0xc5) => (Header::Vex2(pos + 1), OpcodeMap::Map0F),
        Some(0xc4) => (Header::Vex3(pos + 1), vex_map(next(pos + 1) & 31)?),
        Some(0x8f) => (
            Header::Xop(pos + 1),
            match next(pos + 1) & 31 {
                8 => OpcodeMap::Xop8,
                9 => OpcodeMap::Xop9,
                10 => OpcodeMap::XopA,
                _ => return None,
            },
        ),
        Some(0x62) if knc => (Header::Mvex(pos + 1), vex_map(next(pos + 1) & 3)?),
        Some(0x62) => (Header::Evex(pos + 1), vex_map(next(pos + 1) & 7)?),
        Some(_) => return None,
    };
    Some(Layout {
        bytes: b,
        len: bytes.len(),
        legacy,
        header,
        opcode,
        map,
    })
}

fn vex_map(m: u8) -> Option<OpcodeMap> {
    Some(match m {
        0 => OpcodeMap::Primary,
        1 => OpcodeMap::Map0F,
        2 => OpcodeMap::Map0F38,
        3 => OpcodeMap::Map0F3A,
        4 => OpcodeMap::Map4,
        5 => OpcodeMap::Map5,
        6 => OpcodeMap::Map6,
        7 => OpcodeMap::Map7,
        _ => return None,
    })
}

fn escapes(bytes: &[u8]) -> Option<OpcodeMap> {
    Some(match bytes {
        [] => OpcodeMap::Primary,
        [0x0f] => OpcodeMap::Map0F,
        [0x0f, 0x38] => OpcodeMap::Map0F38,
        [0x0f, 0x3a] => OpcodeMap::Map0F3A,
        _ => return None,
    })
}

// Decode a variant. Only a complete, recognized decode counts. A Knights
// Corner field the reader marks as reserved, such as VEX.L=1 on the mask
// and scalar VEX forms, keeps the form ID but does not select it.
#[inline(never)]
fn probe(p: Profile, bytes: &[u8]) -> Option<u32> {
    let d = CompactDecoder::new(p).ok()?;
    let i = d.decode(bytes, 0, true).ok()?;
    let reserved = INVALID_ENCODING
        | INVALID_LOCK
        | if knc::contains(forms::key(i.code())) {
            knc::BAD_FIELD
        } else {
            0
        };
    (i.len() == bytes.len() && i.modifiers() & reserved == 0).then_some(i.code())
}

fn same_form(a: u32, b: u32) -> bool {
    let (x, y) = (opinfo::split(a), opinfo::split(b));
    x.0 == y.0 && x.1 == y.1
}

// Expand C5 to the equivalent C4 so that W can be flipped.
fn widen_vex(l: &Layout) -> Layout {
    let Header::Vex2(at) = l.header else {
        return *l;
    };
    let mut out = [0; 15];
    out[..at - 1].copy_from_slice(&l.bytes[..at - 1]);
    let payload = l.bytes[at];
    out[at - 1] = 0xc4;
    out[at] = (payload & 0x80) | 0x60 | 1;
    out[at + 1] = payload & 0x7f;
    out[at + 2..l.len + 1].copy_from_slice(&l.bytes[at + 1..l.len]);
    Layout {
        bytes: out,
        len: l.len + 1,
        header: Header::Vex3(at),
        opcode: l.opcode + 1,
        ..*l
    }
}

fn with_byte(l: &Layout, at: usize, value: u8) -> [u8; 15] {
    let mut b = l.bytes;
    b[at] = value;
    b
}

#[inline(never)]
fn w_bit(p: Profile, l: &Layout, code: u32) -> Option<WBit> {
    let wide = widen_vex(l);
    let at = match wide.header {
        Header::Vex3(at) | Header::Xop(at) => at + 1,
        Header::Evex(at) | Header::Mvex(at) => at + 1,
        Header::Rex(rex) => return (rex & 8 != 0).then_some(WBit::W1),
        Header::Rex2(at) => return (l.bytes[at] & 8 != 0).then_some(WBit::W1),
        _ => return None,
    };
    let value = wide.bytes[at];
    let flipped = with_byte(&wide, at, value ^ 0x80);
    if probe(p, &flipped[..wide.len]) == Some(code) {
        Some(WBit::Ignored)
    } else if value & 0x80 != 0 {
        Some(WBit::W1)
    } else {
        Some(WBit::W0)
    }
}

#[inline(never)]
fn length(p: Profile, l: &Layout, code: u32) -> Option<VectorLength> {
    let lengths = [VectorLength::L128, VectorLength::L256, VectorLength::L512];
    match l.header {
        Header::Vex2(at) | Header::Vex3(at) | Header::Xop(at) => {
            let at = if matches!(l.header, Header::Vex2(_)) {
                at
            } else {
                at + 1
            };
            let value = l.bytes[at];
            let flipped = with_byte(l, at, value ^ 4);
            Some(if probe(p, &flipped[..l.len]) == Some(code) {
                VectorLength::Ignored
            } else {
                lengths[usize::from(value & 4 != 0)]
            })
        }
        Header::Evex(at) => {
            let p2 = l.bytes[at + 2];
            let ll = (p2 >> 5) & 3;
            // In APX map 4 the bit is ND, not EVEX.b.
            if p2 & 0x10 != 0
                && l.map != OpcodeMap::Map4
                && l.bytes.get(l.opcode + 1).is_some_and(|m| *m >= 0xc0)
            {
                // L'L holds a rounding control.
                return Some(VectorLength::Ignored);
            }
            let ignored = (0..3u8).filter(|&n| n != ll).any(|n| {
                let v = with_byte(l, at + 2, (p2 & !0x60) | (n << 5));
                probe(p, &v[..l.len]) == Some(code)
            });
            Some(if ignored {
                VectorLength::Ignored
            } else {
                *lengths.get(usize::from(ll))?
            })
        }
        Header::Mvex(_) => Some(VectorLength::L512),
        _ => None,
    }
}

// The vector pp field, or None outside VEX, EVEX, XOP and MVEX.
fn pp(l: &Layout) -> Option<(usize, u8)> {
    match l.header {
        Header::Vex2(at) => Some((at, l.bytes[at] & 3)),
        Header::Vex3(at) | Header::Xop(at) | Header::Evex(at) | Header::Mvex(at) => {
            Some((at + 1, l.bytes[at + 1] & 3))
        }
        _ => None,
    }
}

fn insert(l: &Layout, at: usize, byte: u8) -> Option<([u8; 15], usize)> {
    if l.len >= 15 {
        return None;
    }
    let mut b = [0; 15];
    b[..at].copy_from_slice(&l.bytes[..at]);
    b[at] = byte;
    b[at + 1..=l.len].copy_from_slice(&l.bytes[at..l.len]);
    Some((b, l.len + 1))
}

fn remove(l: &Layout, at: usize) -> ([u8; 15], usize) {
    let mut b = [0; 15];
    b[..at].copy_from_slice(&l.bytes[..at]);
    b[at..l.len - 1].copy_from_slice(&l.bytes[at + 1..l.len]);
    (b, l.len - 1)
}

// Decode the head of a variant whose immediate width can change. Pad
// with zeros and keep the operation, ignoring the length.
#[inline(never)]
fn probe_head(p: Profile, bytes: &[u8]) -> Option<(u32, &'static str, bool)> {
    let mut padded = [0; 15];
    let n = bytes.len().min(15);
    padded[..n].copy_from_slice(&bytes[..n]);
    let d = CompactDecoder::new(p).ok()?;
    let i = d.decode(&padded, 0, true).ok()?;
    (i.modifiers() & (INVALID_ENCODING | INVALID_LOCK) == 0).then_some((
        i.code(),
        i.mnemonic(),
        i.is_available(),
    ))
}

/// Mandatory prefix and the operand size that 66h or REX.W select.
#[inline(never)]
fn prefixes(p: Profile, l: &Layout, f: Form, code: u32) -> (MandatoryPrefix, Option<u8>) {
    let rex_w = match l.header {
        Header::Rex(rex) => rex & 8 != 0,
        Header::Rex2(at) => l.bytes[at] & 8 != 0,
        _ => false,
    };
    let has66 = l.has(0x66);
    // The width that 66h and REX.W select. Environment images have 14,
    // 28, 94 or 108 bytes for a 16- or 32-bit operand size.
    let operand = match f.size {
        2 | 4 | 8 => f.size * 8,
        _ if rex_w => 64,
        _ if (p.mode == 16) ^ has66 => 16,
        _ => 32,
    };
    // Another width of the same operation. Width-named primary opcodes,
    // such as CBW and CWDE, count. Distinct 0F operations sharing an
    // opcode and group, such as XSAVEOPT and CLWB, do not.
    let resized = |probe: Option<(u32, &str, bool)>| {
        probe.is_some_and(|(c, name, _)| {
            same_form(c, code) && opinfo::split(c).2 != f.size && (name == f.name || f.op < 0x100)
        })
    };
    if let Some((at, pp)) = pp(l) {
        let selected = [
            MandatoryPrefix::Np,
            MandatoryPrefix::P66,
            MandatoryPrefix::PF3,
            MandatoryPrefix::PF2,
        ][usize::from(pp)];
        if matches!(l.header, Header::Evex(_)) && l.map == OpcodeMap::Map4 && pp <= 1 {
            // Promoted legacy forms keep 66 as the operand size.
            let v = with_byte(l, at, l.bytes[at] ^ 1);
            if resized(probe_head(p, &v[..l.len])) && f.size != 1 {
                return (MandatoryPrefix::None, Some(operand));
            }
        }
        return (selected, None);
    }
    let mut mandatory = MandatoryPrefix::None;
    if l.has(0xf3) {
        mandatory = MandatoryPrefix::PF3;
    } else if l.has(0xf2) {
        mandatory = MandatoryPrefix::PF2;
    }
    let mut operand_size = None;
    let toggled = match l.bytes[..l.legacy].iter().position(|&b| b == 0x66) {
        Some(at) => Some(remove(l, at)),
        None => insert(l, 0, 0x66),
    };
    let variant = toggled.and_then(|(v, n)| probe_head(p, &v[..n]));
    if resized(variant) {
        // A byte form or the implicit-width NOP has no operand size.
        if f.size != 1 {
            operand_size = Some(operand);
        }
    } else if has66 {
        if mandatory == MandatoryPrefix::None {
            mandatory = MandatoryPrefix::P66;
        }
    } else if variant.is_none_or(|(c, _, available)| c != code || !available)
        && mandatory == MandatoryPrefix::None
        && l.map != OpcodeMap::Primary
    {
        mandatory = MandatoryPrefix::Np;
    }
    if rex_w {
        // REX.W selects the 64-bit GPR operand of this or another width.
        let at = match l.header {
            Header::Rex2(at) => at,
            _ => l.legacy,
        };
        let cleared = with_byte(l, at, l.bytes[at] & !8);
        if f.size == 8
            || probe_head(p, &cleared[..l.len])
                .is_some_and(|(c, _, _)| c != code && forms::key(c) == f.op)
        {
            operand_size = Some(64);
        }
    }
    // Near branches ignore 66h in long mode on Intel processors. The
    // operand size is then fixed at 64 bits, as for a 64-bit push.
    if p.mode == 64
        && operand_size.is_none()
        && forms::branch_size(&p, f.op, f.g, false, false).is_some()
        && forms::branch_size(&p, f.op, f.g, true, false) != Some(2)
    {
        operand_size = Some(64);
    }
    (mandatory, operand_size)
}

#[derive(Clone, Copy)]
enum Source {
    Ndd,
    Slot(Slot),
    Is4,
    Imm(u8),
}

fn sources(f: Form, mods: u64, count: usize) -> [Option<Source>; 5] {
    let mut out = [None; 5];
    let ndd = usize::from(mods & NDD != 0);
    let slots = f.slots.iter().take_while(|s| **s != Slot::Empty).count();
    let swap = map3a::swap(f);
    for (k, item) in out.iter_mut().enumerate().take(count) {
        *item = Some(if k < ndd {
            Source::Ndd
        } else if swap && k == 2 {
            Source::Is4
        } else if swap && k == 3 {
            Source::Slot(f.slots[2])
        } else if k - ndd < slots {
            Source::Slot(f.slots[k - ndd])
        } else if k == 4 {
            Source::Imm(4)
        } else {
            Source::Imm(8)
        });
    }
    out
}

fn class(op: Operand<'_>) -> Option<RegisterClass> {
    match op {
        Operand::Reg(id) => RegisterClass::of(Register::from_id(id).ok()?),
        _ => None,
    }
}

fn memory_kind(op: Operand<'_>) -> OperandKind {
    match op {
        Operand::Mem(m) if m.index != 0 => match Register::from_id(m.index).ok() {
            Some(r) if r.bits() >= 128 => {
                OperandKind::VectorMemory(RegisterClass::of(r).unwrap_or(RegisterClass::Xmm))
            }
            _ => OperandKind::IndexedMemory,
        },
        _ => OperandKind::Memory,
    }
}

// BNDLDX and BNDSTX take a base and optional index, and the AMX tile
// loads and stores a SIB address.
fn indexed(f: Form) -> bool {
    matches!(mpx::kind(f.op, f.g), Some(MpxOp::Bndldx | MpxOp::Bndstx))
        || amx::contains(f.op) && matches!(f.slots, [Slot::Rm(0), ..] | [_, Slot::Rm(0), ..])
}

fn kind(
    f: Form,
    source: Source,
    reg: Option<Operand<'_>>,
    mem: Option<Operand<'_>>,
) -> Option<OperandKind> {
    use OperandKind as K;
    let any = reg.or(mem)?;
    let in_field = |field| Some(K::Register(class(any)?, field));
    Some(match source {
        Source::Ndd => return in_field(Field::Vvvv),
        Source::Is4 => return in_field(Field::Is4),
        Source::Imm(bits) => match any {
            Operand::Reg(_) => return in_field(Field::Is4),
            _ => K::Immediate(bits),
        },
        Source::Slot(slot) => match slot {
            Slot::Rm(_) | Slot::RmMmx => match (reg, mem) {
                (Some(r @ Operand::Reg(_)), Some(Operand::Mem(_))) => {
                    K::RegisterOrMemory(class(r)?)
                }
                (Some(r @ Operand::Reg(_)), _) => K::Register(class(r)?, Field::Rm),
                (_, Some(Operand::Mem(_))) if indexed(f) => K::IndexedMemory,
                (_, Some(m @ Operand::Mem(_))) => memory_kind(m),
                _ => return None,
            },
            Slot::Reg(_)
            | Slot::Bnd
            | Slot::System
            | Slot::Segment
            | Slot::Mask
            | Slot::Mmx
            | Slot::Tile => return in_field(Field::Reg),
            Slot::RmMask | Slot::RmTile | Slot::Stack => return in_field(Field::Rm),
            Slot::VMask | Slot::VTile | Slot::VSource => return in_field(Field::Vvvv),
            Slot::Embedded => return in_field(Field::Opcode),
            Slot::Absolute => K::Offset,
            Slot::AbsoluteTarget => K::Absolute,
            Slot::FarPointer => K::FarPointer(f.size * 8),
            Slot::Fixed(r) => K::Fixed(r),
            Slot::StringMem(_) | Slot::Xlat => K::ImplicitMemory,
            Slot::One => K::One,
            Slot::Unsigned(n) => K::Immediate(n * 8),
            Slot::Signed(n) => K::SignExtended(n * 8),
            Slot::Relative(n) => K::Relative(n * 8),
            Slot::Empty => return None,
        },
    })
}

// Rebuild a representative with additional modifiers. A broadcast
// changes the memory width of the ModRM operand to one element.
#[inline(never)]
fn with_mods(f: Form, i: &Instruction<'_>, extra: u64) -> Option<Instruction<'static>> {
    let mods = i.modifiers | extra;
    let mut ops = i.operands;
    for (op, source) in ops
        .iter_mut()
        .zip(sources(f, i.modifiers, i.operands().len()))
    {
        if let (Operand::Mem(m), Some(Source::Slot(Slot::Rm(n)))) = (op, source) {
            m.width = f.memory_bits(f.memory_size(n, mods));
        }
    }
    let built = from_code(i.profile, i.code, mods, &ops[..i.operands().len()]).ok()?;
    let mut out = [0; 15];
    encode(&built, 0, &mut out).ok()?;
    Some(built)
}

fn address_dependent(f: Form, mods: u64, mode: u32) -> bool {
    let widths: &[u8] = if mode == 64 { &[32, 64] } else { &[16, 32] };
    let mut names = widths
        .iter()
        .filter_map(|&a| forms::form(f.op, f.g, f.size, a, mods, f.subop).ok());
    let Some(first) = names.next() else {
        return false;
    };
    names.any(|g| g.name != first.name || g.slots != first.slots)
}

// 67h selects another form of the same opcode, as for MONITOR or VMRUN.
#[inline(never)]
fn has_mods(f: Form, i: &Instruction<'_>, extra: u64) -> bool {
    with_mods(f, i, extra).is_some()
}

#[inline(never)]
fn hle_with(f: Form, i: &Instruction<'_>, extra: u64) -> Option<Hle> {
    with_mods(f, i, extra).and_then(|s| hle(&s))
}

#[inline(never)]
fn broadcast_info(f: Form, i: &Instruction<'_>) -> (bool, u16) {
    let Some(b) = with_mods(f, i, BROADCAST) else {
        return (false, 0);
    };
    let bits = b
        .operands()
        .iter()
        .find_map(|o| match o {
            Operand::Mem(m) => Some(m.width),
            _ => None,
        })
        .unwrap_or(0);
    (true, bits)
}

#[inline(never)]
fn mvex_control(f: Form, i: &Instruction<'_>, sss: u64) -> Option<(bool, bool)> {
    match with_mods(f, i, knc::E | (sss << 40))
        .and_then(|s| mvex_options(&s))
        .map(|o| o.transform)?
    {
        MvexTransform::Control { rounding, sae } => Some((rounding.is_some(), sae)),
        _ => None,
    }
}

#[inline(never)]
fn repeat_with(f: Form, i: &Instruction<'_>, extra: u64) -> Option<Repeat> {
    with_mods(f, i, extra).and_then(|s| {
        string_info(&s)
            .map(|s| s.repeat)
            .or_else(|| padlock_info(&s).map(|s| s.repeat))
    })
}

#[inline(never)]
fn derive_flags(
    f: Form,
    mods: u64,
    prefix: MandatoryPrefix,
    reg: Option<&Instruction<'_>>,
    mem: Option<&Instruction<'_>>,
) -> (u32, u16) {
    let mut flags = 0;
    let mut set = |flag: OpFlags, on: bool| {
        if on {
            flags |= flag.0
        }
    };
    let any = reg.or(mem);
    let mut broadcast_bits = 0;
    if let Some(m) = mem {
        set(OpFlags::LOCK, has_mods(f, m, LOCK));
        set(
            OpFlags::XACQUIRE,
            hle_with(f, m, LOCK | HINT_F2) == Some(Hle::Xacquire)
                || hle_with(f, m, HINT_F2) == Some(Hle::Xacquire),
        );
        set(
            OpFlags::XRELEASE,
            hle_with(f, m, LOCK | HINT_F3) == Some(Hle::Xrelease)
                || hle_with(f, m, HINT_F3) == Some(Hle::Xrelease),
        );
        let (has_bcst, bits) = broadcast_info(f, m);
        set(OpFlags::BROADCAST, has_bcst);
        broadcast_bits = bits;
    }
    if let Some(r) = reg {
        set(OpFlags::ROUNDING, has_mods(f, r, 1 << 21));
        set(OpFlags::SAE, has_mods(f, r, 5 << 21));
        // MVEX register forms select rounding or SAE with EH and SSS.
        for sss in 0..8 {
            if let Some((rounding, sae)) = mvex_control(f, r, sss) {
                set(OpFlags::ROUNDING, rounding);
                set(OpFlags::SAE, sae);
            }
        }
    }
    if let Some(i) = any {
        // A string operation or PadLock XSTORE repeats under F3. A mandatory
        // F3, as on REP XSHA1, selects the form instead.
        set(
            OpFlags::REP,
            prefix != MandatoryPrefix::PF3
                && i.modifiers & HINT_F3 == 0
                && matches!(repeat_with(f, i, HINT_F3), Some(Repeat::Rep | Repeat::Repe)),
        );
        set(
            OpFlags::REPNE,
            repeat_with(f, i, HINT_F2) == Some(Repeat::Repne),
        );
        set(OpFlags::BND, hints::bnd_form(f.op, f.g));
        let required = i.modifiers & MASK != 0;
        set(OpFlags::MASK_REQUIRED, required);
        set(OpFlags::MASK, required || has_mods(f, i, 1 << 16));
        let z = if required { ZEROING } else { ZEROING | 1 << 16 };
        set(OpFlags::ZEROING, has_mods(f, i, z));
        set(
            OpFlags::PRIVILEGED,
            diagnostics(i, Some(3)).is_ok_and(|d| d.requires_ring0),
        );
    }
    set(OpFlags::NDD, mods & NDD != 0);
    set(OpFlags::NF, mods & NF != 0);
    set(OpFlags::ZU, mods & ZU != 0);
    (flags, broadcast_bits)
}

#[inline(never)]
fn address_selects(p: Profile, l: &Layout, code: u32) -> bool {
    let toggled = match l.bytes[..l.legacy].iter().position(|&b| b == 0x67) {
        Some(at) => Some(remove(l, at)),
        None => insert(l, 0, 0x67),
    };
    toggled.is_some_and(|(v, n)| probe(p, &v[..n]).is_some_and(|c| c != code && same_form(c, code)))
}

#[inline(never)]
fn modes(p: Profile, code: u32) -> u8 {
    let mut bits = 0;
    for (k, m) in [16, 32, 64].into_iter().enumerate() {
        let mut q = p;
        q.mode = m;
        if let Ok((f, mods)) = opinfo::resolve(q, code)
            && opinfo::encodable(q, f, mods)
        {
            bits |= 1 << k;
        }
    }
    bits
}

struct Sampled {
    main: Instruction<'static>,
    operands: [OperandKind; 5],
    count: usize,
    embedded: bool,
    memory_bits: u16,
    broadcast_bits: u16,
    flags: u32,
}

#[inline(never)]
fn build_samples(
    q: Profile,
    f: Form,
    code: u32,
    mods: u64,
    wide: bool,
    shape: OperandShape,
) -> Result<Sampled> {
    let reg = sample::build(q, f, code, mods, OperandShape::Register, wide);
    let mem = sample::build(q, f, code, mods, OperandShape::Memory, wide);
    // Requirements can depend on the shape, as for VBROADCASTSS.
    let main = *match shape {
        OperandShape::Memory => mem.as_ref().or(reg.as_ref()),
        OperandShape::Register => reg.as_ref().or(mem.as_ref()),
    }
    .ok_or(Error::Operand)?;
    let count = main.operands().len();
    let src = sources(f, mods, count);
    let embedded = src[..count]
        .iter()
        .any(|s| matches!(s, Some(Source::Slot(Slot::Embedded))));
    let mut operands = [OperandKind::Immediate(0); 5];
    for k in 0..count {
        let source = src[k].ok_or(Error::Operand)?;
        let r = reg.as_ref().map(|i| i.operands[k]);
        let m = mem.as_ref().map(|i| i.operands[k]);
        operands[k] = kind(f, source, r, m).ok_or(Error::Operand)?;
    }
    let memory_bits = mem
        .as_ref()
        .or(reg.as_ref())
        .and_then(|i| {
            i.operands().iter().find_map(|o| match o {
                Operand::Mem(m) => Some(m.width),
                _ => None,
            })
        })
        .unwrap_or(0);
    // Mandatory prefix F3 is applied by `info` after `prefixes()` runs.
    let (flags, broadcast_bits) =
        derive_flags(f, mods, MandatoryPrefix::None, reg.as_ref(), mem.as_ref());
    Ok(Sampled {
        main,
        operands,
        count,
        embedded,
        memory_bits,
        broadcast_bits,
        flags,
    })
}

/// `modifiers` are an instruction's own: 67h and the short-branch operand
/// size select an address or target width without changing the form ID.
pub(super) fn info(p: Profile, code: u32, modifiers: u64, shape: OperandShape) -> Result<OpInfo> {
    let (f, mods) = opinfo::resolve(p, code)?;
    let q = opinfo::enabled(p);
    let wide = modifiers & ADDR_OVERRIDE != 0;
    let sampled = build_samples(q, f, code, mods, wide, shape)?;
    let main = sampled.main;
    let mut bytes = [0; 15];
    let (n, fields) = encode_fields(&main, 0, &mut bytes)?;
    let mut l = parse(q, &bytes[..n], fields).ok_or(Error::Invalid)?;
    let d3now = matches!(f.op, d3now::ESCAPE);
    if d3now {
        l.map = OpcodeMap::Map0F0F;
    }
    let encoding = match l.header {
        Header::None | Header::Rex(_) if d3now => Encoding::D3Now,
        Header::None | Header::Rex(_) => Encoding::Legacy,
        Header::Rex2(_) => Encoding::Rex2,
        Header::Vex2(_) | Header::Vex3(_) => Encoding::Vex,
        Header::Xop(_) => Encoding::Xop,
        Header::Evex(_) => Encoding::Evex,
        Header::Mvex(_) => Encoding::Mvex,
    };
    let mut opcode = if d3now {
        bytes[n - 1]
    } else {
        *bytes.get(l.opcode).ok_or(Error::Invalid)?
    };
    let (prefix, mut operand_size) = prefixes(q, &l, f, code);
    if forms::short_relative(f.op) {
        // The operand size selects the width at which the target wraps.
        operand_size = Some(branch_bits(p, 1, modifiers));
    }
    let w = w_bit(q, &l, code);
    let vector_length = length(q, &l, code);

    // ModRM fields that no operand occupies are opcode extensions.
    let reg_operand = f.slots.iter().any(|s| {
        matches!(
            s,
            Slot::Reg(_)
                | Slot::Bnd
                | Slot::System
                | Slot::Segment
                | Slot::Mask
                | Slot::Mmx
                | Slot::Tile
        )
    });
    let rm_operand = f.slots.iter().any(|s| {
        matches!(
            s,
            Slot::Rm(_) | Slot::RmMask | Slot::RmMmx | Slot::RmTile | Slot::Stack
        )
    }) || map3a::swap(f);
    let at = fields.modrm.map(usize::from);
    let (group, rm_group, fixed) = match at.map(|k| (k, bytes[k])) {
        Some((k, m)) if !d3now => {
            // A ModRM.reg value is an extension unless the reader ignores it.
            let flipped = with_byte(&l, k, m ^ 0x08);
            let ignored = probe(q, &flipped[..l.len]) == Some(code);
            let group = (!reg_operand && !ignored).then_some((m >> 3) & 7);
            let rm_group = (!rm_operand && m >= 0xc0).then_some(m & 7);
            (
                group,
                rm_group,
                (group.is_some() && rm_group.is_some()).then_some(m),
            )
        }
        _ => (None, None, None),
    };
    if sampled.embedded {
        opcode &= !7;
    }
    let mut flags = sampled.flags;
    if prefix == MandatoryPrefix::PF3 {
        flags &= !OpFlags::REP.0;
    }

    // LOOP and JCXZ select CX, ECX or RCX by address size.
    let address_size = (address_dependent(f, mods, p.mode)
        || address_selects(q, &l, code)
        || matches!(f.op, 0xe0..=0xe3))
    .then(|| address_bits(p, main.modifiers));

    Ok(OpInfo {
        code,
        mnemonic: f.name,
        mode: p.mode as u8,
        encoding,
        map: l.map,
        prefix,
        opcode,
        group,
        rm_group,
        modrm: fixed,
        operand_size,
        address_size,
        w,
        l: vector_length,
        operands: sampled.operands,
        operand_count: sampled.count as u8,
        memory_bits: sampled.memory_bits,
        broadcast_bits: sampled.broadcast_bits,
        modes: modes(p, code),
        flags: OpFlags(flags),
        sample: main,
    })
}
