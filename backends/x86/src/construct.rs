//! Typed construction. The layout layer supplies labels and the final address.
use super::*;
use forms::{NONE, form};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Alu {
    Add,
    Or,
    Adc,
    Sbb,
    And,
    Sub,
    Xor,
    Cmp,
}

pub(super) fn make(
    p: Profile,
    op: u16,
    g: u8,
    size: u8,
    mods: u64,
    args: &[Operand<'_>],
) -> Result<Instruction<'static>> {
    make_with_subop(p, op, g, size, mods, args, 0)
}

pub(super) fn absolute<'a>(args: &'a [Operand<'_>]) -> Option<&'a Memory> {
    args.iter().find_map(|arg| match arg {
        Operand::Mem(m) if m.base == 0 && m.index == 0 && m.target.is_none() => Some(m),
        _ => None,
    })
}

pub(super) fn make_with_subop(
    p: Profile,
    op: u16,
    g: u8,
    size: u8,
    mods: u64,
    args: &[Operand<'_>],
    subop: u8,
) -> Result<Instruction<'static>> {
    // A displacement-only operand has no address register from which to
    // infer 67. A larger unsigned address or a retained SIB scale needs addr32.
    // Exact construction and explicit moffs requests keep the given width.
    let mods = if matches!(p.mode, 16 | 64)
        && !matches!(op, 0xa0..=0xa3)
        && absolute(args).is_some_and(|m| match p.mode {
            16 => m.scale > 1 || m.displacement > i64::from(u16::MAX),
            // A native disp32 is sign-extended in long mode. The same
            // SIB under 67h names the upper half of the low 4 GiB.
            _ => (0x8000_0000..=0xffff_ffff).contains(&m.displacement),
        }) {
        mods | ADDR_OVERRIDE
    } else {
        mods
    };
    make_sized(p, op, g, size, mods, args, subop).map(|(i, _)| i)
}

// Keep the checked probe's length so selectors can compare VEX2, VEX3
// and EVEX with compressed displacement without encoding a second time.
pub(super) fn make_sized(
    p: Profile,
    op: u16,
    g: u8,
    size: u8,
    mut mods: u64,
    args: &[Operand<'_>],
    subop: u8,
) -> Result<(Instruction<'static>, usize)> {
    check(p)?;
    let mut operands = [Operand::None; 5];
    if args.len() > operands.len() {
        return Err(Error::Operand);
    }
    for (slot, &arg) in operands.iter_mut().zip(args) {
        // Every supported x86 operand is a value. Rebuild only these variants
        // so the resulting instruction is independent of the decoder's buffer.
        *slot = match arg {
            Operand::Reg(id) => Operand::Reg(id),
            Operand::Imm(v) => Operand::Imm(v),
            Operand::Signed(v) => Operand::Signed(v),
            Operand::Target(t) => Operand::Target(t),
            Operand::Mem(m) => Operand::Mem(m),
            _ => return Err(Error::Operand),
        };
        let regs = match arg {
            Operand::Reg(r) => [r, 0],
            Operand::Mem(m) if map2::vsib(op) || knc::vsib(op, g, subop) => {
                if p.mode == 16 {
                    mods |= ADDR_OVERRIDE;
                }
                [m.base, 0]
            }
            Operand::Mem(m) if op == 0xd7 => [m.base, 0],
            Operand::Mem(m) => [m.base, m.index],
            _ => continue,
        };
        for id in regs {
            if id == 0 {
                continue;
            }
            let r = Register::from_id(id)?;
            if r.index() >= 16 && mods & EVEX == 0 && !knc::contains(op) {
                mods |= REX2
            }
            if matches!(arg, Operand::Mem(_)) && r.bits() as u32 != p.mode {
                mods |= ADDR_OVERRIDE
            }
        }
    }
    let f = form(op, g, size, address_bits(p, mods), mods, subop)?;
    f.validate(p, mods)?;
    let mut i = f.new_instruction(p, mods);
    i.operands = operands;
    i.available = forms::available(f, &i);
    i.effects = analyze(&i, None);
    // Check address-independent constraints even for a not-yet-bound label.
    let mut probe = i;
    for arg in &mut probe.operands {
        match arg {
            Operand::Target(t) => *t = 0,
            Operand::Mem(m) if m.target.is_some() => m.target = Some(0),
            _ => {}
        }
    }
    let mut scratch = [0; 15];
    let length = encode(&probe, 0, &mut scratch)?;
    Ok((i, length))
}

// Check the requested value at operand width before attempting to narrow it.
// For example, 0xffff_ffff means -1 for ADD eax, imm but not ADD rax, imm.
#[derive(Clone, Copy)]
pub(super) struct Immediate {
    bits: u64,
    pub(super) signed: i64,
}
impl Immediate {
    pub(super) fn new(o: Operand<'_>, s: u8) -> Result<Self> {
        if !matches!(s, 1 | 2 | 4 | 8) {
            return Err(Error::Operand);
        }
        let shift = 64 - s * 8;
        let mask = u64::MAX >> shift;
        let bits = match o {
            Operand::Imm(v) if v <= mask => v,
            Operand::Signed(v) if v >= (i64::MIN >> shift) && (v < 0 || (v as u64) <= mask) => {
                v as u64 & mask
            }
            Operand::Imm(_) | Operand::Signed(_) => return Err(Error::Range),
            _ => return Err(Error::Operand),
        };
        Ok(Self {
            bits,
            signed: ((bits << shift) as i64) >> shift,
        })
    }
    pub(super) fn short(self, full: bool) -> bool {
        !full && i8::try_from(self.signed).is_ok()
    }
    pub(super) fn operand(self, sign_extended: bool) -> Operand<'static> {
        if sign_extended {
            Operand::Signed(self.signed)
        } else {
            Operand::Imm(self.bits)
        }
    }
}

// Treat typed literals as operand-width bit patterns before selecting a
// sign-extending form. CTEST always uses the wider field above byte size.
fn immediate(right: Operand<'_>, size: u8, test: bool) -> Result<Operand<'_>> {
    if matches!(right, Operand::Imm(_) | Operand::Signed(_)) {
        let value = Immediate::new(right, size)?;
        Ok(value.operand(size == 8 || (!test && size != 1 && value.short(false))))
    } else {
        Ok(right)
    }
}

pub(super) fn size_of(a: Operand<'_>) -> Result<u8> {
    match a {
        Operand::Reg(id) => Ok((Register::from_id(id)?.bits() / 8) as u8),
        Operand::Mem(m) if matches!(m.width, 8 | 16 | 32 | 64) => Ok((m.width / 8) as u8),
        _ => Err(Error::Operand),
    }
}
/// Construct the exact form of a decoded template with replacement operands.
/// The returned instruction retains neither the template nor its input buffer.
pub fn exact(template: &Instruction<'_>, args: &[Operand<'_>]) -> Result<Instruction<'static>> {
    let f = forms::checked_form(template)?;
    let (i, _) = make_sized(
        template.profile,
        f.op,
        f.g,
        f.size,
        template.modifiers,
        args,
        f.subop,
    )?;
    if i.code != template.code {
        Err(Error::Operand)
    } else {
        Ok(i)
    }
}
/// Build an instruction without any backing bytes using a previously obtained form ID.
/// The selected profile, modifiers and operands must describe the very same form.
/// Operands can come directly from a borrowed decoder record. The result is independent.
pub fn from_code(
    p: Profile,
    code: u32,
    mods: u64,
    args: &[Operand<'_>],
) -> Result<Instruction<'static>> {
    let op = forms::key(code);
    let g = ((code >> 10) & 15) as u8;
    let size = forms::from_size_tag(((code >> 14) & 15) as u8);
    let (i, _) = make_sized(p, op, g, size, mods, args, ((code >> 27) & 7) as u8)?;
    if i.code != code || i.modifiers != mods {
        return Err(Error::Operand);
    }
    Ok(i)
}
/// Select a scalar ALU form. An additional destination or NF selects APX map 4.
pub fn alu(
    p: Profile,
    op: Alu,
    dst: Option<Register>,
    left: Operand<'_>,
    right: Operand<'_>,
    nf: bool,
) -> Result<Instruction<'static>> {
    let size = size_of(left)?;
    let mut mods = if nf { NF | EVEX } else { 0 };
    if dst.is_some() {
        mods |= NDD | EVEX
    }
    let right = immediate(right, size, false)?;
    let (opcode, g) = alu_opcode(op as u8, size, right)?;
    if let Some(d) = dst {
        make(p, opcode, g, size, mods, &[d.operand(), left, right])
    } else {
        make(p, opcode, g, size, mods, &[left, right])
    }
}

fn alu_opcode(group: u8, size: u8, right: Operand<'_>) -> Result<(u16, u8)> {
    Ok(match right {
        Operand::Imm(_) | Operand::Signed(_) => {
            let small = match right {
                Operand::Imm(n) => n <= 127,
                Operand::Signed(n) => i8::try_from(n).is_ok(),
                _ => false,
            };
            (
                if size == 1 {
                    0x80
                } else if small {
                    0x83
                } else {
                    0x81
                },
                group,
            )
        }
        Operand::Reg(_) | Operand::Mem(_) => (
            u16::from(group) * 8
                + u16::from(size != 1)
                + if matches!(right, Operand::Mem(_)) {
                    2
                } else {
                    0
                },
            NONE,
        ),
        _ => return Err(Error::Operand),
    })
}

/// Conditional CMP. The default RFLAGS mask can use OF, SF, ZF and CF.
pub fn ccmp(
    p: Profile,
    cc: SourceCondition,
    default_flags: u32,
    left: Operand<'_>,
    right: Operand<'_>,
) -> Result<Instruction<'static>> {
    let size = size_of(left)?;
    let mods = conditional::modifiers(cc, default_flags)?;
    let right = immediate(right, size, false)?;
    let (op, g) = alu_opcode(Alu::Cmp as u8, size, right)?;
    make(p, op, g, size, mods, &[left, right])
}

/// Conditional TEST. The default RFLAGS mask can use OF, SF, ZF and CF.
/// A memory source is placed first, as required by the ModRM encoding.
pub fn ctest(
    p: Profile,
    cc: SourceCondition,
    default_flags: u32,
    left: Operand<'_>,
    right: Operand<'_>,
) -> Result<Instruction<'static>> {
    let mods = conditional::modifiers(cc, default_flags)?;
    let (left, right) = if matches!(right, Operand::Mem(_)) {
        (right, left)
    } else {
        (left, right)
    };
    let size = size_of(left)?;
    let right = immediate(right, size, true)?;
    let (op, g) = match right {
        Operand::Reg(_) => (0x84, NONE),
        Operand::Signed(_) | Operand::Imm(_) => (0xf6, 0),
        _ => return Err(Error::Operand),
    };
    make(p, op + u16::from(size != 1), g, size, mods, &[left, right])
}
pub fn add(p: Profile, dst: Register, src: Register) -> Result<Instruction<'static>> {
    alu(p, Alu::Add, None, dst.into(), src.into(), false)
}
fn accumulator(id: u16) -> bool {
    [Register::AL, Register::AX, Register::EAX, Register::RAX]
        .iter()
        .any(|r| r.id() == id)
}

/// Force a MOV accumulator transfer with a displacement-only moffs operand.
/// Supply the address width explicitly (16/32 in legacy modes, 32/64 in
/// long mode). Both directions use Intel operand order.
pub fn mov_moffs(
    p: Profile,
    dst: Operand<'_>,
    src: Operand<'_>,
    address: u8,
) -> Result<Instruction<'static>> {
    let (base, reg) = match (dst, src) {
        (Operand::Reg(r), Operand::Mem(_)) => (0xa0, r),
        (Operand::Mem(_), Operand::Reg(r)) => (0xa2, r),
        _ => return Err(Error::Operand),
    };
    if !accumulator(reg) {
        return Err(Error::Operand);
    }
    let size = size_of(Operand::Reg(reg))?;
    let mods = if u32::from(address) == p.mode {
        0
    } else {
        ADDR_OVERRIDE
    };
    if address_bits(p, mods) != address {
        return Err(Error::Operand);
    }
    make(
        p,
        base + u16::from(size != 1),
        NONE,
        size,
        mods,
        &[dst, src],
    )
}

fn stack_flags(p: Profile, op: u16, bits: u8) -> Result<Instruction<'static>> {
    if !matches!(bits, 16 | 32 | 64) {
        return Err(Error::Operand);
    }
    if bits != 16 && (p.mode == 64) != (bits == 64) {
        return Err(Error::Profile);
    }
    make(p, op, NONE, bits / 8, 0, &[])
}

/// PUSHF, PUSHFD or PUSHFQ, with the stack operand width in bits.
pub fn push_flags(p: Profile, bits: u8) -> Result<Instruction<'static>> {
    stack_flags(p, 0x9c, bits)
}
/// POPF, POPFD or POPFQ, with the stack operand width in bits.
pub fn pop_flags(p: Profile, bits: u8) -> Result<Instruction<'static>> {
    stack_flags(p, 0x9d, bits)
}

pub fn mov(p: Profile, dst: Operand<'_>, src: Operand<'_>) -> Result<Instruction<'static>> {
    for (arg, base) in [(dst, 0x122), (src, 0x120)] {
        if let Operand::Reg(id) = arg
            && let r = Register::from_id(id)?
            && r.is_system()
        {
            let g = if r.is_cr() && r.index() == 8 && p.mode != 64 {
                1
            } else {
                forms::NONE
            };
            return make(
                p,
                base + if r.is_tr() { 4 } else { u16::from(r.is_dr()) },
                g,
                (r.bits() / 8) as u8,
                0,
                &[dst, src],
            );
        }
    }
    let segment = |arg| matches!(arg,Operand::Reg(id) if Register::from_id(id).is_ok_and(Register::is_segment));
    if segment(dst) || segment(src) {
        let (op, rm) = if segment(dst) {
            (0x8e, src)
        } else {
            (0x8c, dst)
        };
        let size = match rm {
            Operand::Reg(id @ 33..=128) => size_of(Operand::Reg(id))?,
            Operand::Mem(m) if m.width == 16 => {
                if p.mode == 16 {
                    2
                } else {
                    4
                }
            }
            _ => return Err(Error::Operand),
        };
        return make(p, op, NONE, size, 0, &[dst, src]);
    }
    // Keep the accumulator moffs preference for large absolute addresses.
    // A non-unit SIB scale belongs to the ModRM encoding.
    if matches!(p.mode, 16 | 64)
        && let (Operand::Mem(m), Operand::Reg(id)) | (Operand::Reg(id), Operand::Mem(m)) =
            (dst, src)
        && m.base == 0
        && m.index == 0
        && m.target.is_none()
        && m.scale <= 1
        && (p.mode == 64 && i32::try_from(m.displacement).is_err()
            || p.mode == 16 && m.displacement > i64::from(u16::MAX))
        && accumulator(id)
    {
        return mov_moffs(p, dst, src, if p.mode == 16 { 32 } else { 64 });
    }
    let s = size_of(dst)?;
    let (op, g) = match src {
        Operand::Reg(_) => (0x88 + u16::from(s != 1), NONE),
        Operand::Mem(_) => (0x8a + u16::from(s != 1), NONE),
        Operand::Imm(_) | Operand::Signed(_) if matches!(dst, Operand::Reg(_)) => {
            (if s == 1 { 0xb0 } else { 0xb8 }, NONE)
        }
        Operand::Imm(_) | Operand::Signed(_) => (if s == 1 { 0xc6 } else { 0xc7 }, 0),
        _ => return Err(Error::Operand),
    };
    make(p, op, g, s, 0, &[dst, src])
}
pub fn lea(p: Profile, dst: Register, mut mem: Memory) -> Result<Instruction<'static>> {
    mem.width = dst.bits();
    make(
        p,
        0x8d,
        NONE,
        (dst.bits() / 8) as u8,
        0,
        &[dst.into(), Operand::Mem(mem)],
    )
}
/// Force one historical 0F 0D or 0F 18..1F reserved NOP spelling.
/// `byte` is the second opcode byte. The profile must explicitly select
/// FORCE_RESERVED_NOP because modern instructions occupy this space.
pub fn reserved_nop(
    p: Profile,
    byte: u8,
    dest: Operand<'_>,
    src: Register,
) -> Result<Instruction<'static>> {
    reserved_nop_with(p, byte, dest, src, 0, false)
}

pub(super) fn reserved_nop_with(
    p: Profile,
    byte: u8,
    dest: Operand<'_>,
    src: Register,
    mods: u64,
    allow_native: bool,
) -> Result<Instruction<'static>> {
    if !matches!(byte, 0x0d | 0x18..=0x1f) {
        return Err(Error::Operand);
    }
    let subop = if p.extensions_hi & FORCE_RESERVED_NOP != 0 {
        hints::FORCED
    } else if allow_native && byte != 0x0d {
        // validate_edit checks the complete ModRM and prefix combination.
        // Native 0F 0D belongs to the single-operand prefetch family.
        0
    } else {
        return Err(Error::Profile);
    };
    make_with_subop(
        p,
        0x100 | u16::from(byte),
        hints::RESERVED,
        size_of(dest)?,
        mods,
        &[dest, src.operand()],
        subop,
    )
}

pub fn nop(p: Profile) -> Result<Instruction<'static>> {
    make(p, 0x90, NONE, 1, 0, &[])
}
/// Far return. A supplied immediate releases that many extra bytes.
/// The operand width is independent of the immediate field width.
pub fn retf(p: Profile, bits: u8, release: Option<u16>) -> Result<Instruction<'static>> {
    if !matches!(bits, 16 | 32 | 64) {
        return Err(Error::Operand);
    }
    match release {
        Some(n) => make(p, 0xca, NONE, bits / 8, 0, &[Operand::Imm(n.into())]),
        None => make(p, 0xcb, NONE, bits / 8, 0, &[]),
    }
}

pub fn ret(p: Profile) -> Result<Instruction<'static>> {
    make(p, 0xc3, NONE, (p.mode / 8) as u8, 0, &[])
}
pub fn jump(p: Profile, target: u64) -> Result<Instruction<'static>> {
    make(p, 0xeb, NONE, 1, 0, &[Operand::Target(target)])
}
pub fn call(p: Profile, target: u64) -> Result<Instruction<'static>> {
    make(
        p,
        0xe8,
        NONE,
        if p.mode == 16 { 2 } else { 4 },
        0,
        &[Operand::Target(target)],
    )
}
pub fn jcc(p: Profile, cc: Condition, target: u64) -> Result<Instruction<'static>> {
    make(p, 0x70 + cc as u16, NONE, 1, 0, &[Operand::Target(target)])
}
// Restrict address-size selection to scalar forms with one explicit
// effective address and no second, implicit address calculation. Keep
// register-indexed bit strings, stack, control and hint forms out.
fn scalar_relative(f: forms::Form) -> bool {
    match f.op {
        0x00..=0x3b => f.op & 7 < 4, // ALU r/m,reg and reg,r/m
        0x63 | 0x69 | 0x6b | 0x80 | 0x81 | 0x83..=0x8e => true,
        0xc6 | 0xc7 => f.g == 0, // MOV, excluding XABORT and XBEGIN
        0xc0 | 0xc1 | 0xd0..=0xd3 | 0xf6 | 0xf7 => true,
        0xfe | 0xff => f.g < 2,                // INC and DEC
        0x140..=0x14f | 0x190..=0x19f => true, // CMOVcc and SETcc
        0x1a4 | 0x1a5 | 0x1ac | 0x1ad | 0x1af | 0x1b0 | 0x1b1 => true,
        0x1b6 | 0x1b7 | 0x1bc..=0x1bf | 0x1c0 | 0x1c1 => true,
        0x1c7 => f.g == 1, // CMPXCHG8B and CMPXCHG16B
        forms::POP_COUNT | forms::TRAILING | forms::LEADING => true,
        _ => false,
    }
}

// APX reuses primary integer keys and adds promoted operations with
// their own keys. MOVDIR64B and ENQCMD(S) implicitly use a second
// address whose register width changes with address size.
fn apx_relative(f: forms::Form, mods: u64) -> bool {
    mods & EVEX != 0
        && mods & !(ADDR_OVERRIDE | EVEX | NDD | NF | SCC | DFV | ZU | LOCK) == 0
        && (scalar_relative(f) || (apx::custom(f.op) && !matches!(f.op, 0x4f8 | apx::JMPABS)))
}

// Keep a single explicit ModRM address and an explicit vector, MMX
// or mask register. The same maps also contain MXCSR transfers, TBM,
// LWP and other instructions with different operands. VSIB requires a
// SIB byte, which is incompatible with IP-relative addressing.
fn vector_relative(f: forms::Form, i: &Instruction<'_>) -> bool {
    let explicit = i.operands().iter().any(|op| {
        let Operand::Reg(id) = *op else {
            return false;
        };
        Register::from_id(id).is_ok_and(|r| {
            r.is_mm() || r.is_opmask() || (!r.is_bnd() && matches!(r.bits(), 128 | 256 | 512))
        })
    });
    if !explicit {
        return false;
    }
    vector::is_vector(f.op)
        || simd0f::applies(f)
        || mmx::contains(f.op, f.g, f.size)
        || f.op == d3now::ESCAPE
        || xop::contains(f.op) && f.size >= 16
        || matches!(f.op, 0x590 | 0x591) && i.modifiers & EVEX == 0 // VEX KMOV
}

/// Switch a checked PC-relative memory operand between RIP and
/// zero-extended EIP. Retains the absolute target and any valid LOCK.
/// Encoding at the final address will check reach and reject truncation.
pub fn set_relative_ip_width(i: &mut Instruction<'_>, bits: u8) -> bool {
    if i.profile.mode != 64
        || !matches!(bits, 32 | 64)
        || address_bits(i.profile, i.modifiers) == bits
        || !i.operands().iter().any(|op| {
            matches!(
                op,
                Operand::Mem(Memory {
                    target: Some(_),
                    base: 0,
                    index: 0,
                    ..
                })
            )
        })
        || !forms::checked_form(i).is_ok_and(|f| {
            (i.modifiers & !(ADDR_OVERRIDE | LOCK | REX2) == 0 && scalar_relative(f))
                || apx_relative(f, i.modifiers)
                || (i.modifiers & !(ADDR_OVERRIDE | EVEX | evex::DECORATORS) == 0
                    && vector_relative(f, i))
        })
    {
        return false;
    }
    let mut trial = *i;
    trial.modifiers ^= ADDR_OVERRIDE;
    if forms::checked_form(&trial).is_err() {
        return false;
    }
    *i = trial;
    true
}

/// Try the short spelling of a checked direct JMP, Jcc, JKcc or XBEGIN.
/// This only selects the form. Layout still has to resolve the target and
/// test its reach. A successful shortening can be reversed by `promote`.
/// Retain the source byte span as provenance for instruction mapping.
pub fn shorten(i: &mut Instruction<'_>) -> bool {
    let Ok(f) = forms::checked_form(i) else {
        return false;
    };
    let mut trial = *i;
    let size = if is_xbegin(i) && f.size == 4 {
        2
    } else if knc::branch(f) && f.size == 4 {
        1
    } else if matches!(f.op, 0xe9 | 0x180..=0x18f) {
        if branch_bits(i.profile, f.size, i.modifiers) != i.profile.mode as u8 {
            trial.modifiers |= REL_IP_OVERRIDE;
        }
        1
    } else {
        return false;
    };
    let (op, subop) = match f.op {
        // EB accepts a redundant F2 but cannot carry the BND hint.
        0xe9 if has_bnd_prefix(i) => return false,
        0xe9 => (0xeb, f.subop),
        0x180..=0x18f => (f.op - 0x110, f.subop),
        0xc7 => (f.op, f.subop),
        _ => (f.op - 0x10, 0),
    };
    let Ok(narrow) = form(
        op,
        f.g,
        size,
        address_bits(i.profile, trial.modifiers),
        trial.modifiers,
        subop,
    ) else {
        return false;
    };
    trial.code = narrow.id(trial.modifiers);
    // Some historical profiles use a different opcode where a size prefix
    // or an escaped Jcc would otherwise appear. Require the exact inverse.
    let mut wide = trial;
    if !promote(&mut wide) || (wide.code, wide.modifiers) != (i.code, i.modifiers) {
        return false;
    }
    *i = trial;
    true
}

/// Promote a relative Jcc, JMP or XBEGIN. Keep source bytes as provenance.
pub fn promote(i: &mut Instruction<'_>) -> bool {
    let Ok(f) = forms::checked_form(i) else {
        return false;
    };
    if is_xbegin(i) && f.size == 2 {
        if i.profile.extensions_2 & EARLY_JCC != 0 {
            // 66 would select a conditional jump instead of rel32.
            return false;
        }
        let wide = forms::Form { size: 4, ..f };
        i.code = wide.id(i.modifiers);
        return true;
    }
    if knc::branch(f) && f.size == 1 {
        let wide = forms::Form {
            op: f.op + 0x10,
            size: 4,
            subop: 1,
            ..f
        };
        i.code = wide.id(i.modifiers);
        return true;
    }
    let op = match f.op {
        0xeb => 0xe9,
        0x70..=0x7f if i.profile.extensions_2 & POP_CS == 0 => f.op + 0x110,
        _ => return false,
    };
    let s = if branch_bits(i.profile, 1, i.modifiers) == 16 {
        2
    } else {
        4
    };
    let Ok(wide) = form(
        op,
        NONE,
        s,
        address_bits(i.profile, i.modifiers),
        i.modifiers,
        0,
    ) else {
        return false;
    };
    i.modifiers &= !REL_IP_OVERRIDE;
    i.code = wide.id(i.modifiers);
    true
}

/// Explicit packed map-0F constructor. The mandatory prefix selects the data type.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Packed {
    AddPs,
    AddPd,
    SubPs,
    SubPd,
    XorPs,
    XorPd,
    Pxor,
    Paddb,
    Paddw,
    Paddd,
    Paddq,
    Paddusb,
    Paddusw,
    Pmaddwd,
    Psllw,
    Pslld,
    Psllq,
    MulPs,
    MulPd,
    DivPs,
    DivPd,
    MaxPs,
    MaxPd,
    MinPs,
    MinPd,
}
fn packed_opcode(op: Packed) -> (u16, u8) {
    use Packed::*;
    match op {
        AddPs => (0x58, 0),
        AddPd => (0x58, 1),
        SubPs => (0x5c, 0),
        SubPd => (0x5c, 1),
        XorPs => (0x57, 0),
        XorPd => (0x57, 1),
        Pxor => (0xef, 1),
        Paddb => (0xfc, 1),
        Paddw => (0xfd, 1),
        Paddd => (0xfe, 1),
        Paddq => (0xd4, 1),
        Paddusb => (0xdc, 1),
        Paddusw => (0xdd, 1),
        Pmaddwd => (0xf5, 1),
        Psllw => (0xf1, 1),
        Pslld => (0xf2, 1),
        Psllq => (0xf3, 1),
        MulPs => (0x59, 0),
        MulPd => (0x59, 1),
        DivPs => (0x5e, 0),
        DivPd => (0x5e, 1),
        MaxPs => (0x5f, 0),
        MaxPd => (0x5f, 1),
        MinPs => (0x5d, 0),
        MinPd => (0x5d, 1),
    }
}
pub fn packed(
    p: Profile,
    op: Packed,
    dst: Register,
    src1: Option<Register>,
    src2: Operand<'_>,
) -> Result<Instruction<'static>> {
    let (b, g) = packed_opcode(op);
    let size = (dst.bits() / 8) as u8;
    if let Some(first) = src1 {
        make(p, 0x300 | b, g, size, 0, &[dst.into(), first.into(), src2])
    } else {
        make(p, 0x200 | b, g, size, 0, &[dst.into(), src2])
    }
}
/// Explicit EVEX packed operation. Pxor chooses the dword mask granularity.
pub fn evex_packed(
    p: Profile,
    op: Packed,
    dst: Register,
    src1: Register,
    src2: Operand<'_>,
    options: EvexOptions,
) -> Result<Instruction<'static>> {
    let (b, pp) = packed_opcode(op);
    let w = matches!(op, Packed::Paddq | Packed::Psllq) || (b < 0x60 && pp == 1);
    make(
        p,
        0x300 | b,
        evex::group(b as u8, pp, w),
        (dst.bits() / 8) as u8,
        options.modifiers()?,
        &[dst.into(), src1.into(), src2],
    )
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EvexMove {
    MovUps,
    MovUpd,
    MovAps,
    MovApd,
    MovDqa32,
    MovDqa64,
    MovDqu8,
    MovDqu16,
    MovDqu32,
    MovDqu64,
    MovSs,
    MovSd,
}
/// A memory destination selects the store encoding. Other forms use the load opcode.
pub fn evex_move(
    p: Profile,
    op: EvexMove,
    dst: Operand<'_>,
    src: Operand<'_>,
    options: EvexOptions,
) -> Result<Instruction<'static>> {
    use EvexMove::*;
    let (base, pp, w) = match op {
        MovUps => (0x10, 0, false),
        MovUpd => (0x10, 1, true),
        MovAps => (0x28, 0, false),
        MovApd => (0x28, 1, true),
        MovDqa32 => (0x6f, 1, false),
        MovDqa64 => (0x6f, 1, true),
        MovDqu8 => (0x6f, 3, false),
        MovDqu16 => (0x6f, 3, true),
        MovDqu32 => (0x6f, 2, false),
        MovDqu64 => (0x6f, 2, true),
        MovSs => (0x10, 2, false),
        MovSd => (0x10, 3, true),
    };
    let (b, id) = match (dst, src) {
        (Operand::Reg(id), _) => (base, id),
        (Operand::Mem(_), Operand::Reg(id)) => (if base == 0x6f { 0x7f } else { base + 1 }, id),
        _ => return Err(Error::Operand),
    };
    let size = (Register::from_id(id)?.bits() / 8) as u8;
    make(
        p,
        0x300 | u16::from(b),
        if base == 0x10 && pp >= 2 {
            4 | pp
        } else {
            evex::group(b, pp, w)
        },
        size,
        options.modifiers()?,
        &[dst, src],
    )
}
/// EVEX integer comparisons produce mask registers. Inactive result bits are zero.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EvexCompare {
    Eq8,
    Eq16,
    Eq32,
    Gt8,
    Gt16,
    Gt32,
}
pub fn evex_compare(
    p: Profile,
    op: EvexCompare,
    dst: Register,
    src1: Register,
    src2: Operand<'_>,
    options: EvexOptions,
) -> Result<Instruction<'static>> {
    use EvexCompare::*;
    let b = match op {
        Eq8 => 0x74,
        Eq16 => 0x75,
        Eq32 => 0x76,
        Gt8 => 0x64,
        Gt16 => 0x65,
        Gt32 => 0x66,
    };
    make(
        p,
        0x300 | b,
        9,
        (src1.bits() / 8) as u8,
        options.modifiers()?,
        &[dst.into(), src1.into(), src2],
    )
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ScalarFp {
    AddSs,
    AddSd,
    SubSs,
    SubSd,
    MulSs,
    MulSd,
    DivSs,
    DivSd,
    MinSs,
    MinSd,
    MaxSs,
    MaxSd,
    SqrtSs,
    SqrtSd,
    RsqrtSs,
    RcpSs,
    MovSs,
    MovSd,
}
fn scalar_opcode(op: ScalarFp) -> (u16, u8) {
    use ScalarFp::*;
    let b = match op {
        SqrtSs | SqrtSd => 0x51,
        RsqrtSs => 0x52,
        RcpSs => 0x53,
        MovSs | MovSd => 0x10,
        AddSs | AddSd => 0x58,
        MulSs | MulSd => 0x59,
        SubSs | SubSd => 0x5c,
        MinSs | MinSd => 0x5d,
        DivSs | DivSd => 0x5e,
        MaxSs | MaxSd => 0x5f,
    };
    let pp = if matches!(
        op,
        AddSd | SubSd | MulSd | DivSd | MinSd | MaxSd | SqrtSd | MovSd
    ) {
        3
    } else {
        2
    };
    (b, pp)
}
pub fn evex_scalar_fp(
    p: Profile,
    op: ScalarFp,
    dst: Register,
    src1: Register,
    src2: Operand<'_>,
    options: EvexOptions,
) -> Result<Instruction<'static>> {
    let (b, pp) = scalar_opcode(op);
    make(
        p,
        0x300 | b,
        evex::group(b as u8, pp, pp == 3),
        16,
        options.modifiers()?,
        &[dst.into(), src1.into(), src2],
    )
}
/// Passing a first source selects VEX. The destination is always an XMM register.
pub fn scalar_fp(
    p: Profile,
    op: ScalarFp,
    dst: Register,
    src1: Option<Register>,
    src2: Operand<'_>,
) -> Result<Instruction<'static>> {
    let (b, pp) = scalar_opcode(op);
    if let Some(first) = src1 {
        make(p, 0x300 | b, pp, 16, 0, &[dst.into(), first.into(), src2])
    } else {
        make(p, 0x200 | b, pp, 16, 0, &[dst.into(), src2])
    }
}
pub fn cmov(
    p: Profile,
    cc: Condition,
    dst: Register,
    src: Operand<'_>,
) -> Result<Instruction<'static>> {
    make(
        p,
        0x140 + cc as u16,
        NONE,
        (dst.bits() / 8) as u8,
        0,
        &[dst.into(), src],
    )
}
pub fn setcc(p: Profile, cc: Condition, dst: Operand<'_>) -> Result<Instruction<'static>> {
    make(p, 0x190 + cc as u16, NONE, 1, 0, &[dst])
}
pub fn push(p: Profile, src: Register) -> Result<Instruction<'static>> {
    if src.is_segment() {
        return segment_stack(p, src, false, p.mode as u8);
    }
    make(p, 0x50, NONE, (src.bits() / 8) as u8, 0, &[src.into()])
}
pub fn pop(p: Profile, dst: Register) -> Result<Instruction<'static>> {
    if dst.is_segment() {
        return segment_stack(p, dst, true, p.mode as u8);
    }
    make(p, 0x58, NONE, (dst.bits() / 8) as u8, 0, &[dst.into()])
}

/// Push a 64-bit register with the APX balanced push/pop hint.
pub fn pushp(p: Profile, src: Register) -> Result<Instruction<'static>> {
    make(p, 0x50, NONE, 8, REX2 | PPX, &[src.into()])
}
/// Pop a 64-bit register with the APX balanced push/pop hint.
pub fn popp(p: Profile, dst: Register) -> Result<Instruction<'static>> {
    make(p, 0x58, NONE, 8, REX2 | PPX, &[dst.into()])
}
/// Push two 64-bit registers in order. Neither may be RSP.
pub fn push2(p: Profile, first: Register, second: Register) -> Result<Instruction<'static>> {
    make(p, 0xff, 6, 8, EVEX, &[first.into(), second.into()])
}
/// Pop into two distinct 64-bit registers in order. Neither may be RSP.
pub fn pop2(p: Profile, first: Register, second: Register) -> Result<Instruction<'static>> {
    make(p, 0x8f, 0, 8, EVEX, &[first.into(), second.into()])
}
/// As `push2`, with the APX balanced push/pop hint.
pub fn push2p(p: Profile, first: Register, second: Register) -> Result<Instruction<'static>> {
    make(p, 0xff, 6, 8, EVEX | PPX, &[first.into(), second.into()])
}
/// As `pop2`, with the APX balanced push/pop hint.
pub fn pop2p(p: Profile, first: Register, second: Register) -> Result<Instruction<'static>> {
    make(p, 0x8f, 0, 8, EVEX | PPX, &[first.into(), second.into()])
}
