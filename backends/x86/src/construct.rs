//! Typed construction. The layout layer supplies labels and the final address.
use super::*;
use forms::{NONE, form};

/// The eight classic integer ALU operations, for [`alu`]. The discriminant is
/// the ModRM.reg group of opcodes 80, 81 and 83, and the primary opcode
/// divided by eight for the register and memory forms.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Alu {
    /// ADD: integer addition.
    Add,
    /// OR: bitwise inclusive OR.
    Or,
    /// ADC: addition with the carry flag.
    Adc,
    /// SBB: subtraction with borrow (the carry flag).
    Sbb,
    /// AND: bitwise AND.
    And,
    /// SUB: integer subtraction.
    Sub,
    /// XOR: bitwise exclusive OR.
    Xor,
    /// CMP: subtraction that only updates the flags.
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
/// Validate an edited or detached instruction from its form ID, modifiers,
/// availability, and explicit operands, returning an owned `'static` record.
pub fn checked(i: &Instruction<'_>) -> Result<Instruction<'static>> {
    crate::check_profile(i.profile)?;
    if !i.available {
        return Err(Error::Profile);
    }
    if i.operands[i.operands().len()..]
        .iter()
        .any(|o| *o != Operand::None)
    {
        return Err(Error::Operand);
    }
    let mut selected = from_code(i.profile, i.code, i.modifiers, i.operands())?;
    selected.ip = i.ip;
    Ok(selected)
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
/// `ADD dst, src` between two registers: shorthand for [`alu`] with
/// [`Alu::Add`], no new destination and no NF, so it returns the same errors.
/// An invalid profile returns `Error::Profile`.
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

/// `MOV dst, src` in Intel operand order, choosing the encoding from the operands.
/// A control, debug or test register on either side selects the 0F 20 to 0F 26
/// transfers, and a segment register selects 8C or 8E. In 16- and 64-bit mode a
/// displacement-only address that does not fit the ModRM displacement, moved to
/// or from the accumulator, uses the moffs form of [`mov_moffs`]. Otherwise a
/// register or memory source selects 88 to 8B, and an immediate selects B0/B8
/// for a register destination or C6/C7 for memory. The operand width comes from
/// the destination. Unsupported operand kinds, including a segment transfer
/// with a memory operand other than 16 bits, return `Error::Operand`.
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
/// `LEA dst, [mem]` (opcode 8D). The memory width is replaced by the destination
/// width in bits, and the operand size follows the destination register.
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
    let subop = if p.extensions_1 & FORCE_RESERVED_NOP != 0 {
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

/// The one-byte `NOP` (opcode 90).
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

/// Near `RET` without an immediate (opcode C3), with the mode's operand width.
pub fn ret(p: Profile) -> Result<Instruction<'static>> {
    make(p, 0xc3, NONE, (p.mode / 8) as u8, 0, &[])
}
/// Short `JMP rel8` (opcode EB) to an absolute target address. Reach is checked
/// only when encoding at the final address; [`promote`] selects the long form.
pub fn jump(p: Profile, target: u64) -> Result<Instruction<'static>> {
    make(p, 0xeb, NONE, 1, 0, &[Operand::Target(target)])
}
/// Near `CALL` (opcode E8) to an absolute target address, with a rel16 field in
/// 16-bit mode and rel32 otherwise.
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
/// Short `Jcc rel8` (opcode 70 plus the condition) to an absolute target address.
/// Reach is checked only when encoding at the final address; [`promote`] selects
/// the long 0F 8x form.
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
    /// ADDPS (NP 0F 58): add packed single-precision values.
    Addps,
    /// ADDPD (66 0F 58): add packed double-precision values.
    Addpd,
    /// SUBPS (NP 0F 5C): subtract packed single-precision values.
    Subps,
    /// SUBPD (66 0F 5C): subtract packed double-precision values.
    Subpd,
    /// XORPS (NP 0F 57): bitwise XOR of packed single-precision values.
    Xorps,
    /// XORPD (66 0F 57): bitwise XOR of packed double-precision values.
    Xorpd,
    /// PXOR (66 0F EF): bitwise XOR of integer vectors.
    Pxor,
    /// PADDB (66 0F FC): add packed bytes.
    Paddb,
    /// PADDW (66 0F FD): add packed words.
    Paddw,
    /// PADDD (66 0F FE): add packed dwords.
    Paddd,
    /// PADDQ (66 0F D4): add packed qwords.
    Paddq,
    /// PADDUSB (66 0F DC): add packed unsigned bytes with saturation.
    Paddusb,
    /// PADDUSW (66 0F DD): add packed unsigned words with saturation.
    Paddusw,
    /// PMADDWD (66 0F F5): multiply signed words and add adjacent products into dwords.
    Pmaddwd,
    /// PSLLW (66 0F F1): shift words left by the count in the second source.
    Psllw,
    /// PSLLD (66 0F F2): shift dwords left by the count in the second source.
    Pslld,
    /// PSLLQ (66 0F F3): shift qwords left by the count in the second source.
    Psllq,
    /// MULPS (NP 0F 59): multiply packed single-precision values.
    Mulps,
    /// MULPD (66 0F 59): multiply packed double-precision values.
    Mulpd,
    /// DIVPS (NP 0F 5E): divide packed single-precision values.
    Divps,
    /// DIVPD (66 0F 5E): divide packed double-precision values.
    Divpd,
    /// MAXPS (NP 0F 5F): maximum of packed single-precision values.
    Maxps,
    /// MAXPD (66 0F 5F): maximum of packed double-precision values.
    Maxpd,
    /// MINPS (NP 0F 5D): minimum of packed single-precision values.
    Minps,
    /// MINPD (66 0F 5D): minimum of packed double-precision values.
    Minpd,
}
fn packed_opcode(op: Packed) -> (u16, u8) {
    use Packed::*;
    match op {
        Addps => (0x58, 0),
        Addpd => (0x58, 1),
        Subps => (0x5c, 0),
        Subpd => (0x5c, 1),
        Xorps => (0x57, 0),
        Xorpd => (0x57, 1),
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
        Mulps => (0x59, 0),
        Mulpd => (0x59, 1),
        Divps => (0x5e, 0),
        Divpd => (0x5e, 1),
        Maxps => (0x5f, 0),
        Maxpd => (0x5f, 1),
        Minps => (0x5d, 0),
        Minpd => (0x5d, 1),
    }
}
/// Build a [`Packed`] operation in Intel operand order. Without `src1` the legacy
/// two-operand SSE form is selected (`op dst, src2`); with `src1` the VEX
/// three-operand form (`vop dst, src1, src2`). The vector length is the width of
/// `dst`. Use [`evex_packed`] for EVEX.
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

/// EVEX vector moves for [`evex_move`]. Each loads with the first opcode and
/// stores with the second.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EvexMove {
    /// VMOVUPS (NP 0F 10/11 W0): unaligned single-precision move.
    Movups,
    /// VMOVUPD (66 0F 10/11 W1): unaligned double-precision move.
    Movupd,
    /// VMOVAPS (NP 0F 28/29 W0): aligned single-precision move.
    Movaps,
    /// VMOVAPD (66 0F 28/29 W1): aligned double-precision move.
    Movapd,
    /// VMOVDQA32 (66 0F 6F/7F W0): aligned integer move with dword mask granularity.
    Movdqa32,
    /// VMOVDQA64 (66 0F 6F/7F W1): aligned integer move with qword mask granularity.
    Movdqa64,
    /// VMOVDQU8 (F2 0F 6F/7F W0): unaligned integer move with byte mask granularity.
    Movdqu8,
    /// VMOVDQU16 (F2 0F 6F/7F W1): unaligned integer move with word mask granularity.
    Movdqu16,
    /// VMOVDQU32 (F3 0F 6F/7F W0): unaligned integer move with dword mask granularity.
    Movdqu32,
    /// VMOVDQU64 (F3 0F 6F/7F W1): unaligned integer move with qword mask granularity.
    Movdqu64,
    /// VMOVSS (F3 0F 10/11 W0): scalar single-precision move.
    Movss,
    /// VMOVSD (F2 0F 10/11 W1): scalar double-precision move.
    Movsd,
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
        Movups => (0x10, 0, false),
        Movupd => (0x10, 1, true),
        Movaps => (0x28, 0, false),
        Movapd => (0x28, 1, true),
        Movdqa32 => (0x6f, 1, false),
        Movdqa64 => (0x6f, 1, true),
        Movdqu8 => (0x6f, 3, false),
        Movdqu16 => (0x6f, 3, true),
        Movdqu32 => (0x6f, 2, false),
        Movdqu64 => (0x6f, 2, true),
        Movss => (0x10, 2, false),
        Movsd => (0x10, 3, true),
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
    /// VPCMPEQB (66 0F 74): compare bytes for equality.
    Pcmpeqb,
    /// VPCMPEQW (66 0F 75): compare words for equality.
    Pcmpeqw,
    /// VPCMPEQD (66 0F 76): compare dwords for equality.
    Pcmpeqd,
    /// VPCMPGTB (66 0F 64): compare signed bytes for greater than.
    Pcmpgtb,
    /// VPCMPGTW (66 0F 65): compare signed words for greater than.
    Pcmpgtw,
    /// VPCMPGTD (66 0F 66): compare signed dwords for greater than.
    Pcmpgtd,
}
/// Build an [`EvexCompare`] as `vpcmp k, src1, src2` in Intel order. `dst` is the
/// mask register that receives the result, and the vector length is the width
/// of `src1`. Invalid `options` return `Error::Operand` (see
/// [`EvexOptions::modifiers`]).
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
        Pcmpeqb => 0x74,
        Pcmpeqw => 0x75,
        Pcmpeqd => 0x76,
        Pcmpgtb => 0x64,
        Pcmpgtw => 0x65,
        Pcmpgtd => 0x66,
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
/// Scalar floating-point operations on map 0F for [`scalar_fp`] and
/// [`evex_scalar_fp`]. Single precision uses the F3 prefix and double precision
/// F2.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ScalarFp {
    /// ADDSS (F3 0F 58): add scalar single-precision values.
    Addss,
    /// ADDSD (F2 0F 58): add scalar double-precision values.
    Addsd,
    /// SUBSS (F3 0F 5C): subtract scalar single-precision values.
    Subss,
    /// SUBSD (F2 0F 5C): subtract scalar double-precision values.
    Subsd,
    /// MULSS (F3 0F 59): multiply scalar single-precision values.
    Mulss,
    /// MULSD (F2 0F 59): multiply scalar double-precision values.
    Mulsd,
    /// DIVSS (F3 0F 5E): divide scalar single-precision values.
    Divss,
    /// DIVSD (F2 0F 5E): divide scalar double-precision values.
    Divsd,
    /// MINSS (F3 0F 5D): minimum of scalar single-precision values.
    Minss,
    /// MINSD (F2 0F 5D): minimum of scalar double-precision values.
    Minsd,
    /// MAXSS (F3 0F 5F): maximum of scalar single-precision values.
    Maxss,
    /// MAXSD (F2 0F 5F): maximum of scalar double-precision values.
    Maxsd,
    /// SQRTSS (F3 0F 51): scalar single-precision square root.
    Sqrtss,
    /// SQRTSD (F2 0F 51): scalar double-precision square root.
    Sqrtsd,
    /// RSQRTSS (F3 0F 52): approximate scalar single-precision reciprocal square root.
    Rsqrtss,
    /// RCPSS (F3 0F 53): approximate scalar single-precision reciprocal.
    Rcpss,
    /// MOVSS (F3 0F 10): scalar single-precision move.
    Movss,
    /// MOVSD (F2 0F 10): scalar double-precision move.
    Movsd,
}
fn scalar_opcode(op: ScalarFp) -> (u16, u8) {
    use ScalarFp::*;
    let b = match op {
        Sqrtss | Sqrtsd => 0x51,
        Rsqrtss => 0x52,
        Rcpss => 0x53,
        Movss | Movsd => 0x10,
        Addss | Addsd => 0x58,
        Mulss | Mulsd => 0x59,
        Subss | Subsd => 0x5c,
        Minss | Minsd => 0x5d,
        Divss | Divsd => 0x5e,
        Maxss | Maxsd => 0x5f,
    };
    let pp = if matches!(
        op,
        Addsd | Subsd | Mulsd | Divsd | Minsd | Maxsd | Sqrtsd | Movsd
    ) {
        3
    } else {
        2
    };
    (b, pp)
}
/// Build the EVEX form of a [`ScalarFp`] operation, `vop dst, src1, src2` in Intel
/// order, on XMM registers. Double precision sets W1. Invalid `options` return
/// `Error::Operand` (see [`EvexOptions::modifiers`]).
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
/// `CMOVcc dst, src` (opcode 0F 40 plus the condition). The operand size is the
/// width of `dst`; `src` is a register or memory operand.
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
/// `SETcc dst` (opcode 0F 90 plus the condition) with a byte register or byte
/// memory destination.
pub fn setcc(p: Profile, cc: Condition, dst: Operand<'_>) -> Result<Instruction<'static>> {
    make(p, 0x190 + cc as u16, NONE, 1, 0, &[dst])
}
/// `PUSH src` of a general-purpose register (opcode 50 plus the register), with
/// the register's width as the operand size. A segment register is pushed
/// through [`segment_stack`] with the mode's operand width.
pub fn push(p: Profile, src: Register) -> Result<Instruction<'static>> {
    if src.is_segment() {
        return segment_stack(p, src, false, p.mode as u8);
    }
    make(p, 0x50, NONE, (src.bits() / 8) as u8, 0, &[src.into()])
}
/// `POP dst` into a general-purpose register (opcode 58 plus the register), with
/// the register's width as the operand size. A segment register is popped
/// through [`segment_stack`] with the mode's operand width.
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
