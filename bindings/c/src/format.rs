//! x86 listing options across the C boundary. `va_x86_format_options`
//! carries every field of `x86::FormatOptions`. The size field comes first,
//! so later ABI 7 libraries can append fields and still accept this layout.
use super::*;
use e::x86::{
    Affixes, ConditionA, ConditionAe, ConditionB, ConditionBe, ConditionE, ConditionG, ConditionGe,
    ConditionL, ConditionLe, ConditionNe, ConditionNp, ConditionP, Conditions, FormatOptions,
    Immediates, MemorySize, NumberBase,
};

/// See `va_x86_format_options` in the header.
#[repr(C)]
pub struct X86FormatOptions {
    size: u32,
    syntax: u32,
    flags: u64,
    first_operand_char_index: u32,
    tab_size: u32,
    hex_prefix: Name,
    hex_suffix: Name,
    decimal_prefix: Name,
    decimal_suffix: Name,
    octal_prefix: Name,
    octal_suffix: Name,
    binary_prefix: Name,
    binary_suffix: Name,
    digit_separator: Name,
    hex_group: u8,
    decimal_group: u8,
    octal_group: u8,
    binary_group: u8,
    number_base: u8,
    immediates: u8,
    memory_size: u8,
    reserved: u8,
    conditions: [u8; 12],
    reserved_tail: u32,
}

/// The boolean fields in flag order. Bit n of `flags` is entry n.
const FLAGS: usize = 35;

fn flags(f: &FormatOptions<'_>) -> u64 {
    let bits = [
        f.uppercase_prefixes,
        f.uppercase_mnemonics,
        f.uppercase_registers,
        f.uppercase_keywords,
        f.uppercase_decorators,
        f.space_after_operand_separator,
        f.space_after_memory_bracket,
        f.space_between_memory_add_operators,
        f.space_between_memory_mul_operators,
        f.scale_before_index,
        f.always_show_scale,
        f.always_show_segment_register,
        f.show_zero_displacements,
        f.leading_zeros,
        f.uppercase_hex,
        f.small_hex_numbers_in_decimal,
        f.add_leading_zero_to_hex_numbers,
        f.branch_leading_zeros,
        f.signed_memory_displacements,
        f.displacement_leading_zeros,
        f.rip_relative_addresses,
        f.show_branch_size,
        f.use_pseudo_ops,
        f.show_symbol_address,
        f.gas_naked_registers,
        f.gas_show_mnemonic_size_suffix,
        f.gas_space_after_memory_operand_comma,
        f.masm_add_ds_prefix32,
        f.masm_symbol_displ_in_brackets,
        f.masm_displ_in_brackets,
        f.nasm_show_sign_extended_immediate_size,
        f.prefer_st0,
        f.show_useless_prefixes,
        f.no_aliases,
        f.decimal_symbol_addends,
    ];
    const _: () = assert!(FLAGS == 35);
    bits.iter()
        .enumerate()
        .fold(0, |acc, (n, &on)| acc | u64::from(on) << n)
}

fn set_flags(f: &mut FormatOptions<'_>, bits: u64) {
    let fields: [&mut bool; FLAGS] = [
        &mut f.uppercase_prefixes,
        &mut f.uppercase_mnemonics,
        &mut f.uppercase_registers,
        &mut f.uppercase_keywords,
        &mut f.uppercase_decorators,
        &mut f.space_after_operand_separator,
        &mut f.space_after_memory_bracket,
        &mut f.space_between_memory_add_operators,
        &mut f.space_between_memory_mul_operators,
        &mut f.scale_before_index,
        &mut f.always_show_scale,
        &mut f.always_show_segment_register,
        &mut f.show_zero_displacements,
        &mut f.leading_zeros,
        &mut f.uppercase_hex,
        &mut f.small_hex_numbers_in_decimal,
        &mut f.add_leading_zero_to_hex_numbers,
        &mut f.branch_leading_zeros,
        &mut f.signed_memory_displacements,
        &mut f.displacement_leading_zeros,
        &mut f.rip_relative_addresses,
        &mut f.show_branch_size,
        &mut f.use_pseudo_ops,
        &mut f.show_symbol_address,
        &mut f.gas_naked_registers,
        &mut f.gas_show_mnemonic_size_suffix,
        &mut f.gas_space_after_memory_operand_comma,
        &mut f.masm_add_ds_prefix32,
        &mut f.masm_symbol_displ_in_brackets,
        &mut f.masm_displ_in_brackets,
        &mut f.nasm_show_sign_extended_immediate_size,
        &mut f.prefer_st0,
        &mut f.show_useless_prefixes,
        &mut f.no_aliases,
        &mut f.decimal_symbol_addends,
    ];
    for (n, field) in fields.into_iter().enumerate() {
        *field = bits >> n & 1 != 0;
    }
}

fn conditions(c: &Conditions) -> [u8; 12] {
    [
        c.b as u8, c.ae as u8, c.e as u8, c.ne as u8, c.be as u8, c.a as u8, c.p as u8, c.np as u8,
        c.l as u8, c.ge as u8, c.le as u8, c.g as u8,
    ]
}

fn set_conditions(raw: [u8; 12]) -> Option<Conditions> {
    use {
        ConditionA as A, ConditionAe as Ae, ConditionB as B, ConditionBe as Be, ConditionE as E,
        ConditionG as G, ConditionGe as Ge, ConditionL as L, ConditionLe as Le, ConditionNe as Ne,
        ConditionNp as Np, ConditionP as P,
    };
    let two = |v: u8| (v < 2).then_some(v == 1);
    Some(Conditions {
        b: [B::B, B::C, B::Nae].get(usize::from(raw[0])).copied()?,
        ae: [Ae::Ae, Ae::Nb, Ae::Nc].get(usize::from(raw[1])).copied()?,
        e: if two(raw[2])? { E::Z } else { E::E },
        ne: if two(raw[3])? { Ne::Nz } else { Ne::Ne },
        be: if two(raw[4])? { Be::Na } else { Be::Be },
        a: if two(raw[5])? { A::Nbe } else { A::A },
        p: if two(raw[6])? { P::Pe } else { P::P },
        np: if two(raw[7])? { Np::Po } else { Np::Np },
        l: if two(raw[8])? { L::Nge } else { L::L },
        ge: if two(raw[9])? { Ge::Nl } else { Ge::Ge },
        le: if two(raw[10])? { Le::Ng } else { Le::Le },
        g: if two(raw[11])? { G::Nle } else { G::G },
    })
}

fn span(s: &'static str) -> Name {
    Name::from(s)
}

/// Borrow a UTF-8 option string for the call.
unsafe fn text<'a>(n: &Name) -> e::Result<&'a str> {
    let bytes = unsafe { input(n.data, n.len)? };
    std::str::from_utf8(bytes).map_err(|_| e::Error::Invalid)
}

impl X86FormatOptions {
    fn fill(&mut self, f: &FormatOptions<'static>) {
        self.syntax = f.syntax as u32;
        self.flags = flags(f);
        self.first_operand_char_index = f.first_operand_char_index;
        self.tab_size = f.tab_size;
        self.hex_prefix = span(f.hex.prefix);
        self.hex_suffix = span(f.hex.suffix);
        self.decimal_prefix = span(f.decimal.prefix);
        self.decimal_suffix = span(f.decimal.suffix);
        self.octal_prefix = span(f.octal.prefix);
        self.octal_suffix = span(f.octal.suffix);
        self.binary_prefix = span(f.binary.prefix);
        self.binary_suffix = span(f.binary.suffix);
        self.digit_separator = span(f.digit_separator);
        self.hex_group = f.hex.group;
        self.decimal_group = f.decimal.group;
        self.octal_group = f.octal.group;
        self.binary_group = f.binary.group;
        self.number_base = f.number_base as u8;
        self.immediates = f.immediates as u8;
        self.memory_size = f.memory_size as u8;
        self.reserved = 0;
        self.conditions = conditions(&f.conditions);
        self.reserved_tail = 0;
    }

    /// The Rust options, borrowing the strings. `None` is `VA_ARGUMENT`.
    pub(super) unsafe fn read(&self) -> e::Result<Option<FormatOptions<'_>>> {
        let Some(syntax) = render::syntax(self.syntax) else {
            return Ok(None);
        };
        let number_base = match self.number_base {
            0 => NumberBase::Hexadecimal,
            1 => NumberBase::Decimal,
            2 => NumberBase::Octal,
            3 => NumberBase::Binary,
            _ => return Ok(None),
        };
        let immediates = match self.immediates {
            0 => Immediates::Natural,
            1 => Immediates::Signed,
            2 => Immediates::Unsigned,
            _ => return Ok(None),
        };
        let memory_size = match self.memory_size {
            0 => MemorySize::Always,
            1 => MemorySize::Default,
            2 => MemorySize::Minimal,
            3 => MemorySize::Never,
            _ => return Ok(None),
        };
        let Some(conditions) = set_conditions(self.conditions) else {
            return Ok(None);
        };
        if self.flags >> FLAGS != 0 || self.reserved != 0 || self.reserved_tail != 0 {
            return Ok(None);
        }
        let mut f = FormatOptions::new(syntax);
        set_flags(&mut f, self.flags);
        f.first_operand_char_index = self.first_operand_char_index;
        f.tab_size = self.tab_size;
        unsafe {
            f.hex = Affixes::new(
                text(&self.hex_prefix)?,
                text(&self.hex_suffix)?,
                self.hex_group,
            );
            f.decimal = Affixes::new(
                text(&self.decimal_prefix)?,
                text(&self.decimal_suffix)?,
                self.decimal_group,
            );
            f.octal = Affixes::new(
                text(&self.octal_prefix)?,
                text(&self.octal_suffix)?,
                self.octal_group,
            );
            f.binary = Affixes::new(
                text(&self.binary_prefix)?,
                text(&self.binary_suffix)?,
                self.binary_group,
            );
            f.digit_separator = text(&self.digit_separator)?;
        }
        f.number_base = number_base;
        f.immediates = immediates;
        f.memory_size = memory_size;
        f.conditions = conditions;
        Ok(Some(f))
    }
}

/// Write `syntax`'s default options. Set `out->size` first.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_format_defaults(syntax: u32, out: *mut X86FormatOptions) -> i32 {
    if out.is_null() || unsafe { (*out).size } as usize != size_of::<X86FormatOptions>() {
        return 15;
    }
    let Some(s) = render::syntax(syntax) else {
        return 15;
    };
    let f: &'static FormatOptions<'static> = match s {
        e::Syntax::Default => &DEFAULTS[0],
        e::Syntax::Intel => &DEFAULTS[1],
        e::Syntax::Gas => &DEFAULTS[2],
        e::Syntax::Nasm => &DEFAULTS[3],
        e::Syntax::Masm => &DEFAULTS[4],
        e::Syntax::Fast => &DEFAULTS[5],
    };
    unsafe { (*out).fill(f) };
    0
}

static DEFAULTS: [FormatOptions<'static>; 6] = [
    FormatOptions::new(e::Syntax::Default),
    FormatOptions::new(e::Syntax::Intel),
    FormatOptions::new(e::Syntax::Gas),
    FormatOptions::new(e::Syntax::Nasm),
    FormatOptions::new(e::Syntax::Masm),
    FormatOptions::new(e::Syntax::Fast),
];

pub(super) unsafe fn options<'a>(raw: *const X86FormatOptions) -> Option<&'a X86FormatOptions> {
    if raw.is_null() || unsafe { (*raw).size } as usize != size_of::<X86FormatOptions>() {
        return None;
    }
    Some(unsafe { &*raw })
}

/// Format an x86 instruction with explicit options. Same output protocol
/// as `va_format`. Other targets return `VA_UNSUPPORTED`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_format_with(
    view: *const Instruction,
    options: *const X86FormatOptions,
    out: *mut u8,
    cap: usize,
    needed: *mut usize,
) -> i32 {
    let Some(raw) = (unsafe { self::options(options) }) else {
        return 15;
    };
    if view.is_null()
        || needed.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
    {
        return 15;
    }
    guard(|| unsafe {
        needed.write(0);
        let Some(f) = raw.read()? else {
            return Ok(15);
        };
        let i = (*view).printable()?;
        if i.profile.target != e::Target::X86 {
            return Ok(4);
        }
        e::check_extensions(i.profile)?;
        staged_output::<128>(out, cap, needed, |dst| {
            let mut sink = e::Buffer::new(dst);
            e::x86::format_with(&i, &f, &mut sink).map_err(|_| e::Error::Unsupported)?;
            sink.finish().map(str::len)
        })
    })
}

/// Format an owned Arm record with the default options of `va_format`,
/// without expanding it. The profile names system registers, as for
/// `va_arm_inst_expand`, and must match the record's Arm mode.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_arm_inst_format(
    profile: Profile,
    inst: *const records::ArmInst,
    out: *mut u8,
    cap: usize,
    needed: *mut usize,
) -> i32 {
    if inst.is_null() || needed.is_null() {
        return 15;
    }
    guard(|| unsafe {
        needed.write(0);
        let p: e::Profile = profile.try_into()?;
        e::check_profile(p)?;
        let i = (*inst).get()?;
        if p.target != e::Target::Arm || p.mode != i.mode() {
            return Err(e::Error::Profile);
        }
        staged_output::<128>(out, cap, needed, |dst| {
            let mut sink = e::Buffer::new(dst);
            e::arm::format_inst(&i, p, &mut sink).map_err(|_| e::Error::Unsupported)?;
            sink.finish().map(str::len)
        })
    })
}

/// Format an owned CIL record directly from its packed fields without source bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_cil_inst_format(
    inst: *const records::CilInst,
    out: *mut u8,
    cap: usize,
    needed: *mut usize,
) -> i32 {
    if inst.is_null() || needed.is_null() {
        return 15;
    }
    guard(|| unsafe {
        needed.write(0);
        let i = (*inst).get()?;
        staged_output::<128>(out, cap, needed, |dst| {
            let mut sink = e::Buffer::new(dst);
            e::cil::format_inst(&i, &mut sink).map_err(|_| e::Error::Unsupported)?;
            sink.finish().map(str::len)
        })
    })
}

/// Format a packed record with explicit options. Pass the original bytes,
/// or NULL with length zero for an edited or constructed record.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_x86_inst_format_with(
    inst: *const records::X86Inst,
    bytes: *const u8,
    len: usize,
    options: *const X86FormatOptions,
    out: *mut u8,
    cap: usize,
    needed: *mut usize,
) -> i32 {
    let Some(raw) = (unsafe { self::options(options) }) else {
        return 15;
    };
    if inst.is_null() || needed.is_null() {
        return 15;
    }
    guard(|| unsafe {
        needed.write(0);
        let Some(f) = raw.read()? else {
            return Ok(15);
        };
        let i = (*inst).get();
        let source = input(bytes, len)?;
        if !source.is_empty() && source.len() < i.len() {
            return Err(e::Error::Truncated);
        }
        staged_output::<128>(out, cap, needed, |dst| {
            let mut sink = e::Buffer::new(dst);
            e::x86::format_inst_with(&i, source, &f, &mut sink)
                .map_err(|_| e::Error::Unsupported)?;
            sink.finish().map(str::len)
        })
    })
}
