//! x86 listing options. Every field has a counterpart in iced's
//! `FormatterOptions` or is a documented Varcha extension. The defaults
//! of `FormatOptions::new` reproduce the plain `format` text of each
//! syntax. See FORMAT.md for the mapping and the assembler checks.
use varcha_core::{
    Instruction, Syntax,
    printing::{Options, Radix},
};

/// Base of integer operands, displacements, addresses and symbol addends.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum NumberBase {
    /// Base 16, spelled with the `hex` affixes. The default.
    #[default]
    Hexadecimal,
    /// Base 10, spelled with the `decimal` affixes.
    Decimal,
    /// Base 8, spelled with the `octal` affixes.
    Octal,
    /// Base 2, spelled with the `binary` affixes.
    Binary,
}

/// When to spell the width of a memory operand (`dword ptr`, `dword`).
/// GAS uses mnemonic suffixes and ignores this setting. Fast syntax
/// defaults to `Default`, which there keeps only the widths its compact
/// operands cannot otherwise distinguish.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MemorySize {
    /// Every sized operand except forms whose width is fixed by the
    /// operation, such as LEA, descriptor tables and AMX tiles.
    #[default]
    Always,
    /// Only where no other register operand of the same width implies it,
    /// so the listing still selects the same form when assembled. Shift
    /// counts and CRC32, PTWRITE, MOVZX or MOVSX sources never imply a width.
    Default,
    /// As `Default`, and also omitted beside any vector register of at
    /// least 128 bits, whose mnemonic usually names the element. For reading.
    Minimal,
    /// Never. For reading only.
    Never,
}

/// Sign of immediate operands.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Immediates {
    /// Sign-extended immediates are signed, the others unsigned.
    #[default]
    Natural,
    /// Every immediate is read as a signed value of its encoded width.
    Signed,
    /// Every immediate is shown unsigned at the operation width.
    Unsigned,
}

/// Spelling of numbers in one base.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Affixes<'a> {
    /// Text written before the digits, such as `0x`.
    pub prefix: &'a str,
    /// Text written after the digits, such as `h`.
    pub suffix: &'a str,
    /// Digits per group when `digit_separator` is nonempty. Zero disables grouping.
    pub group: u8,
}

impl<'a> Affixes<'a> {
    /// Affixes with the given prefix, suffix and digit group size.
    pub const fn new(prefix: &'a str, suffix: &'a str, group: u8) -> Self {
        Self {
            prefix,
            suffix,
            group,
        }
    }
}

macro_rules! conditions {
    ($($(#[$doc:meta])* $name:ident { $first:ident $(, $rest:ident)* })*) => {$(
        $(#[$doc])*
        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
        pub enum $name {
            /// The default spelling, which `FormatOptions::new` selects.
            #[default]
            $first,
            $(
                /// An alternative spelling, named by the variant.
                $rest,
            )*
        }
    )*};
}
conditions! {
    /// `jb`, `jc` or `jnae` (also SETcc, CMOVcc and the other condition forms).
    ConditionB { B, C, Nae }
    /// `jae`, `jnb` or `jnc`.
    ConditionAe { Ae, Nb, Nc }
    /// `je` or `jz`, including LOOPE and REPE.
    ConditionE { E, Z }
    /// `jne` or `jnz`, including LOOPNE and REPNE.
    ConditionNe { Ne, Nz }
    /// `jbe` or `jna`.
    ConditionBe { Be, Na }
    /// `ja` or `jnbe`.
    ConditionA { A, Nbe }
    /// `jp` or `jpe`.
    ConditionP { P, Pe }
    /// `jnp` or `jpo`.
    ConditionNp { Np, Po }
    /// `jl` or `jnge`.
    ConditionL { L, Nge }
    /// `jge` or `jnl`.
    ConditionGe { Ge, Nl }
    /// `jle` or `jng`.
    ConditionLe { Le, Ng }
    /// `jg` or `jnle`.
    ConditionG { G, Nle }
}

/// Alternative condition-code spellings.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Conditions {
    /// Spelling of the below condition (`b`, `c` or `nae`).
    pub b: ConditionB,
    /// Spelling of the above-or-equal condition (`ae`, `nb` or `nc`).
    pub ae: ConditionAe,
    /// Spelling of the equal condition (`e` or `z`).
    pub e: ConditionE,
    /// Spelling of the not-equal condition (`ne` or `nz`).
    pub ne: ConditionNe,
    /// Spelling of the below-or-equal condition (`be` or `na`).
    pub be: ConditionBe,
    /// Spelling of the above condition (`a` or `nbe`).
    pub a: ConditionA,
    /// Spelling of the parity condition (`p` or `pe`).
    pub p: ConditionP,
    /// Spelling of the no-parity condition (`np` or `po`).
    pub np: ConditionNp,
    /// Spelling of the less condition (`l` or `nge`).
    pub l: ConditionL,
    /// Spelling of the greater-or-equal condition (`ge` or `nl`).
    pub ge: ConditionGe,
    /// Spelling of the less-or-equal condition (`le` or `ng`).
    pub le: ConditionLe,
    /// Spelling of the greater condition (`g` or `nle`).
    pub g: ConditionG,
}

impl Conditions {
    pub(super) fn is_default(&self) -> bool {
        *self == Self::default()
    }
    /// Respell a default condition suffix, or return it unchanged.
    pub(super) fn spell(&self, cc: &'static str) -> &'static str {
        match cc {
            "b" => ["b", "c", "nae"][self.b as usize],
            "ae" => ["ae", "nb", "nc"][self.ae as usize],
            "e" => ["e", "z"][self.e as usize],
            "ne" => ["ne", "nz"][self.ne as usize],
            "be" => ["be", "na"][self.be as usize],
            "a" => ["a", "nbe"][self.a as usize],
            "p" => ["p", "pe"][self.p as usize],
            "np" => ["np", "po"][self.np as usize],
            "l" => ["l", "nge"][self.l as usize],
            "ge" => ["ge", "nl"][self.ge as usize],
            "le" => ["le", "ng"][self.le as usize],
            "g" => ["g", "nle"][self.g as usize],
            other => other,
        }
    }
}

/// Options for one x86 listing. Field names follow iced's
/// `FormatterOptions` where an equivalent exists.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FormatOptions<'a> {
    /// Dialect of the listing. [`FormatOptions::new`] derives the other defaults from it.
    pub syntax: Syntax,
    /// Upper-case prefixes such as `lock` and `rep`. Default false.
    pub uppercase_prefixes: bool,
    /// Upper-case mnemonics. Default false.
    pub uppercase_mnemonics: bool,
    /// Upper-case register names, including opmask registers in decorators. Default false.
    pub uppercase_registers: bool,
    /// Size and distance keywords such as `dword ptr`, `short`, `far` and `db`.
    pub uppercase_keywords: bool,
    /// `{z}`, `{sae}`, `{rn-sae}`, `{1to8}` and other decorators. Opmask registers follow `uppercase_registers`.
    pub uppercase_decorators: bool,
    /// Pad after the mnemonic so the first operand starts at this column. Zero places it after one space.
    pub first_operand_char_index: u32,
    /// Pad with tabs of this width instead of spaces. Zero uses spaces.
    pub tab_size: u32,
    /// Write `, ` between operands instead of `,`. Default true except for `Syntax::Fast`.
    pub space_after_operand_separator: bool,
    /// Write a space inside the memory brackets (or GAS parentheses). Default false.
    pub space_after_memory_bracket: bool,
    /// Write ` + ` and ` - ` between memory terms instead of `+` and `-`. Default true
    /// except for `Syntax::Fast`.
    pub space_between_memory_add_operators: bool,
    /// Write ` * ` between index and scale instead of `*`. Default false.
    pub space_between_memory_mul_operators: bool,
    /// Write the scale before the index (`4*rcx`) instead of after it. Default false.
    pub scale_before_index: bool,
    /// Show a scale of 1 on every indexed operand. Default true for `Syntax::Gas` only.
    pub always_show_scale: bool,
    /// Spell the effective segment of every memory operand, including the default one.
    pub always_show_segment_register: bool,
    /// Show a zero displacement on a memory operand with a base or index. Default false.
    pub show_zero_displacements: bool,
    /// Hexadecimal spelling. Default suffix `h` for `Syntax::Masm` and `Syntax::Fast`,
    /// prefix `0x` otherwise, with groups of 4 digits.
    pub hex: Affixes<'a>,
    /// Decimal spelling. Default no affixes, with groups of 3 digits.
    pub decimal: Affixes<'a>,
    /// Octal spelling. Default prefix `0o` for `Syntax::Nasm`, suffix `o` for
    /// `Syntax::Masm` and `Syntax::Fast`, and prefix `0` otherwise, with groups of 4 digits.
    /// A `0` prefix doubles as the leading zero.
    pub octal: Affixes<'a>,
    /// Binary spelling. Default suffix `b` for `Syntax::Masm` and `Syntax::Fast`,
    /// prefix `0b` otherwise, with groups of 4 digits.
    pub binary: Affixes<'a>,
    /// Text inserted between digit groups of the size given by each base's affixes.
    /// Empty, the default, disables grouping.
    pub digit_separator: &'a str,
    /// Pad immediates to their encoded width in hexadecimal, octal and binary.
    pub leading_zeros: bool,
    /// Upper-case hexadecimal digits. Default true for `Syntax::Fast` only.
    pub uppercase_hex: bool,
    /// Values from 0 to 9 use decimal when the base is hexadecimal.
    pub small_hex_numbers_in_decimal: bool,
    /// Prefix a zero when a hexadecimal number has no prefix and starts with a letter.
    pub add_leading_zero_to_hex_numbers: bool,
    /// Base of integer operands, displacements, addresses and symbol addends.
    /// Default hexadecimal.
    pub number_base: NumberBase,
    /// Pad branch targets to the address width.
    pub branch_leading_zeros: bool,
    /// Sign of immediate operands. Default `Immediates::Unsigned` for `Syntax::Fast`
    /// and `Immediates::Natural` otherwise.
    pub immediates: Immediates,
    /// Negative displacements use a minus sign. Otherwise they wrap at the address width.
    pub signed_memory_displacements: bool,
    /// Pad displacements to their encoded width.
    pub displacement_leading_zeros: bool,
    /// When to spell memory operand widths. Default `MemorySize::Default` for
    /// `Syntax::Fast` and `MemorySize::Always` otherwise.
    pub memory_size: MemorySize,
    /// Show `rip + displacement` instead of the target address.
    pub rip_relative_addresses: bool,
    /// Show `short` or `near` on relative branches.
    pub show_branch_size: bool,
    /// Comparison pseudo-instructions such as `cmpnltps` and `vpcmpequd`.
    pub use_pseudo_ops: bool,
    /// Follow a resolved symbol with its numeric address in parentheses.
    pub show_symbol_address: bool,
    /// GAS: omit the `%` before register names. Default false.
    pub gas_naked_registers: bool,
    /// GAS: add the operation-size suffix (`b`, `w`, `l` or `q`) to a mnemonic that
    /// would otherwise have none because its operands imply the size. Default false.
    pub gas_show_mnemonic_size_suffix: bool,
    /// GAS: write `, ` instead of `,` inside a memory operand's parentheses. Default false.
    pub gas_space_after_memory_operand_comma: bool,
    /// MASM: add `ds:` to a displacement-only address in 16- and 32-bit code.
    pub masm_add_ds_prefix32: bool,
    /// MASM: `[ecx+sym]` instead of `sym[ecx]`.
    pub masm_symbol_displ_in_brackets: bool,
    /// MASM: `[ecx+10h]` instead of `10h[ecx]`.
    pub masm_displ_in_brackets: bool,
    /// NASM: spell the width of a sign-extended immediate, as in `or rcx, byte -1`.
    pub nasm_show_sign_extended_immediate_size: bool,
    /// `st(0)` instead of `st` where the stack top is implied.
    pub prefer_st0: bool,
    /// Show segment and size prefixes that have no effect on the operation.
    pub show_useless_prefixes: bool,
    /// Spellings of the condition-code suffixes. Default the first spelling of each.
    pub conditions: Conditions,
    /// Varcha: suppress display aliases (GPR width aliases and Fast predicate names).
    pub no_aliases: bool,
    /// Varcha: symbol addends use decimal under the hexadecimal base.
    pub decimal_symbol_addends: bool,
}

impl Default for FormatOptions<'_> {
    fn default() -> Self {
        Self::new(Syntax::Default)
    }
}

impl<'a> FormatOptions<'a> {
    /// The settings that reproduce `format(i, syntax, ..)`.
    pub const fn new(syntax: Syntax) -> Self {
        let fast = matches!(syntax, Syntax::Fast);
        let suffix = matches!(syntax, Syntax::Fast | Syntax::Masm);
        Self {
            syntax,
            uppercase_prefixes: false,
            uppercase_mnemonics: false,
            uppercase_registers: false,
            uppercase_keywords: false,
            uppercase_decorators: false,
            first_operand_char_index: 0,
            tab_size: 0,
            space_after_operand_separator: !fast,
            space_after_memory_bracket: false,
            space_between_memory_add_operators: !fast,
            space_between_memory_mul_operators: false,
            scale_before_index: false,
            // AT&T listings spell `,1`. The others show `*1` only where
            // it distinguishes an index from a base.
            always_show_scale: matches!(syntax, Syntax::Gas),
            always_show_segment_register: false,
            show_zero_displacements: false,
            hex: if suffix {
                Affixes::new("", "h", 4)
            } else {
                Affixes::new("0x", "", 4)
            },
            decimal: Affixes::new("", "", 3),
            // C-style prefixes for the GNU and LLVM dialects, NASM's own
            // prefix and the Microsoft suffixes.
            octal: match syntax {
                Syntax::Nasm => Affixes::new("0o", "", 4),
                Syntax::Masm | Syntax::Fast => Affixes::new("", "o", 4),
                _ => Affixes::new("0", "", 4),
            },
            binary: match syntax {
                Syntax::Masm | Syntax::Fast => Affixes::new("", "b", 4),
                _ => Affixes::new("0b", "", 4),
            },
            digit_separator: "",
            leading_zeros: false,
            uppercase_hex: fast,
            small_hex_numbers_in_decimal: !fast,
            add_leading_zero_to_hex_numbers: suffix,
            number_base: NumberBase::Hexadecimal,
            branch_leading_zeros: false,
            immediates: if fast {
                Immediates::Unsigned
            } else {
                Immediates::Natural
            },
            signed_memory_displacements: true,
            displacement_leading_zeros: false,
            memory_size: if fast {
                MemorySize::Default
            } else {
                MemorySize::Always
            },
            rip_relative_addresses: !fast && !matches!(syntax, Syntax::Nasm),
            show_branch_size: false,
            use_pseudo_ops: false,
            show_symbol_address: false,
            gas_naked_registers: false,
            gas_show_mnemonic_size_suffix: false,
            gas_space_after_memory_operand_comma: false,
            masm_add_ds_prefix32: false,
            masm_symbol_displ_in_brackets: true,
            masm_displ_in_brackets: true,
            nasm_show_sign_extended_immediate_size: false,
            prefer_st0: fast,
            show_useless_prefixes: false,
            conditions: Conditions {
                b: ConditionB::B,
                ae: ConditionAe::Ae,
                e: ConditionE::E,
                ne: ConditionNe::Ne,
                be: ConditionBe::Be,
                a: ConditionA::A,
                p: ConditionP::P,
                np: ConditionNp::Np,
                l: ConditionL::L,
                ge: ConditionGe::Ge,
                le: ConditionLe::Le,
                g: ConditionG::G,
            },
            no_aliases: false,
            decimal_symbol_addends: !fast,
        }
    }

    /// Upper case for every name, keyword and decorator. Numbers keep their spelling.
    pub const fn uppercase_all(mut self) -> Self {
        self.uppercase_prefixes = true;
        self.uppercase_mnemonics = true;
        self.uppercase_registers = true;
        self.uppercase_keywords = true;
        self.uppercase_decorators = true;
        self
    }

    /// The settings that the shared printing options select.
    pub const fn from_printing(o: &Options) -> Self {
        let mut f = Self::new(o.syntax);
        f.uppercase_prefixes = o.uppercase_mnemonics;
        f.uppercase_mnemonics = o.uppercase_mnemonics;
        f.uppercase_registers = o.uppercase_registers;
        f.no_aliases = o.no_aliases;
        match o.radix {
            Radix::Native => {}
            Radix::Decimal => {
                f.number_base = NumberBase::Decimal;
                // Fast shows signed values when it does not use its own radix.
                f.immediates = Immediates::Natural;
            }
            Radix::Hex => {
                f.small_hex_numbers_in_decimal = false;
                f.decimal_symbol_addends = false;
                f.immediates = Immediates::Natural;
                if matches!(o.syntax, Syntax::Fast) {
                    f.hex = Affixes::new("0x", "", 4);
                    f.uppercase_hex = false;
                    f.add_leading_zero_to_hex_numbers = false;
                }
            }
        }
        f
    }
}

/// The options of one operand, which an [`OperandOptionsProvider`] can
/// change before the operand is written.
///
/// Each field has the name and meaning of the [`FormatOptions`] field it
/// starts from. They are the per-operand options of iced's
/// `FormatterOptionsProvider`: its `NumberFormattingOptions` and the
/// memory-size, branch-size and RIP-relative choices of its
/// `FormatterOperandOptions`. Where iced has one prefix and suffix for the
/// selected base, this struct keeps the affixes of every base, so a
/// changed `number_base` takes its own spelling. Where iced has one
/// `leading_zeros` and one `signed_number`, the struct keeps the fields
/// for immediates, branch targets and displacements apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OperandOptions<'a> {
    /// Base of the operand's numbers.
    pub number_base: NumberBase,
    /// Hexadecimal spelling.
    pub hex: Affixes<'a>,
    /// Decimal spelling.
    pub decimal: Affixes<'a>,
    /// Octal spelling.
    pub octal: Affixes<'a>,
    /// Binary spelling.
    pub binary: Affixes<'a>,
    /// Text inserted between digit groups. Empty disables grouping.
    pub digit_separator: &'a str,
    /// Upper-case hexadecimal digits.
    pub uppercase_hex: bool,
    /// Values from 0 to 9 use decimal when the base is hexadecimal.
    pub small_hex_numbers_in_decimal: bool,
    /// Prefix a zero when a hexadecimal number has no prefix and starts with a letter.
    pub add_leading_zero_to_hex_numbers: bool,
    /// Pad an immediate to its encoded width.
    pub leading_zeros: bool,
    /// Pad a branch target to the address width.
    pub branch_leading_zeros: bool,
    /// Sign of an immediate.
    pub immediates: Immediates,
    /// A negative displacement uses a minus sign. Otherwise it wraps at the address width.
    pub signed_memory_displacements: bool,
    /// Pad a displacement to its encoded width.
    pub displacement_leading_zeros: bool,
    /// Varcha: a symbol addend uses decimal under the hexadecimal base.
    pub decimal_symbol_addends: bool,
    /// When to spell the width of a memory operand.
    pub memory_size: MemorySize,
    /// Show `rip + displacement` instead of the target address.
    pub rip_relative_addresses: bool,
    /// Show `short` or `near` on a relative branch.
    pub show_branch_size: bool,
}

impl<'a> OperandOptions<'a> {
    /// The operand options that a listing with options `f` starts from.
    pub const fn of(f: &FormatOptions<'a>) -> Self {
        Self {
            number_base: f.number_base,
            hex: f.hex,
            decimal: f.decimal,
            octal: f.octal,
            binary: f.binary,
            digit_separator: f.digit_separator,
            uppercase_hex: f.uppercase_hex,
            small_hex_numbers_in_decimal: f.small_hex_numbers_in_decimal,
            add_leading_zero_to_hex_numbers: f.add_leading_zero_to_hex_numbers,
            leading_zeros: f.leading_zeros,
            branch_leading_zeros: f.branch_leading_zeros,
            immediates: f.immediates,
            signed_memory_displacements: f.signed_memory_displacements,
            displacement_leading_zeros: f.displacement_leading_zeros,
            decimal_symbol_addends: f.decimal_symbol_addends,
            memory_size: f.memory_size,
            rip_relative_addresses: f.rip_relative_addresses,
            show_branch_size: f.show_branch_size,
        }
    }

    /// `f` with its per-operand fields replaced by these.
    pub const fn apply_to(&self, mut f: FormatOptions<'a>) -> FormatOptions<'a> {
        f.number_base = self.number_base;
        f.hex = self.hex;
        f.decimal = self.decimal;
        f.octal = self.octal;
        f.binary = self.binary;
        f.digit_separator = self.digit_separator;
        f.uppercase_hex = self.uppercase_hex;
        f.small_hex_numbers_in_decimal = self.small_hex_numbers_in_decimal;
        f.add_leading_zero_to_hex_numbers = self.add_leading_zero_to_hex_numbers;
        f.leading_zeros = self.leading_zeros;
        f.branch_leading_zeros = self.branch_leading_zeros;
        f.immediates = self.immediates;
        f.signed_memory_displacements = self.signed_memory_displacements;
        f.displacement_leading_zeros = self.displacement_leading_zeros;
        f.decimal_symbol_addends = self.decimal_symbol_addends;
        f.memory_size = self.memory_size;
        f.rip_relative_addresses = self.rip_relative_addresses;
        f.show_branch_size = self.show_branch_size;
        f
    }
}

/// Changes the options of single operands, as iced's
/// `FormatterOptionsProvider` does. See
/// [`format_with_provider`](super::format_with_provider).
///
/// Closures that take `(&Instruction, usize, &mut OperandOptions)`
/// implement it.
pub trait OperandOptionsProvider<'a> {
    /// Called once for each operand of `i` that is not a register, before
    /// the listing writes it. `operand` is the slot in `i.operands()`,
    /// which every syntax reports, even where it reorders operands.
    /// `options` starts from the listing's options, and changes apply to
    /// this operand only.
    fn operand_options(
        &mut self,
        i: &Instruction<'_>,
        operand: usize,
        options: &mut OperandOptions<'a>,
    );
}

impl<'a, F> OperandOptionsProvider<'a> for F
where
    F: FnMut(&Instruction<'_>, usize, &mut OperandOptions<'a>),
{
    fn operand_options(
        &mut self,
        i: &Instruction<'_>,
        operand: usize,
        options: &mut OperandOptions<'a>,
    ) {
        self(i, operand, options)
    }
}
