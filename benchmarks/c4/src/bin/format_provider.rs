//! Per-operand options against iced's `FormatterOptionsProvider`.
//!
//! Usage: format_provider INPUT_DIR ICED_FORMATTER_DIR [--xed INPUTS_TSV]
//!
//! The inputs are the rows of iced's formatter fixtures without decoder
//! options (16, 32 and 64 bits), every distinct instruction of the four
//! pinned 64-bit streams and, with `--xed`, the 64-bit XED witness inputs
//! that both engines decode to their full length. Varcha starts from the
//! settings that `check_format --iced-settings` maps from iced's fixture
//! factories and iced from those factories (MemAlways, GAS ForceSuffix).
//!
//! Each case changes one option, either for every listing (`global`) or
//! through a provider for every operand (`all`) or for the operand in one
//! instruction slot (`slot k`). The tool checks four things:
//!
//! 1. A provider that changes nothing gives `format_with`'s text in every
//!    syntax, Fast included.
//! 2. `all` gives the `global` text in every syntax.
//! 3. On an instruction with exactly one operand that is not a register,
//!    `slot k` gives the `global` text for that operand's slot and the
//!    default text for every other slot.
//! 4. Where Varcha and iced agree on the default and on the `global` text
//!    of a case that iced supports per operand, they agree on every
//!    `slot k` and `all` text.
//!
//! The tool exits with an error if any check finds a difference.
use iced::{
    Formatter, FormatterOperandOptions, FormatterOptions, FormatterOptionsProvider, GasFormatter,
    IntelFormatter, MasmFormatter, MemorySizeOptions, NasmFormatter, NumberFormattingOptions,
};
use std::fs;
use std::path::Path;
use varcha::{Instruction, Operand, Profile, State, Syntax, x86};
use x86::{Affixes, FormatOptions, Immediates, MemorySize, NumberBase, OperandOptions};

/// One option change.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Kind {
    Base(NumberBase),
    /// Hexadecimal suffix `h`, with or without the leading zero.
    HexSuffix(bool),
    Separator,
    UpperHex,
    NoSmallDecimal,
    LeadingZeros(bool),
    Unsigned,
    DisplacementZeros,
    Memory(MemorySize),
    /// Varcha only: iced writes the branch size before it asks the provider.
    BranchSize(bool),
    /// Varcha only: iced reads the RIP-relative choice from its global options.
    RipRelative(bool),
    /// Varcha only: iced has no third reading of immediates.
    Natural,
}

impl Kind {
    fn iced(self) -> bool {
        !matches!(
            self,
            Kind::BranchSize(_) | Kind::RipRelative(_) | Kind::Natural
        )
    }
}

const CASES: [Kind; 18] = [
    Kind::Base(NumberBase::Decimal),
    Kind::Base(NumberBase::Octal),
    Kind::Base(NumberBase::Binary),
    Kind::HexSuffix(true),
    Kind::HexSuffix(false),
    Kind::Separator,
    Kind::UpperHex,
    Kind::NoSmallDecimal,
    Kind::LeadingZeros(true),
    Kind::LeadingZeros(false),
    Kind::Unsigned,
    Kind::DisplacementZeros,
    Kind::Memory(MemorySize::Default),
    Kind::Memory(MemorySize::Minimal),
    Kind::Memory(MemorySize::Never),
    Kind::BranchSize(false),
    Kind::RipRelative(true),
    Kind::Natural,
];

#[derive(Clone, Copy, PartialEq)]
enum Select {
    All,
    Slot(usize),
}

impl Select {
    fn takes(self, slot: Option<u32>) -> bool {
        match self {
            Select::All => true,
            Select::Slot(k) => slot == Some(k as u32),
        }
    }
}

/// Varcha's mapping of iced's fixture settings, as in `check_format`.
fn varcha_base(syntax: Syntax) -> FormatOptions<'static> {
    let mut f = FormatOptions::new(syntax);
    f.uppercase_hex = true;
    f.small_hex_numbers_in_decimal = true;
    f.add_leading_zero_to_hex_numbers = true;
    f.branch_leading_zeros = true;
    f.signed_memory_displacements = true;
    f.show_branch_size = true;
    f.use_pseudo_ops = true;
    f.space_after_operand_separator = true;
    f.space_between_memory_add_operators = false;
    f.memory_size = MemorySize::Always;
    f.immediates = Immediates::Signed;
    f.rip_relative_addresses = false;
    f.prefer_st0 = false;
    f.decimal_symbol_addends = false;
    f.always_show_scale = false;
    match syntax {
        Syntax::Gas => {
            f.hex = Affixes::new("0x", "", 4);
            f.uppercase_hex = false;
            f.gas_show_mnemonic_size_suffix = true;
            f.gas_naked_registers = true;
            f.octal = Affixes::new("0", "", 4);
            f.binary = Affixes::new("0b", "", 4);
        }
        Syntax::Masm => {
            f.hex = Affixes::new("", "h", 4);
            f.octal = Affixes::new("", "o", 4);
            f.binary = Affixes::new("", "b", 4);
            f.masm_add_ds_prefix32 = true;
        }
        _ => {
            f.hex = Affixes::new("0x", "", 4);
            f.uppercase_hex = false;
            f.octal = Affixes::new("0o", "", 4);
            f.binary = Affixes::new("0b", "", 4);
            f.nasm_show_sign_extended_immediate_size = syntax == Syntax::Nasm;
        }
    }
    f
}

/// iced's fixture factories: `create_fmt` with MemAlways, GAS ForceSuffix.
fn iced_base(o: &mut FormatterOptions, syntax: Syntax) {
    match syntax {
        Syntax::Gas => {
            o.set_uppercase_hex(false);
            o.set_gas_show_mnemonic_size_suffix(true);
            o.set_gas_naked_registers(true);
            o.set_gas_space_after_memory_operand_comma(false);
        }
        Syntax::Masm => o.set_masm_add_ds_prefix32(true),
        _ => {
            o.set_uppercase_hex(false);
            o.set_hex_prefix("0x");
            o.set_hex_suffix("");
            o.set_octal_prefix("0o");
            o.set_octal_suffix("");
            o.set_binary_prefix("0b");
            o.set_binary_suffix("");
            o.set_memory_size_options(MemorySizeOptions::Always);
            o.set_nasm_show_sign_extended_immediate_size(syntax == Syntax::Nasm);
        }
    }
    o.set_show_branch_size(true);
    o.set_rip_relative_addresses(false);
    o.set_signed_immediate_operands(true);
    o.set_space_after_operand_separator(true);
}

fn iced_memory(m: MemorySize) -> MemorySizeOptions {
    match m {
        MemorySize::Always => MemorySizeOptions::Always,
        MemorySize::Default => MemorySizeOptions::Default,
        MemorySize::Minimal => MemorySizeOptions::Minimal,
        MemorySize::Never => MemorySizeOptions::Never,
    }
}

fn iced_base_kind(b: NumberBase) -> iced::NumberBase {
    match b {
        NumberBase::Hexadecimal => iced::NumberBase::Hexadecimal,
        NumberBase::Decimal => iced::NumberBase::Decimal,
        NumberBase::Octal => iced::NumberBase::Octal,
        NumberBase::Binary => iced::NumberBase::Binary,
    }
}

fn varcha_operand(o: &mut OperandOptions<'_>, kind: Kind) {
    match kind {
        Kind::Base(b) => o.number_base = b,
        Kind::HexSuffix(lead) => {
            o.hex = Affixes::new("", "h", o.hex.group);
            o.add_leading_zero_to_hex_numbers = lead;
        }
        Kind::Separator => {
            o.digit_separator = "_";
            for a in [&mut o.hex, &mut o.decimal, &mut o.octal, &mut o.binary] {
                a.group = 2;
            }
        }
        Kind::UpperHex => o.uppercase_hex = !o.uppercase_hex,
        Kind::NoSmallDecimal => o.small_hex_numbers_in_decimal = false,
        Kind::LeadingZeros(on) => {
            o.leading_zeros = on;
            o.branch_leading_zeros = on;
        }
        Kind::Unsigned => {
            o.immediates = Immediates::Unsigned;
            o.signed_memory_displacements = false;
        }
        Kind::DisplacementZeros => o.displacement_leading_zeros = true,
        Kind::Memory(m) => o.memory_size = m,
        Kind::BranchSize(on) => o.show_branch_size = on,
        Kind::RipRelative(on) => o.rip_relative_addresses = on,
        Kind::Natural => o.immediates = Immediates::Natural,
    }
}

fn varcha_global(f: &FormatOptions<'static>, kind: Kind) -> FormatOptions<'static> {
    let mut o = OperandOptions::of(f);
    varcha_operand(&mut o, kind);
    o.apply_to(*f)
}

/// The affixes of one base in iced's options.
fn iced_affixes(o: &FormatterOptions, b: NumberBase) -> (&'static str, &'static str, u8) {
    let leak = |s: &str| -> &'static str { Box::leak(s.to_string().into_boxed_str()) };
    match b {
        NumberBase::Hexadecimal => (
            leak(o.hex_prefix()),
            leak(o.hex_suffix()),
            o.hex_digit_group_size() as u8,
        ),
        NumberBase::Decimal => (
            leak(o.decimal_prefix()),
            leak(o.decimal_suffix()),
            o.decimal_digit_group_size() as u8,
        ),
        NumberBase::Octal => (
            leak(o.octal_prefix()),
            leak(o.octal_suffix()),
            o.octal_digit_group_size() as u8,
        ),
        NumberBase::Binary => (
            leak(o.binary_prefix()),
            leak(o.binary_suffix()),
            o.binary_digit_group_size() as u8,
        ),
    }
}

fn iced_global(o: &mut FormatterOptions, kind: Kind) {
    match kind {
        Kind::Base(b) => o.set_number_base(iced_base_kind(b)),
        Kind::HexSuffix(lead) => {
            o.set_hex_prefix("");
            o.set_hex_suffix("h");
            o.set_add_leading_zero_to_hex_numbers(lead);
        }
        Kind::Separator => {
            o.set_digit_separator("_");
            o.set_hex_digit_group_size(2);
            o.set_decimal_digit_group_size(2);
            o.set_octal_digit_group_size(2);
            o.set_binary_digit_group_size(2);
        }
        Kind::UpperHex => o.set_uppercase_hex(!o.uppercase_hex()),
        Kind::NoSmallDecimal => o.set_small_hex_numbers_in_decimal(false),
        Kind::LeadingZeros(on) => {
            o.set_leading_zeros(on);
            o.set_branch_leading_zeros(on);
        }
        Kind::Unsigned => {
            o.set_signed_immediate_operands(false);
            o.set_signed_memory_displacements(false);
        }
        Kind::DisplacementZeros => o.set_displacement_leading_zeros(true),
        Kind::Memory(m) => o.set_memory_size_options(iced_memory(m)),
        Kind::BranchSize(_) | Kind::RipRelative(_) | Kind::Natural => unreachable!(),
    }
}

struct IcedProvider {
    kind: Kind,
    select: Select,
    /// The affixes of the four bases in the formatter's options.
    affixes: [(&'static str, &'static str, u8); 4],
}

impl FormatterOptionsProvider for IcedProvider {
    fn operand_options(
        &mut self,
        _: &iced::Instruction,
        _: u32,
        slot: Option<u32>,
        options: &mut FormatterOperandOptions,
        n: &mut NumberFormattingOptions<'_>,
    ) {
        if !self.select.takes(slot) {
            return;
        }
        match self.kind {
            Kind::Base(b) => {
                // iced keeps the affixes of the old base.
                let (prefix, suffix, group) = self.affixes[b as usize];
                n.number_base = iced_base_kind(b);
                n.prefix = prefix;
                n.suffix = suffix;
                n.digit_group_size = group;
            }
            Kind::HexSuffix(lead) => {
                n.prefix = "";
                n.suffix = "h";
                n.add_leading_zero_to_hex_numbers = lead;
            }
            Kind::Separator => {
                n.digit_separator = "_";
                n.digit_group_size = 2;
            }
            Kind::UpperHex => n.uppercase_hex = !n.uppercase_hex,
            Kind::NoSmallDecimal => n.small_hex_numbers_in_decimal = false,
            Kind::LeadingZeros(on) => n.leading_zeros = on,
            Kind::Unsigned => n.signed_number = false,
            Kind::DisplacementZeros => n.displacement_leading_zeros = true,
            Kind::Memory(m) => options.set_memory_size_options(iced_memory(m)),
            Kind::BranchSize(_) | Kind::RipRelative(_) | Kind::Natural => unreachable!(),
        }
    }
}

struct VarchaProvider {
    kind: Kind,
    select: Select,
    calls: usize,
}

impl<'a> x86::OperandOptionsProvider<'a> for VarchaProvider {
    fn operand_options(&mut self, _: &Instruction<'_>, slot: usize, o: &mut OperandOptions<'a>) {
        self.calls += 1;
        if self.select.takes(Some(slot as u32)) {
            varcha_operand(o, self.kind);
        }
    }
}

fn iced_formatter(
    syntax: Syntax,
    provider: Option<Box<dyn FormatterOptionsProvider>>,
) -> Box<dyn Formatter> {
    let mut f: Box<dyn Formatter> = match syntax {
        Syntax::Gas => Box::new(GasFormatter::with_options(None, provider)),
        Syntax::Masm => Box::new(MasmFormatter::with_options(None, provider)),
        Syntax::Nasm => Box::new(NasmFormatter::with_options(None, provider)),
        _ => Box::new(IntelFormatter::with_options(None, provider)),
    };
    iced_base(f.options_mut(), syntax);
    f
}

struct Pair<'a> {
    v: Instruction<'a>,
    i: iced::Instruction,
}

fn hex(s: &str) -> Vec<u8> {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    (0..s.len() / 2)
        .map(|k| u8::from_str_radix(&s[2 * k..2 * k + 2], 16).unwrap())
        .collect()
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let inputs = Path::new(&args[1]);
    let fixtures = Path::new(&args[2]);
    let xed = args
        .iter()
        .position(|a| a == "--xed")
        .map(|k| args[k + 1].clone());
    // (mode, ip, bytes) of every input, in a stable order.
    let mut raw: Vec<(u32, u64, Vec<u8>)> = Vec::new();
    for (mode, ip) in [
        (16u32, 0x7ff0u64),
        (32, 0x7fff_fff0),
        (64, 0x7fff_ffff_ffff_fff0),
    ] {
        for extra in ["", "_Misc"] {
            let text =
                fs::read_to_string(fixtures.join(format!("InstructionInfos{mode}{extra}.txt")))
                    .unwrap();
            for line in text
                .lines()
                .map(|l| l.trim_start_matches('\u{feff}').trim())
            {
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                let fields: Vec<&str> = line.split(',').map(str::trim).collect();
                if fields.len() == 2 {
                    raw.push((mode, ip, hex(fields[0])));
                }
            }
        }
    }
    let fixture_rows = raw.len();
    let mut seen = std::collections::BTreeSet::new();
    for name in ["mixed", "backend", "cpp", "holdout"] {
        let bytes = fs::read(inputs.join(format!("{name}.bin"))).unwrap();
        let mut at = 0;
        let ip = 0x1_4000_1000u64;
        while at < bytes.len() {
            let (i, _) = x86::decode(
                x86::DEFAULT,
                &bytes[at..],
                ip + at as u64,
                State::default(),
                true,
            )
            .unwrap();
            let len = i.bytes.len();
            if seen.insert(bytes[at..at + len].to_vec()) {
                raw.push((64, ip + at as u64, bytes[at..at + len].to_vec()));
            }
            at += len;
        }
    }
    let stream_rows = raw.len() - fixture_rows;
    if let Some(path) = &xed {
        for line in fs::read_to_string(path).unwrap().lines().skip(1) {
            let b = hex(line.split('\t').next().unwrap());
            if seen.insert(b.clone()) {
                raw.push((64, 0x1000, b));
            }
        }
    }
    let mut pairs = Vec::new();
    let mut skipped = 0;
    for (mode, ip, bytes) in &raw {
        let profile = Profile {
            mode: *mode,
            ..x86::DEFAULT
        };
        let Ok((v, _)) = x86::decode(profile, bytes, *ip, State::default(), true) else {
            skipped += 1;
            continue;
        };
        let mut d = iced::Decoder::with_ip(*mode, bytes, *ip, iced::DecoderOptions::NONE);
        let i = d.decode();
        if v.bytes.len() != bytes.len() || i.is_invalid() || i.len() != bytes.len() || !v.available
        {
            skipped += 1;
            continue;
        }
        pairs.push(Pair { v, i });
    }
    println!(
        "{} instructions: {fixture_rows} fixture rows, {stream_rows} stream instructions, {} XED inputs, {skipped} skipped",
        pairs.len(),
        raw.len() - fixture_rows - stream_rows
    );
    let text = |p: &Pair<'_>, f: &FormatOptions<'static>| {
        let mut s = String::new();
        x86::format_with(&p.v, f, &mut s).unwrap();
        s
    };
    let provided = |p: &Pair<'_>, f: &FormatOptions<'static>, provider: &mut VarchaProvider| {
        let mut s = String::new();
        x86::format_with_provider(&p.v, f, provider, &mut s).unwrap();
        s
    };
    let mut failures = 0usize;
    let mut report = |what: &str, count: usize, examples: &[String]| {
        if count > 0 {
            failures += count;
            println!("FAIL {what}: {count}");
            for e in examples.iter().take(5) {
                println!("  {e}");
            }
        }
    };
    println!("syntax,case,select,compared,changed,equal,different");
    for syntax in [
        Syntax::Intel,
        Syntax::Masm,
        Syntax::Nasm,
        Syntax::Gas,
        Syntax::Fast,
    ] {
        let v0 = if syntax == Syntax::Fast {
            FormatOptions::new(Syntax::Fast)
        } else {
            varcha_base(syntax)
        };
        let vb: Vec<String> = pairs.iter().map(|p| text(p, &v0)).collect();
        // Check 1, with the base settings and with the defaults.
        for f in [v0, FormatOptions::new(syntax)] {
            let mut bad = Vec::new();
            for p in &pairs {
                let mut noop = VarchaProvider {
                    kind: Kind::Natural,
                    select: Select::Slot(usize::MAX),
                    calls: 0,
                };
                let (a, b) = (text(p, &f), provided(p, &f, &mut noop));
                let expected =
                    p.v.operands()
                        .iter()
                        .filter(|o| !matches!(o, Operand::Reg(_)))
                        .count();
                if a != b || noop.calls > expected {
                    bad.push(format!(
                        "{} `{a}` `{b}` calls {}",
                        hexs(p.v.bytes),
                        noop.calls
                    ));
                }
            }
            report(&format!("{syntax:?} no-op provider"), bad.len(), &bad);
        }
        let iced_side = syntax != Syntax::Fast;
        let ib: Vec<String> = if iced_side {
            let mut fmt = iced_formatter(syntax, None);
            pairs.iter().map(|p| iced_text(&mut *fmt, &p.i)).collect()
        } else {
            Vec::new()
        };
        let affixes = if iced_side {
            let fmt = iced_formatter(syntax, None);
            let o = fmt.options();
            [
                NumberBase::Hexadecimal,
                NumberBase::Decimal,
                NumberBase::Octal,
                NumberBase::Binary,
            ]
            .map(|b| iced_affixes(o, b))
        } else {
            [("", "", 0); 4]
        };
        for kind in CASES {
            let vg_opts = varcha_global(&v0, kind);
            let vg: Vec<String> = pairs.iter().map(|p| text(p, &vg_opts)).collect();
            let compare_iced = iced_side && kind.iced();
            let ig: Vec<String> = if compare_iced {
                let mut fmt = iced_formatter(syntax, None);
                iced_global(fmt.options_mut(), kind);
                pairs.iter().map(|p| iced_text(&mut *fmt, &p.i)).collect()
            } else {
                Vec::new()
            };
            for select in [
                Select::All,
                Select::Slot(0),
                Select::Slot(1),
                Select::Slot(2),
                Select::Slot(3),
            ] {
                let label = match select {
                    Select::All => "all".to_string(),
                    Select::Slot(k) => format!("slot {k}"),
                };
                let mut provider = VarchaProvider {
                    kind,
                    select,
                    calls: 0,
                };
                let vp: Vec<String> = pairs
                    .iter()
                    .map(|p| provided(p, &v0, &mut provider))
                    .collect();
                // Checks 2 and 3.
                let mut bad = Vec::new();
                for (n, p) in pairs.iter().enumerate() {
                    let others: Vec<usize> = (0..p.v.operands().len())
                        .filter(|&k| !matches!(p.v.operands()[k], Operand::Reg(_)))
                        .collect();
                    let expected = match select {
                        Select::All => &vg[n],
                        Select::Slot(k) if others.len() == 1 && others[0] == k => &vg[n],
                        Select::Slot(_) if others.len() <= 1 => &vb[n],
                        Select::Slot(_) => continue,
                    };
                    if &vp[n] != expected {
                        bad.push(format!(
                            "{} `{}` expected `{expected}`",
                            hexs(p.v.bytes),
                            vp[n]
                        ));
                    }
                }
                report(
                    &format!("{syntax:?} {kind:?} {label} against Varcha's global option"),
                    bad.len(),
                    &bad,
                );
                // Check 4.
                if !compare_iced {
                    continue;
                }
                let mut fmt = iced_formatter(
                    syntax,
                    Some(Box::new(IcedProvider {
                        kind,
                        select,
                        affixes,
                    })),
                );
                let (mut compared, mut changed, mut equal) = (0, 0, 0);
                let mut bad = Vec::new();
                for (n, p) in pairs.iter().enumerate() {
                    if vb[n] != ib[n] || vg[n] != ig[n] {
                        continue;
                    }
                    compared += 1;
                    changed += usize::from(vp[n] != vb[n]);
                    let ip = iced_text(&mut *fmt, &p.i);
                    if vp[n] == ip {
                        equal += 1;
                    } else {
                        bad.push(format!(
                            "{} varcha `{}` iced `{ip}`",
                            hexs(p.v.bytes),
                            vp[n]
                        ));
                    }
                }
                println!(
                    "{syntax:?},{kind:?},{label},{compared},{changed},{equal},{}",
                    compared - equal
                );
                report(
                    &format!("{syntax:?} {kind:?} {label} against iced"),
                    bad.len(),
                    &bad,
                );
            }
        }
    }
    println!("{failures} differences");
    if failures > 0 {
        std::process::exit(1);
    }
}

fn iced_text(f: &mut dyn Formatter, i: &iced::Instruction) -> String {
    let mut s = String::new();
    f.format(i, &mut s);
    s
}

fn hexs(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
