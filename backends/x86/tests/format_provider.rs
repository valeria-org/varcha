//! Per-operand options through `OperandOptionsProvider`, the counterpart of
//! iced's `FormatterOptionsProvider`. The listings with a provider must
//! equal `format_with` when the provider changes nothing, the global option
//! when it changes every operand, and change only the chosen operand
//! otherwise. `benchmarks/c4`'s `format_provider` compares the same cases
//! with iced's formatter on its fixtures and the compiler streams.
#![cfg(feature = "format")]
use varcha_core::{
    Instruction, Operand, Profile, Syntax,
    Syntax::*,
    printing::{Options, Part, Printer, Role, Symbol},
};
use varcha_x86::*;

const SYNTAXES: [Syntax; 6] = [Default, Intel, Masm, Nasm, Gas, Fast];

fn bytes(hex: &str) -> Vec<u8> {
    let hex: String = hex.split_whitespace().collect();
    (0..hex.len() / 2)
        .map(|k| u8::from_str_radix(&hex[2 * k..2 * k + 2], 16).unwrap())
        .collect()
}

/// Inputs with immediates, displacements, branch targets, RIP-relative and
/// absolute addresses, far pointers, decorators and the plain path.
const INPUTS: [(u32, &str); 24] = [
    (64, "48 c7 44 24 10 64 00 00 00"),
    (64, "48 83 c0 ff"),
    (64, "48 8b 05 10 00 00 00"),
    (64, "e8 10 00 00 00"),
    (64, "eb 05"),
    (64, "0f 84 00 01 00 00"),
    (64, "c8 10 00 02"),
    (64, "66 0f 3a 0f c1 a5"),
    (64, "48 8b 84 88 78 56 34 12"),
    (64, "8b 44 24 f0"),
    (64, "48 a1 88 77 66 55 44 33 22 11"),
    (64, "62 f1 fd 48 5a 50 01"),
    (64, "62 f3 7d 9b 26 d3 a5"),
    (64, "62 61 f7 10 2a c0"),
    (64, "62 ac 78 08 00 0c 38"),
    (64, "c4 e2 71 50 c2"),
    (64, "6a a5"),
    (64, "66 6a a5"),
    (64, "81 7c 24 08 ff ff 00 00"),
    (64, "d9 05 00 10 00 00"),
    (32, "9a 78 56 34 12 cd ab"),
    (32, "8b 0d 00 10 00 00"),
    (16, "e9 fd 7f"),
    (16, "c7 46 fe 34 12"),
];

fn decoded<'r>(mode: u32, hex: &str, raw: &'r [u8]) -> Instruction<'r> {
    let (i, _) = decode_fields(Profile { mode, ..DEFAULT }, raw, 0x1000, true).unwrap();
    assert_eq!(i.bytes, raw, "{hex}");
    i
}

fn text(i: &Instruction<'_>, f: &FormatOptions<'_>) -> String {
    let mut s = String::new();
    format_with(i, f, &mut s).unwrap();
    s
}

/// The listing with a provider, through both entry points. The rendered
/// spans must cover the text and carry the slots of the instruction.
fn provided<'a>(
    i: &Instruction<'_>,
    f: &FormatOptions<'a>,
    p: &mut dyn OperandOptionsProvider<'a>,
) -> String {
    let mut plain = String::new();
    format_with_provider(i, f, p, &mut plain).unwrap();
    let mut rendered = String::new();
    let mut parts = Vec::<Part>::new();
    render_with_provider(
        i,
        f,
        p,
        &mut Printer::new(
            &mut rendered,
            Options::default(),
            None,
            Some(&mut |t| parts.push(t)),
        ),
    )
    .unwrap();
    assert_eq!(rendered, plain);
    let mut end = 0;
    for part in &parts {
        assert_eq!(part.offset, end, "{plain}");
        end += part.len;
        assert!(
            part.operand
                .is_none_or(|k| usize::from(k) < i.operands().len())
        );
    }
    assert_eq!(end, plain.len(), "{plain}");
    plain
}

/// A change to the options of one operand.
type Change = fn(&mut OperandOptions<'_>);

/// Every per-operand field, each changed away from its default.
fn changes() -> Vec<(&'static str, Change)> {
    vec![
        ("decimal", |o| o.number_base = NumberBase::Decimal),
        ("octal", |o| o.number_base = NumberBase::Octal),
        ("binary", |o| o.number_base = NumberBase::Binary),
        ("hex affixes", |o| o.hex = Affixes::new("$", "!", 4)),
        ("decimal affixes", |o| {
            o.number_base = NumberBase::Decimal;
            o.decimal = Affixes::new("0d", "", 3);
        }),
        ("octal affixes", |o| {
            o.number_base = NumberBase::Octal;
            o.octal = Affixes::new("", "q", 3);
        }),
        ("binary affixes", |o| {
            o.number_base = NumberBase::Binary;
            o.binary = Affixes::new("0y", "", 8);
        }),
        ("digit separator", |o| {
            o.digit_separator = "_";
            o.hex.group = 2;
        }),
        ("uppercase hex", |o| o.uppercase_hex = !o.uppercase_hex),
        ("small hex", |o| {
            o.small_hex_numbers_in_decimal = !o.small_hex_numbers_in_decimal
        }),
        ("leading zero", |o| {
            o.hex = Affixes::new("", "h", 4);
            o.add_leading_zero_to_hex_numbers = !o.add_leading_zero_to_hex_numbers;
        }),
        ("leading zeros", |o| o.leading_zeros = true),
        ("branch leading zeros", |o| o.branch_leading_zeros = true),
        ("signed", |o| o.immediates = Immediates::Signed),
        ("unsigned", |o| o.immediates = Immediates::Unsigned),
        ("natural", |o| o.immediates = Immediates::Natural),
        ("unsigned displacements", |o| {
            o.signed_memory_displacements = false
        }),
        ("displacement leading zeros", |o| {
            o.displacement_leading_zeros = true
        }),
        ("decimal symbol addends", |o| {
            o.decimal_symbol_addends = !o.decimal_symbol_addends
        }),
        ("memory default", |o| o.memory_size = MemorySize::Default),
        ("memory minimal", |o| o.memory_size = MemorySize::Minimal),
        ("memory never", |o| o.memory_size = MemorySize::Never),
        ("memory always", |o| o.memory_size = MemorySize::Always),
        ("rip relative", |o| {
            o.rip_relative_addresses = !o.rip_relative_addresses
        }),
        ("branch size", |o| o.show_branch_size = !o.show_branch_size),
    ]
}

#[test]
fn a_provider_that_changes_nothing_lists_as_format_with() {
    for (mode, hex) in INPUTS {
        let raw = bytes(hex);
        let i = decoded(mode, hex, &raw);
        for syntax in SYNTAXES {
            for f in [
                FormatOptions::new(syntax),
                FormatOptions::new(syntax).uppercase_all(),
            ] {
                let mut calls = Vec::new();
                let mut record =
                    |_: &Instruction<'_>, k: usize, _: &mut OperandOptions<'_>| calls.push(k);
                assert_eq!(
                    provided(&i, &f, &mut record),
                    text(&i, &f),
                    "{hex} {syntax:?}"
                );
                // Two calls per operand: one for each entry point.
                for k in &calls {
                    assert!(!matches!(i.operands()[*k], Operand::Reg(_)), "{hex}");
                }
                assert!(calls.len() <= 2 * i.operands().len(), "{hex}");
            }
        }
    }
}

#[test]
fn a_change_to_every_operand_matches_the_global_option() {
    for (mode, hex) in INPUTS {
        let raw = bytes(hex);
        let i = decoded(mode, hex, &raw);
        for syntax in SYNTAXES {
            let f = FormatOptions::new(syntax);
            for (name, change) in changes() {
                let mut o = OperandOptions::of(&f);
                change(&mut o);
                let global = o.apply_to(f);
                let mut every =
                    |_: &Instruction<'_>, _: usize, o: &mut OperandOptions<'_>| change(o);
                assert_eq!(
                    provided(&i, &f, &mut every),
                    text(&i, &global),
                    "{hex} {syntax:?} {name}"
                );
            }
        }
    }
}

#[test]
fn a_change_to_one_operand_leaves_the_others() {
    // With a single operand that is not a register, a change to its slot
    // gives the global listing and a change to any other slot none.
    for (mode, hex) in INPUTS {
        let raw = bytes(hex);
        let i = decoded(mode, hex, &raw);
        let slots: Vec<usize> = (0..i.operands().len())
            .filter(|&k| !matches!(i.operands()[k], Operand::Reg(_)))
            .collect();
        if slots.len() != 1 {
            continue;
        }
        for syntax in SYNTAXES {
            let f = FormatOptions::new(syntax);
            for (name, change) in changes() {
                let mut o = OperandOptions::of(&f);
                change(&mut o);
                let global = o.apply_to(f);
                for slot in 0..4 {
                    let mut one = |_: &Instruction<'_>, k: usize, o: &mut OperandOptions<'_>| {
                        if k == slot {
                            change(o)
                        }
                    };
                    let expected = if slot == slots[0] {
                        text(&i, &global)
                    } else {
                        text(&i, &f)
                    };
                    assert_eq!(
                        provided(&i, &f, &mut one),
                        expected,
                        "{hex} {syntax:?} {name} {slot}"
                    );
                }
            }
        }
    }
}

fn on_slot(mode: u32, hex: &str, syntax: Syntax, slot: usize, change: Change) -> String {
    let raw = bytes(hex);
    let i = decoded(mode, hex, &raw);
    let mut one = |_: &Instruction<'_>, k: usize, o: &mut OperandOptions<'_>| {
        if k == slot {
            change(o)
        }
    };
    provided(&i, &FormatOptions::new(syntax), &mut one)
}

#[test]
fn each_operand_takes_its_own_options() {
    let store = "48 c7 44 24 10 64 00 00 00";
    let decimal: Change = |o| o.number_base = NumberBase::Decimal;
    assert_eq!(
        on_slot(64, store, Intel, 1, decimal),
        "mov qword ptr [rsp + 0x10], 100"
    );
    assert_eq!(
        on_slot(64, store, Intel, 0, decimal),
        "mov qword ptr [rsp + 16], 0x64"
    );
    // The slot is the instruction's, also where AT&T reverses the operands.
    assert_eq!(on_slot(64, store, Gas, 1, decimal), "movq $100, 0x10(%rsp)");
    assert_eq!(on_slot(64, store, Gas, 0, decimal), "movq $0x64, 16(%rsp)");
    assert_eq!(
        on_slot(64, store, Masm, 1, decimal),
        "mov qword ptr [rsp + 10h], 100"
    );
    assert_eq!(
        on_slot(64, store, Nasm, 0, |o| o.memory_size = MemorySize::Never),
        "mov [rsp + 0x10], 0x64"
    );
    assert_eq!(
        on_slot(64, store, Intel, 1, |o| o.leading_zeros = true),
        "mov qword ptr [rsp + 0x10], 0x0000000000000064"
    );
    assert_eq!(
        on_slot(64, "48 83 c0 ff", Intel, 1, |o| {
            o.immediates = Immediates::Unsigned
        }),
        "add rax, 0xffffffffffffffff"
    );
    assert_eq!(
        on_slot(64, "8b 44 24 f0", Intel, 1, |o| {
            o.signed_memory_displacements = false
        }),
        "mov eax, dword ptr [rsp + 0xfffffffffffffff0]"
    );
    assert_eq!(
        on_slot(64, "48 8b 05 10 00 00 00", Intel, 1, |o| {
            o.rip_relative_addresses = false
        }),
        "mov rax, qword ptr [0x1017]"
    );
    assert_eq!(
        on_slot(64, "eb 05", Intel, 0, |o| o.show_branch_size = true),
        "jmp short 0x1007"
    );
    assert_eq!(
        on_slot(64, "e8 10 00 00 00", Nasm, 0, |o| o.branch_leading_zeros =
            true),
        "call 0x0000000000001015"
    );
    assert_eq!(
        on_slot(64, "c8 10 00 02", Intel, 1, |o| o.number_base =
            NumberBase::Binary),
        "enter 0x10, 0b10"
    );
}

#[test]
fn a_provider_sees_each_written_operand_once() {
    let raw = bytes("48 c7 44 24 10 64 00 00 00");
    let i = decoded(64, "", &raw);
    for (syntax, order) in [(Intel, [0, 1]), (Gas, [1, 0])] {
        let mut calls = Vec::new();
        let mut record = |_: &Instruction<'_>, k: usize, _: &mut OperandOptions<'_>| calls.push(k);
        let mut s = String::new();
        format_with_provider(&i, &FormatOptions::new(syntax), &mut record, &mut s).unwrap();
        assert_eq!(calls, order, "{syntax:?}");
    }
    let raw = bytes("48 83 c0 ff");
    let i = decoded(64, "", &raw);
    let mut calls = Vec::new();
    let mut record = |_: &Instruction<'_>, k: usize, _: &mut OperandOptions<'_>| calls.push(k);
    let mut s = String::new();
    format_with_provider(&i, &FormatOptions::new(Intel), &mut record, &mut s).unwrap();
    assert_eq!(calls, [1]);
}

#[test]
fn rendered_operands_keep_their_resolver_and_roles() {
    let raw = bytes("48 8b 05 10 00 00 00");
    let i = decoded(64, "", &raw);
    let mut text = String::new();
    let mut parts = Vec::<Part>::new();
    let mut decimal = |_: &Instruction<'_>, _: usize, o: &mut OperandOptions<'_>| {
        o.number_base = NumberBase::Decimal;
        o.decimal_symbol_addends = false;
    };
    render_with_provider(
        &i,
        &FormatOptions::new(Intel),
        &mut decimal,
        &mut Printer::new(
            &mut text,
            Options::default(),
            Some(&mut |r| {
                (r.address == 0x1017).then_some(Symbol {
                    name: "table",
                    addend: 0x10,
                })
            }),
            Some(&mut |t| parts.push(t)),
        ),
    )
    .unwrap();
    assert_eq!(text, "mov rax, qword ptr [rip + table+16]");
    assert!(
        parts
            .iter()
            .any(|t| t.role == Role::Symbol && t.operand == Some(1))
    );
}
