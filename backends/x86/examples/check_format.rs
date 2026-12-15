//! Optional comparison against text fixtures from a separate iced checkout.
#[cfg(feature = "format")]
#[path = "check_decoder/fixture.rs"]
#[allow(dead_code)]
mod fixture;
#[cfg(not(feature = "format"))]
fn main() {
    eprintln!("enable the format feature");
}
#[cfg(feature = "format")]
fn main() {
    use std::{
        env, fs,
        path::{Path, PathBuf},
    };
    use varcha_core::{
        Syntax::*,
        printing::{Options, Part, Printer, Role},
    };
    use varcha_x86::{
        FormatOptions, Immediates, MemorySize, decode_fields, format_with, render_with,
    };
    // The settings of iced's own fixture factories (fmt_factory.rs) on top
    // of FormatterOptions::new, mapped field by field onto Varcha's options.
    fn iced(syntax: varcha_core::Syntax) -> FormatOptions<'static> {
        let mut f = FormatOptions::new(syntax);
        f.uppercase_hex = true;
        f.small_hex_numbers_in_decimal = true;
        f.add_leading_zero_to_hex_numbers = true;
        f.branch_leading_zeros = true;
        f.signed_memory_displacements = true;
        f.show_branch_size = true;
        f.use_pseudo_ops = true;
        f.space_after_operand_separator = false;
        f.space_between_memory_add_operators = false;
        f.memory_size = MemorySize::Default;
        f.immediates = Immediates::Unsigned;
        f.rip_relative_addresses = false;
        f.prefer_st0 = false;
        f.decimal_symbol_addends = false;
        f.always_show_scale = false;
        match syntax {
            // FastFormatterOptions differ from FormatterOptions. Its
            // only default that Varcha does not share is pseudo-ops.
            Fast => {
                f = FormatOptions::new(Fast);
                f.use_pseudo_ops = true;
            }
            Gas => {
                f.hex.prefix = "0x";
                f.hex.suffix = "";
                f.uppercase_hex = false;
                f.gas_show_mnemonic_size_suffix = true;
                f.gas_naked_registers = true;
                f.immediates = Immediates::Signed;
                f.space_after_operand_separator = true;
            }
            _ => {
                f.memory_size = MemorySize::Always;
                f.immediates = Immediates::Signed;
                f.space_after_operand_separator = true;
                if syntax == Masm {
                    f.hex = varcha_x86::Affixes::new("", "h", 4);
                    f.masm_add_ds_prefix32 = true;
                } else {
                    f.hex = varcha_x86::Affixes::new("0x", "", 4);
                    f.uppercase_hex = false;
                }
                f.nasm_show_sign_extended_immediate_size = syntax == Nasm;
            }
        }
        f
    }
    // Spellings that reassembly decided where iced's fixtures differ. The
    // `{vex}` and `{evex}` prefixes keep the encoding space: without them
    // LLVM MC, GNU as and NASM 3.01 pick EVEX, REX2 or VEX. NASM listings
    // also mark the AVX-VNNI-INT8 and AVX-VNNI-INT16 VEX forms, for which
    // NASM alone picks EVEX, and `o64` where NASM would drop a REX.W that
    // iced shows only through the register. NASM 3.01 reads the rounding
    // of VCVTSI2SS, VCVTSI2SD and VCVTSI2SH only after the GPR source, where
    // iced's NASM fixtures place it before. See FORMAT.md.
    fn reassembly_spelling(syntax: varcha_core::Syntax, text: &str, reference: &str) -> bool {
        let prefixed = ["{vex} ", "{evex} "]
            .iter()
            .any(|p| text.strip_prefix(p) == Some(reference))
            || syntax == Nasm && text.strip_prefix("o64 ") == Some(reference);
        let rounding = syntax == Nasm
            && text.starts_with("vcvtsi2s")
            && text.rsplit_once(", ").is_some_and(|(head, rc)| {
                rc.ends_with("sae}")
                    && head
                        .rsplit_once(", ")
                        .is_some_and(|(first, gpr)| format!("{first}, {rc}, {gpr}") == reference)
            });
        prefixed || rounding
    }
    let path = PathBuf::from(
        env::args_os()
            .nth(1)
            .expect("path to iced/src/UnitTests/Intel/Formatter"),
    );
    let details = env::args().skip(2).any(|s| s == "--details");
    // Compare with iced's fixture settings instead of Varcha's defaults.
    let iced_settings = env::args().skip(2).any(|s| s == "--iced-settings");
    fn read(base: &Path, name: String) -> Vec<String> {
        fs::read_to_string(base.join(name))
            .unwrap()
            .lines()
            .map(|s| s.trim_start_matches('\u{feff}').trim())
            .filter(|s| !s.is_empty() && !s.starts_with('#'))
            .map(str::to_owned)
            .collect()
    }
    let styles = [
        (Intel, "MemAlways"),
        (Nasm, "MemAlways"),
        (Masm, "MemAlways"),
        (Gas, "ForceSuffix"),
        (Fast, "Default"),
    ];
    let mut counts = [[0usize; 4]; 5];
    let mut directives = 0;
    let mut missed = 0;
    for (mode, ip) in [(16, 0x7ff0), (32, 0x7fff_fff0), (64, 0x7fff_ffff_ffff_fff0)] {
        for extra in ["", "_Misc"] {
            let src = read(&path, format!("InstructionInfos{mode}{extra}.txt"));
            let refs = styles.map(|(style, kind)| {
                let kind = if extra.is_empty() { kind } else { "Misc" };
                let file = read(&path, format!("{style:?}/Test{mode}_{kind}.txt"));
                assert_eq!(file.len(), src.len());
                file
            });
            for (n, row) in src.iter().enumerate() {
                let mut fields = row.split(',').map(str::trim);
                let raw = fields.next().unwrap();
                let bytes = fixture::hex(raw);
                let identity = fields.next().unwrap();
                let opt = fields.next().unwrap_or_default();
                assert_eq!(fields.next(), None);
                let options = if opt.is_empty() {
                    String::new()
                } else {
                    format!("decopt={opt}")
                };
                let profile = fixture::fixture_profile(mode, &options).unwrap();
                let Ok((i, _)) = decode_fields(profile, &bytes, ip, true) else {
                    eprintln!("miss {mode} {row}");
                    missed += 1;
                    continue;
                };
                if bytes != i.bytes {
                    eprintln!("length {mode} {row} {}", i.bytes.len());
                    missed += 1;
                    continue;
                }
                for (k, (syntax, _)) in styles.iter().copied().enumerate() {
                    let mut text = String::new();
                    let mut parts = Vec::<Part>::new();
                    let settings = if iced_settings {
                        iced(syntax)
                    } else {
                        FormatOptions::new(syntax)
                    };
                    render_with(
                        &i,
                        &settings,
                        &mut Printer::new(
                            &mut text,
                            Options {
                                syntax,
                                ..Options::default()
                            },
                            None,
                            Some(&mut |t| parts.push(t)),
                        ),
                    )
                    .unwrap();
                    let mut end = 0;
                    let mut mnemonics = 0;
                    for token in &parts {
                        assert_eq!(token.offset, end);
                        assert!(token.len > 0);
                        end += token.len;
                        assert!(text.is_char_boundary(end));
                        assert!(
                            token
                                .operand
                                .is_none_or(|x| usize::from(x) < i.operands().len())
                        );
                        if token.role == Role::Mnemonic {
                            mnemonics += 1
                        }
                    }
                    assert_eq!(end, text.len());
                    assert_eq!(mnemonics, 1, "{row} {text}");
                    if let Some((db, listing)) = text.split_once(" ; ")
                        && !iced_settings
                    {
                        assert_eq!((syntax, mode), (Masm, 64));
                        directives += 1;
                        let source = db.strip_prefix("db ").unwrap();
                        assert_eq!(source.split(", ").count(), bytes.len());
                        for (entry, &byte) in source.split(", ").zip(&bytes) {
                            assert_eq!(entry, format!("0{byte:02x}h"));
                        }
                        assert!(listing.starts_with(i.mnemonic));
                        let byte_parts: Vec<_> =
                            parts.iter().filter(|t| t.role == Role::Bytes).collect();
                        assert_eq!(byte_parts.len(), bytes.len());
                        for (part, &byte) in byte_parts.into_iter().zip(&bytes) {
                            assert_eq!(part.operand, None);
                            assert_eq!(
                                &text[part.offset..part.offset + part.len],
                                format!("0{byte:02x}h")
                            );
                        }
                    }
                    assert!(!text.contains('?'), "{row} {text}");
                    let mut plain = String::new();
                    format_with(&i, &settings, &mut plain).unwrap();
                    assert_eq!(text, plain, "{row}");
                    if !iced_settings {
                        let mut default = String::new();
                        varcha_x86::format(&i, syntax, &mut default).unwrap();
                        assert_eq!(text, default, "{row}");
                    }
                    let reference = &refs[k][n];
                    let result = if &text == reference {
                        0
                    } else if text
                        .bytes()
                        .filter(|c| !c.is_ascii_whitespace() && *c != b'%')
                        .map(|c| c.to_ascii_lowercase())
                        .eq(reference
                            .bytes()
                            .filter(|c| !c.is_ascii_whitespace())
                            .map(|c| c.to_ascii_lowercase()))
                    {
                        1
                    } else if reassembly_spelling(syntax, &text, reference) {
                        2
                    } else {
                        3
                    };
                    counts[k][result] += 1;
                    if details {
                        println!(
                            "{mode}{extra}\t{}\t{syntax:?}\t{raw}\t{identity}\t{opt}\t{result}\t{text}\t{reference}",
                            n + 1
                        );
                    }
                }
            }
        }
    }
    for ((syntax, _), row) in styles.iter().zip(counts) {
        eprintln!(
            "{syntax:?} exact={} presentation={} reassembly={} differences={}",
            row[0], row[1], row[2], row[3]
        )
    }
    assert_eq!(missed, 0);
    if iced_settings {
        return;
    }
    assert_eq!(directives, 57);
    // Keep discrepancies visible. Matching a different engine's whitespace
    // is a separate question from a listing's meaning.
    assert_eq!(
        counts,
        [
            [7337, 3338, 28, 4486],
            [7510, 3505, 89, 4085],
            [7374, 4004, 0, 3811],
            [679, 9454, 0, 5056],
            [15004, 0, 0, 185],
        ]
    );
}
