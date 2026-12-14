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
    use varcha_x86::{decode_fields, render};
    let path = PathBuf::from(
        env::args_os()
            .nth(1)
            .expect("path to iced/src/UnitTests/Intel/Formatter"),
    );
    let details = env::args().skip(2).any(|s| s == "--details");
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
    let mut counts = [[0usize; 3]; 5];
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
                    render(
                        &i,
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
                    if let Some((db, listing)) = text.split_once(" ; ") {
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
                    varcha_x86::format(&i, syntax, &mut plain).unwrap();
                    assert_eq!(text, plain, "{row}");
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
                    } else {
                        2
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
            "{syntax:?} exact={} presentation={} differences={}",
            row[0], row[1], row[2]
        )
    }
    assert_eq!(missed, 0);
    assert_eq!(directives, 57);
    // Keep discrepancies visible. Matching a different engine's whitespace
    // is a separate question from a listing's meaning.
    assert_eq!(
        counts,
        [
            [7337, 3338, 4514],
            [7587, 3505, 4097],
            [7374, 4004, 3811],
            [679, 9454, 5056],
            [15004, 0, 185],
        ]
    );
}
