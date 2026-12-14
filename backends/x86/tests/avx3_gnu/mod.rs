//! Read GNU gas tests as text. No assembler, shell, or instruction execution.
use std::{collections::BTreeSet, path::PathBuf};
use varcha_core::{Error, Instruction, Operand, Profile, Syntax, Target};
use varcha_x86::*;

/// Compare an AVX10.3 GNU test pair in 32- and 64-bit modes. Count unique
/// (encoding ID, memory vs register) shapes separately from examples.
pub fn check(
    stem: &str,
    per_mode: usize,
    patterns: usize,
    mut verify: impl FnMut(&Instruction<'_>),
) {
    let dir = PathBuf::from(std::env::var_os("VARCHA_BINUTILS_I386").unwrap());
    for (mode, prefix) in [(32, ""), (64, "x86-64-")] {
        let path = dir.join(format!("{prefix}avx10_3-{stem}-intel.d"));
        let text = std::fs::read_to_string(path).unwrap();
        let p = Profile::new(Target::X86, mode)
            .with_options(STRICT_ENCODING)
            .with_extensions_hi(AVX10 | AVX10_3);
        let mut count = 0;
        let mut shapes = BTreeSet::new();
        for row in text.lines().filter(|s| s.contains("]*62 ")) {
            let mut columns = row.rsplit("[ \t]*");
            let asm = columns.next().unwrap();
            let raw = columns
                .next()
                .unwrap()
                .split_whitespace()
                .map(|s| u8::from_str_radix(s, 16).unwrap())
                .collect::<Vec<_>>();
            let (i, fields) = decode_fields(p, &raw, 0, true)
                .unwrap_or_else(|e| panic!("{asm} {raw:02x?} {e:?}"));
            assert!(i.available, "{asm}");
            assert_eq!(avx10_version(&i), Some(3));
            assert_eq!(i.bytes, raw);
            assert_eq!(fields.modrm, Some(5));
            let bits = 128u16 << ((raw[3] >> 5) & 3);
            assert_eq!(width(&i), bits);
            // GNU uses WORD BCST and drops the broadcast count when
            // other operands already disambiguate the vector length.
            let mut expected = asm
                .to_ascii_lowercase()
                .replace([' ', '\\'], "")
                .replace("wordbcst", "wordptr");
            if asm.contains("WORD BCST") && !expected.contains("{1to") {
                expected.push_str(&format!("{{1to{}}}", bits / 16));
            }
            let mut rendered = String::new();
            format(&i, Syntax::Intel, &mut rendered).unwrap();
            assert_eq!(rendered.replace(' ', ""), expected, "{raw:02x?}");
            shapes.insert((
                i.code,
                i.operands().iter().any(|a| matches!(a, Operand::Mem(_))),
            ));
            let mut out = [0; 15];
            for made in [
                exact(&i, i.operands()),
                from_code(p, i.code, i.modifiers, i.operands()),
            ] {
                let r = made.unwrap();
                assert_eq!(
                    (r.code, r.modifiers, r.effects),
                    (i.code, i.modifiers, i.effects)
                );
                let (n, f) = encode_fields(&r, 0, &mut out).unwrap();
                assert_eq!(&out[..n], raw);
                assert_eq!(f, fields);
            }
            for hi in [AVX10_3, AVX10 | AVX10_2] {
                let q = p.with_extensions_hi(hi);
                let (disabled, _) = decode_fields(q, &raw, 0, true).unwrap();
                assert_eq!(disabled.code, i.code);
                assert!(!disabled.available);
                assert_eq!(encode(&disabled, 0, &mut out), Err(Error::Profile));
            }
            verify(&i);
            count += 1;
        }
        assert_eq!((count, shapes.len()), (per_mode, patterns), "{mode} {stem}");
    }
}
