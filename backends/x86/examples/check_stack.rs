//! Offline width and canonical-byte checks against local iced data.
#[cfg(feature = "asm")]
#[path = "check_decoder/fixture.rs"]
#[allow(dead_code)]
mod fixture;
#[cfg(not(feature = "asm"))]
fn main() {
    eprintln!("enable asm");
}
#[cfg(feature = "asm")]
fn main() {
    use fixture::{field, hex, normalized};
    use std::{env, fs, path::PathBuf};
    use varcha_core::{Instruction, Operand, Profile};
    use varcha_x86::{Modifiers as M, *};
    fn wire(i: &Instruction<'_>) -> Vec<u8> {
        let mut bytes = [0; 15];
        let n = encode(i, 0, &mut bytes).unwrap();
        bytes[..n].to_vec()
    }
    let root = PathBuf::from(
        env::args_os()
            .nth(1)
            .expect("Pass the iced src/UnitTests/Intel/Decoder directory"),
    );
    for (mode, expected) in [(16, 78), (32, 78), (64, 201)] {
        let p = Profile { mode, ..DEFAULT };
        let lines = fs::read_to_string(root.join(format!("DecoderTest{mode}.txt"))).unwrap();
        let (mut count, mut short) = (0, 0);
        for line in lines
            .lines()
            .filter(|s| !s.is_empty() && !s.starts_with('#') && !s.contains("decopt="))
        {
            let row: Vec<_> = line.split(',').map(str::trim).collect();
            let lower = row[2].to_ascii_lowercase();
            let name = normalized(&lower);
            if !matches!(name, "push" | "pop" | "pushf" | "popf" | "leave" | "enter") {
                continue;
            }
            let key = row[1];
            // Use iced's form name to request the stack operand size.
            // PUSHQ with a 32-bit literal still occupies an eight-byte slot.
            let prefix = key.split('_').next().unwrap();
            let (flags, bits) = match prefix.as_bytes().last() {
                Some(b'w') => (M::STACK16, 16),
                Some(b'd') => (M::STACK32, 32),
                Some(b'q') => (M::STACK64, 64),
                _ if key.ends_with("16") => (M::STACK16, 16),
                _ if key.ends_with("32") => (M::STACK32, 32),
                _ if key.ends_with("64") => (M::STACK64, 64),
                _ => panic!("{line}"),
            };
            let original = hex(row[0]);
            let canonical = hex(field(row[4], "enc=").unwrap_or(row[0]));
            let (i, _) = decode_fields(p, &original, 0, true).unwrap();
            assert_eq!(i.mnemonic, name, "{line}");
            assert_eq!(width(&i), bits, "{line}");
            let numeric = from_code(p, i.code, i.modifiers, i.operands()).unwrap();
            assert_eq!(exact(&i, i.operands()), Ok(numeric), "{line}");
            assert_eq!(wire(&numeric), canonical, "{line}");
            let j = select(p, Mnemonic::named(name).unwrap(), i.operands(), flags)
                .unwrap_or_else(|e| panic!("{e}: {line}"));
            let bytes = wire(&j);
            if bytes != canonical {
                // Typed register selection prefers the opcode-embedded register.
                let [Operand::Reg(_)] = i.operands() else {
                    panic!("{line}");
                };
                assert!(
                    matches!(
                        key,
                        "Push_rm16"
                            | "Push_rm32"
                            | "Push_rm64"
                            | "Pop_rm16"
                            | "Pop_rm32"
                            | "Pop_rm64"
                    ),
                    "{line}"
                );
                let tail = if name == "pop" { 0x58 } else { 0x50 };
                let mut embedded = canonical[..canonical.len() - 2].to_vec();
                embedded.push(tail | (canonical.last().unwrap() & 7));
                assert_eq!(bytes, embedded, "{line}");
                short += 1;
            }
            let (k, _) = decode_fields(p, &bytes, 0, true).unwrap();
            assert_eq!(
                (width(&k), k.operands, k.effects, k.mnemonic, k.flow),
                (bits, i.operands, i.effects, i.mnemonic, i.flow),
                "{line}"
            );
            count += 1;
        }
        assert_eq!(count, expected);
        println!(
            "{mode} bit: {count} typed and exact selections, {short} shorter register encodings"
        );
    }
}
