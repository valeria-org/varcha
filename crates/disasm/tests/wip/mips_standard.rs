#![cfg(all(feature = "wip-mips", feature = "layout"))]
use varcha::*;

const P: Profile = mips::MIPS64.with_options(mips::R6);

#[test]
fn materialized_address_survives_accidental_code_overlap() {
    // Both materializations and the load refer to their own old location.
    for (word, expected) in [
        (0xec600000_u32, 0xec67fc00_u32), // ADDIUPC
        (0xec680000, 0xec6ffc00),         // LWPC
        (0xec780000, 0xec7bfe00),         // LDPC
    ] {
        let bytes = word.to_le_bytes();
        let i = step(P, &bytes, 0x1000, State::default(), true).unwrap().0;
        let mut out = [0; 4];
        let mut map = [Mapping::default(); 2];
        let mut emit = |stmts: &[Statement<'_>]| {
            assert_eq!(
                assemble(
                    &[Block {
                        base: 0x2000,
                        statements: stmts
                    }],
                    &mut map,
                    &mut out
                ),
                Ok(4)
            );
            u32::from_le_bytes(out)
        };
        assert_eq!(emit(&[Statement::Instruction(i)]), expected);
        let label = Label(1);
        assert_eq!(
            emit(&[Statement::Bind(label), Statement::Reference(i, 1, label)]),
            word
        );
    }
}

#[test]
fn pc_upper_address_requires_matching_low_bits() {
    for (word, base) in [
        (0xec7e0000_u32, 0x11000), // AUIPC
        (0xec7f0000_u32, 0x12300), // ALUIPC
    ] {
        let bytes = word.to_le_bytes();
        let ip = if word == 0xec7e0000 { 0x1000 } else { 0 };
        let i = step(P, &bytes, ip, State::default(), true).unwrap().0;
        let statements = [Statement::Instruction(i)];
        let mut out = [0; 4];
        let mut map = [Mapping::default(); 1];
        assert_eq!(
            assemble(
                &[Block {
                    base,
                    statements: &statements
                }],
                &mut map,
                &mut out
            ),
            Ok(4)
        );
        assert_eq!(u32::from_le_bytes(out), word | 0xffff);
        if ip != 0 {
            assert_eq!(
                assemble(
                    &[Block {
                        base: base + 4,
                        statements: &statements
                    }],
                    &mut map,
                    &mut out
                )
                .unwrap_err()
                .reason,
                Error::Alignment
            );
        }
    }
}
